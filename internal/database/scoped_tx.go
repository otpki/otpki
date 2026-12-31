package database

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/tenancy"
)

type scopedTX struct {
	tx        pgx.Tx
	isolation pgx.TxIsoLevel
	scope     tenancy.Scope
	owner     *Connection
	effects   *tenancy.CommitEffects
}

func (t *scopedTX) check(ctx context.Context) error {
	scope, err := t.owner.policy.Resolve(ctx)
	if err != nil {
		return err
	}
	if scope != t.scope {
		return tenancy.ErrScopeMismatch
	}
	return nil
}

func (t *scopedTX) Begin(ctx context.Context) (pgx.Tx, error) {
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	tx, err := t.tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &scopedTX{tx: tx, scope: t.scope, owner: t.owner, isolation: t.isolation, effects: tenancy.NewCommitEffects(t.effects)}, nil
}

func (t *scopedTX) Exec(ctx context.Context, q string, args ...any) (pgconn.CommandTag, error) {
	if err := t.check(ctx); err != nil {
		return pgconn.CommandTag{}, err
	}
	return t.tx.Exec(ctx, q, args...)
}

func (t *scopedTX) Query(ctx context.Context, q string, args ...any) (pgx.Rows, error) {
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	rows, err := t.tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return &scopedRows{rows: rows}, nil
}

func (t *scopedTX) QueryRow(ctx context.Context, q string, args ...any) pgx.Row {
	if err := t.check(ctx); err != nil {
		return failedRow{err: err}
	}
	return t.tx.QueryRow(ctx, q, args...)
}

func (t *scopedTX) Commit(ctx context.Context) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	if err := t.tx.Commit(ctx); err != nil {
		t.effects.Rollback()
		return err
	}
	t.effects.Commit()
	return nil
}

func (t *scopedTX) Rollback(ctx context.Context) error {
	err := t.tx.Rollback(ctx)
	t.effects.Rollback()
	return err
}

func (t *scopedTX) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	if err := t.check(ctx); err != nil {
		return failedBatch(b, err)
	}
	if b == nil {
		return failedBatch(b, fmt.Errorf("nil database batch"))
	}
	// Preserve pgx's private transaction metadata so SendBatch rejects Batch.BeginTx.
	guarded := *b
	guarded.QueuedQueries = make([]*pgx.QueuedQuery, 0, len(b.QueuedQueries))
	for _, item := range b.QueuedQueries {
		if item == nil {
			return failedBatch(b, fmt.Errorf("nil database batch item"))
		}
		queued := *item
		if fn := item.Fn; fn != nil {
			queued.Fn = func(results pgx.BatchResults) error { return fn(&scopedBatch{batch: results}) }
		}
		guarded.QueuedQueries = append(guarded.QueuedQueries, &queued)
	}
	return &scopedBatch{batch: t.tx.SendBatch(ctx, &guarded)}
}

// CopyFrom retains sqlc's streaming API. PG cannot COPY directly into an RLS table,
// so we fill a private temporary table and then INSERT (which applies the RLS policies)
func (t *scopedTX) CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, source pgx.CopyFromSource) (int64, error) {
	if err := t.check(ctx); err != nil {
		return 0, err
	}
	if source == nil {
		return 0, fmt.Errorf("COPY source is required")
	}

	tx, err := t.tx.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer rollback(ctx, tx)
	plan, err := t.verifiedBulkPlan(ctx, tx, table, columns)
	if err != nil {
		return 0, err
	}

	tmpTableName := "otpki_copy_" + strings.ReplaceAll(tenancy.NewID(), "-", "")
	if _, err = tx.Exec(ctx, plan.createStagingTable(tmpTableName), pgx.QueryExecModeExec); err != nil {
		return 0, fmt.Errorf("create COPY staging table: %w", err)
	}
	stageTableID := pgx.Identifier{"pg_temp", tmpTableName}
	n, err := tx.CopyFrom(ctx, stageTableID, plan.names, source)
	if err != nil {
		return 0, fmt.Errorf("COPY from input: %w", err)
	}
	tag, err := tx.Exec(ctx, plan.insertFromStagingTable(tmpTableName), pgx.QueryExecModeExec, t.scope.TenantID())
	if err != nil {
		return 0, fmt.Errorf("insert from staging table: %w", err)
	}
	if tag.RowsAffected() != n {
		return 0, fmt.Errorf("inserted %d rows, but COPY inserted %d rows", tag.RowsAffected(), n)
	}
	// this table will be dropped at end of TX anyways, but do some preemptive cleanup
	if _, err = tx.Exec(ctx, "drop table "+stageTableID.Sanitize(), pgx.QueryExecModeExec); err != nil {
		return 0, fmt.Errorf("drop staging table: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}

	return n, nil
}

func (t *scopedTX) GuardTransaction(tx pgx.Tx) sqlDB.DBTX { return t.owner.GuardTransaction(tx) }
func (t *scopedTX) CommitEffects() *tenancy.CommitEffects { return t.effects }

// ForContext is a helper that basically attempts to join an existing transaction
// if one exists, or just use the DBTX if one does not
func (c *Connection) ForContext(ctx context.Context) sqlDB.DBTX {
	if tx, ok := c.transaction(ctx); ok {
		return c.GuardTransaction(tx)
	}
	return c
}

// BeginWork is basically "get or create" transaction. If one exists, join it, otherwise create a new one
func (c *Connection) BeginWork(ctx context.Context) (workCtx context.Context, commit func() error, rb func(), err error) {
	if tx, ok := c.transaction(ctx); ok {
		t, ok := tx.(*scopedTX)
		if !ok || t.owner != c.root() {
			return ctx, nil, nil, fmt.Errorf("unscoped parent transaction")
		}
		if err := t.check(ctx); err != nil {
			return ctx, nil, nil, err
		}
		return sqlDB.ContextWithTx(ctx, t), func() error { return nil }, func() {}, nil
	}
	tx, err := c.Begin(ctx)
	if err != nil {
		return ctx, nil, nil, err
	}
	return sqlDB.ContextWithTx(ctx, tx), func() error { return tx.Commit(ctx) }, func() { rollback(ctx, tx) }, nil
}

func (t *scopedTX) LargeObjects() pgx.LargeObjects {
	// large objects bypass RLS, so do not support them
	panic("large objects are not supported by scoped transactions")
}

func (t *scopedTX) Prepare(_ context.Context, _, _ string) (*pgconn.StatementDescription, error) {
	panic("explicit prepared statements are not supported by scoped transactions; use parameterized queries")
}

func (t *scopedTX) Conn() *pgx.Conn {
	panic("raw pgx connections are not exposed by scoped transactions")
}

func (t *scopedTX) verifiedBulkPlan(ctx context.Context, tx pgx.Tx, table pgx.Identifier, columns []string) (bulkPlan, error) {
	tables, err := DiscoverTenantTables(ctx, tx, t.owner.schema)
	if err != nil {
		return bulkPlan{}, err
	}
	plan, err := planBulk(t.owner.schema, table, columns, tables)
	if err != nil {
		return bulkPlan{}, err
	}
	if _, err = tx.Exec(ctx, "LOCK TABLE "+plan.target+" IN ACCESS SHARE MODE", pgx.QueryExecModeExec); err != nil {
		return bulkPlan{}, fmt.Errorf("failed to lock table %s: %w", plan.target, err)
	}
	return plan, nil
}

func (t *scopedTX) copyTo(ctx context.Context, writer io.Writer, table pgx.Identifier, columns []string, format CopyFormat) (int64, error) {
	if err := t.check(ctx); err != nil {
		return 0, err
	}
	if writer == nil {
		return 0, fmt.Errorf("COPY writer is required")
	}
	plan, err := t.verifiedBulkPlan(ctx, t.tx, table, columns)
	if err != nil {
		return 0, err
	}
	query, err := plan.exportSQL(t.scope.TenantID(), format)
	if err != nil {
		return 0, err
	}
	tag, err := t.tx.Conn().PgConn().CopyTo(ctx, writer, query)
	if err != nil {
		return 0, fmt.Errorf("stream COPY export: %w", err)
	}
	return tag.RowsAffected(), nil
}
