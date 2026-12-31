package database

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/tenancy"
)

var (
	_ pgx.Tx           = (*scopedTX)(nil)
	_ pgx.Rows         = (*scopedRows)(nil)
	_ pgx.Rows         = (*transactionRows)(nil)
	_ pgx.BatchResults = (*scopedBatch)(nil)
)

// Connection is a wrapper for a pgxpool.Pool that ensures
// tenant identity is used for all queries
type Connection struct {
	pool   *pgxpool.Pool
	policy tenancy.Policy
	schema string

	// this whole connection can be scoped
	// to a TX (WithTx)
	boundTX      pgx.Tx
	boundTXValid bool

	origin *Connection // connections can be nested, TXs nest them
}

func NewConnection(pool *pgxpool.Pool, policy tenancy.Policy, schema string) *Connection {
	if schema == "" {
		schema = "otpki"
	}

	return &Connection{
		pool:   pool,
		policy: policy,
		schema: schema,
	}
}

func (c *Connection) Begin(ctx context.Context) (pgx.Tx, error) {
	return c.BeginTx(ctx, pgx.TxOptions{})
}

func (c *Connection) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	// get the current transaction either from context or from the connection
	if parent, ok := c.transaction(ctx); ok {
		t, err := c.checkedTransaction(ctx, parent)
		if err != nil {
			return nil, err
		}
		if opts != (pgx.TxOptions{}) {
			return nil, fmt.Errorf("transaction options cannot be changed inside of a unit of work")
		}
		return t.Begin(ctx)
	}
	// we couldn't get a transaction, so create one
	scope, err := c.policy.Resolve(ctx)
	if err != nil {
		return nil, err
	}
	tx, err := c.pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	query, err := planScopeBinding(c.schema)
	if err != nil {
		rollback(ctx, tx)
		return nil, err
	}
	mode := "standalone"
	var searchPath, rowSecurity, tenant string
	args := []any{pgx.QueryExecModeExec, scopedSearchPath(c.schema), scope.TenantID(), scope.InstallationID(), mode}
	err = tx.QueryRow(ctx, query, args...).Scan(&searchPath, &rowSecurity, &tenant)
	if err != nil {
		rollback(ctx, tx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, tenancy.ErrScopeMismatch
		}
		return nil, fmt.Errorf("bind tenant transaction: %w", err)
	}
	return &scopedTX{tx: tx, scope: scope, owner: c.root(), isolation: opts.IsoLevel, effects: tenancy.NewCommitEffects(nil)}, nil
}

func (c *Connection) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	if parent, ok := c.transaction(ctx); ok {
		t, err := c.checkedTransaction(ctx, parent)
		if err != nil {
			return pgconn.CommandTag{}, err
		}
		return t.Exec(ctx, query, args...)
	}
	tx, err := c.Begin(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer rollback(ctx, tx)
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return tag, tx.Commit(ctx)
}

func (c *Connection) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	if parent, ok := c.transaction(ctx); ok {
		t, err := c.checkedTransaction(ctx, parent)
		if err != nil {
			return nil, err
		}
		return t.Query(ctx, query, args...)
	}
	tx, err := c.Begin(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		rollback(ctx, tx)
		return nil, err
	}
	return &transactionRows{rows: rows, tx: tx, ctx: ctx}, nil
}

func (c *Connection) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	rows, err := c.Query(ctx, query, args...)
	return &transactionRow{rows: rows, err: err}
}

func (c *Connection) CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, source pgx.CopyFromSource) (int64, error) {
	if parent, ok := c.transaction(ctx); ok {
		t, err := c.checkedTransaction(ctx, parent)
		if err != nil {
			return 0, err
		}
		return t.CopyFrom(ctx, table, columns, source)
	}
	tx, err := c.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer rollback(ctx, tx)
	n, err := tx.CopyFrom(ctx, table, columns, source)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *Connection) CopyTo(ctx context.Context, writer io.Writer, table pgx.Identifier, columns []string, format CopyFormat) (int64, error) {
	if parent, ok := c.transaction(ctx); ok {
		t, err := c.checkedTransaction(ctx, parent)
		if err != nil {
			return 0, err
		}
		return t.copyTo(ctx, writer, table, columns, format)
	}
	tx, err := c.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, err
	}
	defer rollback(ctx, tx)
	scoped, err := c.checkedTransaction(ctx, tx)
	if err != nil {
		return 0, err
	}
	n, err := scoped.copyTo(ctx, writer, table, columns, format)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *Connection) GuardTransaction(tx pgx.Tx) sqlDB.DBTX {
	scoped, ok := tx.(*scopedTX)
	if !ok || scoped.owner != c.root() {
		return failedDB{err: fmt.Errorf("transaction was not created by the scoped database connection")}
	}
	return scoped
}

func (c *Connection) Close() {
	c.pool.Close()
}

func (c *Connection) checkedTransaction(ctx context.Context, tx pgx.Tx) (*scopedTX, error) {
	t, ok := tx.(*scopedTX)
	if !ok || t.owner != c.root() {
		return nil, fmt.Errorf("unscoped or foreign database transaction")
	}
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	return t, nil
}

func (c *Connection) transaction(ctx context.Context) (pgx.Tx, bool) {
	// try to get a TX from the context
	if tx, ok := sqlDB.TxFromContext(ctx); ok {
		return tx, true
	}

	// if this current connection is bound to a TX, return it
	return c.boundTX, c.boundTXValid
}

func (c *Connection) root() *Connection {
	if c.origin != nil {
		return c.origin
	}
	// if we don't have a parent, we are the root
	return c
}

func (c *Connection) withTX(tx pgx.Tx) *Connection {
	v := *c
	v.origin, v.boundTX, v.boundTXValid = c.origin, tx, true
	return &v
}

func rollback(ctx context.Context, tx pgx.Tx) {
	// we intentionally ignore the parent context's cancellation
	// since a rollback may occur after a timeout, we need to ensure it still happens
	cleanupCtx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		5*time.Second,
	)
	defer cancel()

	// ignore the error on rollback, we are probably already in an error state
	_ = tx.Rollback(cleanupCtx)
}

func planScopeBinding(schema string) (string, error) {
	if !validIdentifier(schema) {
		return "", errors.New("invalid application schema")
	}
	prefix := quoteIdentifier(schema) + "."
	return `select
    pg_catalog.set_config('search_path', $1, true),
    pg_catalog.set_config('row_security', 'on', true),
    pg_catalog.set_config('otpki.tenant_id', i.tenant_id::text, true)
from ` + prefix + `otpki_installations AS i
JOIN ` + prefix + `otpki_runtime AS r ON r.id = 1
WHERE i.tenant_id = $2::uuid AND i.id = $3::uuid
  AND r.mode = $4 AND r.schema_version = 1`, nil
}
