package database

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// neither rows nor batch results should expose the physical conn, so wrap them
type scopedRows struct {
	rows pgx.Rows
}

func (r *scopedRows) Close()                                       { r.rows.Close() }
func (r *scopedRows) Err() error                                   { return r.rows.Err() }
func (r *scopedRows) CommandTag() pgconn.CommandTag                { return r.rows.CommandTag() }
func (r *scopedRows) FieldDescriptions() []pgconn.FieldDescription { return r.rows.FieldDescriptions() }
func (r *scopedRows) Next() bool                                   { return r.rows.Next() }
func (r *scopedRows) Scan(v ...any) error                          { return r.rows.Scan(v...) }
func (r *scopedRows) Values() ([]any, error)                       { return r.rows.Values() }
func (r *scopedRows) RawValues() [][]byte                          { return r.rows.RawValues() }
func (r *scopedRows) Conn() *pgx.Conn                              { return nil }
func (r *scopedRows) TypeMap() *pgtype.Map                         { return r.rows.TypeMap() }

type scopedBatch struct{ batch pgx.BatchResults }

func (b *scopedBatch) Exec() (pgconn.CommandTag, error) { return b.batch.Exec() }
func (b *scopedBatch) Query() (pgx.Rows, error) {
	rows, err := b.batch.Query()
	// pgx callbacks receive a closed Rows with Err set even on failure.
	// Preserve that contract instead of returning nil and causing a panic.
	if rows == nil {
		return &failedRows{err: err}, err
	}
	return &scopedRows{rows: rows}, err
}
func (b *scopedBatch) QueryRow() pgx.Row { return b.batch.QueryRow() }
func (b *scopedBatch) Close() error      { return b.batch.Close() }

// Scoped batches run inside a transaction; pgx returns only nil or a closed Tx.
func (b *scopedBatch) Tx() pgx.Tx { return b.batch.Tx() }

type failedRows struct{ err error }

func (r *failedRows) Close()                                       {}
func (r *failedRows) Err() error                                   { return r.err }
func (r *failedRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *failedRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *failedRows) Next() bool                                   { return false }
func (r *failedRows) Scan(...any) error                            { return r.err }
func (r *failedRows) Values() ([]any, error)                       { return nil, r.err }
func (r *failedRows) RawValues() [][]byte                          { return nil }
func (r *failedRows) Conn() *pgx.Conn                              { return nil }
func (r *failedRows) TypeMap() *pgtype.Map                         { return nil }

type failedRow struct{ err error }

func (r failedRow) Scan(...any) error { return r.err }

type failedDB struct{ err error }

func (d failedDB) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, d.err
}
func (d failedDB) Query(context.Context, string, ...any) (pgx.Rows, error) { return nil, d.err }
func (d failedDB) QueryRow(context.Context, string, ...any) pgx.Row        { return failedRow(d) }

func (d failedDB) CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error) {
	return 0, d.err
}

func failedBatch(b *pgx.Batch, err error) pgx.BatchResults {
	if b == nil {
		b = &pgx.Batch{}
	}
	return pgx.FailedBatchResults(b, err)
}

type transactionRows struct {
	rows   pgx.Rows
	tx     pgx.Tx
	ctx    context.Context //nolint:containedctx // pgx.Rows.Close has no context parameter; commit and rollback belong to the original query context.
	closed bool
	err    error
}

func (r *transactionRows) Close() {
	if r.closed {
		return
	}
	r.closed = true
	r.rows.Close()
	r.err = errors.Join(r.err, r.rows.Err())
	if r.err != nil {
		rollback(r.ctx, r.tx)
		return
	}
	r.err = r.tx.Commit(r.ctx)
	if r.err != nil {
		rollback(r.ctx, r.tx)
	}
}

func (r *transactionRows) Next() bool {
	if r.closed {
		return false
	}
	ok := r.rows.Next()
	if !ok {
		r.Close()
	}
	return ok
}
func (r *transactionRows) Err() error { return errors.Join(r.err, r.rows.Err()) }
func (r *transactionRows) Scan(dest ...any) error {
	err := r.rows.Scan(dest...)
	r.err = errors.Join(r.err, err)
	return err
}

func (r *transactionRows) Values() ([]any, error) {
	v, err := r.rows.Values()
	r.err = errors.Join(r.err, err)
	return v, err
}
func (r *transactionRows) Conn() *pgx.Conn               { return nil }
func (r *transactionRows) CommandTag() pgconn.CommandTag { return r.rows.CommandTag() }
func (r *transactionRows) FieldDescriptions() []pgconn.FieldDescription {
	return r.rows.FieldDescriptions()
}
func (r *transactionRows) RawValues() [][]byte  { return r.rows.RawValues() }
func (r *transactionRows) TypeMap() *pgtype.Map { return r.rows.TypeMap() }

type transactionRow struct {
	rows pgx.Rows
	err  error
}

func (r *transactionRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	defer r.rows.Close()
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := r.rows.Scan(dest...); err != nil {
		return err
	}
	r.rows.Close()
	return r.rows.Err()
}
