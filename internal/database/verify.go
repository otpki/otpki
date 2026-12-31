package database

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/tenancy"
)

func VerifyRuntime(ctx context.Context, pool *pgxpool.Pool, policy tenancy.Policy, schema string) error {
	if schema == "" {
		schema = "otpki"
	}

	if !validIdentifier(schema) {
		return fmt.Errorf("invalid schema name: %q", schema)
	}

	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer rollback(ctx, tx)
	if err := VerifyRuntimeTransaction(ctx, tx, policy, schema); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// VerifyRuntimeTransaction runs the same checks as VerifyRuntime inside a
// caller-owned transaction. It does not commit or roll back that transaction.
func VerifyRuntimeTransaction(ctx context.Context, tx pgx.Tx, policy tenancy.Policy, schema string) error {
	_ = policy // Only Enterprise has regional runtime policies.
	if schema == "" {
		schema = "otpki"
	}
	if !validIdentifier(schema) {
		return fmt.Errorf("invalid schema name: %q", schema)
	}
	queries := sqlDB.New(tx)
	if err := queries.SetRuntimeSearchPath(ctx, scopedSearchPath(schema)); err != nil {
		return err
	}

	marker, err := queries.ReadRuntimeMarker(ctx)
	if err != nil {
		return fmt.Errorf("database migration is required: %w", err)
	}

	expected := "standalone"
	if marker.Mode != expected {
		return fmt.Errorf("database runtime mode does not match application configuration")
	}

	if marker.SchemaVersion != 1 {
		return fmt.Errorf("database schema version does not match application configuration")
	}

	return nil
}
