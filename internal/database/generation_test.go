package database_test

import (
	"context"
	"math"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/test/tools"
	"github.com/stretchr/testify/require"
)

func TestNextCertificateAuthorityGenerationsUseBigint(t *testing.T) {
	pool := tools.StartTestDB(t, &tools.DBConfig{})
	t.Cleanup(pool.Close)
	for _, query := range []struct {
		name string
		next func(*sqlDB.Queries, context.Context, uuid.UUID) (int64, error)
	}{
		{"certificate", (*sqlDB.Queries).SelectNextCertificateAuthorityGeneration},
		{"link", (*sqlDB.Queries).SelectNextCertificateAuthorityLinkGeneration},
	} {
		for _, tc := range []struct {
			name     string
			seed     int64
			want     int64
			overflow bool
		}{
			{name: "empty", want: 1},
			{name: "above int32", seed: math.MaxInt32, want: math.MaxInt32 + 1},
			{name: "large bigint", seed: 1 << 40, want: 1<<40 + 1},
			{name: "last bigint", seed: math.MaxInt64 - 1, want: math.MaxInt64},
			{name: "bigint overflow", seed: math.MaxInt64, overflow: true},
		} {
			t.Run(query.name+"/"+tc.name, func(t *testing.T) {
				ctx := t.Context()
				tx, err := pool.Begin(ctx)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback(ctx) }()
				// Temporary tables isolate the exact generated queries and pgx
				// scanning from application migrations and unrelated fixtures.
				_, err = tx.Exec(ctx, `
CREATE TEMP TABLE certificate_authority_certificates (certificate_authority_id uuid, generation bigint);
CREATE TEMP TABLE certificate_authority_link_certificates (certificate_authority_id uuid, generation bigint);`)
				require.NoError(t, err)
				id := uuid.New()
				if tc.seed != 0 {
					_, err = tx.Exec(ctx, "INSERT INTO certificate_authority_certificates VALUES ($1, $2)", id, tc.seed)
					require.NoError(t, err)
					_, err = tx.Exec(ctx, "INSERT INTO certificate_authority_link_certificates VALUES ($1, $2)", id, tc.seed)
					require.NoError(t, err)
				}
				next, err := query.next(sqlDB.New(tx), ctx, id)
				if tc.overflow {
					var pgErr *pgconn.PgError
					require.ErrorAs(t, err, &pgErr)
					require.Equal(t, "22003", pgErr.Code, "PostgreSQL must reject bigint overflow")
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.want, next)
			})
		}
	}
}
