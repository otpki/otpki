package local

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/stretchr/testify/require"
)

type queueStatsErrorDB struct {
	database.Querier
	err error
}

func (db queueStatsErrorDB) GetTaskLogQueueStats(context.Context, string) (sqlDB.GetTaskLogQueueStatsRow, error) {
	return sqlDB.GetTaskLogQueueStatsRow{}, db.err
}

func TestGetTaskQueueInfoErrors(t *testing.T) {
	for name, dbErr := range map[string]error{
		"direct no rows":  pgx.ErrNoRows,
		"wrapped no rows": fmt.Errorf("query failed: %w", pgx.ErrNoRows),
	} {
		t.Run(name, func(t *testing.T) {
			info, err := NewService(queueStatsErrorDB{err: dbErr}).GetTaskQueueInfo(t.Context(), "missing")
			require.Nil(t, info)
			require.Error(t, err)
			require.Equal(t, connect.CodeInvalidArgument, oopsie.ConnectCodeOf(err))
		})
	}
	t.Run("other database error", func(t *testing.T) {
		dbErr := errors.New("database unavailable")
		info, err := NewService(queueStatsErrorDB{err: dbErr}).GetTaskQueueInfo(t.Context(), "queue")
		require.Nil(t, info)
		require.ErrorIs(t, err, dbErr)
	})
}
