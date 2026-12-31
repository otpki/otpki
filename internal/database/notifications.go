package database

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	sqlDB "github.com/otpki/otpki/internal/database/db"
)

// Listen subscribes to notifications without exposing the underlying session.
// Tenant validation uses the same scoped connection as ordinary queries.
func (c *Connection) Listen(ctx context.Context, channel string) (<-chan string, error) {
	if _, err := sqlDB.New(c).VerifyQueryScope(ctx); err != nil {
		return nil, err
	}
	conn, err := c.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	quoted := pgx.Identifier{channel}.Sanitize()
	if _, err := conn.Exec(ctx, `LISTEN `+quoted); err != nil {
		conn.Release()
		return nil, err
	}
	out := make(chan string)
	go func() {
		defer close(out)
		defer conn.Release()
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = conn.Exec(cleanup, `UNLISTEN `+quoted)
		}()
		for {
			notification, err := conn.Conn().WaitForNotification(ctx)
			if err != nil {
				return
			}
			select {
			case out <- notification.Payload:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}
