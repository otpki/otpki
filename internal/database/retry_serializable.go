package database

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

func retrySerializable(ctx context.Context, work func() error) error {
	const attempts = 8
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := work()
		var sqlError interface{ SQLState() string }
		if attempt == attempts-1 || !errors.As(err, &sqlError) || (sqlError.SQLState() != "40001" && sqlError.SQLState() != "40P01") {
			return err
		}
		delay := time.Millisecond + time.Duration(rand.Int64N(int64(time.Millisecond<<attempt))) //nolint:gosec
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
