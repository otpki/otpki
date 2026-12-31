package database

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	sqlDB "github.com/otpki/otpki/internal/database/db"
)

func (c *Connection) Serializable(ctx context.Context, work func(context.Context) error) error {
	if parent, ok := c.transaction(ctx); ok {
		tx, err := c.checkedTransaction(ctx, parent)
		if err != nil {
			return err
		}
		if tx.isolation != pgx.Serializable {
			return fmt.Errorf("serializable transaction required for this unit of work")
		}
		return work(sqlDB.ContextWithTx(ctx, tx))
	}
	return retrySerializable(ctx, func() error {
		tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			return err
		}
		defer rollback(ctx, tx)
		if err = work(sqlDB.ContextWithTx(ctx, tx)); err != nil {
			return err
		}
		return tx.Commit(ctx)
	})
}

func (c *Connection) RequireSnapshot(ctx context.Context) error {
	parent, ok := c.transaction(ctx)
	if !ok {
		return fmt.Errorf("snapshot transaction required for this operation")
	}
	tx, err := c.checkedTransaction(ctx, parent)
	if err != nil {
		return err
	}
	if tx.isolation != pgx.RepeatableRead && tx.isolation != pgx.Serializable {
		return fmt.Errorf("snapshot transaction required: use repeatable read or serializable")
	}
	return nil
}
