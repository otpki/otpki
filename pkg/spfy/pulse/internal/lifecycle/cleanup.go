// Package lifecycle provides bounded cleanup for Pulse backends.
package lifecycle

import (
	"context"
	"time"
)

// CloseSubscription releases a subscription even when its request has ended.
func CloseSubscription(ctx context.Context, sub interface{ Close(context.Context) error }) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = sub.Close(cleanupCtx)
}
