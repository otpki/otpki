package lifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type closeFunc func(context.Context) error

func (f closeFunc) Close(ctx context.Context) error { return f(ctx) }

func TestCloseSubscriptionPreservesValuesAndReleasesBudget(t *testing.T) {
	type key struct{}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), key{}, "request"))
	cancel()
	var cleanupDone <-chan struct{}
	CloseSubscription(ctx, closeFunc(func(ctx context.Context) error {
		cleanupDone = ctx.Done()
		require.NoError(t, ctx.Err())
		require.Equal(t, "request", ctx.Value(key{}))
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.WithinDuration(t, time.Now().Add(5*time.Second), deadline, time.Second)
		return errors.New("best effort cleanup")
	}))
	require.NotNil(t, cleanupDone)
	select {
	case <-cleanupDone:
	default:
		t.Fatal("cleanup context was not canceled after subscription close")
	}
}
