package asynqwrap

import (
	"context"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"github.com/stretchr/testify/require"
)

func TestSpfyTaskContextRetainsIndependentTaskLifetime(t *testing.T) {
	type key struct{}
	now := time.Now()
	s := &spfyServer{broker: &spfyBroker{cfg: Config{Spfy: SpfyConfig{Now: func() time.Time { return now }}}}}
	worker, stop := context.WithCancel(context.WithValue(t.Context(), key{}, "worker"))
	stop()
	rec := &taskRecord{info: &asynq.TaskInfo{Timeout: time.Minute}}
	ctx, cancel := s.taskContext(worker, rec)
	require.NoError(t, ctx.Err(), "stopping polling must not cancel an active task")
	require.Equal(t, "worker", ctx.Value(key{}))
	deadline, ok := ctx.Deadline()
	require.True(t, ok)
	require.Equal(t, now.Add(time.Minute), deadline)
	cancel()
	require.ErrorIs(t, ctx.Err(), context.Canceled)

	base, baseCancel := context.WithCancel(context.WithValue(t.Context(), key{}, "configured base"))
	defer baseCancel()
	s.cfg.BaseContext = func() context.Context { return base }
	ctx, cancel = s.taskContext(worker, rec)
	defer cancel()
	require.NoError(t, ctx.Err())
	require.Equal(t, "configured base", ctx.Value(key{}))
	baseCancel()
	require.ErrorIs(t, ctx.Err(), context.Canceled, "configured base cancellation must still apply")
}
