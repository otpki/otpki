package asynqwrap

import (
	"context"

	"github.com/hibiken/asynq"
)

type taskInfoKey struct{}

// withTaskInfo installs the task's dispatch-time TaskInfo on the handler
// context. spfy and memory servers populate it around ProcessTask. the
// native redis server relies on asynq's own context values instead
func withTaskInfo(ctx context.Context, info *asynq.TaskInfo) context.Context {
	if info == nil {
		return ctx
	}
	return context.WithValue(ctx, taskInfoKey{}, info)
}

// TaskInfoFromContext returns the dispatch-time TaskInfo (id, queue, retried,
// max retries, deadline, ...) for the running handler. Under the redis backend
// it falls back to asynq's context values, so retry counters are only present
// for spfy/memory servers
func TaskInfoFromContext(ctx context.Context) (*asynq.TaskInfo, bool) {
	if info, ok := ctx.Value(taskInfoKey{}).(*asynq.TaskInfo); ok && info != nil {
		return info, true
	}
	id, okID := asynq.GetTaskID(ctx)
	queue, okQueue := asynq.GetQueueName(ctx)
	if !okID && !okQueue {
		return nil, false
	}
	return &asynq.TaskInfo{ID: id, Queue: queue}, true
}

// tapResultBackend observes result bytes on their way to the real backend so
// consumers like the task log can record what a task produced
type tapResultBackend struct {
	inner   taskResultBackend
	observe func([]byte)
}

func (t *tapResultBackend) WriteTaskResult(ctx context.Context, data []byte) (int, error) {
	n, err := t.inner.WriteTaskResult(ctx, data)
	if err == nil && t.observe != nil {
		t.observe(data)
	}
	return n, err
}

// ObserveTaskResult wraps the handler context's result writer so observe sees
// each WriteTaskResult payload. it only taps the asynqwrap context binding
// (spfy/memory servers); under the redis server writes go through asynq's
// internal ResultWriter and pass through untapped
func ObserveTaskResult(ctx context.Context, observe func([]byte)) context.Context {
	if observe == nil {
		return ctx
	}
	if binding, ok := ctx.Value(taskResultWriterKey{}).(taskResultBinding); ok {
		binding.backend = &tapResultBackend{inner: binding.backend, observe: observe}
		return context.WithValue(ctx, taskResultWriterKey{}, binding)
	}
	return ctx
}
