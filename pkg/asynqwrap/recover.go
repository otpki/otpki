package asynqwrap

import (
	"context"
	"runtime/debug"
	"time"

	"github.com/hibiken/asynq"
	"github.com/samber/oops"
)

// panicBackoff throttles task-runner loops after a recovered panic so a
// persistently panicking code path cannot spin in a hot error loop
const panicBackoff = time.Second

// panicError converts a recovered panic value into an error carrying the stack
// trace so it can be logged or reported like any other task failure.
func panicError(r any) error {
	return oops.Errorf("panic recovered: %v\n%s", r, debug.Stack())
}

// guard runs fn and recovers any panic, logging it through logger. task-runner
// code paths use it so a task-level panic can never crash the host process.
func guard(logger *leveledLogger, scope string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			logger.Errorf("%s: %v", scope, panicError(r))
		}
	}()
	fn()
}

// RecoverTaskMiddleware returns handler middleware that recovers a panic raised
// while processing a task and converts it into an error. the panic is logged
// with its stack trace and then reported through the normal task-failure path
// (error handler, retry/archive) instead of crashing the worker process.
func RecoverTaskMiddleware(logger asynq.Logger) asynq.MiddlewareFunc {
	l := newLeveledLogger(logger, asynq.ErrorLevel)
	return func(next asynq.Handler) asynq.Handler {
		return asynq.HandlerFunc(func(ctx context.Context, task *asynq.Task) (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = panicError(r)
					l.Errorf("task %q panicked: %v", taskTypeName(task), err)
				}
			}()
			return next.ProcessTask(ctx, task)
		})
	}
}

func taskTypeName(task *asynq.Task) string {
	if task == nil {
		return "<nil>"
	}
	return task.Type()
}

// recoverSchedulerCallbacks wraps the user-supplied scheduler callbacks in
// panic recovery. the upstream asynq scheduler runs its cron jobs without a
// recover wrapper, so a panicking callback would otherwise crash the process.
func recoverSchedulerCallbacks(opts *asynq.SchedulerOpts) *asynq.SchedulerOpts {
	if opts == nil {
		return nil
	}
	copied := *opts
	logger := newLeveledLogger(copied.Logger, copied.LogLevel)
	if fn := copied.PreEnqueueFunc; fn != nil {
		copied.PreEnqueueFunc = func(task *asynq.Task, opts []asynq.Option) {
			guard(logger, "scheduler pre-enqueue", func() { fn(task, opts) })
		}
	}
	if fn := copied.PostEnqueueFunc; fn != nil {
		copied.PostEnqueueFunc = func(info *asynq.TaskInfo, err error) {
			guard(logger, "scheduler post-enqueue", func() { fn(info, err) })
		}
	}
	return &copied
}
