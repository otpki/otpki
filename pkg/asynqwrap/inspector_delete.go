package asynqwrap

import (
	"context"

	"github.com/hibiken/asynq"
)

// ObserveTaskDeletion keeps task history in sync when waiting copies are removed.
func ObserveTaskDeletion(inspector Inspector, observe func(context.Context, *asynq.TaskInfo)) Inspector {
	return &deletionInspector{Inspector: inspector, observe: observe, ctx: context.Background()}
}

type deletionInspector struct {
	Inspector
	observe func(context.Context, *asynq.TaskInfo)
	ctx     context.Context //nolint:containedctx // The Asynq Inspector API has no context parameters; InspectorFor binds a fresh copy to the caller's installation.
}

func (i *deletionInspector) recurringStateStore() recurringStateStore {
	if accessor, ok := i.Inspector.(recurringStateAccessor); ok {
		return accessor.recurringStateStore()
	}
	return nil
}

func (i *deletionInspector) DeleteTask(queue, id string) error {
	info, err := i.GetTaskInfo(queue, id)
	if err != nil {
		return err
	}
	if err = i.Inspector.DeleteTask(queue, id); err != nil {
		return err
	}
	if info.State == asynq.TaskStatePending || info.State == asynq.TaskStateScheduled || info.State == asynq.TaskStateRetry {
		i.observe(i.ctx, info)
	}
	return nil
}
