package tasks

import (
	"context"

	"github.com/hibiken/asynq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func HandleProtoTask[T proto.Message](ctx context.Context, taskMsg *asynq.Task, run func(context.Context, T) error) error {
	var payload T
	payload, ok := payload.ProtoReflect().New().Interface().(T)
	if !ok {
		return ErrTaskInvalidData.New(ctx, "unexpected protobuf task payload type")
	}
	if err := protojson.Unmarshal(taskMsg.Payload(), payload); err != nil {
		return ErrTaskInvalidData.Wrapf(ctx, err, "unmarshaling %s task payload", taskMsg.Type())
	}
	return run(ctx, payload)
}
