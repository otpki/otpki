package asynqwrap

import (
	"testing"

	"github.com/hibiken/asynq"
)

type malformedTaskOption struct{ kind asynq.OptionType }

func (o malformedTaskOption) Type() asynq.OptionType { return o.kind }
func (malformedTaskOption) Value() any               { return struct{}{} }
func (malformedTaskOption) String() string           { return "malformed" }

func TestMemoryEnqueueRejectsMalformedOptions(t *testing.T) {
	for _, kind := range []asynq.OptionType{asynq.MaxRetryOpt, asynq.QueueOpt, asynq.TimeoutOpt, asynq.DeadlineOpt, asynq.UniqueOpt, asynq.ProcessAtOpt, asynq.ProcessInOpt, asynq.TaskIDOpt, asynq.RetentionOpt, asynq.GroupOpt} {
		opt := malformedTaskOption{kind: kind}
		client := &memoryClient{}
		if _, err := client.EnqueueContext(t.Context(), asynq.NewTask("job", nil), opt); err == nil {
			t.Fatalf("expected invalid option %v to be rejected", kind)
		}
	}
	client := &memoryClient{}
	if _, err := client.EnqueueContext(t.Context(), asynq.NewTask("job", nil), nil); err == nil {
		t.Fatal("expected nil option to be rejected")
	}
}
