package tasklog

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"github.com/otpki/otpki-pkg/log"
	tasklogv1 "github.com/otpki/otpki/gen/otpki/common/core/task_log/v1"

	sqlDB "github.com/otpki/otpki/internal/database/db"
	mock_database "github.com/otpki/otpki/internal/database/mocks"
	"github.com/otpki/otpki/pkg/spfy/pulse"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// the bus and database paths share one event shape - a drift between what a
// remote recorder publishes and what the sink decodes silently drops task logs
func TestRecordHandler_RoundTripsToDatabase(t *testing.T) {
	ctrl := gomock.NewController(t)
	q := mock_database.NewMockQuerier(ctrl)

	nextRun := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	ev := RecordEvent{
		ID:         "task-1",
		TaskType:   "msae_ad_ct_inquire",
		Queue:      "issuance-tasks",
		State:      3,
		Payload:    `{"name":"x"}`,
		MaxRetries: 5,
		NextRunAt:  &nextRun,
	}
	raw, err := json.Marshal(ev)
	require.NoError(t, err)

	q.EXPECT().UpsertTaskLogEnqueue(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, p sqlDB.UpsertTaskLogEnqueueParams) error {
			require.Equal(t, "task-1", p.ID)
			require.Equal(t, "msae_ad_ct_inquire", p.TaskType)
			require.Equal(t, "issuance-tasks", p.Queue)
			require.Equal(t, int32(3), p.State)
			require.Equal(t, `{"name":"x"}`, p.Payload.String)
			require.Equal(t, int32(5), p.MaxRetries)
			require.True(t, p.NextRunAt.Valid)
			require.Equal(t, nextRun, p.NextRunAt.Time.UTC().Truncate(time.Microsecond))
			return nil
		},
	)

	require.NoError(t, NewRecordHandler(q)(context.Background(), pulse.Message{Data: raw}))
}

func TestRecordHandler_RunEvent(t *testing.T) {
	ctrl := gomock.NewController(t)
	q := mock_database.NewMockQuerier(ctrl)

	completed := time.Now().UTC().Truncate(time.Microsecond)
	ev := RecordEvent{
		Run:         true,
		ID:          "task-2",
		TaskType:    "msae_ad_ct_inquire",
		Queue:       "issuance-tasks",
		State:       6,
		Result:      "done",
		LastErr:     "boom",
		Retried:     2,
		MaxRetries:  5,
		CompletedAt: &completed,
	}
	raw, err := json.Marshal(ev)
	require.NoError(t, err)

	q.EXPECT().UpsertTaskLogRun(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, p sqlDB.UpsertTaskLogRunParams) error {
			require.Equal(t, "task-2", p.ID)
			require.Equal(t, int32(6), p.State)
			require.Equal(t, "done", p.Result.String)
			require.Equal(t, "boom", p.LastErr.String)
			require.Equal(t, int32(2), p.Retried)
			require.True(t, p.CompletedAt.Valid)
			require.Equal(t, completed, p.CompletedAt.Time.UTC().Truncate(time.Microsecond))
			return nil
		},
	)

	require.NoError(t, NewRecordHandler(q)(context.Background(), pulse.Message{Data: raw}))
}

type captureRecorder struct{ events []RecordEvent }

func (r *captureRecorder) Record(_ context.Context, event RecordEvent) error {
	r.events = append(r.events, event)
	return nil
}

func TestDeletedTaskNoLongerCountsAsWaiting(t *testing.T) {
	recorder := &captureRecorder{}
	observe := TaskDeletionObserver(recorder, log.GetDefaultLogger(io.Discard, nil))
	observe(t.Context(), &asynq.TaskInfo{ID: "removed", Type: "maintenance", Queue: "issuance"})
	require.Len(t, recorder.events, 1)
	event := recorder.events[0]
	require.Equal(t, "removed", event.ID)
	require.EqualValues(t, tasklogv1.TaskState_TASK_STATE_COMPLETED, event.State)
	require.Equal(t, "removed before execution", event.Result)
	require.NotNil(t, event.CompletedAt)
	require.Nil(t, event.NextRunAt)
}
