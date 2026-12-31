package tasklog

import (
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/hibiken/asynq"
	tasklogv1 "github.com/otpki/otpki/gen/otpki/common/core/task_log/v1"
	"github.com/stretchr/testify/require"
)

func TestTaskLogRetryCountBounds(t *testing.T) {
	for _, tc := range []struct {
		count int
		want  int32
	}{
		{math.MinInt, math.MinInt32},
		{math.MinInt32, math.MinInt32},
		{-1, -1},
		{0, 0},
		{25, 25},
		{math.MaxInt32, math.MaxInt32},
		{math.MaxInt, math.MaxInt32},
	} {
		t.Run(fmt.Sprint(tc.count), func(t *testing.T) {
			require.Equal(t, tc.want, taskLogRetryCount(tc.count))
		})
	}
}

func TestOutcomeStateRetryCountBounds(t *testing.T) {
	failure := errors.New("task failed")
	for _, tc := range []struct {
		name    string
		retried int
		max     int
		err     error
		state   tasklogv1.TaskState
		count   int32
	}{
		{"success", 2, 5, nil, tasklogv1.TaskState_TASK_STATE_COMPLETED, 2},
		{"retry", 2, 5, failure, tasklogv1.TaskState_TASK_STATE_RETRY, 3},
		{"last retry", 4, 5, failure, tasklogv1.TaskState_TASK_STATE_RETRY, 5},
		{"exhausted", 5, 5, failure, tasklogv1.TaskState_TASK_STATE_ARCHIVED, 6},
		{"skip", 2, 5, fmt.Errorf("wrapped: %w", asynq.SkipRetry), tasklogv1.TaskState_TASK_STATE_ARCHIVED, 3},
		{"revoked", math.MaxInt, math.MaxInt, fmt.Errorf("wrapped: %w", asynq.RevokeTask), tasklogv1.TaskState_TASK_STATE_COMPLETED, math.MaxInt32},
		{"large success", math.MaxInt, math.MaxInt, nil, tasklogv1.TaskState_TASK_STATE_COMPLETED, math.MaxInt32},
		{"large retry", math.MaxInt - 1, math.MaxInt, failure, tasklogv1.TaskState_TASK_STATE_RETRY, math.MaxInt32},
		{"native overflow", math.MaxInt, math.MaxInt, failure, tasklogv1.TaskState_TASK_STATE_ARCHIVED, math.MaxInt32},
		{"signed boundary", math.MaxInt32, math.MaxInt32, failure, tasklogv1.TaskState_TASK_STATE_ARCHIVED, math.MaxInt32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := &asynq.TaskInfo{Retried: tc.retried, MaxRetry: tc.max}
			state, count := outcomeState(info, tc.err)
			require.Equal(t, tc.state, state)
			require.Equal(t, tc.count, count)
			require.Equal(t, tc.retried, info.Retried)
			require.Equal(t, tc.max, info.MaxRetry)
		})
	}
}
