package tasklog

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/otpki/otpki-pkg/log"
	tasklogv1 "github.com/otpki/otpki/gen/otpki/common/core/task_log/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/otpki/pkg/spfy/pulse"
)

// recordTimeout bounds detached log writes. task logging is observability,
// so it never shares the task's own deadline or failure path
const recordTimeout = 5 * time.Second

// RecordSubject is the pulse subject carrying task log events from instances
// without a database connection to the issuance side, which persists them.
// queued delivery means exactly one issuance replica writes each event
const RecordSubject = "tasklog.record.v1"

// RecordEvent is the wire form of one task log write. run records describe a
// handler invocation, other records describe an accepted enqueue
type RecordEvent struct {
	Run         bool       `json:"run"`
	ID          string     `json:"id"`
	TaskType    string     `json:"task_type"`
	Queue       string     `json:"queue"`
	State       int32      `json:"state"`
	Payload     string     `json:"payload,omitempty"`
	Result      string     `json:"result,omitempty"`
	LastErr     string     `json:"last_err,omitempty"`
	Retried     int32      `json:"retried"`
	MaxRetries  int32      `json:"max_retries"`
	NextRunAt   *time.Time `json:"next_run_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// Recorder transports task log events to the database where a connection
// exists, or over pulse to the issuance sink when it does not
type Recorder interface {
	Record(ctx context.Context, ev RecordEvent) error
}

// DBRecorder writes events straight into task_logs
type DBRecorder struct {
	q database.Querier
}

func NewDBRecorder(q database.Querier) *DBRecorder {
	return &DBRecorder{q: q}
}

func (r *DBRecorder) Record(ctx context.Context, ev RecordEvent) error {
	if !ev.Run {
		return r.q.UpsertTaskLogEnqueue(ctx, sqlDB.UpsertTaskLogEnqueueParams{
			ID:         ev.ID,
			TaskType:   ev.TaskType,
			Queue:      ev.Queue,
			State:      ev.State,
			Payload:    pgtype.Text{String: ev.Payload, Valid: ev.Payload != ""},
			MaxRetries: ev.MaxRetries,
			NextRunAt:  timestampOrNull(ev.NextRunAt),
		})
	}
	params := sqlDB.UpsertTaskLogRunParams{
		ID:         ev.ID,
		TaskType:   ev.TaskType,
		Queue:      ev.Queue,
		State:      ev.State,
		Payload:    pgtype.Text{String: ev.Payload, Valid: ev.Payload != ""},
		Result:     pgtype.Text{String: ev.Result, Valid: ev.Result != ""},
		Retried:    ev.Retried,
		MaxRetries: ev.MaxRetries,
	}
	params.CompletedAt = timestampOrNull(ev.CompletedAt)
	params.LastErr = pgtype.Text{String: ev.LastErr, Valid: ev.LastErr != ""}
	return r.q.UpsertTaskLogRun(ctx, params)
}

// BusRecorder forwards events over the shared pulse backend. the issuance
// sink subscribes and persists them to task_logs
type BusRecorder struct {
	bus pulse.Backend
}

func NewBusRecorder(bus pulse.Backend) *BusRecorder {
	return &BusRecorder{bus: bus}
}

func (r *BusRecorder) Record(ctx context.Context, ev RecordEvent) error {
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return r.bus.Publish(ctx, RecordSubject, pulse.Message{Data: raw}, pulse.PublishOptions{})
}

// NopRecorder drops events. it is used when neither a database nor a usable
// pulse backend is available, matching the old behavior of losing task
// history with the queue
type NopRecorder struct{}

func (NopRecorder) Record(context.Context, RecordEvent) error { return nil }

// NewRecordHandler decodes bus events into database writes. subscribe it on
// the instance type that owns the database
func NewRecordHandler(q database.Querier) pulse.Handler {
	rec := NewDBRecorder(q)
	return func(ctx context.Context, msg pulse.Message) error {
		var ev RecordEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return err
		}
		return rec.Record(ctx, ev)
	}
}

// EnqueueLogMiddleware records every accepted enqueue into task_logs. the
// recorder ships the event wherever the database lives, so the log outlives
// ephemeral queue backends and tasks produced by one type stay queryable from
// issuance. failures are swallowed since a task must never fail to enqueue
// because the log write did
func EnqueueLogMiddleware(rec Recorder, logger log.Logger) asynqwrap.EnqueueMiddleware {
	return func(next asynqwrap.EnqueueFunc) asynqwrap.EnqueueFunc {
		return func(ctx context.Context, task *asynq.Task, opts ...asynq.Option) (*asynq.TaskInfo, error) {
			info, err := next(ctx, task, opts...)
			if err != nil || info == nil {
				return info, err
			}
			logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
			defer cancel()
			state := tasklogv1.TaskState_TASK_STATE_PENDING
			if info.State == asynq.TaskStateScheduled {
				state = tasklogv1.TaskState_TASK_STATE_SCHEDULED
			}
			if err := rec.Record(logCtx, RecordEvent{
				ID:         info.ID,
				TaskType:   info.Type,
				Queue:      info.Queue,
				State:      int32(state),
				Payload:    string(task.Payload()),
				MaxRetries: taskLogRetryCount(info.MaxRetry),
				NextRunAt:  &info.NextProcessAt,
			}); err != nil {
				logger.Warn().Ctx(ctx).Err(err).Str("task_id", info.ID).Msg("recording task enqueue")
			}
			return info, err
		}
	}
}

// RunLogMiddleware records each handler run. it marks the row active, taps the
// result writer, and lands the terminal outcome once the handler settles.
// it must wrap outermost, after panic recovery, so recovered failures are
// still logged. the handler's error flows through untouched
func RunLogMiddleware(rec Recorder, logger log.Logger) asynq.MiddlewareFunc {
	return func(next asynq.Handler) asynq.Handler {
		return asynq.HandlerFunc(func(ctx context.Context, task *asynq.Task) error {
			info, ok := asynqwrap.TaskInfoFromContext(ctx)
			if !ok || info.ID == "" {
				return next.ProcessTask(ctx, task)
			}

			var result []byte
			ctx = asynqwrap.ObserveTaskResult(ctx, func(data []byte) { result = data })
			recordRunState(ctx, rec, logger, task, info, tasklogv1.TaskState_TASK_STATE_ACTIVE, "", "", taskLogRetryCount(info.Retried), nil)

			err := next.ProcessTask(ctx, task)

			state, retried := outcomeState(info, err)
			var lastErr string
			if err != nil {
				lastErr = err.Error()
			}
			var completedAt *time.Time
			if state == tasklogv1.TaskState_TASK_STATE_COMPLETED || state == tasklogv1.TaskState_TASK_STATE_ARCHIVED {
				completedAt = new(time.Now())
			}
			recordRunState(ctx, rec, logger, task, info, state, lastErr, string(result), retried, completedAt)
			return err
		})
	}
}

// taskLogRetryCount saturates only the log representation; it must not change
// queue retry policy or let an unrepresentable count fail task processing.
func taskLogRetryCount(count int) int32 {
	if count > math.MaxInt32 {
		return math.MaxInt32
	}
	if count < math.MinInt32 {
		return math.MinInt32
	}
	return int32(count)
}

// outcomeState mirrors the server's own transition. a clean run or a revoked
// task completes, SkipRetry or exhausted retries archive, anything else retries
func outcomeState(info *asynq.TaskInfo, err error) (tasklogv1.TaskState, int32) {
	if err == nil || errors.Is(err, asynq.RevokeTask) {
		return tasklogv1.TaskState_TASK_STATE_COMPLETED, taskLogRetryCount(info.Retried)
	}
	retried := info.Retried
	if retried < math.MaxInt {
		retried++
	}
	if errors.Is(err, asynq.SkipRetry) || info.Retried >= info.MaxRetry {
		return tasklogv1.TaskState_TASK_STATE_ARCHIVED, taskLogRetryCount(retried)
	}
	return tasklogv1.TaskState_TASK_STATE_RETRY, taskLogRetryCount(retried)
}

func recordRunState(ctx context.Context, rec Recorder, logger log.Logger, task *asynq.Task, info *asynq.TaskInfo, state tasklogv1.TaskState, lastErr string, result string, retried int32, completedAt *time.Time) {
	logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()

	if err := rec.Record(logCtx, RecordEvent{
		Run:         true,
		ID:          info.ID,
		TaskType:    task.Type(),
		Queue:       info.Queue,
		State:       int32(state),
		Payload:     string(task.Payload()),
		Result:      result,
		LastErr:     lastErr,
		Retried:     retried,
		MaxRetries:  taskLogRetryCount(info.MaxRetry),
		CompletedAt: completedAt,
	}); err != nil {
		logger.Warn().Ctx(ctx).Err(err).Str("task_id", info.ID).Msg("recording task run")
	}
}

func timestampOrNull(t *time.Time) pgtype.Timestamptz {
	if t == nil || t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return utils.PGXTimestamptz(t)
}

// TaskDeletionObserver closes the log entry so a removed task no longer counts as queued.
func TaskDeletionObserver(rec Recorder, logger log.Logger) func(context.Context, *asynq.TaskInfo) {
	return func(ctx context.Context, info *asynq.TaskInfo) {
		task := asynq.NewTask(info.Type, info.Payload)
		completed := time.Now()
		recordRunState(ctx, rec, logger, task, info, tasklogv1.TaskState_TASK_STATE_COMPLETED, "", "removed before execution", taskLogRetryCount(info.Retried), &completed)
	}
}
