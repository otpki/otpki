package asynqwrap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/samber/oops"
)

const (
	defaultRecurringTaskQueue  = "default"
	recurringTaskKeyHeader     = "asynqwrap-recurring-key"
	recurringTaskQueueHeader   = "asynqwrap-recurring-queue"
	recurringTaskDelayHeader   = "asynqwrap-recurring-delay"
	recurringTaskVersionHeader = "asynqwrap-recurring-version"
)

// RecurringTaskSpec describes the desired schedule for a self-rescheduling task.
//
// Key should uniquely identify the logical recurring task across your application.
type RecurringTaskSpec[K comparable] struct {
	Key      K
	Task     *asynq.Task
	Interval time.Duration
	Queue    string
	// StartAfterInterval delays the first run instead of running at registration
	StartAfterInterval bool
}

// DeleteRecurringTask removes pending, scheduled, and retry tasks for the given key.
//
// Active tasks are not deleted, but tasks already in progress will not re-enqueue
// themselves if they were superseded or deleted while running.
func DeleteRecurringTask[K comparable](ctx context.Context, inspector Inspector, key K) (int, error) {
	inspector = InspectorFor(ctx, inspector)
	store, err := recurringStateStoreFromInspector(inspector)
	if err != nil {
		return 0, err
	}

	encodedKey, err := encodeRecurringTaskKey(key)
	if err != nil {
		return 0, err
	}
	if err := store.Delete(ctx, encodedKey); err != nil {
		return 0, err
	}

	queued, err := queuedRecurringTasks(inspector, key)
	if err != nil {
		return 0, err
	}
	return deleteRecurringTasks(inspector, queued)
}

// UpsertRecurringTask deletes existing queued copies of the recurring task
// when the desired schedule changed.
//
// The initial insert runs immediately unless StartAfterInterval is set. An
// upsert that finds a live copy with the same schedule leaves it in place, so
// restarts and extra replicas don't reset the timer or enqueue duplicates.
// A changed spec uses the last successful run plus the new interval. After
// a successful run, the middleware schedules the next run using the same
// interval.
func UpsertRecurringTask[K comparable](
	ctx context.Context,
	client Client,
	inspector Inspector,
	spec RecurringTaskSpec[K],
) (*asynq.TaskInfo, error) {
	return upsertRecurringTask(ctx, client, inspector, spec, true, false)
}

// ReconcileRecurringTask keeps disabled and not yet due jobs out of the queue.
// Call it periodically outside the worker queue so config changes are picked up.
func ReconcileRecurringTask[K comparable](ctx context.Context, client Client, inspector Inspector, spec RecurringTaskSpec[K], enabled bool) (*asynq.TaskInfo, error) {
	return upsertRecurringTask(ctx, client, inspector, spec, enabled, true)
}

func upsertRecurringTask[K comparable](ctx context.Context, client Client, inspector Inspector, spec RecurringTaskSpec[K], enabled, polled bool) (*asynq.TaskInfo, error) {
	inspector = InspectorFor(ctx, inspector)
	if client == nil {
		return nil, oops.Errorf("client cannot be nil")
	}

	store, err := recurringStateStoreFromInspector(inspector)
	if err != nil {
		return nil, err
	}

	spec, err = normalizeRecurringTaskSpec(spec)
	if err != nil {
		return nil, err
	}

	encodedKey, err := encodeRecurringTaskKey(spec.Key)
	if err != nil {
		return nil, err
	}

	// retry if another replica changes the schedule, but do not spin forever
	for attempt := range 20 {
		if err := waitRecurringRetry(ctx, attempt); err != nil {
			return nil, err
		}
		current, exists, err := store.Get(ctx, encodedKey)
		if err != nil {
			return nil, err
		}
		var record recurringTaskRecord
		if exists {
			// older schedules stored just a version string, so they leave this record empty
			_ = json.Unmarshal([]byte(current), &record)
		}
		if !exists && !enabled {
			queued, err := queuedRecurringTasks(inspector, spec.Key)
			if err != nil {
				return nil, err
			}
			_, err = deleteRecurringTasks(inspector, queued)
			return nil, err
		}
		fingerprint := recurringFingerprint(spec)
		if record.Version == "" && exists {
			// keep an older task if it is still queued or running
			live, err := findLiveRecurringTask(ctx, inspector, store, encodedKey, spec)
			if err != nil {
				return nil, err
			}
			if live != nil {
				if !polled {
					return live, nil
				}
				// adopt older schedules without losing an active run or its due time
				record.Version, record.Fingerprint, record.TaskID = recurringVersionValue(current), fingerprint, live.ID
				record.NextAt = live.NextProcessAt
				if live.State == asynq.TaskStateActive {
					record.NextAt = time.Now().Add(spec.Interval)
				}
			}
		}
		if record.Version == "" || record.Fingerprint != fingerprint {
			due := time.Now()
			if exists || spec.StartAfterInterval {
				due = due.Add(spec.Interval)
			}
			if !record.LastRun.IsZero() {
				// keep time from the last successful run, even after downtime
				due = record.LastRun.Add(spec.Interval)
			}
			record = recurringTaskRecord{
				Version: uuid.NewString(), Fingerprint: fingerprint,
				TaskID: uuid.NewString(), NextAt: due, LastRun: record.LastRun,
				Polled: polled, Paused: !enabled,
			}
			// only remove copies seen before this update, not ones a replica adds later
			queued, err := queuedRecurringTasks(inspector, spec.Key)
			if err != nil {
				return nil, err
			}
			raw, _ := json.Marshal(record)
			swapped, err := store.CompareAndSwap(ctx, encodedKey, current, string(raw))
			if err != nil {
				return nil, err
			}
			if !swapped {
				// another replica got there first, read its schedule and try again
				continue
			}
			current = string(raw)
			if _, err := deleteRecurringTasks(inspector, queued); err != nil {
				return nil, err
			}
		}
		converted := record.Polled != polled
		if record.Paused != !enabled || converted {
			// keep an active run's identity so its completion still saves the last run
			record.Polled = polled
			record.Paused = !enabled
			raw, _ := json.Marshal(record)
			swapped, err := store.CompareAndSwap(ctx, encodedKey, current, string(raw))
			if err != nil {
				return nil, err
			}
			if !swapped {
				continue
			}
			current = string(raw)
		}
		if !enabled || (polled && record.NextAt.After(time.Now())) {
			// repeat cleanup after an interrupted conversion or config deletion
			return nil, removeWaitingRecurringTasks(ctx, inspector, store, spec.Key, encodedKey, current, record)
		}

		task, err := cloneTaskWithRecurringState(spec, record.Version)
		if err != nil {
			return nil, err
		}
		info, err := enqueueRecurringTask(ctx, client, inspector, task, spec.Queue, record)
		if err != nil {
			return nil, err
		}
		if info.State != asynq.TaskStateArchived && info.State != asynq.TaskStateCompleted {
			return info, nil
		}
		// a finished or archived task needs a new id before the schedule can resume
		old, _ := json.Marshal(record)
		record.TaskID = uuid.NewString()
		updated, _ := json.Marshal(record)
		if _, err := store.CompareAndSwap(ctx, encodedKey, string(old), string(updated)); err != nil {
			return nil, err
		}
	}
	return nil, oops.Errorf("recurring registration contention")
}

// SelfReschedulingTaskMiddleware re-enqueues the next run after a successful handler call.
//
// polled jobs save their next due time here and let reconciliation enqueue it.
// other recurring jobs still enqueue their next run here.
func SelfReschedulingTaskMiddleware(client Client, inspector Inspector) asynq.MiddlewareFunc {
	return func(next asynq.Handler) asynq.Handler {
		return asynq.HandlerFunc(func(ctx context.Context, task *asynq.Task) error {
			if task == nil {
				return next.ProcessTask(ctx, task)
			}

			state, ok, err := decodeRecurringTaskState(task.Headers())
			if err != nil {
				return err
			}
			if !ok {
				return next.ProcessTask(ctx, task)
			}

			scopedInspector := InspectorFor(ctx, inspector)
			store, err := recurringStateStoreFromInspector(scopedInspector)
			if err != nil {
				return err
			}
			key, hasKey := rawRecurringTaskKey(task.Headers())
			version, hasVersion := recurringTaskVersion(task.Headers())
			if !hasKey || !hasVersion {
				return next.ProcessTask(ctx, task)
			}
			current, exists, err := store.Get(ctx, key)
			if err != nil {
				return err
			}
			if !exists || recurringVersionValue(current) != version {
				// this schedule was removed or replaced, so skip the old task
				return nil
			}
			var record recurringTaskRecord
			_ = json.Unmarshal([]byte(current), &record)
			if record.Paused {
				return nil
			}
			if info, ok := TaskInfoFromContext(ctx); ok && record.TaskID != "" && info.ID != record.TaskID {
				// the last run finished, but may have stopped before adding the next task
				if record.Polled {
					return nil
				}
				_, err := enqueueRecurringTask(ctx, client, scopedInspector, task, state.Queue, record)
				return err
			}
			if err := next.ProcessTask(ctx, task); err != nil {
				return err
			}
			record, saved, err := completeRecurringTask(ctx, store, key, current, record, version, task, state)
			if err != nil || !saved {
				return err
			}
			// the polling scheduler will check configs before adding the next run
			if record.Polled || record.Paused {
				return nil
			}

			nextTask, err := cloneTaskWithHeaders(task)
			if err != nil {
				return err
			}
			_, err = enqueueRecurringTask(ctx, client, scopedInspector, nextTask, state.Queue, record)
			return err
		})
	}
}

func normalizeRecurringTaskSpec[K comparable](spec RecurringTaskSpec[K]) (RecurringTaskSpec[K], error) {
	if spec.Task == nil {
		return spec, oops.Errorf("task cannot be nil")
	}
	if spec.Interval <= 0 {
		return spec, oops.Errorf("interval must be > 0")
	}
	if spec.Queue == "" {
		spec.Queue = defaultRecurringTaskQueue
	}
	return spec, nil
}

func cloneTaskWithRecurringState[K comparable](spec RecurringTaskSpec[K], version string) (*asynq.Task, error) {
	encodedKey, err := encodeRecurringTaskKey(spec.Key)
	if err != nil {
		return nil, err
	}
	delay, err := encodeRecurringTaskDelay(spec.Interval)
	if err != nil {
		return nil, err
	}

	headers := make(map[string]string, len(spec.Task.Headers())+4)
	maps.Copy(headers, spec.Task.Headers())
	headers[recurringTaskKeyHeader] = encodedKey
	headers[recurringTaskQueueHeader] = spec.Queue
	headers[recurringTaskDelayHeader] = delay
	headers[recurringTaskVersionHeader] = version

	return asynq.NewTaskWithHeaders(spec.Task.Type(), spec.Task.Payload(), headers, taskOptions(spec.Task)...), nil
}

func encodeRecurringTaskKey[K comparable](key K) (string, error) {
	body, err := json.Marshal(key)
	if err != nil {
		return "", oops.Errorf("marshal recurring task key: %w", err)
	}
	return string(body), nil
}

func encodeRecurringTaskDelay(delay time.Duration) (string, error) {
	if delay <= 0 {
		return "", oops.Errorf("interval must be > 0")
	}
	return delay.String(), nil
}

type recurringTaskSchedule struct {
	Queue    string
	Interval time.Duration
}

func rawRecurringTaskKey(headers map[string]string) (string, bool) {
	if len(headers) == 0 {
		return "", false
	}
	body, ok := headers[recurringTaskKeyHeader]
	if !ok || body == "" {
		return "", false
	}
	return body, true
}

func recurringTaskKey[K comparable](headers map[string]string) (key K, ok bool, err error) {
	body, ok := rawRecurringTaskKey(headers)
	if !ok {
		return key, false, nil
	}
	if err := json.Unmarshal([]byte(body), &key); err != nil {
		return key, false, oops.Errorf("decode recurring task key: %w", err)
	}
	return key, true, nil
}

func recurringTaskVersion(headers map[string]string) (string, bool) {
	if len(headers) == 0 {
		return "", false
	}
	version, ok := headers[recurringTaskVersionHeader]
	if !ok || version == "" {
		return "", false
	}
	return version, true
}

func decodeRecurringTaskState(headers map[string]string) (state recurringTaskSchedule, ok bool, err error) {
	if len(headers) == 0 {
		return state, false, nil
	}

	queue, ok := headers[recurringTaskQueueHeader]
	if !ok || queue == "" {
		return state, false, nil
	}
	delayText, ok := headers[recurringTaskDelayHeader]
	if !ok || delayText == "" {
		return state, false, nil
	}
	delay, err := time.ParseDuration(delayText)
	if err != nil {
		return state, false, oops.Errorf("decode recurring task delay: %w", err)
	}
	return recurringTaskSchedule{Queue: queue, Interval: delay}, true, nil
}

func cloneTaskWithHeaders(task *asynq.Task) (*asynq.Task, error) {
	if task == nil {
		return nil, oops.Errorf("task cannot be nil")
	}

	headers := make(map[string]string, len(task.Headers()))
	maps.Copy(headers, task.Headers())
	return asynq.NewTaskWithHeaders(task.Type(), task.Payload(), headers, taskOptions(task)...), nil
}

// findLiveRecurringTask returns the queued copy of the recurring task when it
// still carries the current schedule version and an identical spec - meaning a
// prior upsert already armed the loop and no reschedule is needed.
func findLiveRecurringTask[K comparable](
	ctx context.Context,
	inspector Inspector,
	store recurringStateStore,
	encodedKey string,
	spec RecurringTaskSpec[K],
) (*asynq.TaskInfo, error) {
	currentVersion, ok, err := store.Get(ctx, encodedKey)
	if err != nil || !ok {
		return nil, err
	}

	queues, err := inspector.Queues()
	if err != nil {
		return nil, oops.Errorf("list queues: %w", err)
	}
	queues = append(queues, defaultRecurringTaskQueue)

	seen := make(map[string]struct{}, len(queues))
	for _, queue := range queues {
		if _, ok := seen[queue]; ok {
			continue
		}
		seen[queue] = struct{}{}

		info, err := liveRecurringTaskInQueue(inspector, queue, encodedKey, recurringVersionValue(currentVersion), spec)
		if err != nil {
			return nil, err
		}
		if info != nil {
			return info, nil
		}
	}
	return nil, nil
}

// liveRecurringTaskInQueue scans one queue's pending, scheduled, and retry
// lists for a copy of the recurring task that is both the current version and
// identical to the desired spec.
func liveRecurringTaskInQueue[K comparable](
	inspector Inspector,
	queue string,
	encodedKey string,
	currentVersion string,
	spec RecurringTaskSpec[K],
) (*asynq.TaskInfo, error) {
	listFns := []func(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error){
		// a running task still owns the schedule when another replica starts
		inspector.ListActiveTasks,
		inspector.ListPendingTasks,
		inspector.ListScheduledTasks,
		inspector.ListRetryTasks,
	}

	for _, listFn := range listFns {
		// look past the first page so a busy queue does not hide this task
		for page := 1; ; page++ {
			tasks, err := listFn(queue, asynq.Page(page), asynq.PageSize(100))
			if err != nil {
				if strings.Contains(err.Error(), "queue not found") {
					break
				}
				return nil, oops.Errorf("list recurring tasks in queue %q: %w", queue, err)
			}

			for _, task := range tasks {
				body, ok := rawRecurringTaskKey(task.Headers)
				if !ok || body != encodedKey {
					continue
				}
				version, ok := recurringTaskVersion(task.Headers)
				if !ok || version != currentVersion {
					continue
				}
				if recurringTaskSpecMatches(task, spec) {
					return task, nil
				}
			}
			if len(tasks) < 100 {
				break
			}
		}
	}
	return nil, nil
}

// recurringTaskSpecMatches reports whether a queued recurring task already
// reflects the desired schedule - same queue, interval, type, and payload.
func recurringTaskSpecMatches[K comparable](info *asynq.TaskInfo, spec RecurringTaskSpec[K]) bool {
	state, ok, err := decodeRecurringTaskState(info.Headers)
	if err != nil || !ok {
		return false
	}
	return state.Queue == spec.Queue &&
		state.Interval == spec.Interval &&
		info.Type == spec.Task.Type() &&
		bytes.Equal(info.Payload, spec.Task.Payload())
}

func queuedRecurringTasks[K comparable](inspector Inspector, key K) ([]*asynq.TaskInfo, error) {
	if inspector == nil {
		return nil, oops.Errorf("inspector cannot be nil")
	}

	queues, err := inspector.Queues()
	if err != nil {
		return nil, oops.Errorf("list queues: %w", err)
	}
	queues = append(queues, defaultRecurringTaskQueue)

	seen := make(map[string]struct{}, len(queues))
	var queued []*asynq.TaskInfo
	for _, queue := range queues {
		if _, ok := seen[queue]; ok {
			continue
		}
		seen[queue] = struct{}{}

		tasks, err := recurringTasksInQueue(inspector, queue, key)
		if err != nil {
			return nil, err
		}
		queued = append(queued, tasks...)
	}

	return queued, nil
}

func recurringTasksInQueue[K comparable](inspector Inspector, queue string, key K) ([]*asynq.TaskInfo, error) {
	var queued []*asynq.TaskInfo
	listFns := []func(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error){
		inspector.ListPendingTasks,
		inspector.ListScheduledTasks,
		inspector.ListRetryTasks,
	}

	for _, listFn := range listFns {
		for page := 1; ; page++ {
			tasks, err := listFn(queue, asynq.Page(page), asynq.PageSize(100))
			if err != nil {
				if strings.Contains(err.Error(), "queue not found") {
					break
				}
				return nil, oops.Errorf("list recurring tasks in queue %q: %w", queue, err)
			}

			for _, task := range tasks {
				taskKey, ok, err := recurringTaskKey[K](task.Headers)
				if err != nil || !ok || taskKey != key {
					continue
				}
				queued = append(queued, task)
			}
			if len(tasks) < 100 {
				break
			}
		}
	}

	return queued, nil
}

func deleteRecurringTasks(inspector Inspector, queued []*asynq.TaskInfo) (int, error) {
	var deleted int
	for _, task := range queued {
		if err := inspector.DeleteTask(task.Queue, task.ID); err != nil {
			// a worker or another registration may have removed the captured task.
			if strings.Contains(err.Error(), "not found") {
				continue
			}
			return deleted, oops.Errorf("delete recurring task %q from queue %q: %w", task.ID, task.Queue, err)
		}
		deleted++
	}
	return deleted, nil
}

// this stays in the shared store after a task finishes so restarts keep its timing
type recurringTaskRecord struct {
	Version     string
	Fingerprint string
	TaskID      string
	NextAt      time.Time
	LastRun     time.Time
	Polled      bool
	Paused      bool
}

func recurringVersionValue(raw string) string {
	var record recurringTaskRecord
	if json.Unmarshal([]byte(raw), &record) == nil && record.Version != "" {
		return record.Version
	}
	return raw // older schedules stored only the version
}

func recurringFingerprint[K comparable](spec RecurringTaskSpec[K]) string {
	// matching task settings let replicas reuse the same schedule
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%s/%s/%d/%x", spec.Queue, spec.Task.Type(), spec.Interval, spec.Task.Payload())))
}

func enqueueRecurringTask(ctx context.Context, client Client, inspector Inspector, task *asynq.Task, queue string, record recurringTaskRecord) (*asynq.TaskInfo, error) {
	info, err := client.EnqueueContext(ctx, task, asynq.Queue(queue), asynq.TaskID(record.TaskID), asynq.ProcessAt(record.NextAt))
	if errors.Is(err, asynq.ErrTaskIDConflict) {
		// another replica already queued this run, so reuse it
		return inspector.GetTaskInfo(queue, record.TaskID)
	}
	return info, err
}

// waitRecurringRetry spreads competing replicas out without delaying the first attempt
func waitRecurringRetry(ctx context.Context, attempt int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if attempt == 0 {
		return nil
	}
	// Exponential backoff with equal jitter, capped at 250ms.
	delay := min(10*time.Millisecond<<min(attempt-1, 5), 250*time.Millisecond)
	timer := time.NewTimer(delay/2 + rand.N(delay/2)) //gosec:disable G404
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func completeRecurringTask(ctx context.Context, store recurringStateStore, key, current string, record recurringTaskRecord, version string, task *asynq.Task, state recurringTaskSchedule) (recurringTaskRecord, bool, error) {
	completedAt := time.Now()
	taskID := record.TaskID
	if taskID == "" {
		if info, ok := TaskInfoFromContext(ctx); ok {
			taskID = info.ID
		}
	}
	for attempt := range 20 {
		if err := waitRecurringRetry(ctx, attempt); err != nil {
			return record, false, err
		}
		next := record
		next.LastRun = completedAt
		next.NextAt = completedAt.Add(state.Interval)
		next.TaskID = uuid.NewString()
		if next.Version == "" {
			next.Version = version
			next.Fingerprint = recurringFingerprint(RecurringTaskSpec[string]{Task: task, Queue: state.Queue, Interval: state.Interval})
		}
		raw, _ := json.Marshal(next)
		swapped, err := store.CompareAndSwap(ctx, key, current, string(raw))
		if err != nil || swapped {
			return next, swapped, err
		}
		// a config check may pause the job while it runs, but its success still counts
		latest, exists, err := store.Get(ctx, key)
		if err != nil {
			return record, false, err
		}
		if !exists || recurringVersionValue(latest) != version {
			return record, false, nil
		}
		var updated recurringTaskRecord
		_ = json.Unmarshal([]byte(latest), &updated)
		if updated.TaskID != taskID {
			return record, false, nil
		}
		record, current = updated, latest
	}
	return record, false, oops.Errorf("recurring completion contention")
}

func removeWaitingRecurringTasks[K comparable](ctx context.Context, inspector Inspector, store recurringStateStore, key K, encodedKey, current string, record recurringTaskRecord) error {
	queued, err := queuedRecurringTasks(inspector, key)
	if err != nil {
		return err
	}
	if _, err := deleteRecurringTasks(inspector, queued); err != nil {
		return err
	}
	for _, info := range queued {
		if info.ID != record.TaskID {
			continue
		}
		// a later run gets its own history instead of reusing the removed task
		record.TaskID = uuid.NewString()
		raw, _ := json.Marshal(record)
		_, err := store.CompareAndSwap(ctx, encodedKey, current, string(raw))
		return err
	}
	return nil
}
