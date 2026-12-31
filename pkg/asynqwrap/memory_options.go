package asynqwrap

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"time"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/samber/oops"
)

type taskConfig struct {
	queue       string
	taskID      string
	group       string
	maxRetry    int
	maxRetrySet bool
	timeout     time.Duration
	deadline    time.Time
	uniqueTTL   time.Duration
	processAt   time.Time
	retention   time.Duration
}

func parseOptions(now time.Time, opts []asynq.Option) (taskConfig, error) {
	cfg := taskConfig{maxRetry: defaultMaxRetry}
	for _, opt := range opts {
		if opt == nil {
			return cfg, oops.New("task option cannot be nil")
		}
		switch opt.Type() {
		case asynq.MaxRetryOpt:
			value, ok := opt.Value().(int)
			if !ok {
				return cfg, oops.Errorf("task option %v requires int", opt.Type())
			}
			cfg.maxRetry = value
			cfg.maxRetrySet = true
		case asynq.QueueOpt:
			value, ok := opt.Value().(string)
			if !ok {
				return cfg, oops.Errorf("task option %v requires string", opt.Type())
			}
			cfg.queue = value
		case asynq.TimeoutOpt:
			value, ok := opt.Value().(time.Duration)
			if !ok {
				return cfg, oops.Errorf("task option %v requires time.Duration", opt.Type())
			}
			cfg.timeout = value
		case asynq.DeadlineOpt:
			value, ok := opt.Value().(time.Time)
			if !ok {
				return cfg, oops.Errorf("task option %v requires time.Time", opt.Type())
			}
			cfg.deadline = value
		case asynq.UniqueOpt:
			value, ok := opt.Value().(time.Duration)
			if !ok {
				return cfg, oops.Errorf("task option %v requires time.Duration", opt.Type())
			}
			cfg.uniqueTTL = value
		case asynq.ProcessAtOpt:
			value, ok := opt.Value().(time.Time)
			if !ok {
				return cfg, oops.Errorf("task option %v requires time.Time", opt.Type())
			}
			cfg.processAt = value
		case asynq.ProcessInOpt:
			value, ok := opt.Value().(time.Duration)
			if !ok {
				return cfg, oops.Errorf("task option %v requires time.Duration", opt.Type())
			}
			cfg.processAt = now.Add(value)
		case asynq.TaskIDOpt:
			value, ok := opt.Value().(string)
			if !ok {
				return cfg, oops.Errorf("task option %v requires string", opt.Type())
			}
			cfg.taskID = value
		case asynq.RetentionOpt:
			value, ok := opt.Value().(time.Duration)
			if !ok {
				return cfg, oops.Errorf("task option %v requires time.Duration", opt.Type())
			}
			cfg.retention = value
		case asynq.GroupOpt:
			value, ok := opt.Value().(string)
			if !ok {
				return cfg, oops.Errorf("task option %v requires string", opt.Type())
			}
			cfg.group = value
		}
	}
	return cfg, nil
}

func newTaskRecord(task *asynq.Task, cfg taskConfig, now time.Time) *taskRecord {
	task = cloneTask(task)

	queue := cfg.queue
	if queue == "" {
		queue = defaultRecurringTaskQueue
	}

	id := cfg.taskID
	if id == "" {
		id = uuid.NewString()
	}

	rec := &taskRecord{
		task:      task,
		createdAt: now,
		processAt: cfg.processAt,
		retention: cfg.retention,
		info: &asynq.TaskInfo{
			ID:            id,
			Queue:         queue,
			Type:          task.Type(),
			Payload:       append([]byte(nil), task.Payload()...),
			Headers:       cloneHeaders(task.Headers()),
			MaxRetry:      cfg.maxRetry,
			Timeout:       cfg.timeout,
			Deadline:      cfg.deadline,
			Group:         cfg.group,
			NextProcessAt: cfg.processAt,
		},
	}

	if rec.info.MaxRetry == 0 && !cfg.maxRetrySet {
		rec.info.MaxRetry = defaultMaxRetry
	}
	if cfg.uniqueTTL > 0 {
		rec.uniqueExpires = now.Add(cfg.uniqueTTL)
		rec.uniqueKey = uniqueKey(queue, task)
	}
	return rec
}

func normalizeConfig(cfg asynq.Config) asynq.Config {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 1
	}
	if len(cfg.Queues) == 0 {
		cfg.Queues = map[string]int{defaultRecurringTaskQueue: 1}
	}
	return cfg
}

func retryDelay(cfg asynq.Config, retry int, taskErr error, task *asynq.Task) time.Duration {
	if cfg.RetryDelayFunc != nil {
		return cfg.RetryDelayFunc(retry, taskErr, task)
	}

	delay := time.Second * time.Duration(1<<(retry-1))
	if delay > 30*time.Minute {
		return 30 * time.Minute
	}
	return delay
}

func taskDeadline(info *asynq.TaskInfo, now time.Time) (time.Time, bool) {
	switch {
	case info.Timeout > 0 && !info.Deadline.IsZero():
		timeoutDeadline := now.Add(info.Timeout)
		if timeoutDeadline.Before(info.Deadline) {
			return timeoutDeadline, true
		}
		return info.Deadline, true
	case info.Timeout > 0:
		return now.Add(info.Timeout), true
	case !info.Deadline.IsZero():
		return info.Deadline, true
	default:
		return time.Time{}, false
	}
}

func cloneTaskInfo(info *asynq.TaskInfo) *asynq.TaskInfo {
	if info == nil {
		return nil
	}
	out := *info
	out.Payload = append([]byte(nil), info.Payload...)
	out.Headers = cloneHeaders(info.Headers)
	out.Result = append([]byte(nil), info.Result...)
	return &out
}

func cloneTask(task *asynq.Task) *asynq.Task {
	if task == nil {
		return nil
	}
	return asynq.NewTaskWithHeaders(
		task.Type(),
		append([]byte(nil), task.Payload()...),
		cloneHeaders(task.Headers()),
		taskOptions(task)...,
	)
}

func cloneHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}

func uniqueKey(queue string, task *asynq.Task) string {
	sum := sha256.Sum256(append([]byte(queue+":"+task.Type()+":"), task.Payload()...))
	return hex.EncodeToString(sum[:])
}

func collectTasks(records []*taskRecord) []*asynq.Task {
	out := make([]*asynq.Task, 0, len(records))
	for _, rec := range records {
		out = append(out, rec.task)
	}
	return out
}
