package asynqwrap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otpki/otpki/pkg/tenancy"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	spfypubsub "github.com/otpki/otpki/pkg/spfy/pulse"
	"github.com/samber/oops"
)

type spfyServer struct {
	broker   *spfyBroker
	cfg      asynq.Config
	serverID string
	logger   *leveledLogger

	mu            sync.Mutex
	started       bool
	stopped       bool
	done          chan struct{}
	stopPull      chan struct{}
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	maintenanceMu sync.Mutex
	rrIndex       int
	scopeIndex    int
	limiter       *tenancy.Limiter
	wake          chan string
}

func (s *spfyServer) Ping() error { return s.broker.Ping() }

func (s *spfyServer) Start(handler asynq.Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}
	s.started = true
	s.stopPull = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel

	for _, q := range s.queueNames() {
		s.wg.Go(func() { s.subscribeLoop(ctx, q) })
	}
	for range s.workerCount() {
		s.wg.Go(func() { s.workerLoop(ctx, handler) })
	}
	return nil
}

func (s *spfyServer) Run(handler asynq.Handler) error {
	if err := s.Start(handler); err != nil {
		return err
	}
	<-s.done
	return nil
}

func (s *spfyServer) Stop() {
	s.mu.Lock()
	if !s.started || s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	close(s.stopPull)
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()

	s.wg.Wait()
	close(s.done)
}

func (s *spfyServer) Shutdown() { s.Stop() }

func (s *spfyServer) workerCount() int {
	if s.cfg.Concurrency <= 0 {
		return 1
	}
	return s.cfg.Concurrency
}

func (s *spfyServer) queueNames() []string {
	queues := s.cfg.Queues
	if len(queues) == 0 {
		queues = map[string]int{defaultRecurringTaskQueue: 1}
	}
	names := make([]string, 0, len(queues))
	for name := range queues {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (s *spfyServer) subscribeLoop(ctx context.Context, queue string) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Errorf("spfy pubsub subscribe loop %q: %v", queue, panicError(r))
		}
	}()
	sub, err := s.broker.pubsub.Subscribe(
		ctx,
		s.broker.topic(queue),
		func(ctx context.Context, _ spfypubsub.Message) error {
			select {
			case s.wake <- func() string {
				if scope, ok := tenancy.FromContext(ctx); ok {
					return scope.InstallationID()
				}
				return queue
			}():
			default:
			}
			return nil
		},
		spfypubsub.SubscribeOptions{Reliability: spfypubsub.Ephemeral},
	)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		s.logger.Errorf("spfy pubsub subscribe %q failed: %v", queue, err)
		return
	}
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	if err := sub.Close(shutdownCtx); err != nil {
		s.logger.Errorf("spfy pubsub subscription close %q failed: %v", queue, err)
	}
}

func (s *spfyServer) workerLoop(ctx context.Context, handler asynq.Handler) {
	for s.runStep(ctx, handler) {
	}
}

// runStep executes one claim/process cycle. Any panic is recovered and logged
// so a task-level panic can never crash the process. the worker backs off
// briefly and keeps running unless the server is stopping.
func (s *spfyServer) runStep(ctx context.Context, handler asynq.Handler) (cont bool) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Errorf("task worker: %v", panicError(r))
			select {
			case <-s.stopPull:
				cont = false
			case <-time.After(panicBackoff):
				cont = true
			}
		}
	}()
	env := s.nextTask(ctx)
	if env == nil {
		return false
	}
	s.processTask(ctx, handler, env)
	return true
}

func (s *spfyServer) nextTask(ctx context.Context) *spfyTaskEnvelope {
	ticker := time.NewTicker(s.broker.cfg.Spfy.PollInterval)
	defer ticker.Stop()
	var preferred string
	for {
		select {
		case <-s.stopPull:
			return nil
		default:
		}
		now := s.broker.now()
		// try to get the scope
		scopes := []tenancy.Scope{tenancy.Standalone()}
		if source := s.broker.cfg.Spfy.Scopes; source != nil {
			var err error
			scopes, err = source.Scopes(ctx)
			if err != nil {
				s.logger.Errorf("installation task scope refresh failed: %v", err)
				scopes = nil
			}
		}
		// if we got scoping, we need to run some additional checks
		// otherwise business as usual
		if len(scopes) > 0 {
			s.mu.Lock()
			// try to select a rotating batch of tenants
			// for example, with 100 tenants, and a max batch of 10
			// we will process 10 tenants at a time and rotate the index
			start := s.scopeIndex % len(scopes)
			count := min(len(scopes), s.broker.cfg.Spfy.ScopeScanBatch)
			if count < 1 {
				count = len(scopes)
			}
			s.scopeIndex = (start + count) % len(scopes)
			s.mu.Unlock()
			candidates := make([]tenancy.Scope, 0, count+1)
			// if we know we might have work, try to prioritize a tenant
			if preferred != "" {
				for _, scope := range scopes {
					if scope.InstallationID() == preferred {
						candidates = append(candidates, scope)
						break
					}
				}
				preferred = ""
			}
			// add the round robin batch of tenants
			for n := range count {
				scope := scopes[(start+n)%len(scopes)]
				if len(candidates) == 0 || candidates[0] != scope {
					candidates = append(candidates, scope)
				}
			}
			// bind each tenant worker to context for that tenant
			for _, scope := range candidates {
				scopedCtx := ctx
				if s.broker.cfg.Spfy.ScopePolicy.Required {
					var bindErr error
					scopedCtx, bindErr = tenancy.ContextFor(ctx, s.broker.cfg.Spfy.Scopes, scope)
					if bindErr != nil {
						continue
					}
				}

				// apply tenant concurrency limits
				release := func() {}
				if s.broker.cfg.Spfy.ScopePolicy.Required {
					var ok bool
					release, ok = s.limiter.Acquire(scope)
					if !ok {
						continue
					}
				}

				// claim the task
				s.maintain(scopedCtx, now)
				claimCtx, cancel := s.operationContext(scopedCtx)
				env, err := s.claimNext(claimCtx, now)
				cancel()
				if err != nil {
					s.logger.Errorf("spfy claim task failed: %v", err)
				}
				if env != nil && err == nil {
					env.scope = scope
					env.release = release
					return env
				}
				release()
			}
		}
		select {
		case <-s.stopPull:
			return nil
		case preferred = <-s.wake:
		case <-ticker.C:
		}
	}
}

func (s *spfyServer) maintain(ctx context.Context, now time.Time) {
	if !s.maintenanceMu.TryLock() {
		return
	}
	defer s.maintenanceMu.Unlock()

	maintenanceCtx, cancel := s.operationContext(ctx)
	defer cancel()
	_ = s.broker.promoteDue(maintenanceCtx, now)
	_ = s.broker.flushGroups(maintenanceCtx, now, s.cfg)
	_ = s.broker.recoverLeases(maintenanceCtx, now, s.cfg)
}

func (s *spfyServer) operationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.broker.cfg.Spfy.OperationTimeout)
}

func (s *spfyServer) claimNext(ctx context.Context, now time.Time) (*spfyTaskEnvelope, error) {
	for _, queue := range s.candidateQueues() {
		qdoc, _, ok, err := s.broker.getQueueDoc(ctx, queue)
		if err != nil {
			return nil, err
		}
		if ok && qdoc.Paused {
			continue
		}
		tasks, err := s.broker.listTaskEnvelopesByFilter(ctx, []string{queue}, func(doc *spfyTaskDoc) bool {
			return doc.State == asynq.TaskStatePending.String()
		}, func(a, b *spfyTaskDoc) int {
			if a.NextProcessAtUnixNano != b.NextProcessAtUnixNano {
				return compareInt64(a.NextProcessAtUnixNano, b.NextProcessAtUnixNano)
			}
			if a.CreatedAtUnixNano != b.CreatedAtUnixNano {
				return compareInt64(a.CreatedAtUnixNano, b.CreatedAtUnixNano)
			}
			return strings.Compare(a.ID, b.ID)
		}, 10)
		if err != nil {
			return nil, err
		}
		for _, env := range tasks {
			doc, _ := env.snapshot()
			current, err := s.broker.isCurrentRecurringTask(ctx, doc.Headers)
			if err != nil {
				return nil, err
			}
			if !current {
				if err := s.broker.discardTask(ctx, env); err != nil {
					if isETagConflict(err) {
						continue
					}
					return nil, err
				}
				continue
			}
			claimed, err := s.tryClaim(ctx, env, now)
			if err != nil {
				return nil, err
			}
			if claimed != nil {
				return claimed, nil
			}
		}
	}
	return nil, nil
}

func (s *spfyServer) candidateQueues() []string {
	queues := s.cfg.Queues
	if len(queues) == 0 {
		queues = map[string]int{defaultRecurringTaskQueue: 1}
	}
	if s.cfg.StrictPriority {
		type pair struct {
			name   string
			weight int
		}
		pairs := make([]pair, 0, len(queues))
		for name, weight := range queues {
			pairs = append(pairs, pair{name: name, weight: weight})
		}
		slices.SortFunc(pairs, func(a, b pair) int {
			if a.weight == b.weight {
				return strings.Compare(a.name, b.name)
			}
			if a.weight > b.weight {
				return -1
			}
			return 1
		})
		out := make([]string, 0, len(pairs))
		for _, p := range pairs {
			if p.weight > 0 {
				out = append(out, p.name)
			}
		}
		return out
	}
	expanded := expandWeightedQueues(queues)
	if len(expanded) == 0 {
		expanded = []string{defaultRecurringTaskQueue}
	}
	s.mu.Lock()
	start := s.rrIndex % len(expanded)
	s.rrIndex = (start + 1) % len(expanded)
	s.mu.Unlock()

	out := make([]string, 0, len(expanded))
	for i := range expanded {
		out = append(out, expanded[(start+i)%len(expanded)])
	}
	return out
}

func (s *spfyServer) tryClaim(ctx context.Context, env *spfyTaskEnvelope, now time.Time) (*spfyTaskEnvelope, error) {
	doc, etag := env.snapshot()
	if doc.State != asynq.TaskStatePending.String() {
		return nil, nil
	}
	doc.State = asynq.TaskStateActive.String()
	doc.LeaseID = s.serverID + ":" + uuid.NewString()
	doc.LeaseUntil = now.Add(s.broker.cfg.Spfy.WorkerLeaseTTL)
	doc.IsOrphaned = false
	doc.NextProcessAt = time.Time{}
	doc.refreshUnixFields()
	err := s.broker.applyStateOperation(ctx, spfySetRequest(env.key, doc, etag, false, s.broker.stateMetadata(0)))
	if err != nil {
		if isETagConflict(err) {
			return nil, nil
		}
		return nil, err
	}
	latest, ok, err := s.broker.getTask(ctx, doc.ID)
	if err != nil || !ok {
		return nil, err
	}
	return latest, nil
}

func (s *spfyServer) processTask(ctx context.Context, handler asynq.Handler, env *spfyTaskEnvelope) {
	if env.release != nil {
		defer env.release()
	}
	doc, _ := env.snapshot()
	rec := doc.taskRecord()
	ctx, cancel := s.taskContext(ctx, rec)
	defer cancel()
	if env.scope.Valid() {
		var bindErr error
		ctx, bindErr = tenancy.ContextFor(ctx, s.broker.cfg.Spfy.Scopes, env.scope)
		if bindErr != nil {
			s.logger.Errorf("refusing unavailable installation: %v", bindErr)
			return
		}
	}
	if _, err := s.broker.cfg.Spfy.ScopePolicy.Resolve(ctx); err != nil {
		s.logger.Errorf("refusing unscoped task execution: %v", err)
		return
	}
	ctx = withTaskResultWriter(
		ctx,
		doc.ID,
		doc.Queue,
		&spfyTaskResultWriter{broker: s.broker, env: env},
	)
	ctx = withTaskInfo(ctx, rec.info)

	heartbeatCtx, heartbeatCancel := context.WithCancel(context.WithoutCancel(ctx))
	heartbeatDone := make(chan struct{})
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.logger.Errorf("task heartbeat %q: %v", doc.ID, panicError(r))
			}
		}()
		s.heartbeat(heartbeatCtx, env, heartbeatDone)
	}()

	err := s.runHandler(ctx, handler, rec)
	heartbeatCancel()
	<-heartbeatDone
	finishCtx, finishCancel := s.operationContext(context.WithoutCancel(ctx))
	defer finishCancel()
	if err := s.finishProcessing(finishCtx, env, err); err != nil {
		s.logger.Errorf("spfy finish task %q failed: %v", doc.ID, err)
	}
}

func (s *spfyServer) taskContext(ctx context.Context, rec *taskRecord) (context.Context, context.CancelFunc) {
	// Stop ends polling; active tasks retain their own deadline and base context.
	base := context.WithoutCancel(ctx)
	if s.cfg.BaseContext != nil {
		base = s.cfg.BaseContext()
	}
	if deadline, ok := taskDeadline(rec.info, s.broker.now()); ok {
		return context.WithDeadline(base, deadline)
	}
	return base, func() {}
}

func (s *spfyServer) runHandler(ctx context.Context, handler asynq.Handler, rec *taskRecord) error {
	errCh := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				err := panicError(r)
				s.logger.Errorf("%v", err)
				errCh <- err
			}
		}()
		errCh <- handler.ProcessTask(ctx, rec.task)
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *spfyServer) heartbeat(ctx context.Context, env *spfyTaskEnvelope, done chan<- struct{}) {
	defer close(done)
	interval := s.broker.cfg.Spfy.WorkerLeaseTTL / 2
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.extendLease(ctx, env); err != nil {
				return
			}
		}
	}
}

func (s *spfyServer) extendLease(ctx context.Context, env *spfyTaskEnvelope) error {
	doc, etag := env.snapshot()
	if doc.State != asynq.TaskStateActive.String() || doc.LeaseID == "" {
		return oops.New("task is no longer active")
	}
	doc.LeaseUntil = s.broker.now().Add(s.broker.cfg.Spfy.WorkerLeaseTTL)
	doc.refreshUnixFields()
	if err := s.broker.applyStateOperation(
		ctx,
		spfySetRequest(env.key, doc, etag, false, s.broker.stateMetadata(0)),
	); err != nil {
		return err
	}
	latest, ok, err := s.broker.getTask(ctx, doc.ID)
	if err != nil || !ok {
		return err
	}
	env.replace(latest.doc, latest.etag)
	return nil
}

func (s *spfyServer) finishProcessing(ctx context.Context, env *spfyTaskEnvelope, taskErr error) error {
	if taskErr == nil || errors.Is(taskErr, asynq.RevokeTask) {
		return s.completeTask(ctx, env)
	}
	doc, _ := env.snapshot()
	return s.failTask(ctx, env, taskErr, doc.taskRecord())
}

func (s *spfyServer) completeTask(ctx context.Context, env *spfyTaskEnvelope) error {
	for range 5 {
		doc, etag := env.snapshot()
		if doc.State != asynq.TaskStateActive.String() {
			return nil
		}
		now := s.broker.now()
		qdoc, qetag, ok, err := s.broker.getQueueDoc(ctx, doc.Queue)
		if err != nil {
			return err
		}
		if !ok {
			if err := s.broker.ensureQueue(ctx, doc.Queue); err != nil {
				return err
			}
			continue
		}
		qdoc.ProcessedTotal++
		qdoc.UpdatedAt = now
		if s.broker.supportsTransactions() {
			ops := []spfyStateOperation{
				spfySetRequest(s.broker.queueKey(doc.Queue), qdoc, qetag, false, s.broker.stateMetadata(0)),
			}
			if doc.UniqueKey != "" {
				ops = append(ops, spfyDeleteRequest(s.broker.uniqueKey(doc.UniqueKey), nil, s.broker.stateMetadata(0)))
			}
			if doc.RetentionNanos <= 0 {
				taskSetDoc, taskSetETag, taskSetOK, err := s.broker.getStringSetDoc(
					ctx,
					s.broker.queueTasksKey(doc.Queue),
				)
				if err != nil {
					return err
				}
				if taskSetOK {
					ops = append(
						ops,
						spfySetRequest(
							s.broker.queueTasksKey(doc.Queue),
							removeFromStringSetDoc(taskSetDoc, doc.ID),
							taskSetETag,
							false,
							s.broker.stateMetadata(0),
						),
					)
				}
				ops = append(ops, spfyDeleteRequest(env.key, etag, s.broker.stateMetadata(0)))
			} else {
				doc.State = asynq.TaskStateCompleted.String()
				doc.CompletedAt = now
				doc.LastErr = ""
				doc.LeaseID = ""
				doc.LeaseUntil = time.Time{}
				doc.IsOrphaned = false
				doc.NextProcessAt = now.Add(time.Duration(doc.RetentionNanos))
				doc.refreshUnixFields()
				ops = append(
					ops,
					spfySetRequest(
						env.key,
						doc,
						etag,
						false,
						s.broker.stateMetadata(time.Duration(doc.RetentionNanos)),
					),
				)
			}
			if err := s.broker.transaction(ctx, ops...); err != nil {
				if isETagConflict(err) {
					latest, ok, getErr := s.broker.getTask(ctx, doc.ID)
					if getErr != nil || !ok {
						return getErr
					}
					env.replace(latest.doc, latest.etag)
					continue
				}
				return err
			}
			return nil
		}
		if doc.RetentionNanos <= 0 {
			if err := s.broker.deleteStateKey(ctx, env.key, etag); err != nil {
				if isETagConflict(err) {
					latest, ok, getErr := s.broker.getTask(ctx, doc.ID)
					if getErr != nil || !ok {
						return getErr
					}
					env.replace(latest.doc, latest.etag)
					continue
				}
				return err
			}
		} else {
			doc.State = asynq.TaskStateCompleted.String()
			doc.CompletedAt = now
			doc.LastErr = ""
			doc.LeaseID = ""
			doc.LeaseUntil = time.Time{}
			doc.IsOrphaned = false
			doc.NextProcessAt = now.Add(time.Duration(doc.RetentionNanos))
			doc.refreshUnixFields()
			if err := s.broker.applyStateOperation(
				ctx,
				spfySetRequest(
					env.key,
					doc,
					etag,
					false,
					s.broker.stateMetadata(time.Duration(doc.RetentionNanos)),
				),
			); err != nil {
				if isETagConflict(err) {
					latest, ok, getErr := s.broker.getTask(ctx, doc.ID)
					if getErr != nil || !ok {
						return getErr
					}
					env.replace(latest.doc, latest.etag)
					continue
				}
				return err
			}
		}
		if err := s.broker.applyStateOperation(
			ctx,
			spfySetRequest(s.broker.queueKey(doc.Queue), qdoc, qetag, false, s.broker.stateMetadata(0)),
		); err != nil {
			if isETagConflict(err) {
				continue
			}
			return err
		}
		if doc.UniqueKey != "" {
			_ = s.broker.deleteStateKey(ctx, s.broker.uniqueKey(doc.UniqueKey), nil)
		}
		if doc.RetentionNanos <= 0 {
			_ = s.broker.removeStringSetItems(ctx, s.broker.queueTasksKey(doc.Queue), doc.ID)
		}
		return nil
	}
	return oops.New("complete task failed after ETag retries")
}

func (s *spfyServer) failTask(ctx context.Context, env *spfyTaskEnvelope, taskErr error, rec *taskRecord) error {
	for range 5 {
		doc, etag := env.snapshot()
		if doc.State != asynq.TaskStateActive.String() {
			return nil
		}
		now := s.broker.now()
		qdoc, qetag, ok, err := s.broker.getQueueDoc(ctx, doc.Queue)
		if err != nil {
			return err
		}
		if !ok {
			if err := s.broker.ensureQueue(ctx, doc.Queue); err != nil {
				return err
			}
			continue
		}
		qdoc.ProcessedTotal++
		qdoc.FailedTotal++
		qdoc.UpdatedAt = now

		doc.Retried++
		doc.LastErr = taskErr.Error()
		doc.LastFailedAt = now
		doc.LeaseID = ""
		doc.LeaseUntil = time.Time{}
		doc.IsOrphaned = false
		if s.cfg.ErrorHandler != nil {
			s.cfg.ErrorHandler.HandleError(ctx, rec.task, taskErr)
		}
		if errors.Is(taskErr, asynq.SkipRetry) || doc.Retried > doc.MaxRetry {
			doc.State = asynq.TaskStateArchived.String()
			doc.ProcessAt = time.Time{}
			doc.NextProcessAt = time.Time{}
		} else {
			delay := retryDelay(s.cfg, doc.Retried, taskErr, rec.task)
			doc.ProcessAt = now.Add(delay)
			doc.NextProcessAt = doc.ProcessAt
			doc.State = asynq.TaskStateRetry.String()
		}
		doc.refreshUnixFields()
		if s.broker.supportsTransactions() {
			if err := s.broker.transaction(
				ctx,
				spfySetRequest(s.broker.queueKey(doc.Queue), qdoc, qetag, false, s.broker.stateMetadata(0)),
				spfySetRequest(env.key, doc, etag, false, s.broker.stateMetadata(0)),
			); err != nil {
				if isETagConflict(err) {
					latest, ok, getErr := s.broker.getTask(ctx, doc.ID)
					if getErr != nil || !ok {
						return getErr
					}
					env.replace(latest.doc, latest.etag)
					continue
				}
				return err
			}
			if doc.State == asynq.TaskStatePending.String() {
				_ = s.broker.notifyQueue(ctx, doc.Queue)
			}
			return nil
		}
		if err := s.broker.applyStateOperation(
			ctx,
			spfySetRequest(env.key, doc, etag, false, s.broker.stateMetadata(0)),
		); err != nil {
			if isETagConflict(err) {
				latest, ok, getErr := s.broker.getTask(ctx, doc.ID)
				if getErr != nil || !ok {
					return getErr
				}
				env.replace(latest.doc, latest.etag)
				continue
			}
			return err
		}
		if err := s.broker.applyStateOperation(
			ctx,
			spfySetRequest(s.broker.queueKey(doc.Queue), qdoc, qetag, false, s.broker.stateMetadata(0)),
		); err != nil {
			if isETagConflict(err) {
				continue
			}
			return err
		}
		if doc.State == asynq.TaskStatePending.String() {
			_ = s.broker.notifyQueue(ctx, doc.Queue)
		}
		return nil
	}
	return oops.New("fail task failed after ETag retries")
}

type spfyTaskResultWriter struct {
	broker *spfyBroker
	env    *spfyTaskEnvelope
}

func (w *spfyTaskResultWriter) WriteTaskResult(ctx context.Context, data []byte) (int, error) {
	result := slices.Clone(data)
	// arbitrary retry until context cancels
	for range 5 {
		select {
		case <-ctx.Done():
			return 0, oops.Errorf("failed to write task result: %w", ctx.Err())
		default:
		}

		doc, etag := w.env.snapshot()
		doc.Result = append([]byte(nil), result...)
		doc.refreshUnixFields()
		if err := w.broker.applyStateOperation(
			ctx,
			spfySetRequest(w.env.key, doc, etag, false, w.broker.stateMetadata(0)),
		); err != nil {
			if isETagConflict(err) {
				latest, ok, getErr := w.broker.getTask(ctx, doc.ID)
				if getErr != nil || !ok {
					return 0, getErr
				}
				w.env.replace(latest.doc, latest.etag)
				continue
			}
			return 0, err
		}
		latest, ok, err := w.broker.getTask(ctx, doc.ID)
		if err != nil || !ok {
			return 0, err
		}
		w.env.replace(latest.doc, latest.etag)
		return len(data), nil
	}
	return 0, oops.New("write task result failed after ETag retries")
}
