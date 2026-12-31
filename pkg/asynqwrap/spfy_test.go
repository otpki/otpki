package asynqwrap

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	otpkilog "github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/outboundtls"
	spfystate "github.com/otpki/otpki/pkg/spfy/anchor"
	spfydep "github.com/otpki/otpki/pkg/spfy/dep"
	spfypubsub "github.com/otpki/otpki/pkg/spfy/pulse"
	"github.com/samber/do/v2"
	"github.com/samber/oops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type spfyBackendCase struct {
	name  string
	build func(t *testing.T) Broker
}

const spfyCriticalQueue = "critical"

func mutateDefaultConfig(cfg *config.Config) {
	cfg.StateStores.Set(cfg.StateStores.Task.Config, config.DefaultStateStoreConfigWithBackends(
		[]config.StateStoreBackend{config.StateStoreBackendMemory},
	))
}

func TestSpfyBrokerInterfacesFromNew(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		client := broker.Client()
		server := broker.Server(asynq.Config{Concurrency: 1})
		scheduler := broker.Scheduler(nil)
		inspector := broker.Inspector()

		manager, err := broker.PeriodicTaskManager(PeriodicTaskManagerOpts{
			PeriodicTaskConfigProvider: newFakePeriodicTaskConfigProvider(nil),
			SyncInterval:               25 * time.Millisecond,
		})
		require.NoError(t, err)

		require.NotNil(t, client)
		require.NotNil(t, server)
		require.NotNil(t, scheduler)
		require.NotNil(t, inspector)
		require.NotNil(t, manager)

		require.NoError(t, client.Ping())
		require.NoError(t, server.Ping())
		require.NoError(t, scheduler.Ping())
		require.NoError(t, manager.Start())
		manager.Shutdown()

		_, err = inspector.Queues()
		require.NoError(t, err)
	})
}

func TestSpfyProcessesTask(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()
		srv := broker.Server(asynq.Config{Concurrency: 1})
		defer srv.Shutdown()

		done := make(chan *asynq.Task, 1)
		require.NoError(t, srv.Start(asynq.HandlerFunc(func(_ context.Context, task *asynq.Task) error {
			done <- task
			return nil
		})))

		info, err := broker.Client().Enqueue(
			asynq.NewTask("email:welcome", []byte("hello")),
			asynq.Retention(time.Hour),
		)
		require.NoError(t, err)

		select {
		case got := <-done:
			require.Equal(t, "email:welcome", got.Type())
			require.Equal(t, []byte("hello"), got.Payload())
		case <-time.After(3 * time.Second):
			t.Fatal("task was not processed")
		}

		waitFor(t, 3*time.Second, func() bool {
			tasks, err := inspector.ListCompletedTasks(info.Queue)
			return err == nil && len(tasks) == 1 && tasks[0].ID == info.ID
		})
	})
}

func TestSpfyServerRecoversPanickingHandler(t *testing.T) {
	t.Parallel()

	broker := newSpfyBrokerForTestWithOptions(t, mutateDefaultConfig, nil)
	server := broker.Server(asynq.Config{Concurrency: 1})
	defer server.Shutdown()

	processed := make(chan string, 1)
	require.NoError(t, server.Start(asynq.HandlerFunc(func(_ context.Context, task *asynq.Task) error {
		if task.Type() == "panic:boom" {
			panic("boom")
		}
		processed <- task.Type()
		return nil
	})))

	panicInfo, err := broker.Client().Enqueue(asynq.NewTask("panic:boom", nil), asynq.MaxRetry(0))
	require.NoError(t, err)
	_, err = broker.Client().Enqueue(asynq.NewTask("normal:task", nil))
	require.NoError(t, err)

	select {
	case got := <-processed:
		require.Equal(t, "normal:task", got)
	case <-time.After(3 * time.Second):
		t.Fatal("server did not keep processing tasks after handler panic")
	}

	waitFor(t, 3*time.Second, func() bool {
		archived, err := broker.Inspector().ListArchivedTasks(panicInfo.Queue)
		return err == nil && len(archived) == 1 &&
			archived[0].ID == panicInfo.ID && strings.Contains(archived[0].LastErr, "panic recovered")
	})
}

func TestSpfyClaimUsesFreshOperationTimeout(t *testing.T) {
	t.Parallel()
	broker := newSpfyBrokerForTestWithOptions(t, mutateDefaultConfig, func(cfg *SpfyConfig) {
		cfg.StateStore = &delayedGetStateStore{
			Store: cfg.StateStore,
			delay: 2 * time.Millisecond,
		}
		cfg.PollInterval = time.Millisecond
		cfg.OperationTimeout = 100 * time.Millisecond
	})
	server := broker.Server(asynq.Config{Concurrency: 1})
	defer server.Shutdown()

	processed := make(chan struct{}, 1)
	require.NoError(t, server.Start(asynq.HandlerFunc(func(context.Context, *asynq.Task) error {
		processed <- struct{}{}
		return nil
	})))
	_, err := broker.Client().Enqueue(asynq.NewTask("claim:fresh-operation-timeout", nil))
	require.NoError(t, err)

	select {
	case <-processed:
	case <-time.After(3 * time.Second):
		t.Fatal("task was not processed")
	}
}

type delayedGetStateStore struct {
	spfystate.Store[[]byte]
	delay time.Duration
}

func (store *delayedGetStateStore) Get(ctx context.Context, key string) (spfystate.Entry[[]byte], error) {
	timer := time.NewTimer(store.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return spfystate.Entry[[]byte]{}, ctx.Err()
	case <-timer.C:
		return store.Store.Get(ctx, key)
	}
}

func TestSpfyTaskResultWriter(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		server := broker.Server(asynq.Config{Concurrency: 1})
		defer server.Shutdown()

		done := make(chan struct{})
		taskID := make(chan string, 1)
		require.NoError(t, server.Start(asynq.HandlerFunc(func(ctx context.Context, task *asynq.Task) error {
			defer close(done)
			require.Nil(t, task.ResultWriter())
			writer := TaskResultWriter(ctx, task)
			require.NotNil(t, writer)
			taskID <- writer.TaskID()
			n, err := writer.Write([]byte("ok"))
			require.NoError(t, err)
			require.Equal(t, 2, n)
			return nil
		})))

		info, err := broker.Client().Enqueue(asynq.NewTask("result:spfy", nil), asynq.Retention(time.Hour))
		require.NoError(t, err)

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("task was not processed")
		}
		require.Equal(t, info.ID, <-taskID)

		waitFor(t, 3*time.Second, func() bool {
			got, err := broker.Inspector().GetTaskInfo(info.Queue, info.ID)
			return err == nil && string(got.Result) == "ok"
		})
	})
}

func TestSpfyScheduling(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()
		srv := broker.Server(asynq.Config{Concurrency: 1})
		defer srv.Shutdown()

		done := make(chan time.Time, 1)
		start := time.Now()
		const delay = 150 * time.Millisecond
		info, err := EnqueueIn(
			broker.Client(),
			delay,
			asynq.NewTask("delayed", nil),
			asynq.Retention(time.Hour),
		)
		require.NoError(t, err)
		require.False(t, info.NextProcessAt.Before(start.Add(delay)), "task must retain its requested delay")

		// Inspect before starting the worker so slow storage cannot make the
		// scheduled state disappear while the assertion is still polling.
		waitFor(t, 2*time.Second, func() bool {
			tasks, err := inspector.ListScheduledTasks(info.Queue)
			return err == nil && len(tasks) == 1 && tasks[0].ID == info.ID
		})

		require.NoError(t, srv.Start(asynq.HandlerFunc(func(_ context.Context, _ *asynq.Task) error {
			done <- time.Now()
			return nil
		})))

		select {
		case got := <-done:
			assert.False(t, got.Before(info.NextProcessAt), "scheduled task ran too early: ran at %s, due at %s", got, info.NextProcessAt)
		case <-time.After(3 * time.Second):
			t.Fatal("scheduled task was not processed")
		}

		waitFor(t, 3*time.Second, func() bool {
			tasks, err := inspector.ListCompletedTasks(info.Queue)
			return err == nil && len(tasks) == 1 && tasks[0].ID == info.ID
		})
	})
}

func TestSpfyRetry(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()
		var attempts atomic.Int32
		done := make(chan struct{}, 1)

		srv := broker.Server(asynq.Config{
			Concurrency: 1,
			RetryDelayFunc: func(_ int, _ error, _ *asynq.Task) time.Duration {
				return 100 * time.Millisecond
			},
		})
		defer srv.Shutdown()

		require.NoError(t, srv.Start(asynq.HandlerFunc(func(_ context.Context, _ *asynq.Task) error {
			if attempts.Add(1) < 3 {
				return oops.New("boom")
			}
			done <- struct{}{}
			return nil
		})))

		info, err := broker.Client().Enqueue(asynq.NewTask("retry", nil), asynq.MaxRetry(5), asynq.Retention(time.Hour))
		require.NoError(t, err)

		waitForRetryTasks(t, inspector, info.Queue, 1)

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("retried task was not processed")
		}

		assert.EqualValues(t, 3, attempts.Load())
		waitFor(t, 3*time.Second, func() bool {
			tasks, err := inspector.ListCompletedTasks(info.Queue)
			return err == nil && len(tasks) == 1 && tasks[0].ID == info.ID
		})
	})
}

func TestSpfyUniqueTaskDeduplication(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		task := asynq.NewTask("unique", []byte("x"))

		_, err := broker.Client().Enqueue(task, asynq.Unique(time.Minute))
		require.NoError(t, err)

		_, err = broker.Client().Enqueue(task, asynq.Unique(time.Minute))
		require.ErrorIs(t, err, asynq.ErrDuplicateTask)
	})
}

func TestSpfyPauseQueue(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()
		require.NoError(t, inspector.PauseQueue(spfyCriticalQueue))

		srv := broker.Server(asynq.Config{Concurrency: 1, Queues: map[string]int{spfyCriticalQueue: 1}})
		defer srv.Shutdown()

		done := make(chan struct{}, 1)
		require.NoError(t, srv.Start(asynq.HandlerFunc(func(_ context.Context, _ *asynq.Task) error {
			done <- struct{}{}
			return nil
		})))

		_, err := broker.Client().Enqueue(asynq.NewTask("paused", nil), asynq.Queue(spfyCriticalQueue))
		require.NoError(t, err)

		select {
		case <-done:
			t.Fatal("paused queue should not process tasks")
		case <-time.After(250 * time.Millisecond):
		}

		require.NoError(t, inspector.UnpauseQueue(spfyCriticalQueue))

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("unpaused queue did not resume")
		}
	})
}

func TestSpfyGroupAggregation(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		var calls atomic.Int32
		errCh := make(chan error, 1)
		srv := broker.Server(asynq.Config{
			Concurrency:      1,
			GroupGracePeriod: 50 * time.Millisecond,
			GroupMaxSize:     2,
			GroupAggregator: asynq.GroupAggregatorFunc(func(_ string, tasks []*asynq.Task) *asynq.Task {
				return asynq.NewTask("batched", fmt.Appendf(nil, "%d", len(tasks)))
			}),
		})
		defer srv.Shutdown()

		done := make(chan struct{}, 1)
		require.NoError(t, srv.Start(asynq.HandlerFunc(func(_ context.Context, task *asynq.Task) error {
			calls.Add(1)
			if task.Type() != "batched" {
				errCh <- oops.Errorf("task type = %q, want %q", task.Type(), "batched")
				return nil
			}
			if string(task.Payload()) != "2" {
				errCh <- oops.Errorf("payload = %q, want %q", string(task.Payload()), "2")
				return nil
			}
			done <- struct{}{}
			return nil
		})))

		client := broker.Client()
		_, err := client.Enqueue(asynq.NewTask("grouped", []byte("1")), asynq.Group("emails"))
		require.NoError(t, err)
		_, err = client.Enqueue(asynq.NewTask("grouped", []byte("2")), asynq.Group("emails"))
		require.NoError(t, err)

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("aggregated task not processed")
		}
		select {
		case err := <-errCh:
			require.NoError(t, err)
		default:
		}
		assert.EqualValues(t, 1, calls.Load())
	})
}

func TestSpfyRecurringTaskMiddlewareReenqueuesAndDeleteStops(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()
		client := broker.Client()

		var attempts atomic.Int32
		done := make(chan struct{}, 2)

		server := broker.Server(asynq.Config{Concurrency: 1})
		server.Use(SelfReschedulingTaskMiddleware(client, inspector))
		defer server.Shutdown()

		require.NoError(t, server.Start(asynq.HandlerFunc(func(_ context.Context, _ *asynq.Task) error {
			if attempts.Add(1) <= 2 {
				done <- struct{}{}
			}
			return nil
		})))

		info, err := UpsertRecurringTask(t.Context(), client, inspector, RecurringTaskSpec[string]{
			Key:      "job",
			Task:     asynq.NewTask("recurring", []byte("payload")),
			Interval: 50 * time.Millisecond,
		})
		require.NoError(t, err)
		require.NotEmpty(t, info.ID)

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("initial recurring task was not processed")
		}

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("recurring task was not re-enqueued")
		}

		deleted, err := DeleteRecurringTask(t.Context(), inspector, "job")
		require.NoError(t, err)
		require.GreaterOrEqual(t, deleted, 0)

		current := attempts.Load()
		time.Sleep(150 * time.Millisecond)
		assert.Equal(t, current, attempts.Load())
	})
}

func TestSpfyInspectorListsPendingScheduledAndGroups(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()

		_, err := broker.Client().Enqueue(asynq.NewTask("pending", nil), asynq.Retention(time.Hour))
		require.NoError(t, err)
		_, err = EnqueueIn(broker.Client(), time.Minute, asynq.NewTask("scheduled", nil), asynq.Retention(time.Hour))
		require.NoError(t, err)
		_, err = broker.Client().Enqueue(asynq.NewTask("grouped", nil), asynq.Group("emails"))
		require.NoError(t, err)

		pending, err := inspector.ListPendingTasks("default")
		require.NoError(t, err)
		require.Len(t, pending, 1)
		assert.Equal(t, "pending", pending[0].Type)

		scheduled, err := inspector.ListScheduledTasks("default")
		require.NoError(t, err)
		require.Len(t, scheduled, 1)
		assert.Equal(t, "scheduled", scheduled[0].Type)

		groups, err := inspector.Groups("default")
		require.NoError(t, err)
		require.Len(t, groups, 1)
		assert.Equal(t, "emails", groups[0].Group)
		assert.Equal(t, 1, groups[0].Size)

		queues, err := inspector.Queues()
		require.NoError(t, err)
		assert.Contains(t, queues, "default")

		info, err := inspector.GetQueueInfo("default")
		require.NoError(t, err)
		assert.Equal(t, "default", info.Queue)
		assert.Equal(t, 1, info.Pending)
		assert.Equal(t, 1, info.Scheduled)
		assert.Equal(t, 1, info.Aggregating)
		assert.Equal(t, 3, info.Size)
	})
}

func TestSpfyInspectorCanInspectFailedTasks(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()
		srv := broker.Server(asynq.Config{
			Concurrency: 1,
			RetryDelayFunc: func(_ int, _ error, _ *asynq.Task) time.Duration {
				return 25 * time.Millisecond
			},
		})
		defer srv.Shutdown()

		failed := make(chan struct{}, 1)
		require.NoError(t, srv.Start(asynq.HandlerFunc(func(_ context.Context, _ *asynq.Task) error {
			failed <- struct{}{}
			return oops.New("handler exploded")
		})))

		info, err := broker.Client().
			Enqueue(asynq.NewTask("failing", nil), asynq.MaxRetry(0), asynq.Retention(time.Hour))
		require.NoError(t, err)

		select {
		case <-failed:
		case <-time.After(3 * time.Second):
			t.Fatal("task did not fail")
		}

		waitFor(t, 3*time.Second, func() bool {
			taskInfo, err := inspector.GetTaskInfo(info.Queue, info.ID)
			if err != nil || taskInfo.LastErr == "" {
				return false
			}
			archived, err := inspector.ListArchivedTasks(info.Queue)
			return err == nil && len(archived) == 1 && archived[0].LastErr != ""
		})
	})
}

func TestSpfyInspectorArchiveRunAndBulkOperations(t *testing.T) {
	t.Parallel()
	runSpfyBackendMatrix(t, func(t *testing.T, broker Broker) {
		t.Helper()
		inspector := broker.Inspector()

		pendingInfo, err := broker.Client().Enqueue(asynq.NewTask("archive-me", nil), asynq.Retention(time.Hour))
		require.NoError(t, err)
		require.NoError(t, inspector.ArchiveTask(pendingInfo.Queue, pendingInfo.ID))

		archived, err := inspector.ListArchivedTasks(pendingInfo.Queue)
		require.NoError(t, err)
		require.Len(t, archived, 1)

		require.NoError(t, inspector.RunTask(pendingInfo.Queue, pendingInfo.ID))

		pending, err := inspector.ListPendingTasks(pendingInfo.Queue)
		require.NoError(t, err)
		require.Len(t, pending, 1)
		assert.Equal(t, pendingInfo.ID, pending[0].ID)

		_, err = EnqueueIn(broker.Client(), time.Hour, asynq.NewTask("sched-1", nil), asynq.Retention(time.Hour))
		require.NoError(t, err)
		_, err = EnqueueIn(broker.Client(), time.Hour, asynq.NewTask("sched-2", nil), asynq.Retention(time.Hour))
		require.NoError(t, err)
		require.NoError(t, inspector.PauseQueue("default"))
		info, err := inspector.GetQueueInfo("default")
		require.NoError(t, err)
		assert.True(t, info.Paused)
		require.NoError(t, inspector.UnpauseQueue("default"))

		if n, err := inspector.RunAllScheduledTasks("default"); err != nil || n != 2 {
			t.Fatalf("RunAllScheduledTasks = (%d, %v), want (2, nil)", n, err)
		}

		scheduled, err := inspector.ListScheduledTasks("default")
		require.NoError(t, err)
		require.Empty(t, scheduled)

		info1, err := EnqueueIn(
			broker.Client(),
			time.Hour,
			asynq.NewTask("delete-archived-1", nil),
			asynq.Retention(time.Hour),
		)
		require.NoError(t, err)
		info2, err := EnqueueIn(
			broker.Client(),
			time.Hour,
			asynq.NewTask("delete-archived-2", nil),
			asynq.Retention(time.Hour),
		)
		require.NoError(t, err)
		require.NoError(t, inspector.ArchiveTask(info1.Queue, info1.ID))
		require.NoError(t, inspector.ArchiveTask(info2.Queue, info2.ID))
		if n, err := inspector.DeleteAllArchivedTasks("default"); err != nil || n != 2 {
			t.Fatalf("DeleteAllArchivedTasks = (%d, %v), want (2, nil)", n, err)
		}

		queues, err := inspector.Queues()
		require.NoError(t, err)
		assert.Contains(t, queues, "default")
	})
}

func runSpfyBackendMatrix(t *testing.T, fn func(t *testing.T, broker Broker)) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	for _, tc := range spfyBackendCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			broker := tc.build(t)
			fn(t, broker)
		})
	}
}

func spfyBackendCases(t *testing.T) []spfyBackendCase {
	t.Helper()
	return []spfyBackendCase{
		{
			name: "in-memory",
			build: func(t *testing.T) Broker {
				t.Helper()
				return newSpfyBrokerForTest(t, func(cfg *config.Config) {
					storeConfig, _ := cfg.StateStores.Store(cfg.StateStores.Task.Config)
					storeConfig.Enabled = false
					cfg.StateStores.Set(cfg.StateStores.Task.Config, storeConfig)
					cfg.PubSub.Enabled = false
				})
			},
		},
	}
}

func newSpfyBrokerForTest(t *testing.T, mutate func(*config.Config)) Broker {
	t.Helper()
	return newSpfyBrokerForTestWithOptions(t, mutate, nil)
}

func newSpfyBrokerForTestWithOptions(
	t *testing.T,
	mutateRuntimeConfig func(*config.Config),
	mutateSpfyConfig func(*SpfyConfig),
) Broker {
	t.Helper()

	cfg := config.DefaultConfig()
	mutateRuntimeConfig(&cfg)

	injector := do.New()
	do.ProvideValue(injector, t.Context())
	do.ProvideValue(injector, cfg)
	do.ProvideValue(injector, otpkilog.GetDefaultLogger(io.Discard, nil))
	do.ProvideValue[*outboundtls.Policy](injector, nil)
	spfydep.Package(injector)

	stateStore := do.MustInvokeNamed[spfystate.Store[[]byte]](injector, cfg.StateStores.Task.Config)
	pubSub := do.MustInvoke[spfypubsub.Backend](injector)

	spfyConfig := SpfyConfig{
		StateStore:     stateStore,
		PubSub:         pubSub,
		WorkerLeaseTTL: time.Second,
		PollInterval:   25 * time.Millisecond,
	}
	if mutateSpfyConfig != nil {
		mutateSpfyConfig(&spfyConfig)
	}

	broker, err := New(Config{
		Mode:          ModeSpfy,
		RuntimeConfig: cfg,
		Spfy:          spfyConfig,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = broker.Close()
		_ = pubSub.Shutdown(context.Background())
		_ = injector.Shutdown()
	})
	return broker
}
