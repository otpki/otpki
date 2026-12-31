package tasks

import (
	"context"
	"sync"

	"github.com/hibiken/asynq"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/services/issuance/tasklog"
	issuancetasks "github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/sdk/auth"
	spfystate "github.com/otpki/otpki/pkg/spfy/anchor"
	spfypubsub "github.com/otpki/otpki/pkg/spfy/pulse"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/samber/do/v2"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

var Package = do.Package(
	do.Lazy(newBroker),
	do.Lazy(newClient),
	do.Lazy(newInspector),
	do.Lazy(newServer),
	do.Lazy(newTaskMux),
	do.Lazy(newTaskRecorder),
	do.Lazy(newTaskLogSink),
	do.Lazy(newLifecycle),
	do.Lazy(newRecurringSchedules),
)

// newTaskRecorder writes task logs locally on issuance nodes and sends them
// over the shared pulse backend from other roles when pubsub is enabled.
func newTaskRecorder(i do.Injector) (tasklog.Recorder, error) {
	conf := do.MustInvoke[config.Config](i)
	if conf.App.IssuanceService {
		return tasklog.NewDBRecorder(do.MustInvoke[database.Querier](i)), nil
	}
	if conf.PubSub.Enabled {
		return tasklog.NewBusRecorder(do.MustInvoke[spfypubsub.Backend](i)), nil
	}
	do.MustInvoke[log.Logger](i).Warn().Msg("no database and no shared pubsub - task log events are dropped")
	return tasklog.NopRecorder{}, nil
}

// taskLogSink persists task log events published by other roles on issuance.
type taskLogSink struct {
	sub spfypubsub.Subscription
}

func newTaskLogSink(i do.Injector) (*taskLogSink, error) {
	conf := do.MustInvoke[config.Config](i)
	if !conf.App.IssuanceService || !conf.PubSub.Enabled {
		return &taskLogSink{}, nil
	}
	sub, err := do.MustInvoke[spfypubsub.Backend](i).Subscribe(
		do.MustInvoke[context.Context](i),
		tasklog.RecordSubject,
		tasklog.NewRecordHandler(do.MustInvoke[database.Querier](i)),
		spfypubsub.SubscribeOptions{Delivery: spfypubsub.WorkQueue},
	)
	if err != nil {
		return nil, err
	}
	return &taskLogSink{sub: sub}, nil
}

func newTaskMux(i do.Injector) (*asynq.ServeMux, error) {
	client := do.MustInvoke[asynqwrap.Client](i)
	inspector := do.MustInvoke[asynqwrap.Inspector](i)
	tracer := do.MustInvoke[trace.TracerProvider](i)
	propagator := do.MustInvoke[propagation.TextMapPropagator](i)
	logger := do.MustInvoke[log.Logger](i)
	rec := do.MustInvoke[tasklog.Recorder](i)
	mux := asynq.NewServeMux()
	// outermost so recovered panics still land in the durable task log
	mux.Use(tasklog.RunLogMiddleware(rec, logger))
	mux.Use(asynqwrap.RecoverTaskMiddleware(log.NewAsynqLogger(logger)))
	mux.Use(asynqwrap.TraceHandlerMiddleware(asynqwrap.TraceConfig{
		Tracer:     tracer.Tracer("asynq"),
		Propagator: propagator,
	}))
	mux.Use(asynqwrap.SelfReschedulingTaskMiddleware(client, inspector))
	mux.Use(func(next asynq.Handler) asynq.Handler {
		return asynq.HandlerFunc(func(ctx context.Context, task *asynq.Task) error {
			ctx = auth.OverrideUserPrincipal(ctx, issuancetasks.ServicePrincipal)
			return next.ProcessTask(ctx, task)
		})
	})
	return mux, nil
}

type Lifecycle struct {
	server    asynqwrap.Server
	client    asynqwrap.Client
	inspector asynqwrap.Inspector
	broker    asynqwrap.Broker
	schedules *RecurringSchedules
	sink      *taskLogSink
	once      sync.Once
}

func newBroker(i do.Injector) (asynqwrap.Broker, error) {
	conf := do.MustInvoke[config.Config](i)
	state := do.MustInvokeNamed[spfystate.Store[[]byte]](i, conf.StateStores.Task.Config)
	pubsub := do.MustInvoke[spfypubsub.Backend](i)
	return asynqwrap.New(asynqwrap.Config{
		Mode:          asynqwrap.ModeSpfy,
		RuntimeConfig: conf,
		Spfy: asynqwrap.SpfyConfig{
			StateStore:     state,
			PubSub:         pubsub,
			Scopes:         do.MustInvoke[tenancy.Source](i),
			ScopePolicy:    conf.TenantPolicy(),
			WorkerLeaseTTL: conf.StateStores.Task.TTL, // 0 keeps asynqwrap's built-in default
		},
	})
}

func newClient(i do.Injector) (asynqwrap.Client, error) {
	broker := do.MustInvoke[asynqwrap.Broker](i)
	client := broker.Client()
	tracer := do.MustInvoke[trace.TracerProvider](i)
	propagator := do.MustInvoke[propagation.TextMapPropagator](i)
	logger := do.MustInvoke[log.Logger](i)
	rec := do.MustInvoke[tasklog.Recorder](i)
	client.Use(tasklog.EnqueueLogMiddleware(rec, logger))
	client.Use(asynqwrap.TraceEnqueueMiddleware(asynqwrap.TraceConfig{
		Tracer:     tracer.Tracer("asynq"),
		Propagator: propagator,
	}))
	return client, nil
}

func newInspector(i do.Injector) (asynqwrap.Inspector, error) {
	broker := do.MustInvoke[asynqwrap.Broker](i)
	rec := do.MustInvoke[tasklog.Recorder](i)
	logger := do.MustInvoke[log.Logger](i)
	return asynqwrap.ObserveTaskDeletion(broker.Inspector(), tasklog.TaskDeletionObserver(rec, logger)), nil
}

func newServer(i do.Injector) (asynqwrap.Server, error) {
	logger := do.MustInvoke[log.Logger](i)
	conf := do.MustInvoke[config.Config](i)
	broker := do.MustInvoke[asynqwrap.Broker](i)
	// each service type drains only its own queue, the task store can be
	// shared across types, so the queue name is the isolation boundary and
	// issuance workers never pick up enrollment jobs (or vice versa)
	queues := map[string]int{}
	if conf.App.IssuanceService {
		queues[issuancetasks.IssuanceQueue] = 1
	}
	if conf.App.EnrollmentService {
		queues[issuancetasks.EnrollmentQueue] = 1
	}
	return broker.Server(asynq.Config{
		Concurrency: 4, // reasonable default
		Queues:      queues,
		ErrorHandler: asynq.ErrorHandlerFunc(func(_ context.Context, task *asynq.Task, err error) {
			logger.Error().Err(err).Str("task_type", task.Type()).Msg("task failed")
		}),
		Logger: log.NewAsynqLogger(logger),
	}), nil
}

func newLifecycle(i do.Injector) (*Lifecycle, error) {
	return &Lifecycle{
		server:    do.MustInvoke[asynqwrap.Server](i),
		client:    do.MustInvoke[asynqwrap.Client](i),
		inspector: do.MustInvoke[asynqwrap.Inspector](i),
		broker:    do.MustInvoke[asynqwrap.Broker](i),
		sink:      do.MustInvoke[*taskLogSink](i),
		schedules: do.MustInvoke[*RecurringSchedules](i),
	}, nil
}

func (l *Lifecycle) Shutdown(ctx context.Context) {
	l.once.Do(func() {
		if l.schedules != nil {
			l.schedules.Shutdown(ctx)
		}
		l.server.Shutdown()
		_ = l.client.Close()
		_ = l.inspector.Close()
		if l.sink.sub != nil {
			_ = l.sink.sub.Close(ctx)
		}
		_ = l.broker.Close()
	})
}
