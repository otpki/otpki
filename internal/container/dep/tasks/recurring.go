package tasks

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/samber/do/v2"
)

// RecurringSchedules checks config outside the task queue so idle jobs leave no task logs.
type RecurringSchedules struct {
	mu     sync.RWMutex
	checks map[string]func(context.Context) error
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *RecurringSchedules) Register(name string, check func(context.Context) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.checks == nil {
		r.checks = make(map[string]func(context.Context) error)
	}
	if _, exists := r.checks[name]; exists {
		panic("duplicate recurring schedule: " + name)
	}
	r.checks[name] = check
}

func newRecurringSchedules(i do.Injector) (*RecurringSchedules, error) {
	ctx, cancel := context.WithCancel(do.MustInvoke[context.Context](i))
	r := &RecurringSchedules{cancel: cancel, done: make(chan struct{})}
	source := do.MustInvoke[tenancy.Source](i)
	logger := do.MustInvoke[log.Logger](i)
	go func() {
		defer close(r.done)
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				r.reconcile(ctx, source, func(name string, err error) {
					logger.Error().Err(err).Str("schedule", name).Msg("checking recurring schedule")
				})
			}
		}
	}()
	return r, nil
}

func (r *RecurringSchedules) reconcile(ctx context.Context, source tenancy.Source, report func(string, error)) {
	r.mu.RLock()
	checks := make(map[string]func(context.Context) error, len(r.checks))
	maps.Copy(checks, r.checks)
	r.mu.RUnlock()
	if len(checks) == 0 {
		return
	}
	scopes, err := source.Scopes(ctx)
	if err != nil {
		report("installations", err)
		return
	}
	for _, scope := range scopes {
		scoped, err := tenancy.ContextFor(ctx, source, scope)
		if err != nil {
			report("installation", err)
			continue
		}
		for name, check := range checks {
			if ctx.Err() != nil {
				return
			}
			// one unavailable installation must not hold up checks for the rest
			bounded, cancel := context.WithTimeout(scoped, 15*time.Second)
			err := check(bounded)
			cancel()
			if err != nil && ctx.Err() == nil {
				report(name, err)
			}
		}
	}
}

func (r *RecurringSchedules) Shutdown(ctx context.Context) {
	if r.cancel == nil {
		return
	}
	r.cancel()
	select {
	case <-r.done:
	case <-ctx.Done():
	}
}
