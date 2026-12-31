package local

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/otpki/otpki/internal/database"
	"github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/otpki/otpki/pkg/tenancy"
)

// Outbox commits publication intent alongside the PKI mutation. delivery is
// at-least-once, using a stable task ID to deduplicate
// no request to an external publisher occurs while holding a DB transaction.
type Outbox struct {
	db      database.Querier
	crypto  envcrypto.Service
	client  asynqwrap.Client
	source  tenancy.Source
	cancel  context.CancelFunc
	done    chan struct{}
	onError func(error)
}

func NewOutbox(ctx context.Context, db database.Querier, crypto envcrypto.Service, client asynqwrap.Client, source tenancy.Source, onError func(error)) *Outbox {
	ctx, cancel := context.WithCancel(ctx)
	o := &Outbox{db: db, crypto: crypto, client: client, source: source, cancel: cancel, done: make(chan struct{}), onError: onError}
	go o.run(ctx)
	return o
}

func (o *Outbox) Put(ctx context.Context, kind, queue string, payload []byte) error {
	id := tenancy.NewID()
	encrypted, err := o.crypto.EncryptWithEnvironmentToken(ctx, payload)
	if err != nil {
		return err
	}
	parsedID, err := uuid.Parse(id)
	if err != nil {
		return err
	}
	return o.db.InsertPublisherOutbox(ctx, db.InsertPublisherOutboxParams{
		Column1:   parsedID,
		TaskType:  kind,
		TaskQueue: queue,
		Payload:   encrypted,
	})
}

func (o *Outbox) Shutdown(ctx context.Context) error {
	o.cancel()
	select {
	case <-o.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (o *Outbox) run(ctx context.Context) {
	defer close(o.done)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var cursor int
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, 32)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			scopes, err := o.source.Scopes(ctx)
			if err != nil {
				o.report(err)
				continue
			}
			if len(scopes) == 0 {
				continue
			}
			for n := 0; n < min(32, len(scopes)); n++ {
				select {
				case slots <- struct{}{}:
				default:
					continue
				}
				scope := scopes[cursor%len(scopes)]
				cursor++
				wg.Go(func() {
					defer func() { <-slots }()
					scoped, err := tenancy.ContextFor(ctx, o.source, scope)
					if err != nil {
						return
					}
					scoped, cancel := context.WithTimeout(scoped, 15*time.Second)
					defer cancel()
					o.report(o.drain(scoped))
				})
			}
		}
	}
}

func (o *Outbox) report(err error) {
	if err != nil && o.onError != nil && !errors.Is(err, context.Canceled) {
		o.onError(err)
	}
}

func (o *Outbox) drain(ctx context.Context) error {
	lease := tenancy.NewID()
	// scope comes from SET LOCAL/RLS on every operation. SKIP LOCKED coordinates
	// replicas and the lease persists after this short claim transaction commits
	parsedLease, err := uuid.Parse(lease)
	if err != nil {
		return err
	}
	type entry struct {
		id, kind, queue string
		payload         []byte
	}
	rows, err := o.db.DrainPublisherOutbox(ctx, parsedLease)
	if err != nil {
		return err
	}
	entries := make([]entry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, entry{id: row.PID, kind: row.TaskType, queue: row.TaskQueue, payload: row.Payload})
	}
	for _, e := range entries {
		payload, err := o.crypto.DecryptWithEnvironmentToken(ctx, e.payload)
		if err != nil {
			return err
		}
		task := asynq.NewTask(e.kind, payload, asynq.Queue(e.queue), asynq.TaskID(e.id), asynq.Retention(24*time.Hour))
		_, err = o.client.EnqueueContext(ctx, task)
		if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
			return err
		}
		parsedID, err := uuid.Parse(e.id)
		if err != nil {
			return err
		}
		if err = o.db.DeletePublisherOutbox(ctx, db.DeletePublisherOutboxParams{ID: parsedID, LeaseToken: parsedLease}); err != nil {
			return err
		}
	}
	return nil
}
