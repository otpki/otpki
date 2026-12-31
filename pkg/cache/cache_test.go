package cache

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/helpers"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	"github.com/otpki/otpki/pkg/spfy/anchor/backends/memory"
	"github.com/otpki/otpki/pkg/spfy/pulse"
	pulsememory "github.com/otpki/otpki/pkg/spfy/pulse/backends/memory"
)

func freezeAt(offset time.Duration) func() {
	old := helpers.MockOffset
	helpers.MockOffset = offset
	return func() { helpers.MockOffset = old }
}

func TestKeyOf_Deterministic(t *testing.T) {
	id := uuid.Must(uuid.NewV7())
	a := KeyOf("Store.Get", id)
	b := KeyOf("Store.Get", id)
	if a != b {
		t.Fatalf("same args produced different keys: %s != %s", a, b)
	}
	if c := KeyOf("Store.Get", uuid.Must(uuid.NewV7())); c == a {
		t.Fatal("different args produced the same key")
	}
	if c := KeyOf("Store.Other", id); c == a {
		t.Fatal("different methods produced the same key")
	}
}

func TestKeyOf_ProtoArgsDeterministic(t *testing.T) {
	q := &queryPB.PaginationRequest{PageSize: 10, PageToken: "tok"}
	same := &queryPB.PaginationRequest{PageSize: 10, PageToken: "tok"}
	a, b := KeyOf("m", q), KeyOf("m", same)
	if a != b {
		t.Fatal("equal proto args produced different keys")
	}
	q2 := &queryPB.PaginationRequest{PageSize: 50}
	if KeyOf("m", q2) == KeyOf("m", q) {
		t.Fatal("distinct queries collided")
	}
}

func TestEncodeDecodeResults_RoundTrip(t *testing.T) {
	provider := &authPB.OIDCProvider{Id: uuid.Must(uuid.NewV7()).String(), Name: "kc", IssuerUrl: "https://x"}
	page := &queryPB.PaginationResponse{TotalCount: 7}
	list := []*authPB.OIDCProvider{provider, {Id: "two", Name: "n2"}}

	env, err := EncodeResults(list, page)
	if err != nil {
		t.Fatal(err)
	}
	var gotList []*authPB.OIDCProvider
	var gotPage *queryPB.PaginationResponse
	if err := DecodeResults(env, &gotList, &gotPage); err != nil {
		t.Fatal(err)
	}
	if len(gotList) != 2 || gotList[0].Name != "kc" || gotList[1].Id != "two" {
		t.Fatalf("list did not round-trip: %+v", gotList)
	}
	if gotPage.GetTotalCount() != 7 {
		t.Fatalf("page did not round-trip: %+v", gotPage)
	}
}

func TestEncodeDecodeResults_NilProto(t *testing.T) {
	var nilProvider *authPB.OIDCProvider
	env, err := EncodeResults(nilProvider)
	if err != nil {
		t.Fatal(err)
	}
	var got *authPB.OIDCProvider
	// nil marshals to empty bytes - decode should not hard-fail on an absent message
	if err := DecodeResults(env, &got); err != nil {
		t.Fatalf("nil proto failed to decode: %v", err)
	}
}

func TestDecodeResults_ArityMismatchIsError(t *testing.T) {
	env, err := EncodeResults("a", "b")
	if err != nil {
		t.Fatal(err)
	}
	var one string
	if err := DecodeResults(env, &one); err == nil {
		t.Fatal("expected arity mismatch to error")
	}
}

func TestStore_InvalidateDropsAllEntries(t *testing.T) {
	ctx := context.Background()
	c := NewInMemory("test", time.Minute)
	c.Put(ctx, "k1", []byte("v1"))
	c.Put(ctx, "k2", []byte("v2"))
	if _, ok := c.Get(ctx, "k1"); !ok {
		t.Fatal("expected hit before invalidate")
	}
	c.Invalidate(ctx)
	if _, ok := c.Get(ctx, "k1"); ok {
		t.Fatal("stale entry reachable after invalidate")
	}
	if _, ok := c.Get(ctx, "k2"); ok {
		t.Fatal("stale entry reachable after invalidate")
	}
	// new writes still work and don't resurrect old entries
	c.Put(ctx, "k1", []byte("fresh"))
	got, ok := c.Get(ctx, "k1")
	if !ok || string(got) != "fresh" {
		t.Fatalf("expected fresh write after invalidate, got %q ok=%v", got, ok)
	}
}

func TestStore_InvalidateFlushesAcrossQueryPages(t *testing.T) {
	ctx := context.Background()
	c := NewInMemory("test", time.Minute)
	// span several query pages so the flush must paginate while deleting.
	// offset-cursor backends (memory, ristretto, natsjetstream) shift keys
	// down as earlier pages are deleted - a carried cursor would skip whole
	// pages and leave them cached
	const keys = invalidatePageSize*2 + 37
	for i := range keys {
		c.Put(ctx, fmt.Sprintf("k%03d", i), []byte("v"))
	}
	c.Invalidate(ctx)
	for i := range keys {
		if _, ok := c.Get(ctx, fmt.Sprintf("k%03d", i)); ok {
			t.Fatalf("entry k%03d survived a multi-page invalidate", i)
		}
	}
}

func TestStore_SharedBackendInvalidation(t *testing.T) {
	ctx := context.Background()
	backend := memory.New[[]byte](memory.DefaultConfig(), anchor.BytesCodec{})

	// two cache instances sharing a prefix AND a backend - replicas over a
	// shared state store like valkey. invalidation needs no channel: the
	// flush deletes shared keys, so the peer misses on its next read
	a := New(backend, "role", time.Minute)
	b := New(backend, "role", time.Minute)

	b.Put(ctx, "k", []byte("v"))
	if _, ok := a.Get(ctx, "k"); !ok {
		t.Fatal("shared entry must be visible to the peer")
	}

	a.Invalidate(ctx)
	if _, ok := b.Get(ctx, "k"); ok {
		t.Fatal("invalidate on a shared backend must flush the peer")
	}
}

func TestStore_InvalidateWithSeparateBackendsStaysLocal(t *testing.T) {
	ctx := context.Background()
	a := NewInMemory("role", time.Minute)
	b := NewInMemory("role", time.Minute)

	b.Put(ctx, "k", []byte("v"))
	a.Invalidate(ctx)
	if _, ok := b.Get(ctx, "k"); !ok {
		t.Fatal("invalidate on a local backend must not affect a peer")
	}
}

func TestStore_BusInvalidationReachesSeparateBackends(t *testing.T) {
	ctx := context.Background()
	backend := pulsememory.New(pulsememory.DefaultConfig())

	// two instances whose caches sit on disjoint backends - IS-local vs
	// ES-local. each gets its own bus over the shared broker, and the bus
	// carries the flush to each one's own namespace
	a := NewInMemory("role", time.Minute)
	b := NewInMemory("role", time.Minute)
	if err := a.AttachInvalidationBus(NewInvalidationBus(backend, InvalidateSubject("role"))); err != nil {
		t.Fatal(err)
	}
	if err := b.AttachInvalidationBus(NewInvalidationBus(backend, InvalidateSubject("role"))); err != nil {
		t.Fatal(err)
	}

	b.Put(ctx, "k", []byte("v"))
	a.Invalidate(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := b.Get(ctx, "k"); !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("bus invalidation must flush the peer's local backend")
}

// countingBackend tallies broker subscriptions so tests can prove N caches
// share one
type countingBackend struct {
	pulse.Backend
	mu         sync.Mutex
	subscribes int
}

func (b *countingBackend) Subscribe(ctx context.Context, subject string, h pulse.Handler, opts pulse.SubscribeOptions) (pulse.Subscription, error) {
	b.mu.Lock()
	b.subscribes++
	b.mu.Unlock()
	return b.Backend.Subscribe(ctx, subject, h, opts)
}

func (b *countingBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.subscribes
}

func TestInvalidationBus_SharesOneSubscription(t *testing.T) {
	backend := &countingBackend{Backend: pulsememory.New(pulsememory.DefaultConfig())}
	bus := NewInvalidationBus(backend, InvalidateSubject("app"))

	// every cache an app attaches rides the single shared subscription
	for _, prefix := range []string{"role", "user", "group"} {
		if err := NewInMemory(prefix, time.Minute).AttachInvalidationBus(bus); err != nil {
			t.Fatal(err)
		}
	}
	if backend.count() != 1 {
		t.Fatalf("want 1 broker subscription for 3 caches, got %d", backend.count())
	}
}

func TestInvalidationBus_FlushesOnlyThePublishedPrefix(t *testing.T) {
	ctx := context.Background()
	backend := pulsememory.New(pulsememory.DefaultConfig())
	bus := NewInvalidationBus(backend, InvalidateSubject("app"))

	role := NewInMemory("role", time.Minute)
	user := NewInMemory("user", time.Minute)
	if err := role.AttachInvalidationBus(bus); err != nil {
		t.Fatal(err)
	}
	if err := user.AttachInvalidationBus(bus); err != nil {
		t.Fatal(err)
	}

	role.Put(ctx, "k", []byte("v"))
	user.Put(ctx, "k", []byte("v"))
	if err := bus.Publish(ctx, "role"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := role.Get(ctx, "k"); !ok {
			if _, ok := user.Get(ctx, "k"); !ok {
				t.Fatal("a role flush must not touch user entries")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("published flush never reached the role cache")
}

func TestInvalidationBus_SamePrefixPeersBothFlush(t *testing.T) {
	ctx := context.Background()
	backend := pulsememory.New(pulsememory.DefaultConfig())
	bus := NewInvalidationBus(backend, InvalidateSubject("app"))

	// generated wrappers attach twice per purpose (Store + RuntimeStore)
	// under the same prefix - one flush must reach both
	a := NewInMemory("acme_pconfig", time.Minute)
	b := NewInMemory("acme_pconfig", time.Minute)
	if err := a.AttachInvalidationBus(bus); err != nil {
		t.Fatal(err)
	}
	if err := b.AttachInvalidationBus(bus); err != nil {
		t.Fatal(err)
	}

	b.Put(ctx, "k", []byte("v"))
	a.Invalidate(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := b.Get(ctx, "k"); !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("flush must reach every cache under the published prefix")
}

func TestInvalidationBus_WatchPeersFlushesDependentsAcrossBackends(t *testing.T) {
	ctx := context.Background()
	backend := pulsememory.New(pulsememory.DefaultConfig())

	// two instances on disjoint local backends. the second's derived cache
	// (e.g. auth decisions) must flush when the peer's role flush arrives
	// over the bus - no shared backend to carry a marker
	writerBus := NewInvalidationBus(backend, InvalidateSubject("app"))
	role := NewInMemory("role", time.Minute)
	if err := role.AttachInvalidationBus(writerBus); err != nil {
		t.Fatal(err)
	}

	readerBus := NewInvalidationBus(backend, InvalidateSubject("app"))
	roleB := NewInMemory("role", time.Minute)
	auth := NewInMemory("auth_policy", time.Minute)
	if err := roleB.AttachInvalidationBus(readerBus); err != nil {
		t.Fatal(err)
	}
	if err := auth.AttachInvalidationBus(readerBus); err != nil {
		t.Fatal(err)
	}
	readerBus.WatchPeers(auth, "role")

	auth.Put(ctx, "k", []byte("v"))
	role.Invalidate(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := auth.Get(ctx, "k"); !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("peer flush over the bus never reached the dependent cache")
}

func TestInvalidationBus_DetachedCacheStopsFlushing(t *testing.T) {
	ctx := context.Background()
	backend := pulsememory.New(pulsememory.DefaultConfig())
	bus := NewInvalidationBus(backend, InvalidateSubject("app"))

	c := NewInMemory("role", time.Minute)
	if err := c.AttachInvalidationBus(bus); err != nil {
		t.Fatal(err)
	}
	_ = c.Close(ctx)

	c.Put(ctx, "k", []byte("v"))
	if err := bus.Publish(ctx, "role"); err != nil {
		t.Fatal(err)
	}
	// give the dispatch a beat to (not) run, then confirm the entry survived
	time.Sleep(50 * time.Millisecond)
	if _, ok := c.Get(ctx, "k"); !ok {
		t.Fatal("a closed cache must not flush on later invalidations")
	}
}

func TestStore_RemoteFlushDoesNotRepublish(t *testing.T) {
	ctx := context.Background()
	backend := pulsememory.New(pulsememory.DefaultConfig())

	// three disjoint backends, each with its own bus. a remote-delivered
	// flush must not re-publish - otherwise invalidations echo forever
	a := NewInMemory("role", time.Minute)
	b := NewInMemory("role", time.Minute)
	c := NewInMemory("role", time.Minute)
	for _, s := range []*Store{a, b, c} {
		if err := s.AttachInvalidationBus(NewInvalidationBus(backend, InvalidateSubject("role"))); err != nil {
			t.Fatal(err)
		}
	}

	b.Put(ctx, "k", []byte("v"))
	c.Put(ctx, "k", []byte("v"))
	a.Invalidate(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, okB := b.Get(ctx, "k")
		_, okC := c.Get(ctx, "k")
		if !okB && !okC {
			return // both flushed, no echo resurrected entries
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("remote flush must propagate once and terminate")
}

func TestStore_DisabledInvalidateStillFlushesSharedNamespace(t *testing.T) {
	ctx := context.Background()
	backend := memory.New[[]byte](memory.DefaultConfig(), anchor.BytesCodec{})

	// this node caches nothing, but peer nodes sharing the backend do - a
	// write here must still flush their entries
	disabled := New(backend, "role", 0)
	peer := New(backend, "role", time.Minute)
	peer.Put(ctx, "k", []byte("v"))

	disabled.Invalidate(ctx)
	if _, ok := peer.Get(ctx, "k"); ok {
		t.Fatal("invalidate from a disabled cache must still flush the shared namespace")
	}
}

func TestStore_WatchPrefixesFlushesOnPeerInvalidate(t *testing.T) {
	ctx := context.Background()
	backend := memory.New[[]byte](memory.DefaultConfig(), anchor.BytesCodec{})

	// a derived cache flushes when its source namespace invalidates, even
	// though its own entries live under a different prefix
	derived := New(backend, "auth_policy", time.Minute)
	source := New(backend, "role", time.Minute)
	derived.WatchPrefixes(ctx, "role")

	derived.Put(ctx, "k", []byte("v"))
	source.Invalidate(ctx) // flushes role/* and writes the role marker

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := derived.Get(ctx, "k"); !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("peer invalidate never reached the watching cache")
}

func TestStore_WatchPrefixesIgnoresEntryWrites(t *testing.T) {
	ctx := context.Background()
	backend := memory.New[[]byte](memory.DefaultConfig(), anchor.BytesCodec{})

	derived := New(backend, "auth_policy", time.Minute)
	source := New(backend, "role", time.Minute)
	derived.WatchPrefixes(ctx, "role")

	derived.Put(ctx, "k", []byte("v"))
	source.Put(ctx, "other", []byte("x")) // ordinary fills must not flush peers

	if _, ok := derived.Get(ctx, "k"); !ok {
		t.Fatal("entry write flushed the watching cache")
	}
}

func TestStore_TTLExpires(t *testing.T) {
	ctx := context.Background()
	c := NewInMemory("ttl", 40*time.Millisecond)
	c.Put(ctx, "k", []byte("v"))
	if _, ok := c.Get(ctx, "k"); !ok {
		t.Fatal("expected hit")
	}
	time.Sleep(100 * time.Millisecond)
	if _, ok := c.Get(ctx, "k"); ok {
		t.Fatal("entry survived past TTL")
	}
}

func TestStore_ZeroTTLDisables(t *testing.T) {
	ctx := context.Background()
	c := NewInMemory("off", 0)
	c.Put(ctx, "k", []byte("v"))
	if _, ok := c.Get(ctx, "k"); ok {
		t.Fatal("disabled cache must never hit")
	}
}

func TestSlidingStore_PutGetDelete(t *testing.T) {
	defer freezeAt(0)()
	ctx := context.Background()
	s := NewSlidingInMemory[string](anchor.JSONCodec[string]{})
	key, err := s.Put(ctx, "session-data", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, key)
	if err != nil || got != "session-data" {
		t.Fatalf("got %q err %v", got, err)
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestSlidingStore_ExpiresPastTTL(t *testing.T) {
	defer freezeAt(0)()
	ctx := context.Background()
	s := NewSlidingInMemory[string](anchor.JSONCodec[string]{})
	key, err := s.Put(ctx, "v", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer freezeAt(61 * time.Minute)()
	if _, err := s.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound past TTL, got %v", err)
	}
}

func TestSlidingStore_GetRenewsTTL_PeekDoesNot(t *testing.T) {
	defer freezeAt(0)()
	ctx := context.Background()
	s := NewSlidingInMemory[string](anchor.JSONCodec[string]{})

	peeked, err := s.Put(ctx, "p", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Put(ctx, "g", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// at 40m (> TTL/2): Peek leaves CreatedAt alone, Get renews it
	cleanup := freezeAt(40 * time.Minute)
	if _, err := s.Peek(ctx, peeked); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, got); err != nil {
		t.Fatal(err)
	}
	cleanup()

	// at 80m: the peeked entry is past its original TTL, the renewed one lives
	defer freezeAt(80 * time.Minute)()
	if _, err := s.Get(ctx, peeked); !errors.Is(err, ErrNotFound) {
		t.Fatalf("peek renewed the entry - got %v", err)
	}
	if v, err := s.Get(ctx, got); err != nil || v != "g" {
		t.Fatalf("renewed entry should still be live - got %q err %v", v, err)
	}
}

func TestSlidingStore_RenewalBoundedByMaxTTL(t *testing.T) {
	defer freezeAt(0)()
	ctx := context.Background()
	s := NewSlidingInMemory[string](anchor.JSONCodec[string]{})
	key, err := s.Put(ctx, "v", time.Hour, 90*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// at 40m a renewal would exceed maxTTL (40m+60m > 90m) - must not renew
	cleanup := freezeAt(40 * time.Minute)
	if _, err := s.Get(ctx, key); err != nil {
		t.Fatal(err)
	}
	cleanup()
	defer freezeAt(100 * time.Minute)() // past maxTTL regardless of renewal
	if _, err := s.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("entry lived past maxTTL - got %v", err)
	}
}

func TestSlidingStore_DisabledKeepsInterface(t *testing.T) {
	ctx := context.Background()
	s := NewSlidingDisabled[string](anchor.JSONCodec[string]{})
	key, err := s.Put(ctx, "v", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if key == "" {
		t.Fatal("disabled store must still return a key")
	}
	if _, err := s.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled store must always miss - got %v", err)
	}
	if err := s.PutWithKey(ctx, "k", "v", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Peek(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled store must always miss - got %v", err)
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
}

func TestInMemory_TTLAndClear(t *testing.T) {
	defer freezeAt(0)()
	m := NewInMemoryMap[string, int]()
	m.Put("a", 1, time.Hour)
	if v, ok := m.Get("a"); !ok || v != 1 {
		t.Fatal("expected hit")
	}
	cleanup := freezeAt(2 * time.Hour)
	if _, ok := m.Get("a"); ok {
		t.Fatal("entry survived TTL")
	}
	cleanup()
	m.Put("b", 2, 0)
	m.Clear()
	if _, ok := m.Get("b"); ok {
		t.Fatal("entry survived Clear")
	}
}
