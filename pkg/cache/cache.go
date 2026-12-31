// Package cache is the shared runtime for generated cache wrappers
// (tools/cachegen) and for hand-built local stores. wrappers produced by the
// generator delegate every hit, miss-fill, and invalidation to this package
// so the generated code stays thin and behavior stays uniform.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/otpki/otpki/pkg/spfy/anchor"
	"github.com/otpki/otpki/pkg/spfy/anchor/backends/memory"
	"github.com/otpki/otpki/pkg/spfy/pulse"
	"github.com/otpki/otpki/pkg/tenancy"
	"google.golang.org/protobuf/proto"
)

// invalidateMarkerKey suffixes a per-prefix marker key. Invalidate writes it
// after flushing so a flush always emits at least one event under the prefix
// even when no entries existed. WatchPrefixes uses that signal to flush
// caches whose entries derive from another namespace's data
const invalidateMarkerKey = "/!invalidate"

// invalidateTimeout bounds the flush inside Invalidate so a stalled backend
// cannot hang a write path
const invalidateTimeout = time.Second

// invalidatePageSize bounds each Query page during a flush
const invalidatePageSize = 256

// Store backs a generated cache wrapper. entries live at prefix/key in
// whatever anchor store it is given. two independent channels carry an
// invalidation to wherever entries might live:
//   - the store itself: Invalidate deletes every key under the prefix, so
//     peers sharing the backend observe the flush on their next read with no
//     other channel involved
//   - the pulse bus (AttachInvalidationBus): Invalidate additionally fans
//     the prefix out to every instance, and each flushes its own namespace
//     reaching instances whose caches sit on a different backend entirely
//     (per-type "local" stores, per-process memory). all of an app's caches
//     share one InvalidationBus so the fanout costs a single broker
//     subscription no matter how many caches exist
//
// then the prefix's invalidation marker is written, letting cross-prefix
// dependents follow over Watch even when the flush deleted nothing. remote
// deliveries flush locally only - they never re-publish, so fanout always
// terminates after one hop.
//
// a non-positive ttl disables caching: Get always misses and Put is a no-op.
// Invalidate still runs, a disabled cache on this node does not exempt peers
// sharing the backend from being flushed.
type Store struct {
	store  anchor.Store[[]byte]
	prefix string
	ttl    time.Duration

	bus    *InvalidationBus
	cancel context.CancelFunc // peer watch goroutines
}

func New(store anchor.Store[[]byte], prefix string, ttl time.Duration) *Store {
	return &Store{store: store, prefix: prefix, ttl: ttl}
}

// NewInMemory builds a Store on a fresh local memory backend - for caches
// that are deliberately per-process rather than shared through a state store
func NewInMemory(prefix string, ttl time.Duration) *Store {
	return New(memory.New(memory.DefaultConfig(), anchor.BytesCodec{}), prefix, ttl)
}

func (c *Store) namespaced(key string) string {
	return c.prefix + "/" + key
}

// Get returns the stored envelope for key. a miss is (nil, false)
func (c *Store) Get(ctx context.Context, key string) ([]byte, bool) {
	if c.ttl <= 0 || tenancy.InTransaction(ctx) {
		return nil, false
	}
	entry, err := c.store.Get(ctx, c.namespaced(key))
	if err != nil {
		return nil, false
	}
	return entry.Value, true
}

// Put stores an already-encoded envelope. write failures are swallowed, a
// cache that cannot write degrades to a passthrough, never an outage
func (c *Store) Put(ctx context.Context, key string, value []byte) {
	if c.ttl <= 0 || tenancy.InTransaction(ctx) {
		return
	}
	_, _ = c.store.Put(ctx, c.namespaced(key), value, anchor.WriteOptions{TTL: c.ttl})
}

// InvalidateSubject is the fanout subject a prefix's invalidations publish
// on. the prefix is already keyspace-scoped so subjects stay namespaced per
// app, tenant, and test run
func InvalidateSubject(prefix string) string {
	return "cache.invalidate." + prefix
}

// AttachInvalidationBus registers this cache with the shared bus. a flush
// published by any instance flushes this cache's own entries (never
// re-publishing), which lets instances keep caches on disjoint backends and
// still converge. when caches share one backend the bus is redundant. the
// store flush already propagates, so an unattached store simply loses the
// cross-backend reach, degrading to TTL expiry on other backends
func (c *Store) AttachInvalidationBus(bus *InvalidationBus) error {
	if bus == nil {
		return nil
	}
	if err := bus.attach(c); err != nil {
		return err
	}
	c.bus = bus
	return nil
}

// Invalidate flushes every entry under this cache's prefix, writes the
// prefix's invalidation marker, and when a bus is attached fans the
// flush out so instances holding the same prefix on their own backends purge
// it too. everything is best-effort. a failed flush leaves entries to their
// TTL, which remains the staleness bound
func (c *Store) Invalidate(ctx context.Context) {
	if tenancy.AfterCommit(ctx, fmt.Sprintf("cache:%p", c), func() { c.Invalidate(tenancy.WithoutTransactionEffects(ctx)) }) {
		return
	}
	c.flush(ctx)
	if c.bus != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), invalidateTimeout)
		defer cancel()
		_ = c.bus.Publish(ctx, c.prefix)
	}
}

// flush deletes every key under the prefix then writes the invalidation
// marker. on a shared backend the deletes are the propagation,the marker
// always fires so cross-prefix dependents over Watch flush even when the
// namespace was already empty. remote deliveries use this same path. they
// flush locally and stop, never re-publishing
func (c *Store) flush(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), invalidateTimeout)
	defer cancel()
	// re-scan from the start each round rather than carrying the cursor:
	// on backends whose cursor is a numeric offset (memory, ristretto,
	// natsjetstream) deleting the page just returned shifts every later key
	// down, so an advancing cursor would skip whole pages and leave them
	// cached. re-querying stays correct under every cursor semantic since
	// each round only ever sees entries still present
	for {
		res, err := c.store.Query(ctx, anchor.Query{Prefix: c.prefix + "/", Limit: invalidatePageSize})
		if err != nil {
			break // a backend that cannot query degrades to TTL expiry
		}
		for _, e := range res.Entries {
			// per-key deletes are entries that expired or were re-Put since the
			// scan just miss or re-delete, either way TTL bounds the residue
			_ = c.store.Delete(ctx, e.Key)
		}
		if res.NextCursor == "" || len(res.Entries) == 0 {
			break
		}
	}
	// last, so watchers flush only after the namespace is actually clean.
	// empty non-nil payload bc NOT NULL stores (postgres bytea) reject a nil value
	_, _ = c.store.Put(ctx, c.prefix+invalidateMarkerKey, []byte{}, anchor.WriteOptions{})
}

// WatchPrefixes flushes this cache whenever a watched prefix's invalidation
// marker is written. it exists for caches whose entries derive from another
// namespace's data (e.g. authorization decisions over role/user rows). a
// mutation there flushes dependents without the dependent cache needing
// writers of its own. watches ride the backend's own event channel. shared
// backends propagate across processes, per-process backends keep it local.
// and an unwatchable backend degrades quietly to TTL expiry. only marker puts
// trigger a flush, so ordinary entry writes never cause thrash
func (c *Store) WatchPrefixes(ctx context.Context, peers ...string) {
	if len(peers) == 0 {
		return
	}
	ctx, c.cancel = context.WithCancel(ctx)
	for _, peer := range peers {
		marker := peer + invalidateMarkerKey
		events, err := c.store.Watch(ctx, anchor.WatchOptions{Prefix: peer + "/"})
		if err != nil {
			continue
		}
		go func() {
			for ev := range events {
				if ev.Type == anchor.EventPut && ev.Key == marker {
					c.Invalidate(ctx)
				}
			}
		}()
	}
}

// InvalidationBus multiplexes every cache's invalidation traffic over one
// broker subscription. an app runs dozens of caches and a subscription per
// cache multiplies broker consumers and connections for no gain, so
// flushes ride a single shared subject with the flushed prefix as the
// payload and the bus flushes the caches registered under it. caches may
// also declare peer dependencies (WatchPeers): a flush for the peer prefix
// flushes the dependent cache too, which replaces backend Watch for
// instances whose caches share no backend at all
type InvalidationBus struct {
	backend pulse.Backend
	subject string

	mu       sync.Mutex
	caches   map[string]map[*Store]struct{}
	watchers map[string]map[*Store]struct{}
	sub      pulse.Subscription
	err      error
	closed   bool
}

// NewInvalidationBus builds the shared fanout for an app instance. subject
// scopes the traffic (keyspace-derive it so tenants and test runs stay
// isolated). the broker subscription opens lazily on the first Attach
func NewInvalidationBus(backend pulse.Backend, subject string) *InvalidationBus {
	return &InvalidationBus{
		backend:  backend,
		subject:  subject,
		caches:   map[string]map[*Store]struct{}{},
		watchers: map[string]map[*Store]struct{}{},
	}
}

func (b *InvalidationBus) attach(c *Store) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("cache: invalidation bus is closed")
	}
	if b.caches[c.prefix] == nil {
		b.caches[c.prefix] = map[*Store]struct{}{}
	}
	b.caches[c.prefix][c] = struct{}{}
	if b.sub == nil && b.err == nil {
		sub, err := b.backend.Subscribe(context.Background(), b.subject, b.dispatch,
			pulse.SubscribeOptions{Delivery: pulse.Fanout, Reliability: pulse.Ephemeral})
		if err != nil {
			b.err = err
		} else {
			b.sub = sub
		}
	}
	return b.err
}

// WatchPeers registers c to flush whenever any of the given peer prefixes
// flush, wherever the flush originated. unlike Store.WatchPrefixes it does
// not depend on shared-backend event channels, so dependent caches converge
// on disjoint backends too
func (b *InvalidationBus) WatchPeers(c *Store, peers ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range peers {
		if b.watchers[p] == nil {
			b.watchers[p] = map[*Store]struct{}{}
		}
		b.watchers[p][c] = struct{}{}
	}
}

func (b *InvalidationBus) detach(c *Store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if set := b.caches[c.prefix]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(b.caches, c.prefix)
		}
	}
	for prefix, set := range b.watchers {
		delete(set, c)
		if len(set) == 0 {
			delete(b.watchers, prefix)
		}
	}
}

// dispatch flushes the local caches registered under the carried prefix and
// any caches watching that prefix as a dependency. remote deliveries flush
// only, never re-publish, so fanout terminates
func (b *InvalidationBus) dispatch(ctx context.Context, msg pulse.Message) error {
	b.mu.Lock()
	targets := make([]*Store, 0, len(b.caches[string(msg.Data)])+len(b.watchers[string(msg.Data)]))
	for c := range b.caches[string(msg.Data)] {
		targets = append(targets, c)
	}
	for c := range b.watchers[string(msg.Data)] {
		targets = append(targets, c)
	}
	b.mu.Unlock()
	for _, c := range targets {
		c.flush(ctx)
	}
	return nil
}

// Publish fans a flush for prefix out to every instance's bus
func (b *InvalidationBus) Publish(ctx context.Context, prefix string) error {
	return b.backend.Publish(ctx, b.subject, pulse.Message{Data: []byte(prefix)},
		pulse.PublishOptions{Reliability: pulse.Ephemeral})
}

// Shutdown closes the shared subscription; the injector calls it on app stop
func (b *InvalidationBus) Shutdown(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if b.sub == nil {
		return nil
	}
	return b.sub.Close(ctx)
}

// Close stops peer watch goroutines and detaches from the shared bus, if any
func (c *Store) Close(_ context.Context) error {
	if c.cancel != nil {
		c.cancel()
	}
	if c.bus != nil {
		c.bus.detach(c)
	}
	return nil
}

// KeyOf builds a deterministic lookup key for a method call. each argument is
// serialized with MarshalValue, separated by NUL, and hashed
func KeyOf(method string, args ...any) string {
	h := sha256.New()
	h.Write([]byte(method))
	for _, arg := range args {
		b, err := MarshalValue(arg)
		if err != nil {
			b = fmt.Append(nil, arg)
		}
		h.Write([]byte{0})
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// EncodeResults packs the non-error return values of a wrapped method into a
// single envelope for Store.Put
func EncodeResults(values ...any) ([]byte, error) {
	parts := make([][]byte, len(values))
	for i, v := range values {
		b, err := MarshalValue(v)
		if err != nil {
			return nil, err
		}
		parts[i] = b
	}
	return json.Marshal(parts)
}

// DecodeResults unpacks an envelope produced by EncodeResults. each target is
// a pointer to the corresponding result type like proto messages, proto slices,
// scalar slices, BinaryUnmarshaler types, and plain JSON types are supported.
// any error should be treated as a cache miss by the caller
func DecodeResults(data []byte, targets ...any) error {
	var parts [][]byte
	if err := json.Unmarshal(data, &parts); err != nil {
		return err
	}
	if len(parts) != len(targets) {
		return fmt.Errorf("cache envelope has %d results, want %d", len(parts), len(targets))
	}
	for i, target := range targets {
		if err := decodeInto(parts[i], target); err != nil {
			return err
		}
	}
	return nil
}

var (
	byteSliceType      = reflect.TypeFor[[]byte]()
	protoMessageType   = reflect.TypeFor[proto.Message]()
	binaryUnmarshalerT = reflect.TypeFor[encoding.BinaryUnmarshaler]()
	textUnmarshalerT   = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// MarshalValue serializes a single value. proto messages use deterministic
// binary marshal so the output is stable enough to key on. slices of
// non-bytes recurse element-wise through a [][]byte JSON envelope. everything
// else falls back to encoding/json
func MarshalValue(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	if pm, ok := v.(proto.Message); ok {
		return proto.MarshalOptions{Deterministic: true}.Marshal(pm)
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Slice && rv.Type() != byteSliceType {
		parts := make([][]byte, rv.Len())
		for i := range parts {
			b, err := MarshalValue(rv.Index(i).Interface())
			if err != nil {
				return nil, err
			}
			parts[i] = b
		}
		return json.Marshal(parts)
	}
	switch t := v.(type) {
	case []byte:
		return t, nil
	case string:
		return []byte(t), nil
	case encoding.BinaryMarshaler:
		return t.MarshalBinary()
	default:
		return json.Marshal(v)
	}
}

// decodeInto assigns the decoded value of data to *target. target must be a
// pointer to the desired result type
func decodeInto(data []byte, target any) error {
	rv := reflect.ValueOf(target)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("cache decode target must be a non-nil pointer")
	}
	elem := rv.Type().Elem()
	if elem.Kind() == reflect.Slice && elem != byteSliceType {
		var parts [][]byte
		if err := json.Unmarshal(data, &parts); err != nil {
			return err
		}
		slice := reflect.MakeSlice(elem, len(parts), len(parts))
		for i := range parts {
			ev, err := decodeElem(parts[i], elem.Elem())
			if err != nil {
				return err
			}
			slice.Index(i).Set(ev)
		}
		rv.Elem().Set(slice)
		return nil
	}
	ev, err := decodeElem(data, elem)
	if err != nil {
		return err
	}
	rv.Elem().Set(ev)
	return nil
}

func decodeElem(data []byte, t reflect.Type) (reflect.Value, error) {
	switch {
	case t == byteSliceType:
		return reflect.ValueOf(data), nil
	case t.Kind() == reflect.String:
		return reflect.ValueOf(string(data)).Convert(t), nil
	case t.Implements(protoMessageType):
		// pointer-to-struct proto (e.g. *authPB.Role)
		ptr := reflect.New(t.Elem())
		message, ok := reflect.TypeAssert[proto.Message](ptr)
		if !ok {
			return reflect.Value{}, fmt.Errorf("cache type %v is not a protobuf message", t)
		}
		if err := proto.Unmarshal(data, message); err != nil {
			return reflect.Value{}, err
		}
		return ptr, nil
	case reflect.PointerTo(t).Implements(protoMessageType):
		// value type whose pointer is a proto message
		ptr := reflect.New(t)
		message, ok := reflect.TypeAssert[proto.Message](ptr)
		if !ok {
			return reflect.Value{}, fmt.Errorf("cache type %v is not a protobuf message", t)
		}
		if err := proto.Unmarshal(data, message); err != nil {
			return reflect.Value{}, err
		}
		return ptr.Elem(), nil
	case reflect.PointerTo(t).Implements(binaryUnmarshalerT):
		ptr := reflect.New(t)
		decoder, ok := reflect.TypeAssert[encoding.BinaryUnmarshaler](ptr)
		if !ok {
			return reflect.Value{}, fmt.Errorf("cache type %v does not implement BinaryUnmarshaler", t)
		}
		if err := decoder.UnmarshalBinary(data); err != nil {
			return reflect.Value{}, err
		}
		return ptr.Elem(), nil
	case reflect.PointerTo(t).Implements(textUnmarshalerT):
		ptr := reflect.New(t)
		decoder, ok := reflect.TypeAssert[encoding.TextUnmarshaler](ptr)
		if !ok {
			return reflect.Value{}, fmt.Errorf("cache type %v does not implement TextUnmarshaler", t)
		}
		if err := decoder.UnmarshalText(data); err != nil {
			return reflect.Value{}, err
		}
		return ptr.Elem(), nil
	default:
		ptr := reflect.New(t)
		if err := json.Unmarshal(data, ptr.Interface()); err != nil {
			return reflect.Value{}, err
		}
		return ptr.Elem(), nil
	}
}
