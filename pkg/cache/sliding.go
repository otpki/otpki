package cache

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/gob"
	"errors"
	"time"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki/pkg/spfy/anchor"
	"github.com/otpki/otpki/pkg/spfy/anchor/backends/memory"
)

var ErrNotFound = errors.New("cache: key not found")

// SlidingStore is a typed key/value store over an anchor byte store whose Get
// renews an entry's TTL once it is halfway expired, bounded by an absolute
// MaxExpiresAt. the renewal bookkeeping rides inside the value envelope so it
// works on any anchor backend - sessions use it for inactive/max lifetime
// semantics and token caches for slide-up-to-cap behavior.
//
// a disabled SlidingStore is the no-cache fallback. Put still returns a fresh
// key and every read misses, so callers keep working while nothing can go
// stale.
type SlidingStore[V any] struct {
	store    anchor.Store[[]byte]
	codec    anchor.Codec[V]
	disabled bool
}

type slidingEnvelope struct {
	Data         []byte
	CreatedAt    time.Time
	MaxExpiresAt time.Time
	TTL          time.Duration
}

func NewSliding[V any](store anchor.Store[[]byte], codec anchor.Codec[V]) *SlidingStore[V] {
	return &SlidingStore[V]{store: store, codec: codec}
}

// NewSlidingInMemory builds a SlidingStore on a fresh local memory backend
func NewSlidingInMemory[V any](codec anchor.Codec[V]) *SlidingStore[V] {
	return NewSliding[V](memory.New[[]byte](memory.DefaultConfig(), anchor.BytesCodec{}), codec)
}

// NewSlidingDisabled returns a SlidingStore that never persists. Put still
// returns a fresh key and reads always miss. use it when a configured cache
// TTL of 0 turns the cache off but the surrounding flow still needs the
// store interface
func NewSlidingDisabled[V any](codec anchor.Codec[V]) *SlidingStore[V] {
	return &SlidingStore[V]{codec: codec, disabled: true}
}

// Put stores data under a new random key and returns it
func (s *SlidingStore[V]) Put(ctx context.Context, data V, ttl, maxTTL time.Duration) (string, error) {
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return "", err
	}
	key := base64.URLEncoding.EncodeToString(keyBytes)
	return key, s.PutWithKey(ctx, key, data, ttl, maxTTL)
}

func (s *SlidingStore[V]) PutWithKey(ctx context.Context, key string, data V, ttl, maxTTL time.Duration) error {
	if s.disabled {
		return nil
	}
	raw, err := s.codec.Marshal(data)
	if err != nil {
		return err
	}
	now := helpers.Now()
	env := slidingEnvelope{Data: raw, CreatedAt: now, TTL: ttl}
	if maxTTL > 0 {
		env.MaxExpiresAt = now.Add(maxTTL)
	}
	return s.putEnvelope(ctx, key, env)
}

// Get returns data if the key is valid, renewing the TTL when more than half
// of it has elapsed (never past MaxExpiresAt)
func (s *SlidingStore[V]) Get(ctx context.Context, key string) (V, error) {
	return s.get(ctx, key, true)
}

// Peek returns data without renewing
func (s *SlidingStore[V]) Peek(ctx context.Context, key string) (V, error) {
	return s.get(ctx, key, false)
}

func (s *SlidingStore[V]) get(ctx context.Context, key string, renew bool) (V, error) {
	if s.disabled {
		var zero V
		return zero, ErrNotFound
	}
	entry, err := s.store.Get(ctx, key)
	if err != nil {
		var zero V
		if errors.Is(err, anchor.ErrNotFound) {
			return zero, ErrNotFound
		}
		return zero, err
	}
	if len(entry.Value) == 0 {
		return *new(V), ErrNotFound
	}

	var env slidingEnvelope
	if err := gob.NewDecoder(bytes.NewReader(entry.Value)).Decode(&env); err != nil {
		var zero V
		return zero, err
	}

	now := helpers.Now()
	if env.expired(now) {
		_ = s.store.Delete(ctx, key)
		var zero V
		return zero, ErrNotFound
	}

	if renew && env.shouldRenew(now) && env.canRenew(now) {
		env.CreatedAt = now
		if err := s.putEnvelope(ctx, key, env); err != nil {
			var zero V
			return zero, err
		}
	}

	return s.codec.Unmarshal(env.Data)
}

func (s *SlidingStore[V]) Delete(ctx context.Context, key string) error {
	if s.disabled {
		return nil
	}
	err := s.store.Delete(ctx, key)
	if err != nil && errors.Is(err, anchor.ErrNotFound) {
		return nil
	}
	return err
}

func (s *SlidingStore[V]) putEnvelope(ctx context.Context, key string, env slidingEnvelope) error {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(env); err != nil {
		return err
	}
	// the backend entry must live at least as long as the envelope permits
	backendTTL := max(env.TTL, time.Until(env.MaxExpiresAt))
	_, err := s.store.Put(ctx, key, buf.Bytes(), anchor.WriteOptions{TTL: backendTTL})
	return err
}

func (e slidingEnvelope) expired(now time.Time) bool {
	if e.TTL > 0 && now.After(e.CreatedAt.Add(e.TTL)) {
		return true
	}
	return !e.MaxExpiresAt.IsZero() && now.After(e.MaxExpiresAt)
}

func (e slidingEnvelope) shouldRenew(now time.Time) bool {
	return e.TTL > 0 && now.Sub(e.CreatedAt) > e.TTL/2
}

func (e slidingEnvelope) canRenew(now time.Time) bool {
	if e.TTL <= 0 {
		return false
	}
	if e.MaxExpiresAt.IsZero() {
		return true
	}
	return !now.Add(e.TTL).After(e.MaxExpiresAt)
}
