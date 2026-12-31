package cache

import (
	"container/list"
	"sync"
	"time"

	"github.com/otpki/otpki-pkg/helpers"
)

// InMemory is a bounded, expiring LRU for live objects that cannot be serialized.
// TTL alone does not bound entries for unique tokens that are never read again.
type InMemory[K comparable, V any] struct {
	mu       sync.Mutex
	items    map[K]*list.Element
	order    *list.List
	capacity int
}
type inMemoryEntry[K comparable, V any] struct {
	key       K
	value     V
	expiresAt time.Time
}

func NewInMemoryMap[K comparable, V any]() *InMemory[K, V] { return NewBoundedInMemoryMap[K, V](4096) }

func NewBoundedInMemoryMap[K comparable, V any](capacity int) *InMemory[K, V] {
	if capacity < 1 {
		panic("cache capacity must be positive")
	}
	return &InMemory[K, V]{items: map[K]*list.Element{}, order: list.New(), capacity: capacity}
}

func (m *InMemory[K, V]) Get(key K) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.items[key]
	if !ok {
		var zero V
		return zero, false
	}
	e, valid := n.Value.(inMemoryEntry[K, V])
	if !valid {
		panic("in-memory cache contains an invalid entry")
	}
	if !e.expiresAt.IsZero() && !helpers.Now().Before(e.expiresAt) {
		delete(m.items, key)
		m.order.Remove(n)
		var zero V
		return zero, false
	}
	m.order.MoveToFront(n)
	return e.value, true
}

func (m *InMemory[K, V]) Put(key K, value V, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expires time.Time
	if ttl > 0 {
		expires = helpers.Now().Add(ttl)
	}
	e := inMemoryEntry[K, V]{key, value, expires}
	if n, ok := m.items[key]; ok {
		n.Value = e
		m.order.MoveToFront(n)
		return
	}
	if len(m.items) >= m.capacity {
		n := m.order.Back()
		entry, ok := n.Value.(inMemoryEntry[K, V])
		if !ok {
			panic("in-memory cache contains an invalid entry")
		}
		delete(m.items, entry.key)
		m.order.Remove(n)
	}
	m.items[key] = m.order.PushFront(e)
}

func (m *InMemory[K, V]) Delete(key K) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n, ok := m.items[key]; ok {
		m.order.Remove(n)
		delete(m.items, key)
	}
}

func (m *InMemory[K, V]) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = map[K]*list.Element{}
	m.order.Init()
}
