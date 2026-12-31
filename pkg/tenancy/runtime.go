package tenancy

import (
	"sync"
)

// limit concurrent work per installation within this process
// this keeps one busy tenant from using all the available workers
type Limiter struct {
	mu     sync.Mutex
	limit  int
	active map[Scope]int
}

func NewLimiter(limit int) *Limiter {
	if limit < 1 {
		panic("limit must be greater than 0")
	}
	return &Limiter{
		limit:  limit,
		active: make(map[Scope]int),
	}
}

func (l *Limiter) Acquire(s Scope) (func(), bool) {
	l.mu.Lock()
	// if we've hit the limit, try to throttle
	// by returning false
	if l.active[s] >= l.limit {
		l.mu.Unlock()
		return nil, false
	}

	// we have not hit the limit, so we can acquire
	l.active[s]++
	l.mu.Unlock()
	// ensure lock release is idempotent
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.active[s]--
			if l.active[s] == 0 {
				delete(l.active, s)
			}
		})
	}, true
}
