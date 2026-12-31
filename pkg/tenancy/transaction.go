package tenancy

import (
	"context"
	"sync"
)

// defer cache invalidations until the transaction commits
type CommitEffects struct {
	mu      sync.Mutex
	pending map[string]func()
	closed  bool
	parent  *CommitEffects
}

func NewCommitEffects(parent *CommitEffects) *CommitEffects {
	return &CommitEffects{
		pending: make(map[string]func()),
		parent:  parent,
	}
}

func (c *CommitEffects) AddEffect(name string, effect func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.pending[name] = effect
	}
}

func (c *CommitEffects) Commit() {
	// imagine this is basically like a stack of nested transactions
	// everytime a TX commits, we add the TX's effects to the parent TX's
	// CommitEffects and then clear this one out. this lets us pick up pending
	// work during the TX and then execute it in a proper order at the end
	// once everything has completed successfully
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	pending := c.pending
	c.pending = nil
	c.mu.Unlock()
	// we are closing this TX out, so we "move up the stack" with our pending ops
	for key, f := range pending {
		if c.parent != nil {
			c.parent.AddEffect(key, f)
		} else {
			// only execute this if we are the parent/root
			f()
		}
	}
}

func (c *CommitEffects) Rollback() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.pending = nil
}

type effectsKey struct{}

func WithTransactionEffects(ctx context.Context, e *CommitEffects) context.Context {
	return context.WithValue(ctx, effectsKey{}, e)
}

func InTransaction(ctx context.Context) bool {
	e, _ := ctx.Value(effectsKey{}).(*CommitEffects)
	return e != nil
}

// return true when a transaction queues or discards the effect
// return false when there is no transaction and the caller can run it now
func AfterCommit(ctx context.Context, key string, f func()) bool {
	e, _ := ctx.Value(effectsKey{}).(*CommitEffects)
	if e == nil {
		return false
	}
	e.AddEffect(key, f)
	return true
}

func WithoutTransactionEffects(ctx context.Context) context.Context {
	return context.WithValue(ctx, effectsKey{}, (*CommitEffects)(nil))
}
