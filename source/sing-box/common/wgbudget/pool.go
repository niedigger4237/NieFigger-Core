// Package wgbudget accounts for opt-in WireGuard client generations in one Box.
package wgbudget

import (
	"context"
	"errors"
	"sync"
)

var ErrFull = errors.New("managed WireGuard tunnel limit reached: no idle tunnel available")

// A slot includes construction, suspension and shutdown. Only the owner
// may release it, after teardown. Callbacks never run under the pool lock.
type Pool struct {
	mu    sync.Mutex
	limit int
	slots map[*Slot]struct{}
}

type Slot struct {
	pool    *Pool
	reclaim func(*Slot) bool
}

func New(limit uint16) *Pool {
	if limit == 0 {
		return nil
	}
	return &Pool{limit: int(limit), slots: make(map[*Slot]struct{})}
}

func (p *Pool) Used() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.slots)
}

type contextKey struct{}

// WithLimit scopes the budget to this Box even if its parent service registry
// is reused. A zero limit leaves ordinary configurations untouched.
func WithLimit(ctx context.Context, limit uint16) context.Context {
	if limit == 0 && FromContext(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, New(limit))
}

func FromContext(ctx context.Context) *Pool {
	p, _ := ctx.Value(contextKey{}).(*Pool)
	return p
}

func (p *Pool) reserve(ctx context.Context, reclaim func(*Slot) bool) (*Slot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(p.slots) >= p.limit {
		return nil, ErrFull
	}
	s := &Slot{pool: p, reclaim: reclaim}
	p.slots[s] = struct{}{}
	return s, nil
}

func (p *Pool) Acquire(ctx context.Context, reclaim func(*Slot) bool) (*Slot, error) {
	if p == nil {
		return nil, nil
	}
	if s, err := p.reserve(ctx, reclaim); err != ErrFull {
		return s, err
	}
	p.mu.Lock()
	candidates := make([]*Slot, 0, len(p.slots))
	for slot := range p.slots {
		candidates = append(candidates, slot)
	}
	p.mu.Unlock()
	for _, candidate := range candidates {
		if ctx.Err() != nil || candidate.reclaim(candidate) {
			break
		}
	}
	// A concurrent claimant may have taken the released slot.
	return p.reserve(ctx, reclaim)
}

func (s *Slot) Release() {
	if s == nil {
		return
	}
	s.pool.mu.Lock()
	delete(s.pool.slots, s)
	s.pool.mu.Unlock()
}
