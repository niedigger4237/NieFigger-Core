package outbound

import (
	"context"
	"sync"
)

// RecoveryGenerations manages cancellation tokens for one Box lifetime.
// It starts no goroutines and performs no transport or DNS operations.
// A token is cooperative cancellation, not a publication or execution lock;
// callers must serialize side effects and check identity at commit boundaries.
type RecoveryGenerations struct {
	mu sync.Mutex
	parent context.Context
	id uint64
	cancel context.CancelFunc
	closed bool
}

func NewRecoveryGenerations(parent context.Context) *RecoveryGenerations {
	return &RecoveryGenerations{parent: parent}
}

// Begin cancels the preceding generation before issuing a new one.
func (g *RecoveryGenerations) Begin() (uint64, context.Context, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, nil, context.Canceled
	}
	if err := g.parent.Err(); err != nil {
		return 0, nil, err
	}
	if g.cancel != nil {
		g.cancel()
	}
	ctx, cancel := context.WithCancel(g.parent)
	g.cancel = cancel
	g.id++
	return g.id, ctx, nil
}

// Current is an advisory check only; it cannot make later publication atomic.
func (g *RecoveryGenerations) Current(id uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed && g.parent.Err() == nil && id != 0 && id == g.id
}

// Close permanently stops this lifetime. A replacement Box needs a new owner.
func (g *RecoveryGenerations) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	if g.cancel != nil {
		g.cancel()
		g.cancel = nil
	}
}
