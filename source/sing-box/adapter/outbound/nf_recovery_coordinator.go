package outbound

import (
	"context"
	"sync"
)

// RecoveryCoordinator holds a generation and its progress across fresh
// manager leases. It creates no scheduler; callers explicitly advance it.
// Begin and Close can cancel a pass without waiting on its native callback.
// TryAdvance serializes dispatch and never waits on a busy manager.
type RecoveryCoordinator struct {
	mu sync.Mutex
	run sync.Mutex
	generations *RecoveryGenerations
	id uint64
	progress *RecoveryProgress
}

func NewRecoveryCoordinator(ctx context.Context) *RecoveryCoordinator {
	return &RecoveryCoordinator{generations: NewRecoveryGenerations(ctx)}
}

func (c *RecoveryCoordinator) Begin() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ctx, err := c.generations.Begin()
	if err != nil {
		return 0, err
	}
	c.id = id
	c.progress = NewRecoveryProgress(ctx)
	return id, nil
}

// TryAdvance returns Busy without advancing if the owner or manager is busy.
// The caller must arrange a bounded, event-driven retry. The visitor cannot
// wait for a mutator or dispatch a blocking native operation under the lease.
func (c *RecoveryCoordinator) TryAdvance(id uint64, manager *Manager, hooks RecoveryProgressHooks) (RecoveryPhaseResult, error) {
	return c.TryAdvanceChecked(id, manager, nil, hooks)
}

// TryAdvanceChecked admits a fresh leased graph before any progress effects.
// An admission rejection does not advance the generation.
func (c *RecoveryCoordinator) TryAdvanceChecked(id uint64, manager *Manager, admit func(*RecoveryGraph) error, hooks RecoveryProgressHooks) (RecoveryPhaseResult, error) {
	var result RecoveryPhaseResult
	if !c.run.TryLock() {
		return result, ErrRecoveryGraphBusy
	}
	defer c.run.Unlock()
	c.mu.Lock()
	p := c.progress
	current := c.id == id && p != nil && c.generations.Current(id)
	c.mu.Unlock()
	if !current {
		return result, context.Canceled
	}
	err := manager.TryWithRecoveryGraph(p.ctx, func(graph *RecoveryGraph) error {
		if admit != nil {
			if err := admit(graph); err != nil {
				return err
			}
		}
		var err error
		result, err = p.Pass(graph, hooks)
		return err
	})
	return result, err
}

func (c *RecoveryCoordinator) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generations.Close()
	c.progress = nil
}
