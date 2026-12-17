package route

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

type nfRecoveryResetRouter struct {
	adapter.Router
	reset func()
}

func (r *nfRecoveryResetRouter) ResetNetwork() { r.reset() }

func nfRecoveryResetManager(ctx context.Context) *NetworkManager {
	return &NetworkManager{
		startedCtx: ctx,
		endpoint: niefiggerEndpointManager{},
		inbound: niefiggerInboundManager{},
		outbound: niefiggerOutboundManager{},
	}
}

// Deterministic regression: the original public ResetNetwork did not hold
// resetRunAccess while invoking the router. TryLock tests that exact contract.
func TestNFRecoveryResetPublicOwnsLock(t *testing.T) {
	manager := nfRecoveryResetManager(t.Context())
	calls := 0
	manager.router = &nfRecoveryResetRouter{reset: func() {
		calls++
		if manager.resetRunAccess.TryLock() {
			manager.resetRunAccess.Unlock()
			t.Error("public reset entered router without owning reset lock")
		}
	}}
	manager.ResetNetwork(t.Context())
	if calls != 1 {
		t.Fatalf("router reset calls: %d", calls)
	}
}

func TestNFRecoveryResetConcurrent(t *testing.T) {
	manager := nfRecoveryResetManager(t.Context())
	var calls, active, overlaps atomic.Int32
	manager.router = &nfRecoveryResetRouter{reset: func() {
		if active.Add(1) != 1 {
			overlaps.Add(1)
		}
		if manager.resetRunAccess.TryLock() {
			manager.resetRunAccess.Unlock()
			overlaps.Add(1)
		}
		calls.Add(1)
		active.Add(-1)
	}}
	const count = 32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			manager.ResetNetwork(t.Context())
		}()
	}
	close(start)
	wg.Wait()
	if calls.Load() != count || overlaps.Load() != 0 {
		t.Fatalf("calls=%d overlaps=%d", calls.Load(), overlaps.Load())
	}
}

func TestNFRecoveryResetCanceledAdmission(t *testing.T) {
	lifetime, closeLifetime := context.WithCancel(t.Context())
	defer closeLifetime()
	manager := nfRecoveryResetManager(lifetime)
	var calls atomic.Int32
	manager.router = &nfRecoveryResetRouter{reset: func() { calls.Add(1) }}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	manager.resetRunAccess.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.ResetNetwork(ctx)
	}()
	cancel()
	manager.resetRunAccess.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled reset did not return")
	}
	if calls.Load() != 0 {
		t.Fatal("canceled reset performed side effects")
	}
	manager.ResetNetwork(t.Context())
	closeLifetime()
	manager.ResetNetwork(context.Background())
	if calls.Load() != 1 {
		t.Fatal("reset admitted after lifetime cancellation")
	}
}

func TestNFRecoveryResetLockedEntry(t *testing.T) {
	manager := nfRecoveryResetManager(t.Context())
	calls := 0
	manager.router = &nfRecoveryResetRouter{reset: func() { calls++ }}
	manager.resetRunAccess.Lock()
	manager.resetNetworkLocked(t.Context())
	manager.resetRunAccess.Unlock()
	if calls != 1 {
		t.Fatal("monitor-owned reset did not reach router")
	}
}
