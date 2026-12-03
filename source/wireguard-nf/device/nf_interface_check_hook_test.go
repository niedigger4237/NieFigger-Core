package device

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNieFiggerInterfaceCheckHookAdmission(t *testing.T) {
	now := time.Now()
	if nfRequestInterfaceCheck(nil, now) || nfRequestInterfaceCheck(context.Background(), now) {
		t.Fatal("unconfigured hook admitted")
	}
	calls := 0
	ctx, cancel := context.WithCancel(WithNieFiggerInterfaceCheck(context.Background(), func() bool {
		calls++
		return true
	}))
	defer cancel()
	if !nfRequestInterfaceCheck(ctx, now) || nfRequestInterfaceCheck(ctx, now.Add(59*time.Second)) ||
		!nfRequestInterfaceCheck(ctx, now.Add(time.Minute)) || calls != 2 {
		t.Fatalf("unexpected admission: %d", calls)
	}
	cancel()
	if nfRequestInterfaceCheck(ctx, now.Add(2*time.Minute)) || calls != 2 {
		t.Fatal("cancelled endpoint requested a scan")
	}
}

func TestNieFiggerInterfaceCheckHookCoalescedRequest(t *testing.T) {
	now := time.Now()
	calls := 0
	ctx := WithNieFiggerInterfaceCheck(context.Background(), func() bool {
		calls++
		return false
	})
	if nfRequestInterfaceCheck(ctx, now) || nfRequestInterfaceCheck(ctx, now.Add(time.Second)) || calls != 1 {
		t.Fatal("coalesced request must still consume cooldown")
	}
}

func TestNieFiggerInterfaceCheckHookConcurrent(t *testing.T) {
	now := time.Now()
	var calls atomic.Int32
	ctx := WithNieFiggerInterfaceCheck(context.Background(), func() bool {
		calls.Add(1)
		return true
	})
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); nfRequestInterfaceCheck(ctx, now) }()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent admission: %d", calls.Load())
	}
}

func TestNieFiggerInterfaceCheckHookHandoverPriority(t *testing.T) {
	var pending atomic.Bool
	ctx := WithNieFiggerRootHandover(context.Background(), pending.Load)
	if nfRootHandoverPending(nil) || nfRootHandoverPending(context.Background()) ||
		nfRootHandoverPending(ctx) {
		t.Fatal("unconfigured or idle handover blocked recovery")
	}
	pending.Store(true)
	if !nfRootHandoverPending(ctx) {
		t.Fatal("active native handover must take priority")
	}
	pending.Store(false)
	if nfRootHandoverPending(ctx) {
		t.Fatal("finished/failed handover must release priority")
	}
}

func TestNieFiggerInterfaceCheckHookPreservesCommittedRepair(t *testing.T) {
	var pending atomic.Bool
	ctx := WithNieFiggerRootHandover(context.Background(), pending.Load)
	pending.Store(true)
	if !nfRootRecoveryDeferred(ctx, false) {
		t.Fatal("new recovery must defer during native handover")
	}
	if nfRootRecoveryDeferred(ctx, true) {
		t.Fatal("generation-fenced repair must not be stranded")
	}
	pending.Store(false)
	if nfRootRecoveryDeferred(ctx, false) || nfRootRecoveryDeferred(ctx, true) {
		t.Fatal("released handover retained priority")
	}
}
