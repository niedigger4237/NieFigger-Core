package route

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func nfWaitRecoveryShutdown(t *testing.T, ch <-chan struct{}, message string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(message)
	}
}

func TestNFRecoveryResetShutdownDrain(t *testing.T) {
	manager := nfRecoveryResetManager(t.Context())
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	var calls atomic.Int32
	manager.router = &nfRecoveryResetRouter{reset: func() {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}}
	resetDone := make(chan struct{})
	go func() {
		defer close(resetDone)
		manager.ResetNetwork(context.Background())
	}()
	nfWaitRecoveryShutdown(t, entered, "reset did not enter router")
	stopping := make(chan struct{})
	manager.interfaceUpdateAccess.Lock()
	manager.interfaceUpdateCancel = func() { close(stopping) }
	manager.networkResetPending = true
	manager.interfaceUpdateAccess.Unlock()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		manager.StopRecovery()
	}()
	nfWaitRecoveryShutdown(t, stopping, "shutdown did not cancel monitor request")
	select {
	case <-stopped:
		t.Fatal("shutdown returned while reset hook was active")
	default:
	}
	rejected := make(chan struct{})
	go func() {
		defer close(rejected)
		manager.ResetNetwork(context.Background())
	}()
	nfWaitRecoveryShutdown(t, rejected, "new reset was not rejected promptly")
	unblock()
	nfWaitRecoveryShutdown(t, resetDone, "active reset did not finish")
	nfWaitRecoveryShutdown(t, stopped, "shutdown did not drain reset")
	manager.StopRecovery()
	manager.ResetNetwork(context.Background())
	// No monitor or pause manager is configured: a late event must be ignored.
	manager.notifyInterfaceUpdate(nil, 0)
	manager.interfaceUpdateAccess.Lock()
	pending := manager.networkResetPending
	manager.interfaceUpdateAccess.Unlock()
	if pending || calls.Load() != 1 {
		t.Fatal("shutdown admitted another reset")
	}
}

func TestNFRecoveryResetShutdownBeforeStart(t *testing.T) {
	manager := &NetworkManager{}
	manager.StopRecovery()
	manager.ResetNetwork(context.Background())
	manager.notifyInterfaceUpdate(nil, 0)
}
