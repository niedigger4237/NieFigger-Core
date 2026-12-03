package device

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestNieFiggerTimerPauseCancel(t *testing.T) {
	var signal nfTimerPauseSignal
	signal.init()
	cancel := make(chan struct{})
	entered := make(chan struct{})
	done := make(chan bool, 1)
	go func() {
		done <- signal.wait(context.Background(), cancel, func() bool {
			close(entered)
			return true
		})
	}()
	<-entered
	close(cancel)
	select {
	case active := <-done:
		if active { t.Fatal("cancelled expiration ran") }
	case <-time.After(time.Second):
		t.Fatal("cancel must not wait for wake")
	}
}

func TestNieFiggerTimerPauseWake(t *testing.T) {
	var signal nfTimerPauseSignal
	signal.init()
	var paused atomic.Bool
	paused.Store(true)
	entered := make(chan struct{}, 1)
	done := make(chan bool, 1)
	go func() {
		done <- signal.wait(context.Background(), nil, func() bool {
			select { case entered <- struct{}{}: default: }
			return paused.Load()
		})
	}()
	<-entered
	paused.Store(false)
	signal.notify()
	select {
	case active := <-done:
		if !active { t.Fatal("wake should release live expiration") }
	case <-time.After(time.Second):
		t.Fatal("lost wake")
	}
}

func TestNieFiggerTimerPauseContext(t *testing.T) {
	var signal nfTimerPauseSignal
	signal.init()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- signal.wait(ctx, nil, func() bool { return true }) }()
	cancel()
	select {
	case active := <-done:
		if active { t.Fatal("closed context must cancel timer") }
	case <-time.After(time.Second):
		t.Fatal("context cancellation blocked")
	}
}

func TestNieFiggerTimerPauseAlreadyCancelled(t *testing.T) {
	var signal nfTimerPauseSignal
	signal.init()
	cancel := make(chan struct{})
	close(cancel)
	if signal.wait(context.Background(), cancel, func() bool { return false }) {
		t.Fatal("cancelled expiration must not run even on active network")
	}
}
