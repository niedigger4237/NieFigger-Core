package device

import (
	"context"
	"sync"
)

// nfTimerPauseSignal broadcasts pause-manager transitions without taking
// the manager's lock. Its wait is cancellable by a specific timer expiration.
type nfTimerPauseSignal struct {
	mu sync.Mutex
	changed chan struct{}
}

func (s *nfTimerPauseSignal) init() {
	s.changed = make(chan struct{})
}

func (s *nfTimerPauseSignal) notify() {
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

func (s *nfTimerPauseSignal) wait(ctx context.Context, cancel <-chan struct{}, paused func() bool) bool {
	if ctx == nil {
		return false
	}
	for {
		if ctx.Err() != nil {
			return false
		}
		select {
		case <-cancel:
			return false
		default:
		}
		// Capture the signal before checking the atomic pause flags, so a
		// transition between the check and select cannot be lost.
		s.mu.Lock()
		changed := s.changed
		s.mu.Unlock()
		if !paused() {
			return true
		}
		select {
		case <-cancel:
			return false
		case <-ctx.Done():
			return false
		case <-changed:
		}
	}
}
