package device

import (
	"context"
	"sync"
)

// Broadcast transitions without holding or reentering the manager lock.
type nfTimerPauseSignal struct {
	mu sync.Mutex
	changed chan struct{}
}

func (s *nfTimerPauseSignal) init() { s.changed = make(chan struct{}) }

func (s *nfTimerPauseSignal) notify() {
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

func (s *nfTimerPauseSignal) wait(ctx context.Context, cancel <-chan struct{}, paused func() bool) bool {
	if ctx == nil { return false }
	for {
		if ctx.Err() != nil { return false }
		select {
		case <-cancel: return false
		default:
		}
		s.mu.Lock()
		changed := s.changed
		s.mu.Unlock()
		if !paused() { return true }
		select {
		case <-cancel: return false
		case <-ctx.Done(): return false
		case <-changed:
		}
	}
}
