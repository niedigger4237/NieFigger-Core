//go:build linux || windows || darwin

package tun

import (
	"sync"
	"time"
)

// Coalesce a burst from its first event, rather than moving the deadline
// on every subsequent event. At most one timer or one running check plus
// one requested follow-up. No timer exists while the network is quiet.
type nfInterfaceCheckSchedule struct {
	mu sync.Mutex
	timer *time.Timer
	running bool
	followup func()
	closed bool
}

// after must schedule asynchronously, as time.AfterFunc does.
func (s *nfInterfaceCheckSchedule) schedule(delay time.Duration, check func(), after func(time.Duration, func()) *time.Timer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.timer != nil || s.followup != nil {
		return false
	}
	if s.running {
		// A slow scan cannot build a queue of blocked scan goroutines.
		s.followup = func() { s.armLocked(delay, check, after) }
		return true
	}
	s.armLocked(delay, check, after)
	return true
}

func (s *nfInterfaceCheckSchedule) armLocked(delay time.Duration, check func(), after func(time.Duration, func()) *time.Timer) {
	s.timer = after(delay, func() {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		s.timer = nil
		s.running = true
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.running = false
			if next := s.followup; !s.closed && next != nil {
				s.followup = nil
				next()
			}
		}()
		check()
	})
}

func (s *nfInterfaceCheckSchedule) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *nfInterfaceCheckSchedule) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.followup = nil
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}
