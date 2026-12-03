//go:build linux || windows || darwin

package tun

import (
	"testing"
	"time"
)

func TestNieFiggerInterfaceCheckCoalescesWithoutReset(t *testing.T) {
	var s nfInterfaceCheckSchedule
	defer s.close()
	var callbacks []func()
	var timers []*time.Timer
	after := func(delay time.Duration, run func()) *time.Timer {
		if delay != time.Second {
			t.Fatalf("unexpected delay: %v", delay)
		}
		timer := time.NewTimer(time.Hour)
		timers = append(timers, timer)
		callbacks = append(callbacks, run)
		return timer
	}
	defer func() { for _, timer := range timers { timer.Stop() } }()
	checks := 0
	var check func()
	check = func() {
		checks++
		if checks == 1 {
			if !s.schedule(time.Second, check, after) { t.Fatal("event during check lost") }
			for i := 0; i < 1000; i++ {
				if s.schedule(time.Second, check, after) { t.Fatal("slow scan queued multiple follow-ups") }
			}
			if len(callbacks) != 1 { t.Fatal("follow-up timer armed before scan completed") }
		}
	}
	if !s.schedule(time.Second, check, after) { t.Fatal("first event lost") }
	for i := 0; i < 1000; i++ {
		if s.schedule(time.Second, check, after) { t.Fatal("burst moved pending deadline") }
	}
	if len(callbacks) != 1 { t.Fatal("more than one pending check") }
	callbacks[0]()
	if checks != 1 || len(callbacks) != 2 { t.Fatal("follow-up not scheduled") }
	callbacks[1]()
	if checks != 2 || s.timer != nil { t.Fatal("quiet network must have no pending timer") }
}

func TestNieFiggerInterfaceCheckCloseCancels(t *testing.T) {
	var s nfInterfaceCheckSchedule
	var fire func()
	after := func(_ time.Duration, run func()) *time.Timer {
		fire = run
		return time.NewTimer(time.Hour)
	}
	check := func() { t.Fatal("closed monitor ran queued check") }
	if !s.schedule(time.Second, check, after) { t.Fatal("missing timer") }
	s.close()
	s.close()
	fire() // callback already dispatched when Close won the lock
	if s.schedule(time.Second, check, after) || !s.isClosed() || s.timer != nil {
		t.Fatal("closed monitor accepted new work")
	}
}

func TestNieFiggerInterfaceCheckCloseDuringScan(t *testing.T) {
	var s nfInterfaceCheckSchedule
	var fire func()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	count := 0
	after := func(_ time.Duration, run func()) *time.Timer {
		count++
		fire = run
		return timer
	}
	check := func() {
		if !s.schedule(time.Second, func() { t.Fatal("closed follow-up ran") }, after) {
			t.Fatal("missing follow-up")
		}
		s.close()
	}
	if !s.schedule(time.Second, check, after) { t.Fatal("missing timer") }
	fire()
	if count != 1 || s.followup != nil || s.timer != nil || s.running {
		t.Fatal("close retained queued work")
	}
}
