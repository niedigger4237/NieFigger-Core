package route

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
)

func nfAwaitWindowsDNSObserver(t *testing.T, o *nfWindowsDNSObserver, expected string) uint64 {
	t.Helper()
	deadline := time.Now().Add(3*time.Second)
	for {
		generation, fingerprint := o.snapshot()
		if fingerprint == expected {
			return generation
		}
		if time.Now().After(deadline) {
			t.Fatalf("observer did not publish expected context: generation=%d fingerprint=%q", generation, fingerprint)
		}
		time.Sleep(5*time.Millisecond)
	}
}

func TestNFWindowsDNSObserverTransitions(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	var value atomic.Value
	value.Store(a)
	var notify func()
	var unsubscribed atomic.Int32
	o, err := nfStartWindowsDNSObserver(func() (string, error) {
		return value.Load().(string), nil
	}, func(cb func()) (func() error, error) {
		notify = cb
		return func() error { unsubscribed.Add(1); return nil }, nil
	}, 40*time.Millisecond, 10*time.Millisecond, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	first := nfAwaitWindowsDNSObserver(t, o, a)
	notify()
	generation, fingerprint := o.snapshot()
	if generation <= first || fingerprint != "" {
		t.Fatal("callback did not immediately invalidate old generation")
	}
	second := nfAwaitWindowsDNSObserver(t, o, a)
	if second <= first {
		t.Fatal("same-network return reused old generation")
	}
	// No native callback: periodic sampling must still discover DNS-only
	// changes and failures. This is bounded polling, not immediate detection.
	value.Store(b)
	third := nfAwaitWindowsDNSObserver(t, o, b)
	if third <= second {
		t.Fatal("poll-detected change reused generation")
	}
	value.Store("")
	fourth := nfAwaitWindowsDNSObserver(t, o, "")
	if fourth <= third {
		t.Fatal("unknown network retained old generation")
	}
	value.Store(a)
	fifth := nfAwaitWindowsDNSObserver(t, o, a)
	if fifth <= third {
		t.Fatal("A-B-A transition reused generation")
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil || unsubscribed.Load() != 1 {
		t.Fatal("close is not idempotent")
	}
	closedGeneration, closedFingerprint := o.snapshot()
	notify()
	if g, f := o.snapshot(); g != closedGeneration || f != "" || closedFingerprint != "" {
		t.Fatal("late callback revived closed observer")
	}
}

func TestNFWindowsDNSObserverRejectsInFlightSample(t *testing.T) {
	a := strings.Repeat("a", 64)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	o := &nfWindowsDNSObserver{
		generation: 7, fingerprint: a, observedAt: time.Now(), maxAge: time.Hour,
		settle: time.Millisecond, wake: make(chan struct{}, 1), stop: make(chan struct{}),
		sample: func() (string, error) {
			if calls.Add(1) == 2 {
				close(entered)
				<-release
			}
			return a, nil
		},
	}
	done := make(chan struct{})
	go func() { defer close(done); o.refresh() }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		<-done
		t.Fatal("second sample was not reached")
	}
	o.invalidate()
	close(release)
	<-done
	if g, f := o.snapshot(); g != 8 || f != "" {
		t.Fatal("stale in-flight sample published after notification")
	}
}

func TestNFWindowsDNSObserverUnstableAndExpired(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	var calls int
	o := &nfWindowsDNSObserver{
		generation: 1, fingerprint: a, observedAt: time.Now(), maxAge: time.Hour,
		settle: time.Millisecond, wake: make(chan struct{}, 1), stop: make(chan struct{}),
		sample: func() (string, error) {
			calls++
			if calls == 1 { return a, nil }
			return b, nil
		},
	}
	o.refresh()
	if g, f := o.snapshot(); g != 2 || f != "" {
		t.Fatal("inconsistent consecutive samples admitted")
	}
	o.fingerprint = a
	o.observedAt = time.Now().Add(-2*time.Hour)
	if g, f := o.snapshot(); g != 3 || f != "" {
		t.Fatal("expired snapshot admitted")
	}
}

func TestNFWindowsDNSObserverSubscriptionFailure(t *testing.T) {
	want := errors.New("subscription failed")
	var cleanup, samples atomic.Int32
	var notify func()
	o, err := nfStartWindowsDNSObserver(func() (string, error) {
		samples.Add(1)
		return "", nil
	}, func(cb func()) (func() error, error) {
		notify = cb
		return func() error { cleanup.Add(1); return nil }, want
	}, time.Second, time.Millisecond, 3*time.Second)
	if o != nil || !errors.Is(err, want) || cleanup.Load() != 1 || samples.Load() != 0 {
		t.Fatal("failed subscription did not roll back")
	}
	notify()
}

func TestNFWindowsDNSObserverNativeLifecycle(t *testing.T) {
	monitor, err := tun.NewNetworkUpdateMonitor(log.NewNOPFactory().Logger())
	if err != nil {
		t.Fatal(err)
	}
	if err := monitor.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { if err := monitor.Close(); err != nil { t.Error(err) } }()
	o, err := nfNewWindowsDNSObserver(monitor, func() []string { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	deadline := time.Now().Add(3*time.Second)
	for {
		_, fingerprint := o.snapshot()
		if fingerprint != "" {
			if !nfValidWindowsDNSFingerprint(fingerprint) {
				t.Fatal("invalid native fingerprint")
			}
			t.Log("PASS native Windows observer published stable fingerprint")
			break
		}
		if time.Now().After(deadline) {
			t.Log("native observer registered; physical identity unavailable on this host")
			break
		}
		time.Sleep(20*time.Millisecond)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if _, fingerprint := o.snapshot(); fingerprint != "" {
		t.Fatal("native observer retained identity after close")
	}
	t.Log("PASS native route/interface/unicast subscription lifecycle")
}
