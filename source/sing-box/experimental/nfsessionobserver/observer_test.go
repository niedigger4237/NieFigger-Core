package nfsessionobserver

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func observerWithClock(t *testing.T, maxAge time.Duration) (*Observer, *time.Time) {
	t.Helper()
	o, err := New(maxAge)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	return o, &now
}

func begin(t *testing.T, o *Observer, source Source) Ticket {
	t.Helper()
	value, err := o.Begin(source)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestIndependentObservations(t *testing.T) {
	o, now := observerWithClock(t, 5*time.Second)
	if report := o.Snapshot(); report.MASQUE.State != NotObserved || report.WireGuard.State != NotObserved {
		t.Fatalf("initial report: %+v", report)
	}
	m := begin(t, o, MASQUE)
	w := begin(t, o, WireGuard)
	*now = now.Add(time.Second)
	if !o.Complete(w, false) {
		t.Fatal("unavailable result rejected")
	}
	if report := o.Snapshot(); report.MASQUE.State != Pending || report.WireGuard.State != Absent {
		t.Fatalf("independent report: %+v", report)
	}
	if !o.Complete(m, true) {
		t.Fatal("available result rejected")
	}
	report := o.Snapshot()
	if report.MASQUE.State != Present || report.WireGuard.State != Absent {
		t.Fatalf("unexpected report: %+v", report)
	}
	report.MASQUE.State = Expired
	if o.Snapshot().MASQUE.State != Present {
		t.Fatal("copy modified ledger")
	}
}

func TestNewerRequestAndDuplicateCompletion(t *testing.T) {
	o, _ := observerWithClock(t, time.Minute)
	old := begin(t, o, MASQUE)
	current := begin(t, o, MASQUE)
	if o.Complete(old, true) || o.Snapshot().MASQUE.State != Pending {
		t.Fatal("superseded reply was accepted")
	}
	if !o.Complete(current, false) || o.Complete(current, true) {
		t.Fatal("single-use completion violated")
	}
	if o.Snapshot().MASQUE.State != Absent {
		t.Fatal("duplicate changed the accepted view")
	}
	other, _ := observerWithClock(t, time.Minute)
	foreign := begin(t, other, MASQUE)
	own := begin(t, o, MASQUE)
	if o.Complete(foreign, true) || o.Complete(Ticket{}, true) || !o.Complete(own, true) {
		t.Fatal("ticket ownership was not respected")
	}
}

func TestExpiryMeasuredFromRequestStart(t *testing.T) {
	o, now := observerWithClock(t, 5*time.Second)
	first := begin(t, o, MASQUE)
	*now = now.Add(4 * time.Second)
	if !o.Complete(first, true) || o.Snapshot().MASQUE.State != Present {
		t.Fatal("fresh observation rejected")
	}
	*now = now.Add(time.Second)
	if o.Snapshot().MASQUE.State != Expired {
		t.Fatal("late completion extended freshness")
	}
	*now = now.Add(-time.Second)
	if o.Snapshot().MASQUE.State != Expired {
		t.Fatal("expired state revived")
	}
	delayed := begin(t, o, WireGuard)
	*now = now.Add(5 * time.Second)
	if o.Complete(delayed, true) || o.Snapshot().WireGuard.State != Expired {
		t.Fatal("stale pending reply accepted")
	}
}

func TestBackwardClockCannotProduceFreshView(t *testing.T) {
	o, now := observerWithClock(t, time.Minute)
	ticket := begin(t, o, MASQUE)
	*now = now.Add(-time.Second)
	if o.Complete(ticket, true) || o.Snapshot().MASQUE.State != Expired {
		t.Fatal("backward clock accepted pending result")
	}
	ticket = begin(t, o, MASQUE)
	*now = now.Add(time.Second)
	if !o.Complete(ticket, true) {
		t.Fatal("new result rejected")
	}
	*now = now.Add(-500 * time.Millisecond)
	if o.Snapshot().MASQUE.State != Expired {
		t.Fatal("clock moved before completion")
	}
}

func TestResetOnlyInvalidatesOwnSource(t *testing.T) {
	o, _ := observerWithClock(t, time.Minute)
	m := begin(t, o, MASQUE)
	w := begin(t, o, WireGuard)
	if !o.Complete(w, true) {
		t.Fatal("WireGuard result rejected")
	}
	if err := o.Reset(MASQUE); err != nil {
		t.Fatal(err)
	}
	if o.Complete(m, true) {
		t.Fatal("pre-reset result accepted")
	}
	report := o.Snapshot()
	if report.MASQUE.State != NotObserved || report.WireGuard.State != Present {
		t.Fatalf("reset affected unrelated observation: %+v", report)
	}
	if !o.Complete(begin(t, o, MASQUE), false) {
		t.Fatal("post-reset result rejected")
	}
}

func TestInvalidArguments(t *testing.T) {
	for _, age := range []time.Duration{0, -time.Second} {
		if _, err := New(age); !errors.Is(err, ErrInvalidMaxAge) {
			t.Fatalf("unexpected error for age %s: %v", age, err)
		}
	}
	o, _ := observerWithClock(t, time.Minute)
	if _, err := o.Begin(99); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("invalid source: %v", err)
	}
	if err := o.Reset(0); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("invalid reset: %v", err)
	}
	if got := o.Snapshot(); got.MASQUE.State != NotObserved || got.WireGuard.State != NotObserved {
		t.Fatalf("invalid source altered ledger: %+v", got)
	}
}

func TestConcurrentRequestsAndSnapshots(t *testing.T) {
	o, err := New(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for _, source := range []Source{MASQUE, WireGuard, MASQUE, WireGuard} {
		workers.Add(1)
		go func(source Source) {
			defer workers.Done()
			for i := 0; i < 256; i++ {
				ticket, err := o.Begin(source)
				if err != nil {
					t.Error(err)
					return
				}
				o.Complete(ticket, i%2 == 0)
				if i%7 == 0 {
					if err := o.Reset(source); err != nil {
						t.Error(err)
						return
					}
				}
				report := o.Snapshot()
				for _, view := range []View{report.MASQUE, report.WireGuard} {
					switch view.State {
					case NotObserved:
						if !view.StartedAt.IsZero() || !view.CompletedAt.IsZero() {
							t.Error("reset view retained old timestamps")
						}
					case Pending:
						if view.StartedAt.IsZero() || !view.CompletedAt.IsZero() {
							t.Error("incomplete pending view")
						}
					case Present, Absent:
						if view.StartedAt.IsZero() || view.CompletedAt.Before(view.StartedAt) {
							t.Error("inconsistent completed view")
						}
					case Expired:
						// Expiry is conservative and may occur under a very slow runner.
					default:
						t.Errorf("invalid state: %q", view.State)
					}
				}
			}
		}(source)
	}
	workers.Wait()
}
