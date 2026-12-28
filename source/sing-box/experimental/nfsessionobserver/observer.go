// Package nfsessionobserver records independent, read-only diagnostic observations.
// It makes no network calls, does not own connections, and cannot change routes.
package nfsessionobserver

import (
	"errors"
	"sync"
	"time"
)

// Source identifies the provider of a diagnostic observation, not a route.
type Source uint8

const (
	MASQUE    Source = 1
	WireGuard Source = 2
)

var (
	ErrInvalidMaxAge = errors.New("observation maximum age must be positive")
	ErrUnknownSource = errors.New("unknown diagnostic source")
)

type State string

const (
	NotObserved State = "not_observed"
	Pending     State = "pending"
	Present     State = "present"
	Absent      State = "absent"
	Expired     State = "expired"
)

// View describes whether a diagnostic result was obtained. Present does not
// mean a transport is ready, authenticated, reachable, or carrying traffic.
// StartedAt is the local request time, not a provider's session timestamp.
type View struct {
	State       State
	StartedAt   time.Time
	CompletedAt time.Time
}

// Report is one copy of the local observation ledger, not an atomic
// cross-protocol network snapshot or a connectivity verdict.
type Report struct {
	MASQUE    View
	WireGuard View
}

// Ticket is an opaque, single-use reference to a local observation request.
// A newer request or Reset invalidates the older ticket.
type Ticket struct {
	source  Source
	request *request
}

type request struct {
	startedAt time.Time
}

type slot struct {
	view    View
	pending *request
}

// Observer is safe to use concurrently. Construct it with New.
// It does not invoke providers, store their credentials, or execute actions.
type Observer struct {
	mu     sync.Mutex
	maxAge time.Duration
	now    func() time.Time
	slots  [2]slot
}

func New(maxAge time.Duration) (*Observer, error) {
	if maxAge <= 0 {
		return nil, ErrInvalidMaxAge
	}
	return &Observer{
		maxAge: maxAge,
		now:    time.Now,
		slots:  [2]slot{{view: View{State: NotObserved}}, {view: View{State: NotObserved}}},
	}, nil
}

func sourceIndex(source Source) (int, error) {
	switch source {
	case MASQUE:
		return 0, nil
	case WireGuard:
		return 1, nil
	default:
		return 0, ErrUnknownSource
	}
}

// Begin registers the start of a local diagnostic read. While a fresh request
// is pending, the previous observation is no longer presented as current.
func (o *Observer) Begin(source Source) (Ticket, error) {
	idx, err := sourceIndex(source)
	if err != nil {
		return Ticket{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	req := &request{startedAt: o.now()}
	o.slots[idx] = slot{
		view:    View{State: Pending, StartedAt: req.startedAt},
		pending: req,
	}
	return Ticket{source: source, request: req}, nil
}

// Complete records whether the independently read diagnostic result was
// available. It returns false for invalid, expired, superseded, foreign, or
// already completed tickets. It deliberately accepts no transport status.
func (o *Observer) Complete(ticket Ticket, available bool) bool {
	idx, err := sourceIndex(ticket.source)
	if err != nil || ticket.request == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	now := o.now()
	s := &o.slots[idx]
	o.expire(s, now)
	if s.pending != ticket.request {
		return false
	}
	s.pending = nil
	s.view.CompletedAt = now
	s.view.State = Absent
	if available {
		s.view.State = Present
	}
	return true
}

// Reset invalidates observations and pending requests for only one source.
// It has no effect on the provider, other source, or any underlying session.
func (o *Observer) Reset(source Source) error {
	idx, err := sourceIndex(source)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	o.slots[idx] = slot{view: View{State: NotObserved}}
	return nil
}

// Snapshot returns a value copy. The age is measured from Begin, so a slow
// read cannot make an old observation look new. Once expired, a view remains
// expired even if the clock moves backward.
func (o *Observer) Snapshot() Report {
	o.mu.Lock()
	defer o.mu.Unlock()

	now := o.now()
	for i := range o.slots {
		o.expire(&o.slots[i], now)
	}
	return Report{
		MASQUE:    o.slots[0].view,
		WireGuard: o.slots[1].view,
	}
}

// expire requires o.mu to be held.
func (o *Observer) expire(s *slot, now time.Time) {
	switch s.view.State {
	case Pending, Present, Absent:
		age := now.Sub(s.view.StartedAt)
		if age < 0 || age >= o.maxAge || (!s.view.CompletedAt.IsZero() && now.Before(s.view.CompletedAt)) {
			s.view.State = Expired
			s.pending = nil
		}
	}
}
