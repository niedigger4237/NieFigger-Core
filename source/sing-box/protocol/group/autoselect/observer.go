package autoselect

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

// Observer owns a fixed set of resolved members. A membership change needs a
// fresh observer so that a reused tag cannot inherit the previous proxy's RTT.
type Observer struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	plan    *observationPlan
	members []Member

	mu           sync.Mutex
	history      []sampleWindow
	stopSchedule context.CancelFunc
	startedAt    time.Time
	initialDone  bool
}

// StartObserver validates the entire plan before scheduling any network I/O.
// Results are published as probes finish. An empty Snapshot is fail closed.
func StartObserver(parent context.Context, config ObserverConfig, members []Member) (*Observer, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	plan, err := preparePlan(config, members)
	if err != nil {
		return nil, err
	}
	members = slices.Clone(members)
	if plan.Mode == Observatory && !plan.EnableConcurrency {
		slices.SortFunc(members, func(a, b Member) int { return strings.Compare(a.Tag, b.Tag) })
	}
	ctx, cancel := context.WithCancel(parent)
	o := &Observer{
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
		plan: plan, members: members, history: make([]sampleWindow, len(members)),
	}
	go o.run()
	return o, nil
}

// Close is idempotent. Wait for both dispatch and all in-flight probes.
func (o *Observer) Close() error {
	o.cancel()
	<-o.done
	return nil
}

// Refresh invalidates old observations synchronously. The dispatcher joins
// canceled workers before starting the replacement sweep.
func (o *Observer) Refresh() {
	o.mu.Lock()
	defer o.mu.Unlock()
	clear(o.history)
	o.restartLocked()
}

func (o *Observer) restartLocked() {
	o.initialDone = false
	if o.stopSchedule != nil {
		o.stopSchedule()
	}
}

// RetryUnavailable handles a long outage even when the physical interface
// stayed up. Only a failed routing attempt can request this bounded retry.
// Do not reset a healthy history just because policy filters excluded it.
func (o *Observer) RetryUnavailable() {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	if !o.initialDone || o.ctx.Err() != nil || o.plan.Interval <= time.Minute ||
		now.Sub(o.startedAt) < max(time.Minute, 2*o.plan.Timeout) {
		return
	}
	for i, m := range o.members {
		report := o.history[i].get(m.Tag, now, o.plan)
		if report.All > report.Failed {
			return
		}
	}
	// Unlike a physical network change, a retry keeps failed samples
	// until replaced so random and roundRobin cannot re-admit dead members.
	o.restartLocked()
}

func (o *Observer) probe(ctx context.Context, index int) {
	member := o.members[index]
	p := o.plan
	rtt, err := p.target.measure(ctx, member.Outbound, p.Timeout)
	if ctx.Err() != nil {
		return
	}
	if err != nil && p.control != nil {
		// As in burst health ping, a failed control means the network is
		// inconclusive. Keep existing samples only until normal expiry.
		if _, controlErr := p.control.measure(ctx, p.ConnectivityOutbound, p.Timeout); controlErr != nil {
			return
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	deadline, timed := ctx.Deadline()
	if ctx.Err() != nil || (timed && !now.Before(deadline)) {
		return
	}
	o.history[index].put(Sample{At: now, RTT: rtt, Failed: err != nil}, p.Sampling)
}

// Snapshot returns independent values in stable member order. Recheck expiry
// on reads even if a sleeping device or connectivity outage stopped all writes.
func (o *Observer) Snapshot() []Observation {
	return o.snapshot(nil)
}

// Status captures reports and the last completed sample times under one lock.
// A timestamp without a live report identifies an expired observation.
func (o *Observer) Status() ([]Observation, map[string]time.Time) {
	last := make(map[string]time.Time)
	return o.snapshot(last), last
}

func (o *Observer) snapshot(last map[string]time.Time) []Observation {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ctx.Err() != nil {
		return nil
	}
	now := time.Now()
	result := make([]Observation, 0, len(o.members))
	for i, m := range o.members {
		report := o.history[i].get(m.Tag, now, o.plan)
		if last != nil && !o.history[i].last.IsZero() {
			last[m.Tag] = o.history[i].last
		}
		if report.All > 0 {
			result = append(result, report)
		}
	}
	return result
}

// Keep a bounded ring and avoid recomputing the whole history per connection.
type sampleWindow struct {
	samples []Sample
	next    int
	cached  Observation
	expires time.Time
	last    time.Time
}

func (w *sampleWindow) put(s Sample, capacity int) {
	if w.samples == nil {
		w.samples = make([]Sample, 0, capacity)
	}
	if len(w.samples) < capacity {
		w.samples = append(w.samples, s)
	} else {
		w.samples[w.next] = s
		w.next = (w.next + 1) % capacity
	}
	w.expires = time.Time{}
	w.last = s.At
}

func (w *sampleWindow) get(tag string, now time.Time, p *observationPlan) Observation {
	if len(w.samples) == 0 || !now.After(w.expires) {
		return w.cached
	}
	// Summarize is order-independent when the input already fits the window.
	report, err := Summarize(tag, w.samples, now, p.validity, p.Sampling)
	if err != nil || report.All == 0 {
		*w = sampleWindow{last: w.last}
		return Observation{}
	}
	if p.Mode == Observatory && report.Failed == 0 {
		// Ordinary statuses have only Delay. Xray uses it as both average
		// and score. Preserve eligibility for successful sub-ms requests.
		report.Deviation = report.Average.Truncate(time.Millisecond)
		report.Average = max(report.Deviation, time.Nanosecond)
	}
	w.cached = report
	// Samples are committed in chronological order. The first live one
	// determines when the cached summary must next be recomputed.
	for i := range w.samples {
		s := w.samples[(w.next+i)%len(w.samples)]
		if expires := s.At.Add(p.validity); !expires.Before(now) {
			w.expires = expires
			break
		}
	}
	return report
}
