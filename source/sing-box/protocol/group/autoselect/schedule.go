package autoselect

import (
	"cmp"
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"time"
)

type scheduledProbe struct {
	member int
	delay  time.Duration
}

func (o *Observer) run() {
	defer close(o.done)
	p := o.plan
	if p.Mode == Observatory && !p.EnableConcurrency {
		for {
			for i := range o.members {
				o.probe(o.ctx, i)
				if !waitFor(o.ctx, p.Interval) {
					return
				}
			}
		}
	}

	initial := make([]scheduledProbe, len(o.members))
	for i := range initial {
		initial[i].member = i
	}
	o.runBatch(o.ctx, initial, time.Now())
	if p.Mode == Observatory {
		for waitFor(o.ctx, p.Interval) {
			o.runBatch(o.ctx, initial, time.Now())
		}
		return
	}

	// Finish the initial sweep before opening the first random window.
	// Later windows cancel pending work and join workers before reusing jobs.
	period := p.Interval * time.Duration(p.Sampling)
	jobs := make([]scheduledProbe, len(o.members)*p.Sampling)
	for o.ctx.Err() == nil {
		start := time.Now()
		round, cancel := context.WithDeadline(o.ctx, start.Add(period))
		for i := range jobs {
			jobs[i] = scheduledProbe{member: i / p.Sampling, delay: time.Duration(rand.Int64N(int64(period)))}
		}
		slices.SortFunc(jobs, func(a, b scheduledProbe) int { return cmp.Compare(a.delay, b.delay) })
		o.runBatch(round, jobs, start)
		<-round.Done()
		cancel()
	}
}

// Use one dispatcher and bounded workers, with no goroutine or timer per
// pending sample. Backpressure consumes the round budget, never extra workers.
func (o *Observer) runBatch(ctx context.Context, jobs []scheduledProbe, start time.Time) {
	work := make(chan int)
	var workers sync.WaitGroup
	for range min(o.plan.Parallelism, len(jobs)) {
		workers.Go(func() {
			for index := range work {
				o.probe(ctx, index)
			}
		})
	}
	defer workers.Wait()
	defer close(work)
	for _, job := range jobs {
		if !waitFor(ctx, time.Until(start.Add(job.delay))) {
			return
		}
		select {
		case work <- job.member:
		case <-ctx.Done():
			return
		}
	}
}

func waitFor(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}
