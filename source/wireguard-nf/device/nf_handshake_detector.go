package device

import (
	"sync"
	"sync/atomic"
	"time"
)

// Detection only. No timer, I/O, transport mutation or recovery goroutine.
// The state belongs to a single peer, not a profile or the whole device.
const (
	nfHandshakeMinAge     = 30 * time.Second
	nfHandshakeMinRetries = 5
	nfHandshakeMaxGap     = 60 * time.Second
)

type nfHandshakeDetector struct {
	mu       sync.Mutex
	active   atomic.Bool
	first    time.Time
	last     time.Time
	retries  int
	reported bool
	epoch    uint64
	// Backoff belongs to the active silence episode, not the native retry round.
	nextRecovery time.Time
	recoveryAttempts int
	reopened bool
	freshResolve bool
	restartFresh bool
	// Independent of rebind evidence and DNS: only a completed new session confirms Up.
	restartAwaiting atomic.Bool
	exhaustedUntil time.Time
}

// Observe a real initiation or retransmit timeout, using monotonic time.
// A new WireGuard retry round does not clear an ongoing silence episode.
func (d *nfHandshakeDetector) observe(now time.Time, retry bool) (int, time.Duration, bool) {
	retries, age, epoch := d.observeCandidate(now, retry)
	return retries, age, epoch != 0
}

// Return the exact failure episode while holding the same mutex as detection.
func (d *nfHandshakeDetector) observeCandidate(now time.Time, retry bool) (int, time.Duration, uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.first.IsZero() || now.Before(d.last) || (now.Sub(d.last) > nfHandshakeMaxGap && d.exhaustedUntil.IsZero()) {
		d.exhaustedUntil = time.Time{}
		d.nextRecovery = time.Time{}
		d.recoveryAttempts = 0
		d.reopened = false
		d.freshResolve = false
		d.epoch++
		if d.epoch == 0 {
			d.epoch++
		}
		d.first = now
		d.retries = 0
		d.reported = false
	}
	if !retry {
		d.exhaustedUntil = time.Time{}
	}
	d.last = now
	d.active.Store(true)
	if retry && d.retries < nfHandshakeMinRetries {
		d.retries++
	}
	age := now.Sub(d.first)
	if !retry || d.retries < nfHandshakeMinRetries || age < nfHandshakeMinAge || now.Before(d.nextRecovery) {
		return d.retries, age, 0
	}
	d.reported = true
	d.nextRecovery = now.Add(nfRecoveryBackoff(d.recoveryAttempts))
	if d.recoveryAttempts < 3 { d.recoveryAttempts++ }
	return d.retries, age, d.epoch
}

// A successful receive, peer stop or a newer episode invalidates queued work.
func (d *nfHandshakeDetector) isCandidate(epoch uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return epoch != 0 && d.active.Load() && d.reported && d.epoch == epoch
}

// Mark only a completed bind operation for the current failure episode.
// If a response has already reset the episode, do not claim recovery.
func (d *nfHandshakeDetector) markReopened(epoch uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if epoch == 0 || !d.active.Load() || !d.reported || d.epoch != epoch {
		return false
	}
	d.reopened = true
	d.freshResolve = true
	return true
}

// Authenticated inbound traffic, successful handshake, or stopping the
// peer ends the silence episode. No inference from elapsed idle time alone.
func (d *nfHandshakeDetector) reset() bool {
	// The healthy receive path only needs an atomic load. Do not take a
	// mutex on every authenticated data packet when no failure is tracked.
	if !d.active.Load() {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	confirmed := d.reopened && d.active.Load()
	d.restartFresh = false
	d.reopened = false
	d.freshResolve = false
	d.exhaustedUntil = time.Time{}
	d.active.Store(false)
	d.first = time.Time{}
	d.last = time.Time{}
	d.retries = 0
	d.reported = false
	return confirmed
}

// Refill the retry budget on a verified physical-network recovery, not on
// arbitrary DNS/link callbacks. Preserve evidence of an active failure, but
// invalidate queued candidates from before this event.
func (d *nfHandshakeDetector) refill(now time.Time) bool {
	if !d.active.Load() {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.first.IsZero() || now.Before(d.last) || (now.Sub(d.last) > nfHandshakeMaxGap && d.exhaustedUntil.IsZero()) {
		return false
	}
	d.epoch++
	if d.epoch == 0 {
		d.epoch++
	}
	d.nextRecovery = time.Time{}
	d.recoveryAttempts = 0
	d.reported = false
	d.reopened = false
	d.freshResolve = false
	return true
}

// Consume once, only for the live episode. Healthy traffic, stop and
// refilling the episode invalidate any unconsumed request.
func (d *nfHandshakeDetector) takeFreshResolve() bool {
	if !d.active.Load() {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() {
		return false
	}
	if d.restartFresh {
		// A restart has no old detector epoch. Consume its independent
		// request even if a new native retry round has already begun.
		d.restartFresh = false
		d.freshResolve = false
		return true
	}
	if !d.freshResolve || !d.reopened || !d.reported {
		return false
	}
	d.freshResolve = false
	return true
}

// Return a fresh candidate snapshot; idle or superseded episodes are invalid.
func (d *nfHandshakeDetector) candidateAge(epoch uint64, now time.Time) (time.Duration, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if epoch == 0 || d.epoch != epoch || !d.active.Load() || !d.reported ||
		d.first.IsZero() || now.Before(d.last) || now.Sub(d.last) > nfHandshakeMaxGap {
		return 0, false
	}
	return now.Sub(d.first), true
}

// Arm only after native retry exhaustion. The deliberate quiet period is
// part of the current failure episode, not ordinary idle time.
func (d *nfHandshakeDetector) armExhausted(now time.Time) (time.Duration, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.first.IsZero() || now.Before(d.last) ||
		(now.Sub(d.last) > nfHandshakeMaxGap && d.exhaustedUntil.IsZero()) {
		return 0, false
	}
	delay := max(nfRecoveryMinInterval, d.nextRecovery.Sub(now))
	d.exhaustedUntil = now.Add(delay)
	return delay, true
}

// Return the remaining delay without consuming the ticket. A fresh ordinary
// initiation or authenticated receive invalidates the ticket.
func (d *nfHandshakeDetector) exhaustedDelay(now time.Time) (time.Duration, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() {
		return 0, false
	}
	return max(0, d.exhaustedUntil.Sub(now)), true
}

func (d *nfHandshakeDetector) resumeExhausted(now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() || now.Before(d.exhaustedUntil) {
		return false
	}
	d.exhaustedUntil = time.Time{}
	d.last = now
	return true
}

// Arm after a successful recovery bind and before starting the peer.
// Unlike a rebind request this belongs to the restarted peer lifetime,
// so a new episode or underlay refill does not discard it. Stop or an
// authenticated response still cancels it via reset().
func (d *nfHandshakeDetector) armRestartFreshResolve() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.restartFresh = true
	d.active.Store(true)
}

// A successful recovery Up is not a successful handshake. Keep this marker
// until the native handshake-complete event, or the end of the peer lifetime.
// Ordinary authenticated receive/reset and underlay refill must not consume it.
func (d *nfHandshakeDetector) armRestartConfirmation() {
	d.restartAwaiting.Store(true)
}

func (d *nfHandshakeDetector) confirmRestart() bool {
	return d.restartAwaiting.Load() && d.restartAwaiting.CompareAndSwap(true, false)
}

func (d *nfHandshakeDetector) cancelRestartConfirmation() {
	d.restartAwaiting.Store(false)
}

// Publish timer changes under the detector mutex, so a late expiration
// cannot replace an expedited wake with an older deadline. The callbacks
// must only inspect atomic pause flags and Mod the timer (no runningLock,
// state, net or peer-map locks).
func (d *nfHandshakeDetector) scheduleExhausted(now time.Time, minimum func() time.Duration, schedule func(time.Duration)) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() {
		return false
	}
	schedule(max(time.Millisecond, d.exhaustedUntil.Sub(now), minimum()))
	return true
}

// A verified underlay/device wake releases deliberate quiet time. Keep
// the same failure episode and let the timer enforce the native rate limit.
func (d *nfHandshakeDetector) expediteExhausted(now time.Time, schedule func(time.Duration)) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() {
		return false
	}
	d.exhaustedUntil = now
	schedule(time.Millisecond)
	return true
}
