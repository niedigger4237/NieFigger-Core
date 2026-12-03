package device

import (
	"sync"
	"sync/atomic"
	"time"
)

// Detection only: no timer, I/O, transport mutation or recovery goroutine.
const (
	nfHandshakeMinAge     = 30 * time.Second
	nfHandshakeMinRetries = 5
	nfHandshakeMaxGap     = 60 * time.Second
)

type nfHandshakeDetector struct {
	mu sync.Mutex
	active atomic.Bool
	first, last time.Time
	retries int
	reported bool
	epoch uint64
	nextRecovery time.Time
	recoveryAttempts int
	reopened bool
	freshResolve bool
	restartFresh bool
	restartAwaiting atomic.Bool
	exhaustedUntil time.Time
}

// Preserve monotonic age for failure evidence; a long wall-clock gap
// (including device suspend) invalidates stale evidence conservatively.
func nfHandshakeGap(now, last time.Time) bool {
	return now.Before(last) || now.Sub(last) > nfHandshakeMaxGap ||
		now.Round(0).Sub(last.Round(0)) > nfHandshakeMaxGap ||
		now.Round(0).Before(last.Round(0))
}

func nfRecoveryBackoff(attempt int) time.Duration {
	switch attempt {
	case 0:
		return time.Minute
	case 1:
		return 2*time.Minute
	case 2:
		return 4*time.Minute
	default:
		return 5*time.Minute
	}
}

func (d *nfHandshakeDetector) observeCandidate(now time.Time, retry bool) (int, time.Duration, uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.first.IsZero() || d.failureGapLocked(now) {
		d.exhaustedUntil = time.Time{}
		d.first = now
		d.retries = 0
		d.reported = false
		d.nextRecovery = time.Time{}
		d.recoveryAttempts = 0
		d.reopened = false
		d.freshResolve = false
		d.epoch++
		if d.epoch == 0 { d.epoch++ }
	}
	if !retry { d.exhaustedUntil = time.Time{} }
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

func (d *nfHandshakeDetector) observe(now time.Time, retry bool) (int, time.Duration, bool) {
	retries, age, epoch := d.observeCandidate(now, retry)
	return retries, age, epoch != 0
}

func (d *nfHandshakeDetector) isCandidate(epoch uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return epoch != 0 && d.active.Load() && d.reported && d.epoch == epoch
}

func (d *nfHandshakeDetector) markReopened(epoch uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if epoch == 0 || !d.active.Load() || !d.reported || d.epoch != epoch { return false }
	d.reopened = true
	d.freshResolve = true
	return true
}

func (d *nfHandshakeDetector) reset() bool {
	if !d.active.Load() { return false }
	d.mu.Lock()
	defer d.mu.Unlock()
	confirmed := d.active.Load() && d.reopened
	d.restartFresh = false
	d.exhaustedUntil = time.Time{}
	d.reopened = false
	d.freshResolve = false
	d.first = time.Time{}
	d.last = time.Time{}
	d.retries = 0
	d.reported = false
	d.nextRecovery = time.Time{}
	d.recoveryAttempts = 0
	d.active.Store(false)
	return confirmed
}

// Configure before starting peers. The current migration only reports
// candidates; it deliberately does not enable any corrective operation.
func (device *Device) EnableNieFiggerHandshakeDetection(enabled bool) {
	device.nfHandshakeDetectionEnabled.Store(enabled)
}

func (peer *Peer) nfObserveHandshake(retry bool) {
	if !peer.timersActive() || !peer.device.nfHandshakeDetectionEnabled.Load() {
		return
	}
	if peer.device.nfRecoveryPaused() {
		// Paused retries are not positive failure evidence. Keep a live
		// continuation ticket for the verified wake/lease-expiry path.
		return
	}
	if retries, age, epoch := peer.nfHandshake.observeCandidate(time.Now(), retry); epoch != 0 {
		peer.device.log.Verbosef("NieFigger handshake detector: recovery candidate (at least %d retries, elapsed %d s)", retries, int(age.Seconds()))
		peer.device.nfScheduleHandshakeRecovery(peer, epoch)
	}
}

// Refill only live failure evidence on a verified underlay recovery.
// Invalidate queued candidates but preserve the failure age/retry count.
func (d *nfHandshakeDetector) refill(now time.Time) bool {
	if !d.active.Load() {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.first.IsZero() || d.failureGapLocked(now) {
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

// Consume at most once for the current failure episode.
func (d *nfHandshakeDetector) takeFreshResolve() bool {
	if !d.active.Load() { return false }
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() { return false }
	if d.restartFresh {
		d.restartFresh = false
		d.freshResolve = false
		return true
	}
	if !d.freshResolve || !d.reopened || !d.reported { return false }
	d.freshResolve = false
	return true
}

func (d *nfHandshakeDetector) candidateAge(epoch uint64, now time.Time) (time.Duration, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if epoch == 0 || d.epoch != epoch || !d.active.Load() || !d.reported ||
		d.first.IsZero() || nfHandshakeGap(now, d.last) {
		return 0, false
	}
	return now.Sub(d.first), true
}

// An explicitly armed quiet period is not ordinary idle. Never accept a
// clock reversal, even while a continuation ticket is pending.
func (d *nfHandshakeDetector) failureGapLocked(now time.Time) bool {
	return now.Before(d.last) || now.Round(0).Before(d.last.Round(0)) ||
		(d.exhaustedUntil.IsZero() && nfHandshakeGap(now,d.last))
}

func (d *nfHandshakeDetector) armRestartFreshResolve() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.restartFresh = true
	d.active.Store(true)
}

func (d *nfHandshakeDetector) armRestartConfirmation() { d.restartAwaiting.Store(true) }
func (d *nfHandshakeDetector) confirmRestart() bool { return d.restartAwaiting.CompareAndSwap(true,false) }
func (d *nfHandshakeDetector) cancelRestartConfirmation() { d.restartAwaiting.Store(false) }

func (d *nfHandshakeDetector) armExhausted(now time.Time) (time.Duration,bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.first.IsZero() || d.failureGapLocked(now) { return 0,false }
	if d.exhaustedUntil.IsZero() {
		d.exhaustedUntil = now.Add(max(nfRecoveryMinInterval,d.nextRecovery.Sub(now)))
	}
	return max(0,d.exhaustedUntil.Sub(now)),true
}

func (d *nfHandshakeDetector) exhaustedDelay(now time.Time) (time.Duration,bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() || d.failureGapLocked(now) { return 0,false }
	return max(0,d.exhaustedUntil.Sub(now)),true
}

func (d *nfHandshakeDetector) resumeExhausted(now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() || d.failureGapLocked(now) || now.Before(d.exhaustedUntil) { return false }
	d.exhaustedUntil = time.Time{}
	d.last = now
	return true
}

// Serialize timer publication with wake: stale callbacks cannot overwrite
// the new deadline. Callbacks may only inspect atomic flags/Mod the timer.
func (d *nfHandshakeDetector) scheduleExhausted(now time.Time, minimum func() time.Duration, schedule func(time.Duration)) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() || d.failureGapLocked(now) { return false }
	schedule(max(time.Millisecond,d.exhaustedUntil.Sub(now),minimum()))
	return true
}

func (d *nfHandshakeDetector) expediteExhausted(now time.Time, schedule func(time.Duration)) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.active.Load() || d.exhaustedUntil.IsZero() || d.failureGapLocked(now) { return false }
	d.exhaustedUntil = now
	schedule(time.Millisecond)
	return true
}

// An actual ordinary initiation supersedes a quiet continuation, even
// when the recovery-only power gate blocks collecting new evidence.
func (d *nfHandshakeDetector) cancelExhausted() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.exhaustedUntil = time.Time{}
}
