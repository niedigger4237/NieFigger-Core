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
	if d.first.IsZero() || nfHandshakeGap(now, d.last) {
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
		peer.nfHandshake.reset()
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
	if !d.active.Load() || d.first.IsZero() || nfHandshakeGap(now, d.last) {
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
	if !d.active.Load() || !d.freshResolve || !d.reopened || !d.reported {
		return false
	}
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
