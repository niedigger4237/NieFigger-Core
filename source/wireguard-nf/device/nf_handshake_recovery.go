package device

import "time"

const nfRecoveryMinInterval = time.Minute

// Recovery is explicitly enabled only for eligible native UDP endpoints.
func (device *Device) EnableNieFiggerHandshakeRecovery(enabled bool) {
	device.nfHandshakeRecoveryEnabled.Store(enabled)
}

func (device *Device) nfRecoveryPaused() bool {
	manager := device.pauseManager
	return (manager != nil && (manager.IsDevicePaused() || manager.IsNetworkPaused())) ||
		nfRootIdleActive(time.Now(), device.nfRecoveryIdleUntil.Load())
}

func (device *Device) nfRecoveryLive(peer *Peer) bool {
	ctx := device.nfHandshakeRecoveryContext
	return ctx != nil && ctx.Err() == nil && device.nfHandshakeRecoveryEnabled.Load() &&
		peer != nil && peer.device == device && peer.timersActive() && !device.nfRecoveryPaused()
}

func nfRecoveryAllowed(expected, current uint64, candidate bool, last, now time.Time) bool {
	return expected == current && candidate && (last.IsZero() || now.Sub(last) >= nfRecoveryMinInterval)
}

func (device *Device) nfScheduleHandshakeRecovery(peer *Peer, epoch uint64) {
	if !device.nfRecoveryLive(peer) { return }
	generation := device.net.nfBindGeneration.Load()
	// Share admission with upstream socket-error recovery. Do not hold timer locks
	// while entering device.state or net. The caller can be a native timer.
	if !device.net.rebindPending.CompareAndSwap(false, true) { return }
	go func() {
		defer device.net.rebindPending.Store(false)
		// Rescan is asynchronous and rate-limited independently of recovery.
		if device.nfRecoveryLive(peer) && generation == device.net.nfBindGeneration.Load() {
			if _, active := peer.nfHandshake.candidateAge(epoch,time.Now()); active {
				nfRequestInterfaceCheck(device.nfHandshakeRecoveryContext,time.Now())
			}
		}
		if nfRootHandoverPending(device.nfHandshakeRecoveryContext) { return }
		if device.nfTryRecoveryRestart(peer, epoch, generation) { return }
		next, ok, attempted := device.nfRecoverBind(peer, epoch, generation, false)
		if attempted && !ok {
			// A failed open gets one bounded repair, canceled on core shutdown.
			timer := time.NewTimer(250*time.Millisecond)
			defer timer.Stop()
			select {
			case <-device.nfHandshakeRecoveryContext.Done():
				return
			case <-timer.C:
			}
			next, ok, _ = device.nfRecoverBind(peer, epoch, next, true)
		}
		if ok { peer.nfScheduleRecoveryHandshake(epoch, next) }
	}()
}

// Serialize with Down/Up/Close and ordinary bind updates. A retry repairs
// only the same failed generation, even if old authenticated data arrived.
func (device *Device) nfRecoverBind(peer *Peer, epoch, generation uint64, retry bool) (uint64, bool, bool) {
	if !device.nfRecoveryLive(peer) { return generation, false, false }
	device.state.Lock()
	defer device.state.Unlock()
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()
	device.net.Lock()
	defer device.net.Unlock()

	current := device.net.nfBindGeneration.Load()
	if !device.nfRecoveryLive(peer) || !device.nfOwnsRecoveryPeer(peer) || current != generation || nfRootRecoveryDeferred(device.nfHandshakeRecoveryContext,retry) { return current, false, false }
	now := time.Now()
	if !retry && !nfRecoveryAllowed(generation, current, peer.nfHandshake.isCandidate(epoch), device.net.nfLastRecovery, now) {
		return current, false, false
	}
	if !device.nfRecoveryLive(peer) || nfRootRecoveryDeferred(device.nfHandshakeRecoveryContext,retry) || (!retry && !peer.nfHandshake.isCandidate(epoch)) {
		return current, false, false
	}
	if !retry {
		if _, active := peer.nfHandshake.candidateAge(epoch, now); !active {
			return current, false, false
		}
		peer.nfEscalation.recordRebind(epoch)
		device.net.nfLastRecovery = now
	}
	port := device.net.nfConfiguredPort
	device.log.Verbosef("NieFigger handshake recovery: reopening UDP bind (dynamic port=%t, retry=%t)", port == 0, retry)
	if err := device.nfBindUpdateLocked(&port); err != nil {
		// Open or SetMark may have left a partially initialized bind. Cleanup
		// does not launch receive routines; keep the configured port for repair.
		_ = closeBindLocked(device)
		device.net.port = port
		device.log.Errorf("NieFigger handshake recovery: reopen failed: %v", err)
		return device.net.nfBindGeneration.Load(), false, true
	}
	peer.nfHandshake.markReopened(epoch)
	device.log.Verbosef("NieFigger handshake recovery: UDP bind reopened; awaiting authenticated response")
	return device.net.nfBindGeneration.Load(), true, true
}

// Reuse a pending native retry. If it has been exhausted, rearm that same
// timer after the upstream sleep-aware minimum interval. No direct send,
// DNS lookup, or additional recovery timer under the timer running lock.
func nfRecoveryHandshakeDelay(remaining time.Duration, pending bool) (time.Duration, bool) {
	if pending { return 0, false }
	return max(time.Millisecond, remaining+time.Millisecond), true
}

func (peer *Peer) nfScheduleRecoveryHandshake(epoch, generation uint64) {
	device := peer.device
	if !device.nfRecoveryLive(peer) { return }
	timer := peer.timers.retransmitHandshake
	// A running native retry (including a pause wait) already owns the
	// next attempt; do not retain the shared rebind admission waiting on it.
	if !timer.runningLock.TryLock() { return }
	defer timer.runningLock.Unlock()
	if !device.nfRecoveryLive(peer) || generation != device.net.nfBindGeneration.Load() || !peer.nfHandshake.isCandidate(epoch) { return }
	peer.handshake.mutex.RLock()
	remaining := device.rekeyMinTimeout() - sinceIncludingSleep(peer.handshake.lastSentHandshake)
	peer.handshake.mutex.RUnlock()
	delay, schedule := nfRecoveryHandshakeDelay(remaining, timer.IsPending())
	if !schedule { return }
	if !device.nfRecoveryLive(peer) || generation != device.net.nfBindGeneration.Load() || !peer.nfHandshake.isCandidate(epoch) { return }
	peer.timers.handshakeAttempts.Store(0)
	peer.timers.maxHandshakeAttempts.Store(device.maxHandshakeAttemps())
	timer.Mod(delay)
	device.log.Verbosef("NieFigger handshake recovery: fresh handshake scheduled on native timer")
}

// An authenticated response is evidence after a successful reopen, not a
// claim that the reopen caused it. Stop/reset paths discard the marker.
func (peer *Peer) nfObserveAuthenticatedRecovery() {
	if !peer.nfHandshake.active.Load() { return }
	if peer.nfHandshake.reset() {
		peer.device.log.Verbosef("NieFigger handshake recovery: authenticated response observed after UDP reopen")
	}
	if timer := peer.timers.nfExhaustedHandshake; timer != nil && peer.device.nfHandshakeRecoveryEnabled.Load() { timer.Del() }
}
