package device

import "time"

// EnableNieFiggerHandshakeRecovery is deliberately opt-in.
func (device *Device) EnableNieFiggerHandshakeRecovery(enabled bool) {
	device.nfHandshakeRecoveryEnabled.Store(enabled)
}

func (peer *Peer) nfObserveAuthenticatedRecovery() {
	if !peer.nfHandshake.active.Load() {
		return
	}
	if peer.device.nfHandshakeRecoveryEnabled.Load() {
		peer.timers.nfExhaustedHandshake.Del()
	}
	if peer.nfHandshake.reset() {
		peer.device.log.Verbosef("NieFigger handshake recovery: authenticated response confirmed after UDP reopen")
	}
}

// The selected sing pause manager exposes atomic device/network flags.
// Screen visibility is intentionally not part of recovery admission.
func (device *Device) nfRecoveryPaused() bool {
	manager := device.pauseManager
	return (manager != nil && (manager.IsDevicePaused() || manager.IsNetworkPaused())) ||
		nfRootIdleActive(time.Now(), device.nfRecoveryIdleUntil.Load())
}

// Never wait for network locks from a timer or receive path.
func (device *Device) nfScheduleHandshakeRecovery(peer *Peer, epoch uint64) {
	if !device.nfHandshakeRecoveryEnabled.Load() || !peer.timersActive() || device.nfRecoveryPaused() {
		return
	}
	generation := device.net.nfBindGeneration.Load()
	if !device.net.rebindPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer device.net.rebindPending.Store(false)
		// Only a live, still-current failure may request a fallback rescan.
		// The hook enqueues work; never waits for callbacks or takes net/state locks.
		if device.nfHandshakeRecoveryEnabled.Load() && peer.timersActive() &&
			!device.nfRecoveryPaused() && peer.nfHandshake.isCandidate(epoch) &&
			generation == device.net.nfBindGeneration.Load() {
			nfRequestInterfaceCheck(device.nfHandshakeRecoveryContext, time.Now())
		}
		if nfRootHandoverPending(device.nfHandshakeRecoveryContext) {
			return
		}
		// Ordinary recovery keeps its existing generation, pause and epoch fences.
		// The native monitor owns any subsequent interface-change notification.
		if device.nfTryRecoveryRestart(peer, epoch, generation) {
			return
		}
		next, ok, attempted := device.nfRecoverBind(peer, epoch, generation, false)
		if attempted && !ok {
			// One short, cancellable repair. Never sleep with state/net locks.
			ctx := device.nfHandshakeRecoveryContext
			timer := time.NewTimer(250 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			next, ok, _ = device.nfRecoverBind(peer, epoch, next, true)
		}
		if ok {
			peer.nfForceRecoveryHandshake(epoch, next)
		}
	}()
}

// Each operation is serialized with device shutdown and ordinary bind updates.
// Retry is permitted only for the same failed bind generation.
func (device *Device) nfRecoverBind(peer *Peer, epoch, generation uint64, retry bool) (uint64, bool, bool) {
	ctx := device.nfHandshakeRecoveryContext
	if ctx == nil || ctx.Err() != nil ||
		device.nfRecoveryPaused() {
		return generation, false, false
	}
	device.state.Lock()
	defer device.state.Unlock()
	device.net.Lock()
	defer device.net.Unlock()

	now := time.Now()
	current := device.net.nfBindGeneration.Load()
	enabled := device.nfHandshakeRecoveryEnabled.Load()
	running := peer.timersActive() && !device.nfRecoveryPaused()
	// An already failed socket open owns its generation-fenced repair.
	// Do not strand it if the competing handover is cancelled.
	if nfRootRecoveryDeferred(ctx, retry) {
		return current, false, false
	}
	if retry {
		if !nfRecoveryRetryAllowed(generation, current, enabled, running, ctx.Err() == nil) {
			return current, false, false
		}
	} else {
		if ctx.Err() != nil || !nfRecoveryAllowed(generation, current, enabled, running,
			peer.nfHandshake.isCandidate(epoch), device.net.nfLastRecovery, now) {
			return current, false, false
		}
		device.net.nfLastRecovery = now
	}
	port := nfRecoveryPort(device.net.nfConfiguredPort)
	if ctx.Err() != nil || device.nfRecoveryPaused() || (!retry && !peer.nfHandshake.isCandidate(epoch)) {
		return current, false, false
	}
	// The fourth or later candidate can meet the restart threshold.
	// The short repair retry belongs to the same rebind operation.
	if !retry {
		age, active := peer.nfHandshake.candidateAge(epoch, time.Now())
		if !active {
			return current, false, false
		}
		if peer.nfEscalation.eligible(epoch, age, now) {
			device.log.Verbosef("NieFigger handshake recovery: restart threshold reached; continuing UDP reopen")
		}
		peer.nfEscalation.recordRebind(epoch)
	}
	device.log.Verbosef("NieFigger handshake recovery: reopening UDP bind (dynamic port=%t, retry=%t)", port == 0, retry)
	if err := device.nfBindUpdateLocked(&port); err != nil {
		// Open/SetMark may leave a partially initialized socket. Keep the
		// configured port for the next native bind update, never substitute
		// an ephemeral port for an explicit listen_port.
		_ = closeBindLocked(device)
		device.net.port = port
		device.log.Errorf("NieFigger handshake recovery: reopen failed: %v", err)
		return device.net.nfBindGeneration.Load(), false, true
	}
	peer.nfHandshake.markReopened(epoch)
	device.log.Verbosef("NieFigger handshake recovery: UDP bind reopened; awaiting authenticated response")
	return device.net.nfBindGeneration.Load(), true, true
}

// Start a new native retry round after rebind, without expiring current keys.
// No device/net locks may be held while resolving the endpoint or sending.
func (peer *Peer) nfForceRecoveryHandshake(epoch, generation uint64) {
	device := peer.device
	ctx := device.nfHandshakeRecoveryContext
	if ctx == nil || ctx.Err() != nil ||
		device.nfRecoveryPaused() {
		return
	}
	timer := peer.timers.retransmitHandshake
	timer.runningLock.Lock()
	defer timer.runningLock.Unlock()
	if ctx.Err() != nil || device.nfRecoveryPaused() || generation != device.net.nfBindGeneration.Load() ||
		!device.nfHandshakeRecoveryEnabled.Load() {
		return
	}
	peer.handshake.mutex.RLock()
	remaining := device.rekeyMinTimeout() - time.Since(peer.handshake.lastSentHandshake)
	peer.handshake.mutex.RUnlock()
	action := nfRecoveryHandshakeAction(peer.timersActive(), peer.nfHandshake.isCandidate(epoch),
		timer.IsPending(), remaining)
	if action == nfRecoveryKickSkip {
		return
	}
	if ctx.Err() != nil || device.nfRecoveryPaused() || generation != device.net.nfBindGeneration.Load() ||
		!peer.timersActive() || !peer.nfHandshake.isCandidate(epoch) {
		return
	}
	peer.markEndpointSrcForClearing()
	if action == nfRecoveryKickSchedule {
		// A rate-limited send would return without scheduling a retransmit.
		// Reuse the native timer, with a fresh bounded retry budget.
		peer.timers.handshakeAttempts.Store(0)
		peer.timers.maxHandshakeAttempts.Store(device.maxHandshakeAttemps())
		timer.Mod(remaining + time.Millisecond)
		device.log.Verbosef("NieFigger handshake recovery: fresh handshake scheduled on native timer")
		return
	}
	device.log.Verbosef("NieFigger handshake recovery: requesting fresh handshake after UDP reopen")
	if err := peer.SendHandshakeInitiation(false); err != nil {
		device.log.Errorf("NieFigger handshake recovery: handshake request failed: %v", err)
	}
}

// NotifyNieFiggerUnderlayRestored refills recovery budget without reopening
// sockets, restarting peers, or resetting healthy connections. Existing native
// handshake events drive subsequent recovery. Do not invalidate a failed-bind
// repair already in progress: its generation protects the transport itself.
func (device *Device) NotifyNieFiggerUnderlayRestored() {
	if !device.nfHandshakeRecoveryEnabled.Load() {
		return
	}
	device.nfRequestDownRepair(nil, true)
	device.state.Lock()
	defer device.state.Unlock()
	if !device.isUp() || device.nfRecoveryPaused() || device.nfHandshakeRecoveryContext == nil || device.nfHandshakeRecoveryContext.Err() != nil {
		return
	}
	device.net.Lock()
	defer device.net.Unlock()
	device.peers.RLock()
	defer device.peers.RUnlock()
	now := time.Now()
	refilled := false
	for _, peer := range device.peers.keyMap {
		if peer.timersActive() && peer.nfHandshake.refill(now) {
			refilled = true
			if peer.nfHandshake.expediteExhausted(now, peer.timers.nfExhaustedHandshake.Mod) {
				device.log.Verbosef("NieFigger handshake recovery: exhausted continuation advanced after underlay recovery")
			}
		}
	}
	if refilled {
		device.net.nfLastRecovery = time.Time{}
		device.log.Verbosef("NieFigger handshake recovery: retry budget refilled after underlay recovery")
	}
}

// External Android ROOT core receives a recovery-only power hint. Do not
// pause the device, routes, other outbounds, or the general pause manager.
func (device *Device) SetNieFiggerRootRecoveryPower(idle, refill bool) {
	if !device.nfHandshakeRecoveryEnabled.Load() {
		return
	}
	device.nfRecoveryIdleUntil.Store(nfRootIdleDeadline(time.Now(), idle))
	if !idle && refill {
		device.NotifyNieFiggerUnderlayRestored()
	}
}

// One-shot continuation of a failed native round. No polling on healthy
// connections, and no change to native handshake limits for other endpoints.
func (peer *Peer) nfArmExhaustedHandshake() {
	device := peer.device
	ctx := device.nfHandshakeRecoveryContext
	if !device.nfHandshakeRecoveryEnabled.Load() || !peer.timersActive() ||
		ctx == nil || ctx.Err() != nil {
		return
	}
	if delay, ok := peer.nfHandshake.armExhausted(time.Now()); ok {
		if peer.nfHandshake.scheduleExhausted(time.Now(), func() time.Duration { return 0 }, peer.timers.nfExhaustedHandshake.Mod) {
			device.log.Verbosef("NieFigger handshake recovery: native retries exhausted; continuation scheduled (initial delay %d s)", int(delay.Seconds()))
		}
	}
}

func expiredNieFiggerExhaustedHandshake(peer *Peer, _ time.Duration) {
	device := peer.device
	ctx := device.nfHandshakeRecoveryContext
	if !device.nfHandshakeRecoveryEnabled.Load() || !peer.timersActive() ||
		ctx == nil || ctx.Err() != nil {
		return
	}
	now := time.Now()
	delay, pending := peer.nfHandshake.exhaustedDelay(now)
	if !pending {
		return
	}
	// The native Timer already waits for manager wake. A ROOT-only idle hint
	// does not pause ordinary traffic, so defer recovery to the lease expiry.
	if device.nfRecoveryPaused() {
		peer.nfHandshake.scheduleExhausted(time.Now(), func() time.Duration {
			// Recheck under the detector mutex: wake may have happened
			// after this callback took its original pause snapshot.
			if !device.nfRecoveryPaused() {
				return 0
			}
			return max(time.Until(time.Unix(0, device.nfRecoveryIdleUntil.Load())), nfRecoveryMinInterval)
		}, peer.timers.nfExhaustedHandshake.Mod)
		return
	}
	peer.handshake.mutex.RLock()
	remaining := device.rekeyMinTimeout() - time.Since(peer.handshake.lastSentHandshake)
	peer.handshake.mutex.RUnlock()
	if max(delay, remaining) > 0 {
		peer.nfHandshake.scheduleExhausted(time.Now(), func() time.Duration {
			return max(0, remaining + time.Millisecond)
		}, peer.timers.nfExhaustedHandshake.Mod)
		return
	}
	if !peer.timersActive() || ctx.Err() != nil || !peer.nfHandshake.resumeExhausted(time.Now()) {
		return
	}
	peer.markEndpointSrcForClearing()
	device.log.Verbosef("NieFigger handshake recovery: resuming exhausted native retry round")
	err := peer.SendHandshakeInitiation(false)
	// Native initiation can return nil without sending if another sender
	// won the rate-limit race. In either case ensure a continuation exists
	// unless the ordinary retransmit timer is already armed or the episode
	// was cancelled. A later normal send/receive cancels the extra timer.
	if !peer.timers.retransmitHandshake.IsPending() {
		peer.nfArmExhaustedHandshake()
	}
	if err != nil {
		device.log.Errorf("NieFigger handshake recovery: continuation handshake failed: %v", err)
	}
}
