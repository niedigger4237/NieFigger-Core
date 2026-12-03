package device

import "time"

// EnableNieFiggerHandshakeRestart is intentionally separate from UDP
// recovery. Activation is controlled by the sing-box endpoint integration.
func (device *Device) EnableNieFiggerHandshakeRestart(enabled bool) {
	device.nfHandshakeRestartEnabled.Store(enabled)
}

// Called only from the asynchronous recovery worker, never a timer or receive
// callback. Return true after committing a restart, including an Up failure.
// The caller must not attempt a normal rebind for a consumed restart.
func (device *Device) nfTryRecoveryRestart(peer *Peer, epoch, generation uint64) bool {
	if !device.nfHandshakeRestartEnabled.Load() {
		return false
	}
	ctx := device.nfHandshakeRecoveryContext
	if ctx == nil || ctx.Err() != nil || device.nfRecoveryPaused() {
		return false
	}

	device.state.Lock()
	locked := true
	defer func() {
		if locked { device.state.Unlock() }
	}()
	device.net.Lock()
	now := time.Now()
	age, active := peer.nfHandshake.candidateAge(epoch, now)
	if !active || !nfRecoveryRestartAllowed(generation, device.net.nfBindGeneration.Load(),
		device.nfHandshakeRecoveryEnabled.Load() && device.nfHandshakeRestartEnabled.Load(),
		peer.timersActive(), device.nfRecoveryPaused(), ctx.Err() == nil) ||
		!nfRecoveryAllowed(generation, device.net.nfBindGeneration.Load(), true, true, true,
			device.net.nfLastRecovery, now) {
		device.net.Unlock()
		return false
	}

	// Verify the peer is still the sole configured peer. Recovery is not
	// defined for lazy/multi-peer endpoints.
	device.peers.RLock()
	owned := len(device.peers.keyMap) == 1 && device.peers.keyMap[peer.handshake.remoteStatic] == peer && !peer.deleteOnIdle
	device.peers.RUnlock()
	if !owned || !peer.nfHandshake.isCandidate(epoch) ||
		ctx.Err() != nil || device.nfRecoveryPaused() || nfRootHandoverPending(ctx) ||
		!peer.nfEscalation.claimRestart(epoch, age, now) {
		device.net.Unlock()
		return false
	}

	// Commit while both state and net are protected. A competing ordinary
	// bind update now sees Down. Never hold net while joining peer timers.
	device.state.state.Store(uint32(deviceStateDown))
	device.net.nfLastRecovery = now
	device.net.Unlock()
	device.log.Verbosef("NieFigger handshake recovery: restarting WireGuard device only")
	if err := device.downLocked(); err != nil {
		device.log.Errorf("NieFigger handshake recovery: device down reported error: %v", err)
	}

	// A real network pause has a native NetworkWake -> Up path. A device
	// pause alone must not strand an already committed restart in Down.
	if ctx.Err() != nil ||
		(device.pauseManager != nil && device.pauseManager.IsNetworkPaused()) {
		device.log.Verbosef("NieFigger handshake recovery: device restart deferred to network wake or close")
		return true
	}

	// Preserve the lifecycle generation across our own Down/Up. An external
	// Up or Down (including a no-op) supersedes every deferred attempt.
	lifecycle := device.nfLifecycleGeneration
	bindGeneration, attempted, err := device.nfRecoveryUpLocked(peer, nil)
	if !attempted || err == nil {
		return true
	}
	device.log.Errorf("NieFigger handshake recovery: device Up failed: %v", err)
	// Retain ownership even if a bind event supersedes the fast repair.
	device.nfDownRepair.Store(&nfDownRepairTicket{peer: peer, lifecycle: lifecycle, next: time.Now().Add(nfDownRepairInterval)})
	device.state.Unlock()
	locked = false

	for _, delay := range nfRecoveryUpRetryDelays() {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return true
		case <-timer.C:
		}
		device.state.Lock()
		// A true network pause is owned by the native NetworkWake path.
		// A device-only pause does not prevent reopening an already-down
		// transport; the native handshake timer waits for wake.
		networkPaused := device.pauseManager != nil && device.pauseManager.IsNetworkPaused()
		if !nfRecoveryUpRepairAllowed(lifecycle, device.nfLifecycleGeneration,
			bindGeneration, device.net.nfBindGeneration.Load(),
			device.deviceState() == deviceStateDown,
			device.nfHandshakeRecoveryEnabled.Load() && device.nfHandshakeRestartEnabled.Load(),
			networkPaused, ctx.Err() == nil) {
			device.state.Unlock()
			return true
		}
		next, attempted, err := device.nfRecoveryUpLocked(peer, &bindGeneration)
		device.state.Unlock()
		if !attempted {
			return true
		}
		bindGeneration = next
		if err == nil {
			device.log.Verbosef("NieFigger handshake recovery: device Up repair succeeded")
			return true
		}
		device.log.Errorf("NieFigger handshake recovery: device Up repair failed: %v", err)
	}
	device.log.Errorf("NieFigger handshake recovery: device Up repair exhausted; deferred repair armed for traffic or underlay recovery")
	return true
}

// Caller holds state.Lock. Check the expected bind generation and commit
// the state/port/open in one net.Lock critical section. Return the generation
// captured inside that section, never a later unrelated BindUpdate generation.
// A nil expected generation deliberately uses the current transport (initial
// restart or a new deferred traffic/underlay event).
func (device *Device) nfRecoveryUpLocked(peer *Peer, expected *uint64) (uint64, bool, error) {
	device.net.Lock()
	current := device.net.nfBindGeneration.Load()
	ctx := device.nfHandshakeRecoveryContext
	networkPaused := device.pauseManager != nil && device.pauseManager.IsNetworkPaused()
	if !nfRecoveryUpBindAllowed(expected, current,
		device.deviceState() == deviceStateDown,
		device.nfHandshakeRecoveryEnabled.Load() && device.nfHandshakeRestartEnabled.Load(),
		networkPaused, ctx != nil && ctx.Err() == nil) {
		device.net.Unlock()
		return current, false, nil
	}
	port := device.net.nfConfiguredPort
	device.state.state.Store(uint32(deviceStateUp))
	err := device.nfBindUpdateLocked(&port)
	current = device.net.nfBindGeneration.Load()
	if err != nil {
		device.state.state.Store(uint32(deviceStateDown))
		_ = closeBindLocked(device)
		device.net.port = port
		device.net.Unlock()
		device.nfStopPeersLocked()
		return current, true, err
	}
	device.net.nfLastRecovery = time.Time{}
	device.net.Unlock()

	// Never hold net across IPC or timer joins. A later ordinary bind
	// update is a new operation on this Up device, not a stale repair.
	// Await cryptographic confirmation even for literal-IP peers without DNS.
	peer.nfHandshake.armRestartConfirmation()
	// Stop cleared the old detector. Arm a new one-shot DNS request before
	// Start publishes the running peer, including fast and deferred Up repair.
	if device.nfFreshEndpointResolverFn.Load() != nil {
		peer.nfHandshake.armRestartFreshResolve()
	}
	device.nfStartPeersLocked(false)
	device.nfDownRepair.Store(nil)
	if peer.timersActive() {
		peer.timers.retransmitHandshake.Mod(time.Millisecond)
		device.log.Verbosef("NieFigger handshake recovery: device restarted; awaiting authenticated session")
	} else {
		peer.nfHandshake.cancelRestartConfirmation()
		peer.nfHandshake.reset()
	}
	return current, true, nil
}

// Immutable ticket owned by the external Up/Down generation. BindUpdate on
// a Down device cannot restore peers. No worker is retained between events.
type nfDownRepairTicket struct {
	peer *Peer
	lifecycle uint64
	next time.Time
}

// Called on dropped traffic for the affected peer or a verified Android
// recovery hint. Never acquire state/net locks from the packet path.
func (device *Device) nfRequestDownRepair(peer *Peer, restored bool) {
	ticket := device.nfDownRepair.Load()
	if ticket == nil || (peer != nil && peer != ticket.peer) ||
		!nfDownRepairDue(ticket.next, time.Now(), restored) ||
		!device.nfHandshakeRecoveryEnabled.Load() || !device.nfHandshakeRestartEnabled.Load() ||
		device.nfRecoveryPaused() {
		return
	}
	if !device.net.rebindPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer device.net.rebindPending.Store(false)
		device.state.Lock()
		defer device.state.Unlock()
		ctx := device.nfHandshakeRecoveryContext
		if device.nfDownRepair.Load() != ticket ||
			device.nfLifecycleGeneration != ticket.lifecycle ||
			device.deviceState() != deviceStateDown ||
			!device.nfHandshakeRecoveryEnabled.Load() || !device.nfHandshakeRestartEnabled.Load() ||
			ctx == nil || ctx.Err() != nil || device.nfRecoveryPaused() ||
			!nfDownRepairDue(ticket.next, time.Now(), restored) {
			return
		}
		device.peers.RLock()
		owned := len(device.peers.keyMap) == 1 &&
			device.peers.keyMap[ticket.peer.handshake.remoteStatic] == ticket.peer && !ticket.peer.deleteOnIdle
		device.peers.RUnlock()
		if !owned {
			device.nfDownRepair.Store(nil)
			return
		}
		device.log.Verbosef("NieFigger handshake recovery: deferred Up repair requested")
		if _, attempted, err := device.nfRecoveryUpLocked(ticket.peer, nil); attempted && err != nil {
			device.nfDownRepair.Store(&nfDownRepairTicket{
				peer: ticket.peer, lifecycle: ticket.lifecycle,
				next: time.Now().Add(nfDownRepairInterval),
			})
			device.log.Errorf("NieFigger handshake recovery: deferred Up repair failed: %v", err)
		}
	}()
}

// Caller holds state.Lock after a failed native Up and its rollback. An
// explicit Down/Close still clears the ticket and invalidates its generation.
// Do not require an old ticket: NetworkPause may already have cleared it.
func (device *Device) nfArmNativeUpFailureLocked() {
	ctx := device.nfHandshakeRecoveryContext
	if !device.nfHandshakeRecoveryEnabled.Load() || !device.nfHandshakeRestartEnabled.Load() ||
		device.deviceState() != deviceStateDown || ctx == nil || ctx.Err() != nil {
		return
	}
	device.peers.RLock()
	var peer *Peer
	if len(device.peers.keyMap) == 1 {
		for _, candidate := range device.peers.keyMap {
			if !candidate.deleteOnIdle {
				peer = candidate
			}
		}
	}
	device.peers.RUnlock()
	if peer == nil {
		return
	}
	// BindUpdate may have reset net.port to zero on an open failure.
	// Preserve the explicitly configured port for future Up/repair.
	device.net.Lock()
	device.net.port = device.net.nfConfiguredPort
	device.net.Unlock()
	device.nfDownRepair.Store(&nfDownRepairTicket{
		peer: peer, lifecycle: device.nfLifecycleGeneration,
		next: time.Now().Add(nfDownRepairInterval),
	})
	device.log.Verbosef("NieFigger handshake recovery: native Up failed; deferred repair armed")
}
