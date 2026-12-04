package device

import "time"

const (
	nfEscalationMinRebinds = 3
	nfEscalationMinAge = 5*time.Minute
	nfEscalationMinInterval = 5*time.Minute
	nfDownRepairInterval = time.Minute
)

// Evidence is per failure epoch; the restart cooldown survives Peer.Stop.
type nfRecoveryEscalation struct {
	epoch uint64
	rebinds int
	lastRestart time.Time
}

func (e *nfRecoveryEscalation) eligible(epoch uint64, age time.Duration, now time.Time) bool {
	return epoch != 0 && e.epoch == epoch && e.rebinds >= nfEscalationMinRebinds &&
		age >= nfEscalationMinAge && (e.lastRestart.IsZero() || now.Sub(e.lastRestart) >= nfEscalationMinInterval)
}

func (e *nfRecoveryEscalation) recordRebind(epoch uint64) {
	if epoch == 0 { return }
	if e.epoch != epoch { e.epoch = epoch; e.rebinds = 0 }
	if e.rebinds < nfEscalationMinRebinds { e.rebinds++ }
}

func (e *nfRecoveryEscalation) claimRestart(epoch uint64, age time.Duration, now time.Time) bool {
	if !e.eligible(epoch,age,now) { return false }
	e.lastRestart = now
	e.rebinds = 0
	return true
}

// Separate opt-in for deep restart, enabled with the eligible recovery policy.
func (device *Device) EnableNieFiggerHandshakeRestart(enabled bool) {
	device.nfHandshakeRestartEnabled.Store(enabled)
}

func (device *Device) nfRestartEnabled() bool {
	return device.nfRecoveryContextActive() && device.nfHandshakeRestartEnabled.Load()
}

func (device *Device) nfNetworkPaused() bool {
	return device.pauseManager != nil && device.pauseManager.IsNetworkPaused()
}

func (device *Device) nfOwnsRecoveryPeer(peer *Peer) bool {
	if peer == nil { return false }
	device.peers.RLock()
	defer device.peers.RUnlock()
	return len(device.peers.keyMap) == 1 && device.peers.keyMap[peer.handshake.remoteStatic] == peer && !peer.deleteOnIdle
}

func nfRecoveryUpRetryDelays() [3]time.Duration {
	return [3]time.Duration{250*time.Millisecond,time.Second,2*time.Second}
}

func nfDownRepairDue(next, now time.Time, restored bool) bool {
	return restored || !now.Before(next)
}

type nfDownRepairTicket struct {
	peer *Peer
	lifecycle uint64
	next time.Time
}

// Async worker only. Once Down is committed, a failed Up is not a new rebind.
func (device *Device) nfTryRecoveryRestart(peer *Peer, epoch, generation uint64) bool {
	if !device.nfRestartEnabled() || !device.nfRecoveryLive(peer) { return false }
	device.state.Lock()
	device.ipcMutex.Lock()
	device.net.Lock()
	now:=time.Now()
	age,active:=peer.nfHandshake.candidateAge(epoch,now)
	if !active || !device.nfRestartEnabled() || !device.nfRecoveryLive(peer) ||
		!nfRecoveryAllowed(generation,device.net.nfBindGeneration.Load(),true,device.net.nfLastRecovery,now) ||
		!device.nfOwnsRecoveryPeer(peer) || !peer.nfHandshake.isCandidate(epoch) ||
		nfRootHandoverPending(device.nfHandshakeRecoveryContext) || !device.nfRecoveryLive(peer) ||
		!peer.nfEscalation.claimRestart(epoch,age,now) {
		device.net.Unlock()
		device.ipcMutex.Unlock()
		device.state.Unlock()
		return false
	}
	device.state.state.Store(uint32(deviceStateDown))
	device.net.nfLastRecovery = now
	device.net.Unlock()

	device.log.Verbosef("NieFigger handshake recovery: restarting WireGuard device only")
	if err:=device.downLocked();err!=nil {
		device.log.Errorf("NieFigger handshake recovery: device down reported error: %v",err)
	}
	lifecycle:=device.nfLifecycleGeneration
	ticket:=&nfDownRepairTicket{peer:peer,lifecycle:lifecycle,next:time.Now().Add(nfDownRepairInterval)}
	device.nfDownRepair.Store(ticket)
	bindGeneration,attempted,err:=device.nfRecoveryUpLocked(peer,nil)
	device.ipcMutex.Unlock()
	device.state.Unlock()
	if !attempted || err==nil { return true }
	device.log.Errorf("NieFigger handshake recovery: device Up failed: %v",err)

	for _,delay:=range nfRecoveryUpRetryDelays() {
		timer:=time.NewTimer(delay)
		select {
		case <-device.nfHandshakeRecoveryContext.Done():
			timer.Stop()
			return true
		case <-timer.C:
		}
		device.state.Lock()
		device.ipcMutex.Lock()
		if device.nfDownRepair.Load()!=ticket || device.nfLifecycleGeneration!=lifecycle {
			device.ipcMutex.Unlock()
			device.state.Unlock()
			return true
		}
		next,attempted,err:=device.nfRecoveryUpLocked(peer,&bindGeneration)
		bindGeneration=next
		device.ipcMutex.Unlock()
		device.state.Unlock()
		if !attempted || err==nil { return true }
		device.log.Errorf("NieFigger handshake recovery: device Up repair failed: %v",err)
	}
	device.log.Errorf("NieFigger handshake recovery: fast Up repair exhausted; waiting for traffic or verified underlay")
	return true
}

// Caller holds state.Lock and ipcMutex.Lock. Compare expected generation and commit port/open
// under the same net lock. A committed restart may finish through device-only
// pause; native NetworkWake owns a true network pause.
func (device *Device) nfRecoveryUpLocked(peer *Peer, expected *uint64) (uint64,bool,error) {
	device.net.Lock()
	current:=device.net.nfBindGeneration.Load()
	if (expected!=nil && *expected!=current) || device.deviceState()!=deviceStateDown ||
		!device.nfRestartEnabled() || device.nfNetworkPaused() || !device.nfOwnsRecoveryPeer(peer) {
		device.net.Unlock()
		return current,false,nil
	}
	port:=device.net.nfConfiguredPort
	device.state.state.Store(uint32(deviceStateUp))
	err:=device.nfBindUpdateLocked(&port)
	current=device.net.nfBindGeneration.Load()
	if err!=nil {
		device.state.state.Store(uint32(deviceStateDown))
		// BindUpdate already rolled back partially initialized resources.
		device.net.port=port
		device.net.Unlock()
		device.nfStopPeersLocked()
		return current,true,err
	}
	device.net.nfLastRecovery=time.Time{}
	device.net.Unlock()
	// Arm before Start publishes the new lifetime. Opening sockets alone
	// is not proof of a recovered cryptographic session.
	peer.nfHandshake.armRestartConfirmation()
	if device.nfFreshEndpointResolverFn.Load() != nil {
		peer.nfHandshake.armRestartFreshResolve()
	}
	device.nfStartPeersLocked(false)
	device.nfDownRepair.Store(nil)
	if peer.timersActive() && device.nfOwnsRecoveryPeer(peer) {
		peer.timers.retransmitHandshake.Mod(time.Millisecond)
		device.log.Verbosef("NieFigger handshake recovery: device Up completed; awaiting authenticated session")
	} else {
		peer.nfHandshake.cancelRestartConfirmation()
		peer.nfHandshake.reset()
	}
	return current,true,nil
}

// Packet paths only inspect atomic ticket/admission, never take state/net.
// An underlay event may bypass the traffic cooldown, but not lifecycle gates.
func (device *Device) nfRequestDownRepair(peer *Peer, restored bool) {
	ticket:=device.nfDownRepair.Load()
	if ticket==nil || (peer!=nil && peer!=ticket.peer) || !device.nfRestartEnabled() ||
		device.nfRecoveryPaused() || !nfDownRepairDue(ticket.next,time.Now(),restored) {
		return
	}
	device.nfStartRebindWorkerOrDefer(func(){
		device.state.Lock()
		defer device.state.Unlock()
		device.ipcMutex.Lock()
		defer device.ipcMutex.Unlock()
		// A verified event follows the same pending Up intent, even if the
		// active worker renewed its ticket or IPC replaced the sole peer.
		// Never follow a new explicit Up/Down lifetime.
		current := device.nfDownRepair.Load()
		if restored && current != nil && current.lifecycle == ticket.lifecycle {
			ticket = current
		}
		if current!=ticket || device.nfLifecycleGeneration!=ticket.lifecycle ||
			device.deviceState()!=deviceStateDown || !device.nfRestartEnabled() ||
			device.nfRecoveryPaused() || !nfDownRepairDue(ticket.next,time.Now(),restored) { return }
		if !device.nfOwnsRecoveryPeer(ticket.peer) {
			device.nfDownRepair.Store(nil)
			return
		}
		if _,attempted,err:=device.nfRecoveryUpLocked(ticket.peer,nil);attempted && err!=nil {
			device.nfDownRepair.Store(&nfDownRepairTicket{peer:ticket.peer,lifecycle:ticket.lifecycle,next:time.Now().Add(nfDownRepairInterval)})
			device.log.Errorf("NieFigger handshake recovery: deferred Up repair failed: %v",err)
		}
	},restored)
}

// Called at the end of a successful IPC transaction, with ipcMutex held.
// A pending Up represents device intent, not permission to recover an old
// peer. Retarget only to a sole configured non-lazy peer, without carrying
// failure evidence or counters from the retired peer.
func (device *Device) nfRetargetDownRepairAfterIPC() {
	ticket := device.nfDownRepair.Load()
	if ticket == nil || !device.nfRestartEnabled() || device.deviceState() != deviceStateDown {
		return
	}
	device.peers.RLock()
	var peer *Peer
	if len(device.peers.keyMap) == 1 {
		for _, p := range device.peers.keyMap {
			if !p.deleteOnIdle { peer = p }
		}
	}
	device.peers.RUnlock()
	if peer != nil && peer != ticket.peer {
		device.nfDownRepair.CompareAndSwap(ticket, &nfDownRepairTicket{
			peer: peer, lifecycle: ticket.lifecycle, next: ticket.next,
		})
	}
}

// A failed native Up represents an intent to run, unlike explicit Down.
// Re-arm only for the sole configured peer after the native rollback.
func (device *Device) nfArmNativeUpFailureLocked() {
	if !device.nfRestartEnabled() || device.deviceState()!=deviceStateDown { return }
	device.peers.RLock()
	var peer *Peer
	if len(device.peers.keyMap)==1 {
		for _, p := range device.peers.keyMap {
			if !p.deleteOnIdle { peer=p }
		}
	}
	device.peers.RUnlock()
	if peer==nil { return }
	device.net.Lock()
	device.net.port=device.net.nfConfiguredPort
	device.net.Unlock()
	device.nfDownRepair.Store(&nfDownRepairTicket{peer:peer,lifecycle:device.nfLifecycleGeneration,next:time.Now().Add(nfDownRepairInterval)})
	device.log.Verbosef("NieFigger handshake recovery: native Up failed; deferred repair armed")
}
