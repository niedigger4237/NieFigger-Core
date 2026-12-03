package device

import "time"

func (peer *Peer) nfContinuationLive() bool {
	return peer.device.nfRecoveryContextActive() && peer.timersActive() &&
		peer.timers.nfExhaustedHandshake != nil && !peer.deleteOnIdle
}

// Only after native retry exhaustion. No periodic work on healthy peers.
func (peer *Peer) nfArmExhaustedHandshake() {
	if !peer.nfContinuationLive() { return }
	now:=time.Now()
	if delay,ok:=peer.nfHandshake.armExhausted(now);ok {
		if peer.nfHandshake.scheduleExhausted(now,peer.nfContinuationPauseDelay,peer.timers.nfExhaustedHandshake.Mod) {
			peer.device.log.Verbosef("NieFigger handshake recovery: native retries exhausted; continuation scheduled (initial delay %d s)",int(delay.Seconds()))
		}
	}
}

func (peer *Peer) nfContinuationPauseDelay() time.Duration {
	if !peer.device.nfRecoveryPaused() { return 0 }
	return max(nfRecoveryMinInterval,time.Until(time.Unix(0,peer.device.nfRecoveryIdleUntil.Load())))
}

func expiredNieFiggerExhaustedHandshake(peer *Peer, _ time.Duration) {
	if !peer.nfContinuationLive() { return }
	now:=time.Now()
	delay,pending:=peer.nfHandshake.exhaustedDelay(now)
	if !pending { return }
	timer:=peer.timers.nfExhaustedHandshake
	if peer.device.nfRecoveryPaused() {
		peer.nfHandshake.scheduleExhausted(now,peer.nfContinuationPauseDelay,timer.Mod)
		return
	}
	peer.handshake.mutex.RLock()
	remaining:=peer.device.rekeyMinTimeout()-sinceIncludingSleep(peer.handshake.lastSentHandshake)
	peer.handshake.mutex.RUnlock()
	if max(delay,remaining)>0 {
		peer.nfHandshake.scheduleExhausted(time.Now(),func()time.Duration{
			return max(0,remaining+time.Millisecond,peer.nfContinuationPauseDelay())
		},timer.Mod)
		return
	}
	if !peer.nfContinuationLive() || peer.device.nfRecoveryPaused() {
		if peer.nfContinuationLive() { peer.nfHandshake.scheduleExhausted(time.Now(),peer.nfContinuationPauseDelay,timer.Mod) }
		return
	}
	if !peer.nfHandshake.resumeExhausted(time.Now()) { return }
	// A native round rearmed by a concurrent recovery or normal send takes
	// precedence. Otherwise start a fresh round with the native rate limit.
	if peer.timers.retransmitHandshake.IsPending() { return }
	peer.markEndpointSrcForClearing()
	peer.device.log.Verbosef("NieFigger handshake recovery: resuming exhausted native retry round")
	err:=peer.SendHandshakeInitiation(false)
	// Even nil may mean a rate-limited send; preserve continuation unless
	// the native retry or authenticated receive has already taken over.
	if !peer.timers.retransmitHandshake.IsPending() { peer.nfArmExhaustedHandshake() }
	if err!=nil { peer.device.log.Errorf("NieFigger handshake recovery: continuation handshake failed: %v",err) }
}
