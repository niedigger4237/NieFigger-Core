package device

import "time"

// A missed app wake notification must not suppress recovery indefinitely.
// The lease is checked on existing events; no wake timer or polling.
const nfRootIdleLease = 15 * time.Minute

func nfRootIdleDeadline(now time.Time, idle bool) int64 {
	if !idle { return 0 }
	return now.Add(nfRootIdleLease).UnixNano()
}

func nfRootIdleActive(now time.Time, deadline int64) bool {
	return deadline > 0 && now.UnixNano() < deadline
}

func (device *Device) nfRecoveryContextActive() bool {
	ctx := device.nfHandshakeRecoveryContext
	return device.nfHandshakeRecoveryEnabled.Load() && ctx != nil && ctx.Err() == nil
}

// Refill only on a verified underlay event, not ordinary DNS callbacks.
// Do not alter the bind generation: an already admitted failed-open repair
// still owns that generation, even if the failure episode is renewed.
func (device *Device) NotifyNieFiggerUnderlayRestored() {
	if !device.nfRecoveryContextActive() { return }
	// Observe intent after any committed Down/Up transaction. Otherwise
	// a notification during Down before ticket publication can be lost.
	device.state.Lock()
	defer device.state.Unlock()
	device.nfRefillRecoveryLocked(time.Now())
	device.nfRequestDownRepair(nil, true)
}

// Caller holds state.Lock. Keep native lock order state -> net -> peers.
func (device *Device) nfRefillRecoveryLocked(now time.Time) {
	if !device.nfRecoveryContextActive() || !device.isUp() || device.nfRecoveryPaused() {
		return
	}
	device.net.Lock()
	defer device.net.Unlock()
	device.peers.RLock()
	defer device.peers.RUnlock()
	if !device.nfRecoveryContextActive() || device.nfRecoveryPaused() { return }
	refilled := false
	for _, peer := range device.peers.keyMap {
		if peer.timersActive() && peer.nfHandshake.refill(now) {
			refilled = true
			if timer := peer.timers.nfExhaustedHandshake; timer != nil && peer.nfHandshake.expediteExhausted(now,timer.Mod) {
				device.log.Verbosef("NieFigger handshake recovery: exhausted continuation advanced after underlay recovery")
			}
		}
	}
	if refilled {
		device.net.nfLastRecovery = time.Time{}
		device.log.Verbosef("NieFigger handshake recovery: retry budget refilled after underlay recovery")
	}
}

// Android ROOT hint affects only NF recovery. It must not stop the native
// device or mutate routes, keys, general pause flags or other outbounds.
// Serialize hints with recovery and lifecycle operations; never from a timer.
func (device *Device) SetNieFiggerRootRecoveryPower(idle, refill bool) {
	if !device.nfRecoveryContextActive() { return }
	device.state.Lock()
	defer device.state.Unlock()
	if !device.nfRecoveryContextActive() || device.isClosed() { return }
	now := time.Now()
	device.nfRecoveryIdleUntil.Store(nfRootIdleDeadline(now, idle))
	if !idle && refill {
		device.nfRefillRecoveryLocked(now)
		device.nfRequestDownRepair(nil, true)
	}
}
