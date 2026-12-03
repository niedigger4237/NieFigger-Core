package wireguard

// Reuse the December stateAccess lock; device-level opt-in is authoritative.
// Device-level opt-in and context remain authoritative.
func (e *Endpoint) NotifyNieFiggerUnderlayRestored() {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeRecovery {
		e.device.NotifyNieFiggerUnderlayRestored()
	}
}

func (e *Endpoint) SetNieFiggerRootRecoveryPower(idle, refill bool) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeRecovery {
		e.device.SetNieFiggerRootRecoveryPower(idle, refill)
	}
}
