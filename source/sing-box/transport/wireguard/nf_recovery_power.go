package wireguard

// Reuse the December stateAccess lock; device-level opt-in is authoritative.
// Backend remains disabled during migration.
func (e *Endpoint) NotifyNieFiggerUnderlayRestored() {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeDetection {
		e.device.NotifyNieFiggerUnderlayRestored()
	}
}

func (e *Endpoint) SetNieFiggerRootRecoveryPower(idle, refill bool) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeDetection {
		e.device.SetNieFiggerRootRecoveryPower(idle, refill)
	}
}
