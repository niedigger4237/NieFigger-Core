package wireguard

// Synchronize with endpoint close and native handover.
func (e *Endpoint) NotifyNieFiggerUnderlayRestored() {
	e.nfStateAccess.Lock()
	defer e.nfStateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeRecovery {
		e.device.NotifyNieFiggerUnderlayRestored()
	}
}
