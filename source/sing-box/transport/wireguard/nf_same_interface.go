package wireguard

// Reuse the existing active-failure budget refill, without changing the
// power lease, restarting a healthy peer, or opening a socket inline.
func (e *Endpoint) NotifyNieFiggerSameInterface() {
	e.nfStateAccess.Lock()
	defer e.nfStateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeRecovery && e.options.Context.Err() == nil {
		e.device.NotifyNieFiggerUnderlayRestored()
	}
}
