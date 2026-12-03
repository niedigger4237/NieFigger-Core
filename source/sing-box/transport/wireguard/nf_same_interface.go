package wireguard

// Reuse the existing active-failure budget refill, without changing the
// power lease, restarting a healthy peer, or opening a socket inline.
func (e *Endpoint) NotifyNieFiggerSameInterface() {
	// Advisory hints must not queue behind a concurrent native transition.
	if !e.stateAccess.TryLock() { return }
	defer e.stateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeDetection && e.options.Context.Err() == nil {
		e.device.NotifyNieFiggerUnderlayRestored()
	}
}
