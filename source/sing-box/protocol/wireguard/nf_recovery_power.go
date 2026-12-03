package wireguard

// Called by the embedded Android core on verified same-network recovery.
func (w *Endpoint) NotifyAndroidUnderlayRestored() {
	if !w.nfVPNRestart || !w.started.Load() { return }
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if w.started.Load() && w.endpoint != nil {
		w.endpoint.NotifyNieFiggerUnderlayRestored()
	}
}

// ROOT-only power hint. It cannot start a stopped endpoint.
func (w *Endpoint) SetAndroidRootRecoveryPower(idle, refill bool) {
	if !w.nfRootRebind || !w.started.Load() { return }
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if w.started.Load() && w.endpoint != nil {
		w.endpoint.SetNieFiggerRootRecoveryPower(idle, refill)
	}
}
