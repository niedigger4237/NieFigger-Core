package wireguard

func (w *Endpoint) SetAndroidRootRecoveryPower(idle, refill bool) {
	if !w.nfRootRebind || !w.started.Load() {
		return
	}
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if w.started.Load() {
		w.endpoint.SetNieFiggerRootRecoveryPower(idle, refill)
	}
}
