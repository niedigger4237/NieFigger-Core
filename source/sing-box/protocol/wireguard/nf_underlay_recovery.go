package wireguard

// Called by the embedded Android core on a verified same-network recovery.
// The endpoint policy still excludes detours and unsupported transports.
func (w *Endpoint) NotifyAndroidUnderlayRestored() {
	if !w.nfVPNRestart || !w.started.Load() {
		return
	}
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if w.started.Load() {
		w.endpoint.NotifyNieFiggerUnderlayRestored()
	}
}
