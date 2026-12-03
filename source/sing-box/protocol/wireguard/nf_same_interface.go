package wireguard

// Confirm the native binding still matches the Android hint. A changed
// kernel interface remains the ordinary InterfaceUpdated path.
func (w *Endpoint) NotifyAndroidSameInterface(name string) {
	if !w.nfRootRebind || !w.started.Load() || name == "" {
		return
	}
	// An advisory hint must not queue behind an already executing native
	// rebind. A delayed refill could invalidate a newer failure episode.
	if !w.bindAccess.TryLock() {
		return
	}
	defer w.bindAccess.Unlock()
	if !w.started.Load() || w.ctx.Err() != nil || w.nfRootDirty {
		return
	}
	current := w.nfCurrentBindNetwork()
	if current.name != name || current.index <= 0 || current != w.nfRootNetwork {
		return
	}
	w.endpoint.NotifyNieFiggerSameInterface()
}
