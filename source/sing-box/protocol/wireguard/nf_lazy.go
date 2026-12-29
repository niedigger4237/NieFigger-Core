package wireguard

func (w *Endpoint) LazyBuildPending() bool { return w.endpoint.LazyBuildPending() }
