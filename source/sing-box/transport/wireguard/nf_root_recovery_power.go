package wireguard

func (e *Endpoint) SetNieFiggerRootRecoveryPower(idle, refill bool) {
	e.nfStateAccess.Lock()
	defer e.nfStateAccess.Unlock()
	if e.device != nil && e.options.NFHandshakeRecovery {
		e.device.SetNieFiggerRootRecoveryPower(idle, refill)
	}
}
