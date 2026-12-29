package wireguard

// Only for explicitly managed clients. stateAccess covers the whole
// generation change. The stable return wrapper survives a cold attachment.
func (e *Endpoint) buildClientLocked() error {
	tunDevice, err := NewDevice(e.managed.stackOptions)
	if err != nil {
		return err
	}
	e.tunDevice = tunDevice
	e.returnDevice.Device = tunDevice
	if err := e.startTransport(); err != nil {
		_ = e.destroyClientLocked()
		e.buildErr = err // configuration / IPC failure, unlike transient Up errors
		return err
	}
	return nil
}

func (e *Endpoint) destroyClientLocked() error {
	m := e.managed
	m.stopTimer()
	m.suspended = false
	e.transportReady.Store(false)
	if e.tunDevice == nil {
		return nil
	}
	err := e.closeTransportLocked()
	e.allowedIPs = nil
	e.pause = nil
	e.tunDevice = nil
	e.returnDevice.Device = nil
	return err
}
