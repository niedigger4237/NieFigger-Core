package wireguard

import (
	"context"

	"github.com/sagernet/sing-box/common/wgbudget"
)

// Only for explicitly managed clients. stateAccess covers the whole
// generation change. The stable return wrapper survives a cold attachment.
func (e *Endpoint) buildClientLocked(ctx context.Context) error {
	pool := wgbudget.FromContext(e.options.Context)
	slot, err := pool.Acquire(ctx, e.tryReclaim)
	if err != nil {
		return err
	}
	if err = e.options.Context.Err(); err != nil {
		slot.Release()
		return err
	}
	tunDevice, err := NewDevice(e.managed.stackOptions)
	if err != nil {
		slot.Release()
		return err
	}
	e.managed.slot = slot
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
	m.slot.Release()
	m.slot = nil
	return err
}

func (e *Endpoint) stackIdleLocked() bool {
	stack, ok := e.tunDevice.(interface{ idleSafe() bool })
	return ok && stack.idleSafe() && (e.options.NFRootHandoverPending == nil || !e.options.NFRootHandoverPending())
}

// The requester holds its own stateAccess. Never wait for a second endpoint
// lock. A stale pool snapshot cannot evict a later generation of this client.
func (e *Endpoint) tryReclaim(slot *wgbudget.Slot) bool {
	if !e.stateAccess.TryLock() {
		return false
	}
	defer e.stateAccess.Unlock()
	m := e.managed
	if m.slot != slot || !m.suspended || !e.idleCandidateLocked() || !e.stackIdleLocked() {
		return false
	}
	if err := e.destroyClientLocked(); err != nil {
		e.options.Logger.Warn("WireGuard budget teardown: ", err)
	}
	return true
}
