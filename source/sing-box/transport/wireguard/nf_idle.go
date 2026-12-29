package wireguard

import (
	"context"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// stateAccess serializes the timer with admission, publication, network
// updates and final Close. A stopped timer may already be waiting for it.
type idleState struct {
	timer     *time.Timer
	epoch     uint64
	suspended bool
}

func (s *idleState) stopTimer() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
		s.epoch++
	}
}

func (e *Endpoint) clientDormantLocked() bool {
	return e.managed != nil && (e.closed || e.managed.suspended || e.device == nil)
}

func (e *Endpoint) idleCandidateLocked() bool {
	m := e.managed
	return !e.closed && e.device != nil && m.ctx.Err() == nil && m.opening == 0 &&
		len(m.live) == 0 && m.chainOwners == 0 && !m.forwarding
}

func (e *Endpoint) scheduleIdleLocked() {
	m := e.managed
	m.stopTimer()
	delay := e.options.NFIdleSuspend
	if m.suspended {
		delay = e.options.NFIdleTeardown
	}
	if delay == 0 || !e.idleCandidateLocked() {
		return
	}
	token := m.epoch
	m.timer = time.AfterFunc(delay, func() { e.expireIdle(token) })
}

func (e *Endpoint) expireIdle(token uint64) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	m := e.managed
	if m.timer == nil || token != m.epoch {
		return
	}
	m.stopTimer()
	if !e.idleCandidateLocked() {
		return
	}
	if !e.stackIdleLocked() {
		e.scheduleIdleLocked()
		return
	}
	if m.suspended {
		if err := e.destroyClientLocked(); err != nil {
			e.options.Logger.Warn("WireGuard idle teardown: ", err)
		}
		return
	}
	m.suspended = true
	e.transportReady.Store(false)
	if err := e.device.Down(); err != nil {
		e.options.Logger.Warn("WireGuard idle down: ", err)
	}
	e.scheduleIdleLocked()
}

// IPC is performed once per generation. A transient Up failure keeps the
// endpoint cold so that the next user can retry, including after network wake.
func (e *Endpoint) wakeClientLocked(ctx context.Context) error {
	m := e.managed
	if e.buildErr != nil {
		return e.buildErr
	}
	if p := service.FromContext[pause.Manager](e.options.Context); p != nil && p.IsNetworkPaused() {
		return tun.ErrNoRoute
	}
	fresh := e.device == nil
	if fresh {
		if err := e.buildClientLocked(ctx); err != nil {
			return err
		}
	}
	if !e.TransportReady() {
		if err := e.device.Up(); err != nil {
			if fresh {
				// No session can own a failed first build. Roll back the
				// reservation even when this is a protected lower hop.
				_ = e.destroyClientLocked()
				return err
			}
			m.suspended = e.idleCandidateLocked()
			e.scheduleIdleLocked()
			return err
		}
		m.suspended = false
		e.transportReady.Store(true)
		e.scheduleIdleLocked()
	}
	err := ctx.Err()
	if err == nil {
		err = m.ctx.Err()
	}
	if fresh && err != nil {
		_ = e.destroyClientLocked()
	}
	return err
}
