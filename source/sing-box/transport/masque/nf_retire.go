package masque

import "time"

// retire owns the detached transport until both its outer socket and
// packet stream have closed. Reset while idle must not wake the client.
func (e *Tunnel) retire(pause bool) error {
	e.retireMu.Lock()
	defer e.retireMu.Unlock()
	e.stateMu.Lock()
	if pause && e.paused == nil {
		e.paused = make(chan struct{})
	}
	if e.networkCancel != nil {
		e.networkCancel()
	}
	e.networkCtx, e.networkCancel = nil, nil
	s := e.session
	e.resetHD5Locked()
	e.session = nil
	if e.diagnostics.running {
		e.diagnostics.value.LastError = "cancelled"
		e.diagnostics.value.LastErrorStage = "setup"
	}
	e.diagnostics.detached()
	e.setupFailures = 0
	e.nextAttempt = time.Time{}
	e.stateMu.Unlock()
	if s != nil {
		return s.close()
	}
	return nil
}

func (e *Tunnel) suspend() error {
	err := e.retire(true)
	// Join canceled setup (including disposal of late successful results).
	// The paused pumps wait without holding connectMu.
	e.connectMu.Lock()
	e.connectMu.Unlock()
	return err
}

func (e *Tunnel) resume() {
	e.stateMu.Lock()
	if e.paused != nil {
		close(e.paused)
		e.paused = nil
	}
	e.stateMu.Unlock()
}

func (e *Tunnel) isCurrent(s *tunnelSession) bool {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.session == s && e.ctx.Err() == nil
}
