package masque

import (
	"context"
	"io"
	"net"
	"time"
)

type hd5Published struct {
	io.Closer
	trace *hd5Trace
}

func (t *Tunnel) hd5Signal(stage, reason string) {
	now := time.Now()
	tr := &hd5Trace{start: now, last: now, primary: "RESET", helper: "WAITING", emit: func(s string) { t.logger.Info(s) }}
	tr.event(stage, reason)
}
func (t *Tunnel) resetHD5Locked() {
	if t.hd5Wait == nil {
		return
	}
	select {
	case <-t.hd5Wait:
	default:
		close(t.hd5Wait)
	}
	t.hd5Err = nil
	t.hd5Wait = make(chan struct{})
}
func (t *Tunnel) waitHD5(ctx context.Context) error {
	if t.options.Handshake == nil {
		return nil
	}
	for {
		t.stateMu.Lock()
		wait, err, active := t.hd5Wait, t.hd5Err, t.session != nil
		t.stateMu.Unlock()
		if err != nil {
			return err
		}
		if t.ctx.Err() != nil {
			return net.ErrClosed
		}
		if active {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.ctx.Done():
			return net.ErrClosed
		case <-wait:
		}
	}
}
func (m *ManagedClient) WaitHandshake(ctx context.Context) error {
	t, c, finish, err := m.begin(ctx, true)
	if err != nil {
		return err
	}
	defer finish()
	return t.waitHD5(c)
}
