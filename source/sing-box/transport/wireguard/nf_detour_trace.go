package wireguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/wireguard-go/device"
)

// These counters live for one handover. Only emit snapshots from the startup
// goroutine, never log from a packet loop or forward a network error string.
type detourPath struct {
	incoming                                 device.NFDetourRX
	sent, data, received, wrong, late, input atomic.Uint64
	fault, closed                            atomic.Pointer[string]
}

func (b *detourBind) NFDetourReceive(index int) *device.NFDetourRX {
	// Stable ordering of the receive functions in Open, not the currently
	// selected outbound route. Queued helper packets stay on the helper ledger.
	if index == 0 {
		return &b.via.incoming
	}
	if index == 1 {
		return &b.raw.incoming
	}
	return nil
}

func ioClass(err error) string {
	var n net.Error
	switch {
	case err == nil:
		return "OK"
	case errors.Is(err, context.Canceled):
		return "CANCEL"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout():
		return "TIMEOUT"
	case errors.Is(err, io.EOF):
		return "EOF"
	case errors.Is(err, net.ErrClosed):
		return "CLOSED"
	case errors.Is(err, io.ErrShortWrite):
		return "SHORT"
	default:
		return "IO"
	}
}

func (p *detourPath) failure(code string) { p.fault.CompareAndSwap(nil, &code) }

func (p *detourPath) close(c net.PacketConn) error {
	err := c.Close()
	reason := ioClass(err)
	p.closed.Store(&reason)
	return err
}

func pathCode(value *atomic.Pointer[string]) string {
	if v := value.Load(); v != nil {
		return *v
	}
	return "NONE"
}

func (e *Endpoint) tracePaths(phase string) {
	b := e.hd.bind
	if b == nil {
		return
	}
	var gen uint64
	if e.allowedIPs != nil {
		if peer := e.allowedIPs.LookupFromPacket(netip.Addr{}, e.options.NFHandshakeDetour.ProbeDNS, nil); peer != nil {
			gen = peer.NFSessionGeneration()
		}
	}
	for i, p := range []*detourPath{&b.via, &b.raw} {
		rx := &p.incoming
		if phase == "FINISH" {
			rx.Done.Store(true)
		}
		e.options.Logger.Info(fmt.Sprintf("HD43 path=%s phase=%s gen=%d sent=%d data=%d recv=%d wrong=%d late=%d input=%d queued=%d rejected=%d accepted=%d keep=%d allow=%d stack=%d stack_err=%d fault=%s close=%s",
			[...]string{"HELPER", "DIRECT"}[i], phase, gen, p.sent.Load(), p.data.Load(), p.received.Load(), p.wrong.Load(), p.late.Load(), p.input.Load(),
			rx.Queued.Load(), rx.Rejected.Load(), rx.Accepted.Load(), rx.Keepalive.Load(), rx.Allowed.Load(), rx.Written.Load(), rx.WriteErrors.Load(), pathCode(&p.fault), pathCode(&p.closed)))
	}
}

// A context cancellation closes gonet.Read and may surface as EOF. Retain
// both observations, even when the read deadline wins the scheduling race.
func proofContext(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "DEADLINE"
	}
	if ctx.Err() != nil {
		return "CANCEL"
	}
	if until, ok := ctx.Deadline(); ok && !time.Now().Before(until) {
		return "DEADLINE"
	}
	return "LIVE"
}
