//go:build with_gvisor

package masque

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/hdvpn"
	"github.com/sagernet/sing-box/log"
)

// Refuse the real socket in net.Dialer's Control callback before connect.
// This never contacts a peer. An inner lease can exist despite that failure.
type hd42Refuse struct{ calls atomic.Int32 }

func (p *hd42Refuse) BindHandshakeDetourSocket(fd int, expected int64) (int64, error) {
	p.calls.Add(1)
	return 0, errors.New("private platform failure")
}

func TestHD42MasqueRefusedSocketShutdown(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "H3"
		if h2 {
			name = "H2"
		}
		t.Run(name, func(t *testing.T) {
			p := new(hd42Refuse)
			outer := netip.MustParseAddrPort("127.0.0.1:17993")
			ctx := hdvpn.With(t.Context(), p, "temporary", outer, managedTarget.AddrPort(), h2)
			conf, _ := nfTLS(t)
			o := TunnelOptions{
				Address:  []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")},
				UseHTTP2: h2, Dialer: hdvpn.Get(ctx, "temporary"), TLSConfig: conf,
				Endpoint: net.UDPAddrFromAddrPort(outer),
			}
			if h2 {
				o.Endpoint = net.TCPAddrFromAddrPort(outer)
			}
			m, err := NewManagedClient(ctx, log.NewNOPFactory().Logger(), o, time.Second, time.Second, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			m.EnableHandshakeDiagnostics()
			pc, err := m.ListenPacket(ctx, managedTarget)
			if err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			tunnel := m.tunnel
			m.mu.Unlock()
			waitManaged(t, func() bool { return p.calls.Load() > 0 && tunnel.SessionSnapshot().State == SessionRetryWait })
			if u := m.Usage(); u.UDP != 1 || !u.Built {
				t.Fatal("missing lease")
			}
			if err := pc.Close(); err != nil {
				t.Fatal(err)
			}
			if m.Usage().UDP != 0 {
				t.Fatal("lease retained after abort")
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			if u := m.Usage(); u != (ManagedUsage{}) {
				t.Fatal("live resources after close", u)
			}
			if d := tunnel.SessionDiagnostics(); !d.CloseCompleted || d.CloseFailed {
				t.Fatal("tunnel close incomplete")
			}
			if m.timer != nil || m.ctx.Err() == nil {
				t.Fatal("retry or timer survived shutdown")
			}
			if _, err := m.ListenPacket(ctx, managedTarget); !errors.Is(err, net.ErrClosed) {
				t.Fatal("resurrected transport")
			}
		})
	}
}
