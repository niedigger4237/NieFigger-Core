package dialer

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type nfFailClosedManager struct {
	adapter.OutboundManager
	nodes map[string]adapter.Outbound
	defaultCalls int
	fallback adapter.Outbound
}

func (m *nfFailClosedManager) Outbound(tag string) (adapter.Outbound, bool) {
	node, ok := m.nodes[tag]
	return node, ok
}

func (m *nfFailClosedManager) Default() adapter.Outbound {
	m.defaultCalls++
	return m.fallback
}

type nfFailClosedHop struct {
	adapter.Outbound
	next N.Dialer
	failure error
	calls int
}

func (h *nfFailClosedHop) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	h.calls++
	if h.failure != nil { return nil, h.failure }
	return h.next.DialContext(ctx, network, dst)
}

func (h *nfFailClosedHop) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	h.calls++
	if h.failure != nil { return nil, h.failure }
	return h.next.ListenPacket(ctx, dst)
}

type nfFailClosedLeaf struct {
	N.Dialer
	tcp net.Conn
	udp net.PacketConn
	calls int
}

func (l *nfFailClosedLeaf) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	l.calls++
	return l.tcp, nil
}
func (l *nfFailClosedLeaf) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	l.calls++
	return l.udp, nil
}

// Exercise the production explicit detour resolution and delegation twice.
// Simulated hop failures must propagate without selecting a different outbound.
func TestNFChainFailClosedTwoHop(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ctx := t.Context()
			dst := M.ParseSocksaddr("192.0.2.1:443")
			a, z := net.Pipe()
			defer a.Close()
			defer z.Close()
			udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil { t.Fatal(err) }
			defer udp.Close()
			leaf := &nfFailClosedLeaf{tcp:a, udp:udp}
			outer := &nfFailClosedHop{next:leaf}
			fallback := &nfFailClosedHop{next:leaf}
			manager := &nfFailClosedManager{nodes:map[string]adapter.Outbound{"outer":outer}, fallback:fallback}
			inner := &nfFailClosedHop{next:NewDetour(manager, "outer", false)}
			manager.nodes["inner"] = inner
			d := NewDetour(manager, "inner", false)
			attempt := func(d N.Dialer) (any, error) {
				if network == "tcp" {
					c, err := d.DialContext(ctx, network, dst)
					if c == nil { return nil, err }
					return c, err
				}
				c, err := d.ListenPacket(ctx, dst)
				if c == nil { return nil, err }
				return c, err
			}
			check := func(want error, wantLeafCalls int) {
				t.Helper()
				c, err := attempt(d)
				if want != nil {
					if c != nil || !errors.Is(err, want) { t.Fatalf("failure changed: %v", err) }
				} else if c == nil || err != nil { t.Fatalf("expected recovery: %v", err) }
				if manager.defaultCalls != 0 || fallback.calls != 0 || leaf.calls != wantLeafCalls {
					t.Fatalf("unexpected route: default=%d fallback=%d leaf=%d", manager.defaultCalls, fallback.calls, leaf.calls)
				}
			}
			check(nil, 1)
			innerErr := errors.New("inner transport unavailable")
			inner.failure = innerErr
			before := outer.calls
			check(innerErr, 1)
			if outer.calls != before { t.Fatal("inner failure bypassed inner hop") }
			inner.failure = nil
			outerErr := errors.New("outer transport unavailable")
			outer.failure = outerErr
			check(outerErr, 1)
			outer.failure = nil
			check(nil, 2)
			if c, err := attempt(NewDetour(manager, "missing", false)); c != nil || err == nil {
				t.Fatal("missing detour accepted")
			}
			if manager.defaultCalls != 0 || fallback.calls != 0 { t.Fatal("missing detour fell back") }
		})
	}
}
