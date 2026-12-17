package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type scopeDNS struct {
	adapter.DNSRouter
	answers []netip.Addr
	calls   int
}

func (r *scopeDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.calls++
	return r.answers, nil
}

type scopeSocket struct{ seen []netip.Addr }

func (s *scopeSocket) DialContext(_ context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	if dst.Fqdn != "" {
		panic("unresolved")
	}
	s.seen = append(s.seen, dst.Addr)
	a, b := net.Pipe()
	b.Close()
	return a, nil
}
func (s *scopeSocket) DialParallelNetwork(_ context.Context, _ string, dst M.Socksaddr, ips []netip.Addr, _ *C.NetworkStrategy, _, _ []C.InterfaceType, _ time.Duration) (net.Conn, error) {
	if dst.Fqdn != "" || dst.Addr != ips[0] {
		panic("unresolved")
	}
	s.seen = append(s.seen, ips...)
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

type scopePacket struct{ net.PacketConn }

func (scopePacket) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (s *scopeSocket) ListenPacket(_ context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	s.seen = append(s.seen, dst.Addr)
	return scopePacket{}, nil
}
func (s *scopeSocket) ListenSerialNetworkPacket(_ context.Context, dst M.Socksaddr, ips []netip.Addr, _ *C.NetworkStrategy, _, _ []C.InterfaceType, _ time.Duration) (net.PacketConn, netip.Addr, error) {
	if dst.Fqdn != "" || dst.Addr != ips[0] {
		panic("unresolved")
	}
	s.seen = append(s.seen, ips...)
	return scopePacket{}, ips[0], nil
}

func TestPublicServerScope(t *testing.T) {
	for _, host := range []string{"::", "::1", "0.0.0.0", "127.0.0.1", "::ffff:127.0.0.1", "10.2.3.4", "100.127.255.255", "169.254.1.1", "172.16.0.1", "192.168.1.1", "198.18.1.1", "192.0.2.1", "203.0.113.1", "224.0.0.1", "240.1.1.1", "fc00::1", "fe80::1", "ff02::1", "64:ff9b::1", "2001::1", "2002::1", "2001:db8::1", "3fff::1", "2620:4f:8000::1", "2606:4700::1%eth0"} {
		if publicServer(netip.MustParseAddr(host)) {
			t.Error(host)
		}
	}
	if _, err := New(context.Background(), option.DialerOptions{NFPublicServerOnly: true, Detour: "direct"}, true); !errors.Is(err, errServerScope) {
		t.Fatal(err)
	}
}

func TestPublicServerReconnect(t *testing.T) {
	ctx := context.Background()
	host := M.ParseSocksaddr("node.invalid:443")
	local := netip.MustParseAddr("::ffff:10.0.0.1")
	v4 := netip.MustParseAddr("8.8.8.8")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	mixed := []netip.Addr{local, v6, netip.MustParseAddr("::ffff:8.8.8.8")}
	for _, parallel := range []bool{true, false} {
		socket := new(scopeSocket)
		gate := &publicServerDialer{socket}
		dns := new(scopeDNS)
		d := &resolveParallelNetworkDialer{resolveDialer: resolveDialer{router: dns, dialer: gate, parallel: parallel}, dialer: gate}
		for i, answer := range [][]netip.Addr{mixed, mixed, {local}, nil, {v4}} {
			dns.answers = answer
			before := len(socket.seen)
			c, e := d.DialContext(ctx, "tcp", host)
			p, ip, u := d.ListenPacketWithDestination(ctx, host)
			if i == 2 || i == 3 {
				if !errors.Is(e, errServerScope) || !errors.Is(u, errServerScope) || len(socket.seen) != before {
					t.Fatal("unsafe retry", i, e, u)
				}
				continue
			}
			if e != nil || u != nil || ip != answer[0].Unmap() && ip != v6 {
				t.Fatal(i, e, u, ip)
			}
			c.Close()
			if _, err := p.WriteTo(nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 53))); !errors.Is(err, errServerScope) {
				t.Fatal("udp bypass")
			}
			if _, err := p.WriteTo(nil, M.SocksaddrFrom(v4, 53)); err != nil {
				t.Fatal(err)
			}
		}
		c, err := d.DialParallelNetwork(ctx, "udp", host, mixed, nil, nil, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		_, ip, err := d.ListenSerialNetworkPacket(ctx, host, mixed, nil, nil, nil, 0)
		if err != nil || ip != v6 || dns.calls != 10 || mixed[0] != local {
			t.Fatal("cache or pre-resolution", err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := gate.DialContext(cancelled, "tcp", M.SocksaddrFrom(v4, 80)); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		for _, ip := range socket.seen {
			if ip != v4 && ip != v6 {
				t.Fatal(ip)
			}
		}
	}
}
