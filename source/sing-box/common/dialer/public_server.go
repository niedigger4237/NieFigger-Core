package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

var errServerScope = errors.New("no permitted public transport server address")

// Conservative exceptions to global unicast. Exclude entire protocol
// assignment blocks, transition space, documentation and AS112.
var specialServers = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.175.48.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20",
	} {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	return prefixes
}()

func publicServer(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && ip.As16()[0]>>5 != 1 {
		return false
	}
	for _, p := range specialServers {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func permittedServers(ips []netip.Addr) ([]netip.Addr, error) {
	// Never edit a DNS cache entry or caller-owned parallel candidates.
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if publicServer(ip) {
			out = append(out, ip.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, errServerScope
	}
	return out, nil
}

func (d *resolveDialer) lookupServer(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := d.router.Lookup(ctx, host, d.queryOptions)
	if _, ok := d.dialer.(*publicServerDialer); ok && err == nil {
		return permittedServers(ips)
	}
	return ips, err
}

// Installed below resolution, above socket and interface selection. Never
// pass a name to the system dialer, including for pre-resolved alternatives.
type publicServerDialer struct{ next ParallelNetworkDialer }

func checkedServer(ctx context.Context, dst M.Socksaddr, ips []netip.Addr) (M.Socksaddr, []netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return M.Socksaddr{}, nil, err
	}
	if len(ips) == 0 {
		ips = []netip.Addr{dst.Addr}
	}
	allowed, err := permittedServers(ips)
	if err != nil {
		return M.Socksaddr{}, nil, err
	}
	return M.SocksaddrFrom(allowed[0], dst.Port), allowed, nil
}

func (d *publicServerDialer) DialContext(ctx context.Context, n string, dst M.Socksaddr) (net.Conn, error) {
	addr, _, err := checkedServer(ctx, dst, nil)
	if err != nil {
		return nil, err
	}
	return d.next.DialContext(ctx, n, addr)
}
func (d *publicServerDialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	addr, _, err := checkedServer(ctx, dst, nil)
	if err != nil {
		return nil, err
	}
	conn, err := d.next.ListenPacket(ctx, addr)
	if err != nil {
		return nil, err
	}
	return &publicPacket{conn}, nil
}
func (d *publicServerDialer) DialParallelNetwork(ctx context.Context, n string, dst M.Socksaddr, ips []netip.Addr, s *C.NetworkStrategy, i, f []C.InterfaceType, delay time.Duration) (net.Conn, error) {
	addr, allowed, err := checkedServer(ctx, dst, ips)
	if err != nil {
		return nil, err
	}
	return d.next.DialParallelNetwork(ctx, n, addr, allowed, s, i, f, delay)
}
func (d *publicServerDialer) ListenSerialNetworkPacket(ctx context.Context, dst M.Socksaddr, ips []netip.Addr, s *C.NetworkStrategy, i, f []C.InterfaceType, delay time.Duration) (net.PacketConn, netip.Addr, error) {
	addr, allowed, err := checkedServer(ctx, dst, ips)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	conn, ip, err := d.next.ListenSerialNetworkPacket(ctx, addr, allowed, s, i, f, delay)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return &publicPacket{conn}, ip, nil
}

type publicPacket struct{ net.PacketConn }

func (p *publicPacket) WriteTo(b []byte, a net.Addr) (int, error) {
	var dst netip.AddrPort
	switch v := a.(type) {
	case *net.UDPAddr:
		if v != nil {
			dst = v.AddrPort()
		}
	case M.Socksaddr:
		dst = v.AddrPort()
	}
	if !publicServer(dst.Addr()) {
		return 0, errServerScope
	}
	return p.PacketConn.WriteTo(b, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())))
}
