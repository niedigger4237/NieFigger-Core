// Package hdvpn scopes socket protection to one experimental VPN profile.
package hdvpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	M "github.com/sagernet/sing/common/metadata"
)

// The platform must bind a duplicate of fd to a physical Android Network,
// protect the original with the live VpnService and recheck ownership.
// A zero result means there is no verified VPN owner.
type Platform interface {
	BindHandshakeDetourSocket(fd int, expected int64) (int64, error)
}

type Sockets struct {
	platform    Platform
	helper      string
	generation  atomic.Int64
	outer, peer netip.AddrPort
	h2          bool
}
type key struct{}

func With(ctx context.Context, p Platform, helper string, outer, peer netip.AddrPort, h2 bool) context.Context {
	return context.WithValue(ctx, key{}, &Sockets{platform: p, helper: helper, outer: outer, peer: peer, h2: h2})
}
func Get(ctx context.Context, helper string) *Sockets {
	s, _ := ctx.Value(key{}).(*Sockets)
	if s == nil || s.helper != helper {
		return nil
	}
	return s
}
func (s *Sockets) control(_, _ string, c syscall.RawConn) error {
	if s.platform == nil {
		return errors.New("HD3 missing VPN owner")
	}
	var verified bool
	err := c.Control(func(fd uintptr) {
		current, err := s.platform.BindHandshakeDetourSocket(int(fd), s.generation.Load())
		if err == nil && current > 0 {
			s.generation.CompareAndSwap(0, current)
			verified = current == s.generation.Load()
		}
	})
	if err != nil || !verified {
		return errors.New("HD3 VPN socket binding or protection failed")
	}
	return nil
}

func (s *Sockets) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	want := "udp"
	if s.h2 {
		want = "tcp"
	}
	// H2 passes net.ParseIP(...).AddrPort(), which encodes numeric
	// IPv4 as ::ffff:a.b.c.d. Compare canonical addresses and always dial
	// the configured IPv4 tuple. Never resolve names or enable IPv6 here.
	if dst.Fqdn != "" || !s.outer.Addr().Is4() || dst.Addr.Unmap() != s.outer.Addr() ||
		dst.Port != s.outer.Port() || network != want {
		return nil, errors.New("HD3 unexpected MASQUE transport or address")
	}
	return (&net.Dialer{Control: s.control}).DialContext(ctx, want+"4", s.outer.String())
}
func (s *Sockets) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	if !dst.IsIPv4() || dst.AddrPort() != s.peer {
		return nil, errors.New("HD3 unexpected UDP peer")
	}
	return (&net.ListenConfig{Control: s.control}).ListenPacket(ctx, "udp4", "0.0.0.0:0")
}
