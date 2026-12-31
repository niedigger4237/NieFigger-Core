package masque

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/common/hdvpn"
	M "github.com/sagernet/sing/common/metadata"
)

// A fresh socket owner per reconnect. ResetNetwork cancels the old setup
// context and forces protection and network binding for the new generation.
type hd5VPN struct {
	platform hdvpn.Platform
	endpoint netip.AddrPort
}

// Only host fixtures may omit the Android owner. Legacy or missing
// implementations must fail closed before an HD5 attempt.
func (v *hd5VPN) HandshakeNetworkGeneration() int64 {
	if p, ok := v.platform.(interface{ HandshakeNetworkGeneration() int64 }); ok {
		return p.HandshakeNetworkGeneration()
	}
	return 0
}

func (v *hd5VPN) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	setup := hdvpn.With(ctx, v.platform, "hd5", v.endpoint, v.endpoint, false)
	return hdvpn.Get(setup, "hd5").DialContext(ctx, network, dst)
}
func (*hd5VPN) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
