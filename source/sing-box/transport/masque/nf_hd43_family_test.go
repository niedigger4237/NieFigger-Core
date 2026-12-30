package masque

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

// The Linux/Android stack dialer selects a local address by IsIPv4().
// The real outbound constructs TCPAddr.IP with net.ParseIP, which can
// represent a four-byte address as IPv4-mapped IPv6.
type hd43AddressDialer struct {
	nfLoopDialer
	calls  int
	family netip.Addr
	port   uint16
}

var errHD43DialStop = errors.New("reached expected TCP dialer")

func (d *hd43AddressDialer) DialContext(_ context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	d.calls++
	if network != "tcp" || dst.Fqdn != "" || dst.Port != d.port || dst.Addr != d.family || dst.IsIPv4() != d.family.Is4() {
		return nil, errors.New("unexpected address family or destination")
	}
	return nil, errHD43DialStop
}

func TestHD43H2AddressFamily(t *testing.T) {
	for _, tc := range []struct {
		name string
		ip   net.IP
		want string
	}{
		{"parsed4", net.ParseIP("192.0.2.8"), "192.0.2.8"},
		{"compact4", net.IP{192, 0, 2, 8}, "192.0.2.8"},
		{"mapped4", net.ParseIP("::ffff:192.0.2.8"), "192.0.2.8"},
		{"ipv6", net.ParseIP("2001:db8::12"), "2001:db8::12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf, _ := nfTLS(t)
			d := &hd43AddressDialer{family: netip.MustParseAddr(tc.want), port: 8443}
			_, _, _, err := ConnectTunnelH2(t.Context(), d, conf, &net.TCPAddr{IP: tc.ip, Port: int(d.port)}, "https://localhost")
			if d.calls != 1 || !errors.Is(err, errHD43DialStop) {
				t.Fatal("H2 supplied the wrong address family to TCP")
			}
		})
	}
}
