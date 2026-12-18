//go:build linux && !android

package wireguard

import (
	"bytes"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"net"
	"testing"
	"time"
)

func TestS13Native(t *testing.T) {
	for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
		for _, strategy := range []string{"baseline", "fake_once"} {
			t.Run(host+strategy, func(t *testing.T) {
				must := func(e error) {
					t.Helper()
					if e != nil {
						t.Fatal(e)
					}
				}
				u, e := net.ListenPacket("udp", host)
				must(e)
				defer u.Close()
				buf := make([]byte, 256)
				var read func() (int, int, net.Addr)
				if host[0] == '[' {
					c := ipv6.NewPacketConn(u)
					must(c.SetControlMessage(ipv6.FlagHopLimit, true))
					read = func() (int, int, net.Addr) { n, m, a, e := c.ReadFrom(buf); must(e); return n, m.HopLimit, a }
				} else {
					c := ipv4.NewPacketConn(u)
					must(c.SetControlMessage(ipv4.FlagTTL, true))
					read = func() (int, int, net.Addr) { n, m, a, e := c.ReadFrom(buf); must(e); return n, m.TTL, a }
				}
				b := newByeDPIBind(nil, strategy)
				defer b.Close()
				ep, e := b.ParseEndpoint(u.LocalAddr().String())
				must(e)
				p := make([]byte, 151)
				p[3] = 1
				p[150] = 42
				for range 2 {
					_, port, e := b.Open(0)
					must(e)
					must(u.SetDeadline(time.Now().Add(time.Second)))
					for i := range 2 {
						must(b.Send([][]byte{bytes.Clone(p)}, ep, 3))
						if i == 0 && strategy == "fake_once" {
							n, ttl, a := read()
							if ttl != 8 || !bytes.Equal(buf[:n], make([]byte, 64)) || a.(*net.UDPAddr).Port != int(port) {
								t.Fatal(n, ttl, a)
							}
						}
						n, ttl, a := read()
						if ttl == 8 || !bytes.Equal(buf[:n], p[3:]) || a.(*net.UDPAddr).Port != int(port) {
							t.Fatal(n, ttl, a)
						}
					}
					must(b.Close())
				}
			})
		}
	}
}
func TestS13Validation(t *testing.T) {
	o := EndpointOptions{Transport: TransportProtonUDPByeDPI, ByeDPI: &option.ProtonUDPByeDPIOptions{Strategy: "fake_once"}, Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("127.0.0.1:51820")}}}
	if e := validateWireGuardTransport(o); e != nil {
		t.Fatal(e)
	}
	for i, edit := range []func(*EndpointOptions){
		func(x *EndpointOptions) { x.Transport = "" }, func(x *EndpointOptions) { x.ByeDPI = nil }, func(x *EndpointOptions) { x.ByeDPI = &option.ProtonUDPByeDPIOptions{Strategy: "auto"} }, func(x *EndpointOptions) { x.NFHasDetour = true }, func(x *EndpointOptions) { x.ListenPort = 1 }, func(x *EndpointOptions) { x.Amnezia = &AmneziaOptions{} }, func(x *EndpointOptions) { x.Peers = nil },
	} {
		x := o
		edit(&x)
		if validateWireGuardTransport(x) == nil {
			t.Fatal(i)
		}
	}
}
