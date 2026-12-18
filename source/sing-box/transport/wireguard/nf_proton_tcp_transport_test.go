package wireguard

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNFProtonTCPTransportValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*EndpointOptions)
		fail bool
	}{
		{"valid", func(o *EndpointOptions) {}, false},
		{"byedpi", func(o *EndpointOptions) { o.Transport = TransportProtonTCPByeDPI }, false},
		{"byedpi-detour", func(o *EndpointOptions) { o.Transport = TransportProtonTCPByeDPI; o.NFHasDetour = true }, true},
		{"ipv6", func(o *EndpointOptions) { o.Peers[0].Endpoint = M.ParseSocksaddr("[2001:db8::1]:443") }, false},
		{"domain", func(o *EndpointOptions) { o.Peers[0].Endpoint = M.ParseSocksaddr("example.com:443") }, true},
		{"zero-port", func(o *EndpointOptions) { o.Peers[0].Endpoint = M.ParseSocksaddr("192.0.2.1:0") }, true},
		{"unspecified", func(o *EndpointOptions) { o.Peers[0].Endpoint = M.ParseSocksaddr("0.0.0.0:443") }, true},
		{"no-peer", func(o *EndpointOptions) { o.Peers = nil }, true},
		{"two-peers", func(o *EndpointOptions) { o.Peers = append(o.Peers, o.Peers[0]) }, true},
		{"amnezia", func(o *EndpointOptions) { o.Amnezia = &AmneziaOptions{} }, true},
		{"listen-port", func(o *EndpointOptions) { o.ListenPort = 51820 }, true},
		{"reserved", func(o *EndpointOptions) { o.Peers[0].Reserved = []byte{0, 1, 0} }, true},
		{"zero-reserved", func(o *EndpointOptions) { o.Peers[0].Reserved = []byte{0, 0, 0} }, false},
		{"short-reserved", func(o *EndpointOptions) { o.Peers[0].Reserved = []byte{0} }, true},
		{"unknown", func(o *EndpointOptions) { o.Transport = "tcp" }, true},
		{"default-udp", func(o *EndpointOptions) { o.Transport = ""; o.Amnezia = &AmneziaOptions{} }, false},
		{"explicit-udp", func(o *EndpointOptions) { o.Transport = TransportUDP; o.ListenPort = 51820 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := EndpointOptions{Transport: TransportProtonTCP, Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("192.0.2.1:443")}}}
			tc.edit(&o)
			if err := validateWireGuardTransport(o); (err != nil) != tc.fail { t.Fatalf("unexpected validation: %v", err) }
			if tc.fail {
				if ep, err := NewEndpoint(o); ep != nil || err == nil { t.Fatal("invalid transport accepted by endpoint") }
			}
		})
	}
}

func TestNFProtonTCPTransportBindSelection(t *testing.T) {
	d := &protonTestDialer{}
	ap := netip.MustParseAddrPort("192.0.2.1:443")
	e := &Endpoint{
		options: EndpointOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger(), Dialer: d},
		peers: []peerConfig{{endpoint: ap}},
	}
	for _, mode := range []string{"", TransportUDP, TransportProtonTCP, TransportProtonTCPByeDPI} {
		e.options.Transport = mode
		b, native, err := e.selectBind()
		if err != nil || native { t.Fatalf("%s: native=%v err=%v", mode, native, err) }
		switch mode {
		case TransportProtonTCP, TransportProtonTCPByeDPI:
			tcp, ok := b.(*protonTCPBind)
			if !ok || tcp.endpoint != ap { t.Fatalf("incorrect TCP bind: %T", b) }
			_, wrapped := tcp.dialer.(*protonTCPByeDPIDialer)
			if wrapped != (mode == TransportProtonTCPByeDPI) { t.Fatal("incorrect split selection") }
		default:
			if _, ok := b.(*ClientBind); !ok { t.Fatalf("UDP bind changed: %T", b) }
		}
	}
	if d.calls.Load() != 0 { t.Fatal("selection opened network sockets") }
}

func TestNFProtonTCPTransportJSON(t *testing.T) {
	for _, input := range []string{`{}`, `{"transport":"udp"}`, `{"transport":"proton_tcp"}`, `{"transport":"proton_tcp_byedpi"}`} {
		var o, copy option.WireGuardEndpointOptions
		if err := json.Unmarshal([]byte(input), &o); err != nil { t.Fatal(err) }
		b, err := json.Marshal(o)
		if err != nil { t.Fatal(err) }
		if err := json.Unmarshal(b, &copy); err != nil { t.Fatal(err) }
		if copy.Transport != o.Transport { t.Fatal("transport lost on round trip") }
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(b, &fields); err != nil { t.Fatal(err) }
		if _, present := fields["transport"]; present != (o.Transport != "") { t.Fatal("legacy configuration serialization changed") }
	}
}
