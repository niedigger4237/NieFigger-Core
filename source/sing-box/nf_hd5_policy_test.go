package box

import (
	"github.com/sagernet/sing-box/option"
	"net/netip"
	"testing"
)

func TestHD5Graph(t *testing.T) {
	for _, name := range []string{"normal", "noGraph", "self", "unknown", "chain", "nested", "fallback", "insecure", "private", "wrongExit", "dnsLeak", "wg", "wgNoRoute", "adaptive"} {
		t.Run(name, func(t *testing.T) {
			dns := &option.RemoteDNSServerOptions{}
			dns.Server = "1.1.1.1"
			dns.Detour = "exit"
			h := &option.NFMasqueHandshake{Helper: "via", H2Address: "192.0.2.8", H2Port: 443}
			m := &option.MASQUEOutboundOptions{Credentials: &option.MASQUEStaticCredentials{IPv4: "192.0.2.2"}, Address: "192.0.2.3", Port: 443, NFManagedClient: true, NFMasqueHandshake: h}
			helper := *m
			helper.NFMasqueHandshake = nil
			o := option.Options{DNS: &option.DNSOptions{}, Route: &option.RouteOptions{Final: "exit"}, Outbounds: []option.Outbound{{Type: "masque", Tag: "exit", Options: m}, {Type: "masque", Tag: "via", Options: &helper}}}
			o.DNS.Servers = []option.DNSServerOptions{{Type: "udp", Tag: "dns", Options: dns}}
			switch name {
			case "noGraph":
				o.Outbounds = o.Outbounds[:1]
			case "self":
				h.Helper = "exit"
			case "unknown":
				h.Helper = "unknown"
			case "chain":
				helper.Detour = "exit"
			case "nested":
				helper.NFMasqueHandshake = h
			case "fallback":
				m.AutoHTTP2 = true
			case "insecure":
				m.TLS = &option.MASQUEOutboundTLSOptions{Insecure: true}
			case "private":
				h.H2Address = "127.0.0.1"
			case "wrongExit":
				o.Route.Final = "via"
			case "dnsLeak":
				dns.Detour = "via"
			case "wg", "wgNoRoute", "adaptive":
				w := &option.WireGuardEndpointOptions{Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.4/32")}, Peers: []option.WireGuardPeer{{Address: "192.0.2.5", Port: 443, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}}
				if name == "wgNoRoute" {
					w.Peers[0].AllowedIPs = nil
				}
				if name == "adaptive" {
					w.NFAWGAdaptiveRecovery = true
				}
				o.Outbounds = o.Outbounds[:1]
				o.Endpoints = []option.Endpoint{{Tag: "via", Type: "wireguard", Options: w}}
			}
			if (validateMasqueHandshake(o) == nil) != (name == "normal" || name == "wg") {
				t.Fatal("unexpected admission")
			}
		})
	}
}
