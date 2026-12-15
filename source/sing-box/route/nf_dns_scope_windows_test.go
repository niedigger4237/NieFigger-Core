package route

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func nfWindowsDNSFixture() nfWindowsDNSSnapshot {
	return nfWindowsDNSSnapshot{
		Complete: true,
		IPv4: []nfWindowsDNSPath{{
			AdapterGUID: windows.GUID{Data1: 1},
			NetworkGUID: windows.GUID{Data1: 2},
			Gateway: netip.MustParseAddr("192.0.2.1"),
			GatewayMAC: net.HardwareAddr{2, 1, 2, 3, 4, 5},
			Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24"), netip.MustParsePrefix("198.51.100.4/24")},
			DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("198.51.100.53")},
		}},
		IPv6: []nfWindowsDNSPath{{
			AdapterGUID: windows.GUID{Data1: 1},
			NetworkGUID: windows.GUID{Data1: 2},
			Gateway: netip.MustParseAddr("fe80::1%12"),
			GatewayMAC: net.HardwareAddr{2, 1, 2, 3, 4, 5},
			Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::abcd/64")},
			DNSServers: []netip.Addr{netip.MustParseAddr("fe80::53%12")},
		}},
	}
}

func TestNFWindowsDNSPhysicalFingerprintStable(t *testing.T) {
	first := nfWindowsDNSPhysicalFingerprint(nfWindowsDNSFixture())
	if len(first) != 64 {
		t.Fatalf("valid dual-stack snapshot rejected: %q", first)
	}
	s := nfWindowsDNSFixture()
	s.IPv4[0].Prefixes[0], s.IPv4[0].Prefixes[1] = s.IPv4[0].Prefixes[1], s.IPv4[0].Prefixes[0]
	s.IPv4[0].Prefixes = append(s.IPv4[0].Prefixes, netip.MustParsePrefix("192.0.2.99/24"))
	s.IPv6[0].Prefixes[0] = netip.MustParsePrefix("2001:db8::1234/64")
	s.IPv6[0].Gateway = netip.MustParseAddr("fe80::1%42")
	s.IPv6[0].DNSServers[0] = netip.MustParseAddr("fe80::53%42")
	if got := nfWindowsDNSPhysicalFingerprint(s); got != first {
		t.Fatalf("equivalent physical snapshot changed fingerprint: %q", got)
	}
}

func TestNFWindowsDNSPhysicalFingerprintIsolation(t *testing.T) {
	first := nfWindowsDNSPhysicalFingerprint(nfWindowsDNSFixture())
	for _, tc := range []struct {
		name string
		change func(*nfWindowsDNSSnapshot)
	}{
		{"adapter", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].AdapterGUID.Data1++ }},
		{"network", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].NetworkGUID.Data1++ }},
		{"gateway", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].Gateway = netip.MustParseAddr("192.0.2.2") }},
		{"gateway-mac", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].GatewayMAC[5]++ }},
		{"prefix", func(s *nfWindowsDNSSnapshot) { s.IPv6[0].Prefixes[0] = netip.MustParsePrefix("2001:db8:1::1/64") }},
		{"dns-address", func(s *nfWindowsDNSSnapshot) { s.IPv6[0].DNSServers[0] = netip.MustParseAddr("fe80::54%12") }},
		{"dns-order", func(s *nfWindowsDNSSnapshot) { d := s.IPv4[0].DNSServers; d[0], d[1] = d[1], d[0] }},
		{"ipv4-only", func(s *nfWindowsDNSSnapshot) { s.IPv6 = nil }},
		{"ipv6-only", func(s *nfWindowsDNSSnapshot) { s.IPv4 = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := nfWindowsDNSFixture()
			tc.change(&s)
			if got := nfWindowsDNSPhysicalFingerprint(s); len(got) != 64 || got == first {
				t.Fatalf("changed network not isolated: %q", got)
			}
		})
	}
}

func TestNFWindowsDNSPhysicalFingerprintUnknown(t *testing.T) {
	for _, tc := range []struct {
		name string
		change func(*nfWindowsDNSSnapshot)
	}{
		{"incomplete", func(s *nfWindowsDNSSnapshot) { s.Complete = false }},
		{"offline", func(s *nfWindowsDNSSnapshot) { s.IPv4, s.IPv6 = nil, nil }},
		{"ambiguous", func(s *nfWindowsDNSSnapshot) { s.IPv4 = append(s.IPv4, s.IPv4[0]) }},
		{"adapter-unknown", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].AdapterGUID = windows.GUID{} }},
		{"network-unknown", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].NetworkGUID = windows.GUID{} }},
		{"gateway-unknown", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].Gateway = netip.Addr{} }},
		{"gateway-wrong-family", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].Gateway = netip.MustParseAddr("fe80::1") }},
		{"mac-unknown", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].GatewayMAC = nil }},
		{"mac-zero", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].GatewayMAC = make(net.HardwareAddr, 6) }},
		{"mac-multicast", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].GatewayMAC[0] = 1 }},
		{"prefix-unknown", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].Prefixes = nil }},
		{"dns-unknown", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].DNSServers = nil }},
		{"dns-loopback", func(s *nfWindowsDNSSnapshot) { s.IPv4[0].DNSServers[0] = netip.MustParseAddr("127.0.0.1") }},
		{"dns-placeholder", func(s *nfWindowsDNSSnapshot) { s.IPv6[0].DNSServers[0] = netip.MustParseAddr("fec0:0:0:ffff::1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := nfWindowsDNSFixture()
			tc.change(&s)
			if got := nfWindowsDNSPhysicalFingerprint(s); got != "" {
				t.Fatalf("incomplete/ambiguous snapshot admitted: %q", got)
			}
		})
	}
}


func TestNFWindowsDNSAuxiliaryRouteFingerprint(t *testing.T) {
	a:=nfWindowsDNSFixture()
	base:=nfWindowsDNSPhysicalFingerprint(a)
	a.IPv4[0].AuxiliaryRoutes=[]string{"adapter-a|network-a|192.168.80.0/20","adapter-a|network-a|192.168.81.7/32"}
	first:=nfWindowsDNSPhysicalFingerprint(a)
	if first==base||len(first)!=64{t.Fatal("auxiliary route not bound to fingerprint")}
	a.IPv4[0].AuxiliaryRoutes=[]string{"adapter-a|network-a|192.168.81.7/32","adapter-a|network-a|192.168.80.0/20","adapter-a|network-a|192.168.80.0/20"}
	if nfWindowsDNSPhysicalFingerprint(a)!=first{t.Fatal("route ordering changed fingerprint")}
	a.IPv4[0].AuxiliaryRoutes[0]="adapter-b|network-a|192.168.81.7/32"
	if nfWindowsDNSPhysicalFingerprint(a)==first{t.Fatal("changed auxiliary adapter shared scope")}
}
