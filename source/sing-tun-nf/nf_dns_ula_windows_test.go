package tun

import (
	"github.com/sagernet/sing-tun/internal/winipcfg"
	"net/netip"
	"testing"
)

func TestNFWindowsDNSVerifiedULASite(t *testing.T) {
	physical := &NFWindowsDNSUnderlay{Index: 7, LUID: 33}
	ra := winipcfg.RouteOriginRouterAdvertisement
	netmgmt := winipcfg.RouteProtocolNetMgmt
	site := nfWindowsDNSPolicyRoute{netip.MustParsePrefix("fd12:abcd:5678::/48"), netip.MustParseAddr("fe80::1%7"), 7, 33}
	link := nfWindowsDNSPolicyRoute{netip.MustParsePrefix("fd12:abcd:5678:1::/64"), netip.IPv6Unspecified(), 7, 33}
	host := nfWindowsDNSPolicyRoute{netip.MustParsePrefix("fd12:abcd:5678:1::4/128"), netip.IPv6Unspecified(), 7, 33}
	assigned := []netip.Prefix{netip.PrefixFrom(host.prefix.Addr(), 64)}
	var s nfDNSULASet
	if !s.collect(link, netmgmt, ra, physical) || !s.collect(host, winipcfg.RouteProtocolLocal, winipcfg.RouteOriginManual, physical) || s.matches(assigned) ||
		!s.collect(site, netmgmt, ra, physical) || !s.matches(assigned) {
		t.Fatal("incomplete or rejected site")
	}
	if s.collect(site, netmgmt, ra, physical) || s.matches(nil) || s.matches([]netip.Prefix{host.prefix}) ||
		s.matches([]netip.Prefix{netip.MustParsePrefix("fd12:abcd:5678:1::5/64")}) {
		t.Fatal("ambiguous site")
	}
	for _, p := range []string{"::/0", "::/1", "fc00::/7", "2001:db8::/48", "fd12:abcd:5678::/47", "fd12:abcd:5678::/128"} {
		bad := site
		bad.prefix = netip.MustParsePrefix(p)
		if new(nfDNSULASet).collect(bad, netmgmt, ra, physical) {
			t.Fatal("alternate route")
		}
	}
	bad := site
	bad.index++
	if new(nfDNSULASet).collect(bad, netmgmt, ra, physical) || new(nfDNSULASet).collect(site, netmgmt, winipcfg.RouteOriginManual, physical) {
		t.Fatal("wrong interface or origin")
	}
	bad = site
	bad.nextHop = netip.MustParseAddr("fe80::1%8")
	if new(nfDNSULASet).collect(bad, netmgmt, ra, physical) {
		t.Fatal("wrong scope")
	}
	s.site = netip.MustParsePrefix("fd12:abcd:3333::/48")
	if s.matches(assigned) {
		t.Fatal("wrong site")
	}
}
