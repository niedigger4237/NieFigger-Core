package tun

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/sing-tun"
	"go4.org/netipx"
)

type nfTestAutoRedirect struct{ tun.AutoRedirect }

func nfTestRouteSet(t *testing.T, prefixes ...string) *netipx.IPSet {
	t.Helper()
	var builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		builder.AddPrefix(netip.MustParsePrefix(prefix))
	}
	set, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestNFPatch0005StartupRouteSets(t *testing.T) {
	for _, tc := range []struct {
		name string
		android, platform, redirect, want bool
	}{
		{"android native redirect", true, false, true, true},
		{"android native no redirect", true, false, false, true},
		{"android platform redirect", true, true, true, false},
		{"android platform no redirect", true, true, false, false},
		{"linux native redirect", false, false, true, false},
		{"linux native no redirect", false, false, false, true},
		{"other platform", false, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			explicit := netip.MustParsePrefix("10.0.0.0/8")
			in := Inbound{
				usePlatformInterface: tc.platform,
				tunOptions: tun.Options{Inet4RouteAddress: []netip.Prefix{explicit}},
				routeAddressSet: []*netipx.IPSet{nfTestRouteSet(t, "192.0.2.0/24", "2001:db8::/32")},
				routeExcludeAddressSet: []*netipx.IPSet{nfTestRouteSet(t, "192.0.2.128/25", "2001:db8:1::/48")},
			}
			if tc.redirect {
				in.autoRedirect = nfTestAutoRedirect{}
			}
			got := in.nfStartupTunOptions(tc.android)
			want4 := []netip.Prefix{explicit}
			var want6, exclude4, exclude6 []netip.Prefix
			if tc.want {
				want4 = append(want4, netip.MustParsePrefix("192.0.2.0/24"))
				want6 = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
				exclude4 = []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")}
				exclude6 = []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")}
			}
			if !slices.Equal(got.Inet4RouteAddress, want4) ||
				!slices.Equal(got.Inet6RouteAddress, want6) ||
				!slices.Equal(got.Inet4RouteExcludeAddress, exclude4) ||
				!slices.Equal(got.Inet6RouteExcludeAddress, exclude6) {
				t.Fatalf("unexpected routes: v4=%v v6=%v exclude4=%v exclude6=%v", got.Inet4RouteAddress, got.Inet6RouteAddress, got.Inet4RouteExcludeAddress, got.Inet6RouteExcludeAddress)
			}
		})
	}
}

func TestNFPatch0005NativeRouteExclusion(t *testing.T) {
	in := Inbound{
		autoRedirect: nfTestAutoRedirect{},
		tunOptions: tun.Options{
			AutoRoute: true,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd00::1/126")},
		},
		routeExcludeAddressSet: []*netipx.IPSet{nfTestRouteSet(t, "192.0.2.0/24", "2001:db8::/32")},
	}
	options := in.nfStartupTunOptions(true)
	routes, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"192.0.2.42", false},
		{"2001:db8::42", false},
		{"198.51.100.42", true},
		{"2001:db9::42", true},
	} {
		addr := netip.MustParseAddr(tc.addr)
		got := slices.ContainsFunc(routes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
		if got != tc.want {
			t.Fatalf("route coverage for %s = %v, want %v", addr, got, tc.want)
		}
	}
}
