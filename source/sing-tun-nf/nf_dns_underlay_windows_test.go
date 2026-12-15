package tun

import (
	"errors"
	"net/netip"
	"testing"
)

func TestNFWindowsDNSRouteSelection(t *testing.T) {
	a := nfWindowsRouteCandidate{index: 1, luid: 1, gateway: netip.MustParseAddr("192.0.2.1"), metric: 30}
	b := nfWindowsRouteCandidate{index: 2, luid: 2, gateway: netip.MustParseAddr("192.0.2.2"), metric: 40}
	c := b
	c.metric = 30
	d := b
	d.metric = 20
	for _, tc := range []struct {
		name string
		routes []nfWindowsRouteCandidate
		want uint32
		unknown bool
	}{
		{"no-route", nil, 0, false},
		{"minimum", []nfWindowsRouteCandidate{b, a}, 1, false},
		{"duplicate", []nfWindowsRouteCandidate{a, a}, 1, false},
		{"ambiguous", []nfWindowsRouteCandidate{a, c}, 0, true},
		{"lower-resolves-tie", []nfWindowsRouteCandidate{a, c, d}, 2, false},
		{"wide-metric", []nfWindowsRouteCandidate{{index: 3, metric: 1<<32}, a}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nfWindowsChooseDNSRoute(tc.routes)
			if tc.unknown {
				if !errors.Is(err, ErrNFWindowsDNSUnderlayUnknown) || got != nil {
					t.Fatalf("ambiguity not rejected: %v %v", got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == 0 && got == nil {
				return
			}
			if got == nil || got.index != tc.want {
				t.Fatalf("unexpected route: %v", got)
			}
		})
	}
}

func TestNFWindowsDNSUnderlayNativeRead(t *testing.T) {
	v4, v6, err := NFReadWindowsDNSUnderlay(nil)
	if errors.Is(err, ErrNFWindowsDNSUnderlayUnknown) {
		if v4 != nil || v6 != nil {
			t.Fatal("partial underlay escaped")
		}
		t.Logf("native read conservatively unavailable: %v", err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if v4 == nil && v6 == nil {
		t.Fatal("empty successful snapshot")
	}
	for _, p := range []*NFWindowsDNSUnderlay{v4, v6} {
		if p != nil && (p.Index == 0 || p.LUID == 0 || !p.Gateway.IsValid() || len(p.Prefixes) == 0 || len(p.DNSServers) == 0) {
			t.Fatal("incomplete successful native snapshot")
		}
	}
	t.Log("PASS native Windows underlay metadata read")
}
