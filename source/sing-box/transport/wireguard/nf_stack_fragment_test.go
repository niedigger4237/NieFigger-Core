//go:build with_gvisor

package wireguard

import "testing"

func TestNFPatch0025StackFragmentFamily(t *testing.T) {
	v4 := make([]byte, 20)
	v4[0] = 0x45
	v6 := make([]byte, 48)
	v6[0] = 0x60
	for _, flag := range []byte{0, 0x40} {
		v4[6] = flag
		if nfStackFragmentFamily(v4) != 0 { t.Fatal("unfragmented IPv4 classified") }
	}
	v4[6] = 0x20
	if nfStackFragmentFamily(v4) != 4 { t.Fatal("IPv4 more-fragments missing") }
	v4[6], v4[7] = 0, 1
	if nfStackFragmentFamily(v4) != 4 { t.Fatal("IPv4 offset missing") }
	v6[6] = 17
	if nfStackFragmentFamily(v6) != 0 { t.Fatal("unfragmented IPv6 classified") }
	v6[6] = 44
	if nfStackFragmentFamily(v6) != 6 { t.Fatal("IPv6 fragment header missing") }
	for _, packet := range [][]byte{nil, {0x45}, {0x60}} {
		if nfStackFragmentFamily(packet) != 0 { t.Fatal("short packet classified") }
	}
}
