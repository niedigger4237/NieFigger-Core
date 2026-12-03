package wireguard

import "testing"

func TestNFPatch0022ReservedValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		values [][]uint8
		awg bool
		want [3]byte
		fail bool
	}{
		{"unset", [][]uint8{nil}, false, [3]byte{}, false},
		{"warp", [][]uint8{{1,2,255}}, false, [3]byte{1,2,255}, false},
		{"zero", [][]uint8{{0,0,0}, nil}, true, [3]byte{}, false},
		{"short", [][]uint8{{1,2}}, false, [3]byte{}, true},
		{"long", [][]uint8{{1,2,3,4}}, false, [3]byte{}, true},
		{"awg", [][]uint8{{1,2,3}}, true, [3]byte{}, true},
		{"multiple", [][]uint8{{1,2,3}, nil}, false, [3]byte{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts EndpointOptions
			if tc.awg { opts.Amnezia = &AmneziaOptions{} }
			for _, value := range tc.values { opts.Peers = append(opts.Peers, PeerOptions{Reserved: value}) }
			got, err := nfValidateReserved(opts)
			if (err != nil) != tc.fail || got != tc.want { t.Fatalf("reserved=%v error=%v", got, err) }
		})
	}
}
