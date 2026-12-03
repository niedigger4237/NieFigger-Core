package device

import (
	"strings"
	"testing"
)

func TestNieFiggerCPSBounds(t *testing.T) {
	for _, spec := range []string{"<r -1>", "<rc -1>", "<rd -1>", "<dz -1>",
		"<r 65508>", "<rc 999999999999999999999>", "<rd 65508>", "<dz 65508>",
		"<r 65504><t>", "<r 40000><r 40000>", "<b 0x"+strings.Repeat("ab", 65508)+">"} {
		if _, err := newObfChain(spec); err == nil {
			t.Fatal("unsafe CPS accepted")
		}
	}
}

func TestNieFiggerCPSValid(t *testing.T) {
	for _, tc := range []struct{ spec string; size int }{
		{"<b 0x0102><r 4>", 6}, {"<c><t><rc 2><rd 3>", 13},
		{"<d><ds><dz 2><r 0>", 2}, {"<r 65503><t>", 65507},
		{"<r 65507>", 65507}, {"<r +1>", 1},
	} {
		chain, err := newObfChain(tc.spec)
		if err != nil || chain == nil || chain.ObfuscatedLen(0) != tc.size {
			t.Fatalf("valid CPS rejected: %q: %v", tc.spec, err)
		}
		buf := make([]byte, tc.size)
		chain.Obfuscate(buf, nil)
	}
}
