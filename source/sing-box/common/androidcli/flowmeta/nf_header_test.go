package flowmeta

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
)

func TestNFPatch0006AuthenticatedHeader(t *testing.T) {
	for _, udp := range []bool{false, true} {
		h := testHeader(udp)
		h.UID = UnknownUID
		b, err := h.Marshal(testToken)
		if err != nil {
			t.Fatal(err)
		}
		verify := func(token string) bool { return token == testToken }
		got, n, token, err := ParseAuth(append(b, 1, 2), udp, verify)
		if err != nil || got != h || n != len(b) || token != testToken {
			t.Fatalf("authenticated round trip: %v %d %q %v", got, n, token, err)
		}
		if _, _, _, err := ParseAuth(b, udp, func(string) bool { return false }); err == nil {
			t.Fatal("accepted rejected account")
		}
		for _, offset := range []int{0, 12, 13, 14, 28, 30, 31, 32} {
			bad := bytes.Clone(b)
			bad[offset] ^= 1
			if _, _, _, err := ParseAuth(bad, udp, verify); err == nil {
				t.Fatalf("accepted corrupted field at %d", offset)
			}
		}
		if !udp {
			reader := bytes.NewReader(append(b, 1, 2))
			got, err := ReadAuth(reader, verify)
			if err != nil || got != h || reader.Len() != 2 {
				t.Fatalf("read auth/payload: %v %v remaining=%d", got, err, reader.Len())
			}
		}
	}
}

func TestNFPatch0006HeaderContextAndReply(t *testing.T) {
	h := testHeader(true)
	ctx := ContextWithHeader(context.Background(), h)
	if got, ok := HeaderFromContext(ctx); !ok || got != h {
		t.Fatal("lost flow metadata in context")
	}
	if _, ok := HeaderFromContext(context.Background()); ok {
		t.Fatal("unexpected metadata on unrelated context")
	}
	remote := netip.MustParseAddrPort("203.0.113.8:53")
	reply := h.Reverse(remote)
	if reply.Source != remote || reply.Destination != h.Source || reply.UID != UnknownUID || !reply.UDP {
		t.Fatalf("wrong reverse tuple: %v", reply)
	}
}
