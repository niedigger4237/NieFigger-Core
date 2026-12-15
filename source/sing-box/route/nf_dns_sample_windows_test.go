package route

import (
	"errors"
	"testing"

	"github.com/sagernet/sing-tun"
)

func TestNFWindowsDNSNativeFingerprint(t *testing.T) {
	fingerprint, err := nfSampleWindowsDNSFingerprint(nil)
	if errors.Is(err, tun.ErrNFWindowsDNSUnderlayUnknown) {
		if fingerprint != "" {
			t.Fatal("unknown native state admitted")
		}
		t.Logf("native scope unavailable (not a positive identity test): %v", err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(fingerprint) != 64 {
		t.Fatal("invalid native fingerprint")
	}
	t.Log("PASS native Windows physical fingerprint obtained")
}
