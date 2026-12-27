package route

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// The zero value never claims an empty effective NRPT.
func nfDNSPolicyScope(physical string, raw []byte) string {
	var p struct {
		Version, Interfaces int
		EffectiveRules      *int
		Digest              string
	}
	if json.Unmarshal(raw, &p) != nil || p.Version != 1 || p.Interfaces < 1 || p.EffectiveRules == nil || *p.EffectiveRules != 0 || len(p.Digest) != 64 || len(physical) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(p.Digest + physical); err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte("nf-windows-dns-policy-v1\x00" + physical + p.Digest))
	return hex.EncodeToString(sum[:])
}
