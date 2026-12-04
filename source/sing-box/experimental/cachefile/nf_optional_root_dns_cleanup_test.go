package cachefile

import (
	"strings"
	"testing"
	"time"
)

func TestNFRootDNSCleanupPreservesCompatibleScopes(t *testing.T) {
	c := newNFAsyncDNSCache(t)
	c.optionalRootDNS = true
	c.optimisticTimeout = time.Hour
	wifi := "remote\x02nf-root-v1:" + strings.Repeat("a", 64)
	mobile := "remote\x02nf-root-v1:" + strings.Repeat("b", 64)
	invalid := "remote\x02nf-root-v1:" + strings.Repeat("z", 64)
	now := time.Now()
	for _, item := range []struct { transport, name string; expiry time.Time }{
		{wifi, "valid.test.", now.Add(time.Hour)},
		{mobile, "valid.test.", now.Add(time.Hour)},
		{wifi, "optimistic.test.", now.Add(-time.Minute)},
		{wifi, "expired.test.", now.Add(-2*time.Hour)},
		{"remote", "legacy.test.", now.Add(time.Hour)},
		{invalid, "invalid.test.", now.Add(time.Hour)},
	} {
		if err := c.SaveDNSCache(item.transport, item.name, 1, []byte{42}, item.expiry); err != nil { t.Fatal(err) }
	}
	c.cleanupDNSCache()
	for _, item := range []struct { transport, name string; want bool }{
		{wifi, "valid.test.", true},
		{mobile, "valid.test.", true},
		{wifi, "optimistic.test.", true},
		{wifi, "expired.test.", false},
		{"remote", "legacy.test.", false},
		{invalid, "invalid.test.", false},
	} {
		_, _, got := c.LoadDNSCache(item.transport, item.name, 1)
		if got != item.want { t.Fatalf("unexpected retention for %s: %v", item.name, got) }
	}
}

func TestNFRootDNSCleanupLeavesLegacyCacheUnchanged(t *testing.T) {
	c := newNFAsyncDNSCache(t)
	if err := c.SaveDNSCache("remote", "legacy.test.", 1, []byte{42}, time.Now().Add(time.Hour)); err != nil { t.Fatal(err) }
	c.cleanupDNSCache()
	if _, _, found := c.LoadDNSCache("remote", "legacy.test.", 1); !found {
		t.Fatal("ordinary cache lost unscoped entry")
	}
}
