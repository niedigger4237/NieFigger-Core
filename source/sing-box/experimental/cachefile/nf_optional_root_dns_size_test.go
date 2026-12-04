//go:build linux

package cachefile

import (
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	bboltErrors "github.com/sagernet/bbolt/errors"
)

func TestNFOptionalRootDNSRejectsOversizedExistingFile(t *testing.T) {
	c := newOptionalDNSFixture(t)
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil { t.Fatal(err) }
	if err := f.Truncate(maxOptionalRootDNSFileBytes+1); err != nil { f.Close(); t.Fatal(err) }
	f.Close()
	if err := c.startOptionalRootDNS(); err == nil {
		c.closeDatabase()
		t.Fatal("oversized database admitted")
	}
	info, err := os.Stat(c.path)
	if err != nil || info.Size() != maxOptionalRootDNSFileBytes+1 {
		t.Fatal("oversized file modified")
	}
}

func TestNFOptionalRootDNSSizeLimitPreservesCommittedData(t *testing.T) {
	c := newOptionalDNSFixture(t)
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil { t.Fatal(err) }
	f.Close()
	if err := c.startOptionalRootDNS(); err != nil { t.Fatal(err) }
	defer c.closeDatabase()
	if c.database().MaxSize != maxOptionalRootDNSFileBytes {
		t.Fatal("native file size limit missing")
	}
	// Exercise the actual bbolt limit at a smaller size for the test.
	c.database().MaxSize = 128 << 10
	c.database().AllocSize = 16 << 10
	expiry := time.Now().Add(time.Hour)
	if err := c.SaveDNSCache("remote", "keep.test.", 1, []byte{42}, expiry); err != nil { t.Fatal(err) }
	for i := 0; i < 128 && !c.optionalRootDNSFull.Load(); i++ {
		if err := c.SaveDNSCache("remote", strconv.Itoa(i)+".test.", 1, make([]byte, 8192), expiry); err != nil { t.Fatal(err) }
	}
	if !c.optionalRootDNSFull.Load() { t.Fatal("size limit never reached") }
	info, err := os.Stat(c.path)
	if err != nil || info.Size() > 128<<10 { t.Fatalf("database exceeded limit: %v", err) }
	got, _, found := c.LoadDNSCache("remote", "keep.test.", 1)
	if !found || len(got) != 1 || got[0] != 42 { t.Fatal("committed data lost") }
	if _, start := c.queueDNSCacheSave(saveCacheKey{"remote","new.test.",1}, []byte{1}, expiry); start {
		t.Fatal("full database admitted new worker")
	}
	if err := c.handleOptionalRootDNSWriteError(os.ErrPermission); !errors.Is(err, os.ErrPermission) {
		t.Fatal("unrelated error swallowed")
	}
	legacy := &CacheFile{}
	if !errors.Is(legacy.handleOptionalRootDNSWriteError(bboltErrors.ErrMaxSizeReached), bboltErrors.ErrMaxSizeReached) {
		t.Fatal("legacy behavior changed")
	}
}
