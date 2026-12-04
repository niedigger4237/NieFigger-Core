//go:build linux

package cachefile

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
)

func newOptionalDNSFixture(t *testing.T) *CacheFile {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "nf-dns-cache-v1")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := &CacheFile{path: filepath.Join(dir, "cache.db"), storeDNS: true, saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry)}
	c.EnableOptionalRootDNS()
	if !c.optionalRootDNS {
		t.Fatal("dedicated DNS file not admitted")
	}
	return c
}

func TestNFOptionalRootDNSMissingAndInvalidFile(t *testing.T) {
	c := newOptionalDNSFixture(t)
	if err := c.Start(adapter.StartStateInitialize, nil); err != nil || c.StoreDNS() {
		t.Fatalf("missing optional database blocked startup: %v", err)
	}
	if _, err := os.Stat(c.path); !os.IsNotExist(err) {
		t.Fatal("missing optional database was created")
	}
	c = newOptionalDNSFixture(t)
	if err := os.WriteFile(c.path, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(adapter.StartStateInitialize, nil); err != nil || c.StoreDNS() {
		t.Fatalf("corrupt optional database blocked startup: %v", err)
	}
	got, err := os.ReadFile(c.path)
	if err != nil || string(got) != "not a database" {
		t.Fatal("corrupt file was replaced")
	}
}

func TestNFOptionalRootDNSLockedAndValidFile(t *testing.T) {
	c := newOptionalDNSFixture(t)
	db, err := bbolt.Open(c.path, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := c.Start(adapter.StartStateInitialize, nil); err != nil || c.StoreDNS() {
		t.Fatalf("locked optional database blocked startup: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	c.storeDNS = true
	if err := c.startOptionalRootDNS(); err != nil {
		t.Fatal(err)
	}
	if err := c.closeDatabase(); err != nil {
		t.Fatal(err)
	}
}

func TestNFOptionalRootDNSDoesNotAlterGeneralCache(t *testing.T) {
	c := newOptionalDNSFixture(t)
	c.storeFakeIP = true
	c.EnableOptionalRootDNS()
	if c.optionalRootDNS {
		t.Fatal("general cache admitted to DNS-only fallback")
	}
	c.storeFakeIP = false
	c.path = filepath.Join(t.TempDir(), "cache.db")
	c.EnableOptionalRootDNS()
	if c.optionalRootDNS {
		t.Fatal("unmanaged path admitted to optional fallback")
	}
}

func TestNFOptionalRootDNSRejectsLinksAndWrongOwner(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "directory-symlink", "wrong-mode", "wrong-owner"} {
		t.Run(kind, func(t *testing.T) {
			c := newOptionalDNSFixture(t)
			dir := filepath.Dir(c.path)
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "symlink":
				if err := os.Symlink(target, c.path); err != nil { t.Fatal(err) }
			case "hardlink":
				if err := os.Link(target, c.path); err != nil { t.Fatal(err) }
			case "directory-symlink":
				if err := os.Remove(dir); err != nil { t.Fatal(err) }
				if err := os.Symlink(filepath.Dir(target), dir); err != nil { t.Fatal(err) }
				if err := os.Link(target, c.path); err != nil { t.Fatal(err) }
			case "wrong-mode":
				if err := os.WriteFile(c.path, nil, 0o644); err != nil { t.Fatal(err) }
			case "wrong-owner":
				if os.Geteuid() != 0 { t.Skip("changing file owner requires root") }
				if err := os.WriteFile(c.path, nil, 0o600); err != nil { t.Fatal(err) }
				if err := os.Chown(c.path, 65534, 65534); err != nil { t.Fatal(err) }
			}
			if file, err := openPreparedRootDNSFile(c.path, os.O_RDWR|os.O_CREATE, 0o600); err == nil {
				file.Close()
				t.Fatal("unsafe file admitted")
			}
			if err := c.Start(adapter.StartStateInitialize, nil); err != nil || c.StoreDNS() {
				t.Fatalf("unsafe optional database blocked startup: %v", err)
			}
			raw, err := os.ReadFile(target)
			if err != nil || string(raw) != "untouched" { t.Fatal("external target changed") }
		})
	}
}

func TestNFOptionalRootDNSRuntimeFailureDoesNotRecreate(t *testing.T) {
	c := newOptionalDNSFixture(t)
	db, err := bbolt.Open(c.path, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil { t.Fatal(err) }
	if err := db.Close(); err != nil { t.Fatal(err) }
	if err := c.startOptionalRootDNS(); err != nil { t.Fatal(err) }
	before, err := os.Stat(c.path)
	if err != nil { t.Fatal(err) }
	key := saveCacheKey{"remote", "one.test.", 1}
	c.queueDNSCacheSave(key, []byte{1}, time.Now().Add(time.Hour))
	c.resetDB(c.database(), "simulated transaction failure")
	if c.database() != nil || !c.optionalRootDNSFailed.Load() { t.Fatal("database remained available") }
	if _, _, found := c.LoadDNSCache(key.TransportName, key.QuestionName, key.QType); found {
		t.Fatal("failed database served pending record")
	}
	if _, start := c.queueDNSCacheSave(saveCacheKey{"remote", "two.test.", 1}, []byte{2}, time.Now().Add(time.Hour)); start {
		t.Fatal("failed database admitted another write")
	}
	if err := c.closeDatabase(); err != nil { t.Fatal(err) }
	after, err := os.Stat(c.path)
	if err != nil || !os.SameFile(before, after) { t.Fatal("database was replaced") }
}
