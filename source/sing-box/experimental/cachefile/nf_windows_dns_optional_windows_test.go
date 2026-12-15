package cachefile

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func nfWindowsOptionalCache(t *testing.T, path, id string) *CacheFile {
	t.Helper()
	c := New(t.Context(), log.NewNOPFactory().Logger(), option.CacheFileOptions{
		Path: path, CacheID: id, StoreDNS: true,
	})
	if err := c.EnableOptionalWindowsDNS(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNFWindowsDNSOptionalStorageLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), nfWindowsDNSCacheDir, "cache.db")
	if err := nfPrepareWindowsDNSStorage(path); err != nil {
		t.Fatal(err)
	}
	tagA := "remote\x02nf-windows-v1:" + strings.Repeat("a", 64)
	tagB := "remote\x02nf-windows-v1:" + strings.Repeat("b", 64)
	tagRoot := "remote\x02nf-root-v1:" + strings.Repeat("a", 64)
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	start := func(id string) (*CacheFile, *adapter.Scope) {
		t.Helper()
		c := nfWindowsOptionalCache(t, path, id)
		scope := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
		t.Cleanup(func() { _ = scope.Close() })
		if err := c.Start(adapter.StartStateInitialize, scope); err != nil || !c.StoreDNS() || c.database() == nil {
			t.Fatalf("private database unavailable: %v", err)
		}
		return c, scope
	}
	expect := func(c *CacheFile, tag string, raw []byte) {
		t.Helper()
		got, expire, found := c.LoadDNSCache(tag, "one.test.", 1)
		if raw == nil {
			if found {
				t.Fatal("unexpected cache hit")
			}
		} else if !found || !bytes.Equal(got, raw) || !expire.Equal(expires) {
			t.Fatal("scoped cache record mismatch")
		}
	}
	c, scope := start("a")
	if err := c.SaveDNSCache(tagA, "one.test.", 1, []byte{1}, expires); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"remote", tagRoot, "remote\x02nf-windows-v1:bad"} {
		if err := c.SaveDNSCache(tag, "one.test.", 1, []byte{3}, expires); err != nil {
			t.Fatal(err)
		}
		if _, queued := c.queueDNSCacheSave(saveCacheKey{tag, "one.test.", 1}, []byte{3}, expires); queued {
			t.Fatal("unscoped async record admitted")
		}
		expect(c, tag, nil)
	}
	c.SaveDNSCacheAsync(tagB, "one.test.", 1, []byte{2}, expires, nil)
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	c, scope = start("b")
	expect(c, tagA, nil)
	if err := c.SaveDNSCache(tagA, "one.test.", 1, []byte{4}, expires); err != nil {
		t.Fatal(err)
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	c, scope = start("a")
	expect(c, tagA, []byte{1})
	expect(c, tagB, []byte{2})
	expect(c, tagRoot, nil)
	expect(c, "remote", nil)
	c.cleanupDNSCache()
	expect(c, tagA, []byte{1})
	expect(c, tagB, []byte{2})
	if err := c.handleOptionalRootDNSWriteError(bboltErrors.ErrMaxSizeReached); err != nil {
		t.Fatal(err)
	}
	if !c.optionalRootDNSFull.Load() {
		t.Fatal("size limit did not suspend writes")
	}
	if err := c.SaveDNSCache(tagA, "one.test.", 1, []byte{9}, expires); err != nil {
		t.Fatal(err)
	}
	expect(c, tagA, []byte{1})
	if _, queued := c.queueDNSCacheSave(saveCacheKey{tagA, "one.test.", 1}, []byte{9}, expires); queued {
		t.Fatal("full cache admitted pending write")
	}
	if err := c.ClearDNSCache(); err != nil {
		t.Fatal(err)
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	c, scope = start("a")
	expect(c, tagA, nil)
	expect(c, tagB, nil)
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	c, scope = start("b")
	expect(c, tagA, []byte{4})
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	t.Log("PASS optional Windows CacheFile scoped restart, async drain, size fence and profile clear")
}

func TestNFWindowsDNSOptionalStorageFallback(t *testing.T) {
	for _, kind := range []string{"missing", "corrupt", "locked", "public-acl"} {
		t.Run(kind, func(t *testing.T) {
			path := nfWindowsStorageFixture(t, "", "", kind != "missing")
			if kind == "public-acl" {
				path = nfWindowsStorageFixture(t, "", "(A;;FR;;;WD)", true)
			}
			if kind == "corrupt" {
				if err := os.WriteFile(path, bytes.Repeat([]byte{0xA5}, 16384), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var before []byte
			if kind != "missing" {
				var err error
				before, err = os.ReadFile(path)
				if err != nil { t.Fatal(err) }
			}
			if kind == "locked" {
				file, err := nfOpenPreparedWindowsDNSFile(path, 0, 0)
				if err != nil { t.Fatal(err) }
				defer file.Close()
				t.Cleanup(func() { _ = file.Close() })
				c := nfWindowsOptionalCache(t, path, "a")
				if err := c.Start(adapter.StartStateInitialize, nil); err != nil || c.StoreDNS() || c.database() != nil {
					t.Fatalf("locked database blocked optional startup: %v", err)
				}
				if err := file.Close(); err != nil { t.Fatal(err) }
			} else {
				c := nfWindowsOptionalCache(t, path, "a")
				if err := c.Start(adapter.StartStateInitialize, nil); err != nil || c.StoreDNS() || c.database() != nil {
					t.Fatalf("unavailable storage blocked optional startup: %v", err)
				}
				if _, queued := c.queueDNSCacheSave(saveCacheKey{"remote\x02nf-windows-v1:" + strings.Repeat("a",64), "one.test.", 1}, []byte{1}, time.Now()); queued {
					t.Fatal("failed disk admitted pending write")
				}
			}
			after, err := os.ReadFile(path)
			if kind == "missing" {
				if !os.IsNotExist(err) { t.Fatal("missing file recreated") }
			} else if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("fallback changed file: %v", err)
			}
			t.Logf("PASS optional Windows storage fallback without modification: %s", kind)
		})
	}
}

func TestNFWindowsDNSOptionalStorageRuntimeFailure(t *testing.T) {
	path := nfWindowsStorageFixture(t, "", "", true)
	c := nfWindowsOptionalCache(t, path, "a")
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	defer scope.Close()
	if err := c.Start(adapter.StartStateInitialize, scope); err != nil || c.database() == nil {
		t.Fatalf("start failed: %v", err)
	}
	tag := "remote\x02nf-windows-v1:" + strings.Repeat("a",64)
	key := saveCacheKey{tag, "one.test.", 1}
	expires := time.Now().Add(time.Hour)
	if err := c.SaveDNSCache(tag, "one.test.", 1, []byte{1}, expires); err != nil {
		t.Fatal(err)
	}
	if _, queued := c.queueDNSCacheSave(key, []byte{2}, expires); !queued {
		t.Fatal("fixture could not queue pending record")
	}
	c.resetDB(c.database(), "injected transaction failure")
	if c.database() != nil || !c.optionalRootDNSFailed.Load() {
		t.Fatal("failed database still available")
	}
	if _, _, found := c.LoadDNSCache(tag, "one.test.", 1); found {
		t.Fatal("failed database served pending record")
	}
	if _, queued := c.queueDNSCacheSave(key, []byte{3}, expires); queued {
		t.Fatal("failed database accepted pending write")
	}
	if err := scope.Close(); err != nil { t.Fatal(err) }
	next := nfWindowsOptionalCache(t, path, "a")
	if err := next.start(); err != nil { t.Fatal(err) }
	defer next.closeDatabase()
	got, _, found := next.LoadDNSCache(tag, "one.test.", 1)
	if !found || !bytes.Equal(got, []byte{1}) {
		t.Fatal("runtime failure recreated database or committed discarded record")
	}
	t.Log("PASS runtime failure bypasses disk without recreating database")
}

func TestNFWindowsDNSOptionalStorageAdmission(t *testing.T) {
	path := nfWindowsStorageFixture(t, "", "", true)
	for _, kind := range []string{"ordinary-path", "root-path", "fakeip", "rdrc", "warp", "masque", "subscriptions", "no-dns", "disable-expire", "root-mode"} {
		t.Run(kind, func(t *testing.T) {
			c := &CacheFile{path:path, storeDNS:true}
			switch kind {
			case "ordinary-path": c.path = filepath.Join(t.TempDir(), "cache.db")
			case "root-path": c.path = filepath.Join(t.TempDir(), "nf-dns-cache-v1", "cache.db")
			case "fakeip": c.storeFakeIP = true
			case "rdrc": c.storeRDRC = true
			case "warp": c.storeWARPConfig = true
			case "masque": c.storeMASQUEConfig = true
			case "subscriptions": c.storeSubscriptions = true
			case "no-dns": c.storeDNS = false
			case "disable-expire": c.disableExpire = true
			case "root-mode": c.optionalRootDNS = true
			}
			if err := c.EnableOptionalWindowsDNS(); err == nil || c.optionalWindowsDNSOpen != nil {
				t.Fatal("incompatible storage configuration admitted")
			}
		})
	}
}
