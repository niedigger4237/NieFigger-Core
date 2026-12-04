package cachefile

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
)

func TestNFPersistentDNSGracefulRestartDrainsLatestEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c := &CacheFile{DB: db, saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry)}
	t.Cleanup(func() { _ = c.closeDatabase() })
	key := saveCacheKey{"remote", "one.test.", 1}
	other := saveCacheKey{"remote", "two.test.", 28}
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	epoch, start := c.queueDNSCacheSave(key, []byte{1}, expiry)
	if !start {
		t.Fatal("expected worker")
	}
	if _, start := c.queueDNSCacheSave(key, []byte{2}, expiry); start {
		t.Fatal("duplicate worker")
	}
	c.queueDNSCacheSave(other, []byte{3}, expiry)
	if err := c.closeDatabase(); err != nil {
		t.Fatal(err)
	}
	if _, start := c.queueDNSCacheSave(key, []byte{4}, expiry); start {
		t.Fatal("closed database admitted a new worker")
	}
	c.flushPendingDNSCacheWith(key, epoch, nil, func(saveDNSCacheEntry) error {
		t.Fatal("delayed worker wrote after shutdown")
		return nil
	})
	reopened, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	next := &CacheFile{DB: reopened, saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry)}
	defer next.closeDatabase()
	for k, want := range map[saveCacheKey][]byte{key: {2}, other: {3}} {
		got, expires, found := next.LoadDNSCache(k.TransportName, k.QuestionName, k.QType)
		if !found || !bytes.Equal(got, want) || !expires.Equal(expiry) {
			t.Fatalf("restart lost latest record: %v", k)
		}
	}
}

func TestNFPersistentDNSCloseWaitsForActiveWrite(t *testing.T) {
	c := newNFAsyncDNSCache(t)
	key := saveCacheKey{"remote", "one.test.", 1}
	expiry := time.Now().Add(time.Hour)
	epoch, _ := c.queueDNSCacheSave(key, []byte{1}, expiry)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		c.flushPendingDNSCacheWith(key, epoch, nil, func(entry saveDNSCacheEntry) error {
			close(entered)
			<-release
			return c.SaveDNSCache(key.TransportName, key.QuestionName, key.QType, entry.rawMessage, entry.expireAt)
		})
	}()
	<-entered
	if c.dnsCacheClearBarrier.TryLock() {
		c.dnsCacheClearBarrier.Unlock()
		close(release)
		<-done
		t.Fatal("shutdown can overlap an active transaction")
	}
	closed := make(chan error, 1)
	go func() { closed <- c.closeDatabase() }()
	close(release)
	<-done
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if c.database() != nil {
		t.Fatal("database not released")
	}
}
