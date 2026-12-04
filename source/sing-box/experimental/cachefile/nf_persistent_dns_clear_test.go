package cachefile

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
)

func newNFAsyncDNSCache(t *testing.T) *CacheFile {
	t.Helper()
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &CacheFile{DB: db, saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry)}
}

func TestNFPersistentDNSClearRejectsOldWorker(t *testing.T) {
	c := newNFAsyncDNSCache(t)
	key := saveCacheKey{"remote", "example.test.", 1}
	expire := time.Now().Add(time.Hour)
	oldEpoch, start := c.queueDNSCacheSave(key, []byte{1}, expire)
	if !start {
		t.Fatal("expected initial worker")
	}
	if err := c.ClearDNSCache(); err != nil {
		t.Fatal(err)
	}
	newEpoch, start := c.queueDNSCacheSave(key, []byte{2}, expire)
	if !start || oldEpoch == newEpoch {
		t.Fatal("expected a new worker generation")
	}
	// A delayed worker from before the clear must not consume the new entry.
	c.flushPendingDNSCacheWith(key, oldEpoch, nil, func(saveDNSCacheEntry) error {
		t.Fatal("old worker reached the disk after clear")
		return nil
	})
	c.flushPendingDNSCache(key, newEpoch, nil)
	got, _, found := c.LoadDNSCache(key.TransportName, key.QuestionName, key.QType)
	if !found || !bytes.Equal(got, []byte{2}) {
		t.Fatal("new generation was not stored")
	}
}

func TestNFPersistentDNSClearWaitsForInFlightWrite(t *testing.T) {
	c := newNFAsyncDNSCache(t)
	key := saveCacheKey{"remote", "example.test.", 1}
	epoch, start := c.queueDNSCacheSave(key, []byte{1}, time.Now().Add(time.Hour))
	if !start {
		t.Fatal("expected initial worker")
	}
	entered, release, flushed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(flushed)
		c.flushPendingDNSCacheWith(key, epoch, nil, func(entry saveDNSCacheEntry) error {
			close(entered)
			<-release
			return c.SaveDNSCache(key.TransportName, key.QuestionName, key.QType, entry.rawMessage, entry.expireAt)
		})
	}()
	<-entered
	// The write barrier must already be held before the disk transaction.
	if c.dnsCacheClearBarrier.TryLock() {
		c.dnsCacheClearBarrier.Unlock()
		close(release)
		<-flushed
		t.Fatal("clear can acquire the barrier during an active write")
	}
	cleared := make(chan error, 1)
	go func() { cleared <- c.ClearDNSCache() }()
	close(release)
	<-flushed
	if err := <-cleared; err != nil {
		t.Fatal(err)
	}
	if _, _, found := c.LoadDNSCache(key.TransportName, key.QuestionName, key.QType); found {
		t.Fatal("in-flight write resurrected a cleared entry")
	}
}
