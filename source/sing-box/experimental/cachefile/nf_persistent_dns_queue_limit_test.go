package cachefile

import (
	"strconv"
	"testing"
	"time"
)

func TestNFPersistentDNSPendingEntryLimit(t *testing.T) {
	c := newNFAsyncDNSCache(t)
	expiry := time.Now().Add(time.Hour)
	for i := 0; i < maxPendingDNSCacheEntries; i++ {
		key := saveCacheKey{"remote", strconv.Itoa(i)+".test.", 1}
		if _, start := c.queueDNSCacheSave(key, []byte{1}, expiry); !start {
			t.Fatal("queue filled prematurely")
		}
	}
	key := saveCacheKey{"remote", "overflow.test.", 1}
	if _, start := c.queueDNSCacheSave(key, []byte{1}, expiry); start {
		t.Fatal("queue exceeded entry limit")
	}
	first := saveCacheKey{"remote", "0.test.", 1}
	before := c.dnsCachePendingBytes
	if _, start := c.queueDNSCacheSave(first, []byte{2, 3}, expiry); start {
		t.Fatal("replacement started a duplicate worker")
	}
	if c.dnsCachePendingBytes != before+1 || c.saveDNSCache[first].rawMessage[0] != 2 {
		t.Fatal("replacement accounting or data incorrect")
	}
	c.flushPendingDNSCacheWith(first, c.dnsCacheEpoch, nil, func(saveDNSCacheEntry) error { return nil })
	if _, start := c.queueDNSCacheSave(key, []byte{1}, expiry); !start {
		t.Fatal("worker completion did not free capacity")
	}
	if err := c.ClearDNSCache(); err != nil {
		t.Fatal(err)
	}
	if c.dnsCachePendingBytes != 0 || len(c.saveDNSCache) != 0 {
		t.Fatal("clear did not release queue budget")
	}
}

func TestNFPersistentDNSPendingByteLimit(t *testing.T) {
	c := newNFAsyncDNSCache(t)
	expiry := time.Now().Add(time.Hour)
	first := saveCacheKey{"remote", "first.test.", 1}
	other := saveCacheKey{"remote", "other.test.", 1}
	raw := make([]byte, maxPendingDNSCacheBytes-dnsCachePendingSize(first, nil))
	if _, start := c.queueDNSCacheSave(first, raw, expiry); !start {
		t.Fatal("valid budget rejected")
	}
	if _, start := c.queueDNSCacheSave(other, []byte{1}, expiry); start {
		t.Fatal("queue exceeded byte limit")
	}
	c.queueDNSCacheSave(first, []byte{1}, expiry)
	if _, start := c.queueDNSCacheSave(other, []byte{1}, expiry); !start {
		t.Fatal("smaller replacement did not release budget")
	}
	if err := c.closeDatabase(); err != nil {
		t.Fatal(err)
	}
	if c.dnsCachePendingBytes != 0 {
		t.Fatal("shutdown did not release budget")
	}
	if _, start := c.queueDNSCacheSave(other, []byte{1}, expiry); start {
		t.Fatal("shutdown reopened admission")
	}
}
