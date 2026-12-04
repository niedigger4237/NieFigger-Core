package cachefile

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
)

// Test the existing disk format before expanding ROOT admission. The test uses
// real bbolt transactions, but deliberately does not exercise Android startup.
func TestNFPersistentDNSNamespaceAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	open := func() *bbolt.DB {
		t.Helper()
		db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	scope := func(db *bbolt.DB, id string) *CacheFile {
		return &CacheFile{
			DB: db,
			cacheID: append([]byte{0}, []byte(id)...),
			cacheIDText: id,
			saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry),
		}
	}
	const question = "example.test."
	const transport = "remote"
	const qtype = 1
	expire := time.Now().Add(time.Hour).Truncate(time.Second)
	a, b := []byte{1, 2, 3}, []byte{4, 5, 6}
	expect := func(c *CacheFile, tag string, kind uint16, want []byte) {
		t.Helper()
		raw, deadline, found := c.LoadDNSCache(tag, question, kind)
		if want == nil {
			if found {
				t.Fatalf("unexpected cache hit in %q for %q/%d", c.cacheIDText, tag, kind)
			}
			return
		}
		if !found || !bytes.Equal(raw, want) || !deadline.Equal(expire) {
			t.Fatalf("cache mismatch in %q for %q/%d", c.cacheIDText, tag, kind)
		}
	}
	db := open()
	first, second := scope(db, "profile-a"), scope(db, "profile-b")
	if err := first.SaveDNSCache(transport, question, qtype, a, expire); err != nil {
		t.Fatal(err)
	}
	expect(second, transport, qtype, nil)
	if err := second.SaveDNSCache(transport, question, qtype, b, expire); err != nil {
		t.Fatal(err)
	}
	expect(first, transport, qtype, a)
	expect(first, "direct", qtype, nil)
	expect(first, transport, 28, nil)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = open()
	first, second = scope(db, "profile-a"), scope(db, "profile-b")
	expect(first, transport, qtype, a)
	expect(second, transport, qtype, b)
	if err := first.ClearDNSCache(); err != nil {
		t.Fatal(err)
	}
	expect(first, transport, qtype, nil)
	expect(second, transport, qtype, b)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = open()
	expect(scope(db, "profile-a"), transport, qtype, nil)
	expect(scope(db, "profile-b"), transport, qtype, b)
}
