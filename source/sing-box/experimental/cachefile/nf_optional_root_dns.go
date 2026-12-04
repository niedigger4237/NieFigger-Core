package cachefile

import (
	"path/filepath"
	"time"

	"github.com/sagernet/bbolt"
)

const maxOptionalRootDNSFileBytes = 32 << 20

// EnableOptionalRootDNS is called before initialization only. Restrict
// fallback to the app's dedicated DNS-only file, not general cache stores.
func (c *CacheFile) EnableOptionalRootDNS() {
	c.optionalRootDNS = c.storeDNS && !c.storeFakeIP && !c.storeRDRC &&
		!c.storeWARPConfig && !c.storeMASQUEConfig && !c.storeSubscriptions &&
		filepath.IsAbs(c.path) && filepath.Base(c.path) == "cache.db" &&
		filepath.Base(filepath.Dir(c.path)) == "nf-dns-cache-v1"
}

// The app's preparation transaction creates this private file. An
// autonomous restart must not create or remove it on weaker evidence.
// Do not retry a contended database for the upstream ten-second window.
func (c *CacheFile) startOptionalRootDNS() error {
	db, err := bbolt.Open(c.path, 0o600, &bbolt.Options{
		Timeout: 200 * time.Millisecond,
		MaxSize: maxOptionalRootDNSFileBytes,
		OpenFile: openPreparedRootDNSFile,
	})
	if err != nil {
		return err
	}
	if err := checkDatabase(db); err != nil {
		_ = db.Close()
		return err
	}
	c.DB = db
	return nil
}
