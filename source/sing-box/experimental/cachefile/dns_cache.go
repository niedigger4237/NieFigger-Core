package cachefile

import (
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/sagernet/bbolt"
	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

var bucketDNSCache = []byte("dns_cache")

// DNS caching is best-effort. Bound the uncommitted work so bursts cannot
// indefinitely grow the shutdown transaction or spawn unbounded workers.
const (
	maxPendingDNSCacheEntries = 512
	maxPendingDNSCacheBytes = 2 << 20
)

func (c *CacheFile) StoreDNS() bool {
	return c.storeDNS
}

func (c *CacheFile) LoadDNSCache(transportName string, qName string, qType uint16) (rawMessage []byte, expireAt time.Time, loaded bool) {
	if c.optionalRootDNSFailed.Load() ||
		(c.optionalWindowsDNSOpen != nil && !validOptionalWindowsDNSNamespace(transportName)) {
		return nil, time.Time{}, false
	}
	c.saveDNSCacheAccess.RLock()
	entry, cached := c.saveDNSCache[saveCacheKey{transportName, qName, qType}]
	c.saveDNSCacheAccess.RUnlock()
	if cached && !c.optionalRootDNSFailed.Load() {
		return entry.rawMessage, entry.expireAt, true
	}
	key := buf.Get(2 + len(qName))
	binary.BigEndian.PutUint16(key, qType)
	copy(key[2:], qName)
	defer buf.Put(key)
	err := c.view(func(tx *bbolt.Tx) error {
		bucket := c.bucket(tx, bucketDNSCache)
		if bucket == nil {
			return nil
		}
		bucket = bucket.Bucket([]byte(transportName))
		if bucket == nil {
			return nil
		}
		content := bucket.Get(key)
		if len(content) < 8 {
			return nil
		}
		expireAt = time.Unix(int64(binary.BigEndian.Uint64(content[:8])), 0)
		rawMessage = make([]byte, len(content)-8)
		copy(rawMessage, content[8:])
		loaded = true
		return nil
	})
	if err != nil {
		return nil, time.Time{}, false
	}
	return
}

func (c *CacheFile) SaveDNSCache(transportName string, qName string, qType uint16, rawMessage []byte, expireAt time.Time) error {
	if c.optionalWindowsDNSOpen != nil &&
		(c.optionalRootDNSFailed.Load() || !validOptionalWindowsDNSNamespace(transportName)) {
		return nil
	}
	if c.optionalDNSStorage() && c.optionalRootDNSFull.Load() {
		return nil
	}
	err := c.batch(func(tx *bbolt.Tx) error {
		return c.putDNSCache(tx, saveCacheKey{transportName, qName, qType}, rawMessage, expireAt)
	})
	return c.handleOptionalRootDNSWriteError(err)
}

func (c *CacheFile) putDNSCache(tx *bbolt.Tx, saveKey saveCacheKey, rawMessage []byte, expireAt time.Time) error {
	// bbolt retains Put values until commit. Use owned buffers, including
	// when multiple records are written in the shutdown transaction.
	value := make([]byte, 8+len(rawMessage))
	binary.BigEndian.PutUint64(value[:8], uint64(expireAt.Unix()))
	copy(value[8:], rawMessage)
	bucket, err := c.createBucket(tx, bucketDNSCache)
	if err != nil {
		return err
	}
	bucket, err = bucket.CreateBucketIfNotExists([]byte(saveKey.TransportName))
	if err != nil {
		return err
	}
	key := make([]byte, 2+len(saveKey.QuestionName))
	binary.BigEndian.PutUint16(key, saveKey.QType)
	copy(key[2:], saveKey.QuestionName)
	if c.DesktopLimit > 0 && bucket.Get(key) == nil && bucket.Stats().KeyN >= c.DesktopLimit {
		// Evict the earliest expiry in the same transaction as the insert.
		var victim []byte
		var first uint64
		if err := bucket.ForEach(func(k,v []byte) error {
			var expiry uint64
			if len(v) >= 8 { expiry = binary.BigEndian.Uint64(v[:8]) }
			if victim == nil || expiry < first { victim = k; first = expiry }
			return nil
		}); err != nil { return err }
		if victim != nil {
			if err := bucket.Delete(append([]byte(nil), victim...)); err != nil { return err }
		}
	}
	return bucket.Put(key, value)
}

func (c *CacheFile) SaveDNSCacheAsync(transportName string, qName string, qType uint16, rawMessage []byte, expireAt time.Time, logger logger.Logger) {
	saveKey := saveCacheKey{transportName, qName, qType}
	epoch, start := c.queueDNSCacheSave(saveKey, rawMessage, expireAt)
	if !start {
		return
	}
	go c.flushPendingDNSCache(saveKey, epoch, logger)
}

func (c *CacheFile) queueDNSCacheSave(saveKey saveCacheKey, rawMessage []byte, expireAt time.Time) (uint64, bool) {
	c.saveDNSCacheAccess.Lock()
	defer c.saveDNSCacheAccess.Unlock()
	if c.dnsCacheClosed || c.optionalRootDNSFailed.Load() || c.optionalRootDNSFull.Load() ||
		(c.optionalWindowsDNSOpen != nil && !validOptionalWindowsDNSNamespace(saveKey.TransportName)) {
		return c.dnsCacheEpoch, false
	}
	entry, exists := c.saveDNSCache[saveKey]
	oldSize := 0
	if exists {
		oldSize = dnsCachePendingSize(saveKey, entry.rawMessage)
	}
	newSize := dnsCachePendingSize(saveKey, rawMessage)
	if (!exists && len(c.saveDNSCache) >= maxPendingDNSCacheEntries) ||
		newSize > maxPendingDNSCacheBytes ||
		c.dnsCachePendingBytes-oldSize > maxPendingDNSCacheBytes-newSize {
		return c.dnsCacheEpoch, false
	}
	c.dnsCachePendingBytes += newSize - oldSize
	entry.rawMessage = append([]byte(nil), rawMessage...)
	entry.expireAt = expireAt
	entry.sequence++
	startFlush := !entry.saving
	entry.saving = true
	c.saveDNSCache[saveKey] = entry
	return c.dnsCacheEpoch, startFlush
}

func dnsCachePendingSize(key saveCacheKey, raw []byte) int {
	// Include key bytes and serialized TTL/type, not just response payload.
	return len(key.TransportName) + len(key.QuestionName) + len(raw) + 10
}

func (c *CacheFile) flushPendingDNSCache(saveKey saveCacheKey, epoch uint64, logger logger.Logger) {
	c.flushPendingDNSCacheWith(saveKey, epoch, logger, func(entry saveDNSCacheEntry) error {
		return c.SaveDNSCache(saveKey.TransportName, saveKey.QuestionName, saveKey.QType, entry.rawMessage, entry.expireAt)
	})
}

func (c *CacheFile) flushPendingDNSCacheWith(saveKey saveCacheKey, epoch uint64, logger logger.Logger, save func(saveDNSCacheEntry) error) {
	for c.flushDNSCacheIteration(saveKey, epoch, logger, save) {
	}
}

func (c *CacheFile) flushDNSCacheIteration(saveKey saveCacheKey, epoch uint64, logger logger.Logger, save func(saveDNSCacheEntry) error) bool {
	// Do not hold the queue lock during I/O. Distinct keys may still batch
	// concurrently; a clear waits for their current transactions to finish.
	c.dnsCacheClearBarrier.RLock()
	defer c.dnsCacheClearBarrier.RUnlock()
	c.saveDNSCacheAccess.RLock()
	entry, loaded := c.saveDNSCache[saveKey]
	currentEpoch := c.dnsCacheEpoch
	c.saveDNSCacheAccess.RUnlock()
	if !loaded || currentEpoch != epoch {
		return false
	}
	if err := save(entry); err != nil && logger != nil {
		logger.Warn("save DNS cache: ", err)
	}
	c.saveDNSCacheAccess.Lock()
	defer c.saveDNSCacheAccess.Unlock()
	currentEntry, loaded := c.saveDNSCache[saveKey]
	if !loaded {
		return false
	}
	if currentEntry.sequence != entry.sequence {
		return true
	}
	c.dnsCachePendingBytes -= dnsCachePendingSize(saveKey, currentEntry.rawMessage)
	delete(c.saveDNSCache, saveKey)
	return false
}

// closeDatabase stops queue admission, drains the latest pending records in
// one transaction, then closes bbolt. Workers delayed before the barrier
// cannot write after the database has closed.
func (c *CacheFile) closeDatabase() error {
	// Close admission before waiting for active disk writes. The queue lock
	// is released before the barrier, preserving the worker lock order.
	c.saveDNSCacheAccess.Lock()
	c.dnsCacheClosed = true
	c.saveDNSCacheAccess.Unlock()
	c.dnsCacheClearBarrier.Lock()
	defer c.dnsCacheClearBarrier.Unlock()
	c.saveDNSCacheAccess.Lock()
	c.dnsCacheEpoch++
	pending := c.saveDNSCache
	c.saveDNSCache = nil
	c.dnsCachePendingBytes = 0
	c.saveDNSCacheAccess.Unlock()

	var drainErr error
	if len(pending) != 0 && !c.optionalRootDNSFailed.Load() && !c.optionalRootDNSFull.Load() {
		drainErr = c.batch(func(tx *bbolt.Tx) error {
			for key, entry := range pending {
				if err := c.putDNSCache(tx, key, entry.rawMessage, entry.expireAt); err != nil {
					return err
				}
			}
			return nil
		})
		drainErr = c.handleOptionalRootDNSWriteError(drainErr)
	}
	c.dbAccess.Lock()
	db := c.DB
	c.DB = nil
	c.dbAccess.Unlock()
	if db == nil {
		return drainErr
	}
	return errors.Join(drainErr, db.Close())
}

func (c *CacheFile) ClearDNSCache() error {
	c.dnsCacheClearBarrier.Lock()
	defer c.dnsCacheClearBarrier.Unlock()
	c.saveDNSCacheAccess.Lock()
	c.dnsCacheEpoch++
	clear(c.saveDNSCache)
	c.dnsCachePendingBytes = 0
	c.saveDNSCacheAccess.Unlock()
	return c.batch(func(tx *bbolt.Tx) error {
		if c.cacheID == nil {
			bucket := tx.Bucket(bucketDNSCache)
			if bucket == nil {
				return nil
			}
			return tx.DeleteBucket(bucketDNSCache)
		}
		bucket := tx.Bucket(c.cacheID)
		if bucket == nil || bucket.Bucket(bucketDNSCache) == nil {
			return nil
		}
		return bucket.DeleteBucket(bucketDNSCache)
	})
}

func (c *CacheFile) loopCacheCleanup(interval time.Duration, cleanupFunc func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			cleanupFunc()
		}
	}
}

func (c *CacheFile) cleanupDNSCache() {
	now := time.Now()
	err := c.batch(func(tx *bbolt.Tx) error {
		bucket := c.bucket(tx, bucketDNSCache)
		if bucket == nil {
			return nil
		}
		var emptyTransports [][]byte
		err := bucket.ForEachBucket(func(transportName []byte) error {
			if (c.optionalRootDNS && !validOptionalRootDNSNamespace(string(transportName))) ||
				(c.optionalWindowsDNSOpen != nil && !validOptionalWindowsDNSNamespace(string(transportName))) {
				emptyTransports = append(emptyTransports, append([]byte(nil), transportName...))
				return nil
			}
			transportBucket := bucket.Bucket(transportName)
			if transportBucket == nil {
				return nil
			}
			var expiredKeys [][]byte
			err := transportBucket.ForEach(func(key, value []byte) error {
				if len(value) < 8 {
					expiredKeys = append(expiredKeys, append([]byte(nil), key...))
					return nil
				}
				if c.disableExpire {
					return nil
				}
				expireAt := time.Unix(int64(binary.BigEndian.Uint64(value[:8])), 0)
				if now.After(expireAt.Add(c.optimisticTimeout)) {
					expiredKeys = append(expiredKeys, append([]byte(nil), key...))
				}
				return nil
			})
			if err != nil {
				return err
			}
			for _, key := range expiredKeys {
				err = transportBucket.Delete(key)
				if err != nil {
					return err
				}
			}
			first, _ := transportBucket.Cursor().First()
			if first == nil {
				emptyTransports = append(emptyTransports, append([]byte(nil), transportName...))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, name := range emptyTransports {
			err = bucket.DeleteBucket(name)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && c.logger != nil {
		c.logger.Warn("cleanup DNS cache: ", err)
	}
}

func (c *CacheFile) clearRDRC() {
	c.saveRDRCAccess.Lock()
	clear(c.saveRDRC)
	c.saveRDRCAccess.Unlock()
	err := c.batch(func(tx *bbolt.Tx) error {
		if c.cacheID == nil {
			if tx.Bucket(bucketRDRC) == nil {
				return nil
			}
			return tx.DeleteBucket(bucketRDRC)
		}
		bucket := tx.Bucket(c.cacheID)
		if bucket == nil || bucket.Bucket(bucketRDRC) == nil {
			return nil
		}
		return bucket.DeleteBucket(bucketRDRC)
	})
	if err != nil {
		c.logger.Warn("clear RDRC: ", err)
	}
}

func (c *CacheFile) cleanupRDRC() {
	now := time.Now()
	err := c.batch(func(tx *bbolt.Tx) error {
		bucket := c.bucket(tx, bucketRDRC)
		if bucket == nil {
			return nil
		}
		var emptyTransports [][]byte
		err := bucket.ForEachBucket(func(transportName []byte) error {
			transportBucket := bucket.Bucket(transportName)
			if transportBucket == nil {
				return nil
			}
			var expiredKeys [][]byte
			err := transportBucket.ForEach(func(key, value []byte) error {
				if len(value) < 8 {
					expiredKeys = append(expiredKeys, append([]byte(nil), key...))
					return nil
				}
				expiresAt := time.Unix(int64(binary.BigEndian.Uint64(value)), 0)
				if now.After(expiresAt) {
					expiredKeys = append(expiredKeys, append([]byte(nil), key...))
				}
				return nil
			})
			if err != nil {
				return err
			}
			for _, key := range expiredKeys {
				err = transportBucket.Delete(key)
				if err != nil {
					return err
				}
			}
			first, _ := transportBucket.Cursor().First()
			if first == nil {
				emptyTransports = append(emptyTransports, append([]byte(nil), transportName...))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, name := range emptyTransports {
			err = bucket.DeleteBucket(name)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		c.logger.Warn("cleanup RDRC: ", err)
	}
}

// Reaching the size limit is not corruption. Keep committed entries readable
// and stop admitting writes for this core lifetime. Existing TTL cleanup still
// runs. The next start can reuse free pages without deleting the database.
func (c *CacheFile) handleOptionalRootDNSWriteError(err error) error {
	if !c.optionalDNSStorage() || !errors.Is(err, bboltErrors.ErrMaxSizeReached) {
		return err
	}
	if c.optionalRootDNSFull.CompareAndSwap(false, true) && c.logger != nil {
		c.logger.Warn(c.optionalDNSLabel(), " persistent DNS size limit reached; new disk writes suspended")
	}
	return nil
}

// Keep valid scoped buckets until their TTL/optimistic retention expires.
// Switching networks must not erase a still-valid compatible disk cache.
func validOptionalRootDNSNamespace(name string) bool {
	return validOptionalDNSNamespace(name, "\x02nf-root-v1:")
}

func validOptionalWindowsDNSNamespace(name string) bool {
	return validOptionalDNSNamespace(name, "\x02nf-windows-v1:")
}

func validOptionalDNSNamespace(name, marker string) bool {
	index := strings.LastIndex(name, marker)
	if index < 0 { return false }
	fingerprint := name[index+len(marker):]
	if len(fingerprint) != 64 { return false }
	for _, ch := range fingerprint {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') { return false }
	}
	return true
}
