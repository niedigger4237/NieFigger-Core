package dns

import (
	"github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
)

func (c *Client) scopedPersistentDNS() bool {
	return c.persistentNetworkContext != nil
}

func (c *Client) persistentContextCurrent(key dnsCacheKey) bool {
	if !c.scopedPersistentDNS() {
		return true
	}
	if key.persistentWindowsNamespace != c.persistentWindowsNamespace || c.disableExpire || key.persistentClearEpoch != c.persistentClearEpoch.Load() || key.physicalGeneration == 0 || len(key.physicalFingerprint) != 64 {
		return false
	}
	for _, ch := range key.physicalFingerprint {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	generation, fingerprint := c.persistentNetworkContext()
	return generation == key.physicalGeneration && fingerprint == key.physicalFingerprint
}

// Static wire DNS transports are the only admitted sources for the optional
// ROOT cache. Local discovery, synthetic addresses and dynamically selected
// servers may depend on state outside the captured physical/config scope.
// Keep the original client behavior for all non-opted-in callers.
func (c *Client) persistentTransportCacheAllowed(kind string) bool {
	if !c.scopedPersistentDNS() {
		return true
	}
	switch kind {
	case C.DNSTypeUDP, C.DNSTypeTCP, C.DNSTypeTLS, C.DNSTypeHTTPS,
		C.DNSTypeQUIC, C.DNSTypeHTTP3:
		return true
	default:
		return false
	}
}

// The bbolt key has no Qclass field. Keep uncommon classes on the ordinary
// transport path without changing the upstream cache format or behavior.
func (c *Client) persistentQuestionCacheAllowed(class uint16) bool {
	return !c.scopedPersistentDNS() || class == dns.ClassINET
}

// A warm disk can hold far more stale names than the RAM LRU. Bound the
// number of concurrent optimistic refreshes for this optional ROOT cache;
// never queue work when full. Ordinary cache clients keep upstream behavior.
const maxPersistentDNSRefresh = 16

func (c *Client) tryAcquirePersistentRefresh() bool {
	if !c.scopedPersistentDNS() {
		return true
	}
	for {
		current := c.persistentRefreshCount.Load()
		if current >= maxPersistentDNSRefresh {
			return false
		}
		if c.persistentRefreshCount.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

func (c *Client) releasePersistentRefresh() {
	if c.scopedPersistentDNS() {
		c.persistentRefreshCount.Add(-1)
	}
}

// CD requests explicitly change DNSSEC checking semantics. Do not share
// either RAM or disk records with normal queries in scoped ROOT mode.
func (c *Client) persistentRequestCacheAllowed(message *dns.Msg) bool {
	return !c.scopedPersistentDNS() || !message.CheckingDisabled
}
