package dns

import C "github.com/sagernet/sing-box/constant"

func (c *Client) scopedPersistentDNS() bool {
	return c.persistentNetworkContext != nil
}

func (c *Client) persistentContextCurrent(key dnsCacheKey) bool {
	if !c.scopedPersistentDNS() {
		return true
	}
	if c.disableExpire || c.persistentClearFailed.Load() || key.persistentClearEpoch != c.persistentClearEpoch.Load() || key.physicalGeneration == 0 || len(key.physicalFingerprint) != 64 {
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
