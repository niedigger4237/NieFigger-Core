package dns

func (c *Client) scopedPersistentDNS() bool {
	return c.dnsCache != nil && c.persistentNetworkContext != nil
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
