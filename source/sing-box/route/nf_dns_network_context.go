package route

import "sync"

// dnsNetworkContextCandidate tracks the lifecycle of an observed network
// fingerprint, independently of the legacy NetworkEnvironment API.
// It is intentionally not an admission policy for persistent storage.
type dnsNetworkContextCandidate struct {
	mu          sync.RWMutex
	generation  uint64
	fingerprint uint64
}

func (c *dnsNetworkContextCandidate) invalidate() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	c.fingerprint = 0
	return c.generation
}

func (c *dnsNetworkContextCandidate) publish(generation, fingerprint uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation == 0 || generation != c.generation {
		return false
	}
	c.fingerprint = fingerprint
	return fingerprint != 0
}

func (c *dnsNetworkContextCandidate) snapshot() (generation, fingerprint uint64, observed bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.generation, c.fingerprint, c.fingerprint != 0
}

// DNSNetworkContextCandidate exposes an in-process generation and the last
// accepted upstream network fingerprint. A nonzero fingerprint is evidence
// only, not a stable Android physical-network identity across restarts.
func (r *NetworkManager) DNSNetworkContextCandidate() (generation, fingerprint uint64, observed bool) {
	return r.dnsContextCandidate.snapshot()
}
