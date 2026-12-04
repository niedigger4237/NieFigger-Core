package route

import "testing"

func TestNFDNSNetworkContextLifecycle(t *testing.T) {
	var manager NetworkManager
	c := &manager.dnsContextCandidate
	if generation, fingerprint, observed := manager.DNSNetworkContextCandidate(); generation != 0 || fingerprint != 0 || observed {
		t.Fatal("initial network context must be unknown")
	}
	first := c.invalidate()
	if !c.publish(first, 101) {
		t.Fatal("first observation rejected")
	}
	if generation, fingerprint, observed := manager.DNSNetworkContextCandidate(); generation != first || fingerprint != 101 || !observed {
		t.Fatal("first observation not published")
	}
	second := c.invalidate()
	if generation, fingerprint, observed := manager.DNSNetworkContextCandidate(); generation != second || fingerprint != 0 || observed {
		t.Fatal("old network remains visible during handover")
	}
	if c.publish(first, 101) {
		t.Fatal("stale observation accepted")
	}
	if !c.publish(second, 202) {
		t.Fatal("new observation rejected")
	}
	if generation, fingerprint, observed := manager.DNSNetworkContextCandidate(); generation != second || fingerprint != 202 || !observed {
		t.Fatal("new observation not published")
	}
	third := c.invalidate()
	if c.publish(third, 0) {
		t.Fatal("unknown network admitted")
	}
	if _, _, observed := manager.DNSNetworkContextCandidate(); observed {
		t.Fatal("unknown network exposed as observed")
	}
}

func TestNFDNSNetworkContextRejectsDelayedObservation(t *testing.T) {
	var c dnsNetworkContextCandidate
	first := c.invalidate()
	release, done := make(chan struct{}), make(chan bool, 1)
	go func() {
		<-release
		done <- c.publish(first, 101)
	}()
	second := c.invalidate()
	if !c.publish(second, 202) {
		t.Fatal("current observation rejected")
	}
	close(release)
	if <-done {
		t.Fatal("delayed observation overwrote current network")
	}
	if generation, fingerprint, observed := c.snapshot(); generation != second || fingerprint != 202 || !observed {
		t.Fatal("current observation corrupted")
	}
}
