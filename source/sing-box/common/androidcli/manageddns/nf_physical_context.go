package manageddns

import "sync"

// PhysicalContextSnapshot contains only a digest and a process-local epoch.
// The epoch changes even if a network returns to an earlier fingerprint.
type PhysicalContextSnapshot struct {
	Generation uint64
	Fingerprint string
}

type physicalContextState struct {
	mu sync.RWMutex
	current PhysicalContextSnapshot
}

var physicalContext physicalContextState

func (s *physicalContextState) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current.Generation++
	s.current.Fingerprint = ""
}

func (s *physicalContextState) publish(snapshot dnsSnapshot, bootID string) {
	var fingerprint string
	if n := snapshot.Network; n != nil && n.PrivateDNSActive != nil && n.PrivateDNSName != nil {
		fingerprint, _ = fingerprintPhysicalNetwork(physicalNetworkIdentity{
			BootID: bootID, Handle: n.Handle, Interface: n.Interface,
			DNSServers: n.DNSServers, PrivateDNSActive: *n.PrivateDNSActive,
			PrivateDNSName: *n.PrivateDNSName,
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current.Generation++
	s.current.Fingerprint = fingerprint
}

func (s *physicalContextState) snapshot() PhysicalContextSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

// CurrentPhysicalContext is unknown until the ROOT observer has published a
// valid identity. This does not itself authorize persistent DNS cache access.
func CurrentPhysicalContext() PhysicalContextSnapshot {
	return physicalContext.snapshot()
}
