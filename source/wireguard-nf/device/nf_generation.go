// SPDX-License-Identifier: MIT

package device

// NFSessionGeneration is scoped to this Peer on this Device. A pending
// responder key is a transition, not proof of a stable current session.
// Never export an index, timestamp, key or replay counter.
func (peer *Peer) NFSessionGeneration() uint64 {
	kp := &peer.keypairs
	kp.RLock()
	defer kp.RUnlock()
	if kp.current == nil || kp.next.Load() != nil {
		return 0
	}
	return kp.nfGeneration
}
