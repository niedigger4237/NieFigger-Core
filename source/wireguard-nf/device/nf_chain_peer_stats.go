package device

import "math"

// NFChainPeerBytes snapshots existing per-peer counters, not raw UDP wire
// length or routed payload. No UAPI, key access or packet-path instrumentation.
// Bind updates and Down/Up retain the configured peers and their counters.
func (device *Device) NFChainPeerBytes() (rx, tx int64) {
	device.peers.RLock()
	defer device.peers.RUnlock()
	for _, peer := range device.peers.keyMap {
		rx = nfChainAddBytes(rx,peer.rxBytes.Load())
		tx = nfChainAddBytes(tx,peer.txBytes.Load())
	}
	return
}

func nfChainAddBytes(total int64,n uint64) int64 {
	if n > uint64(math.MaxInt64-total) { return math.MaxInt64 }
	return total+int64(n)
}
