package device

import "math"

// NFChainPeerBytes snapshots the existing per-peer WireGuard transfer
// counters. It does not expose keys, call UAPI, mutate peers, or instrument
// packet I/O. Down/Up and bind updates retain the configured peer objects.
func (device *Device) NFChainPeerBytes() (rx, tx int64) {
    device.peers.RLock()
    defer device.peers.RUnlock()
    for _, peer := range device.peers.keyMap {
        rx = nfChainAddBytes(rx, peer.rxBytes.Load())
        tx = nfChainAddBytes(tx, peer.txBytes.Load())
    }
    return
}

func nfChainAddBytes(total int64, n uint64) int64 {
    if n > uint64(math.MaxInt64-total) { return math.MaxInt64 }
    return total + int64(n)
}
