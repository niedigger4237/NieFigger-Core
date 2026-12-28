package device

// NFPeerSessionSnapshot is a best-effort local observation, not a reachability
// test. DeviceState is advisory (the device may be changing state). Counts are
// sampled from the copied peer set, not an atomic view of all peers.
type NFPeerSessionSnapshot struct {
	Status       string
	DeviceState  string
	PeerCount    int64
	None         int64
	Handshaking  int64
	Established  int64
	Expired      int64
	Unknown      int64
}

// NFPeerSessionSnapshot reads existing state only. It never installs/replaces
// a callback, dials, restarts, acquires a blocking lock, or returns peer IDs,
// addresses, keys, or packet data. A contended peer contributes to Unknown.
func (d *Device) NFPeerSessionSnapshot() NFPeerSessionSnapshot {
	if d == nil {
		return NFPeerSessionSnapshot{Status: "unavailable"}
	}
	result := NFPeerSessionSnapshot{Status: "sampled", DeviceState: "unknown"}
	switch d.deviceState() {
	case deviceStateDown:
		result.DeviceState = "down"
	case deviceStateUp:
		result.DeviceState = "up"
	case deviceStateClosed:
		result.DeviceState = "closed"
	}
	if !d.peers.TryRLock() {
		result.Status = "busy"
		return result
	}
	peers := make([]*Peer, 0, len(d.peers.keyMap))
	for _, peer := range d.peers.keyMap {
		peers = append(peers, peer)
	}
	d.peers.RUnlock()
	result.PeerCount = int64(len(peers))

	// Release the device peer-map lock before sampling any individual peer.
	for _, peer := range peers {
		if peer == nil || !peer.sessionState.TryLock() {
			result.Unknown++
			continue
		}
		state := peer.sessionState.current
		peer.sessionState.Unlock()
		switch state {
		case PeerSessionNone:
			result.None++
		case PeerSessionHandshake:
			result.Handshaking++
		case PeerSessionEstablished:
			result.Established++
		case PeerSessionExpired:
			result.Expired++
		default:
			result.Unknown++
		}
	}
	if result.Unknown != 0 {
		result.Status = "partial"
	}
	return result
}
