package device

import "testing"

func TestNFS22WireGuardPeerSessionSnapshot(t *testing.T) {
	var missing *Device
	if got := missing.NFPeerSessionSnapshot(); got != (NFPeerSessionSnapshot{Status: "unavailable"}) {
		t.Fatalf("nil device: %+v", got)
	}
	d := &Device{}
	d.state.state.Store(uint32(deviceStateUp))
	d.peers.keyMap = make(map[NoisePublicKey]*Peer)
	for i, state := range []PeerSessionState{PeerSessionNone, PeerSessionHandshake, PeerSessionEstablished, PeerSessionExpired} {
		peer := &Peer{}
		peer.sessionState.current = state
		d.peers.keyMap[NoisePublicKey{byte(i + 1)}] = peer
	}
	want := NFPeerSessionSnapshot{Status: "sampled", DeviceState: "up", PeerCount: 4, None: 1, Handshaking: 1, Established: 1, Expired: 1}
	if got := d.NFPeerSessionSnapshot(); got != want {
		t.Fatalf("snapshot=%+v, want=%+v", got, want)
	}

	// Deliberately hold the locks in this goroutine. A blocking implementation
	// would deadlock. The API must report incomplete observations explicitly.
	d.peers.Lock()
	got := d.NFPeerSessionSnapshot()
	d.peers.Unlock()
	if got != (NFPeerSessionSnapshot{Status: "busy", DeviceState: "up"}) {
		t.Fatalf("busy peer map: %+v", got)
	}

	peer := d.peers.keyMap[NoisePublicKey{3}]
	peer.sessionState.Lock()
	got = d.NFPeerSessionSnapshot()
	peer.sessionState.Unlock()
	want.Status = "partial"
	want.Established = 0
	want.Unknown = 1
	if got != want || got.None+got.Handshaking+got.Established+got.Expired+got.Unknown != got.PeerCount {
		t.Fatalf("partial snapshot=%+v, want=%+v", got, want)
	}

	d.state.state.Store(uint32(deviceStateClosed))
	if got := d.NFPeerSessionSnapshot(); got.DeviceState != "closed" {
		t.Fatalf("closed state: %+v", got)
	}
}
