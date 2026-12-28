package wireguard

import "github.com/sagernet/sing-box/adapter"

// NFWireGuardSessionStatus reads the published device without triggering a
// recovery operation. The readiness flag is the publication barrier for the
// device pointer; the lifecycle lock prevents a close from clearing it during
// sampling. A contended lifecycle is reported rather than waited on.
func (e *Endpoint) NFWireGuardSessionStatus() adapter.NFWireGuardSessionStatus {
	if e == nil {
		return adapter.NFWireGuardSessionStatus{Status: "transport_unavailable"}
	}
	if !e.transportReady.Load() {
		return adapter.NFWireGuardSessionStatus{Status: "transport_not_ready"}
	}
	if !e.stateAccess.TryLock() {
		return adapter.NFWireGuardSessionStatus{Status: "busy", TransportReady: e.transportReady.Load()}
	}
	defer e.stateAccess.Unlock()
	if !e.transportReady.Load() || e.device == nil {
		return adapter.NFWireGuardSessionStatus{Status: "transport_not_ready"}
	}
	snapshot := e.device.NFPeerSessionSnapshot()
	return adapter.NFWireGuardSessionStatus{
		Status:         snapshot.Status,
		TransportReady: true,
		DeviceState:    snapshot.DeviceState,
		PeerCount:      snapshot.PeerCount,
		None:           snapshot.None,
		Handshaking:    snapshot.Handshaking,
		Established:    snapshot.Established,
		Expired:        snapshot.Expired,
		Unknown:        snapshot.Unknown,
	}
}
