package libbox

import "github.com/sagernet/sing-box/adapter"

// NFWireGuardSessionStatus contains only aggregate local observations. It
// does not contain peer keys, addresses, endpoints, or raw errors.
type NFWireGuardSessionStatus struct {
	Status         string
	TransportReady bool
	DeviceState    string
	PeerCount      int64
	None           int64
	Handshaking    int64
	Established    int64
	Expired        int64
	Unknown        int64
}

// GetNFWireGuardSessionStatus reads the explicitly named endpoint of the
// currently published service. It neither waits for service startup nor
// selects a default endpoint or initiates any network activity.
func (s *CommandServer) GetNFWireGuardSessionStatus(tag string) *NFWireGuardSessionStatus {
	if tag == "" || s == nil || s.StartedService == nil {
		return nfWireGuardStatusByTag(tag, nil)
	}
	instance := s.StartedService.Instance()
	if instance == nil {
		return nfWireGuardStatusByTag(tag, nil)
	}
	box := instance.Box()
	if box == nil {
		return nfWireGuardStatusByTag(tag, nil)
	}
	manager := box.Endpoint()
	if manager == nil {
		return nfWireGuardStatusByTag(tag, nil)
	}
	return nfWireGuardStatusByTag(tag, manager.Get)
}

func nfWireGuardStatusByTag(tag string, lookup func(string) (adapter.Endpoint, bool)) *NFWireGuardSessionStatus {
	if tag == "" {
		return &NFWireGuardSessionStatus{Status: "invalid_tag"}
	}
	if lookup == nil {
		return &NFWireGuardSessionStatus{Status: "service_unavailable"}
	}
	endpoint, found := lookup(tag)
	if !found || endpoint == nil {
		return &NFWireGuardSessionStatus{Status: "endpoint_not_found"}
	}
	provider, supported := endpoint.(adapter.NFWireGuardSessionStatusProvider)
	if !supported {
		return &NFWireGuardSessionStatus{Status: "endpoint_unsupported"}
	}
	snapshot := provider.NFWireGuardSessionStatus()
	return &NFWireGuardSessionStatus{
		Status:         snapshot.Status,
		TransportReady: snapshot.TransportReady,
		DeviceState:    snapshot.DeviceState,
		PeerCount:      snapshot.PeerCount,
		None:           snapshot.None,
		Handshaking:    snapshot.Handshaking,
		Established:    snapshot.Established,
		Expired:        snapshot.Expired,
		Unknown:        snapshot.Unknown,
	}
}
