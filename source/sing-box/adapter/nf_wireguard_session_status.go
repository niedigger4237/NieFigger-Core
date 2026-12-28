package adapter

// NFWireGuardSessionStatus is an aggregate local snapshot. TransportReady is
// initialization only, and neither it nor Established asserts internet access.
// Unknown counts peers that could not be sampled at this instant.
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

type NFWireGuardSessionStatusProvider interface {
	NFWireGuardSessionStatus() NFWireGuardSessionStatus
}
