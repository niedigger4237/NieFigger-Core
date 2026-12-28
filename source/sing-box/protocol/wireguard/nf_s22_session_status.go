package wireguard

import "github.com/sagernet/sing-box/adapter"

var _ adapter.NFWireGuardSessionStatusProvider = (*Endpoint)(nil)

// NFWireGuardSessionStatus is passive and independent of the protocol's
// network recovery admission and bind ownership logic.
func (w *Endpoint) NFWireGuardSessionStatus() adapter.NFWireGuardSessionStatus {
	if w == nil || w.endpoint == nil {
		return adapter.NFWireGuardSessionStatus{Status: "transport_unavailable"}
	}
	return w.endpoint.NFWireGuardSessionStatus()
}
