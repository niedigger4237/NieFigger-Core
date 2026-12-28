package libbox

import "github.com/sagernet/sing-box/adapter"

// NFMasqueSessionStatus is a gomobile-friendly local diagnostic value.
// Missing times and unknown HTTP versions are zero.
type NFMasqueSessionStatus struct {
	State                    string
	HTTPMajor                int32
	PublishedAtMillis        int64
	RetryAtMillis            int64
	ConsecutiveSetupFailures int32
}

// GetNFMasqueSessionStatus reads the explicitly named outbound of the current
// service instance. It does not wait for service startup, resolve a default or
// group member, reset a network, or perform network I/O. A concurrent service
// reload may retire the instance after it is sampled.
func (s *CommandServer) GetNFMasqueSessionStatus(tag string) *NFMasqueSessionStatus {
	if tag == "" || s == nil || s.StartedService == nil {
		return nfMasqueStatusByTag(tag, nil)
	}
	instance := s.StartedService.Instance()
	if instance == nil {
		return nfMasqueStatusByTag(tag, nil)
	}
	box := instance.Box()
	if box == nil {
		return nfMasqueStatusByTag(tag, nil)
	}
	manager := box.Outbound()
	if manager == nil {
		return nfMasqueStatusByTag(tag, nil)
	}
	return nfMasqueStatusByTag(tag, manager.Outbound)
}

func nfMasqueStatusByTag(tag string, lookup func(string) (adapter.Outbound, bool)) *NFMasqueSessionStatus {
	if tag == "" {
		return &NFMasqueSessionStatus{State: "invalid_tag"}
	}
	if lookup == nil {
		return &NFMasqueSessionStatus{State: "service_unavailable"}
	}
	outbound, found := lookup(tag)
	if !found || outbound == nil {
		return &NFMasqueSessionStatus{State: "outbound_not_found"}
	}
	provider, supported := outbound.(adapter.NFMasqueSessionStatusProvider)
	if !supported {
		return &NFMasqueSessionStatus{State: "outbound_unsupported"}
	}
	status := provider.NFMasqueSessionStatus()
	return &NFMasqueSessionStatus{
		State:                    status.State,
		HTTPMajor:                status.HTTPMajor,
		PublishedAtMillis:        status.PublishedAtMillis,
		RetryAtMillis:            status.RetryAtMillis,
		ConsecutiveSetupFailures: status.ConsecutiveSetupFailures,
	}
}
