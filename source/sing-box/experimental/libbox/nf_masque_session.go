package libbox

import (
	"encoding/json"
	"github.com/sagernet/sing-box/adapter"
)

// Keep the mobile status type and method independent of the versioned JSON extension.
type NFMasqueSessionStatus struct {
	State                    string
	HTTPMajor                int32
	PublishedAtMillis        int64
	RetryAtMillis            int64
	ConsecutiveSetupFailures int32
}

type masqueLookup func(string) (adapter.Outbound, bool)

func (s *CommandServer) masqueLookup() masqueLookup {
	if s == nil || s.StartedService == nil {
		return nil
	}
	instance := s.StartedService.Instance()
	if instance == nil {
		return nil
	}
	box := instance.Box()
	if box == nil {
		return nil
	}
	manager := box.Outbound()
	if manager == nil {
		return nil
	}
	return manager.Outbound
}

func namedMasque(tag string, lookup masqueLookup) (adapter.Outbound, string) {
	if tag == "" {
		return nil, "invalid_tag"
	}
	if lookup == nil {
		return nil, "service_unavailable"
	}
	node, ok := lookup(tag)
	if !ok || node == nil {
		return nil, "outbound_not_found"
	}
	return node, ""
}

func (s *CommandServer) GetNFMasqueSessionStatus(tag string) *NFMasqueSessionStatus {
	return nfMasqueStatusByTag(tag, s.masqueLookup())
}

func nfMasqueStatusByTag(tag string, lookup masqueLookup) *NFMasqueSessionStatus {
	node, state := namedMasque(tag, lookup)
	if state == "" {
		provider, ok := node.(adapter.NFMasqueSessionStatusProvider)
		if ok {
			result := NFMasqueSessionStatus(provider.NFMasqueSessionStatus())
			return &result
		}
		state = "outbound_unsupported"
	}
	return &NFMasqueSessionStatus{State: state}
}

// GetNFMasqueSessionDiagnostics returns a local v2 snapshot for an exact
// outbound tag. This call has no network side effects and never waits for setup.
func (s *CommandServer) GetNFMasqueSessionDiagnostics(tag string) string {
	return masqueDiagnosticsByTag(tag, s.masqueLookup())
}

func masqueDiagnosticsByTag(tag string, lookup masqueLookup) string {
	node, state := namedMasque(tag, lookup)
	d := adapter.NFMasqueSessionDiagnostics{Version: 2, State: state}
	if state == "" {
		if provider, ok := node.(adapter.NFMasqueSessionDiagnosticsProvider); ok {
			d = provider.NFMasqueSessionDiagnostics()
		} else {
			d.State = "outbound_unsupported"
		}
	}
	data, err := json.Marshal(d)
	if err != nil {
		return `{"version":2,"state":"outbound_unavailable"}`
	}
	return string(data)
}
