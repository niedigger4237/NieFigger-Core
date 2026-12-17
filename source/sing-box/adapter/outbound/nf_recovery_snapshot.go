package outbound

import (
	"slices"

	"github.com/sagernet/sing-box/adapter"
)

// RecoveryGraphSnapshot captures the registered topology using the same
// outbound mutation lock and lock ordering as Start. Endpoint lists are
// captured under their manager lock. It returns metadata and identities,
// not a lifetime lease: a caller must not execute reset hooks from this
// snapshot without a separate lifetime/mutation contract.
func (m *Manager) RecoveryGraphSnapshot() (*RecoveryGraph, error) {
	m.startAccess.Lock()
	defer m.startAccess.Unlock()
	m.access.RLock()
	defer m.access.RUnlock()
	if m.scope != nil {
		if err := m.scope.Context().Err(); err != nil {
			return nil, err
		}
	}
	nodes := slices.Clone(m.outbounds)
	for _, endpoint := range m.endpoint.Endpoints() {
		nodes = append(nodes, endpoint)
	}
	return NewRecoveryGraph(nodes)
}
