package outbound

import (
	"context"
	"errors"
	"slices"
)

// RecoveryGraphSnapshot captures the registered topology using the same
// outbound mutation lock and lock ordering as Start. Endpoint lists are
// captured under their manager lock. It returns metadata and identities,
// not a lifetime lease: a caller must not execute reset hooks from this
// snapshot without a separate lifetime/mutation contract.
func (m *Manager) RecoveryGraphSnapshot() (*RecoveryGraph, error) {
	m.startAccess.Lock()
	defer m.startAccess.Unlock()
	return m.recoveryGraphSnapshotLocked()
}

// recoveryGraphSnapshotLocked requires startAccess.
func (m *Manager) recoveryGraphSnapshotLocked() (*RecoveryGraph, error) {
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

// ErrRecoveryGraphBusy indicates a topology mutation or another lease owns
// the manager. Callers must retain the pending recovery, not bypass detours.
var ErrRecoveryGraphBusy = errors.New("recovery graph busy")

// TryWithRecoveryGraph runs a synchronous visitor while registered outbound
// replacement/removal and Start are excluded. It never waits for startAccess.
// This avoids a reset-to-manager lock inversion at admission. The visitor
// may perform read-only manager lookups but must not mutate the manager,
// reenter a lease/snapshot, wait on a mutator, or retain nodes for later use.
// The lease is NOT a Box shutdown barrier, a provider transaction, or a
// guarantee of native asynchronous worker lifetime. Endpoint registrations
// are append-only; the captured endpoint list does not change during the visit.
func (m *Manager) TryWithRecoveryGraph(ctx context.Context, visit func(*RecoveryGraph) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if visit == nil {
		return errors.New("nil recovery graph visitor")
	}
	if !m.startAccess.TryLock() {
		return ErrRecoveryGraphBusy
	}
	defer m.startAccess.Unlock()
	graph, err := m.recoveryGraphSnapshotLocked()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return visit(graph)
}
