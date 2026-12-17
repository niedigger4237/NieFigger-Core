package route

import (
	"context"
	"errors"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundmanager "github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
)

var errNFRecoveryLegacyTopology = errors.New("topology requires legacy recovery")

// This initial runtime admission intentionally excludes endpoints, private
// children, dynamic observers and unverified callbacks. Their existing reset
// paths remain unchanged. In particular do not invoke synchronous WireGuard
// recovery under the mutation lease or duplicate the Android bridge refresh.
func nfAdmitLocalRecoveryGraph(graph *outboundmanager.RecoveryGraph) error {
	nodes := graph.All()
	if len(nodes) == 0 {
		return errNFRecoveryLegacyTopology
	}
	for _, node := range nodes {
		if _, endpoint := node.(adapter.Endpoint); endpoint {
			return errNFRecoveryLegacyTopology
		}
		_, listener := node.(adapter.InterfaceUpdateListener)
		switch node.Type() {
		case C.TypeDirect:
			if !listener {
				return errNFRecoveryLegacyTopology
			}
		case C.TypeSOCKS, C.TypeHTTP, C.TypeBlock, C.TypeSelector:
			if listener {
				return errNFRecoveryLegacyTopology
			}
		case C.TypeMASQUE:
			native, ok := node.(interface {
				adapter.NativeNetworkRecovery
				CanRecoverNetworkLocally() bool
			})
			if !ok || !native.CanRecoverNetworkLocally() {
				return errNFRecoveryLegacyTopology
			}
		default:
			return errNFRecoveryLegacyTopology
		}
	}
	return nil
}

// tryCoordinatedResetLocked returns true if the request was handled (or
// canceled). False allows the existing legacy reset ONLY before any side
// effects. It never changes the configured traffic route or falls back to
// direct. Bounded admission retries are synchronous and only on Busy.
// The resetRunAccess owner and Box shutdown barrier cover this whole call.
func (r *NetworkManager) tryCoordinatedResetLocked(ctx context.Context) bool {
	manager, ok := r.outbound.(*outboundmanager.Manager)
	if !ok {
		return false
	}
	// Inbound recovery hooks are not yet part of the coordinated contract.
	for _, node := range r.inbound.Inbounds() {
		if _, listener := node.(adapter.InterfaceUpdateListener); listener {
			return false
		}
	}
	c := outboundmanager.NewRecoveryCoordinator(ctx)
	defer c.Close()
	id, err := c.Begin()
	if err != nil {
		return true
	}
	effects := false
	hooks := outboundmanager.RecoveryProgressHooks{
		Start: func(ctx context.Context, node adapter.Outbound) (bool, error) {
			if !effects {
				effects = true
				if r.connectionManager != nil {
					r.connectionManager.CloseAll()
				}
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if node.Type() == C.TypeMASQUE {
				err := node.(adapter.NativeNetworkRecovery).RecoverNetwork(ctx)
				return err == nil, err
			}
			if listener, ok := node.(adapter.InterfaceUpdateListener); ok {
				listener.InterfaceUpdated(ctx)
			}
			return true, ctx.Err()
		},
		Poll: func(context.Context, adapter.Outbound) (bool, error) {
			return false, errNFRecoveryLegacyTopology
		},
		IsObserver: func(adapter.Outbound) bool { return false },
		ResetRouter: func(context.Context) error {
			r.router.ResetNetwork()
			return nil
		},
		Observe: func(context.Context, adapter.Outbound) error { return nil },
	}
	for attempt := 0; ; attempt++ {
		if r.recoveryStopping.Load() || ctx.Err() != nil {
			return true
		}
		_, err = c.TryAdvanceChecked(id, manager, nfAdmitLocalRecoveryGraph, hooks)
		if !errors.Is(err, outboundmanager.ErrRecoveryGraphBusy) || attempt == 3 {
			break
		}
		timer := time.NewTimer(10 * time.Millisecond << attempt)
		select {
		case <-ctx.Done():
			timer.Stop()
			return true
		case <-timer.C:
		}
	}
	if err == nil || ctx.Err() != nil || r.recoveryStopping.Load() || errors.Is(err, context.Canceled) {
		return true
	}
	if !effects {
		// Includes unsupported topology, invalid graph and exhausted Busy.
		// Preserve compatibility until all runtime contracts are available.
		return false
	}
	// Never replay legacy transport hooks after a partially executed pass.
	if r.logger != nil {
		r.logger.Warn("coordinated network reset interrupted")
	}
	return true
}
