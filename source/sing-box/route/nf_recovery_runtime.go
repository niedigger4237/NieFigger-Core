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

type nfRecoveryObserver interface {
	ObserveNetworkRecovery(context.Context)
}

// Admission excludes private children, provider-backed groups and unverified
// callbacks. WireGuard is admitted only by explicit bridge ownership or the
// native Android monitor path, never the old embedded bridge reset.
func nfAdmitLocalRecoveryGraph(graph *outboundmanager.RecoveryGraph, allowEndpoints bool) error {
	nodes := graph.All()
	if len(nodes) == 0 {
		return errNFRecoveryLegacyTopology
	}
	for _, node := range nodes {
		if _, endpoint := node.(adapter.Endpoint); endpoint {
			native, ok := node.(adapter.AsyncNativeNetworkRecovery)
			if !allowEndpoints || node.Type() != C.TypeWireGuard || !ok || !native.CanBeginNetworkRecovery() {
				return errNFRecoveryLegacyTopology
			}
			continue
		}
		_, listener := node.(adapter.InterfaceUpdateListener)
		switch node.Type() {
		case C.TypeDirect, C.TypeVLESS, C.TypeVMess, C.TypeTrojan, C.TypeShadowsocks, C.TypeHysteria2, C.TypeTUIC:
			if !listener {
				return errNFRecoveryLegacyTopology
			}
		case C.TypeSOCKS, C.TypeHTTP, C.TypeBlock:
			if listener {
				return errNFRecoveryLegacyTopology
			}
		case C.TypeSelector, C.TypeAutoSelect, C.TypeURLTest:
			group, ok := node.(interface{ CanCoordinateRecovery() bool })
			if !ok || !group.CanCoordinateRecovery() {
				return errNFRecoveryLegacyTopology
			}
			if node.Type() != C.TypeSelector {
				if _, ok := node.(nfRecoveryObserver); !ok {
					return errNFRecoveryLegacyTopology
				}
			} else if listener {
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

// TryCoordinatedAndroidRefresh is an explicit ownership transfer for the
// embedded bridge. On false,nil the bridge may run its old reset sequence.
// On true (even with error), never replay ResetNetwork or endpoint refresh.
// DNS cache clearing remains a bridge responsibility. This API is not used
// by the old bridge until the app integration is updated.
func (r *NetworkManager) TryCoordinatedAndroidRefresh(ctx context.Context) (bool, error) {
	refresh, ok := adapter.AndroidNetworkRefreshFromContext(ctx)
	if !ok || !refresh.PhysicalChanged {
		return false, nil
	}
	r.resetRunAccess.Lock()
	defer r.resetRunAccess.Unlock()
	return r.runCoordinatedResetLocked(ctx, true)
}

func (r *NetworkManager) tryCoordinatedResetLocked(ctx context.Context) bool {
	handled, err := r.runCoordinatedResetLocked(ctx, false)
	if err != nil && r.logger != nil && !errors.Is(err, context.Canceled) {
		r.logger.Warn("coordinated network reset interrupted")
	}
	return handled
}

// Run under resetRunAccess, but release the graph lease between completion
// events. Pending native workers own their endpoint lifecycle; no stale
// graph callback is invoked after replacement. No background polling.
func (r *NetworkManager) runCoordinatedResetLocked(ctx context.Context, allowEndpoints bool) (handled bool, runErr error) {
	if r.recoveryStopping.Load() || ctx.Err() != nil {
		return true, context.Canceled
	}
	// Supersede observers even if the new topology takes the legacy path.
	r.interfaceUpdateAccess.Lock()
	if r.coordinatedObserverCancel != nil {
		r.coordinatedObserverCancel()
		r.coordinatedObserverCancel = nil
	}
	r.interfaceUpdateAccess.Unlock()
	manager, ok := r.outbound.(*outboundmanager.Manager)
	if !ok {
		return false, nil
	}
	var inboundHooks []adapter.InterfaceUpdateListener
	for _, node := range r.inbound.Inbounds() {
		if listener, ok := node.(adapter.InterfaceUpdateListener); ok {
			// TUN ResetNetwork purges local NAT/flow state, not the TUN device.
			if node.Type() != C.TypeTun {
				return false, nil
			}
			inboundHooks = append(inboundHooks, listener)
		}
	}
	// Observers have their own lifetime and must not inherit the short
	// coordinator deadline or its unconditional cancellation on success.
	eventCtx, observerCancel := context.WithCancel(ctx)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	r.interfaceUpdateAccess.Lock()
	if r.recoveryStopping.Load() || (r.startedCtx != nil && r.startedCtx.Err() != nil) {
		r.interfaceUpdateAccess.Unlock()
		cancel()
		observerCancel()
		return true, context.Canceled
	}
	r.coordinatedCancel = cancel
	r.coordinatedObserverCancel = observerCancel
	var stop func() bool
	if r.startedCtx != nil {
		stop = context.AfterFunc(r.startedCtx, cancel)
		// The observer may outlive the short phase context, but never Box.
		stopObserver := context.AfterFunc(r.startedCtx, observerCancel)
		r.coordinatedObserverCancel = func() {
			stopObserver()
			observerCancel()
		}
	}
	r.interfaceUpdateAccess.Unlock()
	defer func() {
		cancel()
		if stop != nil {
			stop()
		}
		r.interfaceUpdateAccess.Lock()
		r.coordinatedCancel = nil
		if !handled || runErr != nil {
			if r.coordinatedObserverCancel != nil {
				r.coordinatedObserverCancel()
				r.coordinatedObserverCancel = nil
			}
		}
		r.interfaceUpdateAccess.Unlock()
	}()
	c := outboundmanager.NewRecoveryCoordinator(ctx)
	defer c.Close()
	id, err := c.Begin()
	if err != nil {
		return true, err
	}
	effects := false
	wake := make(chan struct{}, 1)
	pending := make(map[string]chan error)
	hooks := outboundmanager.RecoveryProgressHooks{
		Start: func(ctx context.Context, node adapter.Outbound) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if !effects {
				effects = true
				if r.connectionManager != nil {
					r.connectionManager.CloseAll()
				}
				for _, listener := range inboundHooks {
					listener.InterfaceUpdated(ctx)
				}
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if _, endpoint := node.(adapter.Endpoint); endpoint {
				result := make(chan error, 1)
				pending[node.Tag()] = result
				node.(adapter.AsyncNativeNetworkRecovery).BeginNetworkRecovery(ctx, func(err error) {
					result <- err
					select {
					case wake <- struct{}{}:
					default:
					}
				})
				return false, nil
			}
			if _, observer := node.(nfRecoveryObserver); observer {
				return true, ctx.Err()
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
		Poll: func(_ context.Context, node adapter.Outbound) (bool, error) {
			result, ok := pending[node.Tag()]
			if !ok {
				return false, errNFRecoveryLegacyTopology
			}
			select {
			case err := <-result:
				delete(pending, node.Tag())
				return err == nil, err
			default:
				return false, nil
			}
		},
		IsObserver: func(node adapter.Outbound) bool {
			_, ok := node.(nfRecoveryObserver)
			return ok
		},
		ResetRouter: func(context.Context) error {
			r.router.ResetNetwork()
			return nil
		},
		Observe: func(phaseCtx context.Context, node adapter.Outbound) error {
			if err := phaseCtx.Err(); err != nil {
				return err
			}
			if err := eventCtx.Err(); err != nil {
				return err
			}
			node.(nfRecoveryObserver).ObserveNetworkRecovery(eventCtx)
			return nil
		},
	}
	busy := 0
	admit := func(graph *outboundmanager.RecoveryGraph) error {
		return nfAdmitLocalRecoveryGraph(graph, allowEndpoints)
	}
	for {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		result, err := c.TryAdvanceChecked(id, manager, admit, hooks)
		if errors.Is(err, outboundmanager.ErrRecoveryGraphBusy) && busy < 3 {
			timer := time.NewTimer(10 * time.Millisecond << busy)
			busy++
			select {
			case <-ctx.Done():
				timer.Stop()
				return true, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if err != nil {
			if ctx.Err() != nil || r.recoveryStopping.Load() || errors.Is(err, context.Canceled) {
				return true, err
			}
			if !effects {
				return false, nil
			}
			return true, err
		}
		if result.Deferred == 0 {
			return true, nil
		}
		if len(pending) == 0 {
			return true, errors.New("recovery deferred without native completion")
		}
		// A completion arriving during the pass is retained in wake.
		// The lease has already been released by TryAdvanceChecked.
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-wake:
		}
	}
}

// resetNativeInterfaceLocked is called only from the native Android monitor.
// Do not fabricate Android VPN metadata: WireGuard must use its ROOT bind path.
func (r *NetworkManager) resetNativeInterfaceLocked(ctx context.Context) {
	handled, err := r.runCoordinatedResetLocked(ctx, true)
	if handled {
		if err != nil && r.logger != nil && !errors.Is(err, context.Canceled) {
			r.logger.Warn("coordinated native network reset interrupted")
		}
		return
	}
	r.resetNetworkLocked(ctx)
}
