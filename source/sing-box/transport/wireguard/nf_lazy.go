package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// Limit delayed startup to client-only configurations. Never infer idleness
// from dial counts: L3 return paths, detours and silent peers can be active.
func validateLazyBuild(o EndpointOptions) error {
	if !o.NFLazyBuild {
		return nil
	}
	if o.System || o.ListenPort != 0 || o.NFHasDetour || o.Amnezia != nil || o.NFAWGAdaptiveRecovery || isProtonStreamTransport(o.Transport) || len(o.Peers) != 1 {
		return errors.New("nf_lazy_build requires a direct userspace WireGuard UDP client with one peer")
	}
	p := o.Peers[0]
	if !p.Endpoint.Addr.IsValid() || p.Endpoint.Port == 0 || p.PersistentKeepaliveInterval != 0 {
		return errors.New("nf_lazy_build requires a numeric peer with port and no persistent keepalive")
	}
	return nil
}

// LazyPreferredAddress answers route selection without allocating a device.
func (e *Endpoint) LazyPreferredAddress(addr netip.Addr) bool {
	if e.lazyAllowed.Load() {
		for _, prefix := range e.allowedAddress {
			if prefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// EnsureTransport covers both socket dials and forwarded L3 packets. Build
// at most once, serialized with Close, interface updates and recovery. IPC
// failure can consume the TUN, so retry requires a new endpoint.
func (e *Endpoint) EnsureTransport(ctx context.Context) error {
	if e.TransportReady() {
		return nil
	}
	if !e.lazyAllowed.Load() {
		return errors.New("WireGuard is not ready yet")
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	return e.ensureTransportLocked(ctx)
}

func (e *Endpoint) ensureTransportLocked(ctx context.Context) error {
	if e.closed {
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := e.options.Context.Err(); err != nil {
		return err
	}
	if e.managed != nil {
		return e.wakeClientLocked(ctx)
	}
	if !e.TransportReady() && e.buildErr == nil {
		e.buildErr = e.startForStage(false, e.startTransport)
	}
	return e.buildErr
}

func (e *Endpoint) LazyBuildPending() bool { return e.lazyAllowed.Load() && !e.TransportReady() }
