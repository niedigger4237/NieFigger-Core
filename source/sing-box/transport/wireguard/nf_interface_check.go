package wireguard

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/wireguard-go/device"
)

// Keep the native monitor authoritative; no polling or route mutation here.
// The embedded VPN and unsupported endpoint policies remain unchanged.
func (e *Endpoint) nfRecoveryContext(nativeUDP bool) context.Context {
	ctx := e.options.Context
	if !C.IsAndroid || !nativeUDP || !e.options.NFHandshakeDetection ||
		service.FromContext[adapter.PlatformInterface](ctx) != nil {
		return ctx
	}
	ctx = device.WithNieFiggerRootHandover(ctx, e.options.NFRootHandoverPending)
	manager := service.FromContext[adapter.NetworkManager](ctx)
	if manager == nil {
		return ctx
	}
	monitor, ok := manager.InterfaceMonitor().(interface{ RequestNieFiggerInterfaceCheck() bool })
	if !ok {
		return ctx
	}
	return device.WithNieFiggerInterfaceCheck(ctx, func() bool {
		if ctx.Err() != nil {
			return false
		}
		if monitor.RequestNieFiggerInterfaceCheck() {
			e.options.Logger.Info("ROOT WireGuard recovery: interface rescan requested")
			return true
		}
		return false
	})
}
