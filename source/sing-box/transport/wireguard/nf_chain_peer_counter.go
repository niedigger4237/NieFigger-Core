package wireguard

import (
	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/wireguard-go/device"
)

// Register after successful IpcSet. Capture the device, never e.device:
// snapshots can overlap endpoint close without a stateAccess lock inversion.
func (e *Endpoint) nfRegisterPeerCounter(wgDevice *device.Device) {
	key := e.options.NFChainPeerCounter
	if key == "" || wgDevice == nil { return }
	registry := service.PtrFromContext[chainstats.Registry](e.options.Context)
	if registry != nil {
		reader := registry.RegisterReader(key,func() chainstats.Bytes {
			rx,tx := wgDevice.NFChainPeerBytes()
			return chainstats.Bytes{RX:rx,TX:tx}
		})
		if reader != nil {
			e.nfPeerCounterRegistry=registry
			e.nfPeerCounterReader=reader
			return
		}
	}
	e.options.Logger.Warn("WireGuard peer statistics unavailable")
}

func (e *Endpoint) nfUnregisterPeerCounter() {
	if e.nfPeerCounterRegistry != nil {
		e.nfPeerCounterRegistry.UnregisterReader(e.options.NFChainPeerCounter,e.nfPeerCounterReader)
		e.nfPeerCounterRegistry=nil
		e.nfPeerCounterReader=nil
	}
}
