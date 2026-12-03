package wireguard

import "testing"

func TestNFPatchZZRecoveryPowerInactiveEndpoint(t *testing.T) {
	for _, ep := range []*Endpoint{{},{nfRootRebind:true},{nfVPNRestart:true},{nfRootRebind:true,nfVPNRestart:true}} {
		ep.NotifyAndroidUnderlayRestored()
		ep.SetAndroidRootRecoveryPower(true,true)
		ep.started.Store(true)
		// Missing transport is still a no-op, even with eligible flags.
		ep.NotifyAndroidUnderlayRestored()
		ep.SetAndroidRootRecoveryPower(false,true)
	}
}
