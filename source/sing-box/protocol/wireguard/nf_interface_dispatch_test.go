package wireguard

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestNFPatchZZRecoveryActivationInterfaceDispatch(t *testing.T) {
	normal := context.Background()
	dnsOnly := adapter.WithAndroidNetworkRefresh(normal, adapter.AndroidNetworkRefresh{NetworkID: "42"})
	physical := adapter.WithAndroidNetworkRefresh(normal, adapter.AndroidNetworkRefresh{NetworkID: "43", PhysicalChanged: true})
	cancelled, cancel := context.WithCancel(physical)
	cancel()

	for _, tc := range []struct {
		name string
		ctx context.Context
		root, vpn, started, want bool
	}{
		{"detour generic reset", normal, false, false, true, true},
		{"detour DNS only", dnsOnly, false, false, true, false},
		{"detour physical", physical, false, false, true, true},
		{"native VPN DNS only", dnsOnly, false, true, true, false},
		{"native VPN physical handled synchronously", physical, false, true, true, false},
		{"native VPN generic reset", normal, false, true, true, true},
		{"native ROOT generic reset", normal, true, false, true, true},
		{"native ROOT physical", physical, true, false, true, true},
		{"cancelled physical reset", cancelled, false, false, true, false},
		{"stopped endpoint", physical, false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := &Endpoint{nfRootRebind: tc.root, nfVPNRestart: tc.vpn}
			ep.started.Store(tc.started)
			if got := ep.shouldUpdateInterfaceBind(tc.ctx); got != tc.want {
				t.Fatalf("dispatch = %v, want %v", got, tc.want)
			}
			if !tc.want {
				// No actual transport exists; skipped events must be harmless.
				ep.InterfaceUpdated(tc.ctx)
			}
		})
	}
}
