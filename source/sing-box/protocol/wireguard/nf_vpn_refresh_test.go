package wireguard

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestNFPatch0021RefreshGating(t *testing.T) {
	parent := context.Background()
	dnsOnly := adapter.WithAndroidNetworkRefresh(parent, adapter.AndroidNetworkRefresh{NetworkID: "12", InterfaceName: "wlan0"})
	physical := adapter.WithAndroidNetworkRefresh(parent, adapter.AndroidNetworkRefresh{NetworkID: "13", InterfaceName: "rmnet_data0", PhysicalChanged: true})
	disabled := &Endpoint{}
	if err := disabled.RefreshAndroidNetwork(physical); err != nil { t.Fatal(err) }
	enabled := &Endpoint{nfVPNRestart: true}
	// No device exists: these no-op cases must not invoke restart.
	if err := enabled.RefreshAndroidNetwork(parent); err != nil { t.Fatal(err) }
	if err := enabled.RefreshAndroidNetwork(dnsOnly); err != nil { t.Fatal(err) }
	if err := enabled.RefreshAndroidNetwork(physical); !errors.Is(err, net.ErrClosed) { t.Fatalf("stopped endpoint: %v", err) }
	ctx, cancel := context.WithCancel(physical)
	cancel()
	if err := enabled.RefreshAndroidNetwork(ctx); !errors.Is(err, context.Canceled) { t.Fatalf("cancelled refresh: %v", err) }
}
