package adapter

import (
	"context"
	"testing"
)

func TestNFPatch0021AndroidNetworkRefreshScope(t *testing.T) {
	parent := context.Background()
	refresh := AndroidNetworkRefresh{NetworkID: "203", InterfaceName: "rmnet_data3", PhysicalChanged: true}
	ctx := WithAndroidNetworkRefresh(parent, refresh)
	if got, ok := AndroidNetworkRefreshFromContext(ctx); !ok || got != refresh {
		t.Fatalf("refresh=%+v present=%t", got, ok)
	}
	if _, ok := AndroidNetworkRefreshFromContext(parent); ok {
		t.Fatal("refresh must not leak to unrelated network resets")
	}
	dnsOnly := WithAndroidNetworkRefresh(parent, AndroidNetworkRefresh{NetworkID: "203", InterfaceName: "rmnet_data3"})
	if got, ok := AndroidNetworkRefreshFromContext(dnsOnly); !ok || got.PhysicalChanged {
		t.Fatal("DNS-only update must remain distinct from physical handover")
	}
}
