//go:build !with_wireguard

package libbox

import (
	"context"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
)

func TestNFS22DWireGuardDisabled(t *testing.T) {
	registry := include.EndpointRegistry()
	// The disabled registry constructor must reject the unsupported profile
	// before a runtime endpoint exists. No endpoint or credential is needed.
	endpoint, err := registry.Create(context.Background(), nil, nil, "disabled-wireguard", C.TypeWireGuard, nil)
	if endpoint != nil || err == nil || !strings.Contains(err.Error(), "not included in this build") {
		t.Fatalf("disabled WireGuard registry: endpoint=%v err=%v", endpoint, err)
	}
	var server *CommandServer
	if got := server.GetNFWireGuardSessionStatus("disabled-wireguard"); got == nil || *got != (NFWireGuardSessionStatus{Status: "service_unavailable"}) {
		t.Fatalf("diagnostic on absent service: %+v", got)
	}
}
