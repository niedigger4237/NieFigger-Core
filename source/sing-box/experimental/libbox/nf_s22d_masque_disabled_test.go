//go:build !with_masque

package libbox

import (
	"context"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
)

func TestNFS22DMasqueDisabled(t *testing.T) {
	registry := include.OutboundRegistry()
	// The disabled registry constructor must reject the unsupported profile
	// before a runtime outbound exists. No endpoint or credential is needed.
	outbound, err := registry.CreateOutbound(context.Background(), nil, nil, "disabled-masque", C.TypeMASQUE, nil)
	if outbound != nil || err == nil || !strings.Contains(err.Error(), "not included in this build") {
		t.Fatalf("disabled MASQUE registry: outbound=%v err=%v", outbound, err)
	}
	var server *CommandServer
	if got := server.GetNFMasqueSessionStatus("disabled-masque"); got == nil || *got != (NFMasqueSessionStatus{State: "service_unavailable"}) {
		t.Fatalf("diagnostic on absent service: %+v", got)
	}
}
