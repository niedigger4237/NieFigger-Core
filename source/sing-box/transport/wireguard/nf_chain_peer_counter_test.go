package wireguard

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/wireguard-go/device"
)

func TestNFPatchZZPeerReaderEndpointLifetime(t *testing.T) {
	ctx:=service.ContextWithDefaultRegistry(context.Background())
	reg:=chainstats.NewRegistry()
	service.MustRegisterPtr(ctx,reg)
	e:=&Endpoint{options:EndpointOptions{Context:ctx,Logger:log.NewNOPFactory().Logger(),NFChainPeerCounter:"wg-peer:first"}}
	// A zero device has no configured peers; no packet path or UAPI is needed.
	e.nfRegisterPeerCounter(new(device.Device))
	if got,ok:=reg.Snapshot()["wg-peer:first"];!ok||got!=(chainstats.Bytes{}) { t.Fatal("reader unavailable",got,ok) }
	other:=&Endpoint{options:e.options}
	other.nfRegisterPeerCounter(new(device.Device))
	other.nfUnregisterPeerCounter()
	if _,ok:=reg.Snapshot()["wg-peer:first"];!ok { t.Fatal("collision removed original") }
	e.nfUnregisterPeerCounter()
	e.nfUnregisterPeerCounter()
	if len(reg.Snapshot())!=0 { t.Fatal("retained endpoint reader") }
}
