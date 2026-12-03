package wireguard

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

func TestNFPatch0025ChainCounterOwnership(t *testing.T) {
	ctx := service.ContextWithDefaultRegistry(context.Background())
	registry := chainstats.NewRegistry()
	service.MustRegisterPtr(ctx, registry)
	opts := option.DialerOptions{Detour:"hop", NFChainCounter:"wg"}
	c, err := nfTakeChainCounter(ctx, &opts)
	if err != nil || c == nil || opts.NFChainCounter != "" || opts.Detour != "hop" {
		t.Fatalf("counter not transferred to bind: %v %v %+v",c,err,opts)
	}
	if c != registry.Register("wg") { t.Fatal("registry ownership lost") }
	c.AddTX(5)
	if got := registry.Snapshot()["wg"]; got.TX != 5 { t.Fatal(got) }
	direct := option.DialerOptions{NFChainCounter:"direct"}
	if c,err := nfTakeChainCounter(ctx,&direct); c != nil || err != nil || direct.NFChainCounter != "direct" { t.Fatal("direct endpoint changed") }
	missing := option.DialerOptions{Detour:"hop", NFChainCounter:"wg"}
	if c,err := nfTakeChainCounter(service.ContextWithDefaultRegistry(context.Background()),&missing); c != nil || err == nil { t.Fatal("missing registry accepted") }
	invalid := option.DialerOptions{Detour:"hop", NFChainCounter:strings.Repeat("x",513)}
	if c,err := nfTakeChainCounter(ctx,&invalid); c != nil || err == nil { t.Fatal("invalid key accepted") }
}
