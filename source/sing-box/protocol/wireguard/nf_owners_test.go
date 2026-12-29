package wireguard

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

type s44Node struct {
	outbound.Adapter
	N.Dialer
}

func TestNFS44ChainOwners(t *testing.T) {
	node := func(kind, tag string, deps ...string) adapter.Outbound {
		return &s44Node{Adapter: outbound.NewAdapter(kind, tag, nil, deps)}
	}
	nodes := []adapter.Outbound{
		node(C.TypeWireGuard, "direct"),
		node(C.TypeSelector, "selector", "direct"),
		node(C.TypeURLTest, "pool", "selector"),
	}
	if chainOwners("direct", nodes) != 0 {
		t.Fatal("group membership pinned client")
	}
	nodes = append(nodes, node(C.TypeWireGuard, "mid", "pool"), node("proxy", "top", "mid"))
	if chainOwners("direct", nodes) != 2 || chainOwners("mid", nodes) != 1 || chainOwners("top", nodes) != 0 {
		t.Fatal("detour dependencies")
	}
	nodes = append(nodes, node("proxy", "unknown", "absent"))
	if chainOwners("direct", nodes) != 3 {
		t.Fatal("missing dependency must retain client")
	}
}
