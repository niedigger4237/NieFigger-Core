package group

import (
	"context"
	"net"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type testAutoManager struct {
	adapter.OutboundManager
	entries map[string]adapter.Outbound
}

func (m *testAutoManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, ok := m.entries[tag]
	return out, ok
}

type testAutoProxy struct {
	outbound.Adapter
	dial   func(context.Context, string, M.Socksaddr) (net.Conn, error)
	listen func(context.Context, M.Socksaddr) (net.PacketConn, error)
}

func (p *testAutoProxy) DialContext(ctx context.Context, n string, addr M.Socksaddr) (net.Conn, error) {
	return p.dial(ctx, n, addr)
}
func (p *testAutoProxy) ListenPacket(ctx context.Context, addr M.Socksaddr) (net.PacketConn, error) {
	return p.listen(ctx, addr)
}
func autoProxy(tag, kind string, networks []string, deps ...string) *testAutoProxy {
	return &testAutoProxy{Adapter: outbound.NewAdapter(kind, tag, networks, deps)}
}

func autoOptions(strategy string) option.AutoSelectOutboundOptions {
	return option.AutoSelectOutboundOptions{
		Members:  []option.AutoSelectMember{{Tag: "edge-A", Outbound: "a"}, {Tag: "edge-B", Outbound: "b"}},
		Strategy: strategy,
	}
}
func autoManager() *testAutoManager {
	return &testAutoManager{entries: map[string]adapter.Outbound{
		"a": autoProxy("a", C.TypeVLESS, []string{"tcp", "udp"}),
		"b": autoProxy("b", C.TypeTrojan, []string{"tcp"}),
	}}
}

func TestAutoSelectInvalidPlan(t *testing.T) {
	for i, mutate := range []func(*option.AutoSelectOutboundOptions){
		func(c *option.AutoSelectOutboundOptions) { c.Strategy = "leastping" },
		func(c *option.AutoSelectOutboundOptions) { c.Members = nil },
		func(c *option.AutoSelectOutboundOptions) { c.Members[1].Tag = "edge-A" },
		func(c *option.AutoSelectOutboundOptions) { c.Members[1].Outbound = "a" },
		func(c *option.AutoSelectOutboundOptions) { c.Members[1].Outbound = "group" },
		func(c *option.AutoSelectOutboundOptions) { c.Members[1].Tag = "  " },
		func(c *option.AutoSelectOutboundOptions) { c.Members[1].Outbound = "" },
		func(c *option.AutoSelectOutboundOptions) { c.Observer = nil },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.Type = "ping" },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.Sampling = -1 },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.Timeout = -1 },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.HTTPMethod = "POST" },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.Destination = "https://" },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.Connectivity = "https://status.invalid" },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.Type = "observatory"; c.Observer.Sampling = 2 },
		func(c *option.AutoSelectOutboundOptions) { c.Observer.EnableConcurrency = true },
		func(c *option.AutoSelectOutboundOptions) {
			c.Strategy = random
			c.LeastLoad = &option.AutoSelectLoadOptions{}
		},
		func(c *option.AutoSelectOutboundOptions) { c.LeastLoad = &option.AutoSelectLoadOptions{Tolerance: 2} },
		func(c *option.AutoSelectOutboundOptions) {
			c.LeastLoad = &option.AutoSelectLoadOptions{Costs: []option.AutoSelectCost{{Match: "[", Regexp: true}}}
		},
	} {
		opts := autoOptions(leastLoad)
		opts.Observer = &option.AutoSelectObserverOptions{Type: "burstObservatory"}
		mutate(&opts)
		p, err := newAutoSelectPlan("group", opts)
		if err == nil {
			_, err = p.bind(autoManager(), "group")
		}
		if err == nil {
			t.Errorf("invalid case %d accepted", i)
		}
	}
}

func TestAutoSelectTransitiveDependencies(t *testing.T) {
	p, err := newAutoSelectPlan("group", autoOptions(roundRobin))
	if err != nil {
		t.Fatal(err)
	}
	tcp := []string{"tcp"}
	for _, tc := range []struct {
		kind, dep string
		valid     bool
	}{
		{C.TypeDirect, "", false}, {C.TypeSelector, "", false}, {C.TypeURLTest, "", false},
		{C.TypeFallback, "", false}, {C.TypeAutoSelect, "", false}, {C.TypeBlock, "", false},
		{C.TypeVLESS, "group", false}, {C.TypeVLESS, "a", false}, {C.TypeVLESS, "missing", false},
		{C.TypeVLESS, "b", true},
	} {
		m := autoManager()
		m.entries["a"] = autoProxy("a", C.TypeVLESS, tcp, "detour")
		m.entries["detour"] = autoProxy("detour", tc.kind, tcp, tc.dep)
		_, err := p.bind(m, "group")
		if (err == nil) != tc.valid {
			t.Errorf("dependency %+v: %v", tc, err)
		}
	}
	m := autoManager()
	for _, bad := range []adapter.Outbound{nil, autoProxy("wrong", C.TypeVLESS, tcp), autoProxy("a", C.TypeDirect, tcp), autoProxy("a", C.TypeVLESS, nil)} {
		m.entries["a"] = bad
		if _, err := p.bind(m, "group"); err == nil {
			t.Error("invalid proxy accepted")
		}
	}
	delete(m.entries, "a")
	if _, err := p.bind(m, "group"); err == nil {
		t.Fatal("missing proxy accepted")
	}
}

func TestAutoSelectProviderTagsAndControl(t *testing.T) {
	opts := autoOptions(leastLoad)
	opts.Observer = &option.AutoSelectObserverOptions{Type: "burstObservatory", Connectivity: "https://check.invalid", ConnectivityOutbound: "control"}
	opts.LeastLoad = &option.AutoSelectLoadOptions{Costs: []option.AutoSelectCost{{Match: "edge-A", Value: 2}}}
	p, err := newAutoSelectPlan("group", opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Members[0].Tag = "changed"
	m := autoManager()
	m.entries["control"] = autoProxy("control", C.TypeVLESS, []string{"tcp"}, "escape")
	m.entries["escape"] = autoProxy("escape", C.TypeDirect, []string{"tcp"})
	if _, err := p.bind(m, "group"); err == nil {
		t.Fatal("direct control detour accepted")
	}
	m.entries["control"] = autoProxy("control", C.TypeSOCKS, []string{"tcp"})
	b, err := p.bind(m, "group")
	if err != nil || !slices.Equal(p.dependencies, []string{"a", "b", "control"}) || p.costs["edge-A"] != 2 ||
		!slices.Equal(b.udp, []string{"edge-A"}) || !slices.Equal(b.tcp, []string{"edge-A", "edge-B"}) ||
		b.observer.ConnectivityOutbound != m.entries["control"] || b.byTag["edge-A"] != m.entries["a"] {
		t.Fatalf("invalid binding: %+v %v", b, err)
	}
}
