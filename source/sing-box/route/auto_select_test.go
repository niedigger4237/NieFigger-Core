package route

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/service"
)

type autoRouteProxy struct {
	adapter.Outbound
	tag string
}

func (p *autoRouteProxy) Tag() string          { return p.tag }
func (*autoRouteProxy) Type() string           { return C.TypeVLESS }
func (*autoRouteProxy) Network() []string      { return []string{"tcp", "udp"} }
func (*autoRouteProxy) Dependencies() []string { return nil }

type autoRouteManager struct {
	adapter.OutboundManager
	proxies map[string]adapter.Outbound
}

func (m *autoRouteManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, ok := m.proxies[tag]
	return out, ok
}

func TestAutoSelectResolveNestedOnce(t *testing.T) {
	m := &autoRouteManager{proxies: map[string]adapter.Outbound{
		"a": &autoRouteProxy{tag: "a"}, "b": &autoRouteProxy{tag: "b"},
	}}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), m)
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	auto, err := group.NewAutoSelect(ctx, nil, logger, "dynamic", option.AutoSelectOutboundOptions{
		Strategy: "roundRobin", Members: []option.AutoSelectMember{{Tag: "p1", Outbound: "a"}, {Tag: "p2", Outbound: "b"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.proxies["dynamic"] = auto
	selector, err := group.NewSelector(ctx, nil, logger, "proxy", option.SelectorOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []string{"dynamic", "b"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range adapter.ListStartStages {
		for _, out := range []adapter.Outbound{auto, selector} {
			if err := scope.Start(out.Tag(), out.(adapter.Lifecycle), stage); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, network := range []string{"tcp", "udp"} {
		for _, want := range []string{"a", "b", "a"} {
			preview, err := resolveOutbound(ctx, selector, network, true)
			if err != nil || len(preview) != 2 || preview[1] != auto || group.RealTag(selector, network) != "dynamic" {
				t.Fatalf("pre-match %v %v", preview, err)
			}
			chain, err := resolveOutbound(ctx, selector, network, false)
			if err != nil || len(chain) != 3 || chain[0] != selector || chain[1] != auto || chain[2].Tag() != want {
				t.Fatalf("expected %s, chain %v, error %v", want, chain, err)
			}
		}
	}
	auto.(*group.AutoSelect).Close()
	if _, err := resolveOutbound(ctx, selector, "tcp", false); !errors.Is(err, group.ErrNoEligibleMember) {
		t.Fatalf("failed group leaked: %v", err)
	}
}

type resetOrderGroup struct {
	adapter.PerConnectionGroup
	order *[]string
}

func (g resetOrderGroup) InterfaceUpdated(context.Context) { *g.order = append(*g.order, "auto") }

type resetOrderMember struct {
	adapter.Outbound
	order *[]string
}

func (m resetOrderMember) InterfaceUpdated(context.Context) { *m.order = append(*m.order, "member") }

type resetOrderOutbounds struct {
	adapter.OutboundManager
	order *[]string
}

func (m resetOrderOutbounds) Outbounds() []adapter.Outbound {
	return []adapter.Outbound{resetOrderGroup{order: m.order}, resetOrderMember{order: m.order}}
}

type resetOrderRouter struct {
	adapter.Router
	order *[]string
}

func (r resetOrderRouter) ResetNetwork() { *r.order = append(*r.order, "router") }

func TestAutoSelectNetworkResetOrder(t *testing.T) {
	var order []string
	manager := &NetworkManager{endpoint: niefiggerEndpointManager{}, inbound: niefiggerInboundManager{},
		outbound: resetOrderOutbounds{order: &order}, router: resetOrderRouter{order: &order}}
	manager.ResetNetwork(t.Context())
	if !slices.Equal(order, []string{"member", "router", "auto"}) {
		t.Fatal(order)
	}
}
