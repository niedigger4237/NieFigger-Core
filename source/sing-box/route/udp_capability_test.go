package route

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"
)

type capabilityTestOutbound struct {
	autoRouteProxy
	networks []string
}

func (o *capabilityTestOutbound) Network() []string { return o.networks }

type capabilityTestRule struct {
	adapter.Rule
	action adapter.RuleAction
}

func (r capabilityTestRule) Match(*adapter.InboundContext) bool { return true }
func (r capabilityTestRule) Action() adapter.RuleAction         { return r.action }
func (r capabilityTestRule) String() string                     { return "" }

type capabilityTestPacket struct {
	N.PacketConn
	failure  error
	closed   bool
	query    []byte
	response mDNS.Msg
}

func (p *capabilityTestPacket) HandshakeFailure(err error) error {
	p.failure = err
	return nil
}

func (p *capabilityTestPacket) Close() error {
	p.closed = true
	return nil
}

func (p *capabilityTestPacket) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if p.query == nil {
		return M.Socksaddr{}, io.EOF
	}
	_, err := buffer.Write(p.query)
	p.query = nil
	return M.ParseSocksaddr("192.0.2.53:53"), err
}

func (p *capabilityTestPacket) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	return p.response.Unpack(buffer.Bytes())
}

type capabilityTestForwarder struct {
	adapter.ConnectionManager
	selected []N.Dialer
}

func (c *capabilityTestForwarder) NewPacketConnection(_ context.Context, dialer N.Dialer, _ N.PacketConn, _ adapter.InboundContext, _ N.CloseHandlerFunc) {
	c.selected = append(c.selected, dialer)
}

type capabilityTestDNS struct {
	adapter.DNSRouter
	queries int
}

func (d *capabilityTestDNS) ExchangeAsync(_ context.Context, message *mDNS.Msg, _ adapter.DNSQueryOptions, callback func(*mDNS.Msg, error)) {
	d.queries++
	callback(new(mDNS.Msg).SetReply(message), nil)
}

func TestPacketRouteCapabilityRejectsWithoutFallback(t *testing.T) {
	var output bytes.Buffer
	factory, err := log.New(log.Options{Context: t.Context(), Options: option.LogOptions{Level: "warn", DisableColor: true}, DefaultWriter: &output})
	if err != nil {
		t.Fatal(err)
	}
	if err := factory.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = factory.Close() })
	router := NewRouter(t.Context(), factory, "router", option.RouteOptions{}, option.DNSOptions{})
	close(router.started)
	forwarder := &capabilityTestForwarder{}
	router.connection = forwarder
	proxy := &capabilityTestOutbound{autoRouteProxy: autoRouteProxy{tag: "proxy"}, networks: []string{N.NetworkTCP}}
	direct := &capabilityTestOutbound{autoRouteProxy: autoRouteProxy{tag: "direct"}, networks: []string{N.NetworkTCP, N.NetworkUDP}}
	router.defaultOutbound = direct
	router.outbound = &autoRouteManager{proxies: map[string]adapter.Outbound{"proxy": proxy, "direct": direct}}
	router.rules = []adapter.Rule{capabilityTestRule{action: &R.RuleActionRoute{Outbound: "proxy"}}}
	metadata := adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "test.invalid"}, Domain: "test.invalid"}

	reject := func() {
		t.Helper()
		packet := new(capabilityTestPacket)
		var closed error
		router.RoutePacketConnectionEx(t.Context(), packet, metadata, func(err error) { closed = err })
		var unsupported *adapter.UnsupportedOutboundNetworkError
		if !packet.closed || !R.IsRejected(packet.failure) || !errors.As(closed, &unsupported) || unsupported.Tag != "proxy" {
			t.Fatalf("expected capability rejection and closed inbound: packet=%+v err=%v", packet, closed)
		}
	}
	for range 1164 {
		reject()
	}
	if len(forwarder.selected) != 0 {
		t.Fatal("rejected packet reached a dialer")
	}
	if strings.Count(output.String(), "UDP rejected:") != 1 || strings.Contains(output.String(), "ERROR") || strings.Contains(output.String(), "test.invalid") {
		t.Fatalf("wrong diagnostics after rejected burst: %s", &output)
	}
	router.udpRejectionLimiter = rate.NewLimiter(rate.Inf, 1)
	reject()
	if strings.Count(output.String(), "UDP rejected:") != 2 || !strings.Contains(output.String(), "since last report: 1163") {
		t.Fatalf("missing suppressed count: %s", &output)
	}

	router.rules = []adapter.Rule{capabilityTestRule{action: &R.RuleActionRoute{Outbound: "missing"}}}
	router.RoutePacketConnectionEx(t.Context(), new(capabilityTestPacket), metadata, nil)
	if !strings.Contains(output.String(), "ERROR") || !strings.Contains(output.String(), "outbound not found: missing") {
		t.Fatalf("ordinary error was hidden: %s", &output)
	}

	router.rules = []adapter.Rule{capabilityTestRule{action: &R.RuleActionRoute{Outbound: "direct"}}}
	router.RoutePacketConnectionEx(t.Context(), new(capabilityTestPacket), metadata, nil)
	if len(forwarder.selected) != 1 || forwarder.selected[0] != direct {
		t.Fatal("explicit UDP route was not used")
	}
	router.rules = []adapter.Rule{capabilityTestRule{action: &R.RuleActionReject{Method: C.RuleActionRejectMethodDrop, NoDrop: true}}}
	var rejected error
	router.RoutePacketConnectionEx(t.Context(), new(capabilityTestPacket), metadata, func(err error) { rejected = err })
	if !errors.Is(rejected, R.ErrDrop) || len(forwarder.selected) != 1 || strings.Count(output.String(), "UDP rejected:") != 2 {
		t.Fatal("explicit reject was replaced by capability handling")
	}
}

func TestPacketRouteCapabilityPreservesDNS(t *testing.T) {
	for _, managed := range []bool{false, true} {
		router := NewRouter(t.Context(), log.NewNOPFactory(), "router", option.RouteOptions{}, option.DNSOptions{})
		close(router.started)
		dns := new(capabilityTestDNS)
		forwarder := &capabilityTestForwarder{}
		router.dns = dns
		router.connection = forwarder
		router.defaultOutbound = &capabilityTestOutbound{autoRouteProxy: autoRouteProxy{tag: "proxy"}, networks: []string{N.NetworkTCP}}
		metadata := adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "test.invalid"}, Domain: "test.invalid"}
		if managed {
			metadata.InboundType = C.TypeTun
			metadata.Protocol = C.ProtocolDNS
		} else {
			router.rules = []adapter.Rule{capabilityTestRule{action: &R.RuleActionHijackDNS{}}}
		}
		msg := new(mDNS.Msg).SetQuestion("test.invalid.", mDNS.TypeA)
		query, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		packet := &capabilityTestPacket{query: query}
		router.RoutePacketConnectionEx(t.Context(), packet, metadata, nil)
		if dns.queries != 1 || len(forwarder.selected) != 0 || !packet.response.Response || packet.response.Id != msg.Id {
			t.Fatalf("DNS failed or used ordinary routing (managed=%v): %+v", managed, packet)
		}
	}
}

func TestOutboundCapabilitiesFollowSelectorAndAutoSelect(t *testing.T) {
	tcp := &capabilityTestOutbound{autoRouteProxy: autoRouteProxy{tag: "tcp"}, networks: []string{N.NetworkTCP}}
	udp := &capabilityTestOutbound{autoRouteProxy: autoRouteProxy{tag: "both"}, networks: []string{N.NetworkTCP, N.NetworkUDP}}
	m := &autoRouteManager{proxies: map[string]adapter.Outbound{"tcp": tcp, "both": udp}}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), m)
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	auto, err := group.NewAutoSelect(ctx, nil, logger, "auto", option.AutoSelectOutboundOptions{
		Strategy: "roundRobin", Members: []option.AutoSelectMember{{Tag: "p1", Outbound: "tcp"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.proxies["auto"] = auto
	selector, err := group.NewSelector(ctx, nil, logger, "selector", option.SelectorOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Outbounds: []string{"tcp", "auto", "both"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range adapter.ListStartStages {
		for _, o := range []adapter.Outbound{auto, selector} {
			if err := scope.Start(o.Tag(), o.(adapter.Lifecycle), stage); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tag := range []string{"tcp", "both", "auto", "both", "tcp"} {
		if !selector.(*group.Selector).SelectOutbound(tag) {
			t.Fatalf("selector refused %s", tag)
		}
		chain, err := resolveOutbound(ctx, selector, N.NetworkUDP, false)
		var unsupported *adapter.UnsupportedOutboundNetworkError
		if tag == "both" {
			if err != nil || chain[len(chain)-1] != udp {
				t.Fatalf("UDP-capable selection failed: %v", err)
			}
		} else if !errors.As(err, &unsupported) || unsupported.Tag != tag || tag == "auto" && !errors.Is(err, group.ErrNoEligibleMember) {
			t.Fatalf("missing current capability rejection for %s: %v", tag, err)
		}
		chain, err = resolveOutbound(ctx, selector, N.NetworkTCP, false)
		if err != nil || chain[0] != selector {
			t.Fatalf("TCP selection failed after change: %v", err)
		}
	}
}
