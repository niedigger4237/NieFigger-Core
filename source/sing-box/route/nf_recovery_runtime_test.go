package route

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	outboundmanager "github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
)

type nfLocalRecoveryNode struct {
	adapter.Outbound
	tag string
	kind string
	deps []string
	record func(string)
	available bool
	fail bool
}

func (n *nfLocalRecoveryNode) Tag() string { return n.tag }
func (n *nfLocalRecoveryNode) Type() string { return n.kind }
func (n *nfLocalRecoveryNode) Dependencies() []string { return n.deps }
func (n *nfLocalRecoveryNode) InterfaceUpdated(context.Context) { n.record("legacy:"+n.tag) }
func (n *nfLocalRecoveryNode) CanRecoverNetworkLocally() bool { return n.available }
func (n *nfLocalRecoveryNode) RecoverNetwork(context.Context) error {
	n.record("native:"+n.tag)
	if n.fail { return errors.New("test recovery failure") }
	return nil
}

type nfLocalRecoveryRegistry struct { adapter.OutboundRegistry }

func (nfLocalRecoveryRegistry) CreateOutbound(_ context.Context, _ adapter.Router, _ log.ContextLogger, _, _ string, options any) (adapter.Outbound, error) {
	return options.(adapter.Outbound), nil
}

func TestNFRecoveryResetCoordinatedRuntime(t *testing.T) {
	for _, tc := range []struct{
		name string
		kind string
		available bool
		fail bool
		want []string
	}{
		{"eligible", C.TypeMASQUE, true, false, []string{"connections","legacy:base","native:outer","router"}},
		{"unpublished", C.TypeMASQUE, false, false, []string{"connections","legacy:outer","legacy:base","router"}},
		{"unsupported", "unverified", true, false, []string{"connections","legacy:outer","legacy:base","router"}},
		{"partial-failure", C.TypeMASQUE, true, true, []string{"connections","legacy:base","native:outer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			record := func(s string) { events = append(events, s) }
			ep := endpoint.NewManager(nil)
			m := outboundmanager.NewManager(nfLocalRecoveryRegistry{}, ep, "")
			for _, node := range []*nfLocalRecoveryNode{
				{tag:"outer", kind:tc.kind, deps:[]string{"base"}, record:record, available:tc.available, fail:tc.fail},
				{tag:"base", kind:C.TypeDirect, record:record},
			} {
				if err := m.Create(t.Context(), nil, nil, node.tag, node.kind, node); err != nil { t.Fatal(err) }
			}
			r := nfRecoveryResetManager(t.Context())
			r.endpoint = ep
			r.outbound = m
			r.connectionManager = &nfRecoveryPhaseConnection{record:record}
			r.router = &nfRecoveryResetRouter{reset:func(){record("router")}}
			ctx := adapter.WithAndroidNetworkRefresh(t.Context(), adapter.AndroidNetworkRefresh{PhysicalChanged:true})
			r.ResetNetwork(ctx)
			if !slices.Equal(events, tc.want) { t.Fatalf("events=%v want=%v",events,tc.want) }
		})
	}
}

type nfAsyncRecoveryEndpoint struct {
	adapter.Endpoint
	record func(string)
	fail bool
}

func (e *nfAsyncRecoveryEndpoint) Type() string { return C.TypeWireGuard }
func (e *nfAsyncRecoveryEndpoint) Tag() string { return "wg" }
func (e *nfAsyncRecoveryEndpoint) Dependencies() []string { return []string{"base"} }
func (e *nfAsyncRecoveryEndpoint) CanBeginNetworkRecovery() bool { return true }
func (e *nfAsyncRecoveryEndpoint) BeginNetworkRecovery(_ context.Context, complete func(error)) {
	e.record("native:wg")
	go func() {
		if e.fail { complete(errors.New("native failed")); return }
		complete(nil)
	}()
}
func (e *nfAsyncRecoveryEndpoint) InterfaceUpdated(context.Context) { e.record("legacy:wg") }

type nfAsyncRecoveryRegistry struct { adapter.EndpointRegistry }

func (nfAsyncRecoveryRegistry) Create(_ context.Context, _ adapter.Router, _ log.ContextLogger, _, _ string, options any) (adapter.Endpoint, error) {
	return options.(adapter.Endpoint), nil
}

func TestNFRecoveryResetCoordinatedAsyncBridge(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var events []string
		record := func(s string) { events = append(events, s) }
		ep := endpoint.NewManager(nfAsyncRecoveryRegistry{})
		if err := ep.Create(t.Context(), nil, nil, "wg", C.TypeWireGuard, &nfAsyncRecoveryEndpoint{record:record, fail:fail}); err != nil { t.Fatal(err) }
		m := outboundmanager.NewManager(nfLocalRecoveryRegistry{}, ep, "")
		for _, node := range []*nfLocalRecoveryNode{
			{tag:"consumer", kind:C.TypeVLESS, deps:[]string{"wg"}, record:record},
			{tag:"base", kind:C.TypeDirect, record:record},
		} {
			if err := m.Create(t.Context(), nil, nil, node.tag, node.kind, node); err != nil { t.Fatal(err) }
		}
		r := nfRecoveryResetManager(t.Context())
		r.endpoint = ep
		r.outbound = m
		r.connectionManager = &nfRecoveryPhaseConnection{record:record}
		r.router = &nfRecoveryResetRouter{reset:func(){record("router")}}
		ctx := adapter.WithAndroidNetworkRefresh(t.Context(), adapter.AndroidNetworkRefresh{PhysicalChanged:true})
		handled, err := r.TryCoordinatedAndroidRefresh(ctx)
		want := []string{"connections","legacy:base","native:wg","router"}
		if !fail { want = append(want, "legacy:consumer","router") }
		if !handled || (err != nil) != fail || !slices.Equal(events,want) {
			t.Fatalf("fail=%v handled=%v err=%v events=%v want=%v",fail,handled,err,events,want)
		}
	}
}

type nfRecoveryObserverNode struct {
	nfLocalRecoveryNode
	admit bool
	event context.Context
}

func (n *nfRecoveryObserverNode) CanCoordinateRecovery() bool { return n.admit }
func (n *nfRecoveryObserverNode) ObserveNetworkRecovery(ctx context.Context) {
	n.event = ctx
	n.record("observe:"+n.tag)
}

type nfRecoveryTunInbound struct {
	adapter.Inbound
	record func(string)
}

func (n *nfRecoveryTunInbound) Type() string { return C.TypeTun }
func (n *nfRecoveryTunInbound) InterfaceUpdated(context.Context) { n.record("tun") }

func TestNFRecoveryResetNativeMonitorAndObservers(t *testing.T) {
	for _, admitted := range []bool{true, false} {
		var events []string
		record := func(s string) { events = append(events, s) }
		ep := endpoint.NewManager(nfAsyncRecoveryRegistry{})
		if err := ep.Create(t.Context(), nil, nil, "wg", C.TypeWireGuard, &nfAsyncRecoveryEndpoint{record:record}); err != nil { t.Fatal(err) }
		m := outboundmanager.NewManager(nfLocalRecoveryRegistry{}, ep, "")
		group := &nfRecoveryObserverNode{nfLocalRecoveryNode:nfLocalRecoveryNode{tag:"group",kind:C.TypeAutoSelect,deps:[]string{"wg"},record:record},admit:admitted}
		for _, node := range []adapter.Outbound{
			group,
			&nfLocalRecoveryNode{tag:"base",kind:C.TypeDirect,record:record},
		} {
			if err := m.Create(t.Context(), nil, nil, node.Tag(), node.Type(), node); err != nil { t.Fatal(err) }
		}
		r := nfRecoveryResetManager(t.Context())
		r.endpoint = ep
		r.inbound = nfRecoveryPhaseInbounds{node:&nfRecoveryTunInbound{record:record}}
		r.outbound = m
		r.connectionManager = &nfRecoveryPhaseConnection{record:record}
		r.router = &nfRecoveryResetRouter{reset:func(){record("router")}}
		event, cancel := context.WithCancel(t.Context())
		r.resetRunAccess.Lock()
		r.resetNativeInterfaceLocked(event)
		r.resetRunAccess.Unlock()
		if admitted {
			want := []string{"connections","tun","legacy:base","native:wg","router","router","observe:group"}
			if !slices.Equal(events,want) || group.event == nil || group.event.Err() != nil {
				t.Errorf("coordinated events=%v want=%v",events,want)
			}
			cancel()
			if group.event == nil || group.event.Err() != context.Canceled { t.Error("observer did not follow event lifetime") }
		} else {
			if group.event != nil || !slices.Contains(events,"legacy:wg") || slices.Contains(events,"native:wg") {
				t.Errorf("ineligible group did not retain legacy: %v",events)
			}
			cancel()
		}
	}
}
