package route

import (
	"context"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type nfRecoveryPhaseConnection struct {
	adapter.ConnectionManager
	record func(string)
}

func (c *nfRecoveryPhaseConnection) CloseAll() { c.record("connections") }

type nfRecoveryPhaseEndpoint struct {
	adapter.Endpoint
	record func(string)
}

func (e *nfRecoveryPhaseEndpoint) InterfaceUpdated(context.Context) { e.record("endpoint") }

type nfRecoveryPhaseEndpoints struct {
	adapter.EndpointManager
	node adapter.Endpoint
}

func (m nfRecoveryPhaseEndpoints) Endpoints() []adapter.Endpoint { return []adapter.Endpoint{m.node} }

type nfRecoveryPhaseInbound struct {
	adapter.Inbound
	record func(string)
}

func (e *nfRecoveryPhaseInbound) InterfaceUpdated(context.Context) { e.record("inbound") }

type nfRecoveryPhaseInbounds struct {
	adapter.InboundManager
	node adapter.Inbound
}

func (m nfRecoveryPhaseInbounds) Inbounds() []adapter.Inbound { return []adapter.Inbound{m.node} }

type nfRecoveryPhaseOutbound struct {
	adapter.Outbound
	record func(string)
}

func (e *nfRecoveryPhaseOutbound) InterfaceUpdated(context.Context) { e.record("outbound") }

type nfRecoveryPhaseOutbounds struct {
	adapter.OutboundManager
	node adapter.Outbound
}

func (m nfRecoveryPhaseOutbounds) Outbounds() []adapter.Outbound { return []adapter.Outbound{m.node} }

func TestNFRecoveryResetRefreshPhases(t *testing.T) {
	physical := []string{"connections", "endpoint", "inbound", "outbound", "router"}
	for _, tc := range []struct {
		name string
		refresh *adapter.AndroidNetworkRefresh
		want []string
	}{
		{"unclassified", nil, physical},
		{"physical", &adapter.AndroidNetworkRefresh{PhysicalChanged: true}, physical},
		{"dns-only", &adapter.AndroidNetworkRefresh{PhysicalChanged: false}, []string{"router"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			record := func(event string) { events = append(events, event) }
			manager := nfRecoveryResetManager(t.Context())
			manager.connectionManager = &nfRecoveryPhaseConnection{record: record}
			manager.endpoint = nfRecoveryPhaseEndpoints{node: &nfRecoveryPhaseEndpoint{record: record}}
			manager.inbound = nfRecoveryPhaseInbounds{node: &nfRecoveryPhaseInbound{record: record}}
			manager.outbound = nfRecoveryPhaseOutbounds{node: &nfRecoveryPhaseOutbound{record: record}}
			manager.router = &nfRecoveryResetRouter{reset: func() { record("router") }}
			ctx := t.Context()
			if tc.refresh != nil {
				ctx = adapter.WithAndroidNetworkRefresh(ctx, *tc.refresh)
			}
			manager.ResetNetwork(ctx)
			if !slices.Equal(events, tc.want) {
				t.Fatalf("events=%v, want %v", events, tc.want)
			}
		})
	}
}

func TestNFRecoveryResetDNSOnlyCanceled(t *testing.T) {
	manager := nfRecoveryResetManager(t.Context())
	manager.router = &nfRecoveryResetRouter{reset: func() { t.Error("canceled DNS refresh ran") }}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	manager.ResetNetwork(adapter.WithAndroidNetworkRefresh(ctx, adapter.AndroidNetworkRefresh{}))
	manager.StopRecovery()
	manager.ResetNetwork(adapter.WithAndroidNetworkRefresh(context.Background(), adapter.AndroidNetworkRefresh{}))
}
