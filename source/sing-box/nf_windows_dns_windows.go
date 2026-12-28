package box

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/nfdnsscope"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/service"
)

// Initial experimental activation admits one literal loopback wire DNS
// server and one direct detour, no TUN or external routing dependencies.
func nfConfigureWindowsDNS(ctx context.Context, options option.Options) (context.Context, error) {
	if options.DNS != nil && options.DNS.NFDesktopCache != nil {
		return desktopScope(ctx, options)
	}
	if options.DNS == nil || len(options.DNS.Servers) != 1 || len(options.DNS.Rules) != 0 ||
		len(options.Inbounds) != 0 || len(options.Outbounds) != 1 ||
		options.NTP != nil || options.Experimental == nil ||
		options.Experimental.V2RayAPI != nil || options.Experimental.Debug != nil {
		return ctx, fmt.Errorf("experimental Windows persistent DNS requires a single direct loopback resolver and no inbounds, DNS rules, NTP or APIs")
	}
	// Serialize the actual parsed options, not stale caller-supplied RawMessage.
	effective, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return ctx, fmt.Errorf("serialize Windows DNS scope: %w", err)
	}
	options.RawMessage = effective
	rules := nfdnsscope.WindowsConfigRuleScope(options)
	if rules == nil {
		return ctx, fmt.Errorf("unsupported Windows persistent DNS configuration")
	}
	var shape struct {
		DNS struct {
			Servers []map[string]json.RawMessage
		}
		Outbounds []map[string]json.RawMessage
		Route map[string]json.RawMessage
	}
	if err := json.Unmarshal(effective, &shape); err != nil {
		return ctx, err
	}
	if len(shape.DNS.Servers) != 1 || len(shape.Outbounds) != 1 ||
		!nfWindowsDNSOnlyKeys(shape.DNS.Servers[0], "type", "tag", "server", "server_port", "detour") ||
		!nfWindowsDNSOnlyKeys(shape.Outbounds[0], "type", "tag", "inet4_bind_address", "inet6_bind_address") ||
		!nfWindowsDNSOnlyKeys(shape.Route, "final") {
		return ctx, fmt.Errorf("unsupported Windows persistent DNS dialer or route options")
	}
	server := options.DNS.Servers[0]
	outbound := options.Outbounds[0]
	remote, ok := server.Options.(*option.RemoteDNSServerOptions)
	if !ok || (server.Type != "udp" && server.Type != "tcp") ||
		(remote.Server != "127.0.0.1" && remote.Server != "::1") ||
		remote.ServerPort == 0 || outbound.Type != "direct" ||
		outbound.Tag == "" || remote.Detour != outbound.Tag ||
		server.Tag == "" || options.DNS.Final != server.Tag ||
		(options.Route != nil && options.Route.Final != "" && options.Route.Final != outbound.Tag) {
		return ctx, fmt.Errorf("Windows persistent DNS requires an explicit literal loopback UDP/TCP server and direct detour")
	}
	// The network manager starts and stops the observer with its native
	// monitor. DNS receives unknown scope until the observer has stabilized.
	state := new(route.WindowsDNSContext)
	ctx = service.ContextWith[*route.WindowsDNSContext](ctx, state)
	ctx = service.ContextWith[*nfdnsscope.RuleScope](ctx, rules)
	ctx = service.ContextWith[adapter.PersistentDNSNetworkContext](ctx, func() (uint64, string) {
		return nfdnsscope.WindowsContext(rules, state.Snapshot)
	})
	return ctx, nil
}

func nfWindowsDNSOnlyKeys(fields map[string]json.RawMessage, allowed ...string) bool {
	for key := range fields {
		found := false
		for _, name := range allowed {
			if key == name {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
