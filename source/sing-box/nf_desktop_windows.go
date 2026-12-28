package box

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/nfdnsscope"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/service"
)

var badDesktop = errors.New("unsupported experimental desktop DNS cache policy")

func desktopID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 16 && s != "00000000000000000000000000000000"
}

// DNS dialling stays independent of the static proxy. No external resources,
// user-specified cache files, proxy credentials, WG endpoints or TUN. Keep the
// existing physical and policy gate, including the unknown-network veto.
func desktopScope(ctx context.Context, o option.Options) (context.Context, error) {
	d := o.DNS
	c := d.NFDesktopCache
	if !d.NFWindowsPersistentDNS || d.NFRootPersistentDNS || d.DisableCache || d.DisableExpire ||
		d.Optimistic != nil || d.ClientSubnet != nil || len(d.Rules) != 0 || len(d.Servers) != 1 || d.Final != "resolver" ||
		(c.Entries != 64 && c.Entries != 256 && c.Entries != 512) || c.TTL < 30 || c.TTL > 3600 ||
		!desktopID(c.Profile) || !desktopID(c.Revision) || len(o.Inbounds) != 1 || len(o.Outbounds) != 2 ||
		o.Route == nil || o.Route.Final != "selected" || len(o.Route.RuleSet) != 0 || len(o.Endpoints) != 0 ||
		len(o.Services) != 0 || len(o.HTTPClients) != 0 || o.Certificate != nil || len(o.CertificateProviders) != 0 ||
		len(o.Providers) != 0 || len(o.NetworkNamespaces) != 0 || o.NTP != nil {
		return ctx, badDesktop
	}
	if exp := o.Experimental; exp != nil {
		if exp.CacheFile != nil || exp.V2RayAPI != nil || exp.UnifiedDelay != nil || exp.Debug != nil {
			return ctx, badDesktop
		}
		if api := exp.ClashAPI; api != nil {
			if api.ExternalController != "127.0.0.1:0" || len(api.Secret) != 64 || api.ExternalUI != "" || api.ExternalUIDownloadURL != "" ||
				len(api.NFChainRoutes) > 0 || len(api.NFChainMappings) > 0 || api.AccessControlAllowPrivateNetwork {
				return ctx, badDesktop
			}
			// This short-lived management token does not participate in resolution.
			copyExp, copyAPI := *exp, *api
			copyAPI.Secret = ""
			copyExp.ClashAPI = &copyAPI
			o.Experimental = &copyExp
		}
	}
	raw, err := o.MarshalJSONContext(ctx)
	if err != nil {
		return ctx, err
	}
	var shape struct {
		DNS                 struct{ Servers []map[string]json.RawMessage }
		Inbounds, Outbounds []map[string]json.RawMessage
		Route               map[string]json.RawMessage
	}
	if json.Unmarshal(raw, &shape) != nil || len(shape.DNS.Servers) != 1 || len(shape.Inbounds) != 1 || len(shape.Outbounds) != 2 ||
		!nfWindowsDNSOnlyKeys(shape.Route, "final", "default_domain_resolver", "rules") ||
		!nfWindowsDNSOnlyKeys(shape.Inbounds[0], "type", "tag", "listen", "listen_port") ||
		!nfWindowsDNSOnlyKeys(shape.Outbounds[0], "type", "tag", "server", "server_port", "version") ||
		!nfWindowsDNSOnlyKeys(shape.Outbounds[1], "type", "tag") ||
		!nfWindowsDNSOnlyKeys(shape.DNS.Servers[0], "type", "tag", "server", "server_port", "detour") {
		return ctx, badDesktop
	}
	var typed struct {
		Inbounds []struct {
			Type, Tag, Listen string
			Port              int `json:"listen_port"`
		}
		Outbounds []struct{ Type, Tag, Server string }
		Route     struct{ Rules []map[string]json.RawMessage }
	}
	if json.Unmarshal(raw, &typed) != nil || len(typed.Route.Rules) != 1 ||
		!nfWindowsDNSOnlyKeys(typed.Route.Rules[0], "action", "server", "strategy") ||
		string(typed.Route.Rules[0]["action"]) != `"resolve"` ||
		string(typed.Route.Rules[0]["server"]) != `"resolver"` {
		return ctx, badDesktop
	}
	in, out, direct := typed.Inbounds[0], typed.Outbounds[0], typed.Outbounds[1]
	ip, ipErr := netip.ParseAddr(out.Server)
	server := d.Servers[0]
	r, ok := server.Options.(*option.RemoteDNSServerOptions)
	if in.Type != "http" || in.Tag != "desktop" || in.Listen != "127.0.0.1" || in.Port != 18761 ||
		out.Tag != "selected" || (out.Type != "http" && out.Type != "socks") || ipErr != nil || ip.Zone() != "" ||
		direct.Type != "direct" || direct.Tag != "direct" || !ok || (server.Type != "udp" && server.Type != "tcp") ||
		server.Tag != "resolver" || r.Detour != "direct" || (r.Server != "127.0.0.1" && r.Server != "::1") ||
		r.ServerPort == 0 || r.ServerPort == 18761 {
		return ctx, badDesktop
	}
	sum := sha256.Sum256(append([]byte("nf-desktop-windows-v1\x00"), raw...))
	rules := nfdnsscope.NewRuleScope(hex.EncodeToString(sum[:]), nil)
	state := new(route.WindowsDNSContext)
	ctx = service.ContextWith[*route.WindowsDNSContext](ctx, state)
	ctx = service.ContextWith[*nfdnsscope.RuleScope](ctx, rules)
	return service.ContextWith[adapter.PersistentDNSNetworkContext](ctx, func() (uint64, string) {
		return nfdnsscope.WindowsContext(rules, state.Snapshot)
	}), nil
}
