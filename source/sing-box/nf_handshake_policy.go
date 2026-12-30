package box

import (
	"context"
	"errors"
	"github.com/sagernet/sing-box/common/hdvpn"
	"net/netip"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// HD2 is deliberately a single-exit profile. Fail before starting any
// service, including registration, if a route could silently bypass it.
func validateHandshakePolicy(o option.Options) error {
	for _, ep := range o.Endpoints {
		w, ok := ep.Options.(*option.WireGuardEndpointOptions)
		if !ok || w == nil || w.NFHandshakeDetour == nil {
			continue
		}
		h := w.NFHandshakeDetour
		if ep.Tag == "" || o.Route == nil || o.Route.Final != ep.Tag {
			return errors.New("nf_handshake_detour requires explicit route.final pointing to the WireGuard endpoint")
		}
		for _, rule := range o.Route.Rules {
			a := rule.DefaultOptions.Action
			if rule.Type == C.RuleTypeLogical || (a != C.RuleActionTypeReject && a != C.RuleActionTypeHijackDNS) {
				return errors.New("nf_handshake_detour: only reject and hijack-dns route rules supported")
			}
		}
		if o.DNS == nil || len(o.DNS.Servers) != 1 || len(o.DNS.Rules) != 0 {
			return errors.New("nf_handshake_detour: one in-tunnel DNS server required, no alternate rules")
		}
		s := o.DNS.Servers[0]
		dns, ok := s.Options.(*option.RemoteDNSServerOptions)
		if s.Type != C.DNSTypeUDP || !ok || dns == nil || dns.Detour != ep.Tag || dns.Server != h.ProbeDNS.String() || (dns.ServerPort != 0 && dns.ServerPort != 53) || (o.DNS.Final != "" && o.DNS.Final != s.Tag) {
			return errors.New("nf_handshake_detour: DNS must use probe_dns:53 via this WireGuard endpoint")
		}
		var helper *option.MASQUEOutboundOptions
		for _, out := range o.Outbounds {
			if out.Type == C.TypeMASQUE && out.Tag == h.Helper && h.Helper != "" {
				helper, _ = out.Options.(*option.MASQUEOutboundOptions)
			}
		}
		if helper == nil || !helper.NFHandshakeCompatible() {
			return errors.New("nf_handshake_detour: expected a direct static MASQUE helper with IPv4 and fixed H2 or H3")
		}
	}
	return nil
}

// Android uses a separate capability present only in an embedded HD3 build.
// It is unavailable in the ROOT CLI and cannot be selected by a JSON flag.
func androidHandshakeContext(ctx context.Context, o option.Options, platform any) (context.Context, error) {
	for _, ep := range o.Endpoints {
		w, ok := ep.Options.(*option.WireGuardEndpointOptions)
		if !ok || w == nil || w.NFHandshakeDetour == nil {
			continue
		}
		p, ok := platform.(hdvpn.Platform)
		if !hdvpn.Enabled || !ok || len(w.Peers) != 1 || len(o.Endpoints) != 1 || len(o.Outbounds) != 1 {
			return ctx, errors.New("HD3: one embedded VPN endpoint and one static MASQUE helper required")
		}
		helper, ok := o.Outbounds[0].Options.(*option.MASQUEOutboundOptions)
		if !ok || helper == nil || !helper.NFHandshakeCompatible() {
			return ctx, errors.New("HD3: invalid helper")
		}
		for _, d := range []option.DialerOptions{w.DialerOptions, helper.DialerOptions} {
			if d.BindInterface != "" || d.RoutingMark != 0 || d.NetNs != "" || d.ProtectPath != "" || d.Inet4BindAddress != nil || d.Inet6BindAddress != nil {
				return ctx, errors.New("HD3: incompatible socket binding overrides")
			}
		}
		peer, e1 := netip.ParseAddr(w.Peers[0].Address)
		outer, e2 := netip.ParseAddr(helper.Address)
		if e1 != nil || e2 != nil || !peer.Is4() || !outer.Is4() || !peer.IsGlobalUnicast() || !outer.IsGlobalUnicast() || helper.Port == 0 || w.Peers[0].Port == 0 {
			return ctx, errors.New("HD3: numeric IPv4 peer and helper with port required")
		}
		return hdvpn.With(ctx, p, w.NFHandshakeDetour.Helper, netip.AddrPortFrom(outer, helper.Port), netip.AddrPortFrom(peer, w.Peers[0].Port), helper.UseHTTP2), nil
	}
	return ctx, nil
}
