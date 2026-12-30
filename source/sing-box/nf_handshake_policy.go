package box

import (
	"errors"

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
