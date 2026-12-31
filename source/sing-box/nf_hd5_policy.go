package box

import (
	"errors"
	"net/netip"
	"reflect"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// HD5 is a closed two-node graph. No group, nested detour, alternate DNS
// or implicit helper. Validate before constructors can access registration.
func validateMasqueHandshake(o option.Options) error {
	for _, out := range o.Outbounds {
		m, ok := out.Options.(*option.MASQUEOutboundOptions)
		if !ok || m == nil || m.NFMasqueHandshake == nil {
			continue
		}
		hd := m.NFMasqueHandshake
		if out.Type != C.TypeMASQUE || out.Tag == "" || hd.Helper == "" || hd.Helper == out.Tag ||
			len(o.Outbounds)+len(o.Endpoints) != 2 || o.Route == nil || o.Route.Final != out.Tag {
			return errors.New("HD5 requires one distinct helper and explicit H3 exit")
		}
		if !m.NFManagedClient || m.Detour != "" || m.System || m.UseHTTP2 || m.AutoHTTP2 || m.UseL4Proxy || m.UseIPv6 ||
			m.Credentials == nil || m.Credentials.IPv4 == "" || m.TLS != nil && m.TLS.Insecure ||
			m.Port == 0 || hd.H2Port == 0 || m.UDPInitialPacketSize != 0 || !hd5IP(m.Address) || !hd5IP(hd.H2Address) || !hd5Dialer(m.DialerOptions) {
			return errors.New("HD5 requires pinned static H3, numeric IPv4 and automatic MTU")
		}
		for _, rule := range o.Route.Rules {
			a := rule.DefaultOptions.Action
			if rule.Type == C.RuleTypeLogical || (a != C.RuleActionTypeReject && a != C.RuleActionTypeHijackDNS) {
				return errors.New("HD5 alternate route")
			}
		}
		if o.DNS == nil || len(o.DNS.Servers) != 1 || len(o.DNS.Rules) != 0 {
			return errors.New("HD5 requires one DNS server")
		}
		server := o.DNS.Servers[0]
		dns, ok := server.Options.(*option.RemoteDNSServerOptions)
		if !ok || dns == nil || server.Type != C.DNSTypeUDP || dns.Detour != out.Tag || dns.Server != "1.1.1.1" || (dns.ServerPort != 0 && dns.ServerPort != 53) || (o.DNS.Final != "" && o.DNS.Final != server.Tag) {
			return errors.New("HD5 DNS must use the MASQUE exit")
		}
		allowed := false
		for _, node := range o.Outbounds {
			if node.Tag != hd.Helper || node.Type != C.TypeMASQUE {
				continue
			}
			v, ok := node.Options.(*option.MASQUEOutboundOptions)
			allowed = ok && v != nil && v.NFHandshakeCompatible() && hd5Dialer(v.DialerOptions) && hd5IP(v.Address) && v.Port != 0
		}
		for _, ep := range o.Endpoints {
			if ep.Tag != hd.Helper || ep.Type != C.TypeWireGuard {
				continue
			}
			w, ok := ep.Options.(*option.WireGuardEndpointOptions)
			if !ok || w == nil || w.NFHandshakeDetour != nil || w.System || w.ListenPort != 0 || !hd5Dialer(w.DialerOptions) || len(w.Peers) != 1 || w.NFAWGAdaptiveRecovery || w.Transport != "" && w.Transport != "udp" {
				continue
			}
			p := w.Peers[0]
			if !hd5IP(p.Address) || p.Port == 0 {
				continue
			}
			v4 := false
			for _, a := range w.Address {
				v4 = v4 || a.Addr().Is4()
			}
			for _, a := range p.AllowedIPs {
				allowed = allowed || v4 && a.Contains(netip.MustParseAddr(hd.H2Address))
			}
		}
		if !allowed {
			return errors.New("HD5 unknown, nested or incompatible TCP helper")
		}
	}
	return nil
}
func hd5IP(value string) bool {
	a, err := netip.ParseAddr(value)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate()
}
func hd5Dialer(d option.DialerOptions) bool {
	return reflect.DeepEqual(d, option.DialerOptions{})
}
