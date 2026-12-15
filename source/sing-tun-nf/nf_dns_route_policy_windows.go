package tun

import (
	"fmt"
	"net/netip"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

// Only ranges wholly inside local control/addressing space are ignored.
// In particular a split-default /1, private subnet or public host route
// is never classified as local solely from the first address.
func nfWindowsDNSLocalControlRoute(p netip.Prefix) bool {
	if !p.IsValid() || p.Bits() == 0 {
		return false
	}
	p = p.Masked()
	for _, local := range []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("ff00::/8"),
		netip.MustParsePrefix("fe80::/10"),
	} {
		if p.Addr().BitLen() == local.Addr().BitLen() &&
			p.Bits() >= local.Bits() && local.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

type nfWindowsDNSPolicyRoute struct {
	prefix netip.Prefix
	nextHop netip.Addr
	index uint32
	luid uint64
}

func nfWindowsDNSAdmitPolicyRoute(row nfWindowsDNSPolicyRoute, path *NFWindowsDNSUnderlay) bool {
	p := row.prefix
	if !p.IsValid() || p.Addr().Is4In6() || !row.nextHop.IsValid() ||
		row.nextHop.Is4In6() || row.nextHop.Is4() != p.Addr().Is4() ||
		row.index == 0 || row.luid == 0 {
		return false
	}
	// Local control routes do not establish an alternative general
	// underlay. Link-local resolver provenance is still a separate gate.
	if nfWindowsDNSLocalControlRoute(p) {
		return true
	}
	if path == nil || row.index != path.Index || row.luid != path.LUID {
		return false
	}
	if row.nextHop.WithZone("") == path.Gateway {
		return true
	}
	if !row.nextHop.IsUnspecified() || p.Bits() == 0 {
		return false
	}
	// An on-link route on the selected interface must be wholly inside a
	// sampled on-link prefix. This also admits the adapter's host routes.
	for _, local := range path.Prefixes {
		if local.IsValid() && p.Addr().BitLen() == local.Addr().BitLen() &&
			p.Bits() >= local.Bits() && local.Contains(p.Masked().Addr()) {
			return true
		}
	}
	return false
}

// Read-only conservative admission for the current single-underlay
// experimental mode. Do not use the default-route disable flag to ignore
// more-specific routes. No route or interface is changed by this check.
func nfWindowsDNSCheckRoutePolicy(family winipcfg.AddressFamily, path *NFWindowsDNSUnderlay) error {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return err
	}
	defaultSeen := false
	for _, row := range rows {
		if row.ValidLifetime == 0 {
			continue
		}
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() || prefix.Addr().Is4() != (family == windows.AF_INET) {
			return fmt.Errorf("%w: malformed route prefix", ErrNFWindowsDNSUnderlayUnknown)
		}
		if nfWindowsDNSLocalControlRoute(prefix) {
			continue
		}
		ifrow, err := row.InterfaceLUID.Interface()
		if err != nil {
			return err
		}
		if ifrow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		iprow, err := row.InterfaceLUID.IPInterface(family)
		if err != nil {
			return err
		}
		if !iprow.Connected {
			continue
		}
		if row.InterfaceLUID != ifrow.InterfaceLUID || row.InterfaceLUID != iprow.InterfaceLUID ||
			row.InterfaceIndex != ifrow.InterfaceIndex || row.InterfaceIndex != iprow.InterfaceIndex {
			return fmt.Errorf("%w: route interface changed family=%d prefix=%s row-index=%d row-luid=%d if-index=%d if-luid=%d ip-index=%d ip-luid=%d",
				ErrNFWindowsDNSUnderlayUnknown, family, prefix, row.InterfaceIndex, row.InterfaceLUID, ifrow.InterfaceIndex, ifrow.InterfaceLUID, iprow.InterfaceIndex, iprow.InterfaceLUID)
		}
		hop := row.NextHop.Addr()
		if !nfWindowsDNSAdmitPolicyRoute(nfWindowsDNSPolicyRoute{
			prefix:prefix,nextHop:hop,index:row.InterfaceIndex,luid:uint64(row.InterfaceLUID),
		},path) {
			// Preserve the actual rejected row and selected path for native
			// diagnostics. Never relax the admission predicate on failure.
			selected := "none"
			if path != nil {
				selected = fmt.Sprintf("index=%d luid=%d gateway=%s prefixes=%v", path.Index, path.LUID, path.Gateway, path.Prefixes)
			}
			return fmt.Errorf("%w: alternate or unverified route family=%d prefix=%s next-hop=%s index=%d luid=%d metric=%d protocol=%d origin=%d interface-type=%d hardware=%t disable-default=%t selected={%s}",
				ErrNFWindowsDNSUnderlayUnknown, family, prefix, hop, row.InterfaceIndex, row.InterfaceLUID,
				row.Metric, row.Protocol, row.Origin, ifrow.Type, ifrow.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0,
				iprow.DisableDefaultRoutes, selected)
		}
		if prefix.Bits() == 0 {
			defaultSeen = true
		}
	}
	if (path != nil) != defaultSeen {
		return fmt.Errorf("%w: default route changed during policy read family=%d selected=%t observed=%t", ErrNFWindowsDNSUnderlayUnknown, family, path != nil, defaultSeen)
	}
	return nil
}
