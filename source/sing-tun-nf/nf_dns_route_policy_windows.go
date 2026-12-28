package tun

import (
	"fmt"
	"net/netip"
	"strings"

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

// An auxiliary adapter is admitted only for Windows-generated on-link
// private IPv4 subnet, its own host address and directed broadcast.
// No general RFC1918 exemption: compare an actual unicast assignment.
func nfWindowsDNSAuxiliaryRoute(row nfWindowsDNSPolicyRoute, assigned []netip.Prefix, localProtocol bool, hasGateway, hasDNS bool) bool {
	if !localProtocol || hasGateway || hasDNS || row.index == 0 || row.luid == 0 ||
		!row.prefix.IsValid() || !row.prefix.Addr().Is4() ||
		row.prefix != row.prefix.Masked() || row.nextHop != netip.IPv4Unspecified() {
		return false
	}
	for _, address := range assigned {
		if !address.IsValid() || !address.Addr().Is4() || !address.Addr().IsPrivate() ||
			address.Bits() < 8 || address.Bits() > 30 {
			continue
		}
		subnet := address.Masked()
		contained := false
		for _, private := range []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
		} {
			if subnet.Bits() >= private.Bits() && private.Contains(subnet.Addr()) {
				contained = true
				break
			}
		}
		if !contained {
			continue
		}
		network := subnet.Addr().As4()
		mask := uint32(0xffffffff) >> uint(subnet.Bits())
		broadcast := netip.AddrFrom4([4]byte{
			network[0] | byte(mask>>24), network[1] | byte(mask>>16),
			network[2] | byte(mask>>8), network[3] | byte(mask),
		})
		if address.Addr() == subnet.Addr() || address.Addr() == broadcast {
			continue
		}
		if row.prefix == subnet || row.prefix == netip.PrefixFrom(address.Addr(), 32) ||
			row.prefix == netip.PrefixFrom(broadcast, 32) {
			return true
		}
	}
	return false
}

// Windows can return legacy site-local defaults with a site zone rather
// than the adapter index. Compare address bytes only for this exact set,
// never for a resolver we use or for gateway and unicast identity.
func nfWindowsDNSAuxiliaryDefaults(first *windows.IpAdapterDnsServerAdapter) bool {
	if first == nil {
		return true
	}
	remaining := map[netip.Addr]bool{
		netip.MustParseAddr("fec0:0:0:ffff::1"): true,
		netip.MustParseAddr("fec0:0:0:ffff::2"): true,
		netip.MustParseAddr("fec0:0:0:ffff::3"): true,
	}
	for d := first; d != nil; d = d.Next {
		if d.Address.Sockaddr == nil || d.Address.SockaddrLength <= 0 {
			return false
		}
		ip, ok := netip.AddrFromSlice(d.Address.IP())
		if !ok || !remaining[ip] {
			return false
		}
		delete(remaining, ip)
	}
	return len(remaining) == 0
}

// Native metadata must independently corroborate the auxiliary route.
// Do not trust adapter names, private destinations alone, or a route
// claimed to be local without a matching address on the same adapter.
func nfWindowsDNSReadAuxiliaryRoute(row nfWindowsDNSPolicyRoute, protocol winipcfg.RouteProtocol, origin winipcfg.RouteOrigin,
	ifrow *winipcfg.MibIfRow2, adapters []*winipcfg.IPAdapterAddresses, compartment uint32) (string, bool, string) {
	var reasons []string
	check := func(ok bool, reason string) {
		if !ok {
			reasons = append(reasons, reason)
		}
	}
	check(protocol == winipcfg.RouteProtocolLocal, "route-protocol-not-local")
	check(origin == winipcfg.RouteOriginManual, "route-origin-not-manual")
	check(row.prefix.Addr().Is4(), "route-not-ipv4")
	if ifrow == nil {
		return "", false, "interface-row-missing"
	}
	check(ifrow.Type == winipcfg.IfTypeEthernetCSMACD, "interface-not-ethernet")
	check(ifrow.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface == 0, "hardware-interface")
	check(ifrow.InterfaceGUID != (windows.GUID{}), "interface-guid-missing")
	check(uint64(ifrow.InterfaceLUID) == row.luid, "interface-luid-mismatch")
	check(ifrow.InterfaceIndex == row.index, "interface-index-mismatch")
	var adapter *winipcfg.IPAdapterAddresses
	for _, a := range adapters {
		if uint64(a.LUID) == row.luid {
			if adapter != nil {
				return "", false, strings.Join(append(reasons, "duplicate-adapter-luid"), ",")
			}
			adapter = a
		}
	}
	if adapter == nil {
		return "", false, strings.Join(append(reasons, "adapter-missing"), ",")
	}
	check(adapter.IfIndex == row.index, "adapter-index-mismatch")
	check(adapter.CompartmentID == compartment, "adapter-compartment-mismatch")
	check(adapter.OperStatus == winipcfg.IfOperStatusUp, "adapter-not-up")
	check(adapter.IfType == ifrow.Type, "adapter-type-mismatch")
	check(adapter.NetworkGUID == ifrow.NetworkGUID, "network-guid-mismatch")
	check(adapter.FirstGatewayAddress == nil, "adapter-gateway-present")
	check(nfWindowsDNSAuxiliaryDefaults(adapter.FirstDNSServerAddress), "adapter-dns-not-empty-or-default")
	var assigned []netip.Prefix
	for u := adapter.FirstUnicastAddress; u != nil; u = u.Next {
		if u.DadState != windows.IpDadStatePreferred && u.DadState != windows.IpDadStateDeprecated {
			continue
		}
		ip, ok := nfWindowsDNSAddressForAdapter(u.Address, adapter.IPv6IfIndex)
		if !ok {
			check(false, "unicast-address-invalid")
			break
		}
		if !ip.Is4() {
			continue
		}
		p := netip.PrefixFrom(ip, int(u.OnLinkPrefixLength))
		if !p.IsValid() {
			check(false, "unicast-prefix-invalid")
			break
		}
		assigned = append(assigned, p)
	}
	check(row.index != 0 && row.luid != 0, "route-identity-zero")
	check(row.prefix.IsValid() && row.prefix == row.prefix.Masked(), "route-prefix-invalid-or-noncanonical")
	check(row.nextHop == netip.IPv4Unspecified(), "route-not-on-link")
	check(len(assigned) != 0, "no-eligible-ipv4-unicast")
	check(nfWindowsDNSAuxiliaryRoute(row, assigned, true, false, false), "assigned-private-subnet-or-host-not-matched")
	if len(reasons) != 0 {
		return "", false, strings.Join(reasons, ",")
	}
	// Only stable GUIDs and canonical destinations enter the scope;
	// interface indices and LUID are transient cross-checks.
	return fmt.Sprintf("%s|%s|%s", ifrow.InterfaceGUID.String(), adapter.NetworkGUID.String(), row.prefix), true, ""
}

// Read-only conservative admission for the current single-underlay
// experimental mode. Do not use the default-route disable flag to ignore
// more-specific routes. No route or interface is changed by this check.
func nfWindowsDNSCheckRoutePolicy(family winipcfg.AddressFamily, path *NFWindowsDNSUnderlay, adapters []*winipcfg.IPAdapterAddresses, compartment uint32, auxiliary *[]string, physical *NFWindowsDNSUnderlay) error {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return err
	}
	var site nfDNSULASet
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
		candidate := nfWindowsDNSPolicyRoute{
			prefix:prefix,nextHop:hop,index:row.InterfaceIndex,luid:uint64(row.InterfaceLUID),
		}
		if !nfWindowsDNSAdmitPolicyRoute(candidate,path) {
			if family == windows.AF_INET6 && path == nil && physical != nil &&
				ifrow.InterfaceGUID == physical.AdapterGUID && ifrow.NetworkGUID == physical.NetworkGUID &&
				site.collect(candidate, row.Protocol, row.Origin, physical) {
				continue
			}
			identity, ok, reason := nfWindowsDNSReadAuxiliaryRoute(candidate, row.Protocol, row.Origin, ifrow, adapters, compartment)
			if ok {
				*auxiliary = append(*auxiliary, identity)
				continue
			}
			// Preserve the actual rejected row and selected path for native
			// diagnostics. Never relax the admission predicate on failure.
			selected := "none"
			if path != nil {
				selected = fmt.Sprintf("index=%d luid=%d gateway=%s prefixes=%v", path.Index, path.LUID, path.Gateway, path.Prefixes)
			}
			return fmt.Errorf("%w: alternate or unverified route family=%d prefix=%s next-hop=%s index=%d luid=%d metric=%d protocol=%d origin=%d interface-type=%d hardware=%t disable-default=%t auxiliary-reasons=%s selected={%s}",
				ErrNFWindowsDNSUnderlayUnknown, family, prefix, hop, row.InterfaceIndex, row.InterfaceLUID,
				row.Metric, row.Protocol, row.Origin, ifrow.Type, ifrow.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0,
				iprow.DisableDefaultRoutes, reason, selected)
		}
		if prefix.Bits() == 0 {
			defaultSeen = true
		}
	}
	if site.site.IsValid() || site.link.IsValid() || len(site.hosts) > 0 {
		identity, ok := site.bind(physical, adapters, compartment)
		if !ok {
			return fmt.Errorf("%w: incomplete IPv6 site", ErrNFWindowsDNSUnderlayUnknown)
		}
		*auxiliary = append(*auxiliary, identity)
	}
	if (path != nil) != defaultSeen {
		return fmt.Errorf("%w: default route changed during policy read family=%d selected=%t observed=%t", ErrNFWindowsDNSUnderlayUnknown, family, path != nil, defaultSeen)
	}
	return nil
}
