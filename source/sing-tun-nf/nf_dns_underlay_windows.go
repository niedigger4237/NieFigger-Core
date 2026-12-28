package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"syscall"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

// NFWindowsDNSUnderlay is a read-only candidate, not a routing policy.
// Interface indices are transient lookup keys, not persistent identities.
type NFWindowsDNSUnderlay struct {
	AdapterGUID     windows.GUID
	NetworkGUID     windows.GUID
	Index           uint32
	LUID            uint64 // transient native cross-check, never a persistent key
	SiteGateway     netip.Addr // link-local RA next hop, validated by DNS observer
	Gateway         netip.Addr
	Prefixes        []netip.Prefix
	DNSServers      []netip.Addr
	AuxiliaryRoutes []string // canonical admitted local auxiliary routes
}

var ErrNFWindowsDNSUnderlayUnknown = errors.New("Windows DNS underlay unavailable")

type nfWindowsRouteCandidate struct {
	index   uint32
	luid    winipcfg.LUID
	gateway netip.Addr
	metric  uint64
}

func nfWindowsChooseDNSRoute(candidates []nfWindowsRouteCandidate) (*nfWindowsRouteCandidate, error) {
	var best *nfWindowsRouteCandidate
	ambiguous := false
	for _, c := range candidates {
		if best == nil || c.metric < best.metric {
			chosen := c
			best = &chosen
			ambiguous = false
		} else if c.metric == best.metric && c != *best {
			ambiguous = true
		}
	}
	if ambiguous {
		return nil, fmt.Errorf("%w: equal-cost default routes", ErrNFWindowsDNSUnderlayUnknown)
	}
	return best, nil
}

// Reuse sing-tun's IP Helper wrappers and upstream interface criteria.
// Unlike the existing default monitor, enumerate IPv4 AND IPv6. Do not
// silently choose a physical path when a foreign virtual default exists.
func nfWindowsDNSRoute(family winipcfg.AddressFamily, owned []string) (*nfWindowsRouteCandidate, error) {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil, err
	}
	var candidates []nfWindowsRouteCandidate
	for _, row := range rows {
		if row.DestinationPrefix.PrefixLength != 0 || row.Loopback || row.ValidLifetime == 0 {
			continue
		}
		ifrow, err := row.InterfaceLUID.Interface()
		if err != nil {
			return nil, err
		}
		if slices.Contains(owned, ifrow.Alias()) || ifrow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		iprow, err := row.InterfaceLUID.IPInterface(family)
		if err != nil {
			return nil, err
		}
		if !iprow.Connected || iprow.DisableDefaultRoutes {
			continue
		}
		if (ifrow.Type != winipcfg.IfTypeEthernetCSMACD && ifrow.Type != winipcfg.IfTypeIEEE80211) ||
			ifrow.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface == 0 {
			return nil, fmt.Errorf("%w: foreign non-hardware default route", ErrNFWindowsDNSUnderlayUnknown)
		}
		rawGateway := row.NextHop.Addr()
		gateway := rawGateway.Unmap().WithZone("")
		if row.InterfaceLUID == 0 || row.InterfaceLUID != ifrow.InterfaceLUID ||
			row.InterfaceLUID != iprow.InterfaceLUID ||
			row.InterfaceIndex == 0 || row.InterfaceIndex != ifrow.InterfaceIndex ||
			row.InterfaceIndex != iprow.InterfaceIndex ||
			(rawGateway.Zone() != "" && rawGateway.Zone() != strconv.FormatUint(uint64(row.InterfaceIndex), 10)) ||
			!gateway.IsValid() || gateway.IsUnspecified() || gateway.IsMulticast() || gateway.IsLoopback() ||
			gateway.Is4() != (family == windows.AF_INET) {
			return nil, fmt.Errorf("%w: invalid default next hop", ErrNFWindowsDNSUnderlayUnknown)
		}
		candidates = append(candidates, nfWindowsRouteCandidate{
			index: row.InterfaceIndex, luid: row.InterfaceLUID, gateway: gateway,
			metric: uint64(row.Metric) + uint64(iprow.Metric),
		})
	}
	return nfWindowsChooseDNSRoute(candidates)
}

func nfWindowsDNSAddressForAdapter(address windows.SocketAddress, ipv6Index uint32) (netip.Addr, bool) {
	if address.Sockaddr == nil {
		return netip.Addr{}, false
	}
	raw, err := address.Sockaddr.Sockaddr()
	if err != nil {
		return netip.Addr{}, false
	}
	switch addr := raw.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrFrom4(addr.Addr), true
	case *syscall.SockaddrInet6:
		ip := netip.AddrFrom16(addr.Addr)
		if addr.ZoneId != 0 && addr.ZoneId != ipv6Index {
			return netip.Addr{}, false
		}
		if ip.IsLinkLocalUnicast() && ipv6Index == 0 {
			return netip.Addr{}, false
		}
		return ip.Unmap(), true
	default:
		return netip.Addr{}, false
	}
}

func nfWindowsDNSReadPath(route *nfWindowsRouteCandidate, family winipcfg.AddressFamily, adapters []*winipcfg.IPAdapterAddresses, compartment uint32) (*NFWindowsDNSUnderlay, error) {
	if route == nil {
		return nil, nil
	}
	var selected *winipcfg.IPAdapterAddresses
	for _, a := range adapters {
		if a.LUID == route.luid {
			if selected != nil {
				return nil, fmt.Errorf("%w: duplicate adapter LUID", ErrNFWindowsDNSUnderlayUnknown)
			}
			selected = a
		}
	}
	if selected == nil || selected.CompartmentID != compartment || selected.OperStatus != winipcfg.IfOperStatusUp {
		return nil, fmt.Errorf("%w: adapter unavailable in current compartment", ErrNFWindowsDNSUnderlayUnknown)
	}
	ipv4 := family == windows.AF_INET
	index := selected.IPv6IfIndex
	if ipv4 {
		index = selected.IfIndex
	}
	if index != route.index {
		return nil, fmt.Errorf("%w: interface index changed", ErrNFWindowsDNSUnderlayUnknown)
	}
	guid, err := route.luid.GUID()
	if err != nil {
		return nil, err
	}
	if guid == nil || *guid == (windows.GUID{}) || selected.NetworkGUID == (windows.GUID{}) {
		return nil, fmt.Errorf("%w: missing GUID", ErrNFWindowsDNSUnderlayUnknown)
	}
	// Re-read the interface row to detect index reuse or adapter changes
	// between the route table and GetAdaptersAddresses snapshots.
	ifrow, err := route.luid.Interface()
	if err != nil {
		return nil, err
	}
	if ifrow.InterfaceLUID != route.luid || ifrow.InterfaceIndex != index ||
		ifrow.InterfaceGUID != *guid || ifrow.NetworkGUID != selected.NetworkGUID ||
		ifrow.OperStatus != winipcfg.IfOperStatusUp ||
		(ifrow.Type != winipcfg.IfTypeEthernetCSMACD && ifrow.Type != winipcfg.IfTypeIEEE80211) ||
		ifrow.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface == 0 {
		return nil, fmt.Errorf("%w: interface identity changed during sampling", ErrNFWindowsDNSUnderlayUnknown)
	}
	result := &NFWindowsDNSUnderlay{AdapterGUID: *guid, NetworkGUID: selected.NetworkGUID, Index: index, LUID: uint64(route.luid), Gateway: route.gateway}
	// Validate that the route next hop is advertised on the same adapter.
	matchedGateway := false
	for g := selected.FirstGatewayAddress; g != nil; g = g.Next {
		ip, ok := nfWindowsDNSAddressForAdapter(g.Address, selected.IPv6IfIndex)
		if !ok {
			return nil, fmt.Errorf("%w: invalid gateway address", ErrNFWindowsDNSUnderlayUnknown)
		}
		matchedGateway = matchedGateway || ip == route.gateway
	}
	if !matchedGateway {
		return nil, fmt.Errorf("%w: route and adapter gateway disagree", ErrNFWindowsDNSUnderlayUnknown)
	}
	for u := selected.FirstUnicastAddress; u != nil; u = u.Next {
		if u.DadState != windows.IpDadStatePreferred && u.DadState != windows.IpDadStateDeprecated {
			continue
		}
		ip, ok := nfWindowsDNSAddressForAdapter(u.Address, selected.IPv6IfIndex)
		if !ok {
			return nil, fmt.Errorf("%w: invalid unicast address", ErrNFWindowsDNSUnderlayUnknown)
		}
		if ip.Is4() != ipv4 {
			continue
		}
		prefix := netip.PrefixFrom(ip, int(u.OnLinkPrefixLength))
		if !prefix.IsValid() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("%w: invalid on-link prefix", ErrNFWindowsDNSUnderlayUnknown)
		}
		result.Prefixes = append(result.Prefixes, prefix.Masked())
	}
	for d := selected.FirstDNSServerAddress; d != nil; d = d.Next {
		ip, ok := nfWindowsDNSAddressForAdapter(d.Address, selected.IPv6IfIndex)
		if !ok {
			return nil, fmt.Errorf("%w: invalid DNS address", ErrNFWindowsDNSUnderlayUnknown)
		}
		if netip.MustParsePrefix("fec0::/10").Contains(ip) || ip.IsLinkLocalUnicast() {
			return nil, fmt.Errorf("%w: ambiguous resolver", ErrNFWindowsDNSUnderlayUnknown)
		}
		result.DNSServers = append(result.DNSServers, ip)
	}
	if len(result.Prefixes) == 0 || len(result.DNSServers) == 0 {
		return nil, fmt.Errorf("%w: missing prefixes or DNS", ErrNFWindowsDNSUnderlayUnknown)
	}
	return result, nil
}

// NFReadWindowsDNSUnderlay reads both default route families in the current
// compartment. No route, adapter, resolver or firewall changes. Caller must
// still fence concurrent network changes before admitting any cache.
func NFReadWindowsDNSUnderlay(owned []string) (ipv4, ipv6 *NFWindowsDNSUnderlay, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	proc := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetCurrentThreadCompartmentId")
	if err := proc.Find(); err != nil {
		return nil, nil, err
	}
	value, _, _ := proc.Call()
	if value == 0 {
		return nil, nil, fmt.Errorf("%w: unknown compartment", ErrNFWindowsDNSUnderlayUnknown)
	}
	r4, err := nfWindowsDNSRoute(windows.AF_INET, owned)
	if err != nil {
		return nil, nil, err
	}
	r6, err := nfWindowsDNSRoute(windows.AF_INET6, owned)
	if err != nil {
		return nil, nil, err
	}
	if r4 == nil && r6 == nil {
		return nil, nil, fmt.Errorf("%w: no physical default", ErrNFWindowsDNSUnderlayUnknown)
	}
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeGateways|winipcfg.GAAFlagIncludePrefix)
	if err != nil {
		return nil, nil, err
	}
	ipv4, err = nfWindowsDNSReadPath(r4, windows.AF_INET, adapters, uint32(value))
	if err != nil {
		return nil, nil, err
	}
	ipv6, err = nfWindowsDNSReadPath(r6, windows.AF_INET6, adapters, uint32(value))
	if err != nil {
		return nil, nil, err
	}
	if !nfWindowsDNSSingleResolverPath(adapters, ipv4, ipv6) {
		return nil, nil, fmt.Errorf("%w: ambiguous DNS interfaces", ErrNFWindowsDNSUnderlayUnknown)
	}
	// Default selection alone misses split-default and host routes.
	// The current admission does not support owned TUN exclusions.
	if len(owned) != 0 {
		return nil, nil, fmt.Errorf("%w: owned route identity not yet supported", ErrNFWindowsDNSUnderlayUnknown)
	}
	var auxiliary []string
	for _, check := range []struct {
		family winipcfg.AddressFamily
		path   *NFWindowsDNSUnderlay
	}{{windows.AF_INET, ipv4}, {windows.AF_INET6, ipv6}} {
		if err := nfWindowsDNSCheckRoutePolicy(check.family, check.path, adapters, uint32(value), &auxiliary, ipv4); err != nil {
			return nil, nil, err
		}
	}
	slices.Sort(auxiliary)
	auxiliary = slices.Compact(auxiliary)
	for _, path := range []*NFWindowsDNSUnderlay{ipv4, ipv6} {
		if path != nil {
			path.AuxiliaryRoutes = auxiliary
		}
	}
	return ipv4, ipv6, nil
}

// A secondary resolver can participate in Windows multi-homed resolution
// even without an eligible default route.
func nfWindowsDNSSingleResolverPath(adapters []*winipcfg.IPAdapterAddresses, v4, v6 *NFWindowsDNSUnderlay) bool {
	selected := v4
	if selected == nil {
		selected = v6
	}
	if selected == nil || (v6 != nil && selected.LUID != v6.LUID) {
		return false
	}
	for _, a := range adapters {
		if a.OperStatus != winipcfg.IfOperStatusUp || uint64(a.LUID) == selected.LUID {
			continue
		}
		if a.IfType != winipcfg.IfTypeSoftwareLoopback && a.IfType != winipcfg.IfTypeEthernetCSMACD {
			return false
		}
		if a.FirstGatewayAddress != nil || a.DNSSuffix() != "" || a.FirstDNSSuffix != nil || !nfWindowsDNSAuxiliaryDefaults(a.FirstDNSServerAddress) {
			return false
		}
	}
	return true
}
