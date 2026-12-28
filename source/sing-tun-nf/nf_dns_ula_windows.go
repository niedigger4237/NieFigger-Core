package tun

import (
	"fmt"
	"github.com/sagernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
	"net/netip"
	"strconv"
)

// A router advertisement can describe a local ULA site without advertising
// an IPv6 default. Validate the *whole* set. No generic ULA or /48 exception.
type nfDNSULASet struct {
	site, link netip.Prefix
	gateway    netip.Addr
	hosts      map[netip.Addr]bool
}

func (s *nfDNSULASet) collect(row nfWindowsDNSPolicyRoute, protocol winipcfg.RouteProtocol, origin winipcfg.RouteOrigin, physical *NFWindowsDNSUnderlay) bool {
	p, hop := row.prefix, row.nextHop
	if physical == nil || row.index == 0 || row.luid == 0 || physical.Index != row.index || physical.LUID != row.luid ||
		!p.IsValid() || p != p.Masked() || !netip.MustParsePrefix("fd00::/8").Contains(p.Addr()) ||
		(hop.Zone() != "" && hop.Zone() != strconv.FormatUint(uint64(row.index), 10)) {
		return false
	}
	ra := protocol == winipcfg.RouteProtocolNetMgmt && origin == winipcfg.RouteOriginRouterAdvertisement
	switch {
	case ra && p.Bits() == 48 && hop.Is6() && hop.IsLinkLocalUnicast() && !s.site.IsValid():
		s.site, s.gateway = p, hop.WithZone("")
	case ra && p.Bits() == 64 && hop == netip.IPv6Unspecified() && !s.link.IsValid():
		s.link = p
	case protocol == winipcfg.RouteProtocolLocal && origin == winipcfg.RouteOriginManual && p.Bits() == 128 && hop == netip.IPv6Unspecified():
		if s.hosts == nil {
			s.hosts = make(map[netip.Addr]bool)
		}
		if s.hosts[p.Addr()] || len(s.hosts) >= 64 {
			return false
		}
		s.hosts[p.Addr()] = true
	default:
		return false
	}
	return true
}

func (s *nfDNSULASet) matches(assigned []netip.Prefix) bool {
	if !s.site.IsValid() || !s.link.IsValid() || !s.site.Contains(s.link.Addr()) ||
		!s.gateway.IsLinkLocalUnicast() || len(assigned) == 0 || len(s.hosts) != len(assigned) {
		return false
	}
	anchor := false
	seen := make(map[netip.Addr]bool)
	for _, a := range assigned {
		if !a.IsValid() || !s.hosts[a.Addr()] || seen[a.Addr()] || !s.link.Contains(a.Addr()) {
			return false
		}
		seen[a.Addr()] = true
		if a.Masked() == s.link {
			anchor = true
		} else if a.Bits() != 128 {
			return false
		}
	}
	return anchor
}

// Bind the site to the verified IPv4 adapter. The caller in route also
// requires a current neighbour record matching the IPv4 gateway's MAC.
func (s *nfDNSULASet) bind(v4 *NFWindowsDNSUnderlay, adapters []*winipcfg.IPAdapterAddresses, compartment uint32) (string, bool) {
	if v4 == nil {
		return "", false
	}
	var found bool
	var assigned []netip.Prefix
	for _, a := range adapters {
		if uint64(a.LUID) != v4.LUID {
			continue
		}
		if found || a.IPv6IfIndex != v4.Index || a.IfIndex != v4.Index || a.NetworkGUID != v4.NetworkGUID ||
			a.CompartmentID != compartment || a.OperStatus != winipcfg.IfOperStatusUp {
			return "", false
		}
		found = true
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := nfWindowsDNSAddressForAdapter(u.Address, a.IPv6IfIndex)
			if !ok {
				return "", false
			}
			if ip.Is4() || ip.IsLinkLocalUnicast() {
				continue
			}
			if u.DadState != windows.IpDadStatePreferred && u.DadState != windows.IpDadStateDeprecated {
				return "", false
			}
			assigned = append(assigned, netip.PrefixFrom(ip, int(u.OnLinkPrefixLength)))
		}
	}
	if !found || !s.matches(assigned) {
		return "", false
	}
	v4.SiteGateway = s.gateway
	return fmt.Sprintf("ula-ra-v1|%s|%s|%s|%s|%s", v4.AdapterGUID.String(), v4.NetworkGUID.String(), s.site, s.link, s.gateway), true
}
