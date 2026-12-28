package route

import (
	"bytes"
	"fmt"
	"runtime"

	"github.com/sagernet/sing-tun"
)

// nfReadWindowsPhysical uses a DNS-specific strict neighbor
// lookup. Ordinary sing-box network environment behavior is unchanged.
// The sample remains passive: a cached MAC is not proof of reachability.
func nfReadWindowsPhysical(owned []string) (string, uint32, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	v4, v6, err := tun.NFReadWindowsDNSUnderlay(owned)
	if err != nil {
		return "", 0, err
	}
	s := nfWindowsDNSSnapshot{Complete: true}
	for _, p := range []*tun.NFWindowsDNSUnderlay{v4, v6} {
		if p == nil {
			continue
		}
		mac, err := nfWindowsDNSGatewayHardwareAddress(p.Index, p.LUID, p.Gateway)
		if err != nil {
			return "", 0, err
		}
		if p.SiteGateway.IsValid() {
			site, siteErr := nfWindowsDNSGatewayHardwareAddress(p.Index, p.LUID, p.SiteGateway)
			if siteErr != nil || len(mac) != 6 || !bytes.Equal(mac, site) {
				return "", 0, fmt.Errorf("%w: IPv6 site gateway not verified", tun.ErrNFWindowsDNSUnderlayUnknown)
			}
		}
		path := nfWindowsDNSPath{
			AdapterGUID: p.AdapterGUID, NetworkGUID: p.NetworkGUID,
			Gateway: p.Gateway, GatewayMAC: mac,
			Prefixes: p.Prefixes, DNSServers: p.DNSServers, AuxiliaryRoutes: p.AuxiliaryRoutes,
		}
		if p.Gateway.Is4() {
			s.IPv4 = append(s.IPv4, path)
		} else {
			s.IPv6 = append(s.IPv6, path)
		}
	}
	fingerprint := nfWindowsDNSPhysicalFingerprint(s)
	if fingerprint == "" {
		return "", 0, fmt.Errorf("%w: incomplete physical identity", tun.ErrNFWindowsDNSUnderlayUnknown)
	}
	selected := v4
	if selected == nil {
		selected = v6
	}
	return fingerprint, selected.Index, nil
}

// Bracket the slower DNS Client provider read with fresh native snapshots.
// Never publish a pre-handover path paired with post-handover suffixes.
func nfSampleWindowsDNSFingerprint(owned []string) (string, error) {
	var reader nfPolicyReader
	defer reader.close()
	return reader.sample(owned)
}

func (reader *nfPolicyReader) sample(owned []string) (string, error) {
	fingerprint, index, err := nfReadWindowsPhysical(owned)
	if err != nil {
		return "", err
	}
	policy, err := reader.read(index)
	if err != nil {
		return "", tun.ErrNFWindowsDNSUnderlayUnknown
	}
	scope := nfDNSPolicyScope(fingerprint, policy)
	if scope == "" {
		return "", tun.ErrNFWindowsDNSUnderlayUnknown
	}
	current, nextIndex, err := nfReadWindowsPhysical(owned)
	if err != nil || current != fingerprint || index != nextIndex {
		return "", tun.ErrNFWindowsDNSUnderlayUnknown
	}
	return scope, nil
}
