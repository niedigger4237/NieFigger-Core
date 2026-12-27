package route

import (
	"fmt"
	"runtime"

	"github.com/sagernet/sing-tun"
)

// nfSampleWindowsDNSFingerprint uses a DNS-specific strict neighbor
// lookup. Ordinary sing-box network environment behavior is unchanged.
// The sample remains passive: a cached MAC is not proof of reachability.
func nfSampleWindowsDNSFingerprint(owned []string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	v4, v6, err := tun.NFReadWindowsDNSUnderlay(owned)
	if err != nil {
		return "", err
	}
	s := nfWindowsDNSSnapshot{Complete: true}
	for _, p := range []*tun.NFWindowsDNSUnderlay{v4, v6} {
		if p == nil {
			continue
		}
		mac, err := nfWindowsDNSGatewayHardwareAddress(p.Index, p.LUID, p.Gateway)
		if err != nil {
			return "", err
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
		return "", fmt.Errorf("%w: incomplete physical identity", tun.ErrNFWindowsDNSUnderlayUnknown)
	}
	policy, err := nfReadWindowsPolicy()
	if err != nil {
		return "", tun.ErrNFWindowsDNSUnderlayUnknown
	}
	fingerprint = nfDNSPolicyScope(fingerprint, policy)
	if fingerprint == "" {
		return "", tun.ErrNFWindowsDNSUnderlayUnknown
	}
	return fingerprint, nil
}
