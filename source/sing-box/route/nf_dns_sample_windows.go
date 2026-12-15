package route

import (
	"fmt"
	"net/netip"
	"runtime"

	"github.com/sagernet/sing-tun"
)

// nfSampleWindowsDNSFingerprint reuses the original Windows neighbor-table
// reader. It does not trigger ARP/NDP traffic or publish live context yet.
// The next step must add generation fences and repeat sampling.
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
		macs := systemNeighborHardwareAddresses(int(p.Index), []netip.Addr{p.Gateway})
		path := nfWindowsDNSPath{
			AdapterGUID: p.AdapterGUID, NetworkGUID: p.NetworkGUID,
			Gateway: p.Gateway, GatewayMAC: macs[p.Gateway],
			Prefixes: p.Prefixes, DNSServers: p.DNSServers,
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
	return fingerprint, nil
}
