package route

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/sys/windows"
)

// Windows physical DNS scope candidate. The native sampler must select
// actual eligible underlay routes for both families, excluding owned TUN.
// No admission from this model alone until the sampler is integrated.
type nfWindowsDNSPath struct {
	AdapterGUID windows.GUID
	NetworkGUID windows.GUID
	Gateway     netip.Addr
	GatewayMAC  net.HardwareAddr
	Prefixes    []netip.Prefix
	DNSServers  []netip.Addr // resolver order is significant
	AuxiliaryRoutes []string
}

type nfWindowsDNSSnapshot struct {
	Complete bool // both route families sampled successfully; nil means no route
	IPv4     []nfWindowsDNSPath
	IPv6     []nfWindowsDNSPath
}

type nfWindowsCanonicalDNSPath struct {
	AdapterGUID string
	NetworkGUID string
	Gateway     string
	GatewayMAC  string
	Prefixes    []string
	DNSServers  []string
	AuxiliaryRoutes []string
}

func nfWindowsDNSAddress(addr netip.Addr) netip.Addr {
	if !addr.IsValid() {
		return netip.Addr{}
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
		return netip.Addr{}
	}
	return addr
}

func nfWindowsCanonicalPath(p nfWindowsDNSPath, ipv4 bool) (*nfWindowsCanonicalDNSPath, bool) {
	if p.AdapterGUID == (windows.GUID{}) || p.NetworkGUID == (windows.GUID{}) {
		return nil, false
	}
	gateway := nfWindowsDNSAddress(p.Gateway)
	if !gateway.IsValid() || gateway.Is4() != ipv4 ||
		len(p.GatewayMAC) != 6 || p.GatewayMAC[0]&1 != 0 {
		return nil, false
	}
	var nonzero bool
	for _, b := range p.GatewayMAC {
		nonzero = nonzero || b != 0
	}
	if !nonzero || len(p.Prefixes) == 0 || len(p.DNSServers) == 0 {
		return nil, false
	}
	result := &nfWindowsCanonicalDNSPath{
		AdapterGUID: p.AdapterGUID.String(),
		NetworkGUID: p.NetworkGUID.String(),
		Gateway: gateway.String(),
		GatewayMAC: p.GatewayMAC.String(),
	}
	for _, prefix := range p.Prefixes {
		if !prefix.IsValid() || prefix.Addr().Is4In6() ||
			!nfWindowsDNSAddress(prefix.Addr()).IsValid() || prefix.Addr().Is4() != ipv4 ||
			prefix.Bits() == 0 {
			return nil, false
		}
		result.Prefixes = append(result.Prefixes, prefix.Masked().String())
	}
	result.AuxiliaryRoutes = slices.Clone(p.AuxiliaryRoutes)
	slices.Sort(result.AuxiliaryRoutes)
	result.AuxiliaryRoutes = slices.Compact(result.AuxiliaryRoutes)
	slices.Sort(result.Prefixes)
	result.Prefixes = slices.Compact(result.Prefixes)
	for _, addr := range p.DNSServers {
		addr = nfWindowsDNSAddress(addr)
		if !addr.IsValid() {
			return nil, false
		}
		// Windows can expose legacy site-local IPv6 DNS placeholders.
		// Do not accept them as verified DNS identity.
		if addr.Is6() && netip.MustParsePrefix("fec0::/10").Contains(addr) {
			return nil, false
		}
		result.DNSServers = append(result.DNSServers, addr.String())
	}
	return result, true
}

// Fingerprint only a complete, unambiguous physical snapshot. Do not use
// interface indices, LUIDs, raw host addresses or upstream FNV hashes as
// persistent identities. IPv6 privacy addresses within a prefix do not
// unnecessarily invalidate the scope; resolver priority changes do.
func nfWindowsDNSPhysicalFingerprint(s nfWindowsDNSSnapshot) string {
	if !s.Complete || len(s.IPv4) > 1 || len(s.IPv6) > 1 ||
		len(s.IPv4)+len(s.IPv6) == 0 {
		return ""
	}
	var canonical struct {
		IPv4 *nfWindowsCanonicalDNSPath
		IPv6 *nfWindowsCanonicalDNSPath
	}
	var ok bool
	if len(s.IPv4) == 1 {
		canonical.IPv4, ok = nfWindowsCanonicalPath(s.IPv4[0], true)
		if !ok {
			return ""
		}
	}
	if len(s.IPv6) == 1 {
		canonical.IPv6, ok = nfWindowsCanonicalPath(s.IPv6[0], false)
		if !ok {
			return ""
		}
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return ""
	}
	hash := sha256.New()
	hash.Write([]byte("nf-windows-dns-physical-v4\x00"))
	hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil))
}
