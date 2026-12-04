package manageddns

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
)

// The identity is valid for one Android boot and one observed physical
// network. It is separate from the observer's in-process generation.
// Only the digest may be carried into a persistent cache namespace.
type physicalNetworkIdentity struct {
	BootID          string
	Handle          uint64
	Interface       string
	DNSServers      []string
	PrivateDNSActive bool
	PrivateDNSName   string
}

var (
	physicalBootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	physicalInterfacePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
)

// fingerprintPhysicalNetwork fails closed on incomplete identity. DNS order
// is significant. The caller must use authoritative Android observations,
// not infer a handle from an interface index or a gateway address.
func fingerprintPhysicalNetwork(identity physicalNetworkIdentity) (string, bool) {
	identity.BootID = strings.ToLower(strings.TrimSpace(identity.BootID))
	if !physicalBootIDPattern.MatchString(identity.BootID) ||
		identity.BootID == "00000000-0000-0000-0000-000000000000" ||
		identity.Handle == 0 || !physicalInterfacePattern.MatchString(identity.Interface) ||
		len(identity.DNSServers) == 0 || len(identity.DNSServers) > 32 ||
		len(identity.PrivateDNSName) > 253 ||
		strings.ContainsAny(identity.PrivateDNSName, " \t\r\n\x00") {
		return "", false
	}
	servers := make([]string, 0, len(identity.DNSServers))
	for _, value := range identity.DNSServers {
		address, err := netip.ParseAddr(value)
		if err != nil {
			return "", false
		}
		address = address.Unmap()
		if address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
			return "", false
		}
		if address.Is6() && address.IsLinkLocalUnicast() {
			if address.Zone() != "" && address.Zone() != identity.Interface {
				return "", false
			}
			address = address.WithZone(identity.Interface)
		} else if address.Zone() != "" {
			return "", false
		}
		servers = append(servers, address.String())
	}
	identity.DNSServers = servers
	identity.PrivateDNSName = strings.ToLower(identity.PrivateDNSName)
	encoded, err := json.Marshal(identity)
	if err != nil {
		return "", false
	}
	digest := sha256.Sum256(append([]byte("nf-root-dns-network-v1\x00"), encoded...))
	return hex.EncodeToString(digest[:]), true
}
