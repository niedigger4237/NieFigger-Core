package wireguard

import (
	"encoding/hex"
	"errors"
	"net"
	"strings"
)

// nfAWGI1 translates opt-in declarative profiles into the existing CPS engine.
// Empty means retain the explicit I1 (if any), or use the QUIC packet factory.
// No network activity here.
// DNS and STUN use fresh per-packet transaction IDs via the engine's <r> tag.
func nfAWGI1(protocol, domain, browser, explicit string) (string, error) {
	if protocol == "" && domain == "" && browser == "" {
		return "", nil
	}
	if explicit != "" {
		return "", errors.New("amnezia: ip/id/ib conflicts with explicit i1")
	}
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if browser != "" {
		return "", errors.New("amnezia: browser fingerprint not supported by this I1 implementation")
	}
	switch protocol {
	case "dns":
		if domain == "" {
			return "", errors.New("amnezia: dns profile requires id")
		}
		name, err := nfAWGDNSName(domain)
		if err != nil {
			return "", err
		}
		// Standard recursive query: one HTTPS/IN question and an empty OPT RR.
		body := []byte{1, 0, 0, 1, 0, 0, 0, 0, 0, 1}
		body = append(body, name...)
		body = append(body, 0, 65, 0, 1)
		body = append(body, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
		return "<r 2><b 0x" + hex.EncodeToString(body) + ">", nil
	case "stun":
		if domain != "" {
			if _, err := nfAWGDNSName(domain); err != nil {
				return "", err
			}
		}
		// RFC 8489 Binding Request, no attributes, 96-bit transaction ID.
		return "<b 0x000100002112a442><r 12>", nil
	case "quic":
		if _, err := nfAWGDNSName(domain); err != nil {
			return "", err
		}
		// A QUIC Initial must be regenerated and encrypted together, not a static CPS.
		return "", nil
	case "sip":
		return "", errors.New("amnezia: selected I1 profile is not implemented yet")
	default:
		return "", errors.New("amnezia: ip must select a supported I1 profile (dns, stun or quic)")
	}
}

// A deliberately strict ASCII DNS name; IDNs can be supplied as A-labels.
// The bytes are used only in a decoy, not resolved by the core.
func nfAWGDNSName(domain string) ([]byte, error) {
	name := strings.TrimSuffix(domain, ".")
	invalid := errors.New("amnezia: invalid id domain")
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return nil, invalid
	}
	result := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, invalid
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-') {
				return nil, invalid
			}
		}
		result = append(result, byte(len(label)))
		result = append(result, label...)
	}
	return append(result, 0), nil
}
