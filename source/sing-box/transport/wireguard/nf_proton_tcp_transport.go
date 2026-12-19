package wireguard

import (
 "errors"
 "net/netip"
 "strings"
)

const (
	TransportUDP = "udp"
	TransportProtonTCP = "proton_tcp"
	TransportProtonTCPByeDPI = "proton_tcp_byedpi"
	TransportProtonStealth = "proton_stealth"
)

// A TCP stream belongs to one fixed server. Do not silently accept options
// whose semantics are specific to native UDP or Amnezia packet transforms.
func isProtonStreamTransport(transport string) bool {
 return transport == TransportProtonTCP || transport == TransportProtonTCPByeDPI || transport == TransportProtonStealth
}

func validateWireGuardTransport(options EndpointOptions) error {
	if options.ProtonTCPByeDPIStrategy != "" && options.Transport != TransportProtonTCPByeDPI {
		return errors.New("proton tcp byedpi: strategy requires proton_tcp_byedpi")
	}
	if !validProtonTCPByeDPIStrategy(options.ProtonTCPByeDPIStrategy) {
		return errors.New("proton tcp byedpi: unsupported strategy")
	}
 if options.Transport != TransportProtonStealth && (options.ProtonStealthServerName != "" || options.ProtonStealthRecordFragment || options.ProtonStealthPadding != 0 || options.ProtonStealthFragment || options.ProtonStealthFingerprint != "" || options.ProtonStealthTimeout != 0) { return errors.New("proton stealth TLS settings require proton_stealth transport") }
	switch options.Transport {
	case "", TransportUDP:
		return nil
	case TransportProtonTCP, TransportProtonTCPByeDPI, TransportProtonStealth:
		if options.Transport == TransportProtonTCPByeDPI && options.NFHasDetour { return errors.New("proton tcp byedpi: detour is unsupported") }
		if options.Transport == TransportProtonStealth {
			if !protonStealthAvailable { return errors.New("proton stealth requires with_utls") }
            if err := validateProtonStealthTLSOptions(options); err != nil { return err }
			if options.ProtonStealthServerName != "auto" && !validProtonStealthServerName(options.ProtonStealthServerName) { return errors.New("proton stealth: a valid DNS server name or auto is required") }
		}
		if options.Amnezia != nil {
			return errors.New("proton tcp: Amnezia obfuscation is unsupported")
		}
		if options.ListenPort != 0 {
			return errors.New("proton tcp: listen_port must be zero")
		}
		if len(options.Peers) != 1 {
			return errors.New("proton tcp: exactly one peer required")
		}
		peer := options.Peers[0]
		if !peer.Endpoint.Addr.IsValid() || peer.Endpoint.Addr.IsUnspecified() || peer.Endpoint.Port == 0 {
			return errors.New("proton tcp: peer must have an explicit IP address and TCP port")
		}
		if len(peer.Reserved) != 0 && len(peer.Reserved) != 3 {
			return errors.New("proton tcp: reserved must be absent or three zero bytes")
		}
		for _, value := range peer.Reserved {
			if value != 0 {
				return errors.New("proton tcp: nonzero reserved bytes are unsupported")
			}
		}
		return nil
	default:
		return errors.New("wireguard: unsupported transport")
	}
}

func validProtonStealthServerName(name string) bool {
 if len(name) == 0 || len(name) > 253 || !strings.Contains(name, ".") { return false }
 if _, err := netip.ParseAddr(name); err == nil { return false }
 for _, label := range strings.Split(name, ".") {
  if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' { return false }
  for _, ch := range label {
   if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') { return false }
  }
 }
 return true
}

func validateProtonStealthTLSOptions(o EndpointOptions) error {
 if o.ProtonStealthPadding > 1024 { return errors.New("proton stealth: padding must be 0..1024 bytes") }
 if o.ProtonStealthTimeout != 0 && (o.ProtonStealthTimeout < 2 || o.ProtonStealthTimeout > 30) { return errors.New("proton stealth: TLS timeout must be 2..30 seconds or zero") }
 switch o.ProtonStealthFingerprint {
 case "", "auto", "chrome_133", "chrome_120_pq", "chrome_115_pq":
 case "go":
  if o.ProtonStealthPadding != 0 { return errors.New("proton stealth: explicit padding requires uTLS") }
 default: return errors.New("proton stealth: unsupported TLS fingerprint")
 }
 return nil
}
