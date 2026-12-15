package wireguard

import "errors"

const (
	TransportUDP = "udp"
	TransportProtonTCP = "proton_tcp"
)

// A TCP stream belongs to one fixed server. Do not silently accept options
// whose semantics are specific to native UDP or Amnezia packet transforms.
func validateWireGuardTransport(options EndpointOptions) error {
	switch options.Transport {
	case "", TransportUDP:
		return nil
	case TransportProtonTCP:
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
