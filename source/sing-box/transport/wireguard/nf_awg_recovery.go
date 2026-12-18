package wireguard

import (
	"errors"
	"strings"

	"github.com/sagernet/wireguard-go/conn"
)

// Reuse the existing domain and only vary the declarative QUIC client.
// Numeric peers avoid guessing whether a DNS failure is a handshake failure.
func nfTrialGenerator(o EndpointOptions) (func(int) ([]byte, error), error) {
	if !o.NFAWGAdaptiveRecovery {
		return nil, nil
	}
	if o.Amnezia == nil || !strings.EqualFold(strings.TrimSpace(o.Amnezia.IP), "quic") ||
		o.Amnezia.I1 != "" || len(o.Peers) != 1 || !o.Peers[0].Endpoint.Addr.IsValid() ||
		o.System || o.DisablePauses || isProtonStreamTransport(o.Transport) {
		return nil, errors.New("adaptive AWG recovery requires one userspace UDP QUIC peer with a numeric address")
	}
	domain := strings.TrimSuffix(o.Amnezia.ID, ".")
	original := strings.ToLower(strings.TrimSpace(o.Amnezia.IB))
	var alternatives []string
	for _, browser := range []string{"", "chrome", "firefox"} {
		if browser != original {
			alternatives = append(alternatives, browser)
		}
	}
	if len(alternatives) != 2 {
		return nil, errors.New("invalid original AWG browser")
	}
	return func(index int) ([]byte, error) {
		if index < 1 || index > 2 {
			return nil, errors.New("invalid AWG recovery index")
		}
		return nfQUICProfilePacket(domain, alternatives[index-1])
	}, nil
}

func nfQUICProfilePacket(domain, browser string) ([]byte, error) {
	if browser == "" {
		return nfAWGQUICInitial(domain)
	}
	return nfAWGQUICInitialProfile(domain, browser, func(name string, scid []byte) ([]byte, error) {
		return nfQUICBrowserHello(name, scid, browser)
	})
}

// The opt-in flag alone is insufficient: only a real detour ClientBind may
// share the S10 owner window. Standalone and stream recovery remain separate.
func (e *Endpoint) nfOwnerAWGRecoveryEnabled(bind conn.Bind) bool {
	_, client := bind.(*ClientBind)
	return client && e.options.NFHasDetour && e.options.NFAWGAdaptiveRecovery &&
		e.nfAWGTrialGenerator != nil && len(e.options.Peers) == 1 && !e.options.DisablePauses
}
