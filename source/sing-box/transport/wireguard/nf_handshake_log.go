package wireguard

import (
	"fmt"
	"strings"

	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/wireguard-go/device"
)

// Keep ordinary WireGuard verbosity unchanged. Only the bounded NF recovery
// transitions and selected AWG handshake events are promoted.
func newNFDeviceLogger(l logger.ContextLogger, amnezia bool) *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			// Promote bounded recovery transitions only. These formats carry no peer keys or addresses.
			switch format {
			case "NieFigger handshake detector: recovery candidate (at least %d retries, elapsed %d s)",
				"NieFigger handshake recovery: reopening UDP bind (dynamic port=%t, retry=%t)",
				"NieFigger handshake recovery: UDP bind reopened; awaiting authenticated response",
				"NieFigger handshake recovery: authenticated response confirmed after UDP reopen",
				"NieFigger handshake recovery: restart threshold reached; continuing UDP reopen",
				"NieFigger handshake recovery: device restarted; awaiting authenticated session",
				"NieFigger handshake recovery: authenticated session confirmed after device restart",
				"NieFigger handshake recovery: device Up repair succeeded",
				"NieFigger handshake recovery: native Up failed; deferred repair armed",
				"NieFigger handshake recovery: native retries exhausted; continuation scheduled (initial delay %d s)",
				"NieFigger handshake recovery: resuming exhausted native retry round",
				"NieFigger handshake recovery: retry budget refilled after underlay recovery":
				l.Info(fmt.Sprintf(format, args...))
				return
			}
			if amnezia {
				// Only promote handshake events, not routine packet/worker logs.
				// Do not include peer keys or endpoint addresses in the new messages.
				switch format {
				case "%v - Sending handshake initiation":
					l.Info("AWG handshake: sending initiation")
					return
				case "%v - Received handshake response":
					l.Info("AWG handshake: authenticated response received")
					return
				case "%s - Handshake did not complete after %d seconds, retrying (try %d)":
					l.Warn(fmt.Sprintf("AWG handshake: retry after %d s (attempt %d)", args[min(1, len(args)):]...))
					return
				case "%s - Handshake did not complete after %d attempts, giving up":
					l.Warn(fmt.Sprintf("AWG handshake: retry limit reached (%d attempts)", args[min(1, len(args)):]...))
					return
				case "%s - Retrying handshake because we stopped hearing back after %d seconds":
					l.Warn(fmt.Sprintf("AWG handshake: peer silent for %d s, retrying", args[min(1, len(args)):]...))
					return
				}
			}
			l.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...any) {
			l.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
}

// The upstream callback observes key/session state, not application reachability.
// It runs under the peer state lock: log only, never call back into Device.
func nfAWGSessionLogger(l logger.ContextLogger) device.PeerSessionStateFunc {
	return func(_ device.NoisePublicKey, state device.PeerSessionState) {
		switch state {
		case device.PeerSessionEstablished:
			l.Info("AWG handshake: session established")
		case device.PeerSessionExpired:
			l.Info("AWG handshake: session expired")
		}
	}
}

// Report authenticated session state separately from socket availability.
// Never expose the peer identifier; do not infer end-to-end reachability.
func nfClientBindSessionLogger(l logger.ContextLogger) device.PeerSessionStateFunc {
	return func(_ device.NoisePublicKey, state device.PeerSessionState) {
		switch state {
		case device.PeerSessionEstablished:
			l.Info("WireGuard client bind: authenticated session established")
		case device.PeerSessionExpired:
			l.Info("WireGuard client bind: authenticated session expired")
		}
	}
}
