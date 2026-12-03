package wireguard

import (
	"fmt"
	"testing"

	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/wireguard-go/device"
)

type nfRecordedLogger struct {
	logger.ContextLogger
	level string
	message string
}

func (l *nfRecordedLogger) record(level string, args ...any) {
	l.level, l.message = level, fmt.Sprint(args...)
}
func (l *nfRecordedLogger) Debug(args ...any) { l.record("debug", args...) }
func (l *nfRecordedLogger) Info(args ...any) { l.record("info", args...) }
func (l *nfRecordedLogger) Warn(args ...any) { l.record("warn", args...) }
func (l *nfRecordedLogger) Error(args ...any) { l.record("error", args...) }

func TestNFPatch0004HandshakeLogging(t *testing.T) {
	const peer = "private-peer-identifier"
	for _, tc := range []struct {
		format string
		args []any
		level string
		message string
	}{
		{"%v - Sending handshake initiation", []any{peer}, "info", "AWG handshake: sending initiation"},
		{"%v - Received handshake response", []any{peer}, "info", "AWG handshake: authenticated response received"},
		{"%s - Handshake did not complete after %d seconds, retrying (try %d)", []any{peer, 5, uint32(2)}, "warn", "AWG handshake: retry after 5 s (attempt 2)"},
		{"%s - Handshake did not complete after %d attempts, giving up", []any{peer, uint32(4)}, "warn", "AWG handshake: retry limit reached (4 attempts)"},
		{"%s - Retrying handshake because we stopped hearing back after %d seconds", []any{peer, 15}, "warn", "AWG handshake: peer silent for 15 s, retrying"},
		{"Routine: handshake worker %d - started", []any{1}, "debug", "routine: handshake worker 1 - started"},
	} {
		l := &nfRecordedLogger{}
		newNFDeviceLogger(l, true).Verbosef(tc.format, tc.args...)
		if l.level != tc.level || l.message != tc.message {
			t.Fatalf("%q: got %s %q, want %s %q", tc.format, l.level, l.message, tc.level, tc.message)
		}
		l = &nfRecordedLogger{}
		newNFDeviceLogger(l, false).Verbosef(tc.format, tc.args...)
		if l.level != "debug" {
			t.Fatalf("ordinary WireGuard: %q logged at %s", tc.format, l.level)
		}
	}
}

func TestNFPatch0004RecoveryLogging(t *testing.T) {
	for _, amnezia := range []bool{false, true} {
		l := &nfRecordedLogger{}
		wg := newNFDeviceLogger(l, amnezia)
		wg.Verbosef("NieFigger handshake recovery: reopening UDP bind (dynamic port=%t, retry=%t)", true, false)
		if l.level != "info" || l.message != "NieFigger handshake recovery: reopening UDP bind (dynamic port=true, retry=false)" {
			t.Fatalf("recovery log: %s %q", l.level, l.message)
		}
		wg.Errorf("Failed to send: %s", "test")
		if l.level != "error" || l.message != "failed to send: test" {
			t.Fatalf("error log: %s %q", l.level, l.message)
		}
	}
}

func TestNFPatch0004SessionLogging(t *testing.T) {
	l := &nfRecordedLogger{}
	callback := nfAWGSessionLogger(l)
	var peer device.NoisePublicKey
	peer[0] = 42
	callback(peer, device.PeerSessionNone)
	callback(peer, device.PeerSessionHandshake)
	if l.level != "" {
		t.Fatal("non-session state must not log")
	}
	callback(peer, device.PeerSessionEstablished)
	if l.level != "info" || l.message != "AWG handshake: session established" {
		t.Fatalf("established: %s %q", l.level, l.message)
	}
	callback(peer, device.PeerSessionExpired)
	if l.level != "info" || l.message != "AWG handshake: session expired" {
		t.Fatalf("expired: %s %q", l.level, l.message)
	}
}
