//go:build with_gvisor && hd531_peer_disabled

package masque

import (
	"strings"
	"testing"
)

// Run only with buildScript/hd3/hd531_policy.py. The loopback server
// advertises the actual TLS-authenticated QUIC transport parameter.
func TestHD531RemotePolicy(t *testing.T) {
	for _, mode := range []string{"normal", "warm", "early"} {
		t.Run(mode, func(t *testing.T) {
			l := hd5Fixture(t, mode)
			m := l.open(t)
			if m.WaitHandshake(t.Context()) == nil {
				t.Fatal("published against server policy")
			}
			_ = m.Close()
			waitManaged(t, func() bool { return l.active.Load() == 0 })
			trace := l.logger.trace()
			for _, s := range []string{"disable_active_migration=true", "stage=ADD_PATH_FAILED", "reason=PEER_MIGRATION_DISABLED", "transport=NEW", "stage=TEMPORARY_H2_CLEANUP", "stage=CLOSED"} {
				if !strings.Contains(trace, s) {
					t.Fatal("missing", s, trace)
				}
			}
			for _, s := range []string{"stage=RECONNECT", "stage=WARMUP_BEGIN", "stage=ADD_PATH_OK", "stage=DIRECT_ACTIVE", "stage=TEMPORARY_H2_RELEASED", "PATH_UNAVAILABLE"} {
				if strings.Contains(trace, s) {
					t.Fatal("unexpected", s, trace)
				}
			}
			if strings.Count(trace, "stage=TEMPORARY_H2_CLEANUP") != 1 || l.opens.Load() != 1 {
				t.Fatal(trace)
			}
			for _, row := range strings.Split(trace, "\n") {
				if strings.Contains(row, "HD5 stage=") && !strings.Contains(row, "direct_tx=0 direct_rx=0 ") {
					t.Fatal("direct IO", row)
				}
			}
		})
	}
}
