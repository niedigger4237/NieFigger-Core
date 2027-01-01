//go:build with_gvisor && hd531_peer_disabled

package masque

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/quic-go"
	M "github.com/sagernet/sing/common/metadata"
)

type hd532CountingDialer struct {
	nfConnectedUDPDialer
	dials atomic.Int32
}

func (d *hd532CountingDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	return d.nfConnectedUDPDialer.DialContext(ctx, network, dst)
}

// Run only with buildScript/hd3/hd531_policy.py. The loopback server
// advertises the actual TLS-authenticated QUIC transport parameter.
func TestHD531RemotePolicy(t *testing.T) {
	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		for _, mode := range []string{"normal", "warm", "early"} {
			t.Run(version.String()+"/"+mode, func(t *testing.T) {
				l := hd5FixtureVersion(t, mode, version)
				dialer := new(hd532CountingDialer)
				l.opt.Dialer = dialer
				m := l.open(t)
				for i := 0; i < 2; i++ {
					if err := m.WaitHandshake(t.Context()); err != hd5Failure("PEER_MIGRATION_DISABLED") {
						t.Fatalf("unexpected outcome %v\n%s", err, l.logger.trace())
					}
				}
				if dialer.dials.Load() != 0 || l.connections.Load() != 0 || l.queries.Load() != 0 {
					t.Fatal("direct socket or CONNECT-IP opened despite policy")
				}
				_ = m.Close()
				waitManaged(t, func() bool { return l.active.Load() == 0 })
				trace := l.logger.trace()
				for _, s := range []string{
					"disable_active_migration=true", "preferred_address=false", fmt.Sprintf(" version=%d ", uint32(version)),
					"stage=MIGRATION_BLOCKED", "reason=PEER_MIGRATION_DISABLED", "stage=TEMPORARY_H2_CLEANUP", "stage=CLOSED",
				} {
					if !strings.Contains(trace, s) {
						t.Fatal("missing", s, trace)
					}
				}
				for _, s := range []string{
					"stage=ADD_PATH_FAILED", "stage=DIRECT_SOCKET_READY", "stage=MIGRATION_BEGIN", "stage=H3_CONNECT_IP",
					"stage=BOOTSTRAP_PROBE_OK", "stage=RECONNECT", "stage=WARMUP_BEGIN", "stage=ADD_PATH_OK",
					"stage=DIRECT_ACTIVE", "stage=TEMPORARY_H2_RELEASED", "PATH_UNAVAILABLE",
				} {
					if strings.Contains(trace, s) {
						t.Fatal("unexpected", s, trace)
					}
				}
				if strings.Count(trace, "stage=TEMPORARY_H2_CLEANUP") != 1 || strings.Count(trace, "stage=MIGRATION_BLOCKED") != 1 || l.opens.Load() != 1 {
					t.Fatal(trace)
				}
				t.Logf("HD532 version=%s disabled=true mode=%s h2_opens=1 h2_active=0 direct_dials=0 connect_ip=0 probes=0", version, mode)
				for _, row := range strings.Split(trace, "\n") {
					if strings.Contains(row, "HD5 stage=") && !strings.Contains(row, "direct_tx=0 direct_rx=0 ") {
						t.Fatal("direct IO", row)
					}
				}
			})
		}
	}
}
