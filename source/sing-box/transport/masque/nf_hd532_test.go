//go:build with_gvisor

package masque

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/qlog"
)

func TestHD532ServerAllowsMigration(t *testing.T) {
	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		t.Run(version.String(), func(t *testing.T) {
			l := hd5FixtureVersion(t, "normal", version)
			m := l.open(t)
			if err := m.WaitHandshake(t.Context()); err != nil {
				t.Fatal(err, l.logger.trace())
			}
			waitManaged(t, func() bool { return l.active.Load() == 0 })
			hd5Traffic(t, m)
			trace := l.logger.trace()
			for _, s := range []string{
				"disable_active_migration=false", "preferred_address=false", fmt.Sprintf(" version=%d ", uint32(version)),
				"stage=ADD_PATH_OK", "stage=DIRECT_RX_CONFIRMED", "stage=DIRECT_PROBE_OK", "stage=PADDED_PROBE_OK",
				"stage=DATA_PLANE_VERIFIED", "stage=TEMPORARY_H2_RELEASED", "stage=DIRECT_ACTIVE",
			} {
				if !strings.Contains(trace, s) {
					t.Fatal(s, trace)
				}
			}
			if l.connections.Load() != 1 || l.opens.Load() != 1 || l.queries.Load() < 3 || strings.Contains(trace, "MIGRATION_BLOCKED") {
				t.Fatal(trace)
			}
			t.Logf("HD532 version=%s disabled=false h2_opens=1 h2_active=0 connect_ip=1 direct_active=true queries=%d", version, l.queries.Load())
		})
	}
}

func TestHD532PreferredAddressIsOnlyMetadata(t *testing.T) {
	var p hd5Params
	if !strings.Contains(p.summary(quic.ConnectionState{}), "preferred_address=UNKNOWN") {
		t.Fatal("missing trace must stay unknown")
	}
	addr := netip.MustParseAddrPort("192.0.2.88:4443")
	v := qlog.ParametersSet{Initiator: qlog.InitiatorRemote, DisableActiveMigration: true,
		PreferredAddress: &qlog.PreferredAddress{IPv4: addr}}
	p.RecordEvent(v)
	text := p.summary(quic.ConnectionState{})
	if !p.peer.Load().disabled || !strings.Contains(text, "preferred_address=true") || strings.Contains(text, "192.0.2.") || strings.Contains(text, "4443") {
		t.Fatal("unsafe parameter projection or policy loss")
	}
	v.Restore = true
	v.DisableActiveMigration = false
	v.PreferredAddress = nil
	p.RecordEvent(v)
	if p.summary(quic.ConnectionState{}) != text {
		t.Fatal("restored parameters replaced live peer")
	}
}
