//go:build with_gvisor

package masque

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/qlog"
)

func TestHD531Parameters(t *testing.T) {
	var p hd5Params
	v := qlog.ParametersSet{Initiator: qlog.InitiatorLocal, DisableActiveMigration: true}
	p.RecordEvent(v)
	v.Initiator, v.Restore = qlog.InitiatorRemote, true
	p.RecordEvent(v)
	if p.peer.Load() != nil {
		t.Fatal("accepted local or resumed parameters")
	}
	v.Restore = false
	v.ActiveConnectionIDLimit = 4
	p.RecordEvent(v)
	if !strings.HasPrefix(p.summary(quic.ConnectionState{}), " disable_active_migration=true cid_limit=4 ") {
		t.Fatal("missing peer limits")
	}
	for err, want := range map[error]string{
		nil: "OK", errors.New("server disabled connection migration"): "PEER_MIGRATION_DISABLED",
		errors.New("server cannot initiate connection migration"): "ADD_PATH_ROLE",
		errors.New("192.0.2.1 private-token"):                     "ADD_PATH_INIT", net.ErrClosed: "ADD_PATH_CLOSED",
		context.DeadlineExceeded: "ADD_PATH_TIMEOUT", context.Canceled: "ADD_PATH_CANCELLED",
		os.ErrPermission: "ADD_PATH_DENIED",
	} {
		if hd5AddReason(err) != want {
			t.Fatal(want)
		}
	}
}

func TestHD531TerminalWrites(t *testing.T) {
	peer := netip.MustParseAddrPort("127.0.0.1:443")
	c := &hd5Carrier{dst: peer, done: make(chan struct{}), release: func(bool) error { return nil }}
	c.forward.Store(&hd5Direct{peer: peer}) // Even a formerly validated line is retired.
	if c.Close() != nil {
		t.Fatal("close")
	}
	if _, err := c.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(peer)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("late write")
	}
	raw, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(peer))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if hd5Socket(raw, peer) != "CONNECTED" || hd5Socket(raw, netip.MustParseAddrPort("127.0.0.1:444")) != "WRONG_PEER" {
		t.Fatal("socket")
	}
	_ = raw.Close()
	if hd5Socket(raw, peer) != "CLOSED" {
		t.Fatal("closed descriptor")
	}
}

type hd531Handover struct {
	nfConnectedUDPDialer
	checks int
}

func (d *hd531Handover) HandshakeNetworkGeneration() int64 {
	d.checks++
	if d.checks > 3 {
		return 2
	}
	return 1
}

func TestHD531OwnerChanged(t *testing.T) {
	l := hd5Fixture(t, "normal")
	l.opt.Dialer = &hd531Handover{}
	m := l.open(t)
	if m.WaitHandshake(t.Context()) == nil {
		t.Fatal("stale generation")
	}
	waitManaged(t, func() bool { return l.active.Load() == 0 })
	trace := l.logger.trace()
	for _, s := range []string{"network=STABLE", "stage=MIGRATION_BLOCKED", "reason=UNDERLAY_CHANGED", "network=CHANGED", "stage=TEMPORARY_H2_CLEANUP"} {
		if !strings.Contains(trace, s) {
			t.Fatal("missing", s, trace)
		}
	}
	if strings.Contains(trace, "stage=ADD_PATH") || strings.Contains(trace, "TEMPORARY_H2_RELEASED") || l.opens.Load() != 1 {
		t.Fatal(trace)
	}
}
