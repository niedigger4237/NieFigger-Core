package device_test

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/device"
)

// The observer stores only local state enums, never peer keys or addresses.
// It does not call back into Device or block on a notification consumer.
type nfS22SessionObserver struct {
	mu          sync.Mutex
	transitions []device.PeerSessionState
	changed     chan struct{}
}

func nfS22NewSessionObserver() *nfS22SessionObserver {
	return &nfS22SessionObserver{changed: make(chan struct{}, 1)}
}

func (o *nfS22SessionObserver) observe(_ device.NoisePublicKey, state device.PeerSessionState) {
	o.mu.Lock()
	o.transitions = append(o.transitions, state)
	o.mu.Unlock()
	select {
	case o.changed <- struct{}{}:
	default:
	}
}

func (o *nfS22SessionObserver) snapshot() []device.PeerSessionState {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]device.PeerSessionState(nil), o.transitions...)
}

func (o *nfS22SessionObserver) waitState(t *testing.T, want device.PeerSessionState) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		states := o.snapshot()
		if len(states) != 0 && states[len(states)-1] == want {
			return
		}
		select {
		case <-o.changed:
		case <-timer.C:
			t.Fatalf("session state %v not observed; transitions=%v", want, o.snapshot())
		}
	}
}

func (o *nfS22SessionObserver) assertRetired(t *testing.T) {
	t.Helper()
	states := o.snapshot()
	established := false
	for i, state := range states {
		if i > 0 && state == states[i-1] {
			t.Fatalf("duplicate adjacent state transition: %v", states)
		}
		if state == device.PeerSessionEstablished {
			established = true
		}
	}
	if !established || len(states) == 0 || states[len(states)-1] != device.PeerSessionNone {
		t.Fatalf("expected established followed by retirement: %v", states)
	}
}

// Two ephemeral authenticated loopback peers only. A ready UDP bind is not
// evidence of an established session. Verify state changes during normal
// packet exchange and device shutdown; no proxy or external network is used.
func TestNFS22WireGuardLocalSessionObserver(t *testing.T) {
	serverPrivate, serverPublic := generateTestKeyPair(t)
	clientPrivate, clientPublic := generateTestKeyPair(t)
	serverObserver := nfS22NewSessionObserver()
	clientObserver := nfS22NewSessionObserver()

	server, serverTUN := nfS22LocalDeviceObserved(t, "nf-observer-server", serverPrivate, clientPublic, "10.0.0.2/32", serverObserver.observe)
	client, clientTUN := nfS22LocalDeviceObserved(t, "nf-observer-client", clientPrivate, serverPublic, "10.0.0.1/32", clientObserver.observe)

	for _, observer := range []*nfS22SessionObserver{serverObserver, clientObserver} {
		for _, state := range observer.snapshot() {
			if state == device.PeerSessionEstablished {
				t.Fatal("local bind startup incorrectly reported an established peer")
			}
		}
	}

	serverAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), devicePort(t, server))
	if err := client.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s", serverPublic, serverAddr)); err != nil {
		t.Fatal(err)
	}
	nfS20Transfer(t, clientTUN, serverTUN, "observer-local-request", false)
	nfS20Transfer(t, serverTUN, clientTUN, "observer-local-reply", true)
	clientObserver.waitState(t, device.PeerSessionEstablished)
	serverObserver.waitState(t, device.PeerSessionEstablished)
	nfS22WaitAggregate(t, client, true)
	nfS22WaitAggregate(t, server, true)

	// Stop both devices explicitly. The observer must report the local peer
	// session as gone rather than retain a stale "established" status.
	if err := client.Down(); err != nil {
		t.Fatal(err)
	}
	if err := server.Down(); err != nil {
		t.Fatal(err)
	}
	clientObserver.waitState(t, device.PeerSessionNone)
	serverObserver.waitState(t, device.PeerSessionNone)
	clientObserver.assertRetired(t)
	serverObserver.assertRetired(t)
	nfS22WaitAggregate(t, client, false)
	nfS22WaitAggregate(t, server, false)
	t.Log("S22A: authenticated peer established and retired on both local devices; no keys or endpoint values retained by observer")
}

func nfS22WaitAggregate(t *testing.T, d *device.Device, established bool) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		got := d.NFPeerSessionSnapshot()
		if got.Status == "sampled" && got.PeerCount == 1 {
			if established && got.Established == 1 && got.DeviceState == "up" {
				return
			}
			if !established && got.None == 1 && got.Established == 0 && got.DeviceState == "down" {
				return
			}
		}
		select {
		case <-tick.C:
		case <-timer.C:
			t.Fatalf("aggregate established=%t: last observation=%+v", established, got)
		}
	}
}
