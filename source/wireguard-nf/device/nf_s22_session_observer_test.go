package device_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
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
	nfS37WriteWireGuardSample(t, "established", nfS22WaitAggregate(t, client, true))
	nfS22WaitAggregate(t, server, true)

	// Test-only synchronization with an independent local MASQUE fixture.
	// WireGuard's own endpoints, device and route-free test TUN are unchanged.
	if barrier := os.Getenv("NF_S26B_LOCAL_TEST_DIR"); barrier != "" {
		nfS26BMark(t, barrier, "wireguard_ready")
		nfS26BWait(t, barrier, "masque_ready")
		nfS26BWait(t, barrier, "masque_closed")
		nfS22WaitAggregate(t, client, true)
		nfS22WaitAggregate(t, server, true)
		nfS20Transfer(t, clientTUN, serverTUN, "independent-local-request-after-other-close", false)
		nfS20Transfer(t, serverTUN, clientTUN, "independent-local-reply-after-other-close", true)
		nfS22WaitAggregate(t, client, true)
		nfS22WaitAggregate(t, server, true)
		nfS26BMark(t, barrier, "wireguard_after_other_close")
		t.Log("S26B: independent authenticated WireGuard fixture sampled and exchanged both test packets after unrelated MASQUE fixture closed")
	}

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
	nfS37WriteWireGuardSample(t, "retired", nfS22WaitAggregate(t, client, false))
	nfS22WaitAggregate(t, server, false)
	t.Log("S22A: authenticated peer established and retired on both local devices; no keys or endpoint values retained by observer")
}

func nfS22WaitAggregate(t *testing.T, d *device.Device, established bool) device.NFPeerSessionSnapshot {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		got := d.NFPeerSessionSnapshot()
		if got.Status == "sampled" && got.PeerCount == 1 {
			if established && got.Established == 1 && got.DeviceState == "up" {
				return got
			}
			if !established && got.None == 1 && got.Established == 0 && got.DeviceState == "down" {
				return got
			}
		}
		select {
		case <-tick.C:
		case <-timer.C:
			t.Fatalf("aggregate established=%t: last observation=%+v", established, got)
		}
	}
}

// These markers coordinate two independent test processes in a fresh CI-only
// directory. They never influence a transport, endpoint, or packet path.
func nfS26BMark(t *testing.T, dir, marker string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, marker), []byte("ready\n"), 0600); err != nil {
		t.Fatalf("local fixture marker %s: %v", marker, err)
	}
}

func nfS26BWait(t *testing.T, dir, marker string) {
	t.Helper()
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatalf("local fixture marker %s: %v", marker, err)
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for independent fixture marker %s", marker)
		}
	}
}

// nfS37WriteWireGuardSample records only aggregate counts already verified by
// the native loopback fixture. Native snapshots have no TransportReady field.
func nfS37WriteWireGuardSample(t *testing.T, phase string, snapshot device.NFPeerSessionSnapshot) {
	t.Helper()
	dir := os.Getenv("NF_S37_OBSERVATION_DIR")
	if dir == "" {
		return
	}
	data, err := json.Marshal(map[string]any{
		"Status":      snapshot.Status,
		"DeviceState": snapshot.DeviceState,
		"PeerCount":   snapshot.PeerCount,
		"None":        snapshot.None,
		"Handshaking": snapshot.Handshaking,
		"Established": snapshot.Established,
		"Expired":     snapshot.Expired,
		"Unknown":     snapshot.Unknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wireguard-"+phase+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}
