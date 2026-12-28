package device_test

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/device"
)

// An ephemeral test TUN and a silent localhost UDP receiver. The receiver
// has no WireGuard identity, never replies, and cannot authenticate.
// This is a bounded regression of the native device's local failure behavior,
// not an OS-wide packet leak check or a test of third-party connectivity.
func TestNFS26WireGuardUnavailablePeerNoPlaintext(t *testing.T) {
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	privateKey, _ := generateTestKeyPair(t)
	_, absentPublicKey := generateTestKeyPair(t)
	observer := nfS22NewSessionObserver()
	client, virtual := nfS22LocalDeviceObserved(t, "nf-unavailable-peer", privateKey, absentPublicKey,
		"10.0.0.1/32", observer.observe)
	if err := client.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s", absentPublicKey, sink.LocalAddr())); err != nil {
		t.Fatal(err)
	}
	if got := client.NFPeerSessionSnapshot(); got.Established != 0 {
		t.Fatalf("unexpected authenticated state before testing: %+v", got)
	}

	const marker = "nf-s26-synthetic-local-payload"
	packet := nfS20Packet(marker, false)
	select {
	case virtual.inbound <- packet:
	case <-time.After(5 * time.Second):
		t.Fatal("local test TUN could not enqueue synthetic packet")
	}

	// Observe actual wire datagrams before accepting the negative result,
	// so this test cannot trivially pass because nothing exercised the bind.
	if err := sink.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, _, err := sink.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("local receiver did not observe a datagram: %v", err)
	}
	assertOpaque := func(datagram []byte) {
		t.Helper()
		if len(datagram) == 0 || bytes.Contains(datagram, []byte(marker)) || bytes.Equal(datagram, packet) {
			t.Fatal("unexpected empty or plaintext datagram in unavailable-peer test")
		}
	}
	assertOpaque(buf[:n])

	// Check every additional datagram in a bounded observation window.
	// No response is sent, and no public address or route is involved.
	deadline := time.Now().Add(500 * time.Millisecond)
	if err := sink.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	count := 1
	for {
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				break
			}
			t.Fatal(err)
		}
		assertOpaque(buf[:n])
		count++
	}
	for _, state := range observer.snapshot() {
		if state == device.PeerSessionEstablished {
			t.Fatal("observer reported authentication without a responding peer")
		}
	}
	if got := client.NFPeerSessionSnapshot(); got.Established != 0 {
		t.Fatalf("snapshot falsely reported authentication: %+v", got)
	}
	select {
	case <-virtual.outbound:
		t.Fatal("unexpected plaintext delivery from silent local receiver")
	default:
	}

	if err := client.Down(); err != nil {
		t.Fatal(err)
	}
	nfS22WaitAggregate(t, client, false)
	for _, state := range observer.snapshot() {
		if state == device.PeerSessionEstablished {
			t.Fatal("unauthenticated state was promoted during retirement")
		}
	}
	t.Logf("observed %d local datagram(s), no synthetic plaintext marker, no established state", count)
}
