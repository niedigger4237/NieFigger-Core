package device_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
)

// A userspace test TUN that observes received plaintext in memory. It does
// not configure OS interfaces, routes, real VPN profiles or external peers.
type nfS20CaptureTUN struct {
	*testTUN
	outbound chan []byte
}

func (t *nfS20CaptureTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, buf := range bufs {
		packet := append([]byte(nil), buf[offset:]...)
		select {
		case t.outbound <- packet:
		case <-t.done:
			return i, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func nfS20LocalDevice(t *testing.T, name, privateKey, peerKey, allowed string) (*device.Device, *nfS20CaptureTUN) {
	t.Helper()
	return nfS22LocalDeviceObserved(t, name, privateKey, peerKey, allowed, nil)
}

// Install an optional read-only observer before peer creation and startup.
func nfS22LocalDeviceObserved(t *testing.T, name, privateKey, peerKey, allowed string, observer device.PeerSessionStateFunc) (*device.Device, *nfS20CaptureTUN) {
	t.Helper()
	virtual := &nfS20CaptureTUN{
		testTUN: &testTUN{
			name: name,
			inbound: make(chan []byte, 16),
			events: make(chan tun.Event, 1),
			done: make(chan struct{}),
		},
		outbound: make(chan []byte, 16),
	}
	d := device.NewDevice(context.Background(), virtual, conn.NewStdNetBind(nil), device.NewLogger(device.LogLevelError, name+": "), 0, 0, true)
	t.Cleanup(d.Close)
	if observer != nil {
		d.SetSessionStateFunc(observer)
	}
	if err := d.IpcSet("private_key=" + privateKey + "\npublic_key=" + peerKey + "\nallowed_ip=" + allowed); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	return d, virtual
}

func nfS20Packet(marker string, reverse bool) []byte {
	packet := append(buildTestPacket(), []byte(marker)...)
	if reverse {
		copy(packet[12:16], []byte{10, 0, 0, 1})
		copy(packet[16:20], []byte{10, 0, 0, 2})
	}
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	binary.BigEndian.PutUint16(packet[24:26], uint16(len(packet)-20))
	return packet
}

func nfS20Transfer(t *testing.T, src, dst *nfS20CaptureTUN, payload string, reverse bool) {
	t.Helper()
	packet := nfS20Packet(payload, reverse)
	select {
	case src.inbound <- packet:
	case <-time.After(5*time.Second):
		t.Fatal("local test TUN could not enqueue packet")
	}
	timeout := time.NewTimer(5*time.Second)
	defer timeout.Stop()
	for {
		select {
		case got := <-dst.outbound:
			if bytes.Equal(got, packet) {
				return
			}
		case <-timeout.C:
			t.Fatalf("local test TUN did not receive %q", payload)
		}
	}
}

func nfS20HandshakeStamp(t *testing.T, d *device.Device) string {
	t.Helper()
	config, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var sec, nsec string
	for _, line := range strings.Split(config, "\n") {
		if value, found := strings.CutPrefix(line, "last_handshake_time_sec="); found {
			sec = value
		}
		if value, found := strings.CutPrefix(line, "last_handshake_time_nsec="); found {
			nsec = value
		}
	}
	if sec == "" || sec == "0" || nsec == "" {
		t.Fatal("missing authenticated handshake timestamp")
	}
	return sec + ":" + nsec
}

// Exercise ordinary WireGuard UDP rebinding exclusively between two ephemeral
// loopback peers. Only their local socket ownership changes; no third-party
// tunnel, proxy, public server, or real network filtering is involved.
func TestNFS20WireGuardLoopbackRoaming(t *testing.T) {
	serverPrivate, serverPublic := generateTestKeyPair(t)
	clientPrivate, clientPublic := generateTestKeyPair(t)
	server, serverTUN := nfS20LocalDevice(t, "nf-local-server", serverPrivate, clientPublic, "10.0.0.2/32")
	client, clientTUN := nfS20LocalDevice(t, "nf-local-client", clientPrivate, serverPublic, "10.0.0.1/32")
	loopback := netip.MustParseAddr("127.0.0.1")
	serverAddr := netip.AddrPortFrom(loopback, devicePort(t, server))
	oldPort := devicePort(t, client)
	if err := client.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s", serverPublic, serverAddr)); err != nil {
		t.Fatal(err)
	}
	nfS20Transfer(t, clientTUN, serverTUN, "initial-local-request", false)
	waitForEndpoint(t, server, netip.AddrPortFrom(loopback, oldPort), 5*time.Second)
	nfS20Transfer(t, serverTUN, clientTUN, "initial-local-reply", true)
	clientBefore := nfS20HandshakeStamp(t, client)
	serverBefore := nfS20HandshakeStamp(t, server)

	// Request a different ephemeral local UDP port using the existing native
	// bind lifecycle. Do not restart the device or manually expire keypairs.
	var newPort uint16
	for i := 0; i < 3; i++ {
		if err := client.IpcSet("listen_port=0"); err != nil {
			t.Fatal(err)
		}
		newPort = devicePort(t, client)
		if newPort != oldPort {
			break
		}
	}
	if newPort == 0 || newPort == oldPort {
		t.Fatal("could not allocate a different ephemeral local port")
	}
	nfS20Transfer(t, clientTUN, serverTUN, "rebound-local-request", false)
	waitForEndpoint(t, server, netip.AddrPortFrom(loopback, newPort), 5*time.Second)
	nfS20Transfer(t, serverTUN, clientTUN, "rebound-local-reply", true)
	if got := nfS20HandshakeStamp(t, client); got != clientBefore {
		t.Fatal("client performed a new handshake during the local socket rebind")
	}
	if got := nfS20HandshakeStamp(t, server); got != serverBefore {
		t.Fatal("server performed a new handshake during the local socket rebind")
	}
}
