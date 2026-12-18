package device

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Verify the actual UDP datagrams, not just the internal CPS buffers. The
// receiving socket is intentionally not a WireGuard server: no credentials,
// external network or authenticated handshake response is required here.
func TestNFAWGWireHandshakeSequence(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		for _, mode := range []string{"legacy", "dynamic", "generator_failure"} {
			t.Run(network+"/"+mode, func(t *testing.T) {
				address := "127.0.0.1:0"
				if network == "udp6" {
					address = "[::1]:0"
				}
				server, err := net.ListenPacket(network, address)
				if err != nil {
					if network == "udp6" {
						t.Skipf("IPv6 loopback unavailable: %v", err)
					}
					t.Fatal(err)
				}
				defer server.Close()
				ep := newTestEndpoint(t)
				defer ep.Close()
				_, remote := genKeypair(t)
				conf := "i1=<b 01020304>\ni2=<b 02030405>\ni3=<b 03040506>\ni4=<b 04050607>\ni5=<b 05060708>\n" +
					"s1=16\n" +
					fmt.Sprintf("public_key=%s\nendpoint=%s\nallowed_ip=10.70.0.2/32\n", hex.EncodeToString(remote[:]), server.LocalAddr())
				first := []byte{1, 2, 3, 4}
				if mode != "legacy" {
					conf = strings.TrimPrefix(conf, "i1=<b 01020304>\n")
				}
				if mode == "dynamic" {
					first = []byte("dynamic I1")
					ep.device.SetNieFiggerAWGInitialGenerator(func() ([]byte, error) { return first, nil })
				} else if mode == "generator_failure" {
					ep.device.SetNieFiggerAWGInitialGenerator(func() ([]byte, error) {
						return nil, errors.New("injected generation error")
					})
				}
				if err := setUAPI(t, ep.device, conf); err != nil {
					t.Fatal(err)
				}
				peer := ep.device.LookupPeer(remote)
				if peer == nil {
					t.Fatal("peer missing")
				}
				err = peer.SendHandshakeInitiation(false)
				if mode == "generator_failure" {
					if err == nil {
						t.Fatal("generation failure not reported")
					}
					if err := server.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
						t.Fatal(err)
					}
					if _, _, err := server.ReadFrom(make([]byte, 2048)); err == nil {
						t.Fatal("generation failure sent an unmasked handshake")
					} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
						t.Fatal(err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := server.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 2048)
				for i, want := range [][]byte{first, {2, 3, 4, 5}, {3, 4, 5, 6}, {4, 5, 6, 7}, {5, 6, 7, 8}} {
					n, _, err := server.ReadFrom(buf)
					if err != nil || !bytes.Equal(buf[:n], want) {
						t.Fatalf("I%d: got %x want %x: %v", i+1, buf[:n], want, err)
					}
				}
				n, _, err := server.ReadFrom(buf)
				if err != nil || n != 16+MessageInitiationSize {
					t.Fatalf("expected padded Noise initiation, got %d: %v", n, err)
				}
			})
		}
	}
}

// IPv6 payload round trips preserve address family and full plaintext across
// plain WireGuard, legacy CPS and dynamic-I1 handshakes.
func TestNFAWGWireIPv6Payload(t *testing.T) {
	for _, mode := range []string{"plain", "legacy", "dynamic"} {
		t.Run(mode, func(t *testing.T) {
			a, b := newTestEndpoint(t), newTestEndpoint(t)
			defer a.Close()
			defer b.Close()
			local, remote := net.ParseIP("fd00:70::1"), net.ParseIP("fd00:70::2")
			config := ""
			if mode != "plain" {
				config = "s1=16\ns2=12\ns3=16\ns4=16\ni1=<b 01020304>\ni2=<r 16>\ni3=<r 20>\ni4=<r 24>\ni5=<r 28>\n"
			}
			configA := config
			if mode == "dynamic" {
				configA = strings.Replace(configA, "i1=<b 01020304>\n", "", 1)
				a.device.SetNieFiggerAWGInitialGenerator(func() ([]byte, error) {
					return []byte("dynamic I1"), nil
				})
			}
			if err := setUAPI(t, a.device, configA+fmt.Sprintf(
				"public_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s/128\n",
				hex.EncodeToString(b.pub[:]), b.port, remote)); err != nil {
				t.Fatal(err)
			}
			if err := setUAPI(t, b.device, config+fmt.Sprintf(
				"public_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s/128\n",
				hex.EncodeToString(a.pub[:]), a.port, local)); err != nil {
				t.Fatal(err)
			}
			for _, size := range []int{0, 1, 15, 16, 17, 128, 1200} {
				packet := make([]byte, 40+size)
				packet[0] = 0x60
				packet[4], packet[5] = byte(size>>8), byte(size)
				packet[6], packet[7] = 59, 64
				copy(packet[8:24], local.To16())
				copy(packet[24:40], remote.To16())
				for i := range packet[40:] {
					packet[40+i] = byte(i)
				}
				a.tun.Inject(packet)
				if got, ok := b.tun.WaitReceived(5 * time.Second); !ok || !bytes.Equal(got, packet) {
					t.Fatalf("IPv6 A->B mismatch at payload size %d", size)
				}
				// The fake TUN may still be reading its input buffer.
				// UDP receipt does not establish a Go happens-before edge.
				reverse := append([]byte(nil), packet...)
				copy(reverse[8:24], remote.To16())
				copy(reverse[24:40], local.To16())
				b.tun.Inject(reverse)
				if got, ok := a.tun.WaitReceived(5 * time.Second); !ok || !bytes.Equal(got, reverse) {
					t.Fatalf("IPv6 B->A mismatch at payload size %d", size)
				}
			}
			// A uint16 overflow used to truncate an authenticated packet
			// advertising 65535 bytes to 39 bytes and deliver it to the TUN.
			bad := make([]byte, 41)
			bad[0], bad[4], bad[5], bad[6], bad[7] = 0x60, 0xff, 0xff, 59, 64
			copy(bad[8:24], local.To16())
			copy(bad[24:40], remote.To16())
			a.tun.Inject(bad)
			good := append([]byte(nil), bad...)
			good[4], good[5] = 0, 1
			a.tun.Inject(good)
			if got, ok := b.tun.WaitReceived(5 * time.Second); !ok || !bytes.Equal(got, good) {
				t.Fatal("malformed IPv6 payload delivered or valid traffic lost")
			}
			if got, ok := b.tun.WaitReceived(100 * time.Millisecond); ok {
				t.Fatalf("unexpected extra IPv6 packet of length %d", len(got))
			}
		})
	}
}
