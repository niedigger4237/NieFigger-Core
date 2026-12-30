//go:build with_gvisor && with_quic && with_masque && nf_hd3_host && !android

package wireguard_test

import (
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	wg "github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing-tun"
)

// Test-only AVD gateway maps 10.0.2.2 to the runner's loopback. Keep all
// generated private test inputs in a runner temp file, never in logs or APKs.
func TestHD3Host(t *testing.T) {
	file := os.Getenv("HD3_FIXTURE")
	if file == "" {
		t.Fatal("missing temporary fixture path")
	}
	hdVirtual = netip.MustParseAddr("10.0.2.2")
	var inputs []map[string]any
	var verify []func()
	for index, h2 := range []bool{true, false, true} {
		o, stack, server := wg.HDFixture(t)
		_, r := hdMasqueServer(t, h2, o)
		drop := index == 2
		port := r.target.Port()
		if drop {
			// Only the CONNECT-IP path reaches this peer. The direct UDP
			// endpoint counts the challenge and deliberately sends no reply.
			sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { sink.Close() })
			port = uint16(sink.LocalAddr().(*net.UDPAddr).Port)
			r.advertisedPort.Store(uint32(port))
			verify = append(verify, func() {
				var b [2048]byte
				sink.SetReadDeadline(time.Now().Add(time.Second))
				n, _, err := sink.ReadFrom(b[:])
				// Empty transport keepalives are not proof of a challenge.
				for err == nil && n == 32 && b[0] == 4 {
					n, _, err = sink.ReadFrom(b[:])
				}
				if err != nil || n <= 32 || b[0] != 4 || r.initiations.Load() != 1 || r.data.Load() == 0 || r.connects.Load() != 1 || r.active.Load() != 0 {
					t.Errorf("HD3_CHECK drop seen=%t init=%d data=%d connects=%d active=%d", err == nil && n > 32 && b[0] == 4, r.initiations.Load(), r.data.Load(), r.connects.Load(), r.active.Load())
					return
				}
				t.Log("direct_drop_seen helper_active=0")
			})
		}
		inputs = append(inputs, map[string]any{"Drop": drop, "H2": h2, "Port": r.outerPort, "Pin": r.serverPin,
			"Peer": port, "Key": o.PrivateKey, "Public": o.Peers[0].PublicKey})
		if drop {
			continue
		}
		ip := netip.MustParseAddr("10.80.0.2")
		addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(ip), Port: 18888}
		listener, err := gonet.ListenTCP(stack.HDStack(), addr, header.IPv4ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		done := make(chan error, 1)
		go func() {
			c, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			_, err = io.CopyN(c, c, 1024)
			done <- err
		}()
		verify = append(verify, func() {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal("HD3_CHECK TCP exchange")
				}
			case <-time.After(time.Second):
				t.Fatal("HD3_CHECK missing exchange")
			}
			peer := server.AllowedIPs().LookupFromPacket(netip.Addr{}, o.Address[0].Addr(), nil)
			if peer == nil || peer.NFSessionGeneration() != 1 || r.initiations.Load() != 1 || r.data.Load() < 1 || r.connects.Load() != 1 || r.active.Load() != 0 {
				var generation uint64
				if peer != nil {
					generation = peer.NFSessionGeneration()
				}
				t.Errorf("HD3_CHECK h2=%v generation=%d init=%d data=%d connects=%d active=%d", h2, generation, r.initiations.Load(), r.data.Load(), r.connects.Load(), r.active.Load())
				return
			}
			t.Logf("H2=%v peer_generation=1 initiations=1 tcp=1024 helper_active=0", h2)
		})
	}
	data, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	if os.WriteFile(file+".tmp", data, 0600) != nil || os.Rename(file+".tmp", file) != nil {
		t.Fatal("fixture write")
	}
	for i := 0; i < 600; i++ {
		if _, err := os.Stat(file + ".done"); err == nil {
			for _, check := range verify {
				check()
			}
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("AVD did not finish")
}
