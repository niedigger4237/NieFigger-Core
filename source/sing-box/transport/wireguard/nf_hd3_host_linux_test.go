//go:build with_gvisor && with_quic && with_masque && nf_hd3_host && !android

package wireguard_test

import (
	"encoding/json"
	"io"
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
	for _, h2 := range []bool{true, false} {
		o, stack, server := wg.HDFixture(t)
		_, r := hdMasque(t, h2, o)
		inputs = append(inputs, map[string]any{"H2": h2, "Port": r.outerPort, "Pin": r.serverPin,
			"Peer": r.target.Port(), "Key": o.PrivateKey, "Public": o.Peers[0].PublicKey})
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
					t.Fatal("TCP exchange")
				}
			case <-time.After(time.Second):
				t.Fatal("missing exchange")
			}
			peer := server.AllowedIPs().LookupFromPacket(netip.Addr{}, o.Address[0].Addr(), nil)
			if peer == nil || peer.NFSessionGeneration() != 1 || r.initiations.Load() != 1 || r.data.Load() < 1 || r.active.Load() != 0 {
				t.Fatalf("h2=%v init=%d data=%d active=%d", h2, r.initiations.Load(), r.data.Load(), r.active.Load())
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
