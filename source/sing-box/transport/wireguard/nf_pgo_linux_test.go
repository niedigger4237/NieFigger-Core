//go:build nf_pgo_lab && with_gvisor

package wireguard

import (
	"bytes"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/sing-box/internal/nfbench"
	"github.com/sagernet/sing-tun"
)

func TestNFS65WireGuard(t *testing.T) {
	nfbench.Run(t, "wireguard", 3000, func(t *testing.T, size int) func(int) {
		e, server := clientPair(t)
		addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(clientTarget.Addr), Port: clientTarget.Port}
		peer, err := gonet.DialUDP(server.stack, &addr, nil, header.IPv4ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		client, err := e.DialContext(t.Context(), "udp", clientTarget)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		deadline := time.Now().Add(time.Minute)
		if err := peer.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := client.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		packet := bytes.Repeat([]byte{39}, size)
		back := make([]byte, size+1)
		return func(i int) {
			packet[0], packet[1] = byte(i), byte(i>>8)
			if n, err := client.Write(packet); n != size || err != nil {
				t.Fatal(i, n, err)
			}
			n, src, err := peer.ReadFrom(back)
			if err != nil || !bytes.Equal(back[:n], packet) {
				t.Fatal("request", i, n, err)
			}
			if n, err = peer.WriteTo(back[:n], src); n != size || err != nil {
				t.Fatal(i, n, err)
			}
			n, err = client.Read(back)
			if err != nil || !bytes.Equal(back[:n], packet) {
				t.Fatal("reply", i, n, err)
			}
		}
	})
}
