package wireguard

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/wireguard-go/conn"
)

func TestNFPatch0025ChainClientBindCounters(t *testing.T) {
	registry := chainstats.NewRegistry()
	counter := registry.Register("wg")
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer server.Close()
	server.SetDeadline(time.Now().Add(3*time.Second))
	endpoint := remoteEndpoint(netip.MustParseAddrPort(server.LocalAddr().String()))
	bind := &ClientBind{done:make(chan struct{}), chainCounter:counter}
	// Recreate the underlying socket twice; the counter remains scoped
	// to the endpoint, not the socket or a particular handshake.
	for i:=0; i<2; i++ {
		client, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil { t.Fatal(err) }
		client.SetDeadline(time.Now().Add(3*time.Second))
		bind.conn.Store(&wireConn{PacketConn:client, done:make(chan struct{})})
		if err = bind.Send([][]byte{[]byte("xxabc"), []byte("xxde")}, endpoint, 2); err != nil { client.Close(); t.Fatal(err) }
		for _, expected := range []string{"abc","de"} {
			buf := make([]byte, 16)
			n, _, readErr := server.ReadFrom(buf)
			if readErr != nil || string(buf[:n]) != expected { client.Close(); t.Fatalf("send: %q %v", buf[:n], readErr) }
		}
		if _, err = server.WriteTo([]byte("hello"), client.LocalAddr()); err != nil { client.Close(); t.Fatal(err) }
		packets := [][]byte{make([]byte, 16)}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		n, err := bind.receive(packets, sizes, eps)
		if err != nil || n != 1 || sizes[0] != 5 || string(packets[0][:sizes[0]]) != "hello" { client.Close(); t.Fatalf("receive: %d %v", n, err) }
		bind.conn.Load().Close()
	}
	if got := registry.Snapshot()["wg"]; got != (chainstats.Bytes{RX:10, TX:10}) { t.Fatal(got) }
}
