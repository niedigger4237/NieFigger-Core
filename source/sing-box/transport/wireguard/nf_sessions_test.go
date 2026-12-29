//go:build with_gvisor

package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

func clientOptions(t *testing.T) EndpointOptions {
	t.Helper()
	key := func(b byte) string { var k [32]byte; k[0] = b; return base64.StdEncoding.EncodeToString(k[:]) }
	return EndpointOptions{
		Context: t.Context(), Logger: log.NewNOPFactory().Logger(), Workers: 1,
		Dialer:      &nfOwnerLoopbackDialer{network: "udp4", addr: "127.0.0.1:0"},
		NFLazyBuild: true, NFManagedClient: true, PrivateKey: key(9),
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.0.1/32")},
		Peers:   []PeerOptions{{Endpoint: M.ParseSocksaddr("127.0.0.1:4444"), PublicKey: key(17), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.80.0.2/32")}}},
	}
}

var clientTarget = M.ParseSocksaddr("10.80.0.2:18888")

func startClient(t *testing.T, o EndpointOptions) *Endpoint {
	t.Helper()
	e, err := NewEndpoint(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, post := range []bool{false, true} {
		if err = e.Start(post); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestNFS44Admission(t *testing.T) {
	for i, change := range []func(*EndpointOptions){
		func(o *EndpointOptions) { o.NFLazyBuild = false },
		func(o *EndpointOptions) { o.NFHasDetour = true },
		func(o *EndpointOptions) { o.System = true },
		func(o *EndpointOptions) { o.DisablePauses = true },
		func(o *EndpointOptions) { o.NFChainPeerCounter = "lower" },
		func(o *EndpointOptions) { o.Amnezia = &AmneziaOptions{} },
		func(o *EndpointOptions) { o.Transport = TransportProtonStealth },
		func(o *EndpointOptions) { o.Transport = TransportProtonTCP },
		func(o *EndpointOptions) { o.Peers[0].Reserved = []byte{1, 2, 3} },
		func(o *EndpointOptions) { o.Peers[0].PersistentKeepaliveInterval = 5 },
	} {
		o := clientOptions(t)
		change(&o)
		if e, err := NewEndpoint(o); err == nil {
			e.Close()
			t.Fatalf("admitted %d", i)
		}
	}
}

func TestNFS44Sessions(t *testing.T) {
	e := startClient(t, clientOptions(t))
	ctx, cancel := context.WithCancel(t.Context())
	conn, err := e.DialContext(ctx, "udp", clientTarget)
	if err != nil {
		t.Fatal(err)
	}
	cancel() // cancellation after publication does not own the connection
	packet, err := e.ListenPacket(t.Context(), clientTarget)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(net.PacketConn); !ok {
		t.Fatal("lost UDP interface")
	}
	if err = e.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	if e.ClientUsage() != (ClientUsage{UDP: 2}) {
		t.Fatal("quiet UDP lost")
	}
	if _, err = e.DialContext(ctx, "tcp", clientTarget); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err = e.DialContext(t.Context(), "bogus", clientTarget); err == nil {
		t.Fatal("invalid dial succeeded")
	}
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() { _ = conn.Close() })
	}
	wg.Wait()
	if len(e.managed.live) != 1 || e.managed.opening != 0 {
		t.Fatal("wrong release count")
	}
	for range 16 {
		wg.Go(func() { _ = e.Close() })
	}
	wg.Wait()
	if len(e.managed.live) != 0 {
		t.Fatal("packet leaked")
	}
	_ = packet.Close()
	if _, err = e.ListenPacket(t.Context(), clientTarget); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestNFS44ClosePending(t *testing.T) {
	e := startClient(t, clientOptions(t))
	ctx, finish, err := e.BeginDial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.Close() }()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		finish()
		t.Fatal("pending dial not canceled")
	}
	a, b := net.Pipe()
	defer b.Close()
	_, err = e.publish(ctx, a, true)
	finish()
	finish()
	if !errors.Is(err, net.ErrClosed) {
		t.Fatal("published late result", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if _, err = b.Write([]byte{1}); err == nil {
		t.Fatal("leaked late socket")
	}
}
