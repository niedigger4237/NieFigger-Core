//go:build with_gvisor

package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNFS39LazyAdmission(t *testing.T) {
	if err := validateLazyBuild(EndpointOptions{System: true}); err != nil {
		t.Fatal("default changed")
	}
	for _, change := range []func(*EndpointOptions){
		func(o *EndpointOptions) { o.ListenPort = 4444 },
		func(o *EndpointOptions) { o.System = true },
		func(o *EndpointOptions) { o.Peers[0].PersistentKeepaliveInterval = 1 },
		func(o *EndpointOptions) { o.Peers[0].Endpoint = M.ParseSocksaddr("example.invalid:4444") },
		func(o *EndpointOptions) { o.NFHasDetour = true },
		func(o *EndpointOptions) { o.Amnezia = new(AmneziaOptions) },
		func(o *EndpointOptions) { o.Transport = TransportProtonTCP },
		func(o *EndpointOptions) { o.Peers = nil },
	} {
		o := EndpointOptions{NFLazyBuild: true, Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("127.0.0.1:4444")}}}
		change(&o)
		if validateLazyBuild(o) == nil {
			t.Fatal("admitted unsupported configuration")
		}
	}
}

func TestNFS39LazyBuild(t *testing.T) {
	for _, use := range []bool{false, true} {
		dialer := &nfOwnerLoopbackDialer{network: "udp4", addr: "127.0.0.1:0"}
		key := func(b byte) string { var k [32]byte; k[0] = b; return base64.StdEncoding.EncodeToString(k[:]) }
		e, err := NewEndpoint(EndpointOptions{
			Context: t.Context(), Logger: log.NewNOPFactory().Logger(), Dialer: dialer, NFLazyBuild: true, Workers: 1, PrivateKey: key(9),
			Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}, Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("127.0.0.1:4444"), PublicKey: key(17), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e.Close() })
		if err = e.Start(false); err != nil {
			t.Fatal(err)
		}
		if e.EnsureTransport(t.Context()) == nil {
			t.Fatal("started before post-start")
		}
		if err = e.Start(true); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if !errors.Is(e.EnsureTransport(ctx), context.Canceled) {
			t.Fatal("canceled build")
		}
		if !e.LazyPreferredAddress(netip.MustParseAddr("10.0.0.2")) || e.LazyPreferredAddress(netip.MustParseAddr("10.0.0.3")) {
			t.Fatal("route changed")
		}
		if e.TransportReady() || e.device != nil || dialer.calls.Load() != 0 {
			t.Fatal("allocated before first use")
		}
		var wg sync.WaitGroup
		if use {
			for range 32 {
				wg.Go(func() {
					if err := e.EnsureTransport(t.Context()); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if !e.TransportReady() || e.device == nil {
				t.Fatal("device not published")
			}
			deadline := time.Now().Add(3 * time.Second)
			for dialer.calls.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if dialer.calls.Load() != 1 {
				t.Fatalf("socket opens %d", dialer.calls.Load())
			}
		}
		for range 16 {
			wg.Go(func() {
				if err := e.Close(); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if e.TransportReady() || e.device != nil || e.EnsureTransport(t.Context()) == nil {
			t.Fatal("reopened after close")
		}
		t.Logf("used=%v UDP listener creations=%d", use, dialer.calls.Load())
	}
}
