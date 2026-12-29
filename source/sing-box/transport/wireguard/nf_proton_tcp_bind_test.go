package wireguard

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/chainstats"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

type protonTestDialer struct {
	N.Dialer
	dial func(context.Context, string, M.Socksaddr) (net.Conn, error)
	calls atomic.Int32
}

func (d *protonTestDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	d.calls.Add(1)
	return d.dial(ctx, network, dest)
}

func TestNFProtonTCPBindRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer ln.Close()
	endpoint := netip.MustParseAddrPort(ln.Addr().String())
	d := &protonTestDialer{dial: func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dest.String())
	}}
	reg := chainstats.NewRegistry()
	b, err := newProtonTCPBind(t.Context(), d, endpoint, reg.Register("proton"))
	if err != nil { t.Fatal(err) }
	defer b.Close()
	ep, err := b.ParseEndpoint(endpoint.String())
	if err != nil { t.Fatal(err) }
	fns, _, err := b.Open(0)
	if err != nil { t.Fatal(err) }
	if _, _, err := b.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) { t.Fatal(err) }
	serverDone := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil { serverDone <- err; return }
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3*time.Second))
		var codec protonTCPCodec
		for i := 0; i < 2; i++ {
			p := make([]byte, 128)
			n, err := codec.ReadPacket(c, p)
			if err == nil { err = codec.WritePacket(c, p[:n]) }
			if err != nil { serverDone <- err; return }
		}
		serverDone <- nil
	}()
	for i := 0; i < 2; i++ {
		want := protonTestData(17, uint64(i))
		p := append([]byte{1, 2}, want...)
		if err := b.Send([][]byte{p}, ep, 2); err != nil { t.Fatal(err) }
		bufs := [][]byte{make([]byte, 128)}
		sizes, eps := make([]int, 1), make([]conn.Endpoint, 1)
		n, err := fns[0](bufs, sizes, eps)
		if n != 1 || err != nil || !bytes.Equal(bufs[0][:sizes[0]], want) || eps[0] != ep { t.Fatalf("receive %d %v", n, err) }
	}
	if err := <-serverDone; err != nil { t.Fatal(err) }
	if d.calls.Load() != 1 { t.Fatal("duplicate TCP connection") }
	if got := reg.Snapshot()["proton"]; got != (chainstats.Bytes{RX:96, TX:96}) { t.Fatal(got) }
	if err := b.Send([][]byte{{1,2}}, ep, 3); !errors.Is(err, errProtonTCPFrame) { t.Fatal(err) }
	if _, err := b.ParseEndpoint("127.0.0.1:1"); err == nil { t.Fatal("accepted a different peer") }
	if err := b.Close(); err != nil { t.Fatal(err) }
	if _, err := fns[0]([][]byte{make([]byte, 128)}, make([]int, 1), make([]conn.Endpoint, 1)); !errors.Is(err, net.ErrClosed) { t.Fatal(err) }
}

func TestNFProtonTCPBindCloseCancelsDial(t *testing.T) {
	started := make(chan struct{})
	d := &protonTestDialer{dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	b, err := newProtonTCPBind(t.Context(), d, netip.MustParseAddrPort("127.0.0.1:443"), nil)
	if err != nil { t.Fatal(err) }
	defer b.Close()
	fns, _, err := b.Open(0)
	if err != nil { t.Fatal(err) }
	done := make(chan error, 1)
	go func() { _, err := fns[0]([][]byte{make([]byte, 128)}, make([]int, 1), make([]conn.Endpoint, 1)); done <- err }()
	select { case <-started: case <-time.After(time.Second): t.Fatal("dial did not start") }
	_ = b.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) { t.Fatal(err) }
	case <-time.After(time.Second): t.Fatal("receiver blocked after Close")
	}
}

func TestNFProtonTCPBindReconnectAndGeneration(t *testing.T) {
	clients := make(chan net.Conn, 2)
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	clients <- c1
	clients <- c2
	d := &protonTestDialer{dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		select { case c := <-clients: return c, nil; case <-ctx.Done(): return nil, ctx.Err() }
	}}
	b, err := newProtonTCPBind(t.Context(), d, netip.MustParseAddrPort("127.0.0.1:443"), nil)
	if err != nil { t.Fatal(err) }
	defer b.Close()
	fns, _, err := b.Open(0)
	if err != nil { t.Fatal(err) }
	receive := func(fn conn.ReceiveFunc) (int, error) {
		return fn([][]byte{make([]byte, 128)}, make([]int, 1), make([]conn.Endpoint, 1))
	}
	_ = s1.Close()
	if n, err := receive(fns[0]); n != 0 || err != nil { t.Fatalf("recoverable EOF: %d %v", n, err) }
	serverDone := make(chan error, 1)
	go func() {
		var codec protonTCPCodec
		_ = s2.SetDeadline(time.Now().Add(2*time.Second))
		serverDone <- codec.WritePacket(s2, protonTestData(1, 0))
	}()
	if n, err := receive(fns[0]); n != 1 || err != nil { t.Fatalf("reconnect %d %v", n, err) }
	if err := <-serverDone; err != nil { t.Fatal(err) }
	if d.calls.Load() != 2 { t.Fatal(d.calls.Load()) }
	_ = b.Close()
	if _, _, err := b.Open(0); err != nil { t.Fatal(err) }
	if _, err := receive(fns[0]); !errors.Is(err, net.ErrClosed) { t.Fatal("old receiver accessed new generation", err) }
}
