//go:build with_gvisor && !android

package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

func (w *stackDevice) HDStack() *stack.Stack { return w.stack }

func hdTarget(port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(clientTarget.Addr), Port: port}
}

func HDFixture(t *testing.T) (EndpointOptions, *stackDevice, *device.Device) {
	t.Helper()
	o, stack, server := localPairOptions(t)
	o.NFLazyBuild = false
	o.NFManagedClient = false
	o.NFIdleSuspend = 0
	o.NFIdleTeardown = 0
	o.Dialer = &nfOwnerLoopbackDialer{network: "udp4", addr: "127.0.0.1:0"}
	o.NFHandshakeDetour = &HandshakeDetour{
		Helper:   (&nfOwnerLoopbackDialer{network: "udp4", addr: "127.0.0.2:0"}).ListenPacket,
		ProbeDNS: clientTarget.Addr, Timeout: 4 * time.Second,
	}
	a := hdTarget(53)
	udp, err := gonet.DialUDP(stack.stack, &a, nil, header.IPv4ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { udp.Close(); <-done })
	go func() {
		defer close(done)
		var buf [1500]byte
		for {
			n, src, err := udp.ReadFrom(buf[:])
			if err != nil {
				return
			}
			var q dns.Msg
			if q.Unpack(buf[:n]) != nil || len(q.Question) != 1 {
				continue
			}
			resp := new(dns.Msg).SetRcode(&q, dns.RcodeNameError)
			p, _ := resp.Pack()
			if _, err = udp.WriteTo(p, src); err != nil {
				return
			}
		}
	}()
	return o, stack, server
}

func HDEndpoint(t *testing.T, o EndpointOptions) *Endpoint {
	t.Helper()
	e, err := NewEndpoint(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if err = e.Start(false); err != nil {
		t.Fatal(err)
	}
	if err = e.Start(true); err != nil {
		t.Fatal(err)
	}
	if _, err = e.DialContext(t.Context(), "udp", clientTarget); err == nil || e.TransportReady() {
		t.Fatal("published before proof")
	}
	return e
}

func HDExchange(t *testing.T, e *Endpoint, stack *stackDevice) {
	t.Helper()
	a := hdTarget(clientTarget.Port)
	udp, err := gonet.DialUDP(stack.stack, &a, nil, header.IPv4ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err = e.challenge(ctx); err != nil {
		t.Fatal("DNS", err)
	}
	deadline, _ := ctx.Deadline()
	u, err := e.DialContext(ctx, "udp", clientTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	udp.SetDeadline(deadline)
	u.SetDeadline(deadline)
	var data [8]byte
	if _, err = u.Write([]byte("udp")); err != nil {
		t.Fatal(err)
	}
	n, src, err := udp.ReadFrom(data[:])
	if err != nil || string(data[:n]) != "udp" {
		t.Fatal("UDP request", err)
	}
	if _, err = udp.WriteTo([]byte("ack"), src); err != nil {
		t.Fatal(err)
	}
	if n, err = u.Read(data[:]); err != nil || string(data[:n]) != "ack" {
		t.Fatal("UDP response", err)
	}
	l, err := gonet.ListenTCP(stack.stack, a, header.IPv4ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := e.DialContext(ctx, "tcp", clientTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(deadline)
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetDeadline(deadline)
	if _, err = c.Write([]byte("tcp")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(s, data[:3]); err != nil || string(data[:3]) != "tcp" {
		t.Fatal("TCP request", err)
	}
	if _, err = s.Write([]byte("ack")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(c, data[:3]); err != nil || string(data[:3]) != "ack" {
		t.Fatal("TCP response", err)
	}
}

func TestHD2Continuity(t *testing.T) {
	o, stack, server := HDFixture(t)
	e := HDEndpoint(t, o)
	if err := e.StartDetour(t.Context()); err != nil {
		t.Fatal(err)
	}
	HDExchange(t, e, stack)
	remote := server.AllowedIPs().LookupFromPacket(o.Address[0].Addr(), o.Address[0].Addr(), nil)
	if !e.TransportReady() || e.Lookup(clientTarget.Addr).NFSessionGeneration() != 1 || remote == nil || remote.NFSessionGeneration() != 1 {
		t.Fatal("expected generation one at both peers")
	}
	if err := e.BindUpdate(); err == nil || e.TransportReady() {
		t.Fatal("network change reused socket")
	}
}

type hdFaultDialer struct {
	*nfOwnerLoopbackDialer
	mode   string
	direct chan struct{}
	closed atomic.Int32
}
type hdFaultSocket struct {
	net.PacketConn
	owner *hdFaultDialer
}

func (d *hdFaultDialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	if d.mode == "unreachable" {
		return nil, errors.New("unreachable")
	}
	c, err := d.nfOwnerLoopbackDialer.ListenPacket(ctx, dst)
	if err != nil {
		return nil, err
	}
	return &hdFaultSocket{c, d}, nil
}
func (s *hdFaultSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	first := true
	for {
		_, _, err := s.PacketConn.ReadFrom(b)
		if first && err == nil {
			close(s.owner.direct)
			first = false
		}
		if err != nil {
			return 0, nil, err
		}
	}
}
func (s *hdFaultSocket) Close() error { s.owner.closed.Add(1); return s.PacketConn.Close() }

func TestHD2Stop(t *testing.T) {
	for _, mode := range []string{"masque", "unreachable", "lost-return", "cancel", "network", "close", "rekey"} {
		t.Run(mode, func(t *testing.T) {
			o, _, _ := HDFixture(t)
			d := &hdFaultDialer{nfOwnerLoopbackDialer: o.Dialer.(*nfOwnerLoopbackDialer), mode: mode, direct: make(chan struct{})}
			o.Dialer = d
			o.NFHandshakeDetour.Timeout = time.Second
			if mode == "masque" {
				o.NFHandshakeDetour.Helper = func(context.Context, M.Socksaddr) (net.PacketConn, error) { return nil, net.ErrClosed }
			}
			e := HDEndpoint(t, o)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- e.StartDetour(ctx) }()
			switch mode {
			case "cancel", "network", "close", "rekey":
				select {
				case <-d.direct:
				case err := <-result:
					t.Fatal("early", err)
				}
				switch mode {
				case "rekey":
					peer := e.allowedIPs.LookupFromPacket(o.Address[0].Addr(), clientTarget.Addr, nil)
					peer.ExpireCurrentKeypairs()
					if err := peer.SendHandshakeInitiation(false); err == nil {
						t.Fatal("allowed a new direct handshake before proof")
					}
				case "cancel":
					cancel()
				case "network":
					_ = e.BindUpdate()
				default:
					var wg sync.WaitGroup
					for range 12 {
						wg.Go(func() { _ = e.Close() })
					}
					wg.Wait()
				}
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("published failed transition")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("stuck")
			}
			if e.TransportReady() || e.StartDetour(t.Context()) == nil {
				t.Fatal("stale publication")
			}
			if mode != "masque" && mode != "unreachable" && d.closed.Load() != 1 {
				t.Fatal("socket closes", d.closed.Load())
			}
			if mode == "masque" && d.calls.Load() != 0 {
				t.Fatal("direct fallback")
			}
		})
	}
}

func (e *Endpoint) HDDirectAddr() *net.UDPAddr {
	b := e.hd.bind
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.direct.LocalAddr().(*net.UDPAddr)
}

func TestHD2RekeyAfterCommit(t *testing.T) {
	o, _, server := HDFixture(t)
	o.Peers[0].PersistentKeepaliveInterval = 1
	e := HDEndpoint(t, o)
	results := make(chan error, 12)
	for range cap(results) {
		go func() { results <- e.StartDetour(t.Context()) }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if o.Dialer.(*nfOwnerLoopbackDialer).calls.Load() != 1 {
		t.Fatal("multiple direct sockets")
	}
	peer := e.Lookup(clientTarget.Addr)
	remote := server.AllowedIPs().LookupFromPacket(o.Address[0].Addr(), o.Address[0].Addr(), nil)
	if peer == nil || remote == nil || peer.NFSessionGeneration() != 1 {
		t.Fatal("initial session")
	}
	peer.SendKeepalive()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err := e.challenge(ctx); err != nil {
		t.Fatal(err)
	}
	// Exercise the normal rekey path without changing device timer constants.
	peer.ExpireCurrentKeypairs()
	if err := e.challenge(ctx); err != nil {
		t.Fatal("direct rekey", err)
	}
	if peer.NFSessionGeneration() != 2 || remote.NFSessionGeneration() != 2 {
		t.Fatal("recovery misidentified as continuity")
	}
}

func TestHD2LateHelper(t *testing.T) {
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	p, h, d := open(), open(), open()
	b := newDetourBind(p.LocalAddr().(*net.UDPAddr).AddrPort(), h, func() { t.Error("stale path cancelled operation") })
	defer b.shutdown()
	readers, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.selectDirect(d); err != nil {
		t.Fatal(err)
	}
	h.SetDeadline(time.Now().Add(time.Second))
	if _, err = p.WriteTo([]byte("late"), h.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, err := readers[0]([][]byte{make([]byte, 100)}, make([]int, 1), make([]conn.Endpoint, 1))
	if n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatal("late helper admitted", n, err)
	}
	b.shutdown()
	if _, _, err = b.Open(0); err == nil {
		t.Fatal("stale bind reopened")
	}
}

func TestHD2CancelAcquire(t *testing.T) {
	o, _, _ := HDFixture(t)
	entered := make(chan struct{})
	o.NFHandshakeDetour.Helper = func(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	e := HDEndpoint(t, o)
	done := make(chan error, 1)
	go func() { done <- e.StartDetour(t.Context()) }()
	<-entered
	e.Close()
	if !errors.Is(<-done, context.Canceled) || e.TransportReady() {
		t.Fatal("acquisition survived close")
	}
}
