//go:build with_gvisor

package masque

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/miekg/dns"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type hd5Recorder struct {
	*diagnosticLogger
	mu   sync.Mutex
	rows []string
}

func (r *hd5Recorder) Info(a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows = append(r.rows, fmt.Sprint(a...))
}
func (r *hd5Recorder) trace() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.rows, "\n")
}

type hd5Lab struct {
	active, opens, connections, queries atomic.Int32
	mode                                string
	opt                                 TunnelOptions
	logger                              *hd5Recorder
}

func hd5Fixture(t *testing.T, mode string) *hd5Lab {
	t.Helper()
	return hd5FixtureVersion(t, mode)
}

func hd5FixtureVersion(t *testing.T, mode string, versions ...quic.Version) *hd5Lab {
	t.Helper()
	lab := &hd5Lab{mode: mode, logger: &hd5Recorder{diagnosticLogger: &diagnosticLogger{ContextLogger: log.NewNOPFactory().Logger()}}}
	conf, cert := nfTLS(t)
	tlsCfg := func() *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	peer := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	server := &http3.Server{TLSConfig: tlsCfg(), EnableDatagrams: true, Handler: http.HandlerFunc(lab.handle)}
	if len(versions) > 0 {
		server.QUICConfig = &quic.Config{Versions: versions}
	}
	go func() { _ = server.Serve(socket) }()
	t.Cleanup(func() { _ = server.Close(); _ = socket.Close() })
	helper := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != "CONNECT" || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
			w.WriteHeader(400)
			return
		}
		n := lab.opens.Add(1)
		if mode == "refuse" || mode == "retry" && n == 1 {
			w.WriteHeader(503)
			return
		}
		lab.active.Add(1)
		defer lab.active.Add(-1)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if mode == "early-close" {
			return
		}
		relay, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(peer))
		if err != nil {
			return
		}
		defer relay.Close()
		stream := h2DatagramStream{responseBody: r.Body}
		p, err := stream.ReceiveDatagram(r.Context())
		if err != nil || len(p) < 29 {
			return
		}
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), binary.BigEndian.Uint16(p[20:]))
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer relay.Close()
			for err == nil {
				payload := hd5Payload(p, src, peer)
				if len(payload) == 0 {
					return
				}
				if _, err = relay.Write(payload); err != nil {
					return
				}
				p, err = stream.ReceiveDatagram(r.Context())
			}
		}()
		defer func() { _ = r.Body.Close(); _ = relay.Close(); <-done }()
		b := make([]byte, 65535)
		for {
			n, e := relay.Read(b)
			if e != nil {
				return
			}
			if _, e = w.Write(nfCapsule(0, hd5Packet(peer, src, b[:n]))); e != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	helper.EnableHTTP2 = true
	helper.TLS = tlsCfg()
	helper.StartTLS()
	t.Cleanup(helper.Close)
	lab.opt = TunnelOptions{Handshake: &HandshakeOptions{Helper: nfLoopDialer{}, Bootstrap: helper.Listener.Addr().(*net.TCPAddr), Early: mode == "early", Warmup: mode == "warm"},
		Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("2001:db8::2/128")}, TLSConfig: conf, Endpoint: socket.LocalAddr(), Dialer: nfConnectedUDPDialer{}, HandshakeTimeout: 8 * time.Second}
	if mode == "silent" || mode == "cancel" {
		lab.opt.Dialer = hd5Silent{}
		lab.opt.HandshakeTimeout = 1100 * time.Millisecond
	}
	return lab
}

type hd5Silent struct{ nfLoopDialer }
type hd5Drop struct{ net.Conn }

func (d hd5Drop) Write(p []byte) (int, error) { return len(p), nil }
func (h hd5Silent) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	c, err := h.nfLoopDialer.DialContext(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	return hd5Drop{c}, nil
}
func (l *hd5Lab) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != "CONNECT" || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || r.Proto != "cf-connect-ip" {
		w.WriteHeader(400)
		return
	}
	c, err := (&connectip.Proxy{}).Proxy(w, &connectip.Request{})
	if err != nil {
		return
	}
	defer c.Close()
	l.connections.Add(1)
	dev, err := newStackDevice(DeviceOptions{Context: r.Context(), Logger: log.NewNOPFactory().Logger(), MTU: 1280, Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.3/32"), netip.MustParsePrefix("2001:db8::3/128")}})
	if err != nil {
		return
	}
	defer dev.Close()
	if dev.Start() != nil {
		return
	}
	for _, v6 := range []bool{false, true} {
		a, proto := managedTarget.Addr, tcpip.NetworkProtocolNumber(header.IPv4ProtocolNumber)
		if v6 {
			a = netip.MustParseAddr("2001:db8::3")
			proto = header.IPv6ProtocolNumber
		}
		addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(a), Port: managedTarget.Port}
		listener, err := gonet.ListenTCP(dev.stack, addr, proto)
		if err != nil {
			return
		}
		defer listener.Close()
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
			}
		}()
		udp, err := gonet.DialUDP(dev.stack, &addr, nil, proto)
		if err != nil {
			return
		}
		defer udp.Close()
		go func() {
			b := make([]byte, 1400)
			for {
				n, from, err := udp.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = udp.WriteTo(b[:n], from)
			}
		}()
	}
	var serial sync.Mutex
	send := func(p []byte) error { serial.Lock(); defer serial.Unlock(); _, err := c.WritePacket(p); return err }
	done := make(chan struct{})
	defer func() { _ = dev.Close(); _ = c.Close(); <-done }()
	go func() {
		defer close(done)
		b := [][]byte{make([]byte, 1500)}
		sizes := []int{0}
		for {
			_, e := dev.Read(b, sizes, 0)
			if e != nil {
				return
			}
			if send(b[0][:sizes[0]]) != nil {
				return
			}
		}
	}()
	b := make([]byte, 65535)
	for {
		n, err := c.ReadPacket(b, true)
		if err != nil {
			return
		}
		p := b[:n]
		if n >= 29 && p[0] == 0x45 && p[9] == 17 && binary.BigEndian.Uint16(p[22:24]) == 53 {
			src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), binary.BigEndian.Uint16(p[20:]))
			var msg dns.Msg
			if msg.Unpack(hd5Payload(p, src, hd5Resolver)) != nil {
				return
			}
			i := l.queries.Add(1)
			if l.mode == "loss" && i == 2 || l.mode == "no-data" && i > 1 || l.mode == "bootstrap-fail" || l.mode == "narrow" && n > 1000 {
				continue
			}
			if l.mode == "delay" {
				time.Sleep(60 * time.Millisecond)
			}
			reply := new(dns.Msg).SetReply(&msg)
			reply.Rcode = dns.RcodeNameError
			if l.mode == "wrong" && i > 1 {
				reply.Id++
			}
			packet, _ := reply.Pack()
			if send(hd5Packet(hd5Resolver, src, packet)) != nil {
				return
			}
		} else {
			if _, err := dev.Write([][]byte{p}, 0); err != nil {
				return
			}
		}
	}
}
func (l *hd5Lab) open(t *testing.T) *ManagedClient {
	t.Helper()
	m, err := NewManagedClient(t.Context(), l.logger, l.opt, time.Hour, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}
func hd5Traffic(t *testing.T, m *ManagedClient) {
	t.Helper()
	for _, dest := range []M.Socksaddr{managedTarget, M.ParseSocksaddr("[2001:db8::3]:2701")} {
		for _, network := range []string{"udp", "tcp"} {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			c, err := m.DialContext(ctx, network, dest)
			if err != nil {
				cancel()
				t.Fatal("inner dial", network, err)
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			b := []byte("HD5 application exchange")
			_, err = c.Write(b)
			got := make([]byte, len(b))
			if err == nil {
				_, err = io.ReadFull(c, got)
			}
			_ = c.Close()
			cancel()
			if err != nil || string(got) != string(b) {
				t.Fatal("inner exchange", network, dest.Addr.Is6(), err)
			}
		}
	}
}
func hd5Resources(t *testing.T, phase string) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fds, _ := os.ReadDir("/proc/self/fd")
	sockets := 0
	for _, e := range fds {
		dst, _ := os.Readlink("/proc/self/fd/" + e.Name())
		if strings.HasPrefix(dst, "socket:") {
			sockets++
		}
	}
	stat, _ := os.ReadFile("/proc/self/statm")
	var pages, rss int64
	fmt.Sscan(string(stat), &pages, &rss)
	t.Logf("HD5_METRIC phase=%s heap=%d rss=%d fd=%d sockets=%d goroutines=%d", phase, ms.HeapAlloc, rss*int64(os.Getpagesize()), len(fds), sockets, runtime.NumGoroutine())
}

type hd5Shared struct {
	nfLoopDialer
	closed atomic.Bool
	other  net.Conn
}

func (s *hd5Shared) Close() error {
	s.closed.Store(true)
	return s.other.Close()
}
func TestHD5SharedHelper(t *testing.T) {
	l := hd5Fixture(t, "early")
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	shared := &hd5Shared{other: a}
	l.opt.Handshake.Helper = shared
	m := l.open(t)
	if err := m.WaitHandshake(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitManaged(t, func() bool { return l.active.Load() == 0 })
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if shared.closed.Load() {
		t.Fatal("closed shared outbound")
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	go func() { _, _ = a.Write([]byte{42}) }()
	var msg [1]byte
	if n, err := b.Read(msg[:]); err != nil || n != 1 || msg[0] != 42 {
		t.Fatal("other stream lost")
	}
}

func TestHD5Migrate(t *testing.T) {
	for _, mode := range []string{"normal", "early", "warm", "retry", "delay", "loss"} {
		t.Run(mode, func(t *testing.T) {
			l := hd5Fixture(t, mode)
			runtime.GC()
			hd5Resources(t, "baseline")
			start := time.Now()
			m := l.open(t)
			if err := m.WaitHandshake(t.Context()); err != nil {
				t.Fatalf("%v queries=%d session=%d\n%s", err, l.queries.Load(), l.connections.Load(), l.logger.trace())
			}
			t.Logf("HD5_CONNECT mode=%s ms=%d", mode, time.Since(start).Milliseconds())
			waitManaged(t, func() bool { return l.active.Load() == 0 })
			hd5Resources(t, "active")
			if mode != "normal" {
				hd5Traffic(t, m)
			}
			if l.connections.Load() != 1 || l.queries.Load() < 2 {
				t.Fatal("unexpected reconnect")
			}
			if !strings.Contains(l.logger.trace(), "DIRECT_ACTIVE") || l.logger.leaked.Load() {
				t.Fatal("trace")
			}
			for _, s := range []string{"disable_active_migration=false", "stage=ADD_PATH_OK", "transport=READY", "stage=TEMPORARY_H2_RELEASED"} {
				if !strings.Contains(l.logger.trace(), s) {
					t.Fatal(s, l.logger.trace())
				}
			}
			if mode != "retry" && strings.Contains(l.logger.trace(), "TEMPORARY_H2_CLEANUP") {
				t.Fatal("cleanup on success")
			}
			if mode == "normal" {
				m.ResetNetwork()
				if err := m.WaitHandshake(t.Context()); err != nil {
					t.Fatal(err)
				}
				advanceMasque(t, m)
				advanceMasque(t, m)
				if m.tunnel != nil {
					t.Fatal("not torn down")
				}
				hd5Traffic(t, m)
				if l.connections.Load() != 3 {
					t.Fatal("reconnect count")
				}
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			waitManaged(t, func() bool { return l.active.Load() == 0 })
			time.Sleep(40 * time.Millisecond)
			runtime.GC()
			hd5Resources(t, "closed")
		})
	}
}

func TestHD5Failure(t *testing.T) {
	for _, mode := range []string{"refuse", "early-close", "silent", "cancel", "bootstrap-fail", "wrong", "narrow", "no-data"} {
		t.Run(mode, func(t *testing.T) {
			l := hd5Fixture(t, mode)
			if mode == "bootstrap-fail" || mode == "wrong" || mode == "narrow" || mode == "no-data" {
				l.opt.HandshakeTimeout = 1800 * time.Millisecond
			}
			m := l.open(t)
			if mode == "cancel" {
				waitManaged(t, func() bool { return strings.Contains(l.logger.trace(), "MIGRATION_BEGIN") })
				var wg sync.WaitGroup
				for range 5 {
					wg.Go(func() { _ = m.Close() })
				}
				wg.Wait()
			}
			if m.WaitHandshake(t.Context()) == nil {
				t.Fatal("false publication")
			}
			if strings.Contains(l.logger.trace(), "DIRECT_ACTIVE") {
				t.Fatal("unverified connection")
			}
			if mode == "bootstrap-fail" && !strings.Contains(l.logger.trace(), "BOOTSTRAP_PROBE") {
				t.Fatal("missing setup barrier")
			}
			if mode == "narrow" && !strings.Contains(l.logger.trace(), "PADDED_PROBE") {
				t.Fatalf("wrong failure: %s", l.logger.trace())
			}
			if strings.Contains(l.logger.trace(), "TEMPORARY_H2_RELEASED") {
				t.Fatal("release on unsuccessful transfer")
			}
			if mode == "silent" && !strings.Contains(l.logger.trace(), "PATH_RESPONSE") {
				t.Fatal("missing path failure")
			}
			if l.opens.Load() > 2 {
				t.Fatal("retry loop")
			}
			if c, err := m.DialContext(t.Context(), "udp", managedTarget); err == nil {
				c.Close()
				t.Fatal("traffic allowed on failed path")
			}
			_ = m.Close()
			waitManaged(t, func() bool { return l.active.Load() == 0 })
		})
	}
}
func TestHD5Packet(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:35553")
	b := netip.MustParseAddrPort("192.0.2.2:8443")
	for _, n := range []int{1, 1199, 1200, 1252} {
		packet := hd5Packet(a, b, make([]byte, n))
		if len(hd5Payload(packet, a, b)) != n || hd5Payload(packet, b, a) != nil {
			t.Fatal("tuple")
		}
		packet[len(packet)-1] ^= 1
		if hd5Payload(packet, a, b) != nil {
			t.Fatal("corruption")
		}
	}
	for n := range 29 {
		if hd5Payload(make([]byte, n), a, b) != nil {
			t.Fatal("short")
		}
	}
	q, err := hd5Query(a.Addr(), true)
	if err != nil || len(q.packet) < 1024 || len(q.packet) > 1150 {
		t.Fatal("datagram size")
	}
	q2, _ := hd5Query(a.Addr(), false)
	answer := new(dns.Msg).SetReply(q.q)
	wire, _ := answer.Pack()
	p := hd5Packet(hd5Resolver, q.src, wire)
	if !q.accepts(p) || q2.accepts(p) {
		t.Fatal("question correlation")
	}
	answer.Truncated = true
	wire, _ = answer.Pack()
	if q.accepts(hd5Packet(hd5Resolver, q.src, wire)) {
		t.Fatal("truncated")
	}
}
