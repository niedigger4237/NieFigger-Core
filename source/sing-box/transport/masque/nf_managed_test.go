//go:build with_gvisor

package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

var managedTarget = M.ParseSocksaddr("192.0.2.3:2701")

func advanceMasque(t *testing.T, m *ManagedClient) uint64 {
	t.Helper()
	m.mu.Lock()
	token, armed := m.epoch, m.timer != nil
	m.mu.Unlock()
	if !armed {
		t.Fatal("missing idle timer")
	}
	m.expire(token)
	return token
}

func waitManaged(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for managed tunnel")
		}
		time.Sleep(time.Millisecond)
	}
}

// Both peers terminate inside this process. Only the virtual stack sees
// the TEST-NET destination. Require application data on every generation.
func managedPeer(t *testing.T, h2 bool) (TunnelOptions, <-chan byte, *atomic.Int32) {
	t.Helper()
	conf, cert := nfTLS(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
	o := TunnelOptions{UseHTTP2: h2, Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}, TLSConfig: conf, Dialer: nfConnectedUDPDialer{}, HandshakeTimeout: 4 * time.Second}
	packets := make(chan byte, 2)
	var active atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active.Add(1)
		defer active.Add(-1)
		if r.Method != http.MethodConnect || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
			w.WriteHeader(400)
			return
		}
		var read func() ([]byte, error)
		if h2 {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			stream := h2DatagramStream{responseBody: r.Body}
			read = func() ([]byte, error) { return stream.ReceiveDatagram(r.Context()) }
		} else {
			proxy := connectip.Proxy{}
			c, err := proxy.Proxy(w, &connectip.Request{})
			if err != nil {
				return
			}
			defer c.Close()
			b := make([]byte, 65535)
			read = func() ([]byte, error) { n, err := c.ReadPacket(b, true); return b[:n], err }
		}
		for {
			b, err := read()
			if err != nil {
				return
			}
			if len(b) < 29 {
				continue
			}
			select {
			case packets <- b[len(b)-1]:
			case <-r.Context().Done():
				return
			}
		}
	})
	if h2 {
		server := httptest.NewUnstartedServer(handler)
		server.EnableHTTP2 = true
		server.TLS = serverTLS
		server.StartTLS()
		t.Cleanup(server.Close)
		o.Endpoint = server.Listener.Addr()
	} else {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		server := http3.Server{TLSConfig: serverTLS, EnableDatagrams: true, Handler: handler}
		o.Endpoint = socket.LocalAddr()
		go func() { _ = server.Serve(socket) }()
		t.Cleanup(func() { _ = server.Close(); _ = socket.Close() })
	}
	return o, packets, &active
}

func managedExchange(t *testing.T, m *ManagedClient, packets <-chan byte, value byte) net.Conn {
	t.Helper()
	c, err := m.DialContext(t.Context(), "udp", managedTarget)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(net.PacketConn); !ok {
		t.Fatal("lost UDP methods")
	}
	if _, err = c.Write([]byte{value}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-packets:
		if got != value {
			t.Fatal("wrong generation", got, value)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("no UDP payload over CONNECT-IP")
	}
	return c
}

func TestNFS49ManagedConnectIP(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		name := "h3"
		if h2 {
			name = "h2"
		}
		t.Run(name, func(t *testing.T) {
			o, packets, active := managedPeer(t, h2)
			m, err := NewManagedClient(t.Context(), log.NewNOPFactory().Logger(), o, time.Hour, time.Hour, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			original := m.tunnel
			stale := m.epoch
			pc, err := m.ListenPacket(t.Context(), managedTarget)
			if err != nil {
				t.Fatal(err)
			}
			c := managedExchange(t, m, packets, 1)
			m.expire(stale)
			_ = c.Close()
			if m.timer != nil || len(m.live) != 1 || m.suspended {
				t.Fatal("silent listener lost its lease")
			}
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { _ = pc.Close() })
			}
			wg.Wait()
			advanceMasque(t, m)
			if !m.suspended || m.tunnel != original {
				t.Fatal("suspend discarded the stack")
			}
			waitManaged(t, func() bool { return active.Load() == 0 })
			m.ResetNetwork()
			_, finish, err := m.BeginLookup(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if m.timer != nil || !m.suspended {
				t.Fatal("lookup woke the tunnel")
			}
			c = managedExchange(t, m, packets, 2)
			if m.tunnel != original || m.suspended {
				t.Fatal("resume replaced stack")
			}
			_ = c.Close()
			if m.timer != nil {
				t.Fatal("expired during DNS")
			}
			finish()
			advanceMasque(t, m)
			advanceMasque(t, m)
			if m.tunnel != nil || m.timer != nil {
				t.Fatal("retained cold stack")
			}
			waitManaged(t, func() bool { return active.Load() == 0 })
			c = managedExchange(t, m, packets, 3)
			if m.tunnel == original {
				t.Fatal("reused closed stack")
			}
			m.ResetNetwork()
			if _, err = c.Write([]byte{4}); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-packets:
				if got != 4 {
					t.Fatal(got)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("reset lost active UDP")
			}
			for range 8 {
				wg.Go(func() { m.ResetNetwork(); _ = m.Close(); _ = c.Close() })
			}
			wg.Wait()
			if len(m.live) != 0 || m.tunnel != nil || m.timer != nil {
				t.Fatal("retained client")
			}
			waitManaged(t, func() bool { return active.Load() == 0 })
		})
	}
}

func TestNFS49SuspendCanceledSetup(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{})
	old := &nfLifeConn{done: make(chan struct{})}
	fresh := &nfLifeConn{done: make(chan struct{})}
	e, _ := nfLifeTunnel(t, func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
		c := fresh
		if calls.Add(1) == 1 {
			close(entered)
			<-ctx.Done()
			c = old
		}
		return closerFunc(c.Close), c, &http.Response{StatusCode: 200}, nil
	})
	if err := e.Start(true); err != nil {
		t.Fatal(err)
	}
	nfWait(t, entered)
	if err := e.suspend(); err != nil {
		t.Fatal(err)
	}
	if old.closes.Load() != 1 || calls.Load() != 1 {
		t.Fatal("obsolete setup escaped")
	}
	e.ResetNetwork()
	e.resume()
	s, err := e.getSession()
	if err != nil || s.conn != fresh || calls.Load() != 2 {
		t.Fatal(err, calls.Load())
	}
}

func TestNFS49CloseJoinsReset(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	e, _ := nfLifeTunnel(t, func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
		c := &nfLifeConn{done: make(chan struct{})}
		if calls.Add(1) == 1 {
			return closerFunc(func() error { close(entered); <-release; return c.Close() }), c, &http.Response{StatusCode: 200}, nil
		}
		return closerFunc(c.Close), c, &http.Response{StatusCode: 200}, nil
	})
	if _, err := e.getSession(); err != nil {
		t.Fatal(err)
	}
	go e.ResetNetwork()
	nfWait(t, entered)
	done := make(chan struct{})
	go func() { _ = e.Close(); close(done) }()
	nfWait(t, e.ctx.Done())
	select {
	case <-done:
		t.Error("Close bypassed retirement")
	default:
	}
	close(release)
	nfWait(t, done)
	if _, err := e.getSession(); !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal(err, calls.Load())
	}
}

func TestNFS49TimersAndOwners(t *testing.T) {
	for _, owners := range []int{0, 1} {
		var calls atomic.Int32
		factory := func(ctx context.Context) (*Tunnel, error) {
			if calls.Add(1) == 2 {
				return nil, io.ErrUnexpectedEOF
			}
			e, err := NewTunnel(ctx, log.NewNOPFactory().Logger(), TunnelOptions{Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}})
			if err != nil {
				return nil, err
			}
			e.connect = func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
				<-ctx.Done()
				return nil, nil, nil, ctx.Err()
			}
			return e, e.Start(true)
		}
		m, err := newManagedClient(t.Context(), 15*time.Millisecond, 15*time.Millisecond, owners, factory)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if owners > 0 {
			if m.timer != nil {
				t.Fatal("armed on lower hop")
			}
			continue
		}
		waitManaged(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.tunnel == nil })
		if _, err = m.ListenPacket(t.Context(), managedTarget); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("lost build error", err)
		}
		const clients = 16
		var ready, done sync.WaitGroup
		ready.Add(clients)
		release := make(chan struct{})
		for range clients {
			done.Go(func() {
				c, err := m.ListenPacket(t.Context(), managedTarget)
				ready.Done()
				if err != nil {
					t.Error(err)
					return
				}
				<-release
				_ = c.Close()
			})
		}
		ready.Wait()
		time.Sleep(50 * time.Millisecond)
		m.mu.Lock()
		if calls.Load() != 3 || len(m.live) != clients || m.timer != nil {
			t.Error("lost silent UDP client", calls.Load(), len(m.live))
		}
		m.mu.Unlock()
		close(release)
		done.Wait()
		waitManaged(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.tunnel == nil })
	}
}

func TestNFS49CancelTCP(t *testing.T) {
	o, _, _ := managedPeer(t, true)
	m, err := NewManagedClient(t.Context(), log.NewNOPFactory().Logger(), o, time.Hour, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	result := make(chan error, 1)
	go func() {
		c, err := m.DialContext(t.Context(), "tcp", managedTarget)
		if c != nil {
			_ = c.Close()
		}
		result <- err
	}()
	waitManaged(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.opening == 1 && m.timer == nil })
	_ = m.Close()
	if err := <-result; err == nil || m.opening != 0 || m.timer != nil {
		t.Fatal(err)
	}
}

type loopDevice struct {
	*nfLifeDevice
	nfLoopDialer
}

func (d loopDevice) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	return d.nfLoopDialer.DialContext(ctx, network, dst)
}

func (d loopDevice) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	return d.nfLoopDialer.ListenPacket(ctx, dst)
}

func TestNFS49HalfClose(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	m, err := newManagedClient(t.Context(), time.Hour, 0, 0, func(ctx context.Context) (*Tunnel, error) {
		ctx, cancel := context.WithCancel(ctx)
		d := loopDevice{&nfLifeDevice{done: make(chan struct{})}, nfLoopDialer{}}
		return &Tunnel{ctx: ctx, cancel: cancel, device: d}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	c, err := m.DialContext(t.Context(), "tcp", M.ParseSocksaddr(ln.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if err = c.(halfConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err = peer.Read(b[:]); err != io.EOF {
		t.Fatal(err)
	}
	if m.Usage().TCP != 1 || m.timer != nil {
		t.Fatal("lost TCP lease after FIN")
	}
	if _, err = peer.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Read(b[:]); err != nil || b[0] != 42 {
		t.Fatal("lost half-close response", err)
	}
	if err = c.Close(); err != nil || m.Usage().TCP != 0 || m.timer == nil {
		t.Fatal(err)
	}
}
