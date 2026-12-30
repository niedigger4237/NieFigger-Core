//go:build with_gvisor && with_quic && with_masque && !android

package wireguard_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	wg "github.com/sagernet/sing-box/transport/wireguard"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
)

type hdOuter struct{}

func (hdOuter) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if !dest.Addr.IsLoopback() {
		return nil, errors.New("loopback only")
	}
	return (&net.Dialer{}).DialContext(ctx, network, dest.String())
}
func (hdOuter) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("expected connected outer dial")
}

// Local CONNECT-IP fixture. Terminate only the outer transport. The relay
// neither knows the WireGuard secrets nor forwards to a packet-supplied IP.
type hdRelay struct {
	advertisedPort                      atomic.Uint32 // optional AVD alias to a direct path with no reply
	outerPort                           uint16
	serverPin                           []byte
	socket                              *net.UDPConn
	target                              netip.AddrPort
	h2                                  bool
	connects, initiations, data, active atomic.Int32
}

func (r *hdRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != "CONNECT" || req.TLS == nil || len(req.TLS.PeerCertificates) != 1 ||
		(r.h2 && (req.ProtoMajor != 2 || req.Header.Get("cf-connect-proto") != "cf-connect-ip")) ||
		(!r.h2 && req.ProtoMajor != 3) {
		w.WriteHeader(400)
		return
	}
	r.connects.Add(1)
	r.active.Add(1)
	defer r.active.Add(-1)
	var read func() ([]byte, error)
	var write func([]byte) error
	if r.h2 {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		stream := quicvarint.NewReader(req.Body)
		read = func() ([]byte, error) {
			typ, err := quicvarint.Read(stream)
			if err != nil {
				return nil, err
			}
			length, err := quicvarint.Read(stream)
			if err != nil || typ != 0 || length > 65535 {
				return nil, errors.New("expected datagram capsule")
			}
			buf := make([]byte, length)
			_, err = io.ReadFull(stream, buf)
			return buf, err
		}
		write = func(p []byte) error {
			frame := quicvarint.Append([]byte{0}, uint64(len(p)))
			_, err := w.Write(append(frame, p...))
			w.(http.Flusher).Flush()
			return err
		}
	} else {
		c, err := (&connectip.Proxy{}).Proxy(w, &connectip.Request{})
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 65535)
		read = func() ([]byte, error) { n, err := c.ReadPacket(buf, true); return buf[:n], err }
		write = func(p []byte) error { _, err := c.WritePacket(p); return err }
	}
	for {
		p, err := read()
		if err != nil || len(p) < 29 || p[0] != 0x45 || p[9] != 17 {
			return
		}
		dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[16:20])), binary.BigEndian.Uint16(p[22:24]))
		payload := p[28:]
		port := r.target.Port()
		if alias := r.advertisedPort.Load(); alias != 0 {
			port = uint16(alias)
		}
		switch dst {
		case netip.AddrPortFrom(hdVirtual, port):
			switch payload[0] {
			case 1:
				r.initiations.Add(1)
			case 4:
				r.data.Add(1)
			default:
				return
			}
			r.socket.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = r.socket.WriteToUDPAddrPort(payload, r.target); err != nil {
				return
			}
			if len(payload) == 32 {
				continue
			} // empty transport keepalive
			var inner [2048]byte
			n, from, err := r.socket.ReadFromUDPAddrPort(inner[:])
			if err != nil || from != r.target {
				return
			}
			payload = inner[:n]
		case hdOther.AddrPort(): // second user, loop back its packet in the virtual network
		default:
			return
		}
		out := make([]byte, 28+len(payload))
		out[0], out[8], out[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
		copy(out[12:16], p[16:20])
		copy(out[16:20], p[12:16])
		copy(out[20:22], p[22:24])
		copy(out[22:24], p[20:22])
		binary.BigEndian.PutUint16(out[24:], uint16(len(out)-20))
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(out[i:]))
		}
		for sum > 65535 {
			sum = sum>>16 + (sum & 65535)
		}
		binary.BigEndian.PutUint16(out[10:], ^uint16(sum))
		copy(out[28:], payload)
		if write(out) != nil {
			return
		}
	}
}

// gVisor rejects loopback sources on a virtual NIC. Both paths target
// the same TEST-NET address. Only this fixture maps it to the local peer.
var hdVirtual = netip.MustParseAddr("192.0.2.3")

type hdLocalNAT struct {
	hdOuter
	target netip.AddrPort
	avoid  int
}
type hdNATSocket struct {
	net.PacketConn
	target netip.AddrPort
}

func (d hdLocalNAT) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	if dst.Addr != hdVirtual || dst.Port != d.target.Port() || !d.target.Addr().IsLoopback() {
		return nil, errors.New("expected TEST-NET")
	}
	for range 3 {
		c, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		if c.LocalAddr().(*net.UDPAddr).Port != d.avoid {
			return hdNATSocket{c, d.target}, nil
		}
		c.Close()
	}
	return nil, errors.New("no distinct port")
}
func (s hdNATSocket) WriteTo(b []byte, a net.Addr) (int, error) {
	if a.String() != netip.AddrPortFrom(hdVirtual, s.target.Port()).String() {
		return 0, errors.New("unexpected peer")
	}
	return s.PacketConn.WriteTo(b, net.UDPAddrFromAddrPort(s.target))
}
func (s hdNATSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := s.PacketConn.ReadFrom(b)
	if err != nil || from.String() != s.target.String() {
		return n, from, err
	}
	return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(hdVirtual, s.target.Port())), nil
}

var hdOther = M.ParseSocksaddr("192.0.2.7:17777")

func hdMasque(t *testing.T, h2 bool, o wg.EndpointOptions) (*masque.ManagedClient, *hdRelay) {
	t.Helper()
	opts, r := hdMasqueServer(t, h2, o)
	m, err := masque.NewManagedClient(t.Context(), o.Logger, opts, time.Hour, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m, r
}

func hdLocalTLS(t *testing.T) (boxTLS.Config, *tls.Config) {
	t.Helper()
	cert := func() tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := masque.GenerateCert(key, &key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: chain, PrivateKey: key}
	}
	client, server := cert(), cert()
	conf, err := boxTLS.NewMASQUEClient(t.Context(), nil, "localhost", client.Certificate, client.PrivateKey.(*ecdsa.PrivateKey), &server.PrivateKey.(*ecdsa.PrivateKey).PublicKey, option.MASQUEOutboundTLSOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st := &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAnyClientCert}
	return conf, st
}

// Unlike the detour fixture this control puts H2 inside WireGuard.
// Model the real TCPAddr constructed with net.ParseIP, including its
// mapped IPv4 representation, and require an authenticated CONNECT-IP.
func TestHD43H2OverWireGuard(t *testing.T) {
	o, stack, _ := wg.HDFixture(t)
	target := o.NFHandshakeDetour.ProbeDNS
	o.NFHandshakeDetour = nil
	e, err := wg.NewEndpoint(o)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err = e.Start(false); err != nil {
		t.Fatal(err)
	}
	if err = e.Start(true); err != nil {
		t.Fatal(err)
	}
	addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(target), Port: 8443}
	listener, err := gonet.ListenTCP(stack.HDStack(), addr, header.IPv4ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conf, st := hdLocalTLS(t)
	relay := &hdRelay{h2: true}
	s := httptest.NewUnstartedServer(relay)
	_ = s.Listener.Close()
	s.Listener = listener
	s.EnableHTTP2 = true
	s.TLS = st
	s.StartTLS()
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	ip := net.ParseIP(target.String())
	if ip.To4() == nil || len(ip) != net.IPv6len {
		t.Fatal("expected mapped IPv4 test target")
	}
	closer, conn, resp, err := masque.ConnectTunnelH2(ctx, e, conf, &net.TCPAddr{IP: ip, Port: int(addr.Port)}, "https://localhost")
	if err != nil {
		t.Fatal("H2 over WireGuard failed before CONNECT-IP")
	}
	defer closer.Close()
	defer conn.Close()
	if resp.StatusCode != 200 || relay.connects.Load() != 1 {
		t.Fatal("expected one CONNECT-IP over WireGuard")
	}
}

// The AVD supplies its own client. A second, eager test client on the host
// would own an unrelated CONNECT-IP stream throughout the measurement.
func hdMasqueServer(t *testing.T, h2 bool, o wg.EndpointOptions) (masque.TunnelOptions, *hdRelay) {
	t.Helper()
	conf, st := hdLocalTLS(t)
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	r := &hdRelay{socket: relay, target: o.Peers[0].Endpoint.AddrPort(), h2: h2}
	if !r.target.Addr().IsLoopback() {
		t.Fatal("loopback peer required")
	}
	opts := masque.TunnelOptions{Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}, UseHTTP2: h2, TLSConfig: conf, Dialer: hdOuter{}, HandshakeTimeout: 3 * time.Second}
	if h2 {
		s := httptest.NewUnstartedServer(r)
		s.EnableHTTP2 = true
		s.TLS = st
		s.StartTLS()
		t.Cleanup(s.Close)
		opts.Endpoint = s.Listener.Addr()
	} else {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		s := &http3.Server{TLSConfig: st, EnableDatagrams: true, Handler: r}
		done := make(chan struct{})
		go func() { defer close(done); _ = s.Serve(socket) }()
		t.Cleanup(func() { s.Close(); socket.Close(); <-done })
		opts.Endpoint = socket.LocalAddr()
	}
	r.outerPort = M.SocksaddrFromNet(opts.Endpoint).Port
	r.serverPin, err = x509.MarshalPKIXPublicKey(&st.Certificates[0].PrivateKey.(*ecdsa.PrivateKey).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return opts, r
}

func TestHD2ConnectIP(t *testing.T) {
	for _, mode := range []string{"h2", "h3"} {
		t.Run(mode, func(t *testing.T) {
			o, stack, server := wg.HDFixture(t)
			m, r := hdMasque(t, mode == "h2", o)
			other, err := m.DialContext(t.Context(), "udp", hdOther)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			checkOther := func() {
				other.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err := other.Write([]byte("shared")); err != nil {
					t.Fatal(err)
				}
				var buf [10]byte
				if n, err := other.Read(buf[:]); err != nil || string(buf[:n]) != "shared" {
					t.Fatal("independent owner", err)
				}
			}
			checkOther()
			o.Peers[0].Endpoint.Addr = hdVirtual
			o.Dialer = hdLocalNAT{target: r.target, avoid: r.socket.LocalAddr().(*net.UDPAddr).Port}
			o.NFHandshakeDetour.Helper = m.ListenPacket
			e := wg.HDEndpoint(t, o)
			if err = e.StartDetour(t.Context()); err != nil {
				t.Fatalf("%v (init=%d data=%d)", err, r.initiations.Load(), r.data.Load())
			}
			direct := e.HDDirectAddr().AddrPort()
			old := r.socket.LocalAddr().(*net.UDPAddr).AddrPort()
			if old.Addr() == direct.Addr() || old.Port() == direct.Port() {
				t.Fatal("expected IP and port change")
			}
			if u := m.Usage(); u.UDP != 1 || u.Opening != 0 || u.Suspended || r.active.Load() != 1 {
				t.Fatal("incorrect shared ownership", u)
			}
			count := r.data.Load()
			wg.HDExchange(t, e, stack)
			remote := server.AllowedIPs().LookupFromPacket(o.Address[0].Addr(), o.Address[0].Addr(), nil)
			local := e.Lookup(o.NFHandshakeDetour.ProbeDNS)
			if remote == nil || local == nil || remote.NFSessionGeneration() != 1 || local.NFSessionGeneration() != 1 ||
				r.initiations.Load() != 1 || count == 0 || r.data.Load() != count || r.connects.Load() != 1 {
				t.Fatal("not a single generation")
			}
			t.Logf("CONNECT-IP %s: helper initiations=1 data=%d, both generations=1, direct TCP/UDP/DNS ok", mode, count)
			if err = e.Close(); err != nil {
				t.Fatal(err)
			}
			checkOther()
			other.Close()
			if u := m.Usage(); u.UDP != 0 || u.Opening != 0 {
				t.Fatal("outstanding MASQUE user", u)
			}
			m.Close()
			until := time.Now().Add(3 * time.Second)
			for r.active.Load() != 0 && time.Now().Before(until) {
				time.Sleep(5 * time.Millisecond)
			}
			if r.active.Load() != 0 {
				t.Fatal("CONNECT-IP handler not released")
			}
		})
	}
}
