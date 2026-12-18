//go:build linux && s13

package wireguard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
	"golang.org/x/net/ipv4"
)

func check13(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func backend13(t *testing.T, args ...string) (*relay13, *exec.Cmd) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	check13(t, e)
	addr := M.ParseSocksaddr(l.Addr().String())
	l.Close()
	cmd := exec.Command(os.Getenv("CIADPI"), append([]string{"-i", "127.0.0.1", "-p", fmt.Sprint(addr.Port), "-N"}, args...)...)
	cmd.Stderr = os.Stderr
	check13(t, cmd.Start())
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 100; i++ {
		c, e := net.DialTimeout("tcp", addr.String(), time.Millisecond*50)
		if e == nil {
			c.Close()
			return &relay13{N.SystemDialer, addr}, cmd
		}
		time.Sleep(time.Millisecond * 10)
	}
	t.Fatal("backend unavailable")
	return nil, nil
}
func TestS13Echo(t *testing.T) {
	s, _ := backend13(t)
	for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(host, func(t *testing.T) {
			u, e := net.ListenPacket("udp", host)
			check13(t, e)
			defer u.Close()
			dst := M.ParseSocksaddr(u.LocalAddr().String())
			b := NewClientBind(t.Context(), log.NewNOPFactory().Logger(), s, dst)
			defer b.Close()
			ep, e := b.ParseEndpoint(dst.String())
			check13(t, e)
			for range 5 {
				r, _, e := b.Open(0)
				check13(t, e)
				for _, p := range [][]byte{{0}, bytes.Repeat([]byte{1, 2, 3, 0}, 350)} {
					check13(t, b.Send([][]byte{bytes.Clone(p)}, ep, 0))
					buf := make([]byte, 2048)
					u.SetDeadline(time.Now().Add(time.Second))
					n, a, e := u.ReadFrom(buf)
					check13(t, e)
					if !bytes.Equal(p, buf[:n]) || !M.SocksaddrFromNet(a).Addr.IsLoopback() {
						t.Fatal("invalid relay")
					}
					_, e = u.WriteTo(buf[:n], a)
					check13(t, e)
					b.conn.Load().SetReadDeadline(time.Now().Add(time.Second))
					sizes := []int{0}
					eps := make([]conn.Endpoint, 1)
					n, e = r[0]([][]byte{buf}, sizes, eps)
					check13(t, e)
					if n != 1 || eps[0].DstToString() != dst.String() || !bytes.Equal(buf[:sizes[0]], p) {
						t.Fatal("invalid reply", n, eps)
					}
				}
				check13(t, b.Close())
			}
		})
	}
}

type mem13 struct {
	in, out chan []byte
	events  chan tun.Event
}

func (m *mem13) File() *os.File           { return nil }
func (m *mem13) Name() (string, error)    { return "s13", nil }
func (m *mem13) MTU() (int, error)        { return 1420, nil }
func (m *mem13) BatchSize() int           { return 1 }
func (m *mem13) Events() <-chan tun.Event { return m.events }
func (m *mem13) Close() error             { close(m.events); close(m.in); return nil }
func (m *mem13) Read(b [][]byte, s []int, o int) (int, error) {
	p, ok := <-m.in
	if !ok {
		return 0, os.ErrClosed
	}
	s[0] = copy(b[0][o:], p)
	return 1, nil
}
func (m *mem13) Write(b [][]byte, o int) (int, error) {
	for _, p := range b {
		m.out <- bytes.Clone(p[o:])
	}
	return len(b), nil
}
func TestS13Peer(t *testing.T) {
	for _, mode := range []string{"relay", "ordinary", "baseline", "fake_once", "l1_only", "junk_only", "hybrid", "hybrid_full", "fake_junk", "l1_junk", "adaptive"} {
		t.Run(mode, func(t *testing.T) { peer13(t, mode) })
	}
}
func peer13(t *testing.T, mode string) {
	a, e := ecdh.X25519().GenerateKey(rand.Reader)
	check13(t, e)
	b, e := ecdh.X25519().GenerateKey(rand.Reader)
	check13(t, e)
	peer := func(bind conn.Bind, k, other *ecdh.PrivateKey, id int, extra string) (*device.Device, *mem13) {
		m := &mem13{make(chan []byte, 1), make(chan []byte, 1), make(chan tun.Event)}
		d := device.NewDevice(context.Background(), m, bind, device.NewLogger(device.LogLevelSilent, ""), 1, 0, true)
		t.Cleanup(d.Close)
		check13(t, d.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=10.0.0.%d/32\n%s", k.Bytes(), other.PublicKey().Bytes(), id, extra)))
		check13(t, d.Up())
		return d, m
	}
	field := func(d *device.Device, name string) string {
		v, e := d.IpcGet()
		check13(t, e)
		m := regexp.MustCompile("(?m)^" + name + "=([1-9][0-9]*)$").FindStringSubmatch(v)
		if m == nil {
			t.Fatal(name)
		}
		return m[1]
	}
	srv, y := peer(conn.NewDefaultBind(nil), b, a, 1, "")
	addr := "127.0.0.1:" + field(srv, "listen_port")
	var bind conn.Bind
	if mode == "relay" {
		s, _ := backend13(t)
		bind = NewClientBind(t.Context(), log.NewNOPFactory().Logger(), s, M.ParseSocksaddr(addr))
	} else {
		options := EndpointOptions{Dialer: s13Direct{}, Transport: TransportUDP}
		if mode != "ordinary" {
			options.Transport = TransportProtonUDPByeDPI
			options.ByeDPI = &option.ProtonUDPByeDPIOptions{Strategy: mode, Adaptive: mode == "adaptive"}
		}
		var native bool
		bind, native, e = (&Endpoint{options: options}).selectBind()
		check13(t, e)
		if !native {
			t.Fatal("expected native UDP")
		}
		_, experimental := bind.(*ProtonUDPByeDPIBind)
		if experimental != (mode != "ordinary") {
			t.Fatalf("wrong bind for %s: %T", mode, bind)
		}
	}
	cli, x := peer(bind, a, b, 2, "endpoint="+addr+"\n")
	exchange := func() {
		for i, pair := range [][2]*mem13{{x, y}, {y, x}} {
			p := []byte{69, 0, 0, 28, 0, 0, 0, 0, 64, 17, 102, 207, 10, 0, 0, byte(i + 1), 10, 0, 0, byte(2 - i), 0, 1, 0, 2, 0, 8, 0, 0}
			pair[0].in <- p
			select {
			case q := <-pair[1].out:
				if !bytes.Equal(p, q) {
					t.Fatal("payload mismatch")
				}
			case <-time.After(4 * time.Second):
				t.Fatal("tunnel timeout")
			}
		}
		field(cli, "last_handshake_time_sec")
		field(srv, "last_handshake_time_sec")
	}
	exchange()
	if mode == "relay" || mode == "ordinary" {
		return
	}
	ep := &Endpoint{device: cli, options: EndpointOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger(), Transport: TransportProtonUDPByeDPI}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ep.BindUpdateFromRecoveryOwner(ctx) != context.Canceled {
		t.Fatal("ignored owner cancellation")
	}
	check13(t, ep.BindUpdateFromRecoveryOwner(t.Context()))
	exchange()
	// Avoid the peer's anti-flood window when simulating an immediate handover.
	time.Sleep(2 * device.HandshakeInitationRate)
	check13(t, ep.RestartAndroidAfterInterfaceChange())
	exchange()
}

func TestS13Failure(t *testing.T) {
	s, cmd := backend13(t)
	dst := M.ParseSocksaddr("127.0.0.1:9")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c, e := s.ListenPacket(ctx, dst); e == nil {
		c.Close()
		t.Fatal("ignored cancellation")
	}
	c, e := s.ListenPacket(t.Context(), dst)
	check13(t, e)
	defer c.Close()
	check13(t, cmd.Process.Kill())
	if cmd.Wait() == nil {
		t.Fatal("unexpected normal exit")
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	_, _, e = c.ReadFrom(make([]byte, 2048))
	if e == nil || os.IsTimeout(e) {
		t.Fatalf("control EOF did not unblock UDP: %v", e)
	}
	if c, e := s.ListenPacket(t.Context(), dst); e == nil {
		c.Close()
		t.Fatal("connected after exit")
	}
}

// One control connection per association. The stock SOCKS packet conn
// closes TCP on UDP Close but does not watch for EOF in the other direction.
type control13 struct {
	N.Dialer
	tcp net.Conn
}

func (d *control13) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	c, e := d.Dialer.DialContext(ctx, network, dst)
	if network == "tcp" {
		d.tcp = c
	}
	return c, e
}

type relay13 struct {
	N.Dialer
	addr M.Socksaddr
}

func (r *relay13) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	d := &control13{Dialer: r.Dialer}
	s := socks.NewClient(d, r.addr, socks.Version5, "", "")
	s.SetHandshakeTimeout(time.Second)
	c, e := s.ListenPacket(ctx, dst)
	if e != nil {
		return nil, e
	}
	stop := context.AfterFunc(ctx, func() { d.tcp.Close() })
	go func() { defer stop(); var b [1]byte; d.tcp.Read(b[:]); c.Close() }()
	return c, nil
}

func TestS13Cleanup(t *testing.T) {
	s, cmd := backend13(t)
	count := func(pid int) int { f, e := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid)); check13(t, e); return len(f) }
	self := os.Getpid()
	time.Sleep(50 * time.Millisecond)
	local, remote, g := count(self), count(cmd.Process.Pid), runtime.NumGoroutine()
	for range 50 {
		ctx, cancel := context.WithCancel(t.Context())
		c, e := s.ListenPacket(ctx, M.ParseSocksaddr("127.0.0.1:9"))
		cancel()
		check13(t, e)
		c.SetReadDeadline(time.Now().Add(time.Second))
		_, _, e = c.ReadFrom(make([]byte, 64))
		if e == nil || os.IsTimeout(e) {
			t.Fatalf("cancel: %v", e)
		}
		c.Close()
	}
	for range 100 {
		if count(self) <= local && count(cmd.Process.Pid) <= remote && runtime.NumGoroutine() <= g {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("resources before/after: Go fd %d/%d, backend fd %d/%d, goroutines %d/%d", local, count(self), remote, count(cmd.Process.Pid), g, runtime.NumGoroutine())
}

func TestS13UpstreamFake(t *testing.T) {
	s, _ := backend13(t, "-a1")
	u, e := net.ListenPacket("udp4", "127.0.0.1:0")
	check13(t, e)
	defer u.Close()
	c := ipv4.NewPacketConn(u)
	check13(t, c.SetControlMessage(ipv4.FlagTTL, true))
	dst := M.ParseSocksaddr(u.LocalAddr().String())
	r, e := s.ListenPacket(t.Context(), dst)
	check13(t, e)
	defer r.Close()
	p := make([]byte, 148)
	p[0] = 1
	_, e = r.WriteTo(p, u.LocalAddr())
	check13(t, e)
	u.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	for i, want := range [][]byte{make([]byte, 64), p} {
		n, m, _, e := c.ReadFrom(buf)
		check13(t, e)
		if !bytes.Equal(buf[:n], want) || (m.TTL == 8) != (i == 0) {
			t.Fatalf("upstream packet %d: %d bytes TTL %d", i, n, m.TTL)
		}
	}
}
