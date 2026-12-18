//go:build linux && (!android || s13)

package wireguard

import (
	"bytes"
	"errors"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/wireguard-go/conn"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestS13Native(t *testing.T) {
	for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
		for _, strategy := range []string{"ordinary", "baseline", "fake_once"} {
			t.Run(host+strategy, func(t *testing.T) {
				must := func(e error) {
					t.Helper()
					if e != nil {
						t.Fatal(e)
					}
				}
				u, e := net.ListenPacket("udp", host)
				must(e)
				defer u.Close()
				buf := make([]byte, 256)
				var read func() (int, int, net.Addr)
				if host[0] == '[' {
					c := ipv6.NewPacketConn(u)
					must(c.SetControlMessage(ipv6.FlagHopLimit, true))
					read = func() (int, int, net.Addr) { n, m, a, e := c.ReadFrom(buf); must(e); return n, m.HopLimit, a }
				} else {
					c := ipv4.NewPacketConn(u)
					must(c.SetControlMessage(ipv4.FlagTTL, true))
					read = func() (int, int, net.Addr) { n, m, a, e := c.ReadFrom(buf); must(e); return n, m.TTL, a }
				}
				var b conn.Bind
				if strategy == "ordinary" {
					b = conn.NewDefaultBind(nil)
				} else {
					b = newByeDPIBind(nil, strategy)
				}
				defer b.Close()
				ep, e := b.ParseEndpoint(u.LocalAddr().String())
				must(e)
				p := make([]byte, 151)
				p[3] = 1
				p[150] = 42
				for range 2 {
					_, port, e := b.Open(0)
					must(e)
					must(u.SetDeadline(time.Now().Add(time.Second)))
					for i := range 2 {
						must(b.Send([][]byte{bytes.Clone(p)}, ep, 3))
						if i == 0 && strategy == "fake_once" {
							n, ttl, a := read()
							if ttl != 8 || !bytes.Equal(buf[:n], make([]byte, 64)) || a.(*net.UDPAddr).Port != int(port) {
								t.Fatal(n, ttl, a)
							}
						}
						n, ttl, a := read()
						if ttl == 8 || !bytes.Equal(buf[:n], p[3:]) || a.(*net.UDPAddr).Port != int(port) {
							t.Fatal(n, ttl, a)
						}
					}
					must(b.Close())
				}
			})
		}
	}
}
func TestS13Validation(t *testing.T) {
	o := EndpointOptions{Transport: TransportProtonUDPByeDPI, ByeDPI: &option.ProtonUDPByeDPIOptions{Strategy: "fake_once"}, Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("127.0.0.1:51820")}}}
	if e := validateWireGuardTransport(o); e != nil {
		t.Fatal(e)
	}
	for i, edit := range []func(*EndpointOptions){
		func(x *EndpointOptions) { x.Transport = "" }, func(x *EndpointOptions) { x.ByeDPI = nil }, func(x *EndpointOptions) { x.ByeDPI = &option.ProtonUDPByeDPIOptions{Strategy: "auto"} }, func(x *EndpointOptions) { x.NFHasDetour = true }, func(x *EndpointOptions) { x.ListenPort = 1 }, func(x *EndpointOptions) { x.Amnezia = &AmneziaOptions{} }, func(x *EndpointOptions) { x.Peers = nil },
	} {
		x := o
		edit(&x)
		if validateWireGuardTransport(x) == nil {
			t.Fatal(i)
		}
	}
}

type s13Direct struct {
	N.Dialer
	protect control.Func
}

func (d s13Direct) UDPListenerControl() (control.Func, bool) { return d.protect, true }
func TestS13SocketControl(t *testing.T) {
	for _, fail := range []bool{false, true} {
		calls := ""
		deny := errors.New("test protect refused")
		d := s13Direct{protect: func(string, string, syscall.RawConn) error {
			calls += "P"
			if fail {
				return deny
			}
			return nil
		}}
		o := EndpointOptions{Transport: TransportProtonUDPByeDPI, ByeDPI: &option.ProtonUDPByeDPIOptions{Strategy: "baseline"}, Dialer: d, AndroidSocketControl: func(fd int) error {
			if fd < 0 {
				t.Fatal(fd)
			}
			calls += "B"
			return nil
		}, NFHandshakeDetection: true, NFHandshakeRecovery: true, Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("127.0.0.1:51820")}}}
		e := Endpoint{options: o}
		b, native, err := e.selectBind()
		if err != nil || !native || !e.nfRecoveryEnabled(native) {
			t.Fatal("native recovery", err)
		}
		if _, ok := b.(*ProtonUDPByeDPIBind); !ok {
			t.Fatalf("wrong bind %T", b)
		}
		for range 2 {
			calls = ""
			_, _, err = b.Open(0)
			if fail {
				if !errors.Is(err, deny) || calls != "P" {
					t.Fatal(err, calls)
				}
			} else if err != nil || calls != "PBPB" {
				t.Fatal(err, calls)
			}
			b.Close()
		}
	}
}

func TestS13Diagnostics(t *testing.T) {
	for _, strategy := range []string{"baseline", "fake_once"} {
		t.Run(strategy, func(t *testing.T) {
			b := newByeDPIBind(nil, strategy)
			defer b.Close()
			var mu sync.Mutex
			var messages []string
			b.diagnostic = func(s string) { mu.Lock(); messages = append(messages, s); mu.Unlock() }
			u, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil { t.Fatal(err) }
			defer u.Close()
			dst, err := b.ParseEndpoint(u.LocalAddr().String())
			if err != nil { t.Fatal(err) }
			for range 2 {
				receivers, _, err := b.Open(0)
				if err != nil { t.Fatal(err) }
				if _, _, err := b.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) { t.Fatal(err) }
				p := make([]byte, 148)
				p[0] = 1
				if err := b.Send([][]byte{p}, dst, 0); err != nil { t.Fatal(err) }
				if err := u.SetReadDeadline(time.Now().Add(time.Second)); err != nil { t.Fatal(err) }
				buffer := make([]byte, 256)
				var from net.Addr
				expected := 1
				if strategy == "fake_once" { expected++ }
				for i := 0; i < expected; i++ {
					_, from, err = u.ReadFrom(buffer)
					if err != nil { t.Fatal(err) }
				}
				response := make([]byte, 92)
				response[0] = 2
				if _, err := u.WriteTo(response, from); err != nil { t.Fatal(err) }
				done := make(chan error, 1)
				go func() {
					packets := make([][]byte, b.BatchSize())
					for i := range packets { packets[i] = make([]byte, 2048) }
					_, err := receivers[0](packets, make([]int, len(packets)), make([]conn.Endpoint, len(packets)))
					done <- err
				}()
				select {
				case err := <-done:
					if err != nil { t.Fatal(err) }
				case <-time.After(2 * time.Second):
					t.Fatal("receive timeout")
				}
				if err := b.Close(); err != nil { t.Fatal(err) }
			}
			mu.Lock()
			defer mu.Unlock()
			joined := strings.Join(messages, "\n")
			for _, event := range []string{"UDP sockets opened", "handshake initiation sent", "first UDP datagram received",
				"handshake response datagram received; authentication pending", "UDP sockets closed"} {
				if strings.Count(joined, event) != 2 { t.Fatalf("event %s: %s", event, joined) }
			}
			if strings.Contains(joined, "127.0.0.1") || strings.Contains(joined, "authenticated WireGuard session established") {
				t.Fatal("diagnostics leaked endpoint or claimed authentication")
			}
			if (strings.Count(joined, "fake_once prelude sent") == 2) != (strategy == "fake_once") {
				t.Fatal("incorrect prelude diagnostics")
			}
		})
	}
}

func TestS13NativeSocketParity(t *testing.T) {
	// Ordinary and both S13 strategies must preserve the same native socket
	// options across reopen. Try a real nonzero mark when the host allows it.
	for _, privileged := range []bool{false, true} {
		t.Run(map[bool]string{false:"unprivileged", true:"marked-interface"}[privileged], func(t *testing.T) {
			const mark = 0x1357
			controlFn := func(network, address string, raw syscall.RawConn) error {
				if !privileged { return nil }
				var optionErr error
				err := raw.Control(func(fd uintptr) {
					optionErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "lo")
					if optionErr == nil {
						optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
					}
				})
				if err != nil { return err }
				return optionErr
			}
			for _, strategy := range []string{"ordinary", "baseline", "fake_once"} {
				t.Run(strategy, func(t *testing.T) {
					opts := EndpointOptions{Dialer:s13Direct{protect:controlFn}, Transport:TransportUDP}
					if strategy != "ordinary" {
						opts.Transport = TransportProtonUDPByeDPI
						opts.ByeDPI = &option.ProtonUDPByeDPIOptions{Strategy:strategy}
					}
					b, native, err := (&Endpoint{options:opts}).selectBind()
					if err != nil || !native { t.Fatal("native selection", err) }
					defer b.Close()
					var std *conn.StdNetBind
					switch v := b.(type) {
					case *conn.StdNetBind:
						std = v
					case *ProtonUDPByeDPIBind:
						std = v.NativeRouteBind()
					default:
						t.Fatalf("unexpected bind %T", b)
					}
					if _, ok := b.(conn.PeekLookAtSocketFd); !ok { t.Fatal("missing native fd interface") }
					if _, ok := b.(interface{ SetEgressProvider(conn.EgressProvider); SetIOActivityFuncs(func(int), func(int)) }); !ok {
						t.Fatal("missing native optional interfaces")
					}
					if b.BatchSize() != std.BatchSize() { t.Fatal("batch size changed") }
					for range 2 {
						if _, err := std.S13SocketRawConn(false); !errors.Is(err, net.ErrClosed) {
							t.Fatal("closed socket unexpectedly exposed", err)
						}
						_, _, err := b.Open(0)
						if privileged && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)) {
							if os.Getenv("S13_REQUIRE_MARK") == "1" { t.Fatal("required privileged socket control failed", err) }
							t.Skip("host lacks permission for SO_MARK or SO_BINDTODEVICE")
						}
						if err != nil { t.Fatal(err) }
						wantMark, wantIface := 0, ""
						if privileged {
							if err := b.SetMark(mark+1); err != nil { t.Fatal(err) }
							wantMark, wantIface = mark+1, "lo"
						}
						for _, v6 := range []bool{false, true} {
							raw, err := std.S13SocketRawConn(v6)
							if err != nil { t.Fatal(err) }
							var gotMark int
							var gotIface string
							var optErr error
							err = raw.Control(func(fd uintptr) {
								gotMark, optErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
								if optErr == nil { gotIface, optErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE) }
							})
							if err != nil || optErr != nil { t.Fatal(err, optErr) }
							if gotMark != wantMark || gotIface != wantIface {
								t.Fatalf("v6=%t mark=%x interface=%q; want %x %q", v6, gotMark, gotIface, wantMark, wantIface)
							}
						}
						if err := b.Close(); err != nil { t.Fatal(err) }
					}
				})
			}
		})
	}
}
