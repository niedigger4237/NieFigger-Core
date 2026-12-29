//go:build with_quic

package include

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/crypto/ssh"
)

const nfUserID = "bbffeecc-1500-4500-8600-010203040506"

type nfFields map[string]any

func nfProtocolPair(t *testing.T, name string) adapter.Outbound {
	t.Helper()
	return nfPair(t, name, M.Socksaddr{})
}

// ShadowTLS carries a byte stream without a destination header. Route it
// explicitly to the same loopback echo service used by the other fixtures.
func nfStreamPair(t *testing.T, name string) (adapter.Outbound, M.Socksaddr) {
	t.Helper()
	if strings.HasPrefix(name, "shadowtls/") {
		dst := nfEcho(t)
		return nfPair(t, name, dst), dst
	}
	return nfProtocolPair(t, name), nfEcho(t)
}

func nfPair(t *testing.T, name string, target M.Socksaddr) adapter.Outbound {
	t.Helper()
	kind, transport, _ := strings.Cut(name, "/")
	var port int
	switch {
	case kind == "hysteria" || kind == "hysteria2" || kind == "tuic" || transport == "quic":
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
	default:
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = ln.Addr().(*net.TCPAddr).Port
		ln.Close()
	}
	in := nfFields{"type": kind, "tag": "in", "listen": "127.0.0.1", "listen_port": port}
	out := nfFields{"type": kind, "tag": "under-test", "server": "127.0.0.1", "server_port": port}
	user := nfFields{}
	secure := false
	var route nfFields
	switch kind {
	case "vless", "vmess":
		user["uuid"] = nfUserID
	case "tuic":
		user["uuid"] = nfUserID
		user["password"] = "local-test"
		secure = true
	case "hysteria":
		user["auth_str"] = "local-test"
		secure = true
		for _, m := range []nfFields{in, out} {
			m["up_mbps"] = 50
			m["down_mbps"] = 50
		}
	case "hysteria2", "anytls", "trojan":
		user["password"] = "local-test"
		secure = true
	case "shadowtls":
		server := httptest.NewTLSServer(nil)
		t.Cleanup(server.Close)
		cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
		in["handshake"] = nfFields{"server": "127.0.0.1", "server_port": server.Listener.Addr().(*net.TCPAddr).Port}
		out["tls"] = nfFields{"enabled": true, "server_name": "example.com", "certificate": cert}
		version := map[string]int{"1": 1, "2": 2, "3": 3}[transport]
		if version == 0 || !target.Addr.IsLoopback() || target.Port == 0 {
			t.Fatal("invalid ShadowTLS fixture")
		}
		transport = ""
		in["version"], out["version"] = version, version
		switch version {
		case 2:
			in["password"], out["password"] = "local-test", "local-test"
		case 3:
			in["users"] = []nfFields{{"name": "loop", "password": "local-test"}}
			out["password"] = "local-test"
		}
		route = nfFields{"rules": []nfFields{{"inbound": "in", "action": "route", "outbound": "local", "override_address": "127.0.0.1", "override_port": target.Port}}}
	case "shadowsocks":
		for _, m := range []nfFields{in, out} {
			m["method"] = "aes-128-gcm"
			m["password"] = "local-test"
		}
	case "snell":
		for _, m := range []nfFields{in, out} {
			m["version"] = 6
			m["psk"] = "local-test-123456"
		}
	case "mieru":
		in["users"] = []nfFields{{"name": "loop", "password": "local-test"}}
		out["username"] = "loop"
		out["password"] = "local-test"
		in["transport"] = "TCP"
		out["transport"] = "TCP"
	case "ssh":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.MarshalPrivateKey(priv, "loopback")
		if err != nil {
			t.Fatal(err)
		}
		in["host_key"] = string(pem.EncodeToMemory(key))
		out["host_key"] = string(ssh.MarshalAuthorizedKey(pk))
		in["users"] = []nfFields{{"name": "test", "password": "local-test"}}
		out["user"] = "test"
		out["password"] = "local-test"
	case "socks", "http":
		user["username"] = "test"
		user["password"] = "local-test"
	default:
		t.Fatal("unsupported fixture", kind)
	}
	if len(user) > 0 {
		in["users"] = []nfFields{user}
		for k, v := range user {
			out[k] = v
		}
	}
	if transport != "" {
		tr := nfFields{"type": transport}
		if transport == "xhttp" {
			tr["x_padding_bytes"] = "100-200"
			tr["mode"] = "packet-up"
		}
		if transport == "quic" {
			secure = true
		}
		if transport == "grpc" {
			tr["service_name"] = "loop"
			secure = true
		}
		in["transport"] = tr
		out["transport"] = tr
	}
	if secure {
		srv := httptest.NewTLSServer(nil)
		pair := srv.TLS.Certificates[0]
		srv.Close()
		der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
		key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		in["tls"] = nfFields{"enabled": true, "certificate": cert, "key": key}
		out["tls"] = nfFields{"enabled": true, "server_name": "example.com", "certificate": cert}
	}
	if transport == "reject" {
		delete(in, "transport")
		delete(out, "transport")
		out["password"] = "incorrect"
	}
	root := nfFields{"log": nfFields{"disabled": true}, "inbounds": []nfFields{in}, "outbounds": []nfFields{{"type": "direct", "tag": "local"}, out}}
	if route != nil {
		root["route"] = route
	}
	config, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := testAutoBox(t, Context(t.Context()), string(config))
	if err != nil {
		t.Fatal(err)
	}
	proxy, ok := instance.Outbound().Outbound("under-test")
	if !ok {
		t.Fatal("outbound missing")
	}
	return proxy
}

func nfEcho(t *testing.T) M.Socksaddr {
	t.Helper()
	return nfEchoWithTimeout(t, 12*time.Second)
}

func nfEchoWithTimeout(t *testing.T, timeout time.Duration) M.Socksaddr {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = c.SetDeadline(time.Now().Add(timeout)); _, _ = io.Copy(c, c) }()
		}
	}()
	return M.SocksaddrFromNet(ln.Addr()).Unwrap()
}

func nfExchange(ctx context.Context, out adapter.Outbound, dst M.Socksaddr, payload []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := out.DialContext(ctx, "tcp", dst)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	got := make([]byte, len(payload))
	if n, err := c.Write(payload); err != nil || n != len(payload) {
		return fmt.Errorf("write %d: %w", n, err)
	}
	if _, err = io.ReadFull(c, got); err != nil {
		return fmt.Errorf("echo: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return errors.New("echo mismatch")
	}
	return nil
}

func TestNFS53QUICReuse(t *testing.T) {
	for _, name := range []string{"hysteria", "hysteria2", "tuic"} {
		t.Run(name, func(t *testing.T) {
			out := nfProtocolPair(t, name)
			out.(adapter.IdleConnectionKeeper).SetKeepIdleConnections(true)
			dst := nfEcho(t)
			for i := range 2 {
				if err := nfExchange(t.Context(), out, dst, bytes.Repeat([]byte{byte(i + 1)}, 4096)); err != nil {
					t.Fatal(err)
				}
				nfDatagram(t, out)
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				c, err := out.DialContext(ctx, "tcp", dst)
				if c != nil {
					c.Close()
				}
				if !errors.Is(err, context.Canceled) || c != nil {
					t.Errorf("canceled TCP request acquired a stream: %v", err)
				}
				pc, err := out.ListenPacket(ctx, dst)
				if pc != nil {
					pc.Close()
				}
				if !errors.Is(err, context.Canceled) || pc != nil {
					t.Errorf("canceled UDP request acquired a session: %v", err)
				}
				out.(adapter.InterfaceUpdateListener).InterfaceUpdated(t.Context())
			}
		})
	}
}

func nfDatagram(t *testing.T, out adapter.Outbound) {
	t.Helper()
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(6 * time.Second))
	go func() {
		var b [4096]byte
		for {
			n, addr, err := server.ReadFrom(b[:])
			if err != nil {
				return
			}
			if _, err = server.WriteTo(b[:n], addr); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	pc, err := out.ListenPacket(ctx, M.SocksaddrFromNet(server.LocalAddr()).Unwrap())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for _, size := range []int{64, 1200} {
		data := bytes.Repeat([]byte{0x5c}, size)
		if _, err = pc.WriteTo(data, server.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		var got [2048]byte
		n, _, err := pc.ReadFrom(got[:])
		if err != nil || !bytes.Equal(got[:n], data) {
			t.Fatalf("datagram %d got %d, %v", size, n, err)
		}
	}
}

func TestNFS52Transports(t *testing.T) {
	for _, name := range []string{"vless", "vmess", "trojan", "vless/ws", "vless/httpupgrade", "vless/grpc", "vless/quic", "vless/http", "vless/xhttp"} {
		t.Run(name, func(t *testing.T) {
			out := nfProtocolPair(t, name)
			dst := nfEcho(t)
			for i := range 2 {
				if err := nfExchange(t.Context(), out, dst, bytes.Repeat([]byte{byte(i + 1)}, 8192)); err != nil {
					t.Fatal(err)
				}
				if listener, ok := out.(adapter.InterfaceUpdateListener); ok {
					listener.InterfaceUpdated(t.Context())
				}
			}
		})
	}
}

func TestNFS54Proxies(t *testing.T) {
	for _, name := range []string{"shadowsocks", "anytls", "snell", "mieru"} {
		t.Run(name, func(t *testing.T) {
			out := nfProtocolPair(t, name)
			dst := nfEcho(t)
			for range 2 {
				if err := nfExchange(t.Context(), out, dst, bytes.Repeat([]byte{4}, 1024)); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				c, err := out.DialContext(ctx, "tcp", dst)
				if c != nil {
					c.Close()
				}
				if err == nil || c != nil {
					t.Errorf("canceled TCP acquired a stream")
				}
			}
			nfDatagram(t, out)
		})
	}
}

func TestNFS55StandardProxies(t *testing.T) {
	for _, name := range []string{"http", "socks", "ssh"} {
		t.Run(name, func(t *testing.T) {
			out := nfProtocolPair(t, name)
			dst := nfEcho(t)
			for i := range 3 {
				if err := nfExchange(t.Context(), out, dst, bytes.Repeat([]byte{byte(i + 3)}, 2048)); err != nil {
					t.Fatal(err)
				}
				if i == 1 {
					if l, ok := out.(adapter.InterfaceUpdateListener); ok {
						l.InterfaceUpdated(t.Context())
					}
				}
			}
			if name == "socks" {
				nfDatagram(t, out)
			}
		})
		t.Run(name+"-reject", func(t *testing.T) {
			out := nfProtocolPair(t, name+"/reject")
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			c, err := out.DialContext(ctx, "tcp", nfEcho(t))
			if c != nil {
				c.Close()
			}
			if err == nil || ctx.Err() != nil {
				t.Fatalf("expected prompt authentication error, got %v, %v", err, ctx.Err())
			}
			t.Log("local authentication rejected", err)
		})
	}
}

func TestNFS54ShadowTLS(t *testing.T) {
	for _, name := range []string{"shadowtls/1", "shadowtls/2", "shadowtls/3"} {
		t.Run(name, func(t *testing.T) {
			out, dst := nfStreamPair(t, name)
			for range 2 {
				if err := nfExchange(t.Context(), out, dst, bytes.Repeat([]byte{9}, 4096)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
