//go:build with_quic

package include

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/wireguard"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

// A local SOCKS exit carried over a second SOCKS hop. Both inbound
// destinations use the independent direct outbound.
func nfTwoHops(t *testing.T) adapter.Outbound {
	t.Helper()
	a, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	first, second := a.Addr().(*net.TCPAddr).Port, b.Addr().(*net.TCPAddr).Port
	a.Close()
	b.Close()
	config := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[
 {"type":"socks","tag":"one","listen":"127.0.0.1","listen_port":%[1]d},
 {"type":"socks","tag":"two","listen":"127.0.0.1","listen_port":%[2]d}],
 "outbounds":[{"type":"direct","tag":"local"},
 {"type":"socks","tag":"via","server":"127.0.0.1","server_port":%[1]d},
 {"type":"socks","tag":"exit","server":"127.0.0.1","server_port":%[2]d,"detour":"via"}]}`, first, second)
	box, err := testAutoBox(t, Context(t.Context()), config)
	if err != nil {
		t.Fatal(err)
	}
	out, ok := box.Outbound().Outbound("exit")
	if !ok {
		t.Fatal("no exit")
	}
	return out
}

func nfFaultProxy(t *testing.T, kind string) adapter.Outbound {
	if kind == "chain" {
		return nfTwoHops(t)
	}
	return nfProtocolPair(t, kind)
}

func TestNFS61Recovery(t *testing.T) {
	for _, kind := range []string{"chain", "vless/grpc", "hysteria2", "tuic", "ssh", "anytls", "mieru"} {
		t.Run(kind, func(t *testing.T) {
			out := nfFaultProxy(t, kind)
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var accepted atomic.Int32
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					c, err := ln.AcceptTCP()
					if err != nil {
						return
					}
					n := accepted.Add(1)
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					if n == 1 {
						var one [1]byte
						_, _ = c.Read(one[:])
						_ = c.SetLinger(0)
					} else {
						_, _ = io.Copy(c, c)
					}
					c.Close()
				}
			}()
			dst := M.SocksaddrFromNet(ln.Addr()).Unwrap()
			payload := bytes.Repeat([]byte{0x4b}, 4096)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			err = nfExchange(ctx, out, dst, payload)
			cancel()
			if err == nil {
				t.Fatal("reset stream unexpectedly echoed")
			}
			for range 3 {
				if err := nfExchange(t.Context(), out, dst, payload); err != nil {
					t.Fatal(err)
				}
			}
			ln.Close()
			<-done
			if got := accepted.Load(); got != 4 {
				t.Fatalf("unexpected reconnects: %d", got)
			}
		})
	}
}

// Only the network namespace harness starts this matrix. It switches the
// outgoing veth while the same four NF instances stay online.
func TestNFS61Link(t *testing.T) {
	if os.Getenv("NF61_LINK") != "1" {
		return
	}
	for _, name := range []string{"nf1", "nf2"} {
		if _, err := net.InterfaceByName(name); err != nil {
			t.Fatal("private veth namespace required", err)
		}
	}
	start := time.Now()
	nfRuntimeSample(t, start, "start")
	if !t.Run("matrix", func(t *testing.T) {
		kinds := []string{"chain", "vless/grpc", "tuic", "mieru"}
		var proxies []adapter.Outbound
		for _, kind := range kinds {
			proxies = append(proxies, nfFaultProxy(t, kind))
		}
		in := bufio.NewScanner(os.Stdin)
		dst := M.ParseSocksaddr("198.18.0.1:32161")
		dialer := new(nfLinkPackets)
		bind := wireguard.NewClientBind(t.Context(), nil, dialer, dst)
		defer bind.Close()
		rx, _, err := bind.Open(0)
		if err != nil || len(rx) != 1 {
			t.Fatal(err)
		}
		ep, err := bind.ParseEndpoint(dst.String())
		if err != nil {
			t.Fatal(err)
		}
		for i, stage := range []string{"online", "outage", "switched", "impaired", "recovered"} {
			fmt.Println("NF61 ready", stage)
			if !in.Scan() || in.Text() != stage {
				t.Fatal("missing namespace barrier", stage)
			}
			for j, out := range proxies {
				timeout := 6 * time.Second
				if stage == "outage" {
					timeout = 350 * time.Millisecond
				}
				if stage == "switched" {
					if listener, ok := out.(adapter.InterfaceUpdateListener); ok {
						listener.InterfaceUpdated(t.Context())
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), timeout)
				at := time.Now()
				err := nfExchange(ctx, out, dst, bytes.Repeat([]byte{byte(i), byte(j)}, 16384))
				cancel()
				fmt.Printf("NF61,%s,%s,%d,%t\n", stage, kinds[j], time.Since(at).Microseconds(), err == nil)
				if (stage == "outage") != (err != nil) {
					t.Fatalf("%s/%s: %v", stage, kinds[j], err)
				}
			}
			dialer.check(t, stage, bind, rx[0], ep)
			nfRuntimeSample(t, start, stage)
		}
	}) {
		t.FailNow()
	}
	time.Sleep(time.Second)
	nfRuntimeSample(t, start, "closed")
}

// Test the UDP bind below a WireGuard endpoint, without a peer or keys.
// All calls are synchronous. A retired socket is replaced by ListenPacket.
type nfLinkPackets struct {
	N.Dialer
	latest net.PacketConn
	opens  int
}

func (d *nfLinkPackets) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err == nil {
		d.latest = pc
		d.opens++
	}
	return pc, err
}
func (d *nfLinkPackets) check(t *testing.T, stage string, bind *wireguard.ClientBind, receive conn.ReceiveFunc, ep conn.Endpoint) {
	t.Helper()
	at := time.Now()
	payload := bytes.Repeat([]byte("NF61/"+stage), 64)
	batch := [][]byte{payload}
	if stage == "impaired" {
		// Independent datagrams in a lossy environment. No reliable UDP assumption.
		batch = [][]byte{payload, payload, payload, payload}
	}
	err := bind.Send(batch, ep, 0)
	received := false
	if err == nil {
		if err = d.latest.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		sizes := make([]int, 1)
		for range 32 {
			n, err := receive([][]byte{buf}, sizes, make([]conn.Endpoint, 1))
			if err != nil || n == 0 {
				break
			}
			msg := buf[:sizes[0]]
			if bytes.Equal(msg, payload) {
				received = true
				break
			}
			// A duplicate from the previous impaired batch may arrive late.
			if stage != "recovered" || !bytes.Equal(msg, bytes.Repeat([]byte("NF61/impaired"), 64)) {
				t.Fatal("unexpected bind payload")
			}
		}
	}
	fmt.Printf("NF61,%s,udp-bind,%d,%t\n", stage, time.Since(at).Microseconds(), received)
	if received != (stage != "outage") || d.opens > 2 {
		t.Fatalf("%s: reply=%t opens=%d send=%v", stage, received, d.opens, err)
	}
}
