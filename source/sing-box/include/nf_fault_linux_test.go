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
	M "github.com/sagernet/sing/common/metadata"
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
			nfRuntimeSample(t, start, stage)
		}
	}) {
		t.FailNow()
	}
	time.Sleep(time.Second)
	nfRuntimeSample(t, start, "closed")
}
