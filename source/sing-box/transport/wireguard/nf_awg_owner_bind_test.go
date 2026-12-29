package wireguard

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
)

// No privileged TUN or network namespace is required; the ClientBind below
// nevertheless opens and closes real UDP sockets through the detour dialer.
type nfOwnerTestTUN struct {
	events chan tun.Event
	done   chan struct{}
}

func (t *nfOwnerTestTUN) File() *os.File { return nil }
func (t *nfOwnerTestTUN) Read(_ [][]byte, _ []int, _ int) (int, error) {
	<-t.done
	return 0, os.ErrClosed
}
func (t *nfOwnerTestTUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (t *nfOwnerTestTUN) MTU() (int, error) { return 1420, nil }
func (t *nfOwnerTestTUN) Name() (string, error) { return "nf-owner-test", nil }
func (t *nfOwnerTestTUN) Events() <-chan tun.Event { return t.events }
func (t *nfOwnerTestTUN) BatchSize() int { return 1 }
func (t *nfOwnerTestTUN) Close() error {
	close(t.done)
	close(t.events)
	return nil
}

func TestNFAWGOwnerClientBindSocketLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			addr := "127.0.0.1:0"
			if network == "udp6" {
				addr = "[::1]:0"
			}
			server, err := net.ListenPacket(network, addr)
			if err != nil {
				if network == "udp6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer server.Close()
			dialer := &nfOwnerLoopbackDialer{network: network, addr: addr}
			bind := NewClientBind(ctx, log.NewNOPFactory().Logger(), dialer, M.ParseSocksaddr(server.LocalAddr().String()))
			tunDevice := &nfOwnerTestTUN{events: make(chan tun.Event), done: make(chan struct{})}
			dev := device.NewDevice(ctx, tunDevice, bind, device.NewLogger(device.LogLevelSilent, ""), 2, 0, true)
			defer dev.Close()
			dev.SetNieFiggerAWGOwnerRecovery(func(int) ([]byte, error) { return []byte("trial"), nil })
			ep := &Endpoint{device: dev}
			if err := dev.Up(); err != nil {
				t.Fatal(err)
			}
			waitSocket := func(previous *wireConn) *wireConn {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					if socket := bind.conn.Load(); socket != nil && socket != previous {
						return socket
					}
					time.Sleep(time.Millisecond)
				}
				t.Fatal("no new detour socket")
				return nil
			}
			first := waitSocket(nil)
			if err := ep.BindUpdateFromRecoveryOwner(ctx); err != nil {
				t.Fatal(err)
			}
			second := waitSocket(first)
			select {
			case <-first.done:
			default:
				t.Fatal("old detour socket leaked")
			}
			canceled, stop := context.WithCancel(ctx)
			stop()
			if err := ep.BindUpdateFromRecoveryOwner(canceled); !errors.Is(err, context.Canceled) {
				t.Fatal("canceled owner reset", err)
			}
			if bind.conn.Load() != second || dialer.calls.Load() != 2 {
				t.Fatal("extra detour socket created")
			}
			if err := dev.Down(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-second.done:
			default:
				t.Fatal("detour socket leaked on down")
			}
		})
	}
}

type nfOwnerLoopbackDialer struct {
	N.Dialer
	network, addr string
	calls atomic.Int32
}

func (d *nfOwnerLoopbackDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	d.calls.Add(1)
	return (&net.ListenConfig{}).ListenPacket(ctx, d.network, d.addr)
}
