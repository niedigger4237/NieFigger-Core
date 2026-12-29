package wireguard

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

// Model an outer detour socket failing while the inner bind remains open.
func TestNFPatch0025DetourSocketRecovery(t *testing.T) {
	for _, failure := range []string{"read", "write"} {
		t.Run(failure, func(t *testing.T) {
			server, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			if err := server.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			dialer := &nf025Dialer{}
			bind := NewClientBind(context.Background(), log.NewNOPFactory().Logger(), dialer, M.ParseSocksaddr(server.LocalAddr().String()))
			defer bind.Close()
			receivers, _, err := bind.Open(0)
			if err != nil || len(receivers) != 1 {
				t.Fatalf("open: %v", err)
			}
			ep, err := bind.ParseEndpoint(server.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			old, err := bind.connect()
			if err != nil {
				t.Fatal(err)
			}
			// Close the underlying transport, not the ClientBind wrapper.
			if err := old.PacketConn.Close(); err != nil {
				t.Fatal(err)
			}
			if failure == "read" {
				n, err := receivers[0]([][]byte{make([]byte, 32)}, make([]int, 1), make([]conn.Endpoint, 1))
				if n != 0 || err != nil {
					t.Fatalf("recoverable read: %d %v", n, err)
				}
			} else if err := bind.Send([][]byte{[]byte("lost")}, ep, 0); err == nil {
				t.Fatal("expected transport write failure")
			}
			select {
			case <-old.done:
			default:
				t.Fatal("failed transport was not retired")
			}
			if err := bind.Send([][]byte{[]byte("recovered")}, ep, 0); err != nil {
				t.Fatal(err)
			}
			payload := make([]byte, 32)
			n, addr, err := server.ReadFrom(payload)
			if err != nil || string(payload[:n]) != "recovered" {
				t.Fatalf("send after recovery: %d %v", n, err)
			}
			current := bind.conn.Load()
			if current == old || dialer.calls.Load() != 2 {
				t.Fatalf("expected one replacement socket, dials=%d", dialer.calls.Load())
			}
			// A stale failure must not retire the replacement.
			_ = old.Close()
			if _, err := server.WriteTo([]byte("reply"), addr); err != nil {
				t.Fatal(err)
			}
			if err := current.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			sizes := make([]int, 1)
			n, err = receivers[0]([][]byte{payload}, sizes, make([]conn.Endpoint, 1))
			if n != 1 || err != nil || string(payload[:sizes[0]]) != "reply" || dialer.calls.Load() != 2 {
				t.Fatalf("receive after recovery: %d %v %v", n, err, sizes)
			}
		})
	}
}

type nf025CancelDialer struct {
	N.Dialer
	entered chan struct{}
}

func (d *nf025CancelDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	close(d.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestNFPatch0025DetourCloseCancelsSend(t *testing.T) {
	dialer := &nf025CancelDialer{entered: make(chan struct{})}
	bind := NewClientBind(context.Background(), log.NewNOPFactory().Logger(), dialer, M.ParseSocksaddr("127.0.0.1:12345"))
	defer bind.Close()
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	ep, err := bind.ParseEndpoint("127.0.0.1:12345")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- bind.Send([][]byte{[]byte("test")}, ep, 0)
	}()
	select {
	case <-dialer.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("dial did not start")
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("send retry delay was not cancelled")
	}
}
