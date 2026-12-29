package wireguard

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

type s41Dialer struct {
	N.Dialer
	late   chan struct{}
	calls  atomic.Int32
	closed atomic.Int32
}

type s41Socket struct {
	net.PacketConn
	d *s41Dialer
}

func (s *s41Socket) Close() error {
	s.d.closed.Add(1)
	return s.PacketConn.Close()
}

func (d *s41Dialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	i := d.calls.Add(1)
	if i == 1 {
		return nil, net.ErrClosed
	}
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if i == 2 && d.late != nil {
		close(d.late)
		<-ctx.Done()
	}
	return &s41Socket{c, d}, nil
}

func TestNFS41LateSocket(t *testing.T) {
	d := &s41Dialer{late: make(chan struct{})}
	b := NewClientBind(t.Context(), nil, d, M.Socksaddr{})
	defer b.Close()
	old, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = b.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) {
		t.Fatal("duplicate Open")
	}
	if _, err = b.connect(); err == nil || b.conn.Load() != nil {
		t.Fatal("failed socket published")
	}
	result := make(chan error, 1)
	go func() { _, err := b.connect(); result <- err }()
	select {
	case <-d.late:
	case <-time.After(3 * time.Second):
		t.Fatal("dial did not start")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { b.Close() })
	}
	wg.Wait()
	if err := <-result; !errors.Is(err, context.Canceled) || b.conn.Load() != nil || d.closed.Load() != 1 {
		t.Fatalf("late socket leaked: %v", err)
	}
	if _, _, err = b.Open(0); err != nil {
		t.Fatal(err)
	}
	fresh, err := b.connect()
	if err != nil {
		t.Fatal(err)
	}
	if err = fresh.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = old[0]([][]byte{make([]byte, 256)}, make([]int, 1), make([]conn.Endpoint, 1))
	if !errors.Is(err, net.ErrClosed) || b.conn.Load() != fresh || d.closed.Load() != 1 {
		t.Fatal("old reader used new socket")
	}
	if err = b.Close(); err != nil || d.closed.Load() != 2 {
		t.Fatal("new socket not released")
	}
}

func TestNFS41Reopen(t *testing.T) {
	d := &s41Dialer{}
	b := NewClientBind(t.Context(), nil, d, M.Socksaddr{})
	defer b.Close()
	for range 32 {
		if _, _, err := b.Open(0); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { _, _ = b.connect() })
		}
		wg.Go(func() { b.Close() })
		wg.Go(func() { b.Close() })
		wg.Wait()
		if b.conn.Load() != nil {
			t.Fatal("socket survived close")
		}
	}
	if got := d.calls.Load(); got > 0 && got-1 != d.closed.Load() {
		t.Fatalf("attempts %d, closes %d", got, d.closed.Load())
	}
}
