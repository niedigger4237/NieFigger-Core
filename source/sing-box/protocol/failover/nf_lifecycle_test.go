package failover

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

type nfBroken struct {
	net.Conn
	closed atomic.Int32
}

func (*nfBroken) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (c *nfBroken) Close() error            { c.closed.Add(1); return nil }

type nfRoute struct {
	adapter.Outbound
	calls  int
	cancel context.CancelFunc
}

func (r *nfRoute) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	r.calls++
	r.cancel()
	if r.calls == 2 {
		return new(nfBroken), nil
	}
	return nil, io.ErrClosedPipe
}

func TestNFS56FailoverSetup(t *testing.T) {
	conn := new(nfBroken)
	f := Failover{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) { return conn, nil }}
	if got, err := f.DialContext(t.Context(), "tcp", Destination); err == nil || got != nil || conn.closed.Load() != 1 {
		t.Errorf("failed request, close count %d, %v", conn.closed.Load(), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	route := &nfRoute{cancel: cancel}
	retry := cycleStrategy([]adapter.Outbound{route}, log.NewNOPFactory().Logger(), 0)
	if _, err := retry(ctx, "tcp", Destination); !errors.Is(err, context.Canceled) || route.calls != 1 {
		t.Errorf("retried canceled dial %d times", route.calls)
	}
}

func TestNFS56FailoverFrames(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(3 * time.Second))
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	sender := NewFailoverConn(t.Context(), a, nil, nil)
	receiver := NewFailoverConn(t.Context(), b, nil, nil)
	done := make(chan error, 1)
	go func() { _, err := sender.Write([]byte("hello")); done <- err }()
	var first [1]byte
	if _, err := io.ReadFull(receiver, first[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(receiver, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if receiver.readIndex != 1 {
		t.Errorf("counted %d reads of one frame as independent frames", receiver.readIndex)
	}
	data := bytes.Repeat([]byte{7}, 65537)
	go func() { _, err := sender.Write(data); done <- err }()
	got := make([]byte, len(data))
	if n, err := receiver.Read(got); err != nil || n != 65535 {
		t.Fatalf("first frame of large write: %d %v", n, err)
	}
	if _, err := io.ReadFull(receiver, got[65535:]); err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if receiver.readIndex != 3 || sender.writeIndex != 3 {
		t.Fatal("replay counters disagree")
	}
}

func TestNFS56FailoverClose(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := NewFailoverConn(t.Context(), a, nil, nil)
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		_ = b.Close()
		t.Fatal("close blocked on terminal frame")
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 4)); !errors.Is(err, io.EOF) {
		t.Fatalf("socket still open: %v", err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("reopened closed session")
	}
}

func TestNFS56RestoreAfterPartialRead(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := NewFailoverConn(t.Context(), a, nil, nil)
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	_ = y.SetDeadline(time.Now().Add(3 * time.Second))
	go func() {
		_, _ = b.Write([]byte{0, 4, 'a', 'b'})
		_ = b.Close()
	}()
	read := make(chan error, 1)
	var got [4]byte
	go func() { _, err := io.ReadFull(c, got[:]); read <- err }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c.mtx.RLock()
		waiting := c.await != nil
		c.mtx.RUnlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("reader not waiting for replacement")
		}
		time.Sleep(time.Millisecond)
	}
	restored := make(chan error, 1)
	go func() { restored <- c.RestoreConn(x) }()
	var index [4]byte
	if _, err := io.ReadFull(y, index[:]); err != nil || index != [4]byte{} {
		t.Fatal("partial frame acknowledged", err)
	}
	if _, err := y.Write(index[:]); err != nil {
		t.Fatal(err)
	}
	if err := <-restored; err != nil {
		t.Fatal(err)
	}
	if _, err := y.Write([]byte{0, 4, 'a', 'b', 'c', 'd'}); err != nil {
		t.Fatal(err)
	}
	if err := <-read; err != nil || string(got[:]) != "abcd" {
		t.Fatal("replayed a partial frame", got, err)
	}
	go c.Close()
	var end [2]byte
	if _, err := io.ReadFull(y, end[:]); err != nil || end != [2]byte{} {
		t.Fatal("missing terminal frame", err)
	}
}
