package mieru

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	api "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/protocol"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type nfIdlePipe struct {
	N.Dialer
	conn net.Conn
}

func (p nfIdlePipe) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return p.conn, nil
}

// Pause after RunEventLoop has checked done, just before readOneSegment
// installs its next read timeout. Close must win over that later timeout.
type nfIdleBarrier struct {
	net.Conn
	entered chan struct{}
	proceed chan struct{}
	once    sync.Once
}

func (c *nfIdleBarrier) SetReadDeadline(d time.Time) error {
	c.once.Do(func() { close(c.entered); <-c.proceed })
	return c.Conn.SetReadDeadline(d)
}

type nfIdleDial struct{ barrier *nfIdleBarrier }

func (d nfIdleDial) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.barrier, nil
}

func TestNFS58MieruIdleClose(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	md := mieruDialer{dialer: nfIdlePipe{conn: left}}
	stream, err := md.DialContext(t.Context(), "tcp", "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	barrier := &nfIdleBarrier{Conn: stream, entered: make(chan struct{}), proceed: make(chan struct{})}
	block, err := cipher.BlockCipherFromPassword([]byte("loopback-only"), false)
	if err != nil {
		t.Fatal(err)
	}
	u, err := protocol.NewStreamUnderlay(t.Context(), nfIdleDial{barrier}, nil, &api.ClientDNSConfig{BypassDialerDNS: true}, "tcp", "127.0.0.1:1234", 1400, block, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Normally Mux accounts for the open and baseUnderlay.Close the close.
	protocol.UnderlayCurrEstablished.Add(1)
	defer u.Close()
	done := make(chan error, 1)
	go func() { done <- u.RunEventLoop(t.Context()) }()
	select {
	case <-barrier.entered:
	case <-time.After(2 * time.Second):
		close(barrier.proceed)
		t.Fatal("read did not start")
	}
	err = u.Close()
	close(barrier.proceed)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		_ = right.Close()
		<-done
		t.Fatal("closed Mieru underlay rearmed its read deadline and kept the socket")
	}
}

// The guard is limited to shutdown on the stream underlay. A future or
// cleared general deadline must allow ordinary Mieru read timeout updates.
func TestNFS58MieruDeadlines(t *testing.T) {
	for _, network := range []string{"tcp", "tcp4", "tcp6", "udp"} {
		t.Run(network, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			md := mieruDialer{dialer: nfIdlePipe{conn: a}}
			conn, err := md.DialContext(t.Context(), network, "127.0.0.1:1234")
			if err != nil {
				t.Fatal(err)
			}
			if network == "udp" {
				if conn != a {
					t.Fatal("unexpected packet adapter")
				}
				return
			}
			for _, d := range []time.Time{time.Now().Add(time.Minute), {}, time.Now(), {}, time.Now().Add(-time.Second), {}} {
				if err := conn.SetDeadline(d); err != nil {
					t.Fatal(err)
				}
				err := conn.SetReadDeadline(time.Now().Add(time.Second))
				if !d.IsZero() && !d.After(time.Now()) {
					if err != net.ErrClosed {
						t.Fatal("shutdown deadline superseded", err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				result := make(chan error, 1)
				go func() { _, err := b.Write([]byte{42}); result <- err }()
				var data [1]byte
				if n, err := conn.Read(data[:]); err != nil || n != 1 || data[0] != 42 {
					t.Fatal(n, err)
				}
				if err := <-result; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
