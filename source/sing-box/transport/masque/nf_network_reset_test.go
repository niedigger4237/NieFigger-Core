package masque

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestNFMasqueNetworkResetRetiresSession(t *testing.T) {
	first := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	second := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	var calls atomic.Int32
	e, _ := nfLifeTunnel(t, func(context.Context) (io.Closer, IpConn, *http.Response, error) {
		c := first
		if calls.Add(1) > 1 { c = second }
		return closerFunc(c.Close), c, &http.Response{StatusCode: 200}, nil
	})
	old, err := e.getSession()
	if err != nil { t.Fatal(err) }
	e.ResetNetwork()
	nfWait(t, first.done)
	current, err := e.getSession()
	if err != nil || current == old || current.conn != second { t.Fatalf("replacement: %v", err) }
	e.invalidate(old, io.EOF)
	if got, err := e.getSession(); err != nil || got != current || calls.Load() != 2 { t.Fatal("stale session invalidated replacement", err) }
}

func TestNFMasqueNetworkResetCancelsOldSetup(t *testing.T) {
	entered := make(chan struct{})
	first := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	second := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	var calls atomic.Int32
	e, _ := nfLifeTunnel(t, func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-ctx.Done()
			// Simulate an obsolete connector returning success after cancellation.
			return closerFunc(first.Close), first, &http.Response{StatusCode: 200}, nil
		}
		return closerFunc(second.Close), second, &http.Response{StatusCode: 200}, nil
	})
	e.options.HandshakeTimeout = time.Minute
	e.options.ReconnectDelay = time.Minute
	result := make(chan *tunnelSession, 1)
	go func() { s, _ := e.getSession(); result <- s }()
	nfWait(t, entered)
	e.ResetNetwork()
	nfWait(t, first.done)
	select {
	case got := <-result:
		if got == nil || got.conn != second || calls.Load() != 2 { t.Fatal("obsolete setup was retained") }
	case <-time.After(3*time.Second):
		t.Fatal("reset did not trigger a new setup")
	}
}
