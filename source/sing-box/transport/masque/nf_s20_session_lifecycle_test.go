package masque

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This fixture never dials sockets: it models a connector completing after
// cancellation, and verifies that a stopped tunnel cannot publish its result.
func TestNFS20MasqueCloseRejectsLateSetup(t *testing.T) {
	entered := make(chan struct{})
	late := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	var calls, closes atomic.Int32
	e, _ := nfLifeTunnel(t, func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
		calls.Add(1)
		close(entered)
		<-ctx.Done()
		return closerFunc(func() error {
			closes.Add(1)
			return late.Close()
		}), late, &http.Response{StatusCode: http.StatusOK}, nil
	})
	e.options.HandshakeTimeout = time.Minute
	type outcome struct {
		session *tunnelSession
		err error
	}
	opened := make(chan outcome, 1)
	go func() {
		session, err := e.getSession()
		opened <- outcome{session, err}
	}()
	nfWait(t, entered)
	stopped := make(chan error, 1)
	go func() { stopped <- e.Close() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tunnel shutdown did not complete")
	}
	select {
	case result := <-opened:
		if result.session != nil || !errors.Is(result.err, context.Canceled) {
			t.Fatalf("late setup was not cancelled: %+v", result)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("obsolete setup did not return")
	}
	nfWait(t, late.done)
	e.stateMu.Lock()
	published := e.session
	e.stateMu.Unlock()
	if published != nil || calls.Load() != 1 || closes.Load() != 1 {
		t.Fatalf("unexpected state after shutdown: published=%t calls=%d closes=%d", published != nil, calls.Load(), closes.Load())
	}
	if session, err := e.getSession(); session != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped tunnel reopened: %v", err)
	}
}

// A mock session has two independently owned resources. Concurrent retirement
// must close the outer resource exactly once and preserve its terminal error.
func TestNFS20MasqueSessionConcurrentClose(t *testing.T) {
	conn := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	terminal := errors.New("mock outer close")
	var closes atomic.Int32
	session := &tunnelSession{
		conn: conn,
		closer: closerFunc(func() error {
			closes.Add(1)
			return terminal
		}),
	}
	const callers = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- session.close()
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, terminal) {
			t.Fatalf("terminal close error not preserved: %v", err)
		}
	}
	nfWait(t, conn.done)
	if count := closes.Load(); count != 1 {
		t.Fatalf("outer resource closed %d times", count)
	}
}
