package masque

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestNFMasqueSetupRetryDelay(t *testing.T) {
	e := &Tunnel{}
	for i, want := range []time.Duration{time.Second, 2*time.Second, 4*time.Second, 8*time.Second, 16*time.Second, 30*time.Second, 30*time.Second, 30*time.Second} {
		if got := e.setupRetryDelay(uint8(i+1)); got != want {
			t.Fatalf("failure %d: got %v, want %v", i+1, got, want)
		}
	}
	e.options.ReconnectDelay = time.Millisecond
	if got := e.setupRetryDelay(1); got != 250*time.Millisecond {
		t.Fatalf("minimum delay: %v", got)
	}
	if got := e.setupRetryDelay(8); got != 30*time.Second {
		t.Fatalf("capped delay: %v", got)
	}
	e.options.ReconnectDelay = time.Minute
	if got := e.setupRetryDelay(8); got != time.Minute {
		t.Fatalf("explicit delay shortened: %v", got)
	}
}

func TestNFMasqueSetupBackoffResetsAfterSuccess(t *testing.T) {
	var calls atomic.Int32
	connected := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	e, _ := nfLifeTunnel(t, func(context.Context) (io.Closer, IpConn, *http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, nil, nil, errors.New("temporary setup failure")
		}
		return closerFunc(connected.Close), connected, &http.Response{StatusCode: http.StatusOK}, nil
	})
	start := time.Now()
	session, err := e.getSession()
	if err != nil || session == nil {
		t.Fatalf("session: %v", err)
	}
	if time.Since(start) < 200*time.Millisecond || calls.Load() != 2 {
		t.Fatal("retry did not wait or attempted extra connections")
	}
	e.stateMu.Lock()
	failures, next := e.setupFailures, e.nextAttempt
	e.stateMu.Unlock()
	if failures != 0 || !next.IsZero() {
		t.Fatalf("successful setup did not reset retry state: %d %v", failures, next)
	}
}
