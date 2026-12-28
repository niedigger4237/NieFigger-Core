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

func nfS20ReadSnapshot(t *testing.T, e *Tunnel) SessionSnapshot {
	t.Helper()
	result := make(chan SessionSnapshot, 1)
	go func() { result <- e.SessionSnapshot() }()
	select {
	case snapshot := <-result:
		return snapshot
	case <-time.After(time.Second):
		t.Fatal("snapshot waited for a connection or lifecycle operation")
		return SessionSnapshot{}
	}
}

func TestNFS20MasquePassiveSessionSnapshot(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	conn := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	var calls atomic.Int32
	e, _ := nfLifeTunnel(t, func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
		calls.Add(1)
		close(entered)
		select {
		case <-release:
			return closerFunc(conn.Close), conn, &http.Response{StatusCode: http.StatusOK, ProtoMajor: 3}, nil
		case <-ctx.Done():
			return nil, nil, nil, ctx.Err()
		}
	})
	if snapshot := nfS20ReadSnapshot(t, e); snapshot.State != SessionNoSession || calls.Load() != 0 {
		t.Fatalf("snapshot triggered a connection: %+v calls=%d", snapshot, calls.Load())
	}
	before := time.Now()
	opened := make(chan error, 1)
	go func() {
		_, err := e.getSession()
		opened <- err
	}()
	nfWait(t, entered)
	if snapshot := nfS20ReadSnapshot(t, e); snapshot.State != SessionConnecting || snapshot.HTTPMajor != 0 || !snapshot.PublishedAt.IsZero() {
		t.Fatalf("unpublished setup: %+v", snapshot)
	}
	close(release)
	select {
	case err := <-opened:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3*time.Second):
		t.Fatal("mock session was not published")
	}
	snapshot := nfS20ReadSnapshot(t, e)
	if snapshot.State != SessionPublished || snapshot.HTTPMajor != 3 || snapshot.PublishedAt.Before(before) || snapshot.PublishedAt.After(time.Now()) || !snapshot.RetryAt.IsZero() {
		t.Fatalf("published session: %+v", snapshot)
	}
	e.ResetNetwork()
	nfWait(t, conn.done)
	snapshot = nfS20ReadSnapshot(t, e)
	if snapshot.State != SessionNoSession || snapshot.HTTPMajor != 0 || !snapshot.PublishedAt.IsZero() || calls.Load() != 1 {
		t.Fatalf("reset left stale state or started a connection: %+v calls=%d", snapshot, calls.Load())
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if snapshot := nfS20ReadSnapshot(t, e); snapshot.State != SessionCancelled || snapshot.HTTPMajor != 0 {
		t.Fatalf("cancelled session: %+v", snapshot)
	}
}

func TestNFS20MasqueSessionSnapshotRetryWait(t *testing.T) {
	connected := &nfLifeConn{done: make(chan struct{}), fail: make(chan struct{})}
	var calls atomic.Int32
	e, _ := nfLifeTunnel(t, func(context.Context) (io.Closer, IpConn, *http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, nil, nil, errors.New("mock failure")
		}
		return closerFunc(connected.Close), connected, &http.Response{StatusCode: http.StatusOK, ProtoMajor: 2}, nil
	})
	e.options.ReconnectDelay = time.Minute
	opened := make(chan error, 1)
	go func() {
		_, err := e.getSession()
		opened <- err
	}()
	ticker := time.NewTicker(10*time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(3*time.Second)
	defer deadline.Stop()
	for {
		snapshot := nfS20ReadSnapshot(t, e)
		if snapshot.State == SessionRetryWait {
			if snapshot.ConsecutiveSetupFailures != 1 || !snapshot.RetryAt.After(time.Now()) || snapshot.HTTPMajor != 0 || !snapshot.PublishedAt.IsZero() {
				t.Fatalf("backoff state: %+v", snapshot)
			}
			break
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("retry state not observed: %+v", snapshot)
		}
	}
	e.ResetNetwork()
	select {
	case err := <-opened:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3*time.Second):
		t.Fatal("reset did not cancel stale backoff")
	}
	snapshot := nfS20ReadSnapshot(t, e)
	if snapshot.State != SessionPublished || snapshot.HTTPMajor != 2 || snapshot.ConsecutiveSetupFailures != 0 || !snapshot.RetryAt.IsZero() || calls.Load() != 2 {
		t.Fatalf("new session retained stale retry state: %+v calls=%d", snapshot, calls.Load())
	}
}
