package masque

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/masque"
)

// Embedding an uninitialized tunnelClient intentionally makes unexpected
// DialContext, ListenPacket or Close calls fail in these passive-read tests.
type nfS20SnapshotClient struct {
	tunnelClient
	snapshot masque.SessionSnapshot
	reads atomic.Int32
}

func (c *nfS20SnapshotClient) SessionSnapshot() masque.SessionSnapshot {
	c.reads.Add(1)
	return c.snapshot
}

func TestNFS20MasqueOutboundSnapshotUnavailableStates(t *testing.T) {
	if got := (*Outbound)(nil).SessionSnapshot(); got.State != OutboundSessionUnavailable {
		t.Fatalf("nil outbound: %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &Outbound{ctx: ctx, await: make(chan struct{})}
	read := make(chan masque.SessionSnapshot, 1)
	go func() { read <- w.SessionSnapshot() }()
	select {
	case snapshot := <-read:
		if snapshot.State != OutboundSessionPending {
			t.Fatalf("unpublished client: %+v", snapshot)
		}
	case <-time.After(time.Second):
		t.Fatal("status blocked on publication")
	}
	close(w.await)
	if got := w.SessionSnapshot(); got.State != OutboundSessionUnavailable {
		t.Fatalf("failed publication: %+v", got)
	}

	other := &Outbound{ctx: ctx, await: make(chan struct{}), client: &struct{ tunnelClient }{}}
	close(other.await)
	if got := other.SessionSnapshot(); got.State != OutboundSessionUnsupported {
		t.Fatalf("client without CONNECT-IP snapshot: %+v", got)
	}
	cancel()
	if got := other.SessionSnapshot(); got.State != masque.SessionCancelled {
		t.Fatalf("cancelled outbound: %+v", got)
	}
}

func TestNFS20MasqueOutboundSnapshotPublication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	expected := masque.SessionSnapshot{
		State: masque.SessionPublished,
		HTTPMajor: 3,
		PublishedAt: time.Now(),
	}
	client := &nfS20SnapshotClient{snapshot: expected}
	w := &Outbound{ctx: ctx, await: make(chan struct{})}
	const readers, iterations = 8, 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan masque.SessionSnapshot, readers*iterations)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for n := 0; n < iterations; n++ {
				got := w.SessionSnapshot()
				if got.State == OutboundSessionPending {
					continue
				}
				if got != expected {
					errs <- got
				}
			}
		}()
	}
	close(start)
	// Match the actual startup publication order.
	w.client = client
	close(w.await)
	wg.Wait()
	close(errs)
	for got := range errs {
		t.Fatalf("inconsistent snapshot during publication: %+v", got)
	}
	if got := w.SessionSnapshot(); got != expected {
		t.Fatalf("published status: %+v", got)
	}
	reads := client.reads.Load()
	cancel()
	if got := w.SessionSnapshot(); got.State != masque.SessionCancelled || !got.PublishedAt.IsZero() || got.HTTPMajor != 0 {
		t.Fatalf("cancelled client exposed stale state: %+v", got)
	}
	if got := client.reads.Load(); got != reads {
		t.Fatalf("read cancelled client: %d != %d", got, reads)
	}
}
