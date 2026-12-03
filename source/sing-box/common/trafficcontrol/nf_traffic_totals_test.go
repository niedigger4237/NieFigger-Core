package trafficcontrol

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gofrs/uuid/v5"
)

type nfTotalsTracker struct {
	info TrackerMetadata
}

func (t *nfTotalsTracker) Metadata() *TrackerMetadata { return &t.info }
func (t *nfTotalsTracker) Close() error               { return nil }

func nfNewTotalsTracker(t *testing.T, up, down int64) *nfTotalsTracker {
	t.Helper()
	id, err := uuid.NewV4()
	if err != nil {
		t.Fatal(err)
	}
	tracker := &nfTotalsTracker{info: TrackerMetadata{ID: id, Upload: new(atomic.Int64), Download: new(atomic.Int64)}}
	tracker.info.Upload.Store(up)
	tracker.info.Download.Store(down)
	return tracker
}

func nfCheckTotals(t *testing.T, m *Manager, up, down int64) {
	t.Helper()
	if gotUp, gotDown := m.Total(); gotUp != up || gotDown != down {
		t.Fatalf("totals = (%d, %d), want (%d, %d)", gotUp, gotDown, up, down)
	}
}

func TestNFPatchZZClashTrafficClosedHistory(t *testing.T) {
	m := NewManager()
	nfCheckTotals(t, m, 0, 0)
	active := nfNewTotalsTracker(t, 3, 5)
	m.join(active)
	n := closedConnectionsLimit + 7
	for i := 0; i < n; i++ {
		tracker := nfNewTotalsTracker(t, 7, 11)
		m.join(tracker)
		m.leave(tracker)
		m.leave(tracker)
	}
	if got := len(m.ClosedConnections()); got != closedConnectionsLimit {
		t.Fatalf("closed history length = %d", got)
	}
	if got := m.ConnectionsLen(); got != 1 {
		t.Fatalf("active connections = %d", got)
	}
	up, down := int64(n)*7+3, int64(n)*11+5
	nfCheckTotals(t, m, up, down)
	m.Clear()
	m.Clear()
	if got := len(m.ClosedConnections()); got != 0 {
		t.Fatalf("closed history after clear = %d", got)
	}
	nfCheckTotals(t, m, up, down)
	m.leave(active)
	nfCheckTotals(t, m, up, down)
}

func TestNFPatchZZClashTrafficConcurrentClose(t *testing.T) {
	m := NewManager()
	const n = 64
	trackers := make([]*nfTotalsTracker, n)
	for i := range trackers {
		trackers[i] = nfNewTotalsTracker(t, 3, 5)
		m.join(trackers[i])
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, tracker := range trackers {
		wg.Add(1)
		go func(tracker *nfTotalsTracker) {
			defer wg.Done()
			<-start
			m.leave(tracker)
			m.leave(tracker)
		}(tracker)
	}
	close(start)
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			m.Clear()
		}
		up, down := m.Total()
		if up != n*3 || down != n*5 {
			wg.Wait()
			t.Fatalf("concurrent totals = (%d, %d)", up, down)
		}
	}
	wg.Wait()
	nfCheckTotals(t, m, n*3, n*5)
	if m.ConnectionsLen() != 0 {
		t.Fatal("connections remain active")
	}
}
