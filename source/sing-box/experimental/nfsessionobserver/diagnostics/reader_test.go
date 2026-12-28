package diagnostics

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/nfsessionobserver"
)

type masqueProvider struct {
	get func() adapter.NFMasqueSessionStatus
}

func (p *masqueProvider) NFMasqueSessionStatus() adapter.NFMasqueSessionStatus {
	return p.get()
}

type wireGuardProvider struct {
	get func() adapter.NFWireGuardSessionStatus
}

func (p *wireGuardProvider) NFWireGuardSessionStatus() adapter.NFWireGuardSessionStatus {
	return p.get()
}

var (
	_ adapter.NFMasqueSessionStatusProvider    = (*masqueProvider)(nil)
	_ adapter.NFWireGuardSessionStatusProvider = (*wireGuardProvider)(nil)
)

func newReader(t *testing.T, age time.Duration) *Reader {
	t.Helper()
	r, err := NewReader(age)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for diagnostic read")
		var zero T
		return zero
	}
}

func TestProviderResultsRemainIndependentCopies(t *testing.T) {
	r := newReader(t, time.Minute)
	mValue := adapter.NFMasqueSessionStatus{State: "cancelled"}
	wValue := adapter.NFWireGuardSessionStatus{Status: "transport_not_ready"}
	m := &masqueProvider{get: func() adapter.NFMasqueSessionStatus { return mValue }}
	w := &wireGuardProvider{get: func() adapter.NFWireGuardSessionStatus { return wValue }}
	mResult := r.ReadMASQUE(m)
	wResult := r.ReadWireGuard(w)
	if !mResult.Accepted || mResult.Value == nil || *mResult.Value != mValue {
		t.Fatalf("MASQUE observation: %+v", mResult)
	}
	if !wResult.Accepted || wResult.Value == nil || *wResult.Value != wValue {
		t.Fatalf("WireGuard observation: %+v", wResult)
	}
	// A known non-ready provider state is still a present diagnostic read.
	if s := r.Snapshot(); s.MASQUE.State != nfsessionobserver.Present || s.WireGuard.State != nfsessionobserver.Present {
		t.Fatalf("independent result availability: %+v", s)
	}
	mResult.Value.State = "modified_copy"
	wResult.Value.Status = "modified_copy"
	if got := r.ReadMASQUE(m); got.Value == nil || *got.Value != mValue {
		t.Fatal("MASQUE value was not copied")
	}
	if got := r.ReadWireGuard(w); got.Value == nil || *got.Value != wValue {
		t.Fatal("WireGuard value was not copied")
	}
}

func TestAbsentOptionalProviders(t *testing.T) {
	r := newReader(t, time.Minute)
	var typedM *masqueProvider
	var typedW *wireGuardProvider
	for _, m := range []adapter.NFMasqueSessionStatusProvider{
		nil, typedM, &masqueProvider{get: func() adapter.NFMasqueSessionStatus { return adapter.NFMasqueSessionStatus{} }},
	} {
		result := r.ReadMASQUE(m)
		if !result.Accepted || result.Value != nil || r.Snapshot().MASQUE.State != nfsessionobserver.Absent {
			t.Fatalf("missing MASQUE observation: %+v", result)
		}
	}
	for _, w := range []adapter.NFWireGuardSessionStatusProvider{
		nil, typedW, &wireGuardProvider{get: func() adapter.NFWireGuardSessionStatus { return adapter.NFWireGuardSessionStatus{} }},
	} {
		result := r.ReadWireGuard(w)
		if !result.Accepted || result.Value != nil || r.Snapshot().WireGuard.State != nfsessionobserver.Absent {
			t.Fatalf("missing WireGuard observation: %+v", result)
		}
	}
}

func TestBlockedMASQUEReadDoesNotBlockWireGuardOrReset(t *testing.T) {
	r := newReader(t, time.Minute)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	m := &masqueProvider{get: func() adapter.NFMasqueSessionStatus {
		close(entered)
		<-release
		return adapter.NFMasqueSessionStatus{State: "cancelled"}
	}}
	mResult := make(chan Result[adapter.NFMasqueSessionStatus], 1)
	go func() { mResult <- r.ReadMASQUE(m) }()
	receive(t, entered)

	w := &wireGuardProvider{get: func() adapter.NFWireGuardSessionStatus {
		return adapter.NFWireGuardSessionStatus{Status: "partial", Unknown: 1}
	}}
	wResult := make(chan Result[adapter.NFWireGuardSessionStatus], 1)
	go func() { wResult <- r.ReadWireGuard(w) }()
	if got := receive(t, wResult); !got.Accepted || got.Value == nil || got.Value.Status != "partial" {
		t.Fatalf("WireGuard observation: %+v", got)
	}
	if s := r.Snapshot(); s.MASQUE.State != nfsessionobserver.Pending || s.WireGuard.State != nfsessionobserver.Present {
		t.Fatalf("blocked source affected unrelated read: %+v", s)
	}
	if err := r.Reset(nfsessionobserver.MASQUE); err != nil {
		t.Fatal(err)
	}
	unblock()
	if got := receive(t, mResult); got.Accepted || got.Value != nil {
		t.Fatalf("pre-reset MASQUE value accepted: %+v", got)
	}
	if s := r.Snapshot(); s.MASQUE.State != nfsessionobserver.NotObserved || s.WireGuard.State != nfsessionobserver.Present {
		t.Fatalf("reset affected unrelated source: %+v", s)
	}
}

func TestBlockedWireGuardReadDoesNotOverrideNewerRead(t *testing.T) {
	r := newReader(t, time.Minute)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	old := &wireGuardProvider{get: func() adapter.NFWireGuardSessionStatus {
		close(entered)
		<-release
		return adapter.NFWireGuardSessionStatus{Status: "partial", Unknown: 1}
	}}
	oldResult := make(chan Result[adapter.NFWireGuardSessionStatus], 1)
	go func() { oldResult <- r.ReadWireGuard(old) }()
	receive(t, entered)

	m := &masqueProvider{get: func() adapter.NFMasqueSessionStatus {
		return adapter.NFMasqueSessionStatus{State: "connecting"}
	}}
	mResult := make(chan Result[adapter.NFMasqueSessionStatus], 1)
	go func() { mResult <- r.ReadMASQUE(m) }()
	if got := receive(t, mResult); !got.Accepted || got.Value == nil || got.Value.State != "connecting" {
		t.Fatalf("MASQUE observation: %+v", got)
	}
	// An independent new WireGuard read finds no optional provider.
	if got := r.ReadWireGuard(nil); !got.Accepted || got.Value != nil {
		t.Fatalf("new observation rejected: %+v", got)
	}
	unblock()
	if got := receive(t, oldResult); got.Accepted || got.Value != nil {
		t.Fatalf("superseded WireGuard result accepted: %+v", got)
	}
	if s := r.Snapshot(); s.MASQUE.State != nfsessionobserver.Present || s.WireGuard.State != nfsessionobserver.Absent {
		t.Fatalf("new observation was overwritten: %+v", s)
	}
}

func TestExpiredReadDoesNotReturnProviderValue(t *testing.T) {
	r := newReader(t, 10*time.Millisecond)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	provider := &masqueProvider{get: func() adapter.NFMasqueSessionStatus {
		close(entered)
		<-release
		return adapter.NFMasqueSessionStatus{State: "cancelled"}
	}}
	result := make(chan Result[adapter.NFMasqueSessionStatus], 1)
	go func() { result <- r.ReadMASQUE(provider) }()
	receive(t, entered)
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for r.Snapshot().MASQUE.State != nfsessionobserver.Expired {
		select {
		case <-deadline.C:
			t.Fatal("pending observation did not expire")
		case <-ticker.C:
		}
	}
	unblock()
	if got := receive(t, result); got.Accepted || got.Value != nil {
		t.Fatalf("expired provider result accepted: %+v", got)
	}
}

func TestInvalidReaderConfiguration(t *testing.T) {
	if _, err := NewReader(0); !errors.Is(err, nfsessionobserver.ErrInvalidMaxAge) {
		t.Fatalf("invalid maximum age: %v", err)
	}
	r := newReader(t, time.Minute)
	if err := r.Reset(0); !errors.Is(err, nfsessionobserver.ErrUnknownSource) {
		t.Fatalf("invalid source: %v", err)
	}
}
