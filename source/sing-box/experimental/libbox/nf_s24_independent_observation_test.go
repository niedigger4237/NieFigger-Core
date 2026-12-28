package libbox

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// The embedded base adapters are deliberately nil. These test doubles only
// expose read-only diagnostics; they cannot start or carry traffic.
type nfS24MasqueProvider struct {
	adapter.Outbound
	read func() adapter.NFMasqueSessionStatus
}

func (p *nfS24MasqueProvider) NFMasqueSessionStatus() adapter.NFMasqueSessionStatus {
	return p.read()
}

type nfS24WireGuardProvider struct {
	adapter.Endpoint
	read func() adapter.NFWireGuardSessionStatus
}

func (p *nfS24WireGuardProvider) NFWireGuardSessionStatus() adapter.NFWireGuardSessionStatus {
	return p.read()
}

func nfS24Receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for independent local observation")
		var zero T
		return zero
	}
}

// A deliberately delayed diagnostic provider must not serialize an unrelated
// provider's read. No live transport or route is shared by these fixtures.
func TestNFS24IndependentObservationWhileOtherProviderDelayed(t *testing.T) {
	for _, delayed := range []string{"masque", "wireguard"} {
		t.Run(delayed, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)

			wait := func(kind string) {
				if kind == delayed {
					close(entered)
					<-release
				}
			}
			masque := &nfS24MasqueProvider{read: func() adapter.NFMasqueSessionStatus {
				wait("masque")
				return adapter.NFMasqueSessionStatus{State: "session_published", HTTPMajor: 2}
			}}
			wg := &nfS24WireGuardProvider{read: func() adapter.NFWireGuardSessionStatus {
				wait("wireguard")
				return adapter.NFWireGuardSessionStatus{Status: "sampled", TransportReady: true,
					DeviceState: "up", PeerCount: 1, Established: 1}
			}}
			outbound := func(tag string) (adapter.Outbound, bool) { return masque, tag == "local-masque" }
			endpoint := func(tag string) (adapter.Endpoint, bool) { return wg, tag == "local-wg" }

			mResults := make(chan *NFMasqueSessionStatus, 1)
			wResults := make(chan *NFWireGuardSessionStatus, 1)
			readM := func() { mResults <- nfMasqueStatusByTag("local-masque", outbound) }
			readW := func() { wResults <- nfWireGuardStatusByTag("local-wg", endpoint) }

			if delayed == "masque" {
				go readM()
				nfS24Receive(t, entered)
				go readW()
				if got := nfS24Receive(t, wResults); got == nil || got.Established != 1 || got.Status != "sampled" {
					t.Fatalf("independent WireGuard snapshot: %+v", got)
				}
				unblock()
				if got := nfS24Receive(t, mResults); got == nil || got.State != "session_published" || got.HTTPMajor != 2 {
					t.Fatalf("MASQUE snapshot after release: %+v", got)
				}
			} else {
				go readW()
				nfS24Receive(t, entered)
				go readM()
				if got := nfS24Receive(t, mResults); got == nil || got.State != "session_published" || got.HTTPMajor != 2 {
					t.Fatalf("independent MASQUE snapshot: %+v", got)
				}
				unblock()
				if got := nfS24Receive(t, wResults); got == nil || got.Established != 1 || got.Status != "sampled" {
					t.Fatalf("WireGuard snapshot after release: %+v", got)
				}
			}
		})
	}
}

// Repeated concurrent reads and replacement use immutable test snapshots.
// Each result must be one complete provider value, never a merged view of
// both protocols. The two reads are not a cross-protocol atomic transaction.
func TestNFS24ConcurrentIndependentDiagnosticCopies(t *testing.T) {
	masqueStates := []adapter.NFMasqueSessionStatus{
		{State: "connecting"},
		{State: "session_published", HTTPMajor: 3, PublishedAtMillis: 123},
		{State: "retry_wait", RetryAtMillis: 456, ConsecutiveSetupFailures: 1},
		{State: "cancelled"},
	}
	wgStates := []adapter.NFWireGuardSessionStatus{
		{Status: "transport_not_ready"},
		{Status: "sampled", TransportReady: true, DeviceState: "up", PeerCount: 1, None: 1},
		{Status: "sampled", TransportReady: true, DeviceState: "up", PeerCount: 1, Established: 1},
		{Status: "partial", TransportReady: true, DeviceState: "up", PeerCount: 1, Unknown: 1},
	}
	var mCurrent atomic.Pointer[adapter.NFMasqueSessionStatus]
	var wCurrent atomic.Pointer[adapter.NFWireGuardSessionStatus]
	mCurrent.Store(&masqueStates[0])
	wCurrent.Store(&wgStates[0])
	masque := &nfS24MasqueProvider{read: func() adapter.NFMasqueSessionStatus { return *mCurrent.Load() }}
	wg := &nfS24WireGuardProvider{read: func() adapter.NFWireGuardSessionStatus { return *wCurrent.Load() }}
	outbound := func(tag string) (adapter.Outbound, bool) { return masque, tag == "local-masque" }
	endpoint := func(tag string) (adapter.Endpoint, bool) { return wg, tag == "local-wg" }

	validM := make(map[NFMasqueSessionStatus]bool)
	for _, state := range masqueStates {
		validM[NFMasqueSessionStatus(state)] = true
	}
	validW := make(map[NFWireGuardSessionStatus]bool)
	for _, state := range wgStates {
		validW[NFWireGuardSessionStatus(state)] = true
	}

	const rounds = 512
	start := make(chan struct{})
	var workers sync.WaitGroup
	workers.Add(5)
	go func() {
		defer workers.Done()
		<-start
		for i := 0; i < rounds; i++ {
			mCurrent.Store(&masqueStates[i%len(masqueStates)])
			wCurrent.Store(&wgStates[(i+1)%len(wgStates)])
		}
	}()
	for i := 0; i < 4; i++ {
		go func() {
			defer workers.Done()
			<-start
			for n := 0; n < rounds; n++ {
				m := nfMasqueStatusByTag("local-masque", outbound)
				w := nfWireGuardStatusByTag("local-wg", endpoint)
				if m == nil || !validM[*m] || w == nil || !validW[*w] {
					t.Errorf("incomplete diagnostic result: m=%+v w=%+v", m, w)
					return
				}
				// A caller may mutate only its own copies.
				m.State = "caller-only"
				w.Status = "caller-only"
			}
		}()
	}
	close(start)
	workers.Wait()

	mCurrent.Store(&masqueStates[3])
	wCurrent.Store(&wgStates[0])
	if got := nfMasqueStatusByTag("local-masque", outbound); got == nil || *got != (NFMasqueSessionStatus{State: "cancelled"}) {
		t.Fatalf("unexpected retired MASQUE state: %+v", got)
	}
	if got := nfWireGuardStatusByTag("local-wg", endpoint); got == nil || *got != (NFWireGuardSessionStatus{Status: "transport_not_ready"}) {
		t.Fatalf("unexpected retired WireGuard state: %+v", got)
	}
}
