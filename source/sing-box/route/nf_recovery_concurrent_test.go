package route

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	outboundmanager "github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
)

type nfControlledRecoveryEndpoint struct {
	nfAsyncRecoveryEndpoint
	completions chan func(error)
}

func (e *nfControlledRecoveryEndpoint) BeginNetworkRecovery(_ context.Context, complete func(error)) {
	e.record("native:wg")
	e.completions <- complete
}

type nfRecoveryRuntimeFixture struct {
	r *NetworkManager
	m *outboundmanager.Manager
	wg *nfControlledRecoveryEndpoint
	group *nfRecoveryObserverNode
	mu sync.Mutex
	events []string
}

func (f *nfRecoveryRuntimeFixture) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events,s)
}

func (f *nfRecoveryRuntimeFixture) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

func nfRecoveryConcurrentFixture(t *testing.T, independentObserver bool) *nfRecoveryRuntimeFixture {
	t.Helper()
	f := &nfRecoveryRuntimeFixture{}
	f.wg = &nfControlledRecoveryEndpoint{nfAsyncRecoveryEndpoint:nfAsyncRecoveryEndpoint{record:f.record},completions:make(chan func(error),4)}
	ep := endpoint.NewManager(nfAsyncRecoveryRegistry{})
	if err := ep.Create(t.Context(),nil,nil,"wg",C.TypeWireGuard,f.wg); err != nil { t.Fatal(err) }
	f.m = outboundmanager.NewManager(nfLocalRecoveryRegistry{},ep,"")
	groupDeps := []string{"wg"}
	if independentObserver { groupDeps = []string{"base"} }
	f.group = &nfRecoveryObserverNode{nfLocalRecoveryNode:nfLocalRecoveryNode{tag:"group",kind:C.TypeAutoSelect,deps:groupDeps,record:f.record},admit:true}
	for _, node := range []adapter.Outbound{
		&nfLocalRecoveryNode{tag:"base",kind:C.TypeDirect,record:f.record},
		&nfLocalRecoveryNode{tag:"consumer",kind:C.TypeVLESS,deps:[]string{"wg"},record:f.record},
		f.group,
	} {
		if err := f.m.Create(t.Context(),nil,nil,node.Tag(),node.Type(),node); err != nil { t.Fatal(err) }
	}
	f.r = nfRecoveryResetManager(t.Context())
	f.r.endpoint = ep
	f.r.outbound = f.m
	f.r.connectionManager = &nfRecoveryPhaseConnection{record:f.record}
	f.r.router = &nfRecoveryResetRouter{reset:func(){f.record("router")}}
	t.Cleanup(f.r.StopRecovery)
	return f
}

type nfRecoveryRuntimeOutcome struct { handled bool; err error }

func (f *nfRecoveryRuntimeFixture) start(ctx context.Context) <-chan nfRecoveryRuntimeOutcome {
	done := make(chan nfRecoveryRuntimeOutcome,1)
	go func(){
		handled,err := f.r.TryCoordinatedAndroidRefresh(adapter.WithAndroidNetworkRefresh(ctx,adapter.AndroidNetworkRefresh{PhysicalChanged:true}))
		done <- nfRecoveryRuntimeOutcome{handled,err}
	}()
	return done
}

func nfRecoveryAwaitCompletion(t *testing.T, f *nfRecoveryRuntimeFixture) func(error) {
	t.Helper()
	select {
	case complete := <-f.wg.completions: return complete
	case <-time.After(5*time.Second): t.Fatal("native recovery not dispatched")
	}
	return nil
}

func nfRecoveryAwaitOutcome(t *testing.T, done <-chan nfRecoveryRuntimeOutcome) nfRecoveryRuntimeOutcome {
	t.Helper()
	select {
	case got := <-done: return got
	case <-time.After(5*time.Second): t.Fatal("coordinator did not return")
	}
	return nfRecoveryRuntimeOutcome{}
}

func TestNFRecoveryResetLateCompletionAndNextEvent(t *testing.T) {
	f := nfRecoveryConcurrentFixture(t,false)
	ctx,cancel := context.WithCancel(t.Context())
	defer cancel()
	first := f.start(ctx)
	old := nfRecoveryAwaitCompletion(t,f)
	cancel()
	if got := nfRecoveryAwaitOutcome(t,first); !got.handled || !errors.Is(got.err,context.Canceled) { t.Fatal(got) }
	second := f.start(t.Context())
	next := nfRecoveryAwaitCompletion(t,f)
	old(nil)
	// Old completion must not satisfy the new generation.
	select {
	case got := <-second: t.Fatalf("stale completion advanced new generation: %+v",got)
	default:
	}
	next(nil)
	if got := nfRecoveryAwaitOutcome(t,second); !got.handled || got.err != nil { t.Fatal(got) }
	events := f.snapshot()
	for _, event := range []string{"legacy:consumer","observe:group"} {
		if count := len(slices.DeleteFunc(slices.Clone(events),func(s string)bool{return s!=event})); count != 1 {
			t.Fatalf("event %s count=%d all=%v",event,count,events)
		}
	}
}

func TestNFRecoveryResetReplacementDuringNative(t *testing.T) {
	f := nfRecoveryConcurrentFixture(t,false)
	done := f.start(t.Context())
	complete := nfRecoveryAwaitCompletion(t,f)
	mutated := make(chan error,1)
	go func(){
		mutated <- f.m.Create(t.Context(),nil,nil,"base",C.TypeDirect,&nfLocalRecoveryNode{tag:"base",kind:C.TypeDirect,record:f.record})
	}()
	select {
	case err := <-mutated: if err != nil { t.Fatal(err) }
	case <-time.After(5*time.Second): t.Fatal("lease held during native wait")
	}
	complete(nil)
	if got := nfRecoveryAwaitOutcome(t,done); !got.handled || !errors.Is(got.err,outboundmanager.ErrRecoveryTopologyChanged) { t.Fatal(got) }
	events := f.snapshot()
	if slices.Contains(events,"legacy:consumer") || slices.Contains(events,"observe:group") || slices.Contains(events,"legacy:wg") {
		t.Fatal("stale graph or legacy replay",events)
	}
}

func TestNFRecoveryResetAsyncShutdownAndObserverFailure(t *testing.T) {
	for _, shutdown := range []bool{false,true} {
		t.Run(map[bool]string{false:"failure",true:"shutdown"}[shutdown],func(t *testing.T){
			f := nfRecoveryConcurrentFixture(t,true)
			done := f.start(t.Context())
			complete := nfRecoveryAwaitCompletion(t,f)
			// The independent observer is admitted during the first pass.
			// Native failure is delivered after that pass, not during dispatch.
			if shutdown {
				stopped := make(chan struct{})
				go func(){ f.r.StopRecovery(); close(stopped) }()
				nfWaitRecoveryShutdown(t,stopped,"shutdown blocked on native completion")
				complete(nil)
			} else {
				complete(errors.New("native failure"))
			}
			got := nfRecoveryAwaitOutcome(t,done)
			if !got.handled || got.err == nil { t.Fatal(got) }
			if f.group.event != nil && f.group.event.Err() == nil { t.Fatal("observer survived failed generation") }
			if slices.Contains(f.snapshot(),"legacy:consumer") { t.Fatal("failed dependency admitted consumer") }
		})
	}
}
