//go:build with_gvisor

package wireguard

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/wgbudget"
)

func budgetOptions(t *testing.T, limit uint16) (EndpointOptions, *wgbudget.Pool) {
	o := teardownOptions(t)
	o.Context = wgbudget.WithLimit(o.Context, limit)
	return o, wgbudget.FromContext(o.Context)
}

func TestNFS47Admission(t *testing.T) {
	o, p := budgetOptions(t, 1)
	for _, edit := range []func(*EndpointOptions){
		func(o *EndpointOptions) { o.NFIdleSuspend = 0 },
		func(o *EndpointOptions) { o.NFIdleSuspend = -time.Second },
		func(o *EndpointOptions) { o.NFIdleTeardown = 0 },
		func(o *EndpointOptions) { o.NFIdleTeardown = time.Millisecond },
		func(o *EndpointOptions) { o.NFManagedClient = false },
	} {
		copy := o
		edit(&copy)
		if validateClient(copy) == nil {
			t.Fatal("invalid budget config")
		}
	}
	if wgbudget.FromContext(wgbudget.WithLimit(o.Context, 0)) != nil {
		t.Fatal("zero limit inherited pool")
	}
	unmanaged := o
	unmanaged.NFManagedClient = false
	unmanaged.NFIdleSuspend, unmanaged.NFIdleTeardown = 0, 0
	legacy := startClient(t, unmanaged)
	if err := legacy.EnsureTransport(t.Context()); err != nil || p.Used() != 0 {
		t.Fatal("legacy charged", err)
	}
	bad := o
	bad.PrivateKey = "QQ==" // valid base64, wrong IPC length
	failed := startClient(t, bad)
	if err := failed.EnsureTransport(t.Context()); err == nil || p.Used() != 0 || failed.tunDevice != nil {
		t.Fatal("IPC failure leaked capacity")
	}
	c := startClient(t, o)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.EnsureTransport(ctx); !errors.Is(err, context.Canceled) || p.Used() != 0 {
		t.Fatal("canceled reservation", err)
	}
}

func TestNFS47BindRollback(t *testing.T) {
	o, p := budgetOptions(t, 1)
	d := &nativeListener{}
	o.Dialer = d
	e := startClient(t, o)
	e.PinChain(1)
	d.fail.Store(true)
	if err := e.EnsureTransport(t.Context()); err == nil || p.Used() != 0 || e.tunDevice != nil {
		t.Fatal("failed initial bind kept slot")
	}
	d.fail.Store(false)
	if err := e.EnsureTransport(t.Context()); err != nil || p.Used() != 1 {
		t.Fatal("restart after bind failure", err)
	}
}

func TestNFS47BudgetPressure(t *testing.T) {
	o, p := budgetOptions(t, 1)
	a, b := startClient(t, o), startClient(t, o)
	full := func() {
		t.Helper()
		if err := b.EnsureTransport(t.Context()); !errors.Is(err, wgbudget.ErrFull) || p.Used() != 1 || b.tunDevice != nil {
			t.Fatal("expected strict cap", err)
		}
	}
	_, finish, err := a.BeginDial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	full()
	finish()
	udp, err := a.ListenPacket(t.Context(), clientTarget)
	if err != nil {
		t.Fatal(err)
	}
	full()
	if a.ClientUsage().UDP != 1 || !a.TransportReady() {
		t.Fatal("lost quiet UDP")
	}
	_ = udp.Close()
	full() // idle grace not over
	stale := a.managed.slot
	advanceIdle(t, a)
	if p.Used() != 1 {
		t.Fatal("suspend released slot")
	}
	if err = b.EnsureTransport(t.Context()); err != nil || a.device != nil || p.Used() != 1 {
		t.Fatal("reclaim", err)
	}
	advanceIdle(t, b)
	if err = a.EnsureTransport(t.Context()); err != nil {
		t.Fatal(err)
	}
	advanceIdle(t, a)
	if a.tryReclaim(stale) || a.device == nil {
		t.Fatal("stale snapshot evicted new generation")
	}
	a.PinChain(1)
	full()
	if err = a.Close(); err != nil || p.Used() != 0 {
		t.Fatal("final close held slot")
	}
	if err = b.EnsureTransport(t.Context()); err != nil {
		t.Fatal(err)
	}
	advanceIdle(t, b)
	advanceIdle(t, b)
	if p.Used() != 0 {
		t.Fatal("idle teardown held slot")
	}
}

func TestNFS47ConcurrentCap(t *testing.T) {
	const limit = 3
	o, p := budgetOptions(t, limit)
	var clients []*Endpoint
	for range 24 {
		clients = append(clients, startClient(t, o))
	}
	var wg sync.WaitGroup
	var accepted, refused atomic.Int32
	gate := make(chan struct{})
	for _, e := range clients {
		wg.Go(func() {
			<-gate
			switch err := e.EnsureTransport(t.Context()); {
			case err == nil:
				accepted.Add(1)
			case errors.Is(err, wgbudget.ErrFull):
				refused.Add(1)
			default:
				t.Error(err)
			}
			if p.Used() > limit {
				t.Error("over cap")
			}
		})
	}
	close(gate)
	wg.Wait()
	if accepted.Load() != limit || refused.Load() != 21 || p.Used() != limit {
		t.Fatal("cap mismatch", accepted.Load(), refused.Load(), p.Used())
	}
	separate := o
	separate.Context = wgbudget.WithLimit(o.Context, 1)
	if err := startClient(t, separate).EnsureTransport(t.Context()); err != nil {
		t.Fatal("cross-instance interference", err)
	}
	for _, e := range clients {
		wg.Go(func() { _ = e.Close() })
	}
	wg.Wait()
	if p.Used() != 0 {
		t.Fatal("capacity leak")
	}
	t.Logf("limit=%d accepted=%d refused=%d final=%d", limit, accepted.Load(), refused.Load(), p.Used())
}
