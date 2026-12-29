//go:build with_gvisor

package wireguard

import (
	"bytes"
	"context"
	"net"
	"runtime"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/service/pause"
)

func teardownOptions(t *testing.T) EndpointOptions {
	o := clientOptions(t)
	o.NFIdleSuspend = time.Hour
	o.NFIdleTeardown = time.Hour
	o.Context = pause.WithDefaultManager(t.Context())
	return o
}

func TestNFS46TeardownCycles(t *testing.T) {
	o := teardownOptions(t)
	l := &trackedListener{}
	o.Dialer = l
	e := startClient(t, o)
	a, b := e.PortAddresses()
	if e.tunDevice != nil || a != o.Address[0].Addr() || b.IsValid() {
		t.Fatal("allocated cold stack or lost local address")
	}
	const cycles = 12
	initial := runtime.NumGoroutine()
	heap := func() uint64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	var active, suspended uint64
	before := heap()
	for i := range cycles {
		s, err := e.ListenPacket(t.Context(), clientTarget)
		if err != nil {
			t.Fatal(err)
		}
		awaitClient(t, func() bool { return int(l.open.Load()) == i+1 })
		d := e.device
		if i == cycles-1 {
			active = heap()
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		advanceIdle(t, e)
		if e.TransportReady() || e.device != d || int(l.closed.Load()) != i+1 {
			t.Fatal("suspend leak")
		}
		if i == cycles-1 {
			suspended = heap()
		}
		advanceIdle(t, e)
		select {
		case <-d.Wait():
		default:
			t.Fatal("old device not closed")
		}
		if e.tunDevice != nil || e.returnDevice.Device != nil || e.device != nil || e.packetDevice.Load() != nil || e.allowedIPs != nil || e.pauseCallback != nil || e.managed.timer != nil {
			t.Fatal("retained generation")
		}
		if !e.LazyBuildPending() || !e.LazyPreferredAddress(clientTarget.Addr) {
			t.Fatal("cold route lost")
		}
	}
	// Device.Close releases queue writers. Readers then exit asynchronously.
	// This fixture owns all devices in this non-parallel package test.
	immediate := runtime.NumGoroutine()
	awaitClient(t, func() bool {
		var profile bytes.Buffer
		if err := pprof.Lookup("goroutine").WriteTo(&profile, 1); err != nil {
			t.Fatal(err)
		}
		return !bytes.Contains(profile.Bytes(), []byte("github.com/sagernet/wireguard-go/device."))
	})
	cold := heap()
	t.Logf("cycles=%d opens=%d closes=%d goroutines before=%d immediate=%d settled=%d HeapAlloc before=%d active=%d suspended=%d cold=%d", cycles, l.open.Load(), l.closed.Load(), initial, immediate, runtime.NumGoroutine(), before, active, suspended, cold)
}

func TestNFS46CloseQueue(t *testing.T) {
	o := clientOptions(t)
	w, err := newStackDevice(DeviceOptions{Context: t.Context(), Logger: o.Logger, Address: o.Address, MTU: 1408})
	if err != nil {
		t.Fatal(err)
	}
	for range cap(w.outbound) {
		w.outbound <- stack.NewPacketBuffer(stack.PacketBufferOptions{})
	}
	w.packetOutbound <- buf.New()
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	defer p.DecRef()
	var list stack.PacketBufferList
	list.PushBack(p)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if n, err := (*wireEndpoint)(w).WritePackets(list); n != 0 || err == nil {
			t.Error("late packet accepted")
		}
	}()
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	<-finished
	if len(w.outbound) != 0 || len(w.packetOutbound) != 0 || p.ReadRefs() != 1 {
		t.Fatal("queue retained")
	}
}

func TestNFS46DialAndTeardown(t *testing.T) {
	e := startClient(t, teardownOptions(t))
	for range 8 {
		if err := e.EnsureTransport(t.Context()); err != nil {
			t.Fatal(err)
		}
		advanceIdle(t, e)
		token, ok := idleToken(e)
		if !ok {
			t.Fatal("no teardown deadline")
		}
		var wg sync.WaitGroup
		wg.Go(func() { e.expireIdle(token) })
		wg.Go(func() { _ = e.BindUpdate() })
		wg.Go(func() { _, _ = e.PortAddresses(); _ = e.Lookup(clientTarget.Addr) })
		var pc net.PacketConn
		wg.Go(func() {
			var err error
			pc, err = e.ListenPacket(t.Context(), clientTarget)
			if err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		if pc == nil || !e.TransportReady() || e.ClientUsage().UDP != 1 {
			t.Fatal("lost dial")
		}
		e.expireIdle(token)
		if !e.TransportReady() {
			t.Fatal("stale callback closed new generation")
		}
		_ = pc.Close()
	}
}

func TestNFS46CancelStackDial(t *testing.T) {
	e := startClient(t, teardownOptions(t))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		c, err := e.DialContext(ctx, "tcp", clientTarget)
		if c != nil {
			c.Close()
		}
		result <- err
	}()
	awaitClient(t, func() bool { return e.ClientUsage().Opening == 1 })
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil {
		t.Fatal("published canceled TCP")
	}
	if e.managed.opening != 0 || e.tunDevice != nil {
		t.Fatal("pending leaked")
	}
}
