//go:build with_gvisor

package wireguard

import (
	"runtime"
	"sync"
	"testing"
)

func TestNFS50ClientCycles(t *testing.T) {
	o := teardownOptions(t)
	l := &trackedListener{}
	o.Dialer = l
	e := startClient(t, o)
	const cycles = 64
	initial := runtime.NumGoroutine()
	for i := range cycles {
		for j := range 2 {
			pc, err := e.ListenPacket(t.Context(), clientTarget)
			if err != nil {
				t.Fatal(i, j, err)
			}
			want := int32(2*i + j + 1)
			awaitClient(t, func() bool { return l.open.Load() == want })
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() { _ = pc.Close() })
			}
			wg.Wait()
			advanceIdle(t, e)
			if e.TransportReady() || l.closed.Load() != want {
				t.Fatal("socket retained", i, j, l.closed.Load())
			}
		}
		advanceIdle(t, e)
		if !e.LazyBuildPending() || e.ClientUsage().UDP != 0 || e.device != nil || e.tunDevice != nil {
			t.Fatal("retained generation", i)
		}
	}
	runtime.GC()
	t.Logf("S50 WG cycles=%d opens=%d closes=%d goroutines=%d/%d", cycles, l.open.Load(), l.closed.Load(), initial, runtime.NumGoroutine())
}
