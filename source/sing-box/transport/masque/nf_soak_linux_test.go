//go:build with_gvisor

package masque

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
)

func openSockets(t *testing.T) int {
	t.Helper()
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		target, err := os.Readlink("/proc/self/fd/" + f.Name())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if strings.HasPrefix(target, "socket:[") {
			n++
		}
	}
	return n
}

func TestNFS50ConnectCycles(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		name := "h3"
		if h2 {
			name = "h2"
		}
		t.Run(name, func(t *testing.T) {
			o, packets, active := managedPeer(t, h2)
			m, err := NewManagedClient(t.Context(), log.NewNOPFactory().Logger(), o, time.Hour, time.Hour, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			heap := func() uint64 {
				runtime.GC()
				var stats runtime.MemStats
				runtime.ReadMemStats(&stats)
				return stats.HeapAlloc
			}
			const cycles = 24
			var sockets, routines int
			var before, built, suspended uint64
			for i := 0; i <= cycles; i++ {
				c := managedExchange(t, m, packets, byte(i*2))
				if i == cycles {
					built = heap()
				}
				if err = c.Close(); err != nil {
					t.Fatal(err)
				}
				advanceMasque(t, m)
				waitManaged(t, func() bool { return active.Load() == 0 })
				if !m.Usage().Suspended {
					t.Fatal("stack not suspended")
				}
				if i == cycles {
					suspended = heap()
				}
				c = managedExchange(t, m, packets, byte(i*2+1))
				if err = c.Close(); err != nil {
					t.Fatal(err)
				}
				advanceMasque(t, m)
				advanceMasque(t, m)
				waitManaged(t, func() bool { return active.Load() == 0 })
				if m.Usage() != (ManagedUsage{}) || m.timer != nil {
					t.Fatal("retained generation", m.Usage())
				}
				if i == 0 {
					before = heap()
					sockets, routines = openSockets(t), runtime.NumGoroutine()
				}
			}
			// QUIC connection shutdown and the server's accept loop settle asynchronously.
			waitManaged(t, func() bool { return openSockets(t) <= sockets && runtime.NumGoroutine() <= routines+2 })
			cold := heap()
			t.Logf("S50 %s cycles=%d sockets=%d/%d goroutines=%d/%d heap(warm/built/suspended/cold)=%d/%d/%d/%d", name, cycles, sockets, openSockets(t), routines, runtime.NumGoroutine(), before, built, suspended, cold)
		})
	}
}

func TestNFS50StackDrain(t *testing.T) {
	d, err := newStackDevice(DeviceOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger(), MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	for range cap(d.outbound) {
		d.outbound <- stack.NewPacketBuffer(stack.PacketBufferOptions{})
	}
	d.packetOutbound <- buf.New()
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	defer p.DecRef()
	var packets stack.PacketBufferList
	packets.PushBack(p)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if n, err := (*wireEndpoint)(d).WritePackets(packets); n != 0 || err == nil {
			t.Error("published after close")
		}
	}()
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	nfWait(t, done)
	if len(d.outbound)+len(d.packetOutbound) != 0 {
		t.Fatal("retained queues")
	}
	if _, err = d.Write([][]byte{nfPacket(false)}, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
}
