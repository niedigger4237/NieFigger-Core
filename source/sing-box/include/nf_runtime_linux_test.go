//go:build with_quic

package include

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/metrics"
	"github.com/enfein/mieru/v3/pkg/protocol"
)

// Sample with natural GC. Include both ends of the local exchange and count
// real socket descriptors separately from Mieru's two-sided transport gauge.
func nfRuntimeSample(t *testing.T, start time.Time, phase string) {
	t.Helper()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	var rss, anon int
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fmt.Sscanf(line, "VmRSS: %d", &rss)
		}
		if strings.HasPrefix(line, "RssAnon:") {
			fmt.Sscanf(line, "RssAnon: %d", &anon)
		}
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	var open, sockets int
	for _, f := range fds {
		if dst, err := os.Readlink("/proc/self/fd/" + f.Name()); err == nil {
			open++
			if strings.HasPrefix(dst, "socket:[") {
				sockets++
			}
		}
	}
	fmt.Printf("NF58,%s,%.3f,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", phase, time.Since(start).Seconds(), m.HeapAlloc, m.HeapInuse, m.Sys-m.HeapReleased, rss*1024, anon*1024, runtime.NumGoroutine(), open, sockets, metrics.CurrEstablished.Load(), protocol.UnderlayCurrEstablished.Load(), protocol.UnderlayActiveOpens.Load(), protocol.UnderlayPassiveOpens.Load(), m.NumGC, runtime.NumCgoCall())
	if dir := os.Getenv("NF58_PROFILES"); dir != "" {
		for _, kind := range []string{"heap", "goroutine"} {
			f, err := os.OpenFile(filepath.Join(dir, phase+"."+kind), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			err = pprof.Lookup(kind).WriteTo(f, 0)
			if closeErr := f.Close(); err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
		}
	}
}

func TestNFS58LivePool(t *testing.T) {
	long := os.Getenv("NF58_SOAK") == "1"
	start := time.Now()
	nfRuntimeSample(t, start, "start")
	if !t.Run("online", func(t *testing.T) {
		out, dst := nfStreamPair(t, "mieru")
		payload := bytes.Repeat([]byte{91}, 4096)
		exchange := func() {
			if err := nfExchange(t.Context(), out, dst, payload); err != nil {
				t.Error(err)
			}
		}
		for range 4 {
			exchange()
		}
		count := 2
		if long {
			count = 250
		}
		for i := range count {
			if long {
				time.Sleep(time.Until(start.Add(time.Duration(i) * 3 * time.Second)))
			}
			var group sync.WaitGroup
			for range 8 {
				group.Go(func() {
					for range 5 {
						exchange()
					}
				})
			}
			group.Wait()
			if t.Failed() {
				t.FailNow()
			}
			if i%30 == 0 {
				nfRuntimeSample(t, start, fmt.Sprintf("load%d", i))
			}
		}
		idle := time.Now()
		nfRuntimeSample(t, start, "idle0")
		if long {
			for sec := 30; sec <= 420; sec += 30 {
				time.Sleep(time.Until(idle.Add(time.Duration(sec) * time.Second)))
				nfRuntimeSample(t, start, fmt.Sprintf("idle%d", sec))
			}
			if n := protocol.UnderlayCurrEstablished.Load(); n != 0 {
				t.Errorf("%d transports still live after idle grace", n)
			}
		}
		exchange()
		nfRuntimeSample(t, start, "resumed")
	}) {
		t.FailNow()
	}
	deadline := time.Now().Add(5 * time.Second)
	for protocol.UnderlayCurrEstablished.Load() != 0 || metrics.CurrEstablished.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("Mieru did not drain")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	nfRuntimeSample(t, start, "closed")
}
