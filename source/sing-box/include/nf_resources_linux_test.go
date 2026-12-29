//go:build linux && with_quic

package include

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func nfResourceSnapshot(t *testing.T) (runtime.MemStats, int64, int, int) {
	t.Helper()
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Fatal(err)
	}
	rss, err := strconv.ParseInt(strings.Fields(string(raw))[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	sockets := 0
	for _, fd := range fds {
		if dst, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && strings.HasPrefix(dst, "socket:[") {
			sockets++
		}
	}
	return m, rss * int64(os.Getpagesize()), runtime.NumGoroutine(), sockets
}

// The regular CI run checks a small concurrent burst. For measurements,
// run one case per process so that pools and RSS are never shared across cases.
func TestNFS57Resources(t *testing.T) {
	name := os.Getenv("NF57_CASE")
	n, workers := 8, 2
	if name == "" {
		name = "vless/grpc"
	} else {
		n, _ = strconv.Atoi(os.Getenv("NF57_N"))
		workers, _ = strconv.Atoi(os.Getenv("NF57_WORKERS"))
		if n < 1 || n > 5000 || workers < 1 || workers > 16 {
			t.Fatal("invalid workload")
		}
	}
	// Register first so the box and both listeners are gone before the
	// final snapshots. Keep live idle pools distinct from closed resources.
	if os.Getenv("NF57_CASE") != "" {
		snapshot := func(phase string) {
			m, rss, g, sockets := nfResourceSnapshot(t)
			fmt.Printf("NF57C,%s,%d,%d,%s,%d,%d,%d,%d,%d\n", name, n, workers, phase, m.HeapAlloc, m.HeapInuse, rss, g, sockets)
		}
		snapshot("before")
		t.Cleanup(func() {
			start := time.Now()
			for _, delay := range []time.Duration{500 * time.Millisecond, 5 * time.Second, 30 * time.Second} {
				if delay > time.Second && os.Getenv("NF57_LONG") == "" {
					break
				}
				time.Sleep(time.Until(start.Add(delay)))
				snapshot(delay.String())
			}
		})
	}
	out := nfProtocolPair(t, name)
	dst := nfEcho(t)
	payload := bytes.Repeat([]byte{0x5b}, 4096)
	lat := make([]int64, n)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for range 4 {
		if err := nfExchange(ctx, out, dst, payload); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	before, br, bg, bs := nfResourceSnapshot(t)
	start := time.Now()
	var wg sync.WaitGroup
	for k := range workers {
		wg.Go(func() {
			for i := k; i < n; i += workers {
				if ctx.Err() != nil {
					return
				}
				at := time.Now()
				if err := nfExchange(ctx, out, dst, payload); err != nil {
					cancel()
					t.Errorf("%s cycle %d: %v", name, i, err)
					return
				}
				lat[i] = time.Since(at).Microseconds()
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	if t.Failed() {
		return
	}
	var peak runtime.MemStats
	runtime.ReadMemStats(&peak)
	time.Sleep(500 * time.Millisecond)
	after, ar, ag, as := nfResourceSnapshot(t)
	slices.Sort(lat)
	fmt.Printf("NF57,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%.1f,%.1f,%d,%d,%.2f\n", name, n, workers, before.HeapAlloc, after.HeapAlloc, before.HeapInuse, after.HeapInuse, br, ar, bg, ag, bs, as, float64(peak.Mallocs-before.Mallocs)/float64(n), float64(peak.TotalAlloc-before.TotalAlloc)/float64(n), lat[(n-1)/2], lat[(95*n-1)/100], float64(n*len(payload))/elapsed.Seconds()/1048576)
}
