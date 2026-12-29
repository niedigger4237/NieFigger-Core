//go:build nf_pgo_lab

// Package nfbench measures isolated local tests. Never included in the CLI.
package nfbench

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Run separates construction and the first successful exchange from hot work.
// Use test cleanups for ownership, including on failure.
func Run(t *testing.T, name string, count int, setup func(*testing.T, int) func(int)) {
	t.Helper()
	mode := os.Getenv("NF65_LOAD")
	size := 1024
	switch mode {
	case "train":
		size = 640
		count *= 2
	case "holdout":
	case "small":
		size = 224
		count = count * 3 / 2
	case "":
		count = 4
	default:
		t.Fatal("unknown NF65_LOAD")
	}
	if barrier := os.Getenv("NF65_AT"); barrier != "" {
		ns, err := strconv.ParseInt(barrier, 10, 64)
		delay := time.Until(time.Unix(0, ns))
		if err != nil || delay <= 0 || delay > 10*time.Second {
			t.Fatal("invalid or missed barrier")
		}
		time.Sleep(delay)
	}
	var pre, post runtime.MemStats
	var first, last time.Time
	var before, after syscall.Rusage
	usage := func(u *syscall.Rusage) {
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, u); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if !t.Run("work", func(t *testing.T) {
		exchange := setup(t, size)
		exchange(0)
		runtime.ReadMemStats(&pre)
		usage(&before)
		first = time.Now()
		for i := 1; i <= count; i++ {
			exchange(i)
		}
		last = time.Now()
		usage(&after)
		runtime.ReadMemStats(&post)
	}) {
		t.FailNow()
	}
	stop := time.Now()
	cpu := func(u syscall.Rusage) int64 { return u.Utime.Nano() + u.Stime.Nano() }
	fmt.Printf("NF65,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", name, count, size,
		first.Sub(start).Microseconds(), last.Sub(first).Microseconds(), stop.Sub(last).Microseconds(), (cpu(after)-cpu(before))/1000,
		post.TotalAlloc-pre.TotalAlloc, post.Mallocs-pre.Mallocs, post.NumGC-pre.NumGC, post.PauseTotalNs-pre.PauseTotalNs, post.HeapAlloc, post.HeapInuse, after.Maxrss, runtime.NumGoroutine())
}
