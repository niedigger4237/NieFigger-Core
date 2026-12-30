//go:build with_gvisor && with_quic && with_masque && !android

package wireguard_test

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Explicit opt-in lab. Each iteration builds and destroys two Devices,
// an independent CONNECT-IP server and client, and a second MASQUE owner.
func TestHD2Resources(t *testing.T) {
	if os.Getenv("NF_HD2_SOAK") == "" {
		return
	}
	n, err := strconv.Atoi(os.Getenv("NF_HD2_SOAK"))
	if err != nil || n < 2 || n > 1000 || n%2 != 0 {
		t.Fatal("use an even cycle count in 2..1000")
	}
	snapshot := func(i int, phase string) (int, int, int) {
		runtime.GC()
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		status, err := os.ReadFile("/proc/self/statm")
		if err != nil {
			t.Fatal(err)
		}
		pages, err := strconv.Atoi(strings.Fields(string(status))[1])
		if err != nil {
			t.Fatal(err)
		}
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		sockets := 0
		for _, fd := range fds {
			s, _ := os.Readlink("/proc/self/fd/" + fd.Name())
			if strings.HasPrefix(s, "socket:") {
				sockets++
			}
		}
		g := runtime.NumGoroutine()
		fmt.Printf("HD2RES cycles=%d phase=%s heap=%d inuse=%d rss=%d fd=%d sockets=%d goroutines=%d\n", i, phase, mem.HeapAlloc, mem.HeapInuse, pages*os.Getpagesize(), len(fds), sockets, g)
		return len(fds), sockets, g
	}
	if !t.Run("warm", TestHD2ConnectIP) {
		t.FailNow()
	}
	time.Sleep(250 * time.Millisecond)
	fd, sockets, g := snapshot(0, "warm")
	for i := 2; i <= n; i += 2 {
		if !t.Run(strconv.Itoa(i), TestHD2ConnectIP) {
			t.FailNow()
		}
		if i == 100 || i == 500 || i == n {
			snapshot(i, "closed")
		}
	}
	// Beyond the operation deadline and the first handshake retry.
	time.Sleep(6 * time.Second)
	endFD, endSockets, endG := snapshot(n, "settled")
	if endSockets > sockets || endFD > fd+1 || endG > g+4 {
		t.Fatal("unsettled owners")
	}
}
