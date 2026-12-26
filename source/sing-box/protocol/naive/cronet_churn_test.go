//go:build with_naive_outbound && linux && !android && cgo && !with_purego

package naive_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestNativeNaiveClientChurn(t *testing.T) {
	for _, protocol := range []string{"H2", "H3"} {
		t.Run(protocol, func(t *testing.T) {
			cycles := func(count int) {
				for i := range count {
					t.Run(fmt.Sprint(i), func(t *testing.T) {
						checkNativeClientCycle(t, protocol == "H3")
					})
					if t.Failed() {
						t.FailNow()
					}
				}
			}
			cycles(6)
			initialHeap, initialFD, initialGo := nativeResources(t)
			t.Logf("warm: heap=%d fd=%d goroutines=%d %s", initialHeap, initialFD, initialGo, processStatus(t))
			for phase := 1; phase <= 2; phase++ {
				t.Run(fmt.Sprintf("batch-%d", phase), func(t *testing.T) {
					cycles(24)
				})
				heap, fd, goroutines := nativeResources(t)
				t.Logf("batch %d: heap=%d fd=%d goroutines=%d %s", phase, heap, fd, goroutines, processStatus(t))
				if heap > initialHeap+4<<20 || fd > initialFD+8 || goroutines > initialGo+12 {
					t.Fatal("resources did not settle after client shutdown")
				}
			}
		})
	}
}

func checkNativeClientCycle(t *testing.T, h3 bool) {
	t.Helper()
	client := parityClient(t, h3, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		payload := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, payload); err == nil {
			_, _ = w.Write(payload)
			w.(http.Flusher).Flush()
		}
		<-r.Context().Done()
	}))
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr("echo.test:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(conn, []byte("ping"), make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
}

func processStatus(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	var fields []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") || strings.HasPrefix(line, "Threads:") {
			fields = append(fields, strings.Join(strings.Fields(line), " "))
		}
	}
	return strings.Join(fields, ", ")
}
