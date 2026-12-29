//go:build linux && with_quic && !with_grpc

package include

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// TestNFS571Transfer checks multiple concurrent bidirectional streams. The
// small default is for race CI. A measurement process sets NF571_MIB to the
// total one-way payload across all streams. Read and write run independently.
func TestNFS571Transfer(t *testing.T) {
	const block = 16 << 10
	mib, workers := 1, 2
	if os.Getenv("NF571_MIB") != "" {
		mib, _ = strconv.Atoi(os.Getenv("NF571_MIB"))
		workers, _ = strconv.Atoi(os.Getenv("NF571_WORKERS"))
		if mib < 1 || mib > 4096 || workers < 1 || workers > 16 || mib*64%workers != 0 {
			t.Fatal("invalid NF571 transfer size")
		}
	}
	out := nfProtocolPair(t, "vless/grpc")
	dst := nfEchoWithTimeout(t, 2*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	for range 4 {
		if err := nfExchange(ctx, out, dst, bytes.Repeat([]byte{1}, 4096)); err != nil {
			t.Fatal(err)
		}
	}
	count := mib * 64 / workers
	lat := make([]int64, count*workers)
	type stream struct {
		conn net.Conn
		data []byte
	}
	flows := make([]stream, workers)
	for i := range flows {
		c, err := out.DialContext(ctx, "tcp", dst)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		data := make([]byte, 64*block)
		for j := range data {
			data[j] = byte(i*101 + j/block*31 + j)
		}
		flows[i] = stream{c, data}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	var wg sync.WaitGroup
	for i, flow := range flows {
		wg.Go(func() {
			for j := range count {
				offset := j % 64 * block
				at := time.Now()
				n, err := flow.conn.Write(flow.data[offset : offset+block])
				lat[i*count+j] = time.Since(at).Nanoseconds()
				if n != block || err != nil {
					cancel()
					t.Errorf("stream %d write %d: %d, %v", i, j, n, err)
					return
				}
			}
		})
		wg.Go(func() {
			got := make([]byte, block)
			for j := range count {
				offset := j % 64 * block
				if _, err := io.ReadFull(flow.conn, got); err != nil || !bytes.Equal(got, flow.data[offset:offset+block]) {
					cancel()
					t.Errorf("stream %d read %d: incorrect echo or error: %v", i, j, err)
					return
				}
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if t.Failed() {
		return
	}
	slices.Sort(lat)
	n := len(lat)
	fmt.Printf("NF571,%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.6f\n", mib, workers, float64(mib)/elapsed.Seconds(), float64(lat[(n-1)/2])/1e3, float64(lat[(95*n-1)/100])/1e3, float64(after.TotalAlloc-before.TotalAlloc)/float64(n), float64(after.Mallocs-before.Mallocs)/float64(n), elapsed.Seconds())
}
