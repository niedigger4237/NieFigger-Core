//go:build with_quic

package include

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"
)

func TestNFS63StreamReuse(t *testing.T) {
	for _, name := range []string{"vless/http", "vless/grpc", "vless/xhttp", "ssh", "anytls", "mieru", "tuic"} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			nfRuntimeSample(t, start, "start")
			if !t.Run("active", func(t *testing.T) {
				out := nfProtocolPair(t, name)
				dst := nfEchoWithTimeout(t, 2*time.Minute)
				ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
				defer cancel()
				slow, err := out.DialContext(ctx, "tcp", dst)
				if err != nil {
					t.Fatal(err)
				}
				defer slow.Close()
				stop := context.AfterFunc(ctx, func() { slow.Close() })
				defer stop()
				payload := bytes.Repeat([]byte{0x68}, 16384)
				// Leave one echo unread while the other streams complete.
				if n, err := slow.Write(payload); err != nil || n != len(payload) {
					t.Fatal(n, err)
				}
				rounds := 1
				if os.Getenv("NF63_LOAD") == "1" {
					rounds = 25
				}
				for i := range rounds {
					var group sync.WaitGroup
					for j := range 4 {
						group.Go(func() {
							if err := nfExchange(ctx, out, dst, bytes.Repeat([]byte{byte(i), byte(j)}, 2048)); err != nil {
								t.Error(err)
							}
						})
					}
					group.Wait()
					if t.Failed() {
						t.FailNow()
					}
					if i == 0 || i == rounds-1 {
						nfRuntimeSample(t, start, fmt.Sprintf("held%d", i))
					}
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(slow, got); err != nil || !bytes.Equal(payload, got) {
					t.Fatal("held echo", err)
				}
				if err := slow.Close(); err != nil {
					t.Fatal(err)
				}
				// Cancel a separate request while one pool remains warm.
				canceled, abort := context.WithCancel(ctx)
				abort()
				if err := nfExchange(canceled, out, dst, payload); err == nil {
					t.Fatal("canceled exchange succeeded")
				}
				if err := nfExchange(ctx, out, dst, payload); err != nil {
					t.Fatal(err)
				}
				if os.Getenv("NF63_LOAD") == "1" {
					time.Sleep(5 * time.Second)
					nfRuntimeSample(t, start, "idle")
					if err := nfExchange(ctx, out, dst, payload); err != nil {
						t.Fatal(err)
					}
				}
			}) {
				t.FailNow()
			}
			if os.Getenv("NF63_LOAD") == "1" {
				time.Sleep(time.Second)
			}
			nfRuntimeSample(t, start, "closed")
		})
	}
}
