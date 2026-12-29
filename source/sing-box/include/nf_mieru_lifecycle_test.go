//go:build with_quic

package include

import (
	"bytes"
	"fmt"
	"runtime/pprof"
	"testing"
	"time"
)

// Count only Mieru's maintenance loops. Global runtime goroutines and
// connections in the fixture are not evidence of an abandoned client.
func nfMieruWorkers(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&stacks, 2); err != nil {
		t.Fatal(err)
	}
	return bytes.Count(stacks.Bytes(), []byte("github.com/enfein/mieru/v3/pkg/protocol.NewMux.func1()"))
}

func TestNFS572BoxRestart(t *testing.T) {
	before := nfMieruWorkers(t)
	for i := range 10 {
		if !t.Run(fmt.Sprint(i), func(t *testing.T) {
			out, dst := nfStreamPair(t, "mieru")
			if err := nfExchange(t.Context(), out, dst, []byte("test")); err != nil {
				t.Fatal(err)
			}
			if i == 0 && nfMieruWorkers(t) < before+2 {
				t.Fatal("cannot observe client and server workers")
			}
		}) {
			t.FailNow()
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		after := nfMieruWorkers(t)
		if after <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Mieru maintenance workers after 10 restarts: %d -> %d", before, after)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
