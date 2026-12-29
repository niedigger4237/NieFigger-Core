//go:build with_quic && !with_grpc

package include

import (
	"os"
	"runtime"
	"testing"
	"time"
)

// Test-only control. Compare a quiet live process with two explicit GC
// boundaries after the entire loopback rig has shut down.
func TestNFS63PoolCooldown(t *testing.T) {
	if os.Getenv("NF63_COOLDOWN") != "1" {
		return
	}
	start := time.Now()
	nfRuntimeSample(t, start, "start")
	if !t.Run("transfer", TestNFS571Transfer) {
		t.FailNow()
	}
	end := time.Now()
	for _, delay := range []time.Duration{500 * time.Millisecond, 5 * time.Second, 30 * time.Second} {
		time.Sleep(time.Until(end.Add(delay)))
		nfRuntimeSample(t, start, delay.String())
	}
	runtime.GC()
	nfRuntimeSample(t, start, "gc1")
	runtime.GC()
	nfRuntimeSample(t, start, "gc2")
}
