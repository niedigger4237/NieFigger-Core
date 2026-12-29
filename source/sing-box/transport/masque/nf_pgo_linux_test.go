//go:build nf_pgo_lab && with_gvisor

package masque

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/internal/nfbench"
	"github.com/sagernet/sing-box/log"
)

func TestNFS65Masque(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		name := "masque-h3"
		if h2 {
			name = "masque-h2"
		}
		if only := os.Getenv("NF65_MASQUE"); only != "" && only != name {
			continue
		}
		nfbench.Run(t, name, 2000, func(t *testing.T, size int) func(int) {
			o, packets, _ := managedPeer(t, h2)
			m, err := NewManagedClient(t.Context(), log.NewNOPFactory().Logger(), o, time.Hour, time.Hour, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Close() })
			conn, err := m.DialContext(t.Context(), "udp", managedTarget)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			data := bytes.Repeat([]byte{73}, size)
			timeout := time.NewTimer(time.Minute)
			t.Cleanup(func() { timeout.Stop() })
			return func(i int) {
				data[size-1] = byte(i)
				if n, err := conn.Write(data); err != nil || n != size {
					t.Fatal(i, n, err)
				}
				select {
				case got := <-packets:
					if got != byte(i) {
						t.Fatal(i, got)
					}
				case <-timeout.C:
					t.Fatal("missing packet", i)
				}
			}
		})
	}
}
