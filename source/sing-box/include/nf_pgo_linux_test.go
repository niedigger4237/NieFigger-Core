//go:build nf_pgo_lab && with_quic

package include

import (
	"bytes"
	"os"
	"testing"

	"github.com/sagernet/sing-box/internal/nfbench"
)

func TestNFS65Stream(t *testing.T) {
	for _, name := range []string{"vless", "vless/xhttp", "hysteria2", "tuic"} {
		if only := os.Getenv("NF65_STREAM"); only != "" && name != only {
			continue
		}
		nfbench.Run(t, name, 360, func(t *testing.T, size int) func(int) {
			out, dst := nfStreamPair(t, name)
			p := bytes.Repeat([]byte{0x42}, size)
			return func(i int) {
				p[0] = byte(i)
				if err := nfExchange(t.Context(), out, dst, p); err != nil {
					t.Fatal(i, err)
				}
			}
		})
	}
}
