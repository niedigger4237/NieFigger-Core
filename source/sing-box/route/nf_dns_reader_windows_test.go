package route

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestWindowsDNSProviderCI(t *testing.T) {
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		if link.Flags&net.FlagUp == 0 || link.Flags&net.FlagLoopback != 0 {
			continue
		}
		var r nfPolicyReader
		defer r.close()
		for i := 0; i < 2; i++ {
			start := time.Now()
			b, err := r.read(uint32(link.Index))
			if err != nil {
				t.Fatalf("read %d after %v: %v", i, time.Since(start), err)
			}
			if nfDNSPolicyScope(strings.Repeat("a", 64), b) == "" {
				t.Fatal("expected empty effective NRPT on isolated CI host")
			}
			t.Logf("effective DNS sample %d completed in %v", i, time.Since(start))
		}
		return
	}
	t.Fatal("no active interface on Windows CI host")
}
