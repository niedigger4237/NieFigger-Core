//go:build nf_pgo_lab

package dns

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/nfbench"
	"github.com/sagernet/sing-box/log"
)

// Exercise the resolver client, including serialization, warm entries
// and misses, with a deterministic in-process answer.
func TestNFS65DNS(t *testing.T) {
	nfbench.Run(t, "dns", 90000, func(t *testing.T, size int) func(int) {
		c := NewClient(ClientOptions{Context: t.Context(), CacheCapacity: 4096, Logger: log.NewNOPFactory().Logger()})
		f := &fakeDNSTransport{tag: "local", address: netip.MustParseAddr("192.0.2.12")}
		return func(i int) {
			index := i % size
			if i%5 == 0 {
				index = i + size
			}
			q := new(dns.Msg).SetQuestion(fmt.Sprintf("node%d.test.", index), dns.TypeA)
			a, err := c.Exchange(t.Context(), f, q, adapter.DNSQueryOptions{}, nil)
			if err != nil || a.Id != q.Id || responseAddress(t, a) != f.address {
				t.Fatal(i, err)
			}
			wire, err := a.Pack()
			if err != nil {
				t.Fatal(err)
			}
			var got dns.Msg
			if err := got.Unpack(wire); err != nil || got.Id != q.Id {
				t.Fatal(i, err)
			}
		}
	})
}
