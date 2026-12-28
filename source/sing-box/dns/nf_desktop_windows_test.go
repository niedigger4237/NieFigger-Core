package dns

import (
	"context"
	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"testing"
	"time"
)

func TestNFDesktopMaxTTL(t *testing.T) {
	c := NewClient(ClientOptions{Context: context.Background(), DesktopTTL: 45})
	q := new(dns.Msg)
	q.SetQuestion("ttl.invalid.", dns.TypeA)
	tr := &nfStaticCacheTransport{fakeDNSTransport: fakeDNSTransport{tag: "resolver"}}
	key := c.newCacheKey(tr, q.Question[0], q, adapter.DNSQueryOptions{})
	for _, ttl := range []uint32{5, 800} {
		c.storeCache(key, q, ttl)
		_, remaining, _ := c.loadMemoryResponse(key)
		if remaining < 1 || remaining > int(min(ttl, 45)) {
			t.Fatalf("unexpected age %d at %v", remaining, time.Now().Unix())
		}
	}
}
