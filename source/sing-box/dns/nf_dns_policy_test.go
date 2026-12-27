package dns

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
)

func TestNFPolicyInvalidationDuringReadAndFallback(t *testing.T) {
	var unknown atomic.Bool
	fingerprint := strings.Repeat("a", 64)
	c := NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger(), PersistentNetworkContext: func() (uint64, string) {
		if unknown.Load() {
			return 0, ""
		}
		return 1, fingerprint
	}})
	msg := new(dns.Msg).SetQuestion("fallback.invalid.", dns.TypeA)
	raw, err := new(dns.Msg).SetReply(msg).Pack()
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	disk := &nfScopedDiskStore{raw: raw, read: func() { close(entered); <-release }}
	c.dnsCache = disk
	key := dnsCacheKey{Question: msg.Question[0], transportTag: "remote", physicalGeneration: 1, physicalFingerprint: fingerprint}
	done := make(chan bool, 1)
	go func() { response, _, _ := c.loadResponse(key); done <- response != nil }()
	select {
	case <-entered:
	case <-done:
		t.Fatal("did not reach disk")
	}
	unknown.Store(true)
	close(release)
	if <-done {
		t.Fatal("stale answer after invalidation")
	}
	disk.read = nil
	transport := &nfStaticCacheTransport{fakeDNSTransport: fakeDNSTransport{tag: "remote", address: netip.MustParseAddr("192.0.2.1")}}
	for range 2 {
		r, err := c.Exchange(context.Background(), transport, msg.Copy(), adapter.DNSQueryOptions{}, nil)
		if err != nil || r == nil || len(r.Answer) == 0 {
			t.Fatalf("ordinary DNS unavailable: %v", err)
		}
	}
	if disk.reads != 1 || disk.writes != 0 || transport.queryCount.Load() != 2 {
		t.Fatal("fallback used cache")
	}
}
