package dns

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
)

type nfPolicyDNS struct{ fakeDNSTransport }

func (f *nfPolicyDNS) Exchange(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	if q.Question[0].Qtype != D.TypeHTTPS {
		return f.fakeDNSTransport.Exchange(ctx, q)
	}
	f.queryCount.Add(1)
	rr, err := D.NewRR("policy.test. 300 IN HTTPS 1 . ipv4hint=192.0.2.2 ipv6hint=2001:db8::2")
	if err != nil {
		return nil, err
	}
	a := new(D.Msg).SetReply(q)
	a.Answer = []D.RR{rr}
	return a, nil
}

func TestNFS59CacheIsolation(t *testing.T) {
	c := NewClient(ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger()})
	f := &nfPolicyDNS{fakeDNSTransport{tag: "primary", address: netip.MustParseAddr("192.0.2.2")}}
	exchange := func(t *testing.T, q *D.Msg, opts adapter.DNSQueryOptions) *D.Msg {
		a, err := c.Exchange(t.Context(), f, q.Copy(), opts, nil)
		if err != nil || len(a.Answer) != 1 || a.Id != q.Id {
			t.Fatal(a, err)
		}
		return a
	}
	t.Run("TTL", func(t *testing.T) {
		q := new(D.Msg).SetQuestion("policy.test.", D.TypeA)
		for _, ttl := range []uint32{60, 120, 60, 0, 0} {
			a := exchange(t, q, adapter.DNSQueryOptions{RewriteTTL: &ttl})
			if got := a.Answer[0].Header().Ttl; got > ttl || ttl-got > 1 {
				t.Errorf("policy TTL %d returned %d", ttl, got)
			}
		}
		if got := exchange(t, q, adapter.DNSQueryOptions{}).Answer[0].Header().Ttl; got != 300 {
			t.Errorf("original TTL: %d", got)
		}
	})
	t.Run("HTTPS", func(t *testing.T) {
		q := new(D.Msg).SetQuestion("policy.test.", D.TypeHTTPS)
		for _, strategy := range []C.DomainStrategy{C.DomainStrategyIPv4Only, C.DomainStrategyIPv6Only, C.DomainStrategyAsIS} {
			rr := exchange(t, q, adapter.DNSQueryOptions{Strategy: strategy}).Answer[0].(*D.HTTPS)
			if strategy == C.DomainStrategyAsIS {
				if len(rr.Value) != 2 {
					t.Error("missing original hints")
				}
			} else if len(rr.Value) != 1 || (rr.Value[0].Key() == D.SVCB_IPV4HINT) != (strategy == C.DomainStrategyIPv4Only) {
				t.Errorf("wrong HTTPS hints for strategy %d: %v", strategy, rr)
			}
		}
	})
	t.Run("checking-disabled", func(t *testing.T) {
		q := new(D.Msg).SetQuestion("cd.test.", D.TypeA)
		before := f.queryCount.Load()
		for _, cd := range []bool{false, true, false} {
			q.CheckingDisabled = cd
			exchange(t, q, adapter.DNSQueryOptions{})
		}
		if n := f.queryCount.Load() - before; n != 2 {
			t.Fatalf("expected two independent exchanges, got %d", n)
		}
	})
}

func TestNFS59Concurrent(t *testing.T) {
	c := NewClient(ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger()})
	f := &fakeDNSTransport{tag: "local", delay: 30 * time.Millisecond, address: netip.MustParseAddr("192.0.2.1")}
	var wg sync.WaitGroup
	for i := range 48 {
		wg.Go(func() {
			q := new(D.Msg).SetQuestion("parallel.test.", D.TypeA)
			q.Id = uint16(i)
			ttl := uint32(60 * (1 + i%2))
			a, err := c.Exchange(t.Context(), f, q, adapter.DNSQueryOptions{RewriteTTL: &ttl}, nil)
			if err != nil || a.Id != q.Id || len(a.Answer) != 1 || ttl-a.Answer[0].Header().Ttl > 1 {
				t.Errorf("id=%d TTL=%d: %v %v", i, ttl, a, err)
			}
		})
	}
	wg.Wait()
	if n := f.queryCount.Load(); n != 2 {
		t.Fatalf("exchanges=%d want 2", n)
	}
}

func TestNFS59Capacity(t *testing.T) {
	c := NewClient(ClientOptions{Context: t.Context(), CacheCapacity: 1024, Logger: log.NewNOPFactory().Logger()})
	f := &fakeDNSTransport{tag: "local"}
	for i := 0; i < 4096; i++ {
		q := new(D.Msg).SetQuestion(fmt.Sprintf("n%d.test.", i), D.TypeA)
		a := new(D.Msg).SetRcode(q, D.RcodeNameError)
		a.Ns = []D.RR{&D.SOA{Hdr: D.RR_Header{Name: "test.", Rrtype: D.TypeSOA, Class: D.ClassINET, Ttl: 300}, Minttl: 30}}
		key := c.newCacheKey(f, q.Question[0], q, adapter.DNSQueryOptions{})
		ttl := computeTimeToLive(a)
		if ttl != 30 {
			t.Fatal(ttl)
		}
		c.storeCache(key, a, ttl)
		if i == 4095 {
			answer, remaining, _ := c.loadResponse(key)
			if answer == nil || answer.Rcode != D.RcodeNameError || remaining < 29 || remaining > 30 {
				t.Fatal(answer, remaining)
			}
		}
	}
	if n := c.cache.Len(); n != 1024 {
		t.Fatal(n)
	}
	c.ClearCache()
	if c.cache.Len() != 0 {
		t.Fatal("not empty")
	}
}

// A canceled follower must not abort the leader or populate a second entry.
func TestNFS59WaiterCancel(t *testing.T) {
	c := NewClient(ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger()})
	f := &fakeDNSTransport{tag: "wait", address: netip.MustParseAddr("192.0.2.4")}
	q := new(D.Msg).SetQuestion("wait.test.", D.TypeA)
	opts := adapter.DNSQueryOptions{Timeout: 5 * time.Second}
	op, _, status, err := c.beginExchange(t.Context(), f, q.Copy(), opts, nil, true)
	if err != nil || status != exchangeReady {
		t.Fatal(status, err)
	}
	defer op.release()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err = c.Exchange(ctx, f, q.Copy(), opts, nil); err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	a, err := f.Exchange(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.finishExchange(f, op, a); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Exchange(t.Context(), f, q.Copy(), opts, nil); err != nil || f.queryCount.Load() != 1 {
		t.Fatal(err)
	}
}

func TestNFS59LegacyStore(t *testing.T) {
	store := new(nfScopedDiskStore)
	c := NewClient(ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger(), DNSCache: func() adapter.DNSCacheStore { return store }})
	c.Start()
	f := &fakeDNSTransport{tag: "legacy", address: netip.MustParseAddr("192.0.2.4")}
	ttl := uint32(50)
	q := new(D.Msg).SetQuestion("legacy.test.", D.TypeA)
	if _, err := c.Exchange(t.Context(), f, q, adapter.DNSQueryOptions{RewriteTTL: &ttl}, nil); err != nil {
		t.Fatal(err)
	}
	if store.reads != 0 || store.writes != 0 {
		t.Fatal("legacy disk key cannot represent TTL policy")
	}
}

// A resolver may answer independently according to recursion, AD signalling
// and the advertised UDP size. Exercise a single transport with each policy.
func TestNFS59RequestOptions(t *testing.T) {
	for _, fixture := range []struct {
		name   string
		change func(*D.Msg)
	}{
		{"non-recursive", func(q *D.Msg) { q.RecursionDesired = false }},
		{"authenticated-data", func(q *D.Msg) { q.AuthenticatedData = true }},
		{"edns-1232", func(q *D.Msg) { q.SetEdns0(1232, false) }},
		{"edns-4096", func(q *D.Msg) { q.SetEdns0(4096, false) }},
		{"dnssec-ok", func(q *D.Msg) { q.SetEdns0(1232, true) }},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			c := NewClient(ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger()})
			f := &fakeDNSTransport{tag: "local"}
			for _, id := range []byte{1, 2, 1} {
				q := new(D.Msg).SetQuestion("options.test.", D.TypeA)
				if id == 2 {
					fixture.change(q)
				}
				f.address = netip.AddrFrom4([4]byte{192, 0, 2, id})
				a, err := c.Exchange(t.Context(), f, q, adapter.DNSQueryOptions{}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := responseAddress(t, a); got != f.address {
					t.Errorf("got %s for %s, want %s", got, fixture.name, f.address)
				}
			}
			if n := f.queryCount.Load(); n != 2 {
				t.Errorf("expected 2 exchanges, got %d", n)
			}
		})
	}
}

func TestNFS59UDPSize(t *testing.T) {
	for _, disk := range []bool{false, true} {
		opts := ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger()}
		store := new(nfScopedDiskStore)
		if disk {
			opts.DNSCache = func() adapter.DNSCacheStore { return store }
		}
		c := NewClient(opts)
		c.Start()
		f := &fakeDNSTransport{tag: "sizing"}
		for _, size := range []uint16{1232, 4096, 1232} {
			q := new(D.Msg).SetQuestion("sizing.test.", D.TypeA)
			q.SetEdns0(size, false)
			f.address = netip.AddrFrom4([4]byte{192, 0, 2, byte(size >> 8)})
			a, err := c.Exchange(t.Context(), f, q, adapter.DNSQueryOptions{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := responseAddress(t, a); got != f.address {
				t.Fatalf("size %d: got %v, want %v", size, got, f.address)
			}
		}
		if disk {
			if store.reads != 0 || store.writes != 0 || f.queryCount.Load() != 3 {
				t.Fatal("encoded EDNS size in incompatible store")
			}
		} else if n := f.queryCount.Load(); n != 2 {
			t.Fatalf("exchanges=%d, want 2", n)
		}
	}
}
