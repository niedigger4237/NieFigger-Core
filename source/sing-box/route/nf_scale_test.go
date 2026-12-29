package route

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
)

type nfScaleDNS struct{ adapter.DNSRouter }

func (nfScaleDNS) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

type nfScaleTransports struct{ adapter.DNSTransportManager }

func (nfScaleTransports) FakeIP() adapter.FakeIPTransport { return nil }

func nfScaleAddr(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
}

func TestNFS60OrderedRoutes(t *testing.T) {
	n := 64
	if arg := os.Getenv("NF60_RULES"); arg != "" {
		n, _ = strconv.Atoi(arg)
		if n != 1000 && n != 10000 && n != 100000 {
			t.Fatal("NF60_RULES must be 1000, 10000 or 100000")
		}
	}
	for _, kind := range []string{"domain", "cidr", "suffix", "geo-set"} {
		t.Run(kind, func(t *testing.T) {
			logger := log.NewNOPFactory().Logger()
			ctx := t.Context()
			r := &Router{logger: logger, dnsTransport: nfScaleTransports{}, dns: nfScaleDNS{}}
			var base, built, pre, post runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&base)
			build := time.Now()
			// A geographic set has one action and n nonadjacent prefixes. The
			// other cases have n separately ordered actions.
			count := n
			if kind == "geo-set" {
				count = 1
			}
			for i := range count {
				var opt option.DefaultRule
				opt.Action = C.RuleActionTypeRoute
				opt.RouteOptions.Outbound = fmt.Sprintf("via%d", i)
				switch kind {
				case "domain":
					opt.Domain = []string{fmt.Sprintf("n%d.example.test", i)}
				case "suffix":
					opt.DomainSuffix = []string{fmt.Sprintf("n%d.example.test", i)}
				case "cidr":
					opt.IPCIDR = []string{nfScaleAddr(2*i).String() + "/32"}
				case "geo-set":
					opt.IPCIDR = make([]string, n)
					for j := range n {
						opt.IPCIDR[j] = nfScaleAddr(2*j).String() + "/32"
					}
				}
				current, err := rule.NewDefaultRule(ctx, logger, opt)
				if err != nil {
					t.Fatal(err)
				}
				r.rules = append(r.rules, current)
			}
			elapsed := time.Since(build)
			// The duplicate must never outrank the first entry.
			r.rules = append(r.rules, r.rules[0])
			runtime.GC()
			runtime.ReadMemStats(&built)
			for _, index := range []int{0, n / 2, n - 1, n} {
				var meta adapter.InboundContext
				if kind == "cidr" || kind == "geo-set" {
					meta.Destination = M.Socksaddr{Addr: nfScaleAddr(2 * index), Port: 443}
				} else {
					meta.Domain = fmt.Sprintf("n%d.example.test", index)
					if kind == "suffix" {
						meta.Domain = "sub." + meta.Domain
					}
				}
				want := index
				if kind == "geo-set" {
					want = 0
				}
				match := func() {
					got, pos, _, _, err := r.matchRule(ctx, &meta, nil, nil)
					if err != nil || (index == n && got != nil) || (index != n && (got == nil || pos != want || got != r.rules[want])) {
						t.Fatalf("target %d got %d, %v", index, pos, err)
					}
				}
				match()
				iters := 20
				if n >= 1000 {
					iters = max(5, 500000/n)
					if index == 0 || kind == "geo-set" {
						iters = 5000
					}
				}
				runtime.ReadMemStats(&pre)
				start := time.Now()
				for range iters {
					match()
				}
				latency := time.Since(start)
				runtime.ReadMemStats(&post)
				runtime.KeepAlive(r)
				fmt.Printf("NF60,%s,%d,%d,%d,%d,%d,%.2f,%.2f,%.2f\n", kind, n, index, iters, elapsed.Microseconds(), int64(built.HeapAlloc)-int64(base.HeapAlloc), float64(latency.Nanoseconds())/float64(iters), float64(post.TotalAlloc-pre.TotalAlloc)/float64(iters), float64(post.Mallocs-pre.Mallocs)/float64(iters))
			}
		})
	}
}
