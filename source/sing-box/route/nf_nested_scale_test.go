package route

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
)

// Re-evaluate a real sniffed host through nested conditions. The original
// destination points to rule zero, which must not override the HTTP host.
func TestNFS60NestedHTTP(t *testing.T) {
	n := 32
	if arg := os.Getenv("NF60_RULES"); arg != "" {
		n, _ = strconv.Atoi(arg)
		if n != 1000 && n != 10000 && n != 100000 {
			t.Fatal("invalid count")
		}
	}
	logger := log.NewNOPFactory().Logger()
	ctx := t.Context()
	router := &Router{logger: logger, dnsTransport: nfScaleTransports{}, dns: nfScaleDNS{}}
	var base, built, before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&base)
	start := time.Now()
	for i := range n {
		var proto, host, alt, group option.Rule
		proto.Type, host.Type, alt.Type = C.RuleTypeDefault, C.RuleTypeDefault, C.RuleTypeDefault
		proto.DefaultOptions.Protocol = []string{C.ProtocolHTTP}
		host.DefaultOptions.Domain = []string{fmt.Sprintf("n%d.test", i)}
		alt.DefaultOptions.Domain = []string{fmt.Sprintf("other%d.test", i)}
		group.Type = C.RuleTypeLogical
		group.LogicalOptions.Mode = C.LogicalTypeOr
		group.LogicalOptions.Rules = []option.Rule{host, alt}
		var outer option.LogicalRule
		outer.Mode = C.LogicalTypeAnd
		outer.Rules = []option.Rule{proto, group}
		outer.Action = C.RuleActionTypeRoute
		outer.RouteOptions.Outbound = fmt.Sprintf("via%d", i)
		r, err := rule.NewLogicalRule(ctx, logger, outer)
		if err != nil {
			t.Fatal(err)
		}
		router.rules = append(router.rules, r)
	}
	build := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&built)
	target := fmt.Sprintf("n%d.test", n-1)
	request := "GET / HTTP/1.1\r\nHost: " + target + ":8080\r\n\r\n"
	probe := func() {
		var meta adapter.InboundContext
		meta.Destination.Fqdn = "n0.test"
		if err := sniff.HTTPHost(ctx, &meta, strings.NewReader(request)); err != nil || meta.Domain != target {
			t.Fatal(err, meta.Domain)
		}
		got, index, _, _, err := router.matchRule(ctx, &meta, nil, nil)
		if err != nil || index != n-1 || got != router.rules[n-1] {
			t.Fatalf("wrong route %d: %v", index, err)
		}
	}
	probe()
	loops := max(4, 200000/n)
	if n == 32 {
		loops = 3
	}
	runtime.ReadMemStats(&before)
	start = time.Now()
	for range loops {
		probe()
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(router)
	fmt.Printf("NF60Nested,%d,%d,%d,%d,%.2f,%.2f,%.2f\n", n, loops, build.Microseconds(), int64(built.HeapAlloc)-int64(base.HeapAlloc), float64(elapsed.Nanoseconds())/float64(loops), float64(after.TotalAlloc-before.TotalAlloc)/float64(loops), float64(after.Mallocs-before.Mallocs)/float64(loops))
}
