//go:build nf_pgo_lab

package route

import (
	"fmt"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/nfbench"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
)

func TestNFS65Routes(t *testing.T) {
	nfbench.Run(t, "route", 12000, func(t *testing.T, size int) func(int) {
		logger := log.NewNOPFactory().Logger()
		r := &Router{logger: logger, dnsTransport: nfScaleTransports{}, dns: nfScaleDNS{}}
		names := make([]string, size)
		for i := range size {
			names[i] = fmt.Sprintf("r%d.example.test", i)
			var opt option.DefaultRule
			opt.Action = C.RuleActionTypeRoute
			opt.RouteOptions.Outbound = fmt.Sprintf("node%d", i)
			if i%2 == 0 {
				opt.Domain = []string{names[i]}
			} else {
				opt.IPCIDR = []string{nfScaleAddr(i).String() + "/32"}
			}
			current, err := rule.NewDefaultRule(t.Context(), logger, opt)
			if err != nil {
				t.Fatal(err)
			}
			r.rules = append(r.rules, current)
		}
		return func(i int) {
			index := i * 7919 % size
			var meta adapter.InboundContext
			if index%2 == 0 {
				meta.Domain = names[index]
			} else {
				meta.Destination.Addr = nfScaleAddr(index)
				meta.Destination.Port = 443
			}
			got, pos, _, _, err := r.matchRule(t.Context(), &meta, nil, nil)
			if err != nil || pos != index || got != r.rules[index] {
				t.Fatal(index, pos, err)
			}
		}
	})
}
