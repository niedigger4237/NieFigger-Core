package route

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func TestNFS42Route(t *testing.T) {
	for _, mode := range []string{"round_robin", "sticky"} {
		t.Run(mode, func(t *testing.T) {
			m := &autoRouteManager{proxies: map[string]adapter.Outbound{}}
			history := urltest.NewHistoryStorage()
			for _, tag := range []string{"a", "b"} {
				m.proxies[tag] = &autoRouteProxy{tag: tag}
				history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Delay: 15, Time: time.Now()})
			}
			ctx := service.ContextWith[adapter.OutboundManager](pause.WithDefaultManager(t.Context()), m)
			ctx = service.ContextWithPtr(ctx, history)
			l := log.NewNOPFactory().Logger()
			scope := adapter.NewScope(ctx, l)
			defer scope.Close()
			s, err := group.NewURLTest(ctx, nil, l, "balance", option.URLTestOutboundOptions{NFSelection: mode, GroupCommonOption: option.GroupCommonOption{Outbounds: []string{"a", "b"}}})
			if err != nil {
				t.Fatal(err)
			}
			for _, stage := range adapter.ListStartStages {
				if err = scope.Start("balance", s.(adapter.Lifecycle), stage); err != nil {
					t.Fatal(err)
				}
			}
			var first adapter.Outbound
			for i := range 2 {
				preview, err := resolveOutbound(ctx, s, "tcp", true)
				if err != nil || len(preview) != 1 {
					t.Fatal("speculative selection")
				}
				chain, err := resolveOutbound(ctx, s, "tcp", false, M.ParseSocksaddr("test.invalid:443"))
				if err != nil || len(chain) != 2 {
					t.Fatalf("chain %v %v", chain, err)
				}
				if i == 0 {
					first = chain[1]
				} else if (first == chain[1]) != (mode == "sticky") {
					t.Fatal("route did not respect mode")
				}
			}
		})
	}
}
