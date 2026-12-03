package boxapi

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

type nfTestOutbound struct {
	adapter.Outbound
	tag string
}

func (o *nfTestOutbound) Tag() string { return o.tag }

type nfTestSelector struct {
	adapter.OutboundGroup
	member adapter.Outbound
}

func (*nfTestSelector) Tag() string  { return "proxy" }
func (*nfTestSelector) Type() string { return "selector" }
func (s *nfTestSelector) Selected(string) adapter.Outbound {
	return s.member
}

func TestNFPatch0001SelectorFlowStats(t *testing.T) {
	s := NewSbStatsService(option.V2RayStatsServiceOptions{
		Enabled:   true,
		Outbounds: []string{"proxy", "member", "other"},
	})
	selector := &nfTestSelector{member: &nfTestOutbound{tag: "member"}}
	tr := s.RoutedFlow(context.Background(), adapter.InboundContext{Network: N.NetworkUDP}, nil, selector)
	if tr == nil {
		t.Fatal("missing tracker")
	}
	selector.member = &nfTestOutbound{tag: "other"}
	tr.CountForward(7)
	tr.CountReverse(11)
	for _, tc := range []struct {
		name string
		want int64
	}{
		{"outbound>>>member>>>traffic>>>uplink", 7},
		{"outbound>>>member>>>traffic>>>downlink", 11},
	} {
		v, err := s.GetStats(context.Background(), tc.name, false)
		if err != nil || v != tc.want {
			t.Fatalf("%s: %d %v", tc.name, v, err)
		}
		v, err = s.GetStats(context.Background(), tc.name, true)
		if err != nil || v != tc.want {
			t.Fatalf("reset %s: %d %v", tc.name, v, err)
		}
		v, err = s.GetStats(context.Background(), tc.name, false)
		if err != nil || v != 0 {
			t.Fatalf("after reset %s: %d %v", tc.name, v, err)
		}
	}
	for _, tag := range []string{"proxy", "other"} {
		if _, err := s.GetStats(context.Background(), "outbound>>>"+tag+">>>traffic>>>uplink", false); err == nil {
			t.Fatalf("unexpected counter for %s", tag)
		}
	}
}

func TestNFPatch0001SelectorFallback(t *testing.T) {
	s := NewSbStatsService(option.V2RayStatsServiceOptions{
		Enabled:   true,
		Outbounds: []string{"proxy", "member"},
	})
	for _, member := range []adapter.Outbound{nil, &nfTestOutbound{tag: ""}, &nfTestOutbound{tag: "unconfigured"}} {
		if got := s.routedOutboundTag(&nfTestSelector{member: member}, N.NetworkTCP); got != "proxy" {
			t.Fatalf("fallback: got %q", got)
		}
	}
}
