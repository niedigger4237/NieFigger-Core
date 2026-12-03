package boxapi

import (
    "context"
    "testing"

    "github.com/sagernet/sing-box/adapter"
    "github.com/sagernet/sing-box/option"
)

type nfTestSelector struct { adapter.OutboundGroup }
func (*nfTestSelector) Tag() string { return "proxy" }
func (*nfTestSelector) Type() string { return "selector" }
func (*nfTestSelector) Now() string { return "member" }

func TestNFPatch0001SelectorFlowStats(t *testing.T) {
    s := NewSbStatsService(option.V2RayStatsServiceOptions{
        Enabled: true,
        Outbounds: []string{"proxy", "member"},
    })
    tr := s.RoutedFlow(context.Background(), adapter.InboundContext{}, nil, &nfTestSelector{})
    if tr == nil { t.Fatal("missing tracker") }
    tr.CountForward(7)
    tr.CountReverse(11)
    for _, tc := range []struct{name string; want int64}{
        {"outbound>>>member>>>traffic>>>uplink",7},
        {"outbound>>>member>>>traffic>>>downlink",11},
    } {
        v,err := s.GetStats(context.Background(),tc.name,false)
        if err!=nil || v!=tc.want { t.Fatalf("%s: %d %v",tc.name,v,err) }
        v,err = s.GetStats(context.Background(),tc.name,true)
        if err!=nil || v!=tc.want { t.Fatalf("reset %s: %d %v",tc.name,v,err) }
        v,err = s.GetStats(context.Background(),tc.name,false)
        if err!=nil || v!=0 { t.Fatalf("after reset %s: %d %v",tc.name,v,err) }
    }
    if _,err:=s.GetStats(context.Background(),"outbound>>>proxy>>>traffic>>>uplink",false);err==nil {
        t.Fatal("selector group double counted")
    }
}
