package trafficcontrol

import (
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/chainstats"
)

func TestNFPatch0024ChainRoutedCounters(t *testing.T) {
	registry := chainstats.NewRegistry()
	m := &Manager{}
	m.ConfigureChainCounters(registry, []string{"exit", "shared"}, map[string]string{"c-1-mapping-0-7":"shared"})
	info := func(inbound, outbound string) TrackerMetadata {
		return TrackerMetadata{Metadata: adapter.InboundContext{Inbound:inbound}, Outbound:outbound, Upload:new(atomic.Int64), Download:new(atomic.Int64)}
	}
	ordinary := info("tun-in", "exit")
	up, down := m.chainCounts(ordinary)
	for _, c := range up { c.Add(3) }
	for _, c := range down { c.Add(5) }
	mapped := info("c-1-mapping-0-7", "shared")
	up, down = m.chainCounts(mapped)
	for _, c := range up { c.Add(11) }
	for _, c := range down { c.Add(13) }
	if m.chainCounter(info("c-1-mapping-0-7", "exit")) != nil || m.chainCounter(info("c-2-mapping-0-8", "exit")) != nil {
		t.Fatal("internal forwarding traffic attributed to exit")
	}
	if ordinary.Upload.Load()!=3 || ordinary.Download.Load()!=5 || mapped.Upload.Load()!=11 {
		t.Fatal("ordinary counters changed")
	}
	snapshot:=registry.Snapshot()
	if snapshot["route:exit"]!=(chainstats.Bytes{RX:5,TX:3}) ||
		snapshot["inbound:c-1-mapping-0-7"]!=(chainstats.Bytes{RX:13,TX:11}) ||
		snapshot["route:shared"]!=(chainstats.Bytes{}) {
		t.Fatal(snapshot)
	}
	// Existing optimized flow tracker follows the same directional counters.
	flow := &flowTracker{metadata:ordinary, chainCounter:m.chainCounter(ordinary)}
	flow.CountForward(2)
	flow.CountReverse(4)
	if registry.Snapshot()["route:exit"]!=(chainstats.Bytes{RX:9,TX:5}) { t.Fatal(registry.Snapshot()) }
}
