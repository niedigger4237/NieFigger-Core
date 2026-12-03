package flowmeta

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestRelayRebind(t *testing.T) {
	now := time.Now()
	table := NewRelayTable(4, time.Minute)
	src := netip.MustParseAddrPort("10.0.0.2:5000")
	a := netip.MustParseAddrPort("127.0.0.1:30001")
	b := netip.MustParseAddrPort("127.0.0.1:30002")
	first := table.Get(a, src, 10001, now)
	if table.Get(a, src, 10001, now) != first {
		t.Fatal("stable relay must reuse association")
	}
	second := table.Get(b, src, 10001, now)
	if second.Key == first.Key {
		t.Fatal("different relay inherited previous NAT key")
	}
	reused := table.Get(a, src, 10002, now)
	if reused.Key == first.Key || table.Valid(first, now) || !table.Valid(reused, now) {
		t.Fatal("recycled relay inherited old UID")
	}
	table.Clear()
	if table.Valid(reused, now) || table.Get(a, src, 10002, now).Key == reused.Key {
		t.Fatal("reset reused previous generation")
	}
}

func TestRelayCapacityAndExpiration(t *testing.T) {
	now := time.Now()
	table := NewRelayTable(32, time.Minute)
	src := netip.MustParseAddrPort("[fd00::2]:5000")
	var first *RelaySession
	for n := 1; n <= 20000; n++ {
		session := table.Get(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(n)), src, 10001, now)
		if n == 1 { first = session }
		if len(table.entries) > 32 { t.Fatal("capacity exceeded") }
	}
	if table.Valid(first, now) { t.Fatal("evicted generation still valid") }
	last := table.Get(netip.MustParseAddrPort("127.0.0.1:20000"), src, 10001, now)
	if table.Valid(last, now.Add(time.Minute)) { t.Fatal("expired generation still valid") }
	if table.Get(last.Relay, src, 10001, now.Add(time.Minute)).Key == last.Key { t.Fatal("expired key reused") }
}

func TestRelayIdlePurge(t *testing.T) {
	now := time.Now()
	table := NewRelayTable(8, time.Minute)
	src := netip.MustParseAddrPort("10.0.0.2:5000")
	a := netip.MustParseAddrPort("127.0.0.1:30001")
	b := netip.MustParseAddrPort("127.0.0.1:30002")
	old := table.Get(a, src, 10001, now)
	live := table.Get(b, src, 10001, now.Add(30*time.Second))
	table.PurgeExpired(now.Add(time.Minute))
	if len(table.entries) != 1 || table.Valid(old, now.Add(time.Minute)) || !table.Valid(live, now.Add(time.Minute)) {
		t.Fatal("purge removed a live relay or retained an expired relay")
	}
	table.PurgeExpired(now.Add(90*time.Second))
	if len(table.entries) != 0 || table.lru.Len() != 0 {
		t.Fatal("idle table was not cleared")
	}
	if table.Get(a, src, 10001, now.Add(91*time.Second)).Key == old.Key {
		t.Fatal("purge reused previous generation")
	}
}

func TestRelayConcurrent(t *testing.T) {
	table := NewRelayTable(64, time.Minute)
	var wg sync.WaitGroup
	for n := 1; n <= 8; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for k := 0; k < 1000; k++ {
				addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(n*1000+k))
				now := time.Now()
				session := table.Get(addr, addr, 10001, now)
				table.Valid(session, now)
			}
		}(n)
	}
	wg.Wait()
	if len(table.entries) > 64 { t.Fatal("capacity exceeded") }
}
