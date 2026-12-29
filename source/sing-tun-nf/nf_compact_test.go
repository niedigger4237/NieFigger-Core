package tun

import (
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func s38Key(i int) flowKey {
	return flowKey{protocol: uint8(header.TCPProtocolNumber), source: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(i+1))}
}

func TestNFS38SweepAndReset(t *testing.T) {
	d := NewForwardDispatcher(nil, nil, nil, 0, 0)
	nat := newPortNAT(nil)
	nat.shardMask = 0 // concentrate the burst in one reverse shard
	for i := range compactMinPeak {
		key := s38Key(i)
		f := &forwardFlow{nat: nat, reverseKey: key.reversed()}
		nat.insert(f.reverseKey, f)
		d.insertEntry(key, &flowEntry{action: ActionFlow, flow: f, idle: time.Hour}, 0)
	}
	keep := d.table[s38Key(0)].flow
	keep.lastReverse.Store(int64(flowSweepInterval))
	d.maybeSweep(int64(flowSweepInterval))
	if len(d.table) != 1 || d.tablePeak != 1 || nat.shards[0].peak > compactMinPeak/4 || nat.lookup(keep.reverseKey) != keep || keep.closed.Load() {
		t.Fatal("lost active flow or retained peak")
	}
	d.ResetNetwork()
	d.Flush()
	if !keep.closed.Load() || len(d.table) != 0 || nat.lookup(keep.reverseKey) != nil {
		t.Fatal("reset retained flow")
	}
	d.natList.Store(&[]*portNAT{nat})
	var wg sync.WaitGroup
	wg.Go(d.Close)
	wg.Go(d.Close)
	wg.Go(d.ResetNetwork)
	wg.Go(d.Flush)
	wg.Wait()
	if d.table != nil || d.natList.Load() != nil || d.ports != nil {
		t.Fatal("closed dispatcher retains tables")
	}
}

func TestNFS38TCPNat(t *testing.T) {
	n := NewNat(t.Context())
	dst := netip.MustParseAddrPort("127.0.0.1:443")
	port := n.Lookup(s38Key(0).source, dst, header.TCPFlagSyn)
	n.Lookup(s38Key(0).source, dst, header.TCPFlagAck)
	keep := n.LookupBack(port, header.TCPFlagAck)
	for i := 1; i < compactMinPeak; i++ {
		p := n.Lookup(s38Key(i).source, dst, header.TCPFlagSyn)
		s := n.LookupBack(p, header.TCPFlagRst)
		s.Lock()
		s.LastActive = time.Now().Add(-2 * tcpClosingTimeout)
		s.Unlock()
	}
	var wg sync.WaitGroup
	wg.Go(n.checkTimeout)
	wg.Go(func() {
		for range 1000 {
			if n.LookupBack(port, header.TCPFlagAck) != keep {
				t.Error("lost reverse mapping")
				return
			}
		}
	})
	wg.Wait()
	if n.peak != 1 || len(n.addrMap) != 1 || len(n.portMap) != 1 || n.Lookup(s38Key(0).source, dst, header.TCPFlagAck) != port {
		t.Fatal("bad TCP NAT compaction")
	}
}

func TestNFS38RetainedHeap(t *testing.T) {
	// Quantify map storage only. GC noise is not a correctness assertion.
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	table := make(map[flowKey]*flowEntry)
	for i := range flowTableCapacity {
		table[s38Key(i)] = &flowEntry{}
	}
	for i := 1; i < flowTableCapacity; i++ {
		delete(table, s38Key(i))
	}
	before := heap()
	table = compactMap(table)
	after := heap()
	if len(table) != 1 || table[s38Key(0)] == nil {
		t.Fatal("survivor missing")
	}
	t.Logf("live heap delta after compacting %d -> 1 entries: %d bytes", flowTableCapacity, after-before)
	runtime.KeepAlive(table)
}
