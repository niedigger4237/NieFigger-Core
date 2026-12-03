package chainstats

import (
    "sync/atomic"
    "testing"
)

func TestPeerReaderRegistry(t *testing.T) {
    r := NewRegistry()
    var rx, tx atomic.Int64
    read := func() Bytes { return Bytes{RX: rx.Load(), TX: tx.Load()} }
    if !r.RegisterReader("wg-peer:first", read) { t.Fatal("register") }
    if r.RegisterReader("wg-peer:first", read) || r.Register("wg-peer:first") != nil { t.Fatal("duplicate key") }
    rx.Store(20); tx.Store(10)
    if got := r.Snapshot()["wg-peer:first"]; got != (Bytes{RX:20,TX:10}) { t.Fatal(got) }
    rx.Add(5)
    if got := r.Snapshot()["wg-peer:first"]; got != (Bytes{RX:25,TX:10}) { t.Fatal(got) }
    if got := NewRegistry().Snapshot(); len(got) != 0 { t.Fatal(got) }
    r.UnregisterReader("wg-peer:first")
    if _, ok := r.Snapshot()["wg-peer:first"]; ok { t.Fatal("retained reader") }
    if r.Register("wg-peer:first") == nil || r.RegisterReader("wg-peer:first", read) { t.Fatal("counter collision") }
}

func TestPeerReaderSharesRegistryCapacity(t *testing.T) {
    r := NewRegistry()
    for i:=0; i<maxCounters-1; i++ {
        if r.Register(string(rune(i+1))) == nil { t.Fatal(i) }
    }
    if !r.RegisterReader("wg-peer:last", func() Bytes { return Bytes{} }) { t.Fatal("last slot") }
    if r.Register("extra") != nil || r.RegisterReader("extra", func() Bytes { return Bytes{} }) { t.Fatal("capacity") }
}
