package chainstats

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestNFPatchZZPeerReaderOwnership(t *testing.T) {
	r:=NewRegistry()
	var rx atomic.Int64
	read:=func()Bytes{return Bytes{RX:rx.Load(),TX:10}}
	owner:=r.RegisterReader("wg-peer:first",read)
	if owner==nil||r.RegisterReader("wg-peer:first",read)!=nil||r.Register("wg-peer:first")!=nil { t.Fatal("collision") }
	rx.Store(20)
	if r.Snapshot()["wg-peer:first"]!=(Bytes{RX:20,TX:10}) { t.Fatal("snapshot") }
	r.UnregisterReader("wg-peer:first",owner)
	if _,ok:=r.Snapshot()["wg-peer:first"];ok { t.Fatal("retained reader") }
	replacement:=r.RegisterReader("wg-peer:first",read)
	r.UnregisterReader("wg-peer:first",owner)
	if replacement==nil||r.Snapshot()["wg-peer:first"].RX!=20 { t.Fatal("stale close removed new owner") }
	r.UnregisterReader("wg-peer:first",replacement)
	if r.Register("wg-peer:first")==nil||r.RegisterReader("wg-peer:first",read)!=nil { t.Fatal("counter collision") }
}

func TestNFPatchZZPeerReaderCapacity(t *testing.T) {
	r:=NewRegistry()
	for i:=0;i<maxCounters-1;i++ {
		if r.Register(fmt.Sprint(i))==nil { t.Fatal(i) }
	}
	if r.RegisterReader("last",func()Bytes{return Bytes{}})==nil||r.Register("overflow")!=nil||
		r.RegisterReader("overflow",func()Bytes{return Bytes{}})!=nil { t.Fatal("shared capacity") }
}

func TestNFPatchZZPeerReaderSnapshotUnlock(t *testing.T) {
	r:=NewRegistry()
	entered,release,done:=make(chan struct{}),make(chan struct{}),make(chan struct{})
	owner:=r.RegisterReader("wg-peer:first",func()Bytes{close(entered);<-release;return Bytes{RX:7}})
	go func(){r.Snapshot();close(done)}()
	select {case <-entered:case <-time.After(3*time.Second):t.Fatal("reader not called")}
	unregistered:=make(chan struct{})
	go func(){r.UnregisterReader("wg-peer:first",owner);close(unregistered)}()
	select {
	case <-unregistered:
	case <-time.After(3*time.Second):
		close(release)
		t.Fatal("registry lock held across callback")
	}
	close(release)
	<-done
	if len(r.Snapshot())!=0 { t.Fatal("reader not removed") }
}
