package device

import (
	"math"
	"sync"
	"testing"
)

func TestNieFiggerChainPeerBytes(t *testing.T) {
	d:=&Device{}
	a,b:=&Peer{},&Peer{}
	d.peers.keyMap=map[NoisePublicKey]*Peer{{}:a,{1}:b}
	a.rxBytes.Store(20)
	a.txBytes.Store(10)
	b.rxBytes.Store(5)
	b.txBytes.Store(7)
	for i:=0;i<2;i++ {
		if rx,tx:=d.NFChainPeerBytes();rx!=25||tx!=17 { t.Fatalf("snapshot %d %d",rx,tx) }
	}
	a.rxBytes.Store(math.MaxUint64)
	if rx,tx:=d.NFChainPeerBytes();rx!=math.MaxInt64||tx!=17 { t.Fatal("overflow",rx,tx) }
}

func TestNieFiggerChainPeerConcurrentSnapshot(t *testing.T) {
	d:=&Device{}
	p:=&Peer{}
	d.peers.keyMap=map[NoisePublicKey]*Peer{{}:p}
	var wg sync.WaitGroup
	for i:=0;i<4;i++ {
		wg.Add(1)
		go func(){
			defer wg.Done()
			for j:=0;j<1000;j++ {
				p.rxBytes.Add(1)
				p.txBytes.Add(2)
				d.NFChainPeerBytes()
			}
		}()
	}
	wg.Wait()
	if rx,tx:=d.NFChainPeerBytes();rx!=4000||tx!=8000 { t.Fatal(rx,tx) }
	d.peers.Lock()
	delete(d.peers.keyMap,NoisePublicKey{})
	d.peers.Unlock()
	if rx,tx:=d.NFChainPeerBytes();rx!=0||tx!=0 { t.Fatal("removed peer retained",rx,tx) }
}
