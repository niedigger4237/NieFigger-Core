package device

import (
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/service/pause"
)

type nfRecoveryPauseTest struct {
	pause.Manager
	device, network bool
}

func (p nfRecoveryPauseTest) IsDevicePaused() bool { return p.device }
func (p nfRecoveryPauseTest) IsNetworkPaused() bool { return p.network }

func TestNieFiggerRecoveryPowerNativeGate(t *testing.T) {
	for _, p := range []nfRecoveryPauseTest{{device:true},{network:true},{device:true,network:true}} {
		d,peer,b,epoch,_ := nfRecoveryTestDevice(t,0)
		d.pauseManager = p
		if !d.nfRecoveryPaused() { t.Fatal("native pause not recognized") }
		if _,ok,attempted := d.nfRecoverBind(peer,epoch,0,false); ok||attempted||len(b.ports)!=0 { t.Fatal("paused recovery reopened bind") }
	}
}

func TestNieFiggerRecoveryRootIdleLease(t *testing.T) {
	now:=time.Now()
	deadline:=nfRootIdleDeadline(now,true)
	if !nfRootIdleActive(now,deadline) ||
		!nfRootIdleActive(now.Add(nfRootIdleLease-time.Second),deadline) ||
		nfRootIdleActive(now.Add(nfRootIdleLease),deadline) ||
		nfRootIdleActive(now,nfRootIdleDeadline(now,false)) { t.Fatal("invalid lease") }
	d,p,b,epoch,_:=nfRecoveryTestDevice(t,0)
	d.SetNieFiggerRootRecoveryPower(true,true)
	if !d.nfRecoveryPaused() || !d.isUp() || !p.isRunning.Load() { t.Fatal("hint changed native lifecycle") }
	if _,ok,attempted:=d.nfRecoverBind(p,epoch,0,false); ok||attempted||len(b.ports)!=0 { t.Fatal("idle bind mutation") }
	d.SetNieFiggerRootRecoveryPower(false,false)
	if d.nfRecoveryPaused() || !d.isUp() || !p.nfHandshake.isCandidate(epoch) { t.Fatal("wake without refill altered failure evidence") }
	d.nfRecoveryIdleUntil.Store(now.Add(-time.Second).UnixNano())
	if d.nfRecoveryPaused() { t.Fatal("expired lease still blocks recovery") }
}

func TestNieFiggerRecoveryUnderlayRefill(t *testing.T) {
	var d nfHandshakeDetector
	start:=time.Now()
	if d.refill(start) { t.Fatal("healthy peer revived") }
	d.observe(start,false)
	var old uint64
	for i:=1;i<=6;i++ { _,_,old=d.observeCandidate(start.Add(time.Duration(i)*5*time.Second),true) }
	if !d.isCandidate(old)||!d.refill(start.Add(31*time.Second))||d.isCandidate(old) { t.Fatal("old candidate survived") }
	_,_,next:=d.observeCandidate(start.Add(32*time.Second),true)
	if next==0||next==old||!d.isCandidate(next) { t.Fatal("refilled evidence unavailable") }
	if _,_,e:=d.observeCandidate(start.Add(33*time.Second),true); e!=0 { t.Fatal("backoff not restored") }
	if d.refill(start.Add(5*time.Minute)) { t.Fatal("stale evidence revived") }
}

func TestNieFiggerRecoveryPowerRefillDevice(t *testing.T) {
	d,p,b,epoch,_:=nfRecoveryTestDevice(t,0)
	d.peers.keyMap=map[NoisePublicKey]*Peer{{}:p}
	d.net.nfLastRecovery=time.Now()
	d.net.nfBindGeneration.Store(7)
	d.SetNieFiggerRootRecoveryPower(true,false)
	d.NotifyNieFiggerUnderlayRestored()
	if !p.nfHandshake.isCandidate(epoch)||d.net.nfLastRecovery.IsZero() { t.Fatal("idle refill admitted") }
	d.SetNieFiggerRootRecoveryPower(false,true)
	if p.nfHandshake.isCandidate(epoch)||!d.net.nfLastRecovery.IsZero() { t.Fatal("wake did not refill") }
	if d.net.nfBindGeneration.Load()!=7||len(b.ports)!=0||!d.isUp() { t.Fatal("refill mutated transport") }
	p.nfHandshake.reset()
	d.net.nfLastRecovery=time.Now()
	d.NotifyNieFiggerUnderlayRestored()
	if d.net.nfLastRecovery.IsZero()||p.nfHandshake.active.Load() { t.Fatal("healthy refill changed budget") }
}

func TestNieFiggerRecoveryPowerDisabledClosedCanceled(t *testing.T) {
	for _,reason:=range []string{"disabled","closed","canceled"} {
		t.Run(reason,func(t *testing.T){
			d,p,b,epoch,cancel:=nfRecoveryTestDevice(t,0)
			d.peers.keyMap=map[NoisePublicKey]*Peer{{}:p}
			switch reason {
			case "disabled": d.EnableNieFiggerHandshakeRecovery(false)
			case "closed": d.state.state.Store(uint32(deviceStateClosed))
			case "canceled": cancel()
			}
			d.SetNieFiggerRootRecoveryPower(true,true)
			d.NotifyNieFiggerUnderlayRestored()
			if d.nfRecoveryIdleUntil.Load()!=0||!p.nfHandshake.isCandidate(epoch)||len(b.ports)!=0 { t.Fatal("inactive device mutated") }
		})
	}
}

func TestNieFiggerRecoveryPowerConcurrentHints(t *testing.T) {
	d,p,b,_,_:=nfRecoveryTestDevice(t,0)
	d.peers.keyMap=map[NoisePublicKey]*Peer{{}:p}
	var wg sync.WaitGroup
	for i:=0;i<8;i++ {
		wg.Add(1)
		go func(){
			defer wg.Done()
			for j:=0;j<50;j++ {
				d.SetNieFiggerRootRecoveryPower(j%2==0,true)
				_ = d.nfRecoveryPaused()
				d.NotifyNieFiggerUnderlayRestored()
			}
		}()
	}
	wg.Wait()
	d.SetNieFiggerRootRecoveryPower(false,false)
	if d.nfRecoveryPaused()||len(b.ports)!=0||!d.isUp() { t.Fatal("concurrent hints changed lifecycle") }
}
