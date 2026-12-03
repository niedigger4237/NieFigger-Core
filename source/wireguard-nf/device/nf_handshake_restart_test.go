package device

import (
	"testing"
	"time"
)

func TestNieFiggerRecoveryEscalationPolicy(t *testing.T) {
	var e nfRecoveryEscalation
	now:=time.Now()
	e.recordRebind(1)
	e.recordRebind(1)
	if e.eligible(1,time.Hour,now) { t.Fatal("two rebinds admitted") }
	e.recordRebind(1)
	if e.eligible(1,5*time.Minute-time.Nanosecond,now)||!e.eligible(1,5*time.Minute,now) { t.Fatal("age threshold") }
	if !e.claimRestart(1,5*time.Minute,now)||e.claimRestart(1,5*time.Minute,now) { t.Fatal("claim not one shot") }
	for i:=0;i<4;i++ { e.recordRebind(2) }
	if e.rebinds!=3||e.eligible(1,time.Hour,now)||e.eligible(2,time.Hour,now.Add(299*time.Second))||
		!e.eligible(2,time.Hour,now.Add(300*time.Second)) { t.Fatal("epoch/cooldown") }
}

func TestNieFiggerRecoveryEscalationCandidateAge(t *testing.T) {
	_,p,_,epoch,_:=nfRecoveryTestDevice(t,0)
	if age,ok:=p.nfHandshake.candidateAge(epoch,time.Now());!ok||age<30*time.Second { t.Fatal("candidate age") }
	if _,ok:=p.nfHandshake.candidateAge(epoch,time.Now().Add(61*time.Second));ok { t.Fatal("stale candidate") }
	p.nfHandshake.reset()
	if _,ok:=p.nfHandshake.candidateAge(epoch,time.Now());ok { t.Fatal("reset candidate") }
}

func TestNieFiggerRecoveryRestartDisabledAndUnowned(t *testing.T) {
	d,p,b,epoch,_:=nfRecoveryTestDevice(t,0)
	if d.nfTryRecoveryRestart(p,epoch,0)||len(b.ports)!=0 { t.Fatal("disabled restart admitted") }
	d.EnableNieFiggerHandshakeRestart(true)
	delete(d.peers.keyMap,p.handshake.remoteStatic)
	if d.nfTryRecoveryRestart(p,epoch,0)||len(b.ports)!=0 { t.Fatal("unowned restart admitted") }
}

func TestNieFiggerRecoveryUpFailureFence(t *testing.T) {
	d,p,b,_,_:=nfRecoveryTestDevice(t,51820)
	d.EnableNieFiggerHandshakeRestart(true)
	d.peers.keyMap=map[NoisePublicKey]*Peer{{}:p}
	p.isRunning.Store(false)
	d.state.state.Store(uint32(deviceStateDown))
	b.failOpen=true
	d.state.Lock()
	d.ipcMutex.Lock()
	gen,attempted,err:=d.nfRecoveryUpLocked(p,nil)
	d.ipcMutex.Unlock()
	d.state.Unlock()
	if !attempted||err==nil||gen!=1||d.deviceState()!=deviceStateDown||d.net.port!=51820 { t.Fatalf("failed Up: %d %t %v",gen,attempted,err) }
	d.net.nfBindGeneration.Add(1)
	d.state.Lock()
	d.ipcMutex.Lock()
	_,attempted,err=d.nfRecoveryUpLocked(p,&gen)
	d.ipcMutex.Unlock()
	d.state.Unlock()
	if attempted||err!=nil||len(b.ports)!=1 { t.Fatal("stale Up opened socket") }
}

func TestNieFiggerRecoveryDeferredDownInvalidation(t *testing.T) {
	d,p,b,_,_:=nfRecoveryTestDevice(t,0)
	d.EnableNieFiggerHandshakeRestart(true)
	d.state.state.Store(uint32(deviceStateDown))
	d.nfDownRepair.Store(&nfDownRepairTicket{peer:p,lifecycle:0,next:time.Now()})
	if err:=d.Down();err!=nil { t.Fatal(err) }
	if d.nfDownRepair.Load()!=nil||d.nfLifecycleGeneration!=1 { t.Fatal("no-op Down failed to invalidate ticket") }
	d.nfRequestDownRepair(p,true)
	if len(b.ports)!=0||d.net.rebindPending.Load() { t.Fatal("explicit Down was resurrected") }
}

func TestNieFiggerRecoveryDeferredBudget(t *testing.T) {
	now:=time.Now()
	next:=now.Add(nfDownRepairInterval)
	if nfDownRepairDue(next,now,false)||!nfDownRepairDue(next,next,false)||!nfDownRepairDue(next,now,true) { t.Fatal("deferred cooldown") }
	if nfRecoveryUpRetryDelays()!=[3]time.Duration{250*time.Millisecond,time.Second,2*time.Second} { t.Fatal("unbounded repair budget") }
}
