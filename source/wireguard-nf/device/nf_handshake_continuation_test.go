package device

import (
	"testing"
	"time"
)

func TestNieFiggerRecoveryExhaustedContinuation(t *testing.T) {
	var d nfHandshakeDetector
	start:=time.Now()
	d.observe(start,false)
	var epoch uint64
	for i:=1;i<=42;i++ {
		if _,_,e:=d.observeCandidate(start.Add(time.Duration(i)*5*time.Second),true);e!=0 { epoch=e }
	}
	end:=start.Add(210*time.Second)
	delay,ok:=d.armExhausted(end)
	if !ok||delay!=240*time.Second { t.Fatalf("backoff: %v %v",delay,ok) }
	due:=end.Add(delay)
	if d.resumeExhausted(due.Add(-time.Nanosecond))||!d.resumeExhausted(due)||d.resumeExhausted(due) { t.Fatal("ticket not one-shot") }
	d.observe(due,false)
	if _,age,e:=d.observeCandidate(due.Add(5*time.Second),true);e!=epoch||age!=455*time.Second { t.Fatal("quiet period lost failure episode") }
}

func TestNieFiggerRecoveryExhaustedWakeAndCancel(t *testing.T) {
	var d nfHandshakeDetector
	start:=time.Now()
	if _,ok:=d.armExhausted(start);ok { t.Fatal("healthy continuation") }
	d.observe(start,false)
	d.armExhausted(start)
	var scheduled time.Duration
	mod:=func(v time.Duration){scheduled=v}
	if !d.scheduleExhausted(start,func()time.Duration{return 15*time.Minute},mod)||scheduled!=15*time.Minute { t.Fatal("idle lease ignored") }
	wake:=start.Add(2*time.Minute)
	if !d.refill(wake)||!d.expediteExhausted(wake,mod)||scheduled!=time.Millisecond { t.Fatal("verified wake lost") }
	if !d.scheduleExhausted(wake,func()time.Duration{return 0},mod)||scheduled!=time.Millisecond { t.Fatal("stale deadline replaced wake") }
	if _,ok:=d.exhaustedDelay(start.Add(-time.Second));ok { t.Fatal("clock reversal accepted") }
	d.cancelExhausted()
	if d.expediteExhausted(wake,mod)||d.resumeExhausted(wake) { t.Fatal("ordinary send did not cancel") }
	d.observe(wake,false)
	d.armExhausted(wake)
	d.reset()
	if d.scheduleExhausted(wake,func()time.Duration{return 0},mod) { t.Fatal("reset resurrected ticket") }
}

func TestNieFiggerRecoveryRestartFreshAndConfirmation(t *testing.T) {
	var d nfHandshakeDetector
	d.armRestartFreshResolve()
	d.armRestartConfirmation()
	now:=time.Now()
	d.observe(now,false)
	d.observe(now.Add(10*time.Minute),true)
	if !d.refill(now.Add(10*time.Minute+time.Second))||!d.takeFreshResolve()||d.takeFreshResolve() { t.Fatal("restart DNS ticket lost or duplicated") }
	d.reset()
	if !d.confirmRestart()||d.confirmRestart() { t.Fatal("generic authenticated receive consumed confirmation") }
	d.armRestartFreshResolve()
	d.armRestartConfirmation()
	d.reset()
	d.cancelRestartConfirmation()
	if d.takeFreshResolve()||d.confirmRestart() { t.Fatal("stop leaked markers") }
}

func TestNieFiggerRecoveryNativeUpFailureTicket(t *testing.T) {
	d,p,b,_,_:=nfRecoveryTestDevice(t,51820)
	d.EnableNieFiggerHandshakeRestart(true)
	d.peers.keyMap=map[NoisePublicKey]*Peer{{}:p}
	p.isRunning.Store(false)
	d.state.state.Store(uint32(deviceStateDown))
	b.failOpen=true
	if err:=d.Up();err==nil { t.Fatal("expected native Up failure") }
	ticket:=d.nfDownRepair.Load()
	if ticket==nil||ticket.peer!=p||ticket.lifecycle!=d.nfLifecycleGeneration||d.net.port!=51820||d.isUp() { t.Fatal("failed native Up did not arm repair") }
	if err:=d.Down();err!=nil { t.Fatal(err) }
	if d.nfDownRepair.Load()!=nil { t.Fatal("explicit Down retained repair") }
}

func TestNieFiggerRecoveryExhaustedTimerIdleWake(t *testing.T) {
	d,p,_,_,_:=nfRecoveryTestDevice(t,0)
	d.peers.keyMap=map[NoisePublicKey]*Peer{{}:p}
	// Exercise real timer publication without sending from this fake peer.
	p.timers.nfExhaustedHandshake=p.NewTimer(func(*Peer,time.Duration){})
	t.Cleanup(p.timers.nfExhaustedHandshake.DelSync)
	d.SetNieFiggerRootRecoveryPower(true,false)
	p.nfArmExhaustedHandshake()
	if !p.timers.nfExhaustedHandshake.IsPending() { t.Fatal("no continuation during idle") }
	d.SetNieFiggerRootRecoveryPower(false,true)
	if _,pending:=p.nfHandshake.exhaustedDelay(time.Now());!pending { t.Fatal("wake lost continuation ticket") }
	p.nfObserveAuthenticatedRecovery()
	if p.timers.nfExhaustedHandshake.IsPending() { t.Fatal("authenticated receive did not cancel timer") }
}
