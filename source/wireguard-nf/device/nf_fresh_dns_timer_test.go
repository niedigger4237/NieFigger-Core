package device

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
)

func TestNieFiggerRecoveryFreshResolveOnce(t *testing.T) {
	d,p,_,epoch,_:=nfRecoveryTestDevice(t,0)
	bind:=conn.NewStdNetBind(nil)
	old,_:=bind.ParseEndpoint("127.0.0.1:1111")
	fresh,_:=bind.ParseEndpoint("127.0.0.1:2222")
	var ordinaryCalls,freshCalls int
	d.SetEndpointResolverFunc(func(NoisePublicKey)([]conn.Endpoint,error){
		ordinaryCalls++
		return []conn.Endpoint{old},nil
	})
	d.SetNieFiggerFreshEndpointResolverFunc(func(NoisePublicKey)([]conn.Endpoint,error){
		freshCalls++
		return []conn.Endpoint{fresh},nil
	})
	p.resolveEndpoints()
	if ordinaryCalls!=1||freshCalls!=0 { t.Fatal("fresh lookup without reopen") }
	if !p.nfHandshake.markReopened(epoch) { t.Fatal("missing candidate") }
	if got:=p.resolveEndpoints();len(got)!=1||got[0].DstToString()!=fresh.DstToString() { t.Fatal("fresh candidate lost") }
	p.resolveEndpoints()
	if ordinaryCalls!=2||freshCalls!=1 { t.Fatal("fresh lookup was not one-shot") }
	if !p.nfHandshake.markReopened(epoch) { t.Fatal("missing candidate") }
	d.SetNieFiggerFreshEndpointResolverFunc(func(NoisePublicKey)([]conn.Endpoint,error){return nil,errors.New("injected DNS failure")})
	if got:=p.resolveEndpoints();len(got)!=1||got[0].DstToString()!=old.DstToString() { t.Fatal("old candidates lost on lookup failure") }
	p.nfHandshake.markReopened(epoch)
	p.nfHandshake.reset()
	if p.nfHandshake.takeFreshResolve() { t.Fatal("reset did not cancel ticket") }
}

func TestNieFiggerRecoveryFreshResolveRefill(t *testing.T) {
	d,p,_,epoch,_:=nfRecoveryTestDevice(t,0)
	p.nfHandshake.markReopened(epoch)
	if !p.nfHandshake.refill(time.Now())||p.nfHandshake.takeFreshResolve() { t.Fatal("refill did not clear fresh ticket") }
	d.EnableNieFiggerHandshakeRecovery(false)
	var calls int
	d.SetEndpointResolverFunc(func(NoisePublicKey)([]conn.Endpoint,error){return nil,nil})
	d.SetNieFiggerFreshEndpointResolverFunc(func(NoisePublicKey)([]conn.Endpoint,error){calls++;return nil,nil})
	p.resolveEndpoints()
	if calls!=0 { t.Fatal("disabled recovery used fresh DNS") }
}

func nfPausedTestTimer(t *testing.T) (*Timer,pause.Manager,chan struct{},context.CancelFunc) {
	t.Helper()
	ctx,cancel:=context.WithCancel(pause.WithDefaultManager(context.Background()))
	manager:=service.FromContext[pause.Manager](ctx)
	d:=&Device{pauseManager:manager,nfTimerPauseContext:ctx}
	d.nfTimerPause.init()
	cb:=manager.RegisterCallback(func(int){d.nfTimerPause.notify()})
	t.Cleanup(func(){cancel();manager.UnregisterCallback(cb)})
	d.state.state.Store(uint32(deviceStateUp))
	p:=&Peer{device:d}
	p.isRunning.Store(true)
	fired:=make(chan struct{},8)
	timer:=p.NewTimer(func(*Peer,time.Duration){fired<-struct{}{}})
	t.Cleanup(timer.DelSync)
	manager.DevicePause()
	timer.Mod(time.Millisecond)
	deadline:=time.Now().Add(3*time.Second)
	for time.Now().Before(deadline) {
		timer.modifyingLock.RLock()
		waiting:=timer.pauseCancel!=nil
		timer.modifyingLock.RUnlock()
		if waiting { return timer,manager,fired,cancel }
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timer never entered pause")
	return nil,nil,nil,nil
}

func TestNieFiggerTimerPauseDelSync(t *testing.T) {
	timer,manager,fired,_:=nfPausedTestTimer(t)
	done:=make(chan struct{})
	go func(){timer.DelSync();close(done)}()
	select {
	case <-done:
	case <-time.After(3*time.Second): t.Fatal("DelSync blocked during pause")
	}
	manager.DeviceWake()
	if timer.IsPending() { t.Fatal("deleted timer pending") }
	select {case <-fired:t.Fatal("deleted callback fired");case <-time.After(20*time.Millisecond):}
}

func TestNieFiggerTimerPauseModAndWake(t *testing.T) {
	timer,manager,fired,_:=nfPausedTestTimer(t)
	manager.NetworkPause()
	timer.Mod(10*time.Millisecond)
	manager.DeviceWake()
	select {case <-fired:t.Fatal("device wake ignored network pause");case <-time.After(30*time.Millisecond):}
	manager.NetworkWake()
	select {case <-fired:case <-time.After(3*time.Second):t.Fatal("lost wake")}
	select {case <-fired:t.Fatal("duplicate callback");case <-time.After(20*time.Millisecond):}
}

func TestNieFiggerTimerPauseContext(t *testing.T) {
	timer,_,fired,cancel:=nfPausedTestTimer(t)
	cancel()
	done:=make(chan struct{})
	go func(){timer.DelSync();close(done)}()
	select {case <-done:case <-time.After(3*time.Second):t.Fatal("context did not release timer")}
	select {case <-fired:t.Fatal("canceled callback fired");default:}
}
