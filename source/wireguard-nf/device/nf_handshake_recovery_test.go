package device

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

type nfRecoveryTestBind struct {
	conn.Bind
	ports []uint16
	failOpen bool
	failMark bool
	closes int
}

func (b *nfRecoveryTestBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.ports = append(b.ports, port)
	if b.failOpen { return nil, 0, errors.New("injected open failure") }
	if port == 0 { port = 54321 }
	return nil, port, nil
}
func (b *nfRecoveryTestBind) Close() error { b.closes++; return nil }
func (b *nfRecoveryTestBind) BatchSize() int { return 1 }
func (b *nfRecoveryTestBind) SetMark(uint32) error {
	if b.failMark { return errors.New("injected mark failure") }
	return nil
}

func nfRecoveryTestDevice(t *testing.T, port uint16) (*Device, *Peer, *nfRecoveryTestBind, uint64, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	b := &nfRecoveryTestBind{}
	d := &Device{log: NewLogger(LogLevelSilent, ""), nfHandshakeRecoveryContext: ctx}
	d.net.bind = b
	d.net.nfConfiguredPort = port
	d.net.port = 12345
	d.queue.decryption = &inboundQueue{}
	d.queue.handshake = &handshakeQueue{}
	d.state.state.Store(uint32(deviceStateUp))
	d.EnableNieFiggerHandshakeRecovery(true)
	p := &Peer{device:d}
	d.peers.keyMap = map[NoisePublicKey]*Peer{{}:p}
	p.isRunning.Store(true)
	start:=time.Now().Add(-30*time.Second)
	p.nfHandshake.observe(start,false)
	var epoch uint64
	for i:=1;i<=6;i++ { _,_,epoch=p.nfHandshake.observeCandidate(start.Add(time.Duration(i)*5*time.Second),true) }
	if epoch==0 { t.Fatal("no candidate") }
	return d,p,b,epoch,cancel
}

func TestNieFiggerRecoveryBindConfiguredPort(t *testing.T) {
	for _, port := range []uint16{0, 51820} {
		d,p,b,epoch,_:=nfRecoveryTestDevice(t,port)
		next,ok,attempted:=d.nfRecoverBind(p,epoch,0,false)
		if !ok || !attempted || next!=1 || len(b.ports)!=1 || b.ports[0]!=port { t.Fatalf("reopen: %d %t %t %v",next,ok,attempted,b.ports) }
		if !p.nfHandshake.reset() || p.nfHandshake.reset() { t.Fatal("confirmation not consumed exactly once") }
		if _,ok,attempted:=d.nfRecoverBind(p,epoch,next,false); ok||attempted { t.Fatal("stale epoch accepted") }
	}
}

func TestNieFiggerRecoveryFailedBindRepair(t *testing.T) {
	for _, mark := range []bool{false,true} {
		d,p,b,epoch,_:=nfRecoveryTestDevice(t,51820)
		b.failOpen=!mark
		b.failMark=mark
		if mark { d.net.fwmark=1 }
		next,ok,attempted:=d.nfRecoverBind(p,epoch,0,false)
		if ok||!attempted||next!=1||d.net.port!=51820||b.closes!=2 { t.Fatalf("failed reopen: %d %t %t port=%d closes=%d",next,ok,attempted,d.net.port,b.closes) }
		if p.nfHandshake.reset() { t.Fatal("failed reopen confirmed") }
		b.failOpen=false
		b.failMark=false
		next,ok,attempted=d.nfRecoverBind(p,epoch,next,true)
		if !ok||!attempted||next!=2||len(b.ports)!=2||b.ports[1]!=51820 { t.Fatal("repair failed") }
		if p.nfHandshake.reset() { t.Fatal("old epoch falsely confirmed after repair") }
	}
}

func TestNieFiggerRecoveryBindFence(t *testing.T) {
	for _, reason := range []string{"generation","disabled","closed","canceled","reset","cooldown"} {
		t.Run(reason,func(t *testing.T){
			d,p,b,epoch,cancel:=nfRecoveryTestDevice(t,0)
			switch reason {
			case "generation": d.net.nfBindGeneration.Add(1)
			case "disabled": d.EnableNieFiggerHandshakeRecovery(false)
			case "closed": d.state.state.Store(uint32(deviceStateClosed))
			case "canceled": cancel()
			case "reset": p.nfHandshake.reset()
			case "cooldown": d.net.nfLastRecovery=time.Now()
			}
			if _,ok,attempted:=d.nfRecoverBind(p,epoch,0,false); ok||attempted||len(b.ports)!=0 { t.Fatal("invalid work mutated bind") }
		})
	}
	d,p,b,epoch,_:=nfRecoveryTestDevice(t,0)
	if err:=d.BindUpdate();err!=nil { t.Fatal(err) }
	if _,ok,attempted:=d.nfRecoverBind(p,epoch,0,true);ok||attempted||len(b.ports)!=1 { t.Fatal("repair replaced ordinary bind") }
	if err:=d.BindClose();err!=nil { t.Fatal(err) }
	if d.net.nfBindGeneration.Load()!=2 { t.Fatal("close did not invalidate generation") }
}

func TestNieFiggerRecoveryNativeTimerPolicy(t *testing.T) {
	if _,ok:=nfRecoveryHandshakeDelay(0,true);ok { t.Fatal("pending native timer replaced") }
	if delay,ok:=nfRecoveryHandshakeDelay(-time.Second,false);!ok||delay!=time.Millisecond { t.Fatal("expired rate limit") }
	if delay,ok:=nfRecoveryHandshakeDelay(time.Second,false);!ok||delay!=time.Second+time.Millisecond { t.Fatal("rate limit not respected") }
}

func TestNieFiggerRecoverySharedAdmission(t *testing.T) {
	d,p,b,epoch,_:=nfRecoveryTestDevice(t,0)
	d.net.rebindPending.Store(true)
	d.nfScheduleHandshakeRecovery(p,epoch)
	if !d.net.rebindPending.Load()||len(b.ports)!=0 { t.Fatal("native pending admission not respected") }
}

// A worker queued by an old socket must not reopen the replacement bind.
// The generation check is exercised at execution time, not only admission.
func TestNieFiggerRecoverySocketErrorGeneration(t *testing.T) {
	d, _, b, _, _ := nfRecoveryTestDevice(t, 0)
	old := d.net.nfBindGeneration.Load()
	if err := d.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	current := d.net.nfBindGeneration.Load()
	closes := b.closes
	d.scheduleBindUpdate(old)
	if d.net.rebindPending.Load() {
		t.Fatal("stale receiver consumed recovery admission")
	}
	if err := d.nfSocketErrorBindUpdate(old); err != nil {
		t.Fatal(err)
	}
	if len(b.ports) != 1 || b.closes != closes || d.net.nfBindGeneration.Load() != current {
		t.Fatal("stale worker changed replacement bind")
	}
	if err := d.nfSocketErrorBindUpdate(current); err != nil {
		t.Fatal(err)
	}
	if len(b.ports) != 2 || d.net.nfBindGeneration.Load() != current+1 {
		t.Fatal("current socket error did not reopen bind")
	}
	for _, state := range []deviceState{deviceStateDown, deviceStateClosed} {
		d.state.state.Store(uint32(state))
		generation := d.net.nfBindGeneration.Load()
		closes = b.closes
		if err := d.nfSocketErrorBindUpdate(generation); err != nil {
			t.Fatal(err)
		}
		if b.closes != closes || d.net.nfBindGeneration.Load() != generation {
			t.Fatal("inactive device bind was mutated")
		}
	}
}

func TestNieFiggerRecoveryBindPeerOwnership(t *testing.T) {
	for _, reason := range []string{"removed", "replaced", "multiple", "lazy"} {
		t.Run(reason, func(t *testing.T) {
			d,p,b,epoch,_ := nfRecoveryTestDevice(t,0)
			switch reason {
			case "removed":
				delete(d.peers.keyMap,p.handshake.remoteStatic)
			case "replaced":
				d.peers.keyMap[p.handshake.remoteStatic] = &Peer{device:d}
			case "multiple":
				d.peers.keyMap[NoisePublicKey{1}] = &Peer{device:d}
			case "lazy":
				p.deleteOnIdle = true
			}
			for _, retry := range []bool{false,true} {
				if _,ok,attempted := d.nfRecoverBind(p,epoch,0,retry); ok || attempted || len(b.ports)!=0 {
					t.Fatal("ineligible peer mutated bind")
				}
			}
		})
	}
}

func TestNieFiggerRecoveryNativeBindRollback(t *testing.T) {
	for _, mode := range []string{"open", "mark"} {
		t.Run(mode,func(t *testing.T) {
			d,_,b,_,_:=nfRecoveryTestDevice(t,51820)
			d.net.port=51820
			b.failOpen=mode=="open"
			b.failMark=mode=="mark"
			if b.failMark { d.net.fwmark=1 }
			if err:=d.nfSocketErrorBindUpdate(0);err==nil { t.Fatal("expected bind failure") }
			if b.closes!=2 || d.net.port!=51820 || d.net.nfBindGeneration.Load()!=1 {
				t.Fatalf("native rollback: closes=%d port=%d generation=%d",b.closes,d.net.port,d.net.nfBindGeneration.Load())
			}
			b.failOpen,b.failMark=false,false
			if err:=d.BindUpdate();err!=nil { t.Fatal(err) }
			if len(b.ports)!=2 || b.ports[1]!=51820 { t.Fatal("explicit listen port lost on retry") }
		})
	}
}

// A current native error must survive another worker; stale generations
// cannot replace it, and its slot must not displace a verified wake event.
func TestNieFiggerRecoverySocketErrorWhileBusy(t *testing.T) {
	for _, mode := range []string{"current", "replaced", "down", "shutdown"} {
		t.Run(mode,func(t *testing.T) {
			d,_,b,_,_:=nfRecoveryTestDevice(t,0)
			entered,release:=make(chan struct{}),make(chan struct{})
			defer func(){select {case <-release:default:close(release)}}()
			if !d.nfStartRebindWorker(func(){close(entered);<-release}) {t.Fatal("worker rejected")}
			<-entered
			d.net.nfBindGeneration.Store(7)
			wakeCount:=0
			d.nfStartRebindWorkerOrDefer(func(){wakeCount++},true)
			d.scheduleBindUpdate(7)
			d.scheduleBindUpdate(7)
			d.scheduleBindUpdate(6)
			d.nfRebindWorkerMu.Lock()
			both:=d.nfRebindFollowup!=nil && d.nfRebindSocketFollowup!=nil
			d.nfRebindWorkerMu.Unlock()
			if !both {t.Fatal("independent event lost")}
			switch mode {
			case "replaced": d.net.nfBindGeneration.Store(8)
			case "down": d.state.state.Store(uint32(deviceStateDown))
			case "shutdown":
				d.nfRebindWorkerMu.Lock()
				d.nfRebindWorkerClosing.Store(true)
				d.nfRebindFollowup=nil
				d.nfRebindSocketFollowup=nil
				d.nfRebindWorkerMu.Unlock()
			}
			close(release)
			d.nfRebindWorkers.Wait()
			if mode=="current" {
				if len(b.ports)!=1 || d.net.nfBindGeneration.Load()!=8 {t.Fatal("current error did not reopen exactly once")}
			} else if len(b.ports)!=0 {t.Fatal("stale socket error reopened bind")}
			if (mode=="shutdown" && wakeCount!=0) || (mode!="shutdown" && wakeCount!=1) {t.Fatal("verified event lost or duplicated")}
			if d.net.rebindPending.Load() || d.nfRebindFollowup!=nil || d.nfRebindSocketFollowup!=nil {t.Fatal("pending work retained")}
		})
	}
}

func TestNieFiggerRecoverySocketFollowupBound(t *testing.T) {
	d,_,_,_,_:=nfRecoveryTestDevice(t,0)
	generation:=d.net.nfBindGeneration.Load()
	attempts:=0
	var report func()
	report=func(){
		attempts++
		d.nfStartRebindWorkerWithSocket(report,false,&generation)
	}
	if !d.nfStartRebindWorkerWithSocket(report,false,&generation) {t.Fatal("worker rejected")}
	d.nfRebindWorkers.Wait()
	if attempts!=2 || d.net.rebindPending.Load() || d.nfRebindSocketFollowup!=nil {t.Fatal("native follow-up was not bounded")}
}
