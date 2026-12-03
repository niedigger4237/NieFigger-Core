package device

import (
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Real devices with native loopback UDP and actual Noise sessions. Synthetic
// detector evidence avoids a five-minute wait; the restart executor is real.
func TestNieFiggerRecoveryLiveRestart(t *testing.T) {
	for _,cfg:=range []struct{name,obfuscation string}{{"WG",""},{"AWG","s1=16\ns2=16\ns3=16\ns4=16\n"}} {
		t.Run(cfg.name,func(t *testing.T){
			a:=newTestEndpoint(t)
			defer a.Close()
			b:=newTestEndpoint(t)
			defer b.Close()
			aIP,bIP:=net.ParseIP("10.68.0.1"),net.ParseIP("10.68.0.2")
			connectPair(t,a,b,aIP,bIP,cfg.obfuscation)
			d:=a.device
			p:=d.LookupPeer(b.pub)
			if p==nil {t.Fatal("missing peer")}
			d.EnableNieFiggerHandshakeDetection(true)
			d.EnableNieFiggerHandshakeRecovery(true)
			d.EnableNieFiggerHandshakeRestart(true)
			pkt:=buildIPv4Packet(aIP,bIP,[]byte("before restart"))
			a.tun.Inject(pkt)
			if got,ok:=b.tun.WaitReceived(8*time.Second);!ok||string(got)!=string(pkt) {t.Fatal("initial traffic")}
			_,beforeTX:=d.NFChainPeerBytes()
			if beforeTX==0 {t.Fatal("no TX counter")}
			// Allow a synthetic aged failure with fresh last observation.
			p.nfHandshake.reset()
			start:=time.Now().Add(-310*time.Second)
			p.nfHandshake.observe(start,false)
			var epoch uint64
			for i:=1;i<=62;i++ {
				_,_,candidate:=p.nfHandshake.observeCandidate(start.Add(time.Duration(i)*5*time.Second),true)
				if candidate!=0 {epoch=candidate}
			}
			if epoch==0 {t.Fatal("missing escalation candidate")}
			d.net.Lock()
			for i:=0;i<3;i++ {p.nfEscalation.recordRebind(epoch)}
			generation:=d.net.nfBindGeneration.Load()
			d.net.Unlock()
			oldHandshake:=p.lastHandshakeNano.Load()
			if !d.nfTryRecoveryRestart(p,epoch,generation) {t.Fatal("restart not admitted")}
			deadline:=time.Now().Add(8*time.Second)
			for p.lastHandshakeNano.Load()<=oldHandshake || p.nfHandshake.restartAwaiting.Load() {
				if time.Now().After(deadline) {t.Fatal("restart not authenticated")}
				time.Sleep(10*time.Millisecond)
			}
			pkt=buildIPv4Packet(aIP,bIP,[]byte("after restart"))
			a.tun.Inject(pkt)
			if got,ok:=b.tun.WaitReceived(8*time.Second);!ok||string(got)!=string(pkt) {t.Fatal("traffic after restart")}
			if _,tx:=d.NFChainPeerBytes();tx<=beforeTX {t.Fatal("counter reset")}
			if err:=d.Down();err!=nil {t.Fatal(err)}
			d.NotifyNieFiggerUnderlayRestored()
			if d.isUp()||d.nfDownRepair.Load()!=nil {t.Fatal("explicit Down resurrected")}
		})
	}
}

func TestNieFiggerRecoveryDeviceCloseCancelsContext(t *testing.T) {
	a:=newTestEndpoint(t)
	ctx:=a.device.nfHandshakeRecoveryContext
	if ctx.Err()!=nil {t.Fatal("premature cancel")}
	a.Close()
	if ctx.Err()==nil {t.Fatal("device close left recovery context live")}
}

// Pause a real IPC transaction before its first input line, while it owns
// ipcMutex. The recovery worker must wait until peer replacement completes.
type nfRecoveryGatedIPCReader struct {
	io.Reader
	started chan struct{}
}

func (r *nfRecoveryGatedIPCReader) Read(p []byte) (int,error) {
	if r.started != nil {
		close(r.started)
		r.started = nil
	}
	return r.Reader.Read(p)
}

func TestNieFiggerRecoveryConcurrentIPCPeerReplacement(t *testing.T) {
	a := newTestEndpoint(t)
	defer a.Close()
	_,pub := genKeypair(t)
	d := a.device
	config := "public_key="+hex.EncodeToString(pub[:])+"\n"
	if err:=d.IpcSet(config); err!=nil { t.Fatal(err) }
	old := d.LookupPeer(pub)
	if old==nil { t.Fatal("missing original peer") }
	d.EnableNieFiggerHandshakeRecovery(true)
	start := time.Now().Add(-30*time.Second)
	old.nfHandshake.observe(start,false)
	var epoch uint64
	for i:=1;i<=6;i++ { _,_,epoch=old.nfHandshake.observeCandidate(start.Add(time.Duration(i)*5*time.Second),true) }
	if epoch==0 { t.Fatal("missing candidate") }
	generation:=d.net.nfBindGeneration.Load()
	pr,pw:=io.Pipe()
	defer pr.Close()
	defer pw.Close()
	started:=make(chan struct{})
	ipcDone:=make(chan error,1)
	go func(){ ipcDone <- d.IpcSetOperation(&nfRecoveryGatedIPCReader{Reader:pr,started:started}) }()
	select {
	case <-started:
	case <-time.After(3*time.Second): t.Fatal("IPC did not start")
	}
	recoveryDone:=make(chan bool,1)
	go func(){ _,ok,attempted:=d.nfRecoverBind(old,epoch,generation,false); recoveryDone <- ok||attempted }()
	// The worker takes state before waiting for IPC; observe that boundary.
	deadline:=time.Now().Add(3*time.Second)
	for d.state.TryLock() {
		d.state.Unlock()
		if time.Now().After(deadline) { t.Fatal("recovery did not reach lifecycle lock") }
		time.Sleep(time.Millisecond)
	}
	select {
	case <-recoveryDone: t.Fatal("recovery crossed active IPC transaction")
	default:
	}
	if _,err:=io.Copy(pw,strings.NewReader("replace_peers=true\n"+config+"\n"));err!=nil { t.Fatal(err) }
	pw.Close()
	select {
	case err:=<-ipcDone: if err!=nil { t.Fatal(err) }
	case <-time.After(3*time.Second): t.Fatal("IPC replacement deadlocked")
	}
	select {
	case attempted:=<-recoveryDone: if attempted { t.Fatal("retired peer reopened bind") }
	case <-time.After(3*time.Second): t.Fatal("recovery deadlocked after IPC")
	}
	replacement:=d.LookupPeer(pub)
	if replacement==nil || replacement==old || old.isRunning.Load() || !replacement.isRunning.Load() || !d.isUp() {
		t.Fatal("invalid peer lifetime after replacement")
	}
	if d.net.nfBindGeneration.Load()!=generation { t.Fatal("retired recovery changed bind generation") }
}

// Hold a recovery worker after cancellation to prove Close joins it,
// and reject late admission even after the shared pending flag is cleared.
func TestNieFiggerRecoveryCloseJoinsWorkers(t *testing.T) {
	a := newTestEndpoint(t)
	d := a.device
	entered := make(chan struct{})
	canceled := make(chan struct{})
	release := make(chan struct{})
	defer a.Close()
	defer func() {
		select { case <-release: default: close(release) }
	}()
	if !d.nfStartRebindWorker(func() {
		close(entered)
		<-d.nfHandshakeRecoveryContext.Done()
		close(canceled)
		<-release
	}) { t.Fatal("initial worker rejected") }
	<-entered
	if d.nfStartRebindWorker(func(){}) { t.Fatal("duplicate worker admitted") }
	closed := make(chan struct{})
	go func(){ d.Close(); close(closed) }()
	select {
	case <-canceled:
	case <-time.After(3*time.Second): t.Fatal("worker not canceled")
	}
	select {
	case <-closed: t.Fatal("Close returned before worker exit")
	default:
	}
	if d.nfStartRebindWorker(func(){}) { t.Fatal("worker admitted during shutdown") }
	close(release)
	select {
	case <-closed:
	case <-time.After(3*time.Second): t.Fatal("Close did not join worker")
	}
	if d.net.rebindPending.Load() || d.nfStartRebindWorker(func(){}) {
		t.Fatal("worker retained or admitted after shutdown")
	}
	// fakeTUN deliberately leaves its Events channel open. The reader must
	// nevertheless terminate when the device is closed.
	select {
	case <-d.nfTUNEventsDone:
	default: t.Fatal("TUN event reader survived Close")
	}
}
