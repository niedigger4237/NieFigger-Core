package device

import (
	"net"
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
