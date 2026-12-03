package device

import (
	"sync/atomic"
	"testing"
)

func TestNieFiggerRecoveryRootPriorityActualBind(t *testing.T) {
	d,p,b,epoch,_:=nfRecoveryTestDevice(t,0)
	var pending atomic.Bool
	pending.Store(true)
	d.nfHandshakeRecoveryContext=WithNieFiggerRootHandover(d.nfHandshakeRecoveryContext,pending.Load)
	if _,ok,attempted:=d.nfRecoverBind(p,epoch,0,false);ok||attempted||len(b.ports)!=0 {
		t.Fatal("new recovery ignored native handover")
	}
	if _,ok,attempted:=d.nfRecoverBind(p,epoch,0,true);!ok||!attempted||len(b.ports)!=1 {
		t.Fatal("committed repair was stranded")
	}
}
