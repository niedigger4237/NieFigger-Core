package route

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/nfdnsscope"
	"github.com/sagernet/sing/common/winpowrprof"
)

func TestNFWindowsDNSContextPowerAndHandover(t *testing.T) {
	a, b := strings.Repeat("a",64), strings.Repeat("b",64)
	var sample atomic.Value
	sample.Store(a)
	var notify func()
	var cleanup atomic.Int32
	o, err := nfStartWindowsDNSObserver(func()(string,error){
		return sample.Load().(string),nil
	},func(cb func())(func()error,error){
		notify=cb
		return func()error{cleanup.Add(1);return nil},nil
	},40*time.Millisecond,10*time.Millisecond,200*time.Millisecond)
	if err!=nil{t.Fatal(err)}
	defer o.Close()
	c:=new(WindowsDNSContext)
	defer c.close()
	rules:=nfdnsscope.NewRuleScope(strings.Repeat("c",64),nil)
	snapshot:=func()(uint64,string){return nfdnsscope.WindowsContext(rules,c.Snapshot)}
	unknown:=func(){
		t.Helper()
		if g,f:=snapshot();g!=0||f!=""{t.Fatal("unavailable context admitted")}
	}
	await:=func(physical string)uint64{
		t.Helper()
		want:=nfdnsscope.WindowsCombinedScope(rules.Scope(),physical)
		deadline:=time.Now().Add(3*time.Second)
		for {
			g,f:=snapshot()
			if g!=0&&f==want{return g}
			if time.Now().After(deadline){t.Fatalf("scope did not stabilize: %d %q",g,f)}
			time.Sleep(5*time.Millisecond)
		}
	}
	unknown()
	if !c.attach(o){t.Fatal("observer attach failed")}
	first:=await(a)
	c.powerEvent(winpowrprof.EVENT_SUSPEND)
	unknown()
	// Even if the observer samples a valid network while suspended,
	// the externally visible context must remain unavailable.
	sample.Store(b)
	notify()
	nfAwaitWindowsDNSObserver(t,o,b)
	unknown()
	c.powerEvent(winpowrprof.EVENT_RESUME_AUTOMATIC)
	second:=await(b)
	if second<=first{t.Fatal("resume reused previous generation")}
	sample.Store("")
	notify()
	nfAwaitWindowsDNSObserver(t,o,"")
	unknown()
	sample.Store(a)
	notify()
	third:=await(a)
	if third<=second{t.Fatal("A-B-A reused old generation")}
	c.powerEvent(winpowrprof.EVENT_SUSPEND)
	unknown()
	c.powerEvent(winpowrprof.EVENT_RESUME)
	fourth:=await(a)
	if fourth<=third{t.Fatal("same-network resume reused generation")}
	if err:=c.close();err!=nil{t.Fatal(err)}
	unknown()
	c.powerEvent(winpowrprof.EVENT_RESUME_AUTOMATIC)
	notify()
	unknown()
	if c.attach(o){t.Fatal("closed context accepted observer")}
	if err:=c.close();err!=nil||cleanup.Load()!=1{t.Fatal("cleanup not idempotent")}
	t.Log("PASS controlled A-B-unknown-A handover, suspend/resume generation fence and terminal close")
}

func TestNFWindowsDNSContextResumeRejectsInFlightSample(t *testing.T) {
	a:=strings.Repeat("a",64)
	entered,release:=make(chan struct{}),make(chan struct{})
	var calls atomic.Int32
	o:=&nfWindowsDNSObserver{
		generation:7,fingerprint:a,observedAt:time.Now(),maxAge:time.Hour,
		settle:time.Millisecond,wake:make(chan struct{},1),stop:make(chan struct{}),
		sample:func()(string,error){
			if calls.Add(1)==2{close(entered);<-release}
			return a,nil
		},
	}
	c:=new(WindowsDNSContext)
	if !c.attach(o){t.Fatal("attach failed")}
	done:=make(chan struct{})
	go func(){defer close(done);o.refresh()}()
	select{
	case <-entered:
	case <-time.After(time.Second):
		close(release);<-done;t.Fatal("sample did not enter")
	}
	c.powerEvent(winpowrprof.EVENT_SUSPEND)
	if g,f:=c.Snapshot();g!=0||f!=""{t.Error("suspend exposed old scope")}
	c.powerEvent(winpowrprof.EVENT_RESUME_AUTOMATIC)
	close(release)
	<-done
	if g,f:=c.Snapshot();g!=9||f!=""{t.Fatalf("pre-resume sample survived: %d %q",g,f)}
	o.refresh()
	if g,f:=c.Snapshot();g!=9||f!=a{t.Fatal("fresh post-resume sample not admitted")}
	t.Log("PASS in-flight pre-suspend sample cannot republish after resume")
}
