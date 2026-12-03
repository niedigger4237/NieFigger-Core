package xhttp

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestNFPatch0014fTransientHolds(t *testing.T) {
    m:=nfTestXmuxManager()
    m.connections=0
    m.concurrency=2
    ctx:=context.Background()
    a:=m.AcquireXmuxClient(ctx)
    a.leftUsage=-1
    a.UnreusableAt=time.Time{}
    a.LeftRequests.Store(100)
    a.addHold(1)
    a.addHold(1)
    if a.GetOpenUsage()!=1 {t.Fatal("holds consumed concurrency")}
    b:=m.AcquireXmuxClient(ctx)
    if b!=a {t.Fatal("second logical connection rejected")}
    c:=m.AcquireXmuxClient(ctx)
    if c==a {t.Fatal("concurrency limit ignored")}
    m.Close()
    a.AddOpenUsage(-1)
    b.AddOpenUsage(-1)
    if a.XmuxConn.IsClosed(){t.Fatal("transport closed with holds")}
    a.addHold(-1)
    a.addHold(-1)
    a.Close()
    if got:=a.XmuxConn.(*nfTestXmuxConn).closes.Load();got!=1{t.Fatalf("close count %d",got)}
    c.AddOpenUsage(-1)
}

func TestNFPatch0014fGenerationFence(t *testing.T) {
    for _, split:=range []bool{false,true}{
        m:=nfTestXmuxManager()
        ctx:=context.Background()
        c:=&Client{xmuxManager:m,getHTTPClient:func()(DialerClient,*XmuxClient){
            return nil,m.AcquireXmuxClient(ctx)
        }}
        if split{
            c.xmuxManager2=nfTestXmuxManager()
            c.getHTTPClient2=func()(DialerClient,*XmuxClient){
                return nil,c.xmuxManager2.AcquireXmuxClient(ctx)
            }
        }
        _,old,_,down,generation:=c.nfAcquirePair()
        if (old!=down)!=split{t.Fatal("direction ownership")}
        if _,lease,ok:=c.nfRotateUpload(ctx,generation);!ok||lease==nil{
            t.Fatal("live rotation rejected")
        }else{lease.AddOpenUsage(-1)}
        c.Close()
        if _,lease,ok:=c.nfRotateUpload(ctx,generation);ok||lease!=nil{t.Fatal("stale generation admitted")}
        _,fresh,_,freshDown,newGeneration:=c.nfAcquirePair()
        if newGeneration==generation||fresh==old||freshDown==down{t.Fatal("pool not renewed")}
        canceled,cancel:=context.WithCancel(ctx)
        cancel()
        if _,lease,ok:=c.nfRotateUpload(canceled,newGeneration);ok||lease!=nil{t.Fatal("canceled rotation admitted")}
        old.AddOpenUsage(-1)
        if down!=old{down.AddOpenUsage(-1)}
        if !old.XmuxConn.IsClosed()||!down.XmuxConn.IsClosed()||fresh.XmuxConn.IsClosed(){t.Fatal("mixed ownership")}
        c.Close()
        fresh.AddOpenUsage(-1)
        if freshDown!=fresh{freshDown.AddOpenUsage(-1)}
    }
}

func TestNFPatch0014fConcurrentPairReset(t *testing.T) {
	ctx := context.Background()
	main, down := nfTestXmuxManager(), nfTestXmuxManager()
	c := &Client{
		xmuxManager: main,
		xmuxManager2: down,
		getHTTPClient: func() (DialerClient, *XmuxClient) {
			return nil, main.AcquireXmuxClient(ctx)
		},
		getHTTPClient2: func() (DialerClient, *XmuxClient) {
			return nil, down.AcquireXmuxClient(ctx)
		},
	}
	type pair struct {
		up, down *XmuxClient
		generation uint64
	}
	for i := 0; i < 64; i++ {
		// Establish an old-generation pair, keep its reservations live,
		// then race a fresh acquisition against resetting both managers.
		_, up, _, dn, generation := c.nfAcquirePair()
		result := make(chan pair, 1)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, a, _, b, g := c.nfAcquirePair()
			result <- pair{a, b, g}
		}()
		go func() {
			defer wg.Done()
			_ = c.Close()
		}()
		wg.Wait()
		got := <-result
		if up.XmuxConn.IsClosed() || dn.XmuxConn.IsClosed() ||
			got.up.XmuxConn.IsClosed() || got.down.XmuxConn.IsClosed() {
			t.Fatal("reset disposed a reserved direction")
		}
		if got.generation != generation && (got.up == up || got.down == dn) {
			t.Fatal("new generation reused old direction")
		}
		if _, lease, ok := c.nfRotateUpload(ctx, generation); ok || lease != nil {
			t.Fatal("old generation admitted rotation")
		}
		up.AddOpenUsage(-1)
		dn.AddOpenUsage(-1)
		got.up.AddOpenUsage(-1)
		got.down.AddOpenUsage(-1)
		_ = c.Close()
		for _, lease := range []*XmuxClient{up, dn, got.up, got.down} {
			if lease.GetOpenUsage() != 0 || lease.XmuxConn.(*nfTestXmuxConn).closes.Load() != 1 {
				t.Fatal("reservation leaked or transport disposed more than once")
			}
		}
	}
}
