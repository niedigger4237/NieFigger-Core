package xhttp

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/option"
)

type nfTestXmuxConn struct {
    closes atomic.Int32
}

func (c *nfTestXmuxConn) Close() { c.closes.Add(1) }
func (c *nfTestXmuxConn) IsClosed() bool { return c.closes.Load() != 0 }

func nfTestXmuxManager() *XmuxManager {
    return NewXmuxManager(option.V2RayXHTTPXmuxOptions{}, func() XmuxConn {
        return &nfTestXmuxConn{}
    })
}

func TestNFPatch0014eReopensPools(t *testing.T) {
    for _, split := range []bool{false, true} {
        name := "shared"
        if split { name = "split" }
        t.Run(name, func(t *testing.T) {
            ctx := context.Background()
            main := nfTestXmuxManager()
            client := &Client{xmuxManager: main}
            managers := []*XmuxManager{main}
            if split {
                client.xmuxManager2 = nfTestXmuxManager()
                managers = append(managers, client.xmuxManager2)
            }
            // Simulate repeated interface updates, with a fresh acquisition
            // after every reset. No terminal state may poison a new pool.
            for cycle := 0; cycle < 3; cycle++ {
                old := make([]*XmuxClient, len(managers))
                for i, m := range managers {
                    old[i] = m.GetXmuxClient(ctx)
                }
                if err := client.Close(); err != nil { t.Fatal(err) }
                for i, m := range managers {
                    if !old[i].XmuxConn.IsClosed() {
                        t.Fatalf("cycle %d pool %d: idle connection retained", cycle, i)
                    }
                    fresh := m.GetXmuxClient(ctx)
                    if fresh == old[i] || fresh.XmuxConn == old[i].XmuxConn || fresh.XmuxConn.IsClosed() {
                        t.Fatalf("cycle %d pool %d: stale client reused", cycle, i)
                    }
                }
            }
            if err := client.Close(); err != nil { t.Fatal(err) }
        })
    }
}

func TestNFPatch0014eRetiresBusyPool(t *testing.T) {
    ctx := context.Background()
    manager := nfTestXmuxManager()
    old := manager.GetXmuxClient(ctx)
    old.AddOpenUsage(1)
    old.AddOpenUsage(1)
    manager.Close()
    if old.XmuxConn.IsClosed() { t.Fatal("active transport closed before release") }
    fresh := manager.GetXmuxClient(ctx)
    if fresh == old || fresh.XmuxConn == old.XmuxConn || fresh.XmuxConn.IsClosed() {
        t.Fatal("retired active transport was reused")
    }
    old.AddOpenUsage(-1)
    if old.XmuxConn.IsClosed() { t.Fatal("closed with a remaining user") }
    old.AddOpenUsage(-1)
    if got := old.XmuxConn.(*nfTestXmuxConn).closes.Load(); got != 1 {
        t.Fatalf("retired transport close count %d, want 1", got)
    }
    if fresh.XmuxConn.IsClosed() { t.Fatal("old release closed new transport") }
    manager.Close()
    if !fresh.XmuxConn.IsClosed() { t.Fatal("fresh transport not closed") }
}

func TestNFPatch0014eAtomicPoolAcquisition(t *testing.T) {
    for i:=0;i<64;i++ {
        manager:=nfTestXmuxManager()
        acquired:=make(chan *XmuxClient,1)
        go func(){acquired<-manager.AcquireXmuxClient(context.Background())}()
        manager.Close()
        client:=<-acquired
        if client.GetOpenUsage()!=1 || client.XmuxConn.IsClosed(){
            t.Fatal("reset closed a reserved client")
        }
        manager.Close()
        if client.XmuxConn.IsClosed(){t.Fatal("reserved client closed on reset")}
        client.AddOpenUsage(-1)
        if got:=client.XmuxConn.(*nfTestXmuxConn).closes.Load();got!=1{
            t.Fatalf("close count %d",got)
        }
    }
}

func TestNFPatch0014ePacketLeaseRotation(t *testing.T) {
    manager:=nfTestXmuxManager()
    ctx:=context.Background()
    old:=manager.AcquireXmuxClient(ctx)
    // Logical stream, worker and in-flight request each own one usage.
    old.AddOpenUsage(1)
    old.AddOpenUsage(1)
    manager.Close()
    fresh:=manager.AcquireXmuxClient(ctx)
    if fresh==old || fresh.XmuxConn.IsClosed(){t.Fatal("retired pool selected")}
    old.AddOpenUsage(-1) // worker rotates
    old.AddOpenUsage(-1) // logical stream closes
    if old.GetOpenUsage()!=1 || old.XmuxConn.IsClosed(){
        t.Fatal("in-flight request lost ownership")
    }
    old.AddOpenUsage(-1) // request finishes
    if !old.XmuxConn.IsClosed() || fresh.XmuxConn.IsClosed(){
        t.Fatal("old/new lease lifetime mixed")
    }
    manager.Close()
    fresh.AddOpenUsage(-1)
    if !fresh.XmuxConn.IsClosed(){t.Fatal("rotated worker lease leaked")}
}


func TestNFPatch0014eConcurrentReservations(t *testing.T) {
	m := nfTestXmuxManager()
	m.connections = 0
	m.concurrency = 1
	const count = 32
	leases := make(chan *XmuxClient, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			leases <- m.AcquireXmuxClient(context.Background())
		}()
	}
	wg.Wait()
	close(leases)
	m.Close()
	seen := make(map[*XmuxClient]bool)
	for lease := range leases {
		if seen[lease] || lease.GetOpenUsage() != 1 || lease.XmuxConn.IsClosed() {
			t.Fatal("concurrent acquisition exceeded limit or retired reserved client")
		}
		seen[lease] = true
		lease.AddOpenUsage(-1)
		if lease.XmuxConn.(*nfTestXmuxConn).closes.Load() != 1 {
			t.Fatal("reservation not released exactly once")
		}
	}
}
