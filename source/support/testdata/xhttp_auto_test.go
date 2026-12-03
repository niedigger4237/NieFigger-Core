package xhttp

import (
    "context"
    "errors"
    "io"
    "net"
    "net/http"
    "net/http/httptrace"
    "strings"
    "time"
    "sync/atomic"
    "testing"

    "github.com/sagernet/sing-box/option"
)

func TestNieFiggerXHTTPAutoMode(t *testing.T) {
	for _, tc := range []struct {
		mode string
		reality, download bool
		want string
	}{
		{"auto", false, false, "packet-up"},
		{"auto", false, true, "packet-up"},
		{"auto", true, false, "stream-one"},
		{"auto", true, true, "stream-up"},
		{"packet-up", true, false, "packet-up"},
		{"stream-up", false, false, "stream-up"},
	} {
		if got := resolveClientMode(tc.mode, tc.reality, tc.download); got != tc.want {
			t.Fatalf("mode %s reality %v download %v: got %s want %s", tc.mode, tc.reality, tc.download, got, tc.want)
		}
	}
}

// Exercise the production pool manager, without a remote server or TLS.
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

func TestNieFiggerXHTTPHandoverReopensPools(t *testing.T) {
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

func TestNieFiggerXHTTPHandoverRetiresBusyPool(t *testing.T) {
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

type nfTestRoundTripper func(*http.Request) (*http.Response, error)
func (f nfTestRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func nfTestStreamDialer(f nfTestRoundTripper) *DefaultDialerClient {
    return &DefaultDialerClient{
        options: &option.V2RayXHTTPBaseOptions{},
        client: &http.Client{Transport: f},
        httpVersion: "2",
    }
}

func TestNieFiggerXHTTPHandoverDialCancellation(t *testing.T) {
    entered := make(chan struct{})
    finished := make(chan struct{})
    dialer := nfTestStreamDialer(func(r *http.Request) (*http.Response, error) {
        close(entered)
        defer close(finished)
        <-r.Context().Done()
        return nil, r.Context().Err()
    })
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    result := make(chan error, 1)
    go func() {
        _, _, _, err := dialer.OpenStream(ctx, "https://example.invalid/", "", nil, true)
        result <- err
    }()
    select { case <-entered: case <-time.After(2*time.Second): t.Fatal("request did not start") }
    cancel()
    select {
    case err := <-result:
        if !errors.Is(err, context.Canceled) { t.Fatalf("dial error: %v", err) }
    case <-time.After(2*time.Second): t.Fatal("canceled dial remained blocked")
    }
    select { case <-finished: case <-time.After(2*time.Second): t.Fatal("request did not cancel") }
}

func TestNieFiggerXHTTPHandoverAcquisitionLifetime(t *testing.T) {
    left, right := net.Pipe()
    defer left.Close()
    defer right.Close()
    requestCtx := make(chan context.Context, 1)
    dialer := nfTestStreamDialer(func(r *http.Request) (*http.Response, error) {
        trace := httptrace.ContextClientTrace(r.Context())
        trace.GotConn(httptrace.GotConnInfo{Conn: left})
        // Multiple callbacks must not block or mutate a returned result.
        trace.GotConn(httptrace.GotConnInfo{Conn: right})
        requestCtx <- r.Context()
        return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
    })
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    stream, _, _, err := dialer.OpenStream(ctx, "https://example.invalid/", "", nil, false)
    if err != nil { t.Fatal(err) }
    defer stream.Close()
    active := <-requestCtx
    cancel()
    if active.Err() != nil { t.Fatal("dial cancellation terminated acquired stream") }
    stream.Close()
    if active.Err() == nil { t.Fatal("stream close did not cancel request") }
}

func TestNieFiggerXHTTPHandoverEarlyFailure(t *testing.T) {
    failure := errors.New("test acquisition failure")
    dialer := nfTestStreamDialer(func(*http.Request) (*http.Response, error) {
        return nil, failure
    })
    stream, _, _, err := dialer.OpenStream(context.Background(), "https://example.invalid/", "", nil, true)
    if stream != nil || !errors.Is(err, failure) { t.Fatalf("early failure: %v", err) }
}

func TestNieFiggerXHTTPHandoverRetiredTransportImmutable(t *testing.T) {
    transport := &http.Transport{}
    dialer := &DefaultDialerClient{client: &http.Client{Transport: transport}}
    dialer.Close()
    if !dialer.IsClosed() || dialer.client.Transport != transport {
        t.Fatal("retired client changed its published transport")
    }
    _, _, _, err := dialer.OpenStream(context.Background(), "https://example.invalid/", "", nil, false)
    if !errors.Is(err, net.ErrClosed) { t.Fatalf("retired stream admission: %v", err) }
}

func nfTestUploadSocket(t *testing.T) (*H1Conn, net.Conn) {
    t.Helper()
    left,right := net.Pipe()
    t.Cleanup(func(){ left.Close(); right.Close() })
    return NewH1Conn(left),right
}

func nfTestUploadClosed(t *testing.T, peer net.Conn) {
    t.Helper()
    _ = peer.SetReadDeadline(time.Now().Add(time.Second))
    var b [1]byte
    if _,err := peer.Read(b[:]); !errors.Is(err,io.EOF) {
        t.Fatalf("socket not closed: %v",err)
    }
}

func TestNieFiggerXHTTPHandoverH1PoolClose(t *testing.T) {
    var pool nfH1UploadPool
    idle, idlePeer := nfTestUploadSocket(t)
    busy, busyPeer := nfTestUploadSocket(t)
    late, latePeer := nfTestUploadSocket(t)
    if !pool.adopt(idle) || !pool.adopt(busy) { t.Fatal("initial admission") }
    pool.release(idle)
    pool.close()
    pool.release(busy)
    pool.discard(busy)
    pool.close()
    nfTestUploadClosed(t,idlePeer)
    nfTestUploadClosed(t,busyPeer)
    if pool.adopt(late) { t.Fatal("late dial admitted") }
    nfTestUploadClosed(t,latePeer)
    if c,err := pool.take(); c != nil || !errors.Is(err,net.ErrClosed) { t.Fatal("retired pool reused") }
}

func TestNieFiggerXHTTPHandoverH1PoolReuseAndLimit(t *testing.T) {
    var pool nfH1UploadPool
    defer pool.close()
    for i:=0;i<nfH1MaxIdleUploads;i++ {
        c,_ := nfTestUploadSocket(t)
        if !pool.adopt(c) { t.Fatal("admission") }
        pool.release(c)
    }
    overflow,peer := nfTestUploadSocket(t)
    if !pool.adopt(overflow) { t.Fatal("active socket limited") }
    pool.release(overflow)
    nfTestUploadClosed(t,peer)
    c,err := pool.take()
    if c==nil || err!=nil { t.Fatal("no idle socket") }
    pool.release(c)
    again,err := pool.take()
    if again!=c || err!=nil { t.Fatal("socket not reused") }
    pool.discard(again)
    if len(pool.idle)!=nfH1MaxIdleUploads-1 || len(pool.active)!=0 { t.Fatal("ownership leak") }
}

func TestNieFiggerXHTTPHandoverH1PoolConcurrentClose(t *testing.T) {
    for i:=0;i<32;i++ {
        var pool nfH1UploadPool
        c,peer := nfTestUploadSocket(t)
        if !pool.adopt(c) { t.Fatal("admission") }
        done := make(chan struct{})
        go func(){ pool.release(c); close(done) }()
        pool.close()
        <-done
        nfTestUploadClosed(t,peer)
    }
}

func TestNieFiggerXHTTPHandoverPacketDelayCancellation(t *testing.T) {
    ctx,cancel := context.WithCancel(context.Background())
    defer cancel()
    if !nfWaitPacketUpload(ctx,0) { t.Fatal("live immediate upload rejected") }
    result := make(chan bool,1)
    go func(){ result <- nfWaitPacketUpload(ctx,time.Hour) }()
    cancel()
    select {
    case ok := <-result:
        if ok { t.Fatal("canceled upload admitted") }
    case <-time.After(time.Second): t.Fatal("upload delay ignored cancellation")
    }
    if nfWaitPacketUpload(ctx,0) { t.Fatal("canceled immediate upload admitted") }
}

func TestNieFiggerXHTTPHandoverPacketCancellationKeepsSharedClient(t *testing.T) {
    entered := make(chan struct{})
    dialer := nfTestStreamDialer(func(r *http.Request) (*http.Response,error) {
        close(entered)
        <-r.Context().Done()
        return nil,r.Context().Err()
    })
    ctx,cancel := context.WithCancel(context.Background())
    defer cancel()
    result := make(chan error,1)
    go func(){ result <- dialer.PostPacket(ctx,"https://example.invalid/","session","1",nil) }()
    select { case <-entered: case <-time.After(2*time.Second): t.Fatal("POST not started") }
    cancel()
    select {
    case err := <-result:
        if !errors.Is(err,context.Canceled) { t.Fatalf("POST error %v",err) }
    case <-time.After(2*time.Second): t.Fatal("POST ignored cancellation")
    }
    if dialer.IsClosed() { t.Fatal("one canceled POST retired shared client") }
}

func TestNieFiggerXHTTPHandoverH1PacketDialCancellation(t *testing.T) {
    entered := make(chan struct{})
    dialer := &DefaultDialerClient{
        options: &option.V2RayXHTTPBaseOptions{},
        httpVersion: "1.1",
        dialUploadConn: func(ctx context.Context)(net.Conn,error) {
            close(entered)
            <-ctx.Done()
            return nil,ctx.Err()
        },
    }
    ctx,cancel := context.WithCancel(context.Background())
    defer cancel()
    result := make(chan error,1)
    go func(){ result <- dialer.PostPacket(ctx,"http://example.invalid/","session","1",nil) }()
    select { case <-entered: case <-time.After(2*time.Second): t.Fatal("H1 dial not started") }
    cancel()
    select {
    case err := <-result:
        if !errors.Is(err,context.Canceled) { t.Fatalf("H1 dial error %v",err) }
    case <-time.After(2*time.Second): t.Fatal("H1 dial ignored cancellation")
    }
}

func TestNieFiggerXHTTPHandoverH1BorrowedSocketCancellation(t *testing.T) {
    for _, read := range []bool{false,true} {
        name := "write"
        if read { name = "read" }
        t.Run(name,func(t *testing.T) {
            var pool nfH1UploadPool
            defer pool.close()
            blocked,peer := nfTestUploadSocket(t)
            other,otherPeer := nfTestUploadSocket(t)
            if !pool.adopt(blocked) || !pool.adopt(other) { t.Fatal("admission") }
            ctx,cancel := context.WithCancel(context.Background())
            defer cancel()
            entered := make(chan struct{})
            result := make(chan error,1)
            go func() {
                result <- nfH1UseSocket(ctx,&pool,blocked,func()error{
                    close(entered)
                    if read { var b [1]byte; _,err := blocked.Read(b[:]); return err }
                    _,err := blocked.Write([]byte("blocked"))
                    return err
                })
            }()
            select {case <-entered: case <-time.After(time.Second):t.Fatal("operation not entered")}
            cancel()
            select {
            case err:=<-result:
                if !errors.Is(err,context.Canceled) {t.Fatalf("canceled operation: %v",err)}
            case <-time.After(2*time.Second):t.Fatal("blocked socket not interrupted")
            }
            nfTestUploadClosed(t,peer)
            pool.release(other)
            reused,err:=pool.take()
            if err!=nil || reused!=other {t.Fatal("neighbor lease lost")}
            // Verify the unrelated socket remains usable.
            done:=make(chan error,1)
            go func(){_,err:=otherPeer.Write([]byte("x"));done<-err}()
            _=other.SetReadDeadline(time.Now().Add(time.Second))
            var b [1]byte
            if _,err:=io.ReadFull(other,b[:]);err!=nil||b[0]!='x'{t.Fatalf("neighbor socket closed: %v",err)}
            if err:=<-done;err!=nil{t.Fatal(err)}
            pool.discard(other)
        })
    }
}

func TestNieFiggerXHTTPHandoverH1LateCancelCannotCloseReusedLease(t *testing.T) {
    for i:=0;i<32;i++ {
        var pool nfH1UploadPool
        conn,peer:=nfTestUploadSocket(t)
        if !pool.adopt(conn){t.Fatal("admission")}
        ctx,cancel:=context.WithCancel(context.Background())
        if err:=nfH1UseSocket(ctx,&pool,conn,func()error{return nil});err!=nil{t.Fatal(err)}
        next,err:=pool.take()
        if err!=nil||next!=conn{t.Fatal("successful lease not reused")}
        cancel()
        done:=make(chan error,1)
        go func(){_,err:=peer.Write([]byte("x"));done<-err}()
        _=next.SetReadDeadline(time.Now().Add(time.Second))
        var b [1]byte
        if _,err:=io.ReadFull(next,b[:]);err!=nil||b[0]!='x'{t.Fatalf("late cancel closed new lease: %v",err)}
        if err:=<-done;err!=nil{t.Fatal(err)}
        pool.close()
    }
}

func TestNieFiggerXHTTPHandoverAtomicPoolAcquisition(t *testing.T) {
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

func TestNieFiggerXHTTPHandoverPacketLeaseRotation(t *testing.T) {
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

func TestNieFiggerXHTTPHandoverTransientHolds(t *testing.T) {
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

func TestNieFiggerXHTTPHandoverGenerationFence(t *testing.T) {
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
