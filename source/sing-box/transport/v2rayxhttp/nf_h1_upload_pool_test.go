package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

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

func TestNFPatch0014bH1PoolClose(t *testing.T) {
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

func TestNFPatch0014bH1PoolReuseAndLimit(t *testing.T) {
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

func TestNFPatch0014bH1PoolConcurrentClose(t *testing.T) {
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


type nf014bWriteConn struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c *nf014bWriteConn) Write(b []byte) (int, error) {
	return c.write(b)
}

func TestNFPatch0014bH1NoPartialReplay(t *testing.T) {
	for _, tc := range []struct {
		name string
		n int
		err error
		retry bool
	}{
		{"stale", 0, io.ErrClosedPipe, true},
		{"partial", 1, io.ErrClosedPipe, false},
		{"short", 1, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, oldPeer := net.Pipe()
			defer old.Close()
			defer oldPeer.Close()
			fresh, freshPeer := net.Pipe()
			defer fresh.Close()
			defer freshPeer.Close()
			var dials, writes, wroteEvents int
			d := &DefaultDialerClient{
				options: &option.V2RayXHTTPBaseOptions{},
				httpVersion: "1.1",
				client: &http.Client{Transport: &http.Transport{}},
				dialUploadConn: func(context.Context) (net.Conn, error) {
					dials++
					return &nf014bWriteConn{Conn: fresh, write: func(b []byte) (int, error) {
						if wroteEvents != 0 { t.Fatal("WroteRequest fired before real socket write") }
						writes++
						return len(b), nil
					}}, nil
				},
			}
			defer d.Close()
			stale := NewH1Conn(&nf014bWriteConn{Conn: old, write: func([]byte) (int, error) {
				if wroteEvents != 0 { t.Fatal("serialization published WroteRequest") }
				return tc.n, tc.err
			}})
			if !d.uploadRawPool.adopt(stale) {
				t.Fatal("initial admission")
			}
			d.uploadRawPool.release(stale)
			if tc.retry {
				go func() {
					_, _ = freshPeer.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
				}()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				WroteRequest: func(info httptrace.WroteRequestInfo) {
					if info.Err != nil { t.Fatal(info.Err) }
					wroteEvents++
				},
			})
			err := d.PostPacket(ctx, "http://example.invalid/", "session", "1", nil)
			wantEvents := 0
			if tc.retry { wantEvents = 1 }
			if wroteEvents != wantEvents { t.Fatalf("WroteRequest count %d, want %d", wroteEvents, wantEvents) }
			nfTestUploadClosed(t, oldPeer)
			if tc.retry {
				if err != nil || dials != 1 || writes != 1 {
					t.Fatalf("stale retry: %v dials=%d writes=%d", err, dials, writes)
				}
				d.Close()
				nfTestUploadClosed(t, freshPeer)
			} else {
				want := tc.err
				if want == nil {
					want = io.ErrShortWrite
				}
				if !errors.Is(err, want) || dials != 0 || writes != 0 {
					t.Fatalf("partial request replayed or wrong error: %v dials=%d writes=%d", err, dials, writes)
				}
			}
		})
	}
}
