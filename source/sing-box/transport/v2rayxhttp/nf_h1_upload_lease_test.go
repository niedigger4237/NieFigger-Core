package xhttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestNFPatch0014dH1BorrowedSocketCancellation(t *testing.T) {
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

func TestNFPatch0014dH1LateCancelCannotCloseReusedLease(t *testing.T) {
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


func TestNFPatch0014dH1ResponseOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		wantError, wantClosed bool
	}{
		{"reuse", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", false, false},
		{"interim", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false, false},
		{"reject", "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n", true, true},
		{"close", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket, peer := nfTestUploadSocket(t)
			d := &DefaultDialerClient{options: &option.V2RayXHTTPBaseOptions{}, httpVersion: "1.1", client: &http.Client{Transport: &http.Transport{}}}
			defer d.Close()
			if !d.uploadRawPool.adopt(socket) { t.Fatal("admission") }
			d.uploadRawPool.release(socket)
			written := make(chan struct{})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { close(written) }})
			peerDone := make(chan error, 1)
			go func() {
				_ = peer.SetDeadline(time.Now().Add(2*time.Second))
				req, err := http.ReadRequest(bufio.NewReader(peer))
				if err != nil { peerDone <- err; return }
				_, err = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				if err != nil { peerDone <- err; return }
				select {
				case <-written:
				case <-ctx.Done(): peerDone <- ctx.Err(); return
				}
				_, err = io.WriteString(peer, tc.response)
				peerDone <- err
			}()
			err := d.PostPacket(ctx, "http://example.invalid/", "session", "1", nil)
			if peerErr := <-peerDone; peerErr != nil { t.Fatal(peerErr) }
			if (err != nil) != tc.wantError { t.Fatalf("response result: %v", err) }
			if tc.wantError && !strings.Contains(err.Error(), "409") { t.Fatal(err) }
			if tc.wantClosed {
				nfTestUploadClosed(t, peer)
			} else {
				again, err := d.uploadRawPool.take()
				if err != nil || again != socket || again.RespBufReader.Buffered() != 0 { t.Fatal("response not consumed before reuse") }
				d.uploadRawPool.release(again)
			}
			if d.IsClosed() { t.Fatal("one response retired shared client") }
		})
	}
}

func TestNFPatch0014dH1BlockedResponseCancellation(t *testing.T) {
	socket, peer := nfTestUploadSocket(t)
	d := &DefaultDialerClient{options: &option.V2RayXHTTPBaseOptions{}, httpVersion: "1.1", client: &http.Client{Transport: &http.Transport{}}}
	defer d.Close()
	if !d.uploadRawPool.adopt(socket) { t.Fatal("admission") }
	d.uploadRawPool.release(socket)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	written := make(chan struct{})
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { close(written) }})
	result := make(chan error, 1)
	go func() { result <- d.PostPacket(ctx, "http://example.invalid/", "session", "1", nil) }()
	_ = peer.SetReadDeadline(time.Now().Add(2*time.Second))
	req, err := http.ReadRequest(bufio.NewReader(peer))
	if err != nil { t.Fatal(err) }
	_, _ = io.Copy(io.Discard, req.Body)
	_ = req.Body.Close()
	select { case <-written: case <-time.After(2*time.Second): t.Fatal("request not written") }
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) { t.Fatal(err) }
	case <-time.After(2*time.Second): t.Fatal("blocked response did not cancel")
	}
	nfTestUploadClosed(t, peer)
	if d.IsClosed() { t.Fatal("shared client retired") }
}
