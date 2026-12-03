package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestNFPatch0014cPacketDelayCancellation(t *testing.T) {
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

func TestNFPatch0014cPacketCancellationKeepsSharedClient(t *testing.T) {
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

func TestNFPatch0014cH1PacketDialCancellation(t *testing.T) {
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


func TestNFPatch0014cLogicalStreamLifetime(t *testing.T) {
	entered := make(chan context.Context, 1)
	finished := make(chan error, 1)
	main := nfTestStreamDialer(func(r *http.Request) (*http.Response, error) {
		entered <- r.Context()
		<-r.Context().Done()
		finished <- r.Context().Err()
		return nil, r.Context().Err()
	})
	down := &nf014cDownload{}
	c := &Client{
		options: &option.V2RayXHTTPOptions{Mode: "packet-up"},
		baseRequestURL: url.URL{Scheme: "https", Host: "example.invalid", Path: "/"},
		xmuxManager2: &XmuxManager{},
		getHTTPClient: func() (DialerClient, *XmuxClient) { return main, nil },
		getHTTPClient2: func() (DialerClient, *XmuxClient) { return down, nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := c.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	if _, err := conn.Write([]byte("packet")); err != nil {
		t.Fatal(err)
	}
	select {
	case requestCtx := <-entered:
		if requestCtx.Err() != nil {
			t.Fatal("dial context cancellation stopped active upload")
		}
	case <-time.After(2*time.Second):
		t.Fatal("active stream did not start POST")
	}
	_ = conn.Close()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2*time.Second):
		t.Fatal("stream close did not cancel POST")
	}
	if main.IsClosed() {
		t.Fatal("stream close retired shared client")
	}
}

type nf014cDownload struct {
	DialerClient
}

func (*nf014cDownload) OpenStream(context.Context, string, string, io.Reader, bool) (io.ReadCloser, net.Addr, net.Addr, error) {
	return io.NopCloser(strings.NewReader("")), nil, nil, nil
}
