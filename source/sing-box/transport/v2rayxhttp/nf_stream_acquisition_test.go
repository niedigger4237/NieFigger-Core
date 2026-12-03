package xhttp

import (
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

type nfTestRoundTripper func(*http.Request) (*http.Response, error)
func (f nfTestRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func nfTestStreamDialer(f nfTestRoundTripper) *DefaultDialerClient {
    return &DefaultDialerClient{
        options: &option.V2RayXHTTPBaseOptions{},
        client: &http.Client{Transport: f},
        httpVersion: "2",
    }
}

func TestNFPatch0014aDialCancellation(t *testing.T) {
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

func TestNFPatch0014aAcquisitionLifetime(t *testing.T) {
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

func TestNFPatch0014aEarlyFailure(t *testing.T) {
    failure := errors.New("test acquisition failure")
    dialer := nfTestStreamDialer(func(*http.Request) (*http.Response, error) {
        return nil, failure
    })
    stream, _, _, err := dialer.OpenStream(context.Background(), "https://example.invalid/", "", nil, true)
    if stream != nil || !errors.Is(err, failure) { t.Fatalf("early failure: %v", err) }
}

func TestNFPatch0014aRetiredTransportImmutable(t *testing.T) {
    transport := &http.Transport{}
    dialer := &DefaultDialerClient{client: &http.Client{Transport: transport}}
    dialer.Close()
    if !dialer.IsClosed() || dialer.client.Transport != transport {
        t.Fatal("retired client changed its published transport")
    }
    _, _, _, err := dialer.OpenStream(context.Background(), "https://example.invalid/", "", nil, false)
    if !errors.Is(err, net.ErrClosed) { t.Fatalf("retired stream admission: %v", err) }
}


func TestNFPatch0014aNoGotConnCallback(t *testing.T) {
	d := nfTestStreamDialer(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stream, _, _, err := d.OpenStream(ctx, "https://example.invalid/", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	data, err := io.ReadAll(stream)
	if err != nil || string(data) != "ok" {
		t.Fatalf("response %q: %v", data, err)
	}
}

type nf014aTrackedReader struct {
	io.Reader
	closed bool
}

func (r *nf014aTrackedReader) Close() error {
	r.closed = true
	return nil
}

type nf014aFailureDialer struct {
	DialerClient
	fail bool
	failure error
	response *nf014aTrackedReader
	body io.Reader
}

func (d *nf014aFailureDialer) OpenStream(_ context.Context, _, _ string, body io.Reader, _ bool) (io.ReadCloser, net.Addr, net.Addr, error) {
	d.body = body
	if d.fail {
		return nil, nil, nil, d.failure
	}
	return d.response, nil, nil, nil
}

func TestNFPatch0014aDialFailureReleasesResources(t *testing.T) {
	failure := errors.New("acquisition failed")
	for _, tc := range []struct {
		mode string
		failMain, failDown bool
	}{
		{"stream-one", true, false},
		{"stream-up", false, true},
		{"stream-up", true, false},
		{"packet-up", false, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			response := &nf014aTrackedReader{Reader: strings.NewReader("")}
			main := &nf014aFailureDialer{fail: tc.failMain, failure: failure}
			down := &nf014aFailureDialer{fail: tc.failDown, failure: failure, response: response}
			mainLease, downLease := &XmuxClient{}, &XmuxClient{}
			c := &Client{
				options: &option.V2RayXHTTPOptions{Mode: tc.mode},
				getHTTPClient: func() (DialerClient, *XmuxClient) { mainLease.AddOpenUsage(1); return main, mainLease },
				getHTTPClient2: func() (DialerClient, *XmuxClient) { downLease.AddOpenUsage(1); return down, downLease },
			}
			if tc.mode != "stream-one" {
				c.xmuxManager2 = &XmuxManager{}
			}
			conn, err := c.DialContext(context.Background())
			if conn != nil || !errors.Is(err, failure) {
				t.Fatalf("dial result: %v %v", conn, err)
			}
			if mainLease.GetOpenUsage() != 0 || downLease.GetOpenUsage() != 0 {
				t.Fatal("failed dial leaked XMUX ownership")
			}
			if tc.mode == "stream-up" && !tc.failDown && !response.closed {
				t.Fatal("acquired download response not closed on upload failure")
			}
			if main.body != nil {
				var b [1]byte
				if _, err := main.body.Read(b[:]); err == nil {
					t.Fatal("upload pipe left open")
				}
			}
		})
	}
}
