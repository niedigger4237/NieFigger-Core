package xhttp

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testDial struct {
	N.Dialer
	dial func(context.Context, M.Socksaddr) (net.Conn, error)
}

func (d testDial) DialContext(ctx context.Context, _ string, dst M.Socksaddr) (net.Conn, error) {
	return d.dial(ctx, dst)
}

func TestSingleAddress(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Host != "front.invalid" || r.URL.Path != "/pipe/" {
			t.Error(r.Proto, r.Host, r.URL.Path)
		}
		buf := make([]byte, 4)
		if _, e := io.ReadFull(r.Body, buf); e != nil {
			t.Error(e)
			return
		}
		w.Write(buf)
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	cfg, e := tls.NewClient(ctx, nil, "example.com", option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", Certificate: []string{string(cert)}})
	if e != nil {
		t.Fatal(e)
	}
	dst := M.ParseSocksaddr("origin.invalid:443")
	dial := testDial{dial: func(ctx context.Context, a M.Socksaddr) (net.Conn, error) {
		if a != dst {
			t.Error("authority changed destination")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}}
	opts := option.V2RayXHTTPOptions{Mode: "stream-one"}
	opts.Host = "front.invalid"
	opts.Path = "/pipe"
	c, e := NewClient(ctx, nil, dial, dst, opts, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for range 2 {
		conn, e := c.DialContext(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = conn.Write([]byte("ping")); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 4)
		if _, e = io.ReadFull(conn, b); e != nil || string(b) != "ping" {
			t.Fatal(e)
		}
		conn.Close()
	}
	started := make(chan struct{})
	dial.dial = func(ctx context.Context, a M.Socksaddr) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	stalled, e := NewClient(ctx, nil, dial, dst, opts, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer stalled.Close()
	pending, stop := context.WithCancel(ctx)
	defer stop()
	result := make(chan error, 1)
	go func() { _, e := stalled.DialContext(pending); result <- e }()
	select {
	case <-started:
		stop()
	case <-ctx.Done():
		t.Fatal("no dial")
	}
	select {
	case e := <-result:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("stuck dial")
	}
}
