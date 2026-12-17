package autoselect

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type testProxy struct {
	tag  string
	kind string
	dial func(context.Context, M.Socksaddr) (net.Conn, error)
}

func (p *testProxy) Type() string         { return p.kind }
func (p *testProxy) Tag() string          { return p.tag }
func (*testProxy) Network() []string      { return []string{"tcp"} }
func (*testProxy) Dependencies() []string { return nil }
func (p *testProxy) DialContext(ctx context.Context, network string, addr M.Socksaddr) (net.Conn, error) {
	if network != "tcp" {
		panic("unexpected probe network")
	}
	return p.dial(ctx, addr)
}
func (*testProxy) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("unexpected packet probe")
}

func responsePipe(response string, inspect func(*http.Request)) net.Conn {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		defer req.Body.Close()
		if inspect != nil {
			inspect(req)
		}
		io.WriteString(server, response)
	}()
	return client
}

const noContent = "HTTP/1.1 204 No Content\r\n\r\n"

func TestProbeMemberAndRedirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://unused.invalid")
	target, err := newProbeTarget("http://check.invalid:8085/path?q=1", "HEAD", true)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	out := &testProxy{tag: "member", kind: C.TypeVLESS, dial: func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok || addr.String() != "check.invalid:8085" {
			t.Errorf("deadline = %t, address = %v", ok, addr)
		}
		return responsePipe("HTTP/1.1 302 Found\r\nLocation: http://unused.invalid/\r\n\r\n", func(req *http.Request) {
			if req.Method != "HEAD" || req.Host != addr.String() || req.RequestURI != "/path?q=1" {
				t.Errorf("unexpected request: %s %s %s", req.Method, req.Host, req.RequestURI)
			}
		}), nil
	}}
	if d, err := target.measure(t.Context(), out, time.Second); err != nil || d <= 0 || calls != 1 {
		t.Fatalf("delay %v, err %v, dials %d", d, err, calls)
	}
}

func TestProbeBodySemantics(t *testing.T) {
	for _, burst := range []bool{false, true} {
		target, err := newProbeTarget("http://check.invalid", "GET", burst)
		if err != nil {
			t.Fatal(err)
		}
		out := &testProxy{dial: func(context.Context, M.Socksaddr) (net.Conn, error) {
			return responsePipe("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx", nil), nil
		}}
		_, err = target.measure(t.Context(), out, time.Second)
		if burst != errors.Is(err, io.ErrUnexpectedEOF) || (!burst && err != nil) {
			t.Fatalf("burst %t: %v", burst, err)
		}
	}
}

func TestProbeTimeout(t *testing.T) {
	for _, phase := range []string{"dial", "tls", "headers", "body"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				url := "http://check.invalid"
				if phase == "tls" {
					url = "https://check.invalid"
				}
				target, err := newProbeTarget(url, "GET", true)
				if err != nil {
					t.Fatal(err)
				}
				out := &testProxy{dial: func(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
					if phase == "dial" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					client, server := net.Pipe()
					go func() {
						defer server.Close()
						if phase == "body" {
							http.ReadRequest(bufio.NewReader(server))
							io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
						}
						io.Copy(io.Discard, server)
					}()
					return client, nil
				}}
				start := time.Now()
				d, err := target.measure(t.Context(), out, time.Second)
				if err == nil || d != 0 || time.Since(start) != time.Second {
					t.Fatalf("timeout: %v %v after %v", d, err, time.Since(start))
				}
			})
		})
	}
}

type testStore struct {
	adapter.CertificateStore
	roots *x509.CertPool
}

func (s testStore) Pool() *x509.CertPool { return s.roots }

func TestProbeTLSUsesCoreTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	target, err := newProbeTarget(server.URL, "HEAD", true)
	if err != nil {
		t.Fatal(err)
	}
	out := &testProxy{dial: func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", addr.String())
	}}
	roots := x509.NewCertPool()
	ctx := service.ContextWith[adapter.CertificateStore](t.Context(), testStore{roots: roots})
	if _, err := target.measure(ctx, out, 3*time.Second); err == nil {
		t.Fatal("accepted untrusted server")
	}
	roots = roots.Clone()
	roots.AddCert(server.Certificate())
	ctx = service.ContextWith[adapter.CertificateStore](t.Context(), testStore{roots: roots})
	if _, err := target.measure(ctx, out, 3*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestProbeRejectsMalformedURL(t *testing.T) {
	for _, raw := range []string{"file:///etc/hosts", "https://", "https://a:", "http://a:0", "http://a:65536", "http://user:secret@a", "https://a/#secret", "https://%xx"} {
		if _, err := newProbeTarget(raw, "GET", false); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid URL %q was accepted or leaked: %v", raw, err)
		}
	}
	if _, err := newProbeTarget("https://a", "POST", true); err == nil {
		t.Fatal("unsafe method accepted")
	}
}
