package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/yosida95/uritemplate/v3"
)

type s43RoundTrip func(*http.Request) (*http.Response, error)

func (f s43RoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type s43Body struct {
	io.Reader
	close func() error
}

func (b *s43Body) Close() error { return b.close() }

func TestNFS43RejectedExchange(t *testing.T) {
	tpl, err := uritemplate.New("https://localhost/")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"late", "error", "rejected", "no-response", "no-body"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			closed := 0
			var request *http.Request
			rt := s43RoundTrip(func(r *http.Request) (*http.Response, error) {
				request = r
				response := &http.Response{StatusCode: 200, Body: &s43Body{close: func() error {
					closed++
					if r.Context().Err() == nil {
						t.Error("response closed before request cancellation")
					}
					return nil
				}}}
				switch kind {
				case "late":
					cancel()
				case "error":
					return response, io.ErrUnexpectedEOF
				case "rejected":
					response.StatusCode = 403
				case "no-response":
					return nil, nil
				case "no-body":
					response.Body = nil
				}
				return response, nil
			})
			c, _, err := dialH2(ctx, rt, tpl, nil)
			if err == nil || c != nil || request.Context().Err() == nil {
				t.Fatal("partial session escaped")
			}
			if kind == "late" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if kind != "no-response" && kind != "no-body" && closed != 1 {
				t.Fatal("body closes", closed)
			}
			if _, err = request.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("request pipe left open")
			}
		})
	}
}

func TestNFS43H2CloseUnblocksBothDirections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tpl, err := uritemplate.New("https://localhost/")
		if err != nil {
			t.Fatal(err)
		}
		var outer, body atomic.Int32
		var req *http.Request
		pr, pw := io.Pipe()
		defer pw.Close()
		rt := s43RoundTrip(func(r *http.Request) (*http.Response, error) {
			req = r
			return &http.Response{StatusCode: 200, Body: &s43Body{Reader: pr, close: func() error { body.Add(1); return pr.Close() }}}, nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		c, _, err := dialH2(ctx, rt, tpl, nil)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if req.Context().Err() != nil {
			t.Fatal("setup context retained")
		}
		outerErr := errors.New("outer close")
		closer := h2SessionCloser(closerFunc(func() error { outer.Add(1); return outerErr }), c)
		result := make(chan error, 2)
		go func() { _, err := c.ReadPacket(); result <- err }()
		go func() { _, err := c.WritePacket(nfPacket(false)); result <- err }()
		synctest.Wait()
		if len(result) != 0 {
			t.Fatal("fixture did not block")
		}
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				if !errors.Is(closer.Close(), outerErr) {
					t.Error("lost transport error")
				}
			})
		}
		wg.Wait()
		for range 2 {
			if err := <-result; !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if req.Context().Err() == nil || body.Load() != 1 || outer.Load() != 1 {
			t.Fatal("incorrect release counts")
		}
	})
}
