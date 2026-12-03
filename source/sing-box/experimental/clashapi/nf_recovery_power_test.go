package clashapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/sagernet/sing-box/adapter"
)

type nfPowerEndpoint struct {
	adapter.Endpoint
	calls [][2]bool
}

func (e *nfPowerEndpoint) SetAndroidRootRecoveryPower(idle, refill bool) {
	e.calls = append(e.calls, [2]bool{idle, refill})
}

type nfPowerManager struct {
	adapter.EndpointManager
	endpoints []adapter.Endpoint
}

func (m nfPowerManager) Endpoints() []adapter.Endpoint { return m.endpoints }

func nfPowerBody(t *testing.T, pid int, seq int64, idle, refill bool) string {
	t.Helper()
	data, err := json.Marshal(nfRecoveryPowerRequest{PID: pid, Sequence: seq, Idle: idle, Refill: refill})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func nfPowerRequest(h http.Handler, ctx context.Context, remote, auth, body string) int {
	r := httptest.NewRequest(http.MethodPost, "/nf/recovery/power", strings.NewReader(body)).WithContext(ctx)
	r.RemoteAddr = remote
	r.Header.Set("Authorization", auth)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func nfPowerRouter(s *Server, android bool, secret, address string) http.Handler {
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(authentication(secret))
		s.registerNFRecoveryPower(r, android, secret, address)
	})
	return r
}

func TestNFPatchZZRootPowerRegistration(t *testing.T) {
	for _, tc := range []struct {
		name, secret, address, remote, auth string
		android bool
		status int
	}{
		{"non-android", "s", "127.0.0.1:9090", "127.0.0.1:10", "Bearer s", false, 404},
		{"no-secret", "", "127.0.0.1:9090", "127.0.0.1:10", "", true, 404},
		{"wildcard", "s", "0.0.0.0:9090", "127.0.0.1:10", "Bearer s", true, 404},
		{"hostname", "s", "localhost:9090", "127.0.0.1:10", "Bearer s", true, 404},
		{"unauthorized", "s", "127.0.0.1:9090", "127.0.0.1:10", "", true, 401},
		{"remote", "s", "127.0.0.1:9090", "192.0.2.1:10", "Bearer s", true, 403},
		{"ipv4", "s", "127.0.0.1:9090", "127.0.0.1:10", "Bearer s", true, 204},
		{"ipv6", "s", "[::1]:9090", "[::1]:10", "Bearer s", true, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := &nfPowerEndpoint{}
			s := &Server{ctx: context.Background(), endpoint: nfPowerManager{endpoints: []adapter.Endpoint{ep}}}
			h := nfPowerRouter(s, tc.android, tc.secret, tc.address)
			got := nfPowerRequest(h, context.Background(), tc.remote, tc.auth, nfPowerBody(t, os.Getpid(), 1, true, false))
			if got != tc.status {
				t.Fatalf("status = %d, want %d", got, tc.status)
			}
			if (len(ep.calls) == 1) != (tc.status == 204) {
				t.Fatalf("calls = %v", ep.calls)
			}
		})
	}
}

func TestNFPatchZZRootPowerSequence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ep := &nfPowerEndpoint{}
	ignored := struct{ adapter.Endpoint }{}
	s := &Server{ctx: ctx, endpoint: nfPowerManager{endpoints: []adapter.Endpoint{ignored, ep}}}
	h := nfPowerRouter(s, true, "s", "127.0.0.1:9090")
	call := func(body string, want int) {
		t.Helper()
		if got := nfPowerRequest(h, context.Background(), "127.0.0.1:10", "Bearer s", body); got != want {
			t.Fatalf("status = %d, want %d", got, want)
		}
	}
	call(nfPowerBody(t, os.Getpid()+1, 100, true, false), 400)
	call(nfPowerBody(t, os.Getpid(), 0, true, false), 400)
	call("{", 400)
	call(strings.Repeat(" ", 513)+nfPowerBody(t, os.Getpid(), 100, true, false), 400)
	call(nfPowerBody(t, os.Getpid(), 2, true, false), 204)
	call(nfPowerBody(t, os.Getpid(), 1, false, true), 204)
	call(nfPowerBody(t, os.Getpid(), 2, false, true), 204)
	reqCtx, stopReq := context.WithCancel(context.Background())
	stopReq()
	if got := nfPowerRequest(h, reqCtx, "127.0.0.1:10", "Bearer s", nfPowerBody(t, os.Getpid(), 3, true, true)); got != 503 {
		t.Fatalf("canceled request status = %d", got)
	}
	call(nfPowerBody(t, os.Getpid(), 3, false, true), 204)
	if len(ep.calls) != 2 || ep.calls[0] != [2]bool{true, false} || ep.calls[1] != [2]bool{false, true} {
		t.Fatalf("calls = %v", ep.calls)
	}
	cancel()
	call(nfPowerBody(t, os.Getpid(), 4, true, false), 503)
	if len(ep.calls) != 2 {
		t.Fatal("stopped core received hint")
	}
}

func TestNFPatchZZRootPowerConcurrentSequence(t *testing.T) {
	ep := &nfPowerEndpoint{}
	s := &Server{ctx: context.Background(), endpoint: nfPowerManager{endpoints: []adapter.Endpoint{ep}}}
	h := nfPowerRouter(s, true, "s", "127.0.0.1:9090")
	const n = 32
	var wg sync.WaitGroup
	for i := 1; i <= n; i++ {
		body := nfPowerBody(t, os.Getpid(), int64(i), i != n, i == n)
		wg.Add(1)
		go func(body string) {
			defer wg.Done()
			if got := nfPowerRequest(h, context.Background(), "127.0.0.1:10", "Bearer s", body); got != 204 {
				t.Errorf("status = %d", got)
			}
		}(body)
	}
	wg.Wait()
	if len(ep.calls) == 0 || ep.calls[len(ep.calls)-1] != [2]bool{false, true} {
		t.Fatalf("last hint not newest: %v", ep.calls)
	}
}
