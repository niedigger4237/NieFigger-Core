package masque

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

// Unlike the socket-only release test, also observe the objects between
// Transport and TLS. None of the probes can keep the session alive.
type nfReleaseProbe struct {
	raw     weak.Pointer[net.TCPConn]
	health  weak.Pointer[h2HealthConn]
	client  weak.Pointer[http2.ClientConn]
	packets weak.Pointer[h2IpConn]
}

func TestNFS631ConcurrentRelease(t *testing.T) {
	conf, cert := nfTLS(t)
	exited := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(exited)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	probe := func() nfReleaseProbe {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		conf.SetNextProtos([]string{"h2"})
		secure, err := conf.Client(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = secure.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		hc := &h2HealthConn{Conn: secure}
		pool := new(h2SingleConn)
		tr := &http2.Transport{ConnPool: pool}
		cc, err := tr.NewClientConn(hc)
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		pool.slot.Store(cc)
		if !hc.start(cc) {
			t.Fatal("health timer not armed")
		}
		template, err := uritemplate.New("https://localhost")
		if err != nil {
			t.Fatal(err)
		}
		ip, _, err := dialH2(ctx, tr, template, make(http.Header))
		if err != nil {
			t.Fatal(err)
		}
		outer := h2SessionCloser(cc, ip)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			wg.Go(func() { <-start; _ = outer.Close() })
			wg.Go(func() { <-start; _ = ip.Close() })
			wg.Go(func() { <-start; _ = cc.Close() })
		}
		close(start)
		wg.Wait()
		select {
		case <-exited:
		case <-ctx.Done():
			t.Fatal("server still serving CONNECT")
		}
		hc.mu.Lock()
		stopped := hc.closed && hc.timer == nil && hc.timerOwner == nil && hc.cancel == nil && hc.cc == nil
		hc.mu.Unlock()
		if !stopped || !cc.State().Closed || pool.slot.Load() != nil {
			t.Fatal("live health check or retained connection")
		}
		return nfReleaseProbe{weak.Make(raw.(*net.TCPConn)), weak.Make(hc), weak.Make(cc), weak.Make(ip)}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		raw, health, client, packets := probe.raw.Value() != nil, probe.health.Value() != nil, probe.client.Value() != nil, probe.packets.Value() != nil
		if !raw && !health && !client && !packets {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("retained graph raw=%t health=%t client=%t packets=%t", raw, health, client, packets)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A stopped AfterFunc can remain in the runtime timer heap until that
// scheduler P next prunes it. Keep only the timer reachable here. The
// callback must not retain the closed session during that interval.
func TestNFS631StoppedTimer(t *testing.T) {
	timer, health := func() (*time.Timer, weak.Pointer[h2HealthConn]) {
		client, peer := net.Pipe()
		defer peer.Close()
		h := &h2HealthConn{Conn: nfHealthPipe{client}}
		if !h.start(new(http2.ClientConn)) {
			t.Fatal("missing health check")
		}
		timer := h.timer
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		return timer, weak.Make(h)
	}()
	defer runtime.KeepAlive(timer)
	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		if health.Value() == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("stopped timer still owns closed session")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
