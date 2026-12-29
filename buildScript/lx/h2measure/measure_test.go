// Compiled into transport/masque only by the test overlay.
package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"golang.org/x/net/http2"
)

type retentionPeer struct {
	o              TunnelOptions
	mode           string
	measuring      atomic.Bool
	pending, first chan struct{}
	active         atomic.Int64
}

func newPeer(t *testing.T, mode string) *retentionPeer {
	conf, cert := nfTLS(t)
	p := &retentionPeer{mode: mode, pending: make(chan struct{}), first: make(chan struct{})}
	server := httptest.NewUnstartedServer(http.HandlerFunc(p.serve))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	p.o = TunnelOptions{UseHTTP2: true, Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}, TLSConfig: conf, Dialer: nfLoopDialer{}, Endpoint: server.Listener.Addr(), HandshakeTimeout: 10 * time.Second}
	return p
}

func (p *retentionPeer) serve(w http.ResponseWriter, r *http.Request) {
	p.active.Add(1)
	defer p.active.Add(-1)
	if r.ProtoMajor != 2 || r.Method != http.MethodConnect || len(r.TLS.PeerCertificates) != 1 {
		w.WriteHeader(400)
		return
	}
	if p.measuring.Load() {
		switch p.mode {
		case "reject":
			w.WriteHeader(403)
			return
		case "cancel":
			select {
			case p.pending <- struct{}{}:
			case <-r.Context().Done():
			}
			<-r.Context().Done()
			return
		}
	}
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	stream := h2DatagramStream{responseBody: r.Body}
	for {
		b, err := stream.ReceiveDatagram(r.Context())
		if err != nil {
			return
		}
		if p.mode == "transfer" && p.measuring.Load() {
			select {
			case p.first <- struct{}{}:
			case <-r.Context().Done():
			}
			<-r.Context().Done()
			return
		}
		if _, err = w.Write(nfCapsule(0, b)); err != nil {
			return
		}
		w.(http.Flusher).Flush()
	}
}

func (p *retentionPeer) one(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	measured := p.measuring.Load()
	if measured && p.mode == "cancel" {
		go func() {
			select {
			case <-p.pending:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	outer, c, rsp, err := ConnectTunnelH2(ctx, p.o.Dialer, p.o.TLSConfig, p.o.Endpoint.(*net.TCPAddr), "https://localhost")
	if measured && p.mode == "reject" {
		if err == nil || rsp == nil || rsp.StatusCode != 403 || c != nil || outer != nil {
			return fmt.Errorf("expected rejection: %v", err)
		}
		return nil
	}
	if measured && p.mode == "cancel" {
		if err == nil || !errors.Is(ctx.Err(), context.Canceled) || c != nil || outer != nil {
			return fmt.Errorf("expected canceled CONNECT: %v", err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	s := &tunnelSession{conn: c, closer: outer}
	defer s.close()
	if measured && p.mode == "transfer" {
		done := make(chan error, 2)
		go func() { _, e := c.ReadPacket(); done <- e }()
		go func() {
			for {
				if _, e := c.WritePacket(nfPacket(false)); e != nil {
					done <- e
					return
				}
			}
		}()
		select {
		case <-p.first:
		case <-ctx.Done():
			return ctx.Err()
		}
		_ = s.close()
		for range 2 {
			select {
			case e := <-done:
				if e == nil {
					return errors.New("transfer did not stop")
				}
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	if _, err = c.WritePacket(nfPacket(false)); err != nil {
		return err
	}
	b, err := c.ReadPacket()
	if err != nil || len(b) != 28 {
		return fmt.Errorf("echo: %v %d", err, len(b))
	}
	return nil
}

func (p *retentionPeer) run(t *testing.T, n int) {
	switch p.mode {
	case "suspend", "teardown", "reset":
		m, err := NewManagedClient(t.Context(), log.NewNOPFactory().Logger(), p.o, time.Hour, time.Hour, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		for i := range n {
			pc, err := m.ListenPacket(t.Context(), managedTarget)
			if err != nil {
				t.Fatal(err)
			}
			s, err := m.tunnel.getSession()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.conn.WritePacket(nfPacket(false)); err != nil {
				t.Fatal(err)
			}
			if p.mode == "reset" && i < n-1 {
				m.ResetNetwork()
			}
			if err = pc.Close(); err != nil {
				t.Fatal(err)
			}
			if p.mode != "reset" {
				advanceMasque(t, m)
				if !m.Usage().Suspended {
					t.Fatal("not suspended")
				}
			}
			if p.mode == "teardown" {
				advanceMasque(t, m)
				if m.Usage().Built {
					t.Fatal("still built")
				}
			}
		}
	case "concurrent":
		var wg sync.WaitGroup
		for k := range 8 {
			wg.Go(func() {
				for j := k; j < n; j += 8 {
					if err := p.one(t.Context()); err != nil {
						t.Error(err)
						return
					}
				}
			})
		}
		wg.Wait()
	default:
		for range n {
			if err := p.one(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func profile(t *testing.T, kind string, second int) {
	f, err := os.Create(fmt.Sprintf("%s-%d.pprof", kind, second))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = pprof.Lookup(kind).WriteTo(f, 0); err != nil {
		t.Fatal(err)
	}
}

func TestNFMeasure(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv("NF_N"))
	if err != nil {
		t.Fatal(err)
	}
	p := newPeer(t, os.Getenv("NF_MODE"))
	for range 5 {
		if err = p.one(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// Only the load phase is serialized across processes. Cooldowns can overlap.
	if os.Getenv("NF_SMOKE") == "" {
		time.Sleep(32 * time.Second)
	}
	gate, err := os.OpenFile(os.Getenv("NF_GATE"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	if err = syscall.Flock(int(gate.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	http2.NFReset(n)
	p.measuring.Store(true)
	var peak uint64
	var start, end time.Time
	sample := func(sec int) {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		var usage syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			t.Fatal(err)
		}
		count, cc, tls, br, bw := http2.NFCounts()
		if sec >= 0 && count != -1 && count != n {
			t.Fatalf("expected %d connections, saw %d", n, count)
		}
		if sec >= 0 {
			peak = max(peak, ms.HeapAlloc)
		}
		fmt.Printf("ROW %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", sec, time.Since(end).Milliseconds(), ms.HeapAlloc, ms.HeapInuse, peak, usage.Maxrss*1024, runtime.NumGoroutine(), openSockets(t), cc, tls, br, bw, http2.NFReaders.Load(), http2.NFHealthScheduled.Load(), http2.NFHealthFired.Load(), http2.NFPoolScheduled.Load(), http2.NFPoolFired.Load(), p.active.Load(), count, end.Sub(start).Milliseconds())
		if os.Getenv("NF_PROFILE") != "" {
			profile(t, "heap", sec)
			profile(t, "goroutine", sec)
		}
	}
	start = time.Now()
	end = start
	sample(-1)
	done, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(joined)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			peak = max(peak, ms.HeapAlloc)
			select {
			case <-done:
				return
			case <-tick.C:
			}
		}
	}()
	start = time.Now()
	p.run(t, n)
	end = time.Now()
	close(done)
	<-joined
	if err = syscall.Flock(int(gate.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	for _, sec := range []int{0, 1, 5, 7, 10, 30, 34, 60} {
		time.Sleep(time.Until(end.Add(time.Duration(sec) * time.Second)))
		sample(sec)
		if os.Getenv("NF_SMOKE") != "" {
			break
		}
	}
}
