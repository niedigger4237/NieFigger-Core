// Linux only. This fixture is compiled by compare.py via a test overlay.
package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestNF69Retention(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv("NF_N"))
	if err != nil || n < 1 {
		t.Fatal("missing workload")
	}
	conf, cert := nfTLS(t)
	var serving atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serving.Add(1)
		defer serving.Add(-1)
		if r.ProtoMajor != 2 || r.Method != "CONNECT" || len(r.TLS.PeerCertificates) != 1 {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		stream := h2DatagramStream{responseBody: r.Body}
		d, err := stream.ReceiveDatagram(r.Context())
		if err != nil {
			return
		}
		if _, err = w.Write(nfCapsule(0, d)); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	one := func() {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		outer, c, rsp, err := ConnectTunnelH2(ctx, nfLoopDialer{}, conf, srv.Listener.Addr().(*net.TCPAddr), "https://localhost")
		if err != nil || rsp.StatusCode != 200 {
			t.Fatal("CONNECT failed", err)
		}
		sess := tunnelSession{conn: c, closer: outer}
		defer sess.close()
		if _, err = c.WritePacket(nfPacket(false)); err != nil {
			t.Fatal(err)
		}
		pkt, err := c.ReadPacket()
		if err != nil || len(pkt) != 28 {
			t.Fatal("echo", err)
		}
	}
	for range 5 {
		one()
	}
	time.Sleep(32 * time.Second)
	gate, err := os.OpenFile(os.Getenv("NF_GATE"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	lock := func(mode int) {
		if err := syscall.Flock(int(gate.Fd()), mode); err != nil {
			t.Fatal(err)
		}
	}
	lock(syscall.LOCK_EX)
	http2.NFReset(n)
	end := time.Now()
	var elapsed int64
	sample := func(sec int) {
		var pre, ms runtime.MemStats
		runtime.ReadMemStats(&pre)
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&ms)
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		var rss, hwm int
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				fmt.Sscanf(line, "VmRSS: %d", &rss)
			}
			if strings.HasPrefix(line, "VmHWM:") {
				fmt.Sscanf(line, "VmHWM: %d", &hwm)
			}
		}
		if rss == 0 || hwm == 0 {
			t.Fatal("missing RSS")
		}
		files, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		sockets, fd := 0, 0
		for _, d := range files {
			v, err := os.Readlink("/proc/self/fd/" + d.Name())
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			fd++
			if strings.HasPrefix(v, "socket:[") {
				sockets++
			}
		}
		count, cc, tlsAlive, _, _ := http2.NFCounts()
		if sec >= 0 && count != n {
			t.Fatal("unexpected client count", count)
		}
		fmt.Println("ROW", sec, time.Since(end).Milliseconds(), elapsed, pre.HeapAlloc, ms.HeapAlloc, ms.HeapInuse, rss*1024, hwm*1024,
			runtime.NumGoroutine(), sockets, fd, serving.Load(), count, cc, tlsAlive, http2.NFReaders.Load(),
			http2.NFHealthScheduled.Load(), http2.NFHealthFired.Load(), http2.NFPoolScheduled.Load(), http2.NFPoolFired.Load(), nf69Timers.Load())
		if os.Getenv("NF_PROFILE") != "" && (sec == 0 || sec == 35 || sec == 60) {
			var buf bytes.Buffer
			if err = pprof.WriteHeapProfile(&buf); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(fmt.Sprintf("heap-%d.pprof", sec), buf.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	sample(-1)
	start := time.Now()
	for range n {
		one()
	}
	end = time.Now()
	elapsed = end.Sub(start).Milliseconds()
	lock(syscall.LOCK_UN)
	for _, sec := range []int{0, 1, 5, 10, 30, 35, 60} {
		time.Sleep(time.Until(end.Add(time.Duration(sec) * time.Second)))
		sample(sec)
	}
}

var nf69Timers atomic.Int64
