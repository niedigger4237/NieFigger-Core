package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/http2"
)

func TestNFS501FrameProgress(t *testing.T) {
	var wire bytes.Buffer
	fr := http2.NewFramer(&wire, nil)
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteContinuation(1, false, []byte{2}); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteContinuation(1, true, []byte{3}); err != nil {
		t.Fatal(err)
	}
	var progress h2ReadProgress
	for wire.Len() > 0 {
		if progress.consume(wire.Next(1)) != (wire.Len() == 0) {
			t.Fatal("fragmented HEADERS counted before END_HEADERS or missed")
		}
	}
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteData(1, false, make([]byte, 16384)); err != nil {
		t.Fatal(err)
	}
	if !progress.consume(wire.Next(100)) || progress.consume(wire.Next(wire.Len()-1)) || !progress.consume(wire.Bytes()) {
		t.Fatal("coalesced frames or partial payload counted incorrectly")
	}
}

// Only the TLS record layer is bypassed. x/net owns framing, the read
// loop, PING payload generation, ACK matching and connection shutdown.
type nfHealthPipe struct{ net.Conn }

func (c nfHealthPipe) NetConn() net.Conn                    { return c.Conn }
func (nfHealthPipe) HandshakeContext(context.Context) error { return nil }
func (nfHealthPipe) ConnectionState() tls.ConnectionState   { return tls.ConnectionState{} }

func TestNFS501Health(t *testing.T) {
	for _, mode := range []string{"ack-timeout", "close-pending", "partial-frame"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				defer peer.Close()
				c := &h2HealthConn{Conn: nfHealthPipe{client}}
				defer c.Close()
				pings := make(chan [8]byte, 4)
				done := make(chan struct{})
				go func() {
					defer close(done)
					preface := make([]byte, len(http2.ClientPreface))
					if _, err := io.ReadFull(peer, preface); err != nil || string(preface) != http2.ClientPreface {
						t.Error("missing preface", err)
						return
					}
					in := http2.NewFramer(nil, peer)
					for {
						f, err := in.ReadFrame()
						if err != nil {
							return
						}
						if ping, ok := f.(*http2.PingFrame); ok && !ping.IsAck() {
							pings <- ping.Data
						}
					}
				}()
				pool := new(h2SingleConn)
				tr := &http2.Transport{ConnPool: pool}
				cc, err := tr.NewClientConn(c)
				if err != nil {
					t.Fatal(err)
				}
				pool.slot.Store(cc)
				if !c.start(cc) || c.start(cc) {
					t.Fatal("expected one timer")
				}
				got, err := pool.GetClientConn(nil, "")
				if err != nil || got != cc {
					t.Fatal("missing initial connection", err)
				}
				if _, err = pool.GetClientConn(nil, ""); !errors.Is(err, net.ErrClosed) {
					t.Fatal("connection reused")
				}
				out := http2.NewFramer(peer, nil)
				if err = out.WriteSettings(); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				time.Sleep(29 * time.Second)
				if mode == "partial-frame" {
					if _, err = peer.Write([]byte{0, 0, 8, 6}); err != nil {
						t.Fatal(err)
					}
				} else {
					if err = out.WriteWindowUpdate(0, 1); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					time.Sleep(29 * time.Second)
				}
				synctest.Wait()
				if len(pings) != 0 || c.stopped() {
					t.Fatal("early PING or Close")
				}
				expectPing := func() [8]byte {
					t.Helper()
					synctest.Wait()
					select {
					case data := <-pings:
						return data
					default:
						t.Fatal("missing idle PING")
						return [8]byte{}
					}
				}
				time.Sleep(time.Second)
				first := expectPing()
				if mode == "ack-timeout" {
					if err = out.WritePing(true, first); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					time.Sleep(29 * time.Second)
					if len(pings) != 0 || c.stopped() {
						t.Fatal("ACK did not renew health check")
					}
					time.Sleep(time.Second)
					expectPing()
				}
				if mode == "close-pending" {
					var wg sync.WaitGroup
					for range 8 {
						wg.Go(func() { _ = cc.Close() })
					}
					wg.Wait()
				} else {
					time.Sleep(14 * time.Second)
					if c.stopped() {
						t.Fatal("premature PING timeout")
					}
					time.Sleep(time.Second)
				}
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("socket still open")
				}
				if !cc.State().Closed || !c.stopped() || c.start(cc) {
					t.Fatal("resurrected closed connection")
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.timer != nil || c.cancel != nil || c.cc != nil {
					t.Fatal("health check retained state")
				}
			})
		})
	}
}

type nfWeakDialer struct {
	nfLoopDialer
	sockets []weak.Pointer[net.TCPConn]
}

func (d *nfWeakDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	c, err := d.nfLoopDialer.DialContext(ctx, network, dest)
	if err == nil {
		d.sockets = append(d.sockets, weak.Make(c.(*net.TCPConn)))
	}
	return c, err
}

func TestNFS501Release(t *testing.T) {
	for _, mode := range []string{"success", "cancel", "reject"} {
		t.Run(mode, func(t *testing.T) {
			conf, cert := nfTLS(t)
			entered := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "cancel":
					select {
					case entered <- struct{}{}:
					case <-r.Context().Done():
					}
				case "reject":
					w.WriteHeader(403)
					return
				default:
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				<-r.Context().Done()
			}))
			server.EnableHTTP2 = true
			server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
			server.StartTLS()
			defer server.Close()
			d := new(nfWeakDialer)
			run := func() {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				if mode == "cancel" {
					go func() {
						select {
						case <-entered:
							cancel()
						case <-ctx.Done():
						}
					}()
				}
				outer, ip, rsp, err := ConnectTunnelH2(ctx, d, conf, server.Listener.Addr().(*net.TCPAddr), "https://localhost")
				if mode == "success" {
					if err != nil {
						t.Fatal(err)
					}
					_ = outer.Close()
					_ = ip.Close()
					return
				}
				if outer != nil || ip != nil || err == nil {
					t.Fatal("published failed CONNECT")
				}
				if mode == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if mode == "reject" && (rsp == nil || rsp.StatusCode != 403) {
					t.Fatal(err)
				}
			}
			for range 8 {
				run()
			}
			if len(d.sockets) != 8 {
				t.Fatal("unexpected redial")
			}
			// The entire transport graph retains the TCP socket. A remaining
			// 5s pool timer or 30s health timer would keep it reachable.
			start := time.Now()
			deadline := start.Add(2 * time.Second)
			first, longest := 0, time.Duration(0)
			for cycle := 1; ; cycle++ {
				at := time.Now()
				runtime.GC()
				longest = max(longest, time.Since(at))
				left := 0
				for _, ptr := range d.sockets {
					if ptr.Value() != nil {
						left++
					}
				}
				if cycle == 1 {
					first = left
				}
				if left == 0 {
					t.Logf("NF631,%s,%d,%d,%d,%d", mode, cycle, first, time.Since(start).Microseconds(), longest.Microseconds())
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("retained %d closed sockets after %d GC calls (first=%d longest=%v elapsed=%v goroutines=%d)", left, cycle, first, longest, time.Since(start), runtime.NumGoroutine())
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}
