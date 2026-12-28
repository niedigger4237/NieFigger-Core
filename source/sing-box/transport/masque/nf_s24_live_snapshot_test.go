package masque

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go/http3"
)

// This uses the existing test-only TLS and tunnel fixtures. The client's
// outer connection terminates on localhost, and the peer handles no
// forwarded traffic. Observe the real session, not a fabricated HTTP reply.
func TestNFS24MasqueLiveLoopbackSnapshot(t *testing.T) {
	for _, major := range []int{2, 3} {
		t.Run(fmt.Sprintf("HTTP%d", major), func(t *testing.T) {
			conf, cert := nfTLS(t)
			peerWaiting := make(chan struct{}, 1)
			peerDone := make(chan error, 1)
			var endpoint net.Addr

			if major == 2 {
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodConnect || r.ProtoMajor != 2 || r.TLS == nil ||
						len(r.TLS.PeerCertificates) != 1 ||
						r.Header.Get("cf-connect-proto") != "cf-connect-ip" ||
						r.Header.Get("Capsule-Protocol") != "?1" {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					select {
					case peerWaiting <- struct{}{}:
					default:
					}
					reader := h2DatagramStream{responseBody: r.Body}
					_, err := reader.ReceiveDatagram(r.Context())
					select {
					case peerDone <- err:
					default:
					}
				}))
				server.EnableHTTP2 = true
				server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}
				server.StartTLS()
				defer server.Close()
				endpoint = server.Listener.Addr()
			} else {
				udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				server := &http3.Server{
					TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert},
					EnableDatagrams: true,
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != http.MethodConnect || r.Proto != "cf-connect-ip" ||
							r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						proxy := connectip.Proxy{}
						conn, err := proxy.Proxy(w, &connectip.Request{})
						if err != nil {
							return
						}
						defer conn.Close()
						select {
						case peerWaiting <- struct{}{}:
						default:
						}
						_, err = conn.ReadPacket(make([]byte, 65535), true)
						select {
						case peerDone <- err:
						default:
						}
					}),
				}
				defer server.Close()
				go func() { _ = server.Serve(udp) }()
				endpoint = udp.LocalAddr()
			}

			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			var attempts atomic.Int32
			e, _ := nfLifeTunnel(t, func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
				if attempts.Add(1) == 1 {
					entered <- struct{}{}
				}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, nil, nil, ctx.Err()
				}
				if major == 2 {
					return ConnectTunnel(ctx, nfLoopDialer{}, conf, nil, "https://localhost", endpoint, true, nil)
				}
				return ConnectTunnel(ctx, nfConnectedUDPDialer{}, conf, tunnelQUICConfig(0, 0),
					"https://localhost", endpoint, false, nil)
			})
			// This defer runs before the test server closes, also on failures.
			defer e.Close()
			e.options.HandshakeTimeout = 8 * time.Second
			if got := nfS20ReadSnapshot(t, e); got.State != SessionNoSession || attempts.Load() != 0 ||
				got.HTTPMajor != 0 || !got.PublishedAt.IsZero() {
				t.Fatalf("initial passive snapshot = %+v, attempts=%d", got, attempts.Load())
			}
			before := time.Now()
			setup := make(chan error, 1)
			go func() {
				_, err := e.getSession()
				setup <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("local setup did not start")
			}
			if got := nfS20ReadSnapshot(t, e); got.State != SessionConnecting ||
				got.HTTPMajor != 0 || !got.PublishedAt.IsZero() {
				t.Fatalf("premature publication: %+v", got)
			}
			close(release)
			select {
			case err := <-setup:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("local setup did not complete")
			}
			select {
			case <-peerWaiting:
			case <-time.After(5 * time.Second):
				t.Fatal("local peer did not reach idle read")
			}
			for i := 0; i < 16; i++ {
				got := nfS20ReadSnapshot(t, e)
				if got.State != SessionPublished || got.HTTPMajor != major ||
					got.PublishedAt.Before(before) || got.PublishedAt.After(time.Now()) ||
					!got.RetryAt.IsZero() || got.ConsecutiveSetupFailures != 0 || attempts.Load() != 1 {
					t.Fatalf("published snapshot = %+v, attempts=%d", got, attempts.Load())
				}
			}
			// Retirement is explicit. Do not claim that a cancelled snapshot
			// alone proves the peer closed; also wait for its pending I/O.
			if err := e.Close(); err != nil {
				t.Logf("local close result: %v", err)
			}
			if got := nfS20ReadSnapshot(t, e); got != (SessionSnapshot{State: SessionCancelled}) {
				t.Fatalf("retired snapshot retained stale values: %+v", got)
			}
			select {
			case err := <-peerDone:
				if err == nil {
					t.Fatal("peer received unexpected data after close")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("local peer was not released by close")
			}
			if attempts.Load() != 1 {
				t.Fatalf("passive observation or close initiated another connection: %d", attempts.Load())
			}
		})
	}
}
