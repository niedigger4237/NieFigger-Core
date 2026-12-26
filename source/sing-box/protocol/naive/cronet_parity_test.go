//go:build with_naive_outbound && linux && !android && cgo && !with_purego

package naive_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/cronet-go"
	"github.com/sagernet/quic-go/http3"
	M "github.com/sagernet/sing/common/metadata"
)

func parityClient(t *testing.T, h3 bool, handler http.Handler) *cronet.NaiveClient {
	t.Helper()
	cert := nativeLoopbackCertificate(t)
	proto := 2
	if h3 {
		proto = 3
	}
	checkProtocol := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != proto || r.Method != http.MethodConnect {
			http.Error(w, "unexpected proxy protocol or method", http.StatusBadRequest)
			return
		}
		handler.ServeHTTP(w, r)
	})
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	var address string
	if h3 {
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http3.Server{TLSConfig: tlsConfig, Handler: checkProtocol}
		address = socket.LocalAddr().String()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = server.Serve(socket)
		}()
		t.Cleanup(func() {
			_ = server.Close()
			_ = socket.Close()
			<-done
		})
	} else {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{TLSConfig: tlsConfig, Handler: checkProtocol}
		address = listener.Addr().String()
		go func() { _ = server.ServeTLS(listener, "", "") }()
		t.Cleanup(func() { _ = server.Close() })
	}
	client, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{
		ServerAddress:           M.ParseSocksaddr(address),
		QUIC:                    h3,
		TrustedRootCertificates: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		DNSResolver:             emptyParityDNS,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func emptyParityDNS(_ context.Context, request *dns.Msg) *dns.Msg {
	return new(dns.Msg).SetRcode(request, dns.RcodeSuccess)
}

func nativeResources(t *testing.T) (uint64, int, int) {
	t.Helper()
	runtime.GC()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return mem.HeapAlloc, len(files), runtime.NumGoroutine()
}

func TestNativeNaiveTransportParity(t *testing.T) {
	for _, h3 := range []bool{false, true} {
		name := "H2"
		if h3 {
			name = "H3"
		}
		t.Run(name, func(t *testing.T) {
			initialHeap, initialFD, initialG := nativeResources(t)
			pending := make(chan struct{})
			client := parityClient(t, h3, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				flusher := w.(http.Flusher)
				flusher.Flush()
				if r.Host == "hold.test:443" {
					var first [1]byte
					if _, err := io.ReadFull(r.Body, first[:]); err == nil {
						close(pending)
						<-r.Context().Done()
					}
					return
				}
				echoNativeNaiveFrames(w, r)
			}))
			if err := client.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if err := client.Start(); err == nil {
				t.Fatal("duplicate Start succeeded")
			}
			open := func(host string) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr(host))
				if err != nil {
					return nil, err
				}
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				return conn, nil
			}
			exchange := func() error {
				conn, err := open("echo.test:443")
				if err != nil {
					return err
				}
				defer conn.Close()
				payload := bytes.Repeat([]byte{0x48, 0x33}, 4096)
				return roundTrip(conn, payload, make([]byte, len(payload)))
			}
			if err := exchange(); err != nil {
				t.Fatal(err)
			}

			conn, err := open("echo.test:443")
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, err = conn.Read(make([]byte, 1))
			_ = conn.Close()
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("read deadline: %v", err)
			}
			var group sync.WaitGroup
			for range 6 {
				group.Go(func() {
					if err := exchange(); err != nil {
						t.Errorf("concurrent reconnect: %v", err)
					}
				})
			}
			group.Wait()

			// Hold a submitted native write behind the server's flow control.
			held, err := open("hold.test:443")
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			wrote := make(chan error, 1)
			go func() {
				_, err := held.Write(make([]byte, 8<<20))
				wrote <- err
			}()
			select {
			case <-pending:
			case <-time.After(5 * time.Second):
				t.Fatal("server did not observe the submitted write")
			}
			select {
			case err := <-wrote:
				t.Fatalf("write completed before shutdown: %v", err)
			case <-time.After(40 * time.Millisecond):
			}
			stopped := make(chan error, 1)
			go func() { stopped <- client.Close() }()
			select {
			case err := <-stopped:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("client still waiting for shutdown")
			}
			if err := <-wrote; err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("shutdown did not interrupt the write: %v", err)
			}
			heap, fd, goroutines := nativeResources(t)
			t.Logf("Go heap bytes %d -> %d, FDs %d -> %d, goroutines %d -> %d",
				initialHeap, heap, initialFD, fd, initialG, goroutines)
			if heap > initialHeap+4<<20 || fd > initialFD+8 || goroutines > initialG+12 {
				t.Fatal("resources failed to settle after closing the streams")
			}
			if err := client.Start(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Start after shutdown: %v", err)
			}
			if err := client.Close(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Close after shutdown: %v", err)
			}
		})
	}
}

func TestNativeNaiveClientStartCloseRace(t *testing.T) {
	for range 12 {
		client, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{
			ServerAddress: M.ParseSocksaddr("127.0.0.1:443"),
			DNSResolver:   emptyParityDNS,
		})
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		started := make(chan error, 2)
		stopped := make(chan error, 2)
		for range 2 {
			go func() { <-start; started <- client.Start() }()
			go func() { <-start; stopped <- client.Close() }()
		}
		close(start)
		successes := 0
		for range 2 {
			if err := <-started; err == nil {
				successes++
			}
			if err := <-stopped; err != nil && !errors.Is(err, net.ErrClosed) {
				t.Fatalf("concurrent Close: %v", err)
			}
		}
		if successes > 1 {
			t.Fatalf("Start succeeded %d times", successes)
		}
		if err := client.Start(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Start after all Close calls: %v", err)
		}
	}
}

// Echo complete byte sequences, including the Naive framing around payloads.
func echoNativeNaiveFrames(w http.ResponseWriter, r *http.Request) {
	buffer := make([]byte, 16384)
	for {
		n, err := r.Body.Read(buffer)
		if n > 0 {
			if _, e := w.Write(buffer[:n]); e != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		if err != nil {
			return
		}
	}
}
