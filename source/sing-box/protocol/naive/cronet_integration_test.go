//go:build with_naive_outbound && linux && !android && cgo && !with_purego

package naive_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/cronet-go"
	_ "github.com/sagernet/cronet-go/all"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func localNativeServer(t testing.TB) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "expected HTTP/2", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		flusher.Flush()
		if r.URL.Path == "/eof" {
			return
		}
		buffer := make([]byte, 32*1024)
		for {
			n, err := r.Body.Read(buffer)
			if n > 0 {
				if _, e := w.Write(buffer[:n]); e != nil {
					return
				}
				flusher.Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{nativeLoopbackCertificate(t)}}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func nativeLoopbackCertificate(t testing.TB) tls.Certificate {
	t.Helper()
	// httptest's built-in certificate has a century-long lifetime, which
	// Chromium correctly rejects. Generate a short-lived loopback fixture.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func rootPEM(server *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
}

func localNativeEngine(t testing.TB, server *httptest.Server) cronet.Engine {
	t.Helper()
	engine := cronet.NewEngine()
	t.Cleanup(func() {
		engine.CloseAllConnections()
		engine.Shutdown()
		engine.Destroy()
	})
	if got := engine.Version(); got != "154.0.8037.49" {
		t.Fatalf("native version %q", got)
	}
	if !engine.SetTrustedRootCertificates(rootPEM(server)) {
		t.Fatal("set local test trust root")
	}
	p := cronet.NewEngineParams()
	defer p.Destroy()
	p.SetEnableHTTP2(true)
	p.SetEnableQuic(false)
	if got := engine.StartWithParams(p); got != cronet.ResultSuccess {
		t.Fatalf("start Cronet: %v", got)
	}
	return engine
}

func dialNative(t testing.TB, engine cronet.Engine, url string) *cronet.BidirectionalConn {
	t.Helper()
	conn := engine.StreamEngine().CreateConn(context.Background(), logger.NOP(), true, false)
	if err := conn.Start("POST", url, nil, 0, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeNative(t, conn) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if h, err := conn.WaitForHeadersContext(ctx); err != nil || h[":status"] != "200" {
		t.Fatalf("wait for local response headers: %v %v", h, err)
	}
	return conn
}

func closeNative(t testing.TB, conn *cronet.BidirectionalConn) {
	t.Helper()
	_ = conn.Close()
	select {
	case <-conn.Done():
	case <-time.After(5 * time.Second):
		t.Error("native terminal callback did not complete")
	}
}

func roundTrip(conn net.Conn, payload, reply []byte) error {
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if !bytes.Equal(payload, reply) {
		return errors.New("native round-trip payload mismatch")
	}
	return nil
}

func TestNativeBidirectionalLifecycle(t *testing.T) {
	server := localNativeServer(t)
	engine := localNativeEngine(t, server)
	t.Run("close before start", func(t *testing.T) {
		conn := engine.StreamEngine().CreateConn(context.Background(), logger.NOP(), true, false)
		closeNative(t, conn)
		if err := conn.Start("POST", server.URL, nil, 0, false); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("start after close: %v", err)
		}
	})
	t.Run("concurrent streams and reads", func(t *testing.T) {
		var group sync.WaitGroup
		for n := 0; n < 6; n++ {
			conn := dialNative(t, engine, server.URL)
			group.Go(func() {
				if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					t.Error(err)
				}
				want := bytes.Repeat([]byte{0x17, 0x52}, 16*1024)
				got := make([]byte, len(want))
				read := make(chan error, 1)
				go func() { _, err := io.ReadFull(conn, got); read <- err }()
				if _, err := conn.Write(want); err != nil {
					t.Error(err)
				}
				if err := <-read; err != nil || !bytes.Equal(want, got) {
					t.Errorf("concurrent native round trip: %v", err)
				}
				closeNative(t, conn)
			})
		}
		group.Wait()
	})
	t.Run("deadline and reconnect", func(t *testing.T) {
		conn := dialNative(t, engine, server.URL)
		conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		if _, err := conn.Read(make([]byte, 20)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read deadline: %v", err)
		}
		closeNative(t, conn)
		next := dialNative(t, engine, server.URL)
		if err := roundTrip(next, []byte("reconnected"), make([]byte, len("reconnected"))); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("eof", func(t *testing.T) {
		conn := dialNative(t, engine, server.URL+"/eof")
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("native EOF: %v", err)
		}
	})
	t.Run("pool close with pending read", func(t *testing.T) {
		conn := dialNative(t, engine, server.URL)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		read := make(chan error, 1)
		go func() { _, err := conn.Read(make([]byte, 16)); read <- err }()
		engine.CloseAllConnections()
		if err := <-read; err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("failed to close pending read through engine: %v", err)
		}
	})
}

func localNativeNaiveClient(t *testing.T, server *httptest.Server) *cronet.NaiveClient {
	t.Helper()
	client, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{
		ServerAddress:           M.ParseSocksaddr(strings.TrimPrefix(server.URL, "https://")),
		TrustedRootCertificates: rootPEM(server),
		DNSResolver: func(_ context.Context, request *dns.Msg) *dns.Msg {
			return new(dns.Msg).SetRcode(request, dns.RcodeSuccess)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestNativeNaiveTraffic(t *testing.T) {
	client := localNativeNaiveClient(t, localNativeServer(t))
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr("example.test:443"))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte{0x53}, 8192)
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		err = roundTrip(conn, payload, make([]byte, len(payload)))
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		client.CloseAllConnections()
	}
}

func BenchmarkNativeBidirectionalRoundTrip(b *testing.B) {
	server := localNativeServer(b)
	engine := localNativeEngine(b, server)
	conn := dialNative(b, engine, server.URL)
	payload := bytes.Repeat([]byte{0x63}, 32*1024)
	reply := make([]byte, len(payload))
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		if err := roundTrip(conn, payload, reply); err != nil {
			b.Fatal(err)
		}
	}
}

func TestNativeRejectsInvalidHeaders(t *testing.T) {
	server := localNativeServer(t)
	engine := localNativeEngine(t, server)
	conn := engine.StreamEngine().CreateConn(context.Background(), logger.NOP(), true, false)
	defer closeNative(t, conn)
	if err := conn.Start("POST", server.URL, map[string]string{"Proxy-Authorization": "local\x00test"}, 0, false); err == nil {
		t.Fatal("invalid native header value accepted")
	}
}

func TestNativeNaiveConcurrentShutdown(t *testing.T) {
	client := localNativeNaiveClient(t, localNativeServer(t))
	destination := M.ParseSocksaddr("example.test:443")
	ready, err := client.DialContext(context.Background(), "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Go(func() {
			<-start
			conn, err := client.DialEarly(context.Background(), destination)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		})
	}
	group.Go(func() {
		<-start
		client.CloseAllConnections()
	})
	group.Go(func() {
		<-start
		_ = ready.Close()
	})
	close(start)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	group.Wait()
}
