//go:build with_quic

package transport_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	dq "github.com/sagernet/sing-box/dns/transport/quic"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func nfDNSReply(q *D.Msg) *D.Msg {
	a := new(D.Msg).SetReply(q)
	a.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 90}, A: net.IPv4(192, 0, 2, 7)}}
	return a
}

func nfDNSListener(t *testing.T, kind string, cert tls.Certificate, requests *atomic.Int32) uint16 {
	t.Helper()
	config := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"}}
	var port int
	var pc net.PacketConn
	var ln net.Listener
	var err error
	if kind == "udp" || kind == "doq" || kind == "h3" {
		pc, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		port = pc.LocalAddr().(*net.UDPAddr).Port
	} else if kind != "h2" {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = ln.Addr().(*net.TCPAddr).Port
	}
	switch kind {
	case "tcp", "udp", "dot":
		if kind == "dot" {
			ln = tls.NewListener(ln, config)
		}
		ready := make(chan struct{})
		server := &D.Server{Listener: ln, PacketConn: pc, NotifyStartedFunc: func() { close(ready) }, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
			requests.Add(1)
			_ = w.WriteMsg(nfDNSReply(q))
		})}
		done := make(chan error, 1)
		go func() { done <- server.ActivateAndServe() }()
		select {
		case <-ready:
		case err := <-done:
			t.Fatal(err)
		case <-time.After(5 * time.Second):
			t.Fatal("start timeout")
		}
		t.Cleanup(func() { _ = server.Shutdown(); <-done })
	case "doq":
		config.NextProtos = []string{"doq"}
		listener, err := quic.Listen(pc, config, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		var group sync.WaitGroup
		group.Go(func() {
			for {
				conn, err := listener.Accept(ctx)
				if err != nil {
					return
				}
				group.Go(func() {
					defer conn.CloseWithError(0, "")
					for {
						stream, err := conn.AcceptStream(ctx)
						if err != nil {
							return
						}
						q, err := transport.ReadMessage(stream)
						if err == nil {
							requests.Add(1)
							_ = transport.WriteMessage(stream, 0, nfDNSReply(q))
						}
						_ = stream.Close()
					}
				})
			}
		})
		t.Cleanup(func() { cancel(); _ = listener.Close(); group.Wait() })
	case "h2", "h3":
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (kind == "h2" && r.ProtoMajor != 2) || (kind == "h3" && r.ProtoMajor != 3) {
				http.Error(w, "version", 400)
				return
			}
			raw, err := io.ReadAll(io.LimitReader(r.Body, 65536))
			var q D.Msg
			if err != nil || q.Unpack(raw) != nil {
				http.Error(w, "query", 400)
				return
			}
			requests.Add(1)
			packed, _ := nfDNSReply(&q).Pack()
			w.Header().Set("Content-Type", transport.MimeType)
			_, _ = w.Write(packed)
		})
		if kind == "h2" {
			server := httptest.NewUnstartedServer(handler)
			server.EnableHTTP2 = true
			server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			server.StartTLS()
			t.Cleanup(server.Close)
			port = server.Listener.Addr().(*net.TCPAddr).Port
		} else {
			config.NextProtos = []string{http3.NextProtoH3}
			server := &http3.Server{TLSConfig: config, Handler: handler}
			done := make(chan error, 1)
			go func() { done <- server.Serve(pc) }()
			t.Cleanup(func() { _ = server.Close(); <-done })
		}
	}
	return uint16(port)
}

func TestNFS59Transports(t *testing.T) {
	sample := httptest.NewTLSServer(nil)
	cert := sample.TLS.Certificates[0]
	sample.Close()
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	for _, kind := range []string{"udp", "tcp", "dot", "h2", "doq", "h3"} {
		t.Run(kind, func(t *testing.T) {
			var requests atomic.Int32
			port := nfDNSListener(t, kind, cert, &requests)
			var opt option.RemoteHTTPSDNSServerOptions
			opt.Server, opt.ServerPort = "127.0.0.1", port
			opt.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", Certificate: []string{root}}
			logger := log.NewNOPFactory().Logger()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var tr adapter.DNSTransport
			var err error
			switch kind {
			case "udp":
				tr, err = transport.NewUDP(ctx, logger, kind, opt.RemoteDNSServerOptions)
			case "tcp":
				tr, err = transport.NewTCP(ctx, logger, kind, opt.RemoteDNSServerOptions)
			case "dot":
				tr, err = transport.NewTLS(ctx, logger, kind, opt.RemoteTLSDNSServerOptions)
			case "h2":
				tr, err = transport.NewHTTPS(ctx, logger, kind, opt)
			case "doq":
				tr, err = dq.NewQUIC(ctx, logger, kind, opt.RemoteTLSDNSServerOptions)
			case "h3":
				tr, err = dq.NewHTTP3(ctx, logger, kind, opt)
			}
			if err != nil {
				t.Fatal(err)
			}
			scope := adapter.NewScope(ctx, logger)
			defer scope.Close()
			if err = tr.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			for round := range 2 {
				var wg sync.WaitGroup
				for i := range 6 {
					wg.Go(func() {
						q := new(D.Msg).SetQuestion(fmt.Sprintf("n%d-%d.test.", round, i), D.TypeA)
						a, err := tr.Exchange(ctx, q)
						if err != nil || len(a.Answer) != 1 || a.Answer[0].Header().Name != q.Question[0].Name {
							t.Errorf("response %v %v", a, err)
						}
					})
				}
				wg.Wait()
				tr.Reset()
			}
			if n := requests.Load(); n < 12 {
				t.Fatal(n)
			} else {
				t.Logf("12 exchanges, %d server requests including probes", n)
			}
		})
	}
}

func TestNFS59FakeIP(t *testing.T) {
	store, err := fakeip.NewStore(t.Context(), log.NewNOPFactory().Logger(), netip.MustParsePrefix("198.18.0.0/24"), netip.MustParsePrefix("2001:db8::/120"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Start(); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, v6 := range []bool{false, true} {
		for i := range 1024 {
			name := fmt.Sprintf("host%d.test", i)
			ip, err := store.Create(name, v6)
			if err != nil || ip.Is6() != v6 || !store.Contains(ip) {
				t.Fatal(ip, err)
			}
			if got, ok := store.Lookup(ip); !ok || got != name {
				t.Fatal(got, ok)
			}
		}
	}
	if err = store.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestNFS59TruncatedReply(t *testing.T) {
	q := new(D.Msg).SetQuestion("loop.test.", D.TypeA)
	var frame bytes.Buffer
	if err := transport.WriteMessage(&frame, q.Id, nfDNSReply(q)); err != nil {
		t.Fatal(err)
	}
	if _, err := transport.ReadMessage(bytes.NewReader(frame.Bytes()[:frame.Len()-1])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	a, err := transport.ReadMessage(&frame)
	if err != nil || a.Id != q.Id {
		t.Fatal(a, err)
	}
}
