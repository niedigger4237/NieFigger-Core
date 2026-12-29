package masque

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	h3qlog "github.com/sagernet/quic-go/http3/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

// Delay the asynchronous client control stream before SETTINGS is recorded.
// No production hook, clock sleep, or peer SETTINGS barrier on the CONNECT path.
type delayedSettings struct {
	*h3SetupTrace
	gate   chan struct{}
	events atomic.Int32
}
type delayedRecorder struct {
	qlogwriter.Recorder
	owner *delayedSettings
}

func (d *delayedSettings) AddProducer() qlogwriter.Recorder {
	return delayedRecorder{d.h3SetupTrace.AddProducer(), d}
}
func (r delayedRecorder) RecordEvent(ev qlogwriter.Event) {
	if f, ok := ev.(h3qlog.FrameCreated); ok {
		switch f.Frame.Frame.(type) {
		case h3qlog.SettingsFrame, *h3qlog.SettingsFrame:
			<-r.owner.gate
			r.owner.events.Add(1)
		}
	}
	r.Recorder.RecordEvent(ev)
}

func TestNFMasqueLateSettings(t *testing.T) {
	conf, cert := nfTLS(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	peerSawSettings := make(chan struct{})
	server := http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}, EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "CONNECT" || r.Proto != "cf-connect-ip" || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
				w.WriteHeader(400)
				return
			}
			peer := w.(interface{ ReceivedSettings() <-chan struct{} })
			proxy := connectip.Proxy{}
			c, err := proxy.Proxy(w, &connectip.Request{})
			if err != nil {
				return
			}
			defer c.Close()
			select {
			case <-r.Context().Done():
				return
			case <-peer.ReceivedSettings():
				close(peerSawSettings)
			}
			b := make([]byte, 65535)
			n, err := c.ReadPacket(b, true)
			if err == nil {
				_, _ = c.WritePacket(b[:n])
			}
			<-r.Context().Done()
		})}
	defer server.Close()
	go func() { _ = server.Serve(udp) }()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, observed := withH3SetupTrace(nil)
	trace := &delayedSettings{h3SetupTrace: observed, gate: make(chan struct{})}
	release := sync.OnceFunc(func() { close(trace.gate) })
	defer release()
	stop := context.AfterFunc(ctx, release)
	defer stop()
	cfg := tunnelQUICConfig(0, 0)
	cfg.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
	closer, c, rsp, err := connectTunnel(ctx, nfConnectedUDPDialer{}, conf, cfg, "https://localhost", udp.LocalAddr(), false, nil, nil)
	if err != nil || rsp.StatusCode != 200 {
		t.Fatal("CONNECT", err)
	}
	defer closer.Close()
	defer c.Close()
	defer release()
	trace.stop()
	atReady := trace.summary("connect_ready", nil)
	if !strings.Contains(atReady, "settings_created=0") || trace.events.Load() != 0 || trace.localSettings.Load() {
		t.Fatal("not delayed")
	}
	release()
	nfWait(t, peerSawSettings)
	cleanup := context.AfterFunc(ctx, func() { _ = closer.Close() })
	defer cleanup()
	if _, err = c.WritePacket(nfPacket(false)); err != nil {
		t.Fatal(err)
	}
	pkt, err := c.ReadPacket()
	if err != nil || len(pkt) != 28 || pkt[8] != 62 || trace.events.Load() != 1 {
		t.Fatal("missing echo or duplicate event", err)
	}
	if trace.summary("connect_ready", nil) != atReady {
		t.Fatal("frozen setup changed")
	}
	if !trace.localSettings.Load() {
		t.Fatal("late SETTINGS not observed after successful H3, peer receipt and echo")
	}
}
