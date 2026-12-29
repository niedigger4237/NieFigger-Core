//go:build with_gvisor

package masque

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type diagnosticDialer struct {
	nfConnectedUDPDialer
	udpError error
	blocked  chan struct{}
	tcp, udp atomic.Int32
}

func (d *diagnosticDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if network == "udp" {
		d.udp.Add(1)
		if d.blocked != nil {
			close(d.blocked)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if d.udpError != nil {
			return nil, d.udpError
		}
	} else {
		d.tcp.Add(1)
	}
	return d.nfConnectedUDPDialer.DialContext(ctx, network, dest)
}

func TestNFMasqueSessionDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		mode     string
		actual   int32
		auto     string
		attempts int32
	}{
		{"h2", 2, "", 1}, {"h3", 3, "", 1}, {"auto", 3, "primary", 1}, {"auto", 2, "fallback", 2},
	} {
		t.Run(fmt.Sprintf("%s-%d", tc.mode, tc.actual), func(t *testing.T) {
			options, packets, active := managedPeer(t, tc.actual == 2)
			dial := new(diagnosticDialer)
			options.Dialer = dial
			if tc.mode == "auto" {
				options.UseHTTP2 = false
				if tc.actual == 2 {
					options.HTTP2Fallback = options.Endpoint.(*net.TCPAddr)
					options.Endpoint = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
					dial.udpError = syscall.ENETUNREACH
				} else {
					options.HTTP2Fallback = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
				}
			}
			e, err := NewTunnel(t.Context(), log.NewNOPFactory().Logger(), options)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			// Passive reads do not start a device, connect, resolve, or populate results.
			for range 100 {
				d := e.SessionDiagnostics()
				if d.State != SessionNoSession || d.Requested != tc.mode || d.Attempts != 0 || d.HTTPMajor != 0 || d.Timings.SetupNS != 0 {
					t.Fatalf("initial: %+v", d)
				}
			}
			if dial.tcp.Load()+dial.udp.Load() != 0 {
				t.Fatal("probe on read")
			}
			if err = e.Start(true); err != nil {
				t.Fatal(err)
			}
			waitManaged(t, func() bool { return e.SessionDiagnostics().State == SessionPublished })
			d := e.SessionDiagnostics()
			v := e.SessionSnapshot()
			a := d.Timings
			if d.Version != 2 || d.HTTPMajor != tc.actual || d.Requested != tc.mode || d.AutoState != tc.auto || d.ConnectStatus != 200 ||
				d.RoundAttempts != tc.attempts || d.Attempts != int64(tc.attempts) || d.SessionID != 1 || d.PublishedAtMillis != v.PublishedAt.UnixMilli() ||
				v.HTTPMajor != int(tc.actual) || v.State != SessionPublished {
				t.Fatalf("published: %+v", d)
			}
			if a.SetupNS < a.AttemptNS || a.AttemptNS <= 0 || a.OuterNS <= 0 || a.HTTPInitNS <= 0 || a.ConnectIPNS <= 0 || a.ReadyNS <= 0 ||
				a.FirstWriteNS != 0 || a.FirstReadNS != 0 {
				t.Fatalf("timing: %+v", a)
			}
			if tc.actual == 2 {
				if a.TCPNS <= 0 || a.TLSNS <= 0 || a.QUICNS != 0 || d.LocalSettings != "" {
					t.Fatalf("H2: %+v", d)
				}
			} else {
				if a.QUICNS <= 0 || a.TLSNS != 0 || a.TCPNS != 0 || dial.tcp.Load() != 0 {
					t.Fatalf("H3: %+v", d)
				}
				waitManaged(t, func() bool { return e.SessionDiagnostics().LocalSettings == "observed" })
			}
			if tc.attempts == 2 && (d.FallbackReason != "unreachable" || d.LastError != "unreachable" || d.LastErrorStage != "udp") {
				t.Fatalf("fallback: %+v", d)
			}
			b, _ := json.Marshal(d)
			if strings.Contains(string(b), "first_read_ns") || strings.Contains(string(b), "127.0.0.1") {
				t.Fatal("invented time or leaked address")
			}
			conn, err := e.DialContext(t.Context(), "udp", managedTarget)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err = conn.Write([]byte{23}); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-packets:
				if got != 23 {
					t.Fatal("wrong packet")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no payload")
			}
			waitManaged(t, func() bool { return e.SessionDiagnostics().Timings.FirstWriteNS > 0 })
			b, _ = json.Marshal(e.SessionDiagnostics())
			t.Logf("NF69 %s", b)
			obs := ProbeObservation{SessionID: 1, DNS: time.Millisecond, DNSPassed: true, HTTPS: time.Second, HTTPStatus: 204, HTTPSCompleted: true}
			if e.ProbeDiagnostics(ProbeObservation{}).Outcome != "unavailable" || e.ProbeDiagnostics(obs).Outcome != "verified" {
				t.Fatal("missing probe evidence")
			}
			bad := obs
			bad.HTTPSCompleted = false
			if e.ProbeDiagnostics(bad).Outcome != "https_failed" {
				t.Fatal("partial result accepted")
			}
			bad = obs
			bad.DNSPassed = false
			if e.ProbeDiagnostics(bad).Outcome != "dns_failed" {
				t.Fatal("DNS failure accepted")
			}
			bad = obs
			bad.HTTPStatus = 403
			if e.ProbeDiagnostics(bad).Outcome != "unexpected_status" {
				t.Fatal("rejection accepted")
			}
			e.ResetNetwork()
			waitManaged(t, func() bool { return e.SessionDiagnostics().SessionID == 2 })
			d = e.SessionDiagnostics()
			if e.ProbeDiagnostics(obs).Outcome != "session_changed" || d.Timings.FirstWriteNS != 0 || d.RoundAttempts != 1 ||
				d.Attempts != int64(tc.attempts)+1 || d.HTTPMajor != tc.actual {
				t.Fatalf("reconnect: %+v", d)
			}
			if tc.attempts == 2 && (d.AutoState != "sticky" || d.FallbackReason != "unreachable" || dial.udp.Load() != 1) {
				t.Fatalf("sticky: %+v", d)
			}
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					for range 50 {
						_ = e.SessionDiagnostics()
						_ = e.SessionSnapshot()
					}
					_ = e.Close()
				})
			}
			wg.Wait()
			waitManaged(t, func() bool { return active.Load() == 0 })
			d = e.SessionDiagnostics()
			if d.State != SessionCancelled || !d.CloseCompleted || d.HTTPMajor != 0 || d.SessionID != 0 {
				t.Fatalf("retired: %+v", d)
			}
		})
	}
}

func TestNFMasquePassiveBlockedSetup(t *testing.T) {
	opt, _, _ := managedPeer(t, false)
	dial := &diagnosticDialer{blocked: make(chan struct{})}
	opt.Dialer = dial
	e, err := OpenTunnel(t.Context(), log.NewNOPFactory().Logger(), opt)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	nfWait(t, dial.blocked)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			d := e.SessionDiagnostics()
			if d.State != SessionConnecting || d.HTTPMajor != 0 || d.AttemptHTTP != 3 || d.Attempts != 1 || d.Timings.SetupNS != 0 {
				t.Error("not pending")
				return
			}
		}
	}()
	nfWait(t, done)
	if dial.udp.Load() != 1 {
		t.Fatal("extra dial")
	}
	_ = e.Close()
	d := e.SessionDiagnostics()
	if d.HTTPMajor != 0 || d.LastError != "cancelled" || !d.CloseCompleted {
		t.Fatalf("close: %+v", d)
	}
}

type diagnosticLogger struct {
	logger.ContextLogger
	leaked atomic.Bool
}

func (l *diagnosticLogger) capture(args ...any) {
	s := fmt.Sprint(args...)
	for _, secret := range []string{"auth-secret", "Authorization", "token-private", "127.0.0.1"} {
		if strings.Contains(s, secret) {
			l.leaked.Store(true)
		}
	}
}
func (l *diagnosticLogger) DebugContext(_ context.Context, args ...any)  { l.capture(args...) }
func (l *diagnosticLogger) InfoContext(_ context.Context, args ...any)   { l.capture(args...) }
func (l *diagnosticLogger) NoticeContext(_ context.Context, args ...any) { l.capture(args...) }
func (l *diagnosticLogger) ErrorContext(_ context.Context, args ...any)  { l.capture(args...) }

func TestNFMasqueFailureDiagnostics(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		opt, _, _ := managedPeer(t, h2)
		opt.TLSConfig, _ = nfTLS(t) // different authenticated peer key
		opt.ReconnectDelay = time.Minute
		d := new(diagnosticDialer)
		opt.Dialer = d
		if !h2 {
			opt.HTTP2Fallback = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
		}
		e, err := OpenTunnel(t.Context(), log.NewNOPFactory().Logger(), opt)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		waitManaged(t, func() bool { return e.SessionDiagnostics().State == SessionRetryWait })
		v := e.SessionDiagnostics()
		if v.Attempts != 1 || v.HTTPMajor != 0 || v.RetryAtMillis == 0 || v.FallbackReason != "" || v.LastError != "tls" || v.Timings.SetupNS != 0 ||
			(!h2 && d.tcp.Load() != 0) {
			t.Fatalf("wrong pin: %+v", v)
		}
		_ = e.Close()
	}
	opt, _, _ := managedPeer(t, false)
	opt.Dialer = &diagnosticDialer{udpError: errors.New("Authorization: auth-secret token-private")}
	logs := &diagnosticLogger{ContextLogger: log.NewNOPFactory().Logger()}
	e, err := OpenTunnel(t.Context(), logs, opt)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	waitManaged(t, func() bool { return e.SessionDiagnostics().State == SessionRetryWait })
	raw, _ := json.Marshal(e.SessionDiagnostics())
	logs.capture(string(raw))
	_ = e.Close()
	if logs.leaked.Load() {
		t.Fatal("diagnostics leaked data")
	}
}

func TestNFMasqueManagedSnapshots(t *testing.T) {
	o, _, _ := managedPeer(t, true)
	m, err := NewManagedClient(t.Context(), log.NewNOPFactory().Logger(), o, time.Hour, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	waitManaged(t, func() bool { return m.SessionDiagnostics().State == SessionPublished })
	advanceMasque(t, m)
	if d := m.SessionDiagnostics(); d.State != SessionSuspended || d.HTTPMajor != 0 {
		t.Fatal(d)
	}
	advanceMasque(t, m)
	for range 100 {
		if d := m.SessionDiagnostics(); d.State != SessionTornDown || d.Requested != "h2" || m.Usage().Built {
			t.Fatal("observer rebuilt tunnel", d)
		}
	}
	_ = m.Close()
	if !m.SessionDiagnostics().CloseCompleted {
		t.Fatal("missing completion")
	}
}

func TestNFMasqueConcurrentSessionReads(t *testing.T) {
	opt, _, active := managedPeer(t, false)
	dial := new(diagnosticDialer)
	opt.Dialer = dial
	e, err := NewTunnel(t.Context(), log.NewNOPFactory().Logger(), opt)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	done := make(chan *tunnelSession, 16)
	for range cap(done) {
		go func() {
			s, _ := e.getSession()
			done <- s
		}()
	}
	var first *tunnelSession
	for range cap(done) {
		select {
		case s := <-done:
			if s == nil || first != nil && first != s {
				t.Fatal("split session")
			}
			first = s
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if d := e.SessionDiagnostics(); d.SessionID != 1 || d.Attempts != 1 || d.HTTPMajor != 3 || dial.udp.Load() != 1 {
		t.Fatalf("duplicate setup: %+v", d)
	}
	_ = e.Close()
	waitManaged(t, func() bool { return active.Load() == 0 })
}
