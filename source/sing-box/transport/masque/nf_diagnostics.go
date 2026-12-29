package masque

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
)

const (
	SessionNoSession  = "no_session"
	SessionConnecting = "connecting"
	SessionRetryWait  = "retry_wait"
	SessionPublished  = "session_published"
	SessionCancelled  = "cancelled"
	SessionSuspended  = "suspended"
	SessionTornDown   = "torn_down"
)

type SessionSnapshot struct {
	State                    string
	HTTPMajor                int
	PublishedAt              time.Time
	RetryAt                  time.Time
	ConsecutiveSetupFailures uint8
}

// One writer per dial. Only scalar values and the detached SETTINGS flag
// are copied to the tunnel. No callbacks, sockets or TLS state are retained.
type setupMeasurement struct {
	start, boundary setupStamp
	phase           string
	timings         adapter.NFMasqueTimings
	settings        *atomic.Bool
}

func (m *setupMeasurement) mark(phase string) {
	if m == nil {
		return
	}
	now := setupNow()
	ns := now.Sub(m.boundary).Nanoseconds()
	switch m.phase {
	case "tcp":
		m.timings.OuterNS = now.Sub(m.start).Nanoseconds()
		m.timings.TCPNS = ns
	case "udp":
		m.timings.OuterNS = now.Sub(m.start).Nanoseconds()
	case "quic":
		m.timings.QUICNS = ns // includes authentication, no separable TLS interval
	case "tls":
		m.timings.TLSNS = ns
	case "http_init":
		m.timings.HTTPInitNS = ns
	case "connect_ip":
		m.timings.ConnectIPNS = ns
	case "ready":
		m.timings.ReadyNS = ns
	}
	m.phase, m.boundary = phase, now
}

// All fields protected by stateMu. connectMu serializes dial callbacks.
// A reset clears running before any canceled attempt can publish a result.
type sessionDiagnostics struct {
	value          adapter.NFMasqueSessionDiagnostics
	started, ready setupStamp
	published      time.Time
	running        bool
	settings       *atomic.Bool
	previousReason string
	sequence       int64
}

func requestedHTTP(o TunnelOptions) string {
	if o.HTTP2Fallback != nil {
		return "auto"
	}
	if o.UseHTTP2 {
		return "h2"
	}
	return "h3"
}

func diagnosticError(err error, rsp *http.Response, phase string) string {
	if rsp != nil && rsp.StatusCode != http.StatusOK {
		return "http_rejected"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	}
	var cert *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var qerr *quic.TransportError
	// RFC 9000 CRYPTO_ERROR carries a TLS alert, not an HTTP or reachability error.
	if errors.As(err, &qerr) && qerr.ErrorCode >= 0x100 && qerr.ErrorCode <= 0x1ff {
		return "tls"
	}
	var alert tls.AlertError
	if phase == "tls" || errors.As(err, &cert) || errors.As(err, &authority) || errors.As(err, &alert) {
		return "tls"
	}
	if errors.Is(err, net.ErrClosed) {
		return "closed"
	}
	return "failed"
}

func (d *sessionDiagnostics) detached() {
	d.running = false
	d.published = time.Time{}
	d.settings = nil
	d.value.HTTPMajor = 0
	d.value.SessionID = 0
}

func (e *Tunnel) beginSetup(network context.Context) bool {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if network.Err() != nil || e.networkCtx != network {
		return false
	}
	d := &e.diagnostics
	d.started = setupNow()
	d.running = true
	d.value.RoundAttempts = 0
	d.settings = nil
	d.value.AttemptHTTP = 0
	d.value.FallbackReason = ""
	d.value.AutoState = ""
	d.value.ConnectStatus = 0
	d.value.Timings = adapter.NFMasqueTimings{}
	return true
}

func (e *Tunnel) beginAttempt(h2 bool) setupMeasurement {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	d := &e.diagnostics
	v := &d.value
	if d.running {
		v.Attempts++
		v.RoundAttempts++
		v.AttemptHTTP = 3
		if h2 {
			v.AttemptHTTP = 2
		}
		if e.options.HTTP2Fallback != nil {
			switch {
			case !h2:
				v.AutoState = "primary"
			case v.RoundAttempts > 1:
				v.AutoState = "fallback"
			default:
				v.AutoState = "sticky"
				v.FallbackReason = d.previousReason
			}
		}
		v.ConnectStatus = 0
		v.Timings = adapter.NFMasqueTimings{}
		d.settings = nil
	}
	now := setupNow()
	return setupMeasurement{start: now, boundary: now}
}

func (e *Tunnel) fallback(err error) {
	reason := diagnosticError(err, nil, "")
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if e.diagnostics.running {
		e.diagnostics.previousReason = reason
		e.diagnostics.value.FallbackReason = reason
	}
}

func (e *Tunnel) endAttempt(m *setupMeasurement, rsp *http.Response, err error) {
	m.timings.AttemptNS = setupNow().Sub(m.start).Nanoseconds()
	var category string
	if err != nil {
		category = diagnosticError(err, rsp, m.phase)
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	d := &e.diagnostics
	if !d.running {
		return
	}
	d.value.Timings = m.timings
	d.settings = m.settings
	if rsp != nil && rsp.StatusCode >= 100 && rsp.StatusCode <= 599 {
		d.value.ConnectStatus = int32(rsp.StatusCode)
	}
	if err != nil {
		d.value.LastError = category
		d.value.LastErrorStage = m.phase
	}
}

func (d *sessionDiagnostics) publish(rsp *http.Response) {
	d.running = false
	d.published = time.Now()
	d.ready = setupNow()
	d.sequence++
	d.value.SessionID = d.sequence
	// Both real connectors have verified ALPN and CONNECT 200 at this point.
	// Never derive the result from the requested transport or a sticky preference.
	if rsp.ProtoMajor == 2 || rsp.ProtoMajor == 3 {
		d.value.HTTPMajor = int32(rsp.ProtoMajor)
	} else {
		d.value.HTTPMajor = d.value.AttemptHTTP
	}
	d.value.Timings.SetupNS = d.ready.Sub(d.started).Nanoseconds()
}

// Each direction has exactly one packet pump. Its flag is private to that
// pump. Do not consult the clock or acquire an extra lock on later packets.
func (e *Tunnel) firstData(s *tunnelSession, read bool) {
	now := setupNow()
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if e.session != s || e.ctx.Err() != nil {
		return
	}
	d := &e.diagnostics
	ns := now.Sub(d.ready).Nanoseconds()
	if read {
		d.value.Timings.FirstReadNS = ns
	} else {
		d.value.Timings.FirstWriteNS = ns
	}
}

func (e *Tunnel) snapshotLocked() SessionSnapshot {
	if e.ctx != nil && e.ctx.Err() != nil {
		return SessionSnapshot{State: SessionCancelled}
	}
	s := SessionSnapshot{State: SessionNoSession, ConsecutiveSetupFailures: e.setupFailures}
	switch {
	case e.paused != nil:
		s.State = SessionSuspended
	case e.session != nil:
		s.State = SessionPublished
		s.HTTPMajor = int(e.diagnostics.value.HTTPMajor)
		s.PublishedAt = e.diagnostics.published
	case e.diagnostics.running:
		s.State = SessionConnecting
	case e.nextAttempt.After(time.Now()):
		s.State = SessionRetryWait
		s.RetryAt = e.nextAttempt
	}
	return s
}

func (e *Tunnel) SessionSnapshot() SessionSnapshot {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.snapshotLocked()
}

func (e *Tunnel) SessionDiagnostics() adapter.NFMasqueSessionDiagnostics {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	s := e.snapshotLocked()
	d := e.diagnostics.value
	d.Version = 2
	d.State = s.State
	d.Requested = requestedHTTP(e.options)
	d.HTTPMajor = int32(s.HTTPMajor)
	d.ConsecutiveSetupFailures = int32(s.ConsecutiveSetupFailures)
	if !s.PublishedAt.IsZero() {
		d.PublishedAtMillis = s.PublishedAt.UnixMilli()
	} else {
		d.SessionID = 0
	}
	if !s.RetryAt.IsZero() {
		d.RetryAtMillis = s.RetryAt.UnixMilli()
	}
	if flag := e.diagnostics.settings; flag != nil {
		d.LocalSettings = "not_observed"
		if flag.Load() {
			d.LocalSettings = "observed"
		}
	}
	return d
}

func (m *ManagedClient) SessionDiagnostics() adapter.NFMasqueSessionDiagnostics {
	d := adapter.NFMasqueSessionDiagnostics{Version: 2, Requested: m.requested}
	// expire and Close can hold mu while joining canceled I/O. Observers
	// must not wait for that work and must never call begin or resume.
	if !m.mu.TryLock() {
		d.State = "transition"
		return d
	}
	t := m.tunnel
	m.mu.Unlock()
	if m.ctx.Err() != nil {
		d.State = SessionCancelled
		d.CloseCompleted = m.released.Load()
		if d.CloseCompleted {
			d.CloseFailed = m.closeErr != nil
		}
		return d
	}
	if t == nil {
		d.State = SessionTornDown
		return d
	}
	return t.SessionDiagnostics()
}

func (m *ManagedClient) SessionSnapshot() SessionSnapshot {
	if !m.mu.TryLock() {
		return SessionSnapshot{State: "transition"}
	}
	t := m.tunnel
	m.mu.Unlock()
	if m.ctx.Err() != nil {
		return SessionSnapshot{State: SessionCancelled}
	}
	if t == nil {
		return SessionSnapshot{State: SessionTornDown}
	}
	return t.SessionSnapshot()
}
