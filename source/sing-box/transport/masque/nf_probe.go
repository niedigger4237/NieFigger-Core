package masque

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// ProbeObservation is supplied by the owner of an isolated probe. Capture
// SessionID after the tunneled DNS step, before starting HTTPS. Never send
// headers, URLs, addresses, errors, request bodies or credentials here.
type ProbeObservation struct {
	SessionID      int64
	DNS            time.Duration
	DNSPassed      bool
	HTTPS          time.Duration
	HTTPStatus     int
	HTTPSCompleted bool
}

// ProbeReport is a detached value. The owner can retain this across Close
// and obtain CloseCompleted and CloseFailed from a fresh SessionDiagnostics.
type ProbeReport struct {
	Session    adapter.NFMasqueSessionDiagnostics `json:"session"`
	DNSNS      int64                              `json:"dns_ns,omitempty"`
	HTTPSNS    int64                              `json:"https_ns,omitempty"`
	HTTPStatus int                                `json:"http_status,omitempty"`
	Outcome    string                             `json:"outcome"`
}

// ProbeDiagnostics correlates caller observations with the published session.
// It does not perform or bypass any probe. A caller must supply measurements
// from the same tunnel, including a complete authenticated HTTPS response.
func (t *Tunnel) ProbeDiagnostics(o ProbeObservation) ProbeReport {
	r := ProbeReport{Session: t.SessionDiagnostics(), Outcome: "unavailable"}
	if o.DNS > 0 {
		r.DNSNS = o.DNS.Nanoseconds()
	}
	if o.HTTPS > 0 {
		r.HTTPSNS = o.HTTPS.Nanoseconds()
	}
	if o.HTTPStatus >= 100 && o.HTTPStatus <= 599 {
		r.HTTPStatus = o.HTTPStatus
	}
	switch {
	case o.DNS <= 0:
	case !o.DNSPassed:
		r.Outcome = "dns_failed"
	case o.SessionID <= 0:
	case r.Session.State != SessionPublished || r.Session.SessionID != o.SessionID:
		r.Outcome = "session_changed"
	case o.HTTPS <= 0:
	case !o.HTTPSCompleted:
		r.Outcome = "https_failed"
	case r.HTTPStatus != 204:
		r.Outcome = "unexpected_status"
	default:
		r.Outcome = "verified"
	}
	return r
}
