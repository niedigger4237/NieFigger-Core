package masque

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/masque"
)

const (
	OutboundSessionPending     = "outbound_pending"
	OutboundSessionUnavailable = "outbound_unavailable"
	OutboundSessionUnsupported = "outbound_unsupported"
)

var _ adapter.NFMasqueSessionStatusProvider = (*Outbound)(nil)
var _ adapter.NFMasqueSessionDiagnosticsProvider = (*Outbound)(nil)

// await publishes client. Never read the pointer earlier or block waiting
// for enrollment. Do not walk groups or try another outbound.
func (w *Outbound) diagnosticClient() (tunnelClient, string) {
	if w == nil || w.ctx == nil {
		return nil, OutboundSessionUnavailable
	}
	if w.ctx.Err() != nil {
		return nil, masque.SessionCancelled
	}
	select {
	case <-w.await:
	default:
		return nil, OutboundSessionPending
	}
	if w.ctx.Err() != nil {
		return nil, masque.SessionCancelled
	}
	if w.client == nil {
		return nil, OutboundSessionUnavailable
	}
	return w.client, ""
}

func (w *Outbound) SessionSnapshot() masque.SessionSnapshot {
	client, state := w.diagnosticClient()
	if state == "" {
		if c, ok := client.(interface{ SessionSnapshot() masque.SessionSnapshot }); ok {
			return c.SessionSnapshot()
		}
		state = OutboundSessionUnsupported
	}
	return masque.SessionSnapshot{State: state}
}

func (w *Outbound) NFMasqueSessionStatus() adapter.NFMasqueSessionStatus {
	s := w.SessionSnapshot()
	v := adapter.NFMasqueSessionStatus{State: s.State, HTTPMajor: int32(s.HTTPMajor), ConsecutiveSetupFailures: int32(s.ConsecutiveSetupFailures)}
	if !s.PublishedAt.IsZero() {
		v.PublishedAtMillis = s.PublishedAt.UnixMilli()
	}
	if !s.RetryAt.IsZero() {
		v.RetryAtMillis = s.RetryAt.UnixMilli()
	}
	return v
}

func (w *Outbound) NFMasqueSessionDiagnostics() adapter.NFMasqueSessionDiagnostics {
	client, state := w.diagnosticClient()
	if state == "" {
		if c, ok := client.(interface {
			SessionDiagnostics() adapter.NFMasqueSessionDiagnostics
		}); ok {
			return c.SessionDiagnostics()
		}
		state = OutboundSessionUnsupported
	}
	d := adapter.NFMasqueSessionDiagnostics{Version: 2, State: state}
	if w != nil && w.ctx != nil && !w.options.UseL4Proxy && state != OutboundSessionUnsupported {
		switch {
		case w.options.AutoHTTP2:
			d.Requested = "auto"
		case w.options.UseHTTP2:
			d.Requested = "h2"
		default:
			d.Requested = "h3"
		}
	}
	return d
}
