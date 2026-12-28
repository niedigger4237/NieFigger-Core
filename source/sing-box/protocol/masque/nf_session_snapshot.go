package masque

import "github.com/sagernet/sing-box/transport/masque"

const (
	OutboundSessionPending = "outbound_pending"
	OutboundSessionUnavailable = "outbound_unavailable"
	OutboundSessionUnsupported = "outbound_unsupported"
)

// SessionSnapshot exposes the published CONNECT-IP client's local state without
// waiting for registration, starting a tunnel, or opening a connection. The
// await channel is also the publication barrier for the client pointer.
func (w *Outbound) SessionSnapshot() masque.SessionSnapshot {
	if w == nil || w.ctx == nil {
		return masque.SessionSnapshot{State: OutboundSessionUnavailable}
	}
	if w.ctx.Err() != nil {
		return masque.SessionSnapshot{State: masque.SessionCancelled}
	}
	select {
	case <-w.await:
	default:
		return masque.SessionSnapshot{State: OutboundSessionPending}
	}
	if w.ctx.Err() != nil {
		return masque.SessionSnapshot{State: masque.SessionCancelled}
	}
	if w.client == nil {
		return masque.SessionSnapshot{State: OutboundSessionUnavailable}
	}
	client, ok := w.client.(interface {
		SessionSnapshot() masque.SessionSnapshot
	})
	if !ok {
		return masque.SessionSnapshot{State: OutboundSessionUnsupported}
	}
	return client.SessionSnapshot()
}
