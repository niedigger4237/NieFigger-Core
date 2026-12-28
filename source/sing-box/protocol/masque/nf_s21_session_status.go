package masque

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/masque"
)

var _ adapter.NFMasqueSessionStatusProvider = (*Outbound)(nil)

// NFMasqueSessionStatus adapts the existing local snapshot for consumers that
// must not depend on the MASQUE transport package.
func (w *Outbound) NFMasqueSessionStatus() adapter.NFMasqueSessionStatus {
	return nfMasqueSessionStatus(w.SessionSnapshot())
}

func nfMasqueSessionStatus(snapshot masque.SessionSnapshot) adapter.NFMasqueSessionStatus {
	result := adapter.NFMasqueSessionStatus{
		State:                    snapshot.State,
		HTTPMajor:                int32(snapshot.HTTPMajor),
		ConsecutiveSetupFailures: int32(snapshot.ConsecutiveSetupFailures),
	}
	if !snapshot.PublishedAt.IsZero() {
		result.PublishedAtMillis = snapshot.PublishedAt.UnixMilli()
	}
	if !snapshot.RetryAt.IsZero() {
		result.RetryAtMillis = snapshot.RetryAt.UnixMilli()
	}
	return result
}
