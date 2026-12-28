package masque

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/masque"
)

func TestNFS21MasqueStatusConversion(t *testing.T) {
	published := time.UnixMilli(1800000000123)
	retry := time.UnixMilli(1800000004567)
	for _, tc := range []struct {
		name string
		in   masque.SessionSnapshot
		want adapter.NFMasqueSessionStatus
	}{
		{"no_session", masque.SessionSnapshot{State: masque.SessionNoSession}, adapter.NFMasqueSessionStatus{State: masque.SessionNoSession}},
		{"connecting", masque.SessionSnapshot{State: masque.SessionConnecting}, adapter.NFMasqueSessionStatus{State: masque.SessionConnecting}},
		{"h2", masque.SessionSnapshot{State: masque.SessionPublished, HTTPMajor: 2, PublishedAt: published}, adapter.NFMasqueSessionStatus{State: masque.SessionPublished, HTTPMajor: 2, PublishedAtMillis: published.UnixMilli()}},
		{"h3", masque.SessionSnapshot{State: masque.SessionPublished, HTTPMajor: 3, PublishedAt: published}, adapter.NFMasqueSessionStatus{State: masque.SessionPublished, HTTPMajor: 3, PublishedAtMillis: published.UnixMilli()}},
		{"retry", masque.SessionSnapshot{State: masque.SessionRetryWait, RetryAt: retry, ConsecutiveSetupFailures: 3}, adapter.NFMasqueSessionStatus{State: masque.SessionRetryWait, RetryAtMillis: retry.UnixMilli(), ConsecutiveSetupFailures: 3}},
		{"cancelled", masque.SessionSnapshot{State: masque.SessionCancelled}, adapter.NFMasqueSessionStatus{State: masque.SessionCancelled}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nfMasqueSessionStatus(tc.in); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestNFS21MasqueStatusUnavailableOutbound(t *testing.T) {
	var outbound *Outbound
	want := adapter.NFMasqueSessionStatus{State: OutboundSessionUnavailable}
	if got := outbound.NFMasqueSessionStatus(); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
