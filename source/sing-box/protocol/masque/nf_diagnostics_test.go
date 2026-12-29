package masque

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/masque"
)

type diagnosticOutboundClient struct {
	tunnelClient
	reads int
}

func (c *diagnosticOutboundClient) SessionSnapshot() masque.SessionSnapshot {
	c.reads++
	return masque.SessionSnapshot{State: masque.SessionPublished, HTTPMajor: 3, PublishedAt: time.UnixMilli(1000)}
}

func (c *diagnosticOutboundClient) SessionDiagnostics() adapter.NFMasqueSessionDiagnostics {
	c.reads++
	return adapter.NFMasqueSessionDiagnostics{Version: 2, State: masque.SessionPublished, Requested: "auto", HTTPMajor: 3}
}

func TestNFMasqueOutboundDiagnostics(t *testing.T) {
	var w *Outbound
	if w.NFMasqueSessionStatus().State != OutboundSessionUnavailable {
		t.Fatal("nil receiver")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w = &Outbound{ctx: ctx, await: make(chan struct{})}
	w.options.AutoHTTP2 = true
	client := new(diagnosticOutboundClient)
	w.client = client
	for range 50 {
		if d := w.NFMasqueSessionDiagnostics(); d.State != OutboundSessionPending || d.HTTPMajor != 0 || d.Requested != "auto" {
			t.Fatal(d)
		}
	}
	if client.reads != 0 {
		t.Fatal("read before publication")
	}
	close(w.await)
	if v := w.NFMasqueSessionStatus(); v.HTTPMajor != 3 || v.PublishedAtMillis != 1000 || v.RetryAtMillis != 0 {
		t.Fatal(v)
	}
	if d := w.NFMasqueSessionDiagnostics(); d.Version != 2 || d.HTTPMajor != 3 || client.reads != 2 {
		t.Fatal(d)
	}
	cancel()
	if d := w.NFMasqueSessionDiagnostics(); d.State != masque.SessionCancelled || d.HTTPMajor != 0 || client.reads != 2 {
		t.Fatal(d)
	}
	other := &Outbound{ctx: t.Context(), await: make(chan struct{}), client: &nfRecoveryMasqueClient{}}
	close(other.await)
	if other.NFMasqueSessionDiagnostics().State != OutboundSessionUnsupported {
		t.Fatal("unrelated client")
	}
}
