package masque

import (
	"context"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type nfRecoveryMasqueClient struct {
	tunnelClient
	resets int
}

func (c *nfRecoveryMasqueClient) ResetNetwork() { c.resets++ }

func TestNFMasqueNativeRecoveryContract(t *testing.T) {
	w := &Outbound{ctx: t.Context(), await: make(chan struct{})}
	if err := w.RecoverNetwork(t.Context()); !errors.Is(err, adapter.ErrNativeRecoveryNotReady) { t.Fatal(err) }
	close(w.await)
	if err := w.RecoverNetwork(t.Context()); !errors.Is(err, adapter.ErrNativeRecoveryUnsupported) { t.Fatal(err) }
	c := &nfRecoveryMasqueClient{}
	w.client = c
	if err := w.RecoverNetwork(t.Context()); err != nil || c.resets != 1 { t.Fatal("local reset failed", err) }
	ctx := adapter.WithAndroidNetworkRefresh(t.Context(), adapter.AndroidNetworkRefresh{})
	if err := w.RecoverNetwork(ctx); err != nil || c.resets != 1 { t.Fatal("DNS-only reset touched tunnel", err) }
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.RecoverNetwork(canceled); !errors.Is(err, context.Canceled) || c.resets != 1 { t.Fatal("canceled reset touched tunnel", err) }
}
