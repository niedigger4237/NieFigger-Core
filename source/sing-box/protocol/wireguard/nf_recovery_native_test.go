package wireguard

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestNFRecoveryNativeWireGuardAdmission(t *testing.T) {
	w := &Endpoint{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.RecoverNetwork(ctx); !errors.Is(err, context.Canceled) { t.Fatal(err) }
	if err := w.RecoverNetwork(t.Context()); !errors.Is(err, net.ErrClosed) { t.Fatal(err) }
	w.started.Store(true)
	ctx = adapter.WithAndroidNetworkRefresh(t.Context(), adapter.AndroidNetworkRefresh{})
	if err := w.RecoverNetwork(ctx); err != nil { t.Fatal(err) }
}
