package mieru

import (
	"context"
	"errors"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestNFDeferredOutboundReadiness(t *testing.T) {
	o := &Outbound{}
	dst := M.ParseSocksaddr("192.0.2.1:443")
	for _, network := range []string{"tcp", "udp"} {
		c, err := o.DialContext(t.Context(), network, dst)
		if c != nil || err == nil || err.Error() != "Mieru is not ready yet" {
			t.Fatalf("early %s dial: %v", network, err)
		}
	}
	if c, err := o.ListenPacket(t.Context(), dst); c != nil || err == nil || err.Error() != "Mieru is not ready yet" {
		t.Fatalf("early packet dial: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := o.DialContext(ctx, "tcp", dst); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled stream dial: %v", err)
	}
	if _, err := o.ListenPacket(ctx, dst); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled packet dial: %v", err)
	}
}
