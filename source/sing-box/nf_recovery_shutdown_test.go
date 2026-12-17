package box

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/route"
)

// Exercise the real Box.Close entry. No transport managers are installed;
// reset admission during a cleanup would panic if the shutdown gate were open.
func TestNFRecoveryBoxShutdownBeforeCleanup(t *testing.T) {
	scope := adapter.NewScope(t.Context(), nil)
	network := &route.NetworkManager{}
	cleanupCalls := 0
	scope.Add(func() error {
		cleanupCalls++
		if scope.Context().Err() != context.Canceled {
			t.Error("cleanup started before lifetime cancellation")
		}
		network.ResetNetwork(context.Background())
		return nil
	})
	instance := &Box{scope: scope, network: network}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if cleanupCalls != 1 {
		t.Fatalf("cleanup calls: %d", cleanupCalls)
	}
}
