//go:build !windows

package local

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
	mDNS "github.com/miekg/dns"
)

func TestNFPatch0018ManagedLocalNoFallback(t *testing.T) {
	systemconfig.SetManagedServers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
	systemconfig.SetManagedServers(nil)
	defer systemconfig.SetManagedServers(nil)
	ctx := systemconfig.WithManagedSource(context.Background())
	tr := &Transport{ctx: ctx, configSource: systemconfig.NewSource(ctx)}
	defer tr.configSource.Close()
	message := new(mDNS.Msg).SetQuestion("test.example.", mDNS.TypeA)
	stale := systemconfig.NewSource(context.Background())
	defer stale.Close()
	queryCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	tr.exchangeAsync(queryCtx, message, stale.Configuration(), message.Question[0].Name, func(_ *mDNS.Msg, err error) {
		result <- err
	})
	select {
	case err := <-result:
		t.Fatalf("empty managed DNS did not wait: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) { t.Fatal(err) }
	case <-time.After(2*time.Second):
		t.Fatal("managed wait did not cancel")
	}
	tr.exchangeWithConfiguration(ctx, message, tr.configSource.Configuration(), message.Question[0].Name, func(_ *mDNS.Msg, err error) {
		if err == nil || !strings.Contains(err.Error(), "system DNS unavailable") { t.Fatalf("unexpected error: %v", err) }
	})
}
