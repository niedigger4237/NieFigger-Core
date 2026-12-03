package systemconfig

import (
 "context"
 "net/netip"
 "testing"
 "time"
)

func TestManagedRecoveryWaitsForNewSnapshot(t *testing.T) {
 defer SetManagedServers(nil)
 SetManagedServers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
 SetManagedServers(nil)
 result := make(chan *Config, 1)
 ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
 defer cancel()
 go func() { result <- WaitManagedConfiguration(ctx) }()
 select {
 case <-result: t.Fatal("empty snapshot returned before recovery")
 case <-time.After(20*time.Millisecond):
 }
 SetManagedServers([]netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:53")})
 select {
 case config := <-result:
  if config != managedConfiguration() || len(config.Servers) != 1 { t.Fatal("did not use new snapshot") }
 case <-ctx.Done(): t.Fatal("did not wake on new snapshot")
 }
}

func TestManagedRecoveryCancellationAndExpiredGrace(t *testing.T) {
 defer SetManagedServers(nil)
 SetManagedServers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
 SetManagedServers(nil)
 ctx, cancel := context.WithCancel(context.Background())
 cancel()
 if len(WaitManagedConfiguration(ctx).Servers) != 0 { t.Fatal("cancelled query used DNS") }
 managedRecovery.Lock()
 managedRecovery.emptySince = time.Now().Add(-2*managedRecoveryGrace)
 first := managedRecovery.emptySince
 managedRecovery.Unlock()
 SetManagedServers(nil)
 managedRecovery.Lock()
 unchanged := managedRecovery.emptySince.Equal(first)
 managedRecovery.Unlock()
 if !unchanged { t.Fatal("empty update extended recovery window") }
 if len(WaitManagedConfiguration(context.Background()).Servers) != 0 { t.Fatal("expired grace selected stale DNS") }
}
