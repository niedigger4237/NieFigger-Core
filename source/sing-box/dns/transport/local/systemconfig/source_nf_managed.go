package systemconfig

import (
 "context"
 "net/netip"
 "strconv"
 "sync"
 "sync/atomic"
 "time"
 M "github.com/sagernet/sing/common/metadata"
)

type managedSourceKey struct{}
func WithManagedSource(ctx context.Context) context.Context { return context.WithValue(ctx, managedSourceKey{}, true) }
func isManagedSource(ctx context.Context) bool { enabled, _ := ctx.Value(managedSourceKey{}).(bool); return enabled }
func IsManagedSource(ctx context.Context) bool { return isManagedSource(ctx) }

type managedState struct {
 config *Config
 generation uint64
}
var managed atomic.Pointer[managedState]
var managedSequence atomic.Uint64
var emptyManaged = &Config{Ndots:1, Timeout:5*time.Second, Attempts:2}

// Wake all pending queries on a new immutable snapshot. The grace period is
// measured from the FIRST empty generation, never extended by empty updates.
const managedRecoveryGrace = time.Second
var managedRecovery struct {
 sync.Mutex
 changed chan struct{}
 emptySince time.Time
}

func SetManagedServers(servers []netip.AddrPort) {
 config := &Config{Ndots:1, Timeout:5*time.Second, Attempts:2}
 for _, server := range servers { config.Servers = append(config.Servers, M.SocksaddrFromNetIP(server)) }
 managedRecovery.Lock()
 defer managedRecovery.Unlock()
 if len(servers) != 0 { managedRecovery.emptySince = time.Time{} } else if managedRecovery.emptySince.IsZero() { managedRecovery.emptySince = time.Now() }
 managed.Store(&managedState{config:config, generation:managedSequence.Add(1)})
 if managedRecovery.changed != nil { close(managedRecovery.changed) }
 managedRecovery.changed = make(chan struct{})
}

// Wait only during a short handover, not during persistent unavailability
// (including strict Android Private DNS). No fallback and no stale endpoints.
func WaitManagedConfiguration(ctx context.Context) *Config {
 for {
  managedRecovery.Lock()
  config := managedConfiguration()
  since, changed := managedRecovery.emptySince, managedRecovery.changed
  managedRecovery.Unlock()
  if ctx.Err() != nil { return emptyManaged }
  if len(config.Servers) != 0 || since.IsZero() { return config }
  remaining := time.Until(since.Add(managedRecoveryGrace))
  if remaining <= 0 { return config }
  timer := time.NewTimer(remaining)
  select {
  case <-ctx.Done():
   timer.Stop()
   return emptyManaged
  case <-changed:
   timer.Stop()
  case <-timer.C:
   return managedConfiguration()
  }
 }
}
func managedConfiguration() *Config { if s := managed.Load(); s != nil { return s.config }; return emptyManaged }

// Process-local monotonic generation: returning to the same DNS endpoints
// never reuses the previous network's memory cache.
func ManagedEnvironment() []string {
 if s := managed.Load(); s != nil { return []string{"managed:"+strconv.FormatUint(s.generation,10)} }
 return []string{"managed:0"}
}
func ManagedCacheReady() bool {
 s := managed.Load()
 return s != nil && len(s.config.Servers) != 0
}
