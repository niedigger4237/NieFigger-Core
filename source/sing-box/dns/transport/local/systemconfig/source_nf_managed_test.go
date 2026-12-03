package systemconfig

import (
 "net/netip"
 "reflect"
 "testing"
)

func TestManagedCacheGeneration(t *testing.T) {
 defer SetManagedServers(nil)
 endpoints := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")}
 SetManagedServers(endpoints)
 first := ManagedEnvironment()
 if !ManagedCacheReady() { t.Fatal("expected available system DNS") }
 SetManagedServers(endpoints)
 second := ManagedEnvironment()
 if reflect.DeepEqual(first,second) { t.Fatal("same endpoints reused generation") }
 SetManagedServers(nil)
 if ManagedCacheReady() { t.Fatal("empty snapshot eligible for cache") }
 SetManagedServers(endpoints)
 if reflect.DeepEqual(first,ManagedEnvironment()) || reflect.DeepEqual(second,ManagedEnvironment()) { t.Fatal("old generation reused") }
}
