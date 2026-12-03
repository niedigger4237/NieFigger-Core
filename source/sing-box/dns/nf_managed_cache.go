package dns

import "github.com/sagernet/sing-box/adapter"

func managedDNSCacheReady(transport adapter.DNSTransport) bool {
	ready, ok := transport.(interface{ ManagedCacheReady() bool })
	return ok && ready.ManagedCacheReady()
}
