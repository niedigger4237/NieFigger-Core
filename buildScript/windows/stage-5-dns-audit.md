# Stage 5 — Windows DNS and persistent DNS cache audit

Base: Windows branch 0d13c230e049bc6ab81970380320a920ddc517c1, Wintun CI 49473465442 passed all four jobs. Global IPv6/DNS/full-tunnel isolated VM execution remains a release gate.

## Existing implementation, verified in source

- `dns/transport/local/systemconfig/source_windows.go`: GetAdaptersAddresses with gateway/prefix flags; filters down/tunnel/no-gateway adapters, synthetic IPv6 site-local DNS and registered own interfaces; caches configuration for up to five seconds with monitor invalidation. This is upstream local DNS discovery, not Android managed DNS, and not proof of network-scoped persistence.
- `experimental/cachefile/cache.go` and `dns_cache.go`: ordinary bbolt store_dns, cache_id/transport/question namespace, TTL metadata, asynchronous writes with bounded queue, shutdown drain and clear barrier. Existing native Windows regressions cover DB transactions and scoped DNS client behavior.
- `cmd/sing-box/nf_persistent_dns.go` and `cmd_run.go`: Android ROOT config digest, actual local rule-set loader admission, static egress whitelist, physical fingerprint and generation. `common/androidcli/manageddns/client_stub.go` refuses managed/observe modes on Windows. `experimental/cachefile/nf_optional_root_dns_open_other.go` denies the dedicated Linux-prepared file. `dns/router.go` uses unknown scope when the opted-in provider is absent. Do not treat nf_root_persistent_dns as supported Windows persistence.
- `route/nf_dns_network_context.go`: process-local generation/fingerprint candidate, not a stable physical-network identifier. Do not persist it as a Windows network ID.

## 5A — Native Windows runtime baseline (pending CI)

Add TestNFWindowsDNSCacheBaseline in include: real Box lifecycle, private UDP DNS fixture, ordinary cache-file with two cache_id values, graceful close/reopen, upstream request counts and distinct answers, clear isolation, unsupported Android ROOT mode fails closed without altering existing file. No TUN/admin/OS DNS changes. The existing general Windows workflow runs ./include. This is a baseline, NOT Windows scoped persistence.

## Planned platform-specific implementation

5B — Windows network observer, deterministic versioned physical identity, fail closed when ambiguous, invalidate generations before publication; account for interface LUID/GUID, route/gateway and DNS changes, exclude owned TUN. Compare actual pinned sing-tun monitor implementation and Microsoft IP Helper APIs before coding. Use no guessed SSID or interface index alone. Test identical/different/unknown contexts and in-flight fencing.

5C — Dedicated Windows private cache storage. Define path and owner/DACL policy for eventual GUI/service identity, safe handle opening/reparse and hard-link rejection, size limit, no implicit recreation on corruption, lock contention fallback. Do not relax Linux owner/mode rules or mix Android and Windows stores. No use of ordinary legacy storage as a substitute for private network-scoped storage.

5D — Wire opt-in Windows provider into CLI and DNS router; preserve static config and rule-set scope checks, isolate Android options. Real cold/warm restart and physical transition tests, split DNS, TTL, clear, unknown context, unavailable/locked/invalid storage and recovery. Define user-visible behavior with native/local DNS, DoH/DoT, and network handover separately. No GUI yet.

References to verify during implementation: Microsoft GetAdaptersAddresses, GetBestRoute2, NotifyIpInterfaceChange, NotifyRouteChange2, Windows file security/reparse APIs; pinned sing-box/sing-tun source. No runtime code changed in 5A.
