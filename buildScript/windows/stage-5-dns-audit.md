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


## 5A result and upstream comparison

General Windows CI 49476391485 succeeded (including uncached ./include package tests); Wintun CI 49476391479 all four jobs succeeded. Add explicit verbose DNS baseline step for per-test evidence.

Compared official SagerNet/sing-box v1.14.6 and Extended ec8956ae07d2c0103b19d56b02f0c798e802a68b with NF Core: local.go, source_windows.go, systemconfig/config.go and network_environment_windows.go are identical. Pinned sing-tun adc31e26d330 monitor_windows.go and monitor.go are identical; shared monitor has NF scheduling/close fencing. Windows default-interface selection currently samples IPv4 routes; the existing environment uses FNV64a over gateway/SSID/gateway MAC, not complete scoped admission. Upstream cache uses disk or memory; NF scoped client supports both and clear/generation fences.

## 5B.1 — Conservative identity model (pending CI)

Add Windows-only canonical SHA-256 physical snapshot model with explicitly complete dual-family sampling, unambiguous selected routes, adapter and network GUIDs, gateway IP and unicast MAC, canonical subnet prefixes and ordered DNS servers. Reject incomplete, missing or ambiguous data, loopback and legacy site-local DNS placeholders. Preserve DNS order, normalize address zones only within an already validated adapter, avoid volatile host addresses and interface indices. Tests cover equivalent snapshots, changed identities, missing families and unsafe input. This is a candidate model only, not a live observer or a proof of physical identity: native sampler must verify adapter type/ownership, actual routes, compartment, DNS provenance and neighbor state, and handle notification races, address/DNS changes and startup/shutdown before any cache admission. No runtime wiring; existing DNS behavior unchanged. A strict policy may decline persistence on some legitimate Windows networks.

References:
- https://github.com/SagerNet/sing-box/blob/v1.14.6/route/network_environment_windows.go
- https://github.com/SagerNet/sing-tun/blob/adc31e26d330/monitor_windows.go
- https://learn.microsoft.com/en-us/windows/win32/api/iptypes/ns-iptypes-ip_adapter_addresses_lh
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2
- https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyunicastipaddresschange


## 5B.1 result and 5B.2 initial native sampler

CI 49477311642 passed the verbose real DNS baseline and all 24 fingerprint scenarios; Wintun 49477267365 passed all four jobs. Original sing-tun monitor remains unchanged. Reuse its internal winipcfg wrappers via a Windows-only read-only helper to sample IPv4/IPv6 default routes and their interface metadata. Compare metric as uint64 sum of route and interface metric; reject equal-cost distinct paths and foreign non-hardware defaults. Exclude explicitly owned interfaces, validate LUID/index/compartment and gateway association, gather valid unicast prefixes and ordered DNS servers. Reuse upstream route/systemNeighborHardwareAddresses for gateway MAC. No active neighbor discovery, no network mutations, no CLI/cache wiring. Native CI may report unavailable due to virtual adapters, missing network GUID or neighbor entry; that is not positive evidence of a verified physical identity. Actual hardware and handover tests remain necessary. This initial sampler does not yet prove absence of policy routes, other adapter DNS influences, or races between snapshots; do not use as cache admission before 5B.3 and further audit.

References: https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2 ; https://learn.microsoft.com/en-us/windows/win32/api/iptypes/ns-iptypes-ip_adapter_addresses_lh ; https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2 .


## 5B.2 result and 5B.3 candidate observer

Windows CI 49478496224 passed six route selection cases and both positive native reads (underlay metadata and physical fingerprint); Wintun 49478496187 passed all four jobs.

Introduce a single-worker Windows candidate observer, subscribing to the existing sing-tun NetworkUpdateMonitor (no duplicate route/interface listeners) and the pinned winipcfg RegisterUnicastAddressChangeCallback. Invalidate synchronously when callbacks reach the observer, coalesce wake-ups, confirm two matching fingerprints separated by 150 ms and fence publication by generation. Poll every two seconds for DNS/neighbor changes not delivered by these callbacks; expire snapshots after five seconds, reject unknown/unstable states and unregister/join on close. The observer is not yet wired into production NetworkManager or cache admission. Polling does not provide immediate DNS-only detection; even native callbacks are asynchronous. Further policy-route, DNS provenance, interface ownership and live handover audit remains required. Tests cover transition, same-network recovery, missed notifications, stale in-flight results, unstable/expired snapshots, subscription failure and native registration/cleanup. No network mutations. Native success is evidence only for the runner environment, not a real Wi-Fi/Ethernet transition. References: pinned sing-tun internal/winipcfg/unicast_address_change_handler.go; https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyunicastipaddresschange ; https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-cancelmibchangenotify2 .


## 5B.3 result and 5C.1 prepared Windows storage

Windows CI 49479620398 and Wintun CI 49479620367 succeeded; all five observer test groups and existing WFP regressions passed.

Pinned bbolt 2ab7bd6d2bff uses the supplied OpenFile handle for LockFileEx and Windows memory mapping and has explicit MaxSize checks for Windows. Add an experimental separate Windows prepared-file backend under nf-windows-dns-cache-v1/cache.db, no CLI/Box activation. Require a canonical absolute drive-letter path on a fixed NTFS volume, walk single components with pinned handles and no delete sharing, inspect each opened object and reject reparse points. Validate dedicated directory and file owner and protected explicit allow-only DACL (current process user and LocalSystem), reject file hard links and oversized or trivially truncated file before bbolt, use 32 MiB cap and 200 ms lock timeout. No automatic creation, deletion or ACL repair. Tests cover actual private database restart/contended open, missing, public ACL, hard link, oversized, truncated, symlink and path aliases. Symlink test may skip if native creation unavailable. This is deliberately narrow and not a claim of full security against same-user/admin adversaries. Directory ACL, service identity and provisioning contract, intermediate reparse test, race audit, and memory fallback wiring remain to be completed. Existing Android path and legacy bbolt behavior unchanged.

References: https://github.com/SagerNet/bbolt/blob/2ab7bd6d2bff/bolt_windows.go ; https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatefile ; https://learn.microsoft.com/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information ; https://learn.microsoft.com/en-us/windows/desktop/api/Aclapi/nf-aclapi-getsecurityinfo .


## 5C.1 corrective validation

Wintun CI 49481504453 passed all four jobs. General Windows CI 49481504479 failed the positive private database restart test with native invalid parameter at NtCreateFile. The negative cases returned errors but did not establish the intended rejection cause. Microsoft documents explicit SYNCHRONIZE access for FILE_SYNCHRONOUS_IO_NONALERT; add it to the file DesiredAccess (directory access already includes it), report the failing component index/type, and require the exact expected policy rejection or STATUS_OBJECT_NAME_NOT_FOUND in negative tests. Preserve all checks and original bbolt limits. Correction is a hypothesis until native CI passes. Do not activate or provision storage yet.


## 5C.1 verified and 5C.2 explicit provisioning

General CI 49482837588 passed positive private NTFS bbolt restart and native lock contention and all seven exact negative reasons with no skips; Wintun CI 49482837558 all four jobs passed. Add an explicit, not yet wired, provisioning operation that reuses the pinned relative path walk. It only creates the dedicated directory and empty database with explicit protected owner/user + LocalSystem DACL using FILE_CREATE, never FILE_OPEN_IF or overwrite. Existing metadata-valid files are left byte-for-byte unchanged; existing directory with missing file, missing parent, unsafe ACL or reparse is rejected. No implicit recovery after partial creation. Caller must supply app-controlled parent and use the same process identity; service installation and recovery contract remain future work. Tests verify real initial create/reopen, idempotency, data retention, missing file and parent refusal, corrupt file preservation and intermediate/dedicated directory reparse rejection. Symlink tests explicitly skip only when the OS cannot create the fixture. No change to legacy or Android cache admission; no activation in CLI/Box. Pending CI.


## 5C.2 corrective read-only preflight

General CI 49483996471 passed provisioning, idempotency, existing-record preservation and both directory reparse checks, but failed corrupt-file preservation: pinned bbolt Windows mmap calls Truncate before validating meta pages. Wintun CI 49483996499 passed all four jobs. Hold an exclusive-share validated database handle (ancestors retain prior sharing), perform read-only bbolt open and full integrity check through a read-only duplicate of that handle on nonempty files, then explicitly release the pinned bbolt read-only byte-range lock before closing the duplicate and opening writable bbolt on the original handle. No pathname reopen; concurrent independent file opens cannot write between validation and admission. An empty explicitly provisioned file can initialize normally. Failed validation closes original and duplicate, returns a specific corruption error and never attempts writable open. Tests require exact corruption rejection and byte-for-byte preservation, check exclusive sharing before and after preflight, and positive writable reopen. Existing ACL/reparse/link/size checks unchanged. Sharing contention now fails immediately rather than relying solely on bbolt timeout. Native CI pending; no claim of protection against arbitrary same-user/admin tampering or all malformed database resource-exhaustion cases.


## 5C.2 verified and 5D.1 CacheFile lifecycle adapter

Windows CI 49489421740 and Wintun CI 49489421750 passed. Native logs confirmed unchanged corrupt database and exclusive ownership across read-only preflight and writable reopen. Add explicit Windows-only EnableOptionalWindowsDNS admission, called before initialization only, requiring DNS-only flags, canonical dedicated path, no disabled expiration or ROOT mode. It selects the prepared Windows opener via a separate callback; shares optional disk failure, max-size fence, pending queue, drain and clear logic while preserving Android opener and namespace. Windows records use a distinct suffix `\\x02nf-windows-v1:<64 lowercase hex>`; refuse unscoped/Android/malformed names on load and sync/async save. Scope shape is not proof of identity; full config + network digest generation is future work. Start fallback disables disk without file creation/recovery; injected runtime failure stops disk access and pending writes. Tests cover real CacheFile lifecycle, restart, async drain, profile clear, synthetic size-limit error, startup failures and recovery, runtime failure and incompatible settings. No JSON/Box/CLI activation, no claim of actual L1/L2 DNS integration yet. Future activation must explicitly reject general-cache fallback for the dedicated path and ensure no unrelated services write into this database. Pending native CI.


## 5D.1 verified and 5D.2 candidate config and DNS client namespace

Windows CI 49491177133 and Wintun 49491177182 all five jobs passed. Real CacheFile lifecycle, fallback and runtime failure regressions passed. Add WindowsConfigRuleScope (effective raw config SHA-256 with separate domain; no Android credential normalization), reuse actual loaded local rule digest tracker, WindowsCombinedScope and WindowsContext requiring known nonzero physical generation and two valid 64 lowercase hex fingerprints. First candidate admits direct egress only, rejects dynamic providers/services/HTTP clients/endpoints, remote rule sets, custom certificate config, Clash API and incompatible cache flags. This is intentionally not a full proxy/config admission policy; actual external file dependencies, dynamic rule/egress behavior and physical route/DNS provenance must be audited before widening or production activation. Add explicit Windows namespace option to DNS client cache keys and fence cross-platform keys; preserve default Android and legacy names. Add common/nfdnsscope package and original rule tracker tests to native Windows CI. Tests cover stable and changed config/SRS/network, incomplete and live reload, unknown generation, platform key separation and stale writes. No JSON/Box/CLI activation yet, no claim of live L1/L2 integration. Pending CI.


## 5D.2 verified and 5D.3 initial experimental Box activation

Windows CI 49492779439 and Wintun 49492779529 passed; native logs confirm config/loaded-rule scopes and platform namespace. Add explicit dns.nf_windows_persistent_dns, rejected on non-Windows, disabled by default. Initial activation accepts only one literal loopback UDP/TCP server with explicit direct detour, no inbounds/TUN, DNS rules, external routing options, endpoints, dynamic APIs or TLS dependencies. Serialize actual parsed options for configuration digest, not caller-supplied stale RawMessage. Install separate scope provider before DNS router creation; start observer after existing network monitor, invalidate on suspend/resume, close with network scope; unknown context bypasses both scoped cache levels. Select prepared CacheFile backend explicitly, reserve dedicated directory from legacy opens, never auto-provision on runtime start. Expose explicit Windows preparation function for eventual CLI/app provisioning. Initial Box regression covers incompatible config rejection, missing storage fallback, real loopback exchange and prepared database lifecycle, reserved path protection. It does not yet require a positive physical cache hit or prove real handover. Full L1/L2 and CLI invocation/provisioning tests next; TUN, proxies, policy routes, DNS provenance and external file dependencies remain gated. Pending CI.


## 5D.3 verified and 5D.4 positive native Box L1/L2 regression

Windows CI 49499641497 and Wintun CI 49499641608 all five jobs succeeded. The native include suite passed (non-verbose); route logs confirm positive native observer and fingerprint. Extend the real loopback Box regression with exact upstream query deltas, controlled answer changes, positive combined scope requirement (8s, no skip), generation checks around exchanges, RAM-only hit with unavailable database, cold/warm hit, independent Box warm restart with zero upstream requests, changed effective config isolation, original scope reuse, clear and refreshed disk restart. Log each positive case explicitly; include Box test in verbose workflow step. No production changes, no TUN or proxy activation, no simulated native network handover; loopback fixture is controlled by the test, not a guarantee of cache safety for arbitrary mutable local resolvers. Pending CI.


## 5D.4 verified and 5D.5a controlled power/handover fence

Windows CI 49501429029 and Wintun CI 49501428833 passed all five jobs. Verbose native Box regression confirmed RAM-only hit without storage, cold/warm query counts, zero upstream requests across restart, changed config namespace isolation and clear/restart. Initial loopback/direct integration only. Serialize WindowsDNSContext snapshot, suspend/resume, attach and terminal close using a mutex; detach and mark permanently closed before joining observer, reject late attach or power event. No OS route changes. Controlled observer tests exercise A-B-unknown-A, same-network resume, unknown/suspended context despite a valid internal sample, stale in-flight sample on resume and no revival after close. Native CI pending. These are injected state transitions, not actual Wi-Fi/Ethernet switch or sleep. Real handover remains a manual gate on an independently controlled Windows host: record baseline combined scope and query counts, switch Wi-Fi/Ethernet, disconnect/reconnect, sleep/resume, and verify unknown context bypasses caches, changed identity misses previous scope and unchanged compatible identity may reuse disk only after stabilization. Do not change host routes or sleep GitHub-hosted runners. Physical identity completeness (LUID/neighbor, more-specific routes, suffix/NRPT and resolver provenance), TUN and proxy admission, and explicit CLI provisioning remain outstanding.
