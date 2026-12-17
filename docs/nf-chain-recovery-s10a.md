# S10A — Universal chain recovery: lifecycle audit, pass 1

Audited core revision: `b07cdbb7b69f401622ec5f967fbc394cc60c2d98`.
Scope: NF Core's full Box, not NF Probe Lite. This document records static inspection, not a completed runtime or race audit.

## Existing common machinery

- `source/sing-box/adapter/outbound/manager.go`: startup sorts endpoints and outbounds together by Dependencies(), rejecting duplicate tags, missing dependencies and cycles. Startup stage ordering alone does not guarantee asynchronous transport readiness.
- `source/sing-box/common/dialer/detour.go`: explicit detour lookup errors are returned to TCP and UDP callers; no implicit default/direct fallback. sync.Once caches the resolved outbound for that dialer's lifetime. Live replacement with a cached detour needs separate validation; do not turn recovery into live replacement without a lifetime contract.
- `source/sing-box/adapter/lifecycle.go`: Scope provides cancellation and reverse cleanup. Start and Close can overlap outside the scope mutex; transport-specific publication and cleanup races need targeted tests.
- `source/sing-box/route/network.go`: interface update cancels the previous context and serializes updateInterface with resetRunAccess. ResetNetwork closes managed connections, then notifies endpoints, inbounds, and outbounds in separate loops; dynamic observers follow router/DNS reset. This is not a joint dependency-ordered reset, and it cannot await asynchronous endpoint recovery. Public ResetNetwork callers need separate concurrency inventory.
- `source/sing-box/adapter/nf_android_network_refresh.go`: explicit physical-change vs DNS-only refresh is already represented. Preserve it.

## Transport inventory (source-level, not runtime certification)

| Transport | Existing hook / readiness | Follow-up |
| --- | --- | --- |
| WireGuard/AWG | Start + PostStart; TransportReady; async InterfaceUpdated; native VPN RefreshAndroidNetwork; ROOT bind retry and handshake recovery | Keep DNS-only exclusion; distinguish local device readiness from remote handshake; coordinate nested detours without second device restart |
| MASQUE | Async PostStart, await publication; physical reset through ResetNetwork; DNS-only excluded | Verify reset/close race and session readiness after outer detour change |
| VLESS, VMess, Trojan | InterfaceUpdated closes transport, resets multiplex dialer | Test lazy reconnect per transport including XHTTP, and no duplicate reset |
| Shadowsocks | InterfaceUpdated resets multiplex dialer | Verify plugin and UDP/UoT paths |
| Hysteria2, TUIC | QUIC client CloseWithError on interface update | Verify new session after handover and dependency changes |
| NaiveProxy | Client starts in Start; CloseAllConnections on interface update | Verify native Cronet close/reconnect and supported detour/network combinations |
| SSH | Lazy connect under clientAccess; InterfaceUpdated and scope cleanup read clientConn without that lock | Candidate data race and stale client reuse; reproduce under race detector before changing |
| Mieru | PostStart publishes client under clientMu; early dial returns not-ready; scope clears client | No InterfaceUpdated method in inspected outbound.go; investigate library reset capability and Start/Close publication race |

Other registered transports, provider/group paths, Android service bridge, native libraries and existing tests still need inspection; do not claim universal support from this pass.

## S10 implementation boundaries

1. Inventory all reset callers, topology and transport-specific lifecycle contracts; distinguish physical handover, DNS-only refresh, network loss, shutdown and profile change. Verify actual app core pin before integration.
2. Design a generation-scoped, cancellable coordinator. Use existing dependency graph; do not infer order from config declarations. Only one recovery owner per affected chain; preserve standalone protocol mechanisms.
3. Prefer invalidation/reconnect of the affected session over full Box restart. Separate local readiness from remote reachability. Never block an earlier Start stage waiting for a later stage. Avoid unconditional background probes or restarting on every dial failure.
4. Bounded exponential backoff and cancellation; stale operations must not publish state or reset the replacement generation. Keep DNS refresh and routing semantics; no direct/default fallback. Validate cycles and missing dependencies, and retain supported TCP/UDP capability restrictions.
5. Test fake graph ordering, diamond/shared dependencies, DNS-only events, rapid Wi-Fi/LTE transitions, failure/cancellation, Start/Close races, hot switch, unsupported combinations, and no fallback. Run protocol-specific and race tests before integrating the full Android core, then verify VPN and ROOT TUN2SOCKS/BPF2SOCKS/TUN/MIXED on device.

No runtime code or network configuration is changed by this audit. Do not advance the app's core pin solely for this documentation.
