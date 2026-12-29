# S10B.1 — dependency graph baseline and S10A.2 follow-up

Baseline: 250f1b3dce8ebbfebff2a27f9bb746ed122bc07b. No runtime changes.

## Follow-up source audit

- Registry includes direct, bridge, block, fallback, selector, URLTest, AutoSelect, SOCKS, HTTP, Shadowsocks, Snell, VMess, Trojan, Naive, Tor, SSH, ShadowTLS, VLESS, Mieru, AnyTLS, MASQUE, bond, failover, TrustTunnel, traffic/connection/bandwidth/rate wrappers, parser, and feature-gated QUIC/Sudoku registrations. Removed SSR and legacy WireGuard outbound are stubs. Registry presence alone is not evidence of Android build support.
- Snell has InterfaceUpdated calling client.Reset, plus scoped Close. AnyTLS initializes a reusable session client and registers Close, with no InterfaceUpdated in outbound.go. ShadowTLS has TCP-only adapter and no InterfaceUpdated in outbound.go. Do not restart clients without a tested lifecycle contract.
- Bond and Failover instantiate nested outbounds via UnsafeCreateOutbound, start children in Scope and expose References() (including child Dependencies), while the parent adapter Dependencies is empty. A flat manager graph cannot represent these child instances by tag alone; nested identity, reference semantics and reset propagation need dedicated tests. Do not equate DNS references with transport dependencies or use References blindly.
- Existing common/dialer/nf_chain_fail_closed_test.go checks TCP and UDP two-hop delegation, simulated inner/outer failure and recovery, and missing explicit detour without default calls. It is a dialer contract, not an end-to-end handover test.
- The existing nf-proton-tcp workflow tests WireGuard, fail-closed dialer, Mieru and MASQUE. It did not target adapter/outbound or trigger on route changes.

## Baseline tests added

Test the actual sortOutbounds used by manager.Initialize/Start. All 24 permutations of a diamond graph must produce dependency-first order, shared node exactly once, no input mutation. Missing dependency, self-cycle, multi-cycle and duplicate tags must reject the entire graph. The tests use synthetic nodes, no real sockets, no production behavior changes. Existing workflow gains a dedicated race test step and path filters for adapter/outbound and route. The race invocation is a CI check, not proof of runtime recovery safety.

## Next implementation boundary

Keep S10A.2 open until remaining optional transports, wrappers, providers, native signals and upstream diff are checked. S10B.1 starts with this test baseline only. After CI: design a graph snapshot with stable instance identity, explicit nested-child contract, generation cancellation, and separation of reset phases. Before changing ResetNetwork, reproduce concurrent public/monitor resets with deterministic fakes. Preserve existing Android pin and native recovery ownership. No changes to main, app, WP Toolkit, or production runtime.
