# S22D — session diagnostic API compatibility

Baseline: `0e6e93cee7277063ff92f771e4fbceed96fd226c`.
S22C joint local CI: [52288281476 — PASS](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52288281476).

Acceptance gates:
- Preserve and rerun all S22C independent loopback regressions.
- Build and test libbox with MASQUE disabled, WireGuard disabled, and both disabled. Disabled registry constructors must reject unsupported profiles before creating a runtime outbound/endpoint. Both passive API methods remain present; an absent service remains explicitly unavailable.
- Generate Java bindings using the gobind v0.1.13 pin from `source/sing-box/Makefile`, Java package prefix `io.nekohasekai`, and the full previously tested diagnostic tag set. Validate exact generated methods, argument types and public diagnostic getter types, retaining a JSON contract report as a CI artifact.
- The binding-generation job is a host Java API contract check. It is not an Android AAR link, APK assembly, Android device test, or full production feature-matrix test. No dependency versions or application pins are changed.

Scope: diagnostic compatibility only. No network path transfer, routing change, external VPN configuration, or public exit claim.
CI result: pending.
