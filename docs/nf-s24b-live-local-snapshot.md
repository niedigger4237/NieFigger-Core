# S24B — Live local MASQUE snapshot regression

S24A (commit `ca049f98727f1ed833e06d1220906220c71266c1`) passed [all five CI jobs](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52302531596). S24B closes a narrower evidence gap: prior MASQUE snapshot tests used a connector double, whereas the real authenticated loopback HTTP/2 and HTTP/3 tests observed packet/close behavior directly.

The new test uses the existing tunnel test harness and existing ephemeral TLS/localhost fixtures, but obtains the full snapshot from the Tunnel holding the live local CONNECT session. It separately checks each HTTP version: no session/no setup before observation, connecting during an explicitly gated test setup, published with the matching HTTP version and zero setup failures, and cancelled without retained metadata after close. The peer's blocked read must finish too. Repeated reads must not create another session. No packets are forwarded.

Existing WireGuard authenticated loopback observer tests already check established and retired aggregate states; retain them and the optional-feature/Java API matrix. Existing independent-read and concurrent fixture tests are retained. This remains local diagnostic regression only, not a shared transport, external-service interoperability test, route change or handoff. No product code, dependency pins, APK or main changes.

CI pending.
