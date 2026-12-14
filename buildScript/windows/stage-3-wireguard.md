# Stage 3.3 — Windows WireGuard data path

CI 49369510556 at 70151f5 passed all ten previous protocol loopbacks, including Reality, Hysteria2 and TUIC TCP/UDP, plus the selected Windows regressions.

Add three independent two-process tests: plain WireGuard, AWG fixed headers and handshake padding (1.0-style), and AWG ranged headers plus S1–S4 (2.0-style subset). Each uses fresh keys, loopback UDP transport and system=false gVisor endpoints. The client requests the remote tunnel address, which the server endpoint maps to its own loopback TCP/UDP test services. Three HTTP requests and three SOCKS UDP echo datagrams per case. Also include existing device-level packet roundtrip, mismatched header protection, UAPI and padding tests that the prior NF-only filter missed.

No real Wintun adapter, system routing, administrator privileges, remote peer or signature I1–I5 test in this batch. Full AWG 2.0 interoperability and Windows handover require later verification. No Go runtime changes or Android changes. CI pending.
