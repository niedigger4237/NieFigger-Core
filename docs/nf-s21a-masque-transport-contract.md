# S21A — MASQUE transport contract audit

Baseline: `34584fef2dda5ffe47fed70f010de098761a2688` (S20E).
Scope: architecture and local regression coverage; no production routing changes.

## Comparison

- [LxBox user guide](https://github.com/Leadaxe/LxBox/blob/main/docs/USER_GUIDE.md#handshake-detour-opens-warp-through-a-jump-server) documents Handshake detour as a WARP/MASQUE feature, not a WireGuard endpoint feature. WARP remains the internet exit. This is a documented product behavior, not an independently reproduced result.
- [Aether README](https://github.com/CluvexStudio/Aether/blob/main/README.md) describes Cloudflare WARP via MASQUE or WireGuard, with MASQUE based on quiche (Rust/C++ dependency stack). The README alone does not establish WireGuard roaming interoperability or a Proton exit.
- NF Core uses `github.com/sagernet/quic-go v0.61.0-sing-box-mod.15` and its HTTP/3 transport. It already distinguishes H3 and H2 CONNECT-IP and publishes a common packet interface. Raw QUIC laboratory continuity (S20) is not proof of CONNECT-IP continuity, and neither establishes behavior of a public VPN service.

## Source contracts at the baseline

| Source | Finding |
| --- | --- |
| `source/sing-box/transport/masque/masque.go` | `connectTunnel` checks peer authentication, H3 SETTINGS/datagrams, HTTP 200 and route advertisement before returning a packet connection and closer. The returned `IpConn` exposes packet read/write and close only; ownership of QUIC, HTTP/3 and underlying UDP remains in the connector's closure. |
| `source/sing-box/transport/masque/tunnel.go` | `getSession` serializes setup; publication requires a complete, non-cancelled HTTP 200 session. `ResetNetwork` clears the published session and cancels old setup/backoff; the existing session closes while the inner device is retained. This is reconnect, not preservation of the same outer session. `Close` cancels first, retires the session, closes the device, and waits for workers. |
| `source/sing-box/transport/masque/auto_http2.go` | H3/H2 selection is bounded setup fallback, not a session handover. Fallback is refused after an HTTP response, cancellation, authentication or ambiguous protocol failures. Successful H2 preference is scoped to the tunnel. |
| `source/sing-box/protocol/masque/nf_session_snapshot.go` | Passive local state reporting; no connection attempt initiated by diagnostics. A published state is not an internet reachability assertion. |
| `source/sing-box/go.mod` | Pinned QUIC dependency remains unchanged. |

## Local baseline and acceptance

Existing `nf_transport_m3_test.go` already contains:
- `TestNFMasqueH3LocalConnectIP`: loopback HTTP/3 CONNECT-IP, ephemeral certificates, peer pin, HTTP 200, IPv4 and IPv6 packet echo after setup context cancellation.
- `TestNFMasqueH2LocalConnectIP`: loopback HTTP/2 capsules, HTTP 200, IPv4 and IPv6 packet echo after setup context cancellation.
- `TestNFMasqueH3WrongPeerRejectedBeforeConnect`: wrong peer key must fail before the CONNECT request reaches the server.
- `TestNFMasqueH3ExchangeTimeout`: bounded setup timeout, no published response and parent context still live.

S20E lifecycle CI: [52281758077](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52281758077). That workflow selects S20 lifecycle/reset/retry tests, not the named M3 transport fixtures above. S21A follow-up: add a distinct loopback transport regression step to the same experimental workflow, preserving the S20 step; do not mark the new baseline green until CI confirms it.

S21B: assess continuity only in a controlled local fixture with authenticated peers; distinguish ongoing application packet exchange from a new CONNECT request. Do not infer production network behavior.
S21C: validate cancellation, rejected peer, close ordering and reset/resource cleanup on local fixtures.
S21D: evaluate passive diagnostics only after the local contract is verified.

The separate WireGuard roaming experiment is not modified. No conclusion on Proton or WARP exit IPs can be drawn from the current local tests. No deployment, dependency upgrade, UI integration or main merge in this phase.
