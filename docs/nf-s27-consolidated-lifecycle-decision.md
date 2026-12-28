# S27 — Consolidated local lifecycle evidence and scope decision

Date: 2026-12-28

## Evidence

| Scope | Evidence | Result |
| --- | --- | --- |
| Independent native diagnostics, optional feature matrix and generated Java API | [S24A](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52302531596) | All five jobs passed |
| Live local MASQUE HTTP/2 and HTTP/3 snapshot lifecycle | [S24B](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52303979798) | All five jobs passed |
| Unavailable local WireGuard peer | [S26A](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52314229339) | All five jobs passed; five observed datagrams across five executions contained no synthetic plaintext marker; no Established state observed |
| Synchronized independent local retirement | [S26B](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52315800698) | All five jobs passed; three successful synchronized local retirements and three subsequent independent bidirectional local WireGuard exchanges |
| Hub signed Preview, JVM and native build | [S25B](https://github.com/niedigger4237/VladBox/actions/runs/52307874010) | All three jobs passed |
| S23C physical diagnostic UI | User-supplied OnePlus 13 screenshots | HTTP/2 and HTTP/3 published, WireGuard established, unavailable after stop and refreshed after restart; no physical claim for later log/freshness changes or ROOT |

Core source baseline for the Hub experimental pin: `42595f5942111a4dc6ae885ecd07b019fc24732d`.
Core test evidence head: `95c014e1169d79fdd79a797a4747e98e7c1013fa`.
Hub Preview head: `4138feecc14b171cd35958d79aabe9faa56050a1`.

The diff from the Core pin through the test evidence head contains only test files, documentation and CI configuration. The Hub experimental pin is unchanged. The Hub modified log and diagnostic presentation after physical S23C; latest changes have signed-build/JVM evidence, not fresh physical evidence.

## Decision

**GO: experimental read-only diagnostics and independent local lifecycle evidence.**
**NO-GO: claim that Handshake Detour or public-service handoff is implemented or validated.**
No production release or merge is authorized by these observations.

The audited WireGuard option, protocol endpoint and transport endpoint files do not expose an implemented handshake_detour option. The most recent synchronized test used two independent local processes and separate authenticated endpoints, not a shared path. The observed continued local WireGuard exchange does not establish that a different path would be available, authenticated, or accepted by an external peer; it does not establish a public exit address. The finite unavailable-peer observation is not an all-path leak-prevention guarantee.

The architecture can reuse the passive diagnostics for an authorized isolated evaluation. Any functional change affecting network path ownership would need its own explicit design, a separately controlled endpoint environment, and fail-closed acceptance criteria; the existing diagnostic evidence cannot authorize such a change. Do not interpret independently observed published/established states as a cross-protocol transaction or as permission to alter routes.

## Consolidated checkpoint

The S26B CI already includes the existing authenticated local tests, failure tests, snapshot/lifecycle regression, independent fixture synchronization, race detector and optional feature/Java matrix. Retain that suite as the single baseline rather than add further preparatory micro-stages. No additional protocol code, network workflow, routing change, app pin, public endpoint configuration or release is introduced by this decision document.
