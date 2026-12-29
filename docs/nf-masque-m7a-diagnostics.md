# M7A.1 — device connection diagnosis

Device log: H2 TCP reset, H3 QUIC timeout, and one QUIC packet to the
WARP endpoint observed inside the Android TUN. The packet's origin is
not established (parallel URL tests can also create QUIC traffic).
Do not globally bypass WARP addresses or weaken TLS pinning.

Both transports use the standard protected sing-box dialer. The Android
bridge has a separate pre-existing test-process protection path; it ignores
sendFdToProtect errors and needs a separate lifecycle audit (not changed here).
The actual H2/H3 failures do not prove operator filtering.

Add transport/endpoint/elapsed/status diagnostics and wrapped stage errors
preserving errors.Is/As. Close the H2 socket on setup cancellation, including
a blocked HTTP/2 preface, and detach the callback after successful CONNECT.
Existing loopback tests verify that the session outlives its handshake context.
Add a deterministic net.Pipe TLS-preface cancellation regression.

No credential logs, endpoint changes, TLS verification downgrade, or
routing-rule changes. Real Cloudflare and Android tests remain required.
