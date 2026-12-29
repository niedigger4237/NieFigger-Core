# M4 — MASQUE CONNECT-IP lifecycle

Each tunnel owns a cancelable context and exactly two packet workers.
Start is idempotent; Close cancels before closing sockets and joining workers.
Only one handshake is in flight. A session object prevents a stale failure
from invalidating its replacement. All failed read/write sessions are retired.
A default 20-second handshake deadline and default 1-second retry interval
apply when not configured; the minimum retry interval is 250 ms. Explicit
positive handshake timeouts and larger retry intervals are respected.
Scope cleanup cancels outbound initialization before waiting for completion.
H2/H3 close operations are idempotent.

Tests inject local fake devices and connections for cancellation during
handshake/backoff, repeat Start/Close, and stale session invalidation.
The existing H2/H3 loopback tests remain required. No Cloudflare calls.
Windows native DNS policy stays unchanged. This stage does not introduce
transport fallback, change dependency revisions, or validate system TUN/L4
shutdown on devices. The H3 dependency still owns IPv4 option checksum logic.
