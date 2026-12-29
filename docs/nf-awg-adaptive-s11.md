# S11A.1 — declarative I1 foundation

Experimental branch only. NF Core retains its existing AWG I1–I5 CPS implementation.
This change introduces nested amnezia.ip/id/ib fields and opt-in DNS/STUN CPS generation.
DNS requires an explicit ASCII domain (IDNA A-labels accepted); STUN is hostname-independent,
but validates an optional id. Unknown protocols, browser settings, unsupported QUIC/SIP,
and conflicts with explicit I1 are rejected, not silently ignored. Existing I2–I5 are retained.
No default profile or automatic selection is introduced.

The existing AWG engine expands random CPS tags for every handshake decoy. DNS and STUN
transaction IDs therefore vary per emission. These are standalone decoy datagrams sent to
the configured WireGuard peer, not functional DNS/STUN sessions. No resolver or STUN service
is contacted by the generator. No changes to the peer keys, header/padding negotiation, reserved
bytes, or S10 recovery. Errors from WireGuard IPC no longer print its credential-bearing input.

Reference: LxBox/sing-box-lx declarative profile design, independently implemented using
RFC 1035, RFC 6891, RFC 9460 and RFC 8489 packet structure. This subset is not full LxBox
compatibility: QUIC, SIP, browser fingerprints, optional generated DNS domain, UI integration
and real-network verification are deferred. Device efficacy is unknown; the upstream docs
explicitly report that STUN was filtered on one LTE path and DNS was not device-confirmed
for WARP. No claim of bypass success.

CI: standalone packet vectors/admission with race detector; tagged WireGuard/Proton/recovery
regressions and Android arm64 build on the experimental branch.

## S11A.2 — generic QUIC Initial

Opt-in ip=quic requires id and rejects ib until browser-specific profiles are implemented.
Use standard-library TLS 1.3 QUICClient, X25519, h3 ALPN and source CID transport parameter.
A complete ClientHello is carried in a single authenticated 1200-byte QUIC v1 Initial,
with RFC 9001 client key derivation and header protection. No sockets or completed TLS session.
The endpoint validates generation before creating the device and installs an atomic per-device
I1 callback before IPC starts peers. Each handshake attempt builds new CIDs, random and ephemeral
key share; I2–I5 and existing junk are untouched. Dynamic generation failure returns an error,
not a silent legacy/clear handshake. Explicit I1 conflicts are rejected at admission and IPC.
The callback is preserved with the existing device during recovery; no S10 scheduling changes.

Tests: RFC 9001 key vectors, decrypt and parse via independent standard TLS server, packet size,
randomness and input bounds, device buffer/failure/concurrency. Existing Android/transport CI
must pass. This is generic QUIC, not a Chrome/Firefox/cURL fingerprint; no real-network claims.
Reference: RFC 9000, RFC 9001, RFC 8446; LxBox d5b7200f as design reference only.

## S11A.3a — browser-derived QUIC and SIP

Add opt-in ib=chrome and ib=firefox using the pinned uTLS Chrome 133 and Firefox 148 presets.
Reshape to TLS 1.3, h3, bounded classical key shares, transport parameters with matching SCID;
retain distinct cipher order and supported groups. Existing 1200-byte RFC Initial framing is reused.
No claim of exact Chrome/Firefox wire fingerprints: browser-specific frame layout, ECH/GREASE,
transport parameter calibration and newer Chrome 155 are deferred. No PQ shares, IP fragmentation,
or silent fallback on builds without with_utls. curl and chrome-full remain explicitly unsupported.
SIP is a standalone INVITE with required validated domain, no SDP body, bounded length and fresh
CPS branch/tag/Call-ID tokens. No SIP session or DNS resolution. Existing DNS/STUN/legacy unchanged.
Tests: independent TLS server parser, Initial uniqueness, cipher ordering, SIP size and framing,
invalid settings, missing uTLS rejection. Pending CI and device verification; no operator efficacy claim.

## S11A.3b — bounded browser-derived QUIC framing

Generic Initial remains 1200 bytes. Browser-derived profiles use 1232-byte UDP datagrams
(the IPv6 minimum link MTU minus IPv6/UDP headers, assuming no extra overhead).
Chrome uses empty SCID, PN 1 and two CRYPTO frames with randomized order/split/padding and PING.
Firefox uses 3-byte SCID, 2-byte randomized first PN and one CRYPTO frame. Both use authenticated
padding and matching initial_source_connection_id. Distinct flow-control parameters are derived
from the LxBox profile reference. Tests decrypt and reassemble CRYPTO with no gaps/overlaps,
verify frame geometry, then pass ClientHello to independent TLS parser. This is not exact
Chrome 155 / Firefox capture parity: ECH, GREASE, cURL and full PQ remain deferred.
No recovery scheduling, default profile, or app changes. Previous run 50128825503 green on retry.

## S11A.3c — GREASE ECH and transport parameter validation

Retain the pinned uTLS preset GREASE ECH extension for both Chrome and Firefox.
Add one per-connection reserved GREASE QUIC transport parameter to Chrome.
This is dummy ECH signaling, not real ECH or encrypted SNI. Keep the same 1232-byte
packet limit, authenticated padding and existing classical key shares. Verify on-wire
extension framing, ECH freshness, transport-parameter uniqueness, SCID consistency and
maximum-length validated domains across multiple generations. Previous S11A.3b CI
50132434965 passed. New CI pending. Exact Chrome 155, cURL capture parity and full PQ
remain intentionally unsupported pending a separate reference/MTU review.

## S11D.1 — bounded handshake trials

Experimental endpoint option `nf_awg_adaptive_recovery: true` is off by default.
Use it only on a direct physical UDP WireGuard endpoint with one numeric peer,
userspace transport, pauses enabled and declarative QUIC (generic, Chrome or
Firefox). The option belongs beside `amnezia`. A direct outer hop may have
downstream chain consumers. Inner detoured peers have no native UDP bind owner.
Existing S10 Android ROOT and protected VPN admission remains authoritative.
Parsing the option on a desktop host does not activate Android recovery.

The sole trigger is a successful S10 reopen after sustained handshake failure.
Keep the first ordinary retry. At most two further native retries in 45 seconds
may borrow the other QUIC generators for I1. Preserve ID, I2–I5, endpoint,
keys and timing. A failed generator or invalidated trial retains the original
packet. A matching authenticated Noise response can change the order of a
later trial. Every new episode rechecks the original. Cooldown is five minutes
per live device. No additional sockets, registration, timers, route updates,
persistent hints or configuration writes.

A reopen is evidence of local transport readiness. An authenticated response
does not establish application reachability or the cause of previous packet
loss. DNS resolution, physical handover, failed UDP open and downstream
tunnel failures are outside this trigger. A silent UDP path cannot be
distinguished reliably from dropped handshakes by the detector alone.
Do not extend the mechanism to detours without a generation-scoped signal
from their actual transport owner. See Hub docs/s11-device-checks.md.
The WP Lite probe stays on the generator revision ba0bcd8 and has no recovery.

## S11D.2 — S10-owned detour recovery

Extend the existing explicit opt-in to a userspace, numeric, single-peer QUIC
AWG endpoint with an actual detour and ClientBind. S10 retains responsibility
for dependency ordering, recovery admission and the reset itself. Neither a
normal interface update, initial startup, nor a ClientBind local read/write
socket repair grants a trial window. No independent detector, restart worker,
timer, or additional transport reset is enabled for the inner endpoint.

After a successful logical bind reset, S10 grants the same bounded window:
first retry uses the original I1; at most two alternatives, 45 seconds and
five-minute per-device cooldown. Bind replacement, closure and authenticated
traffic invalidate it. Authentication is attributed to the receive generation;
a final generation check under the bind read lock prevents obsolete trial
substitution during a concurrent rebind. The original configuration, I2–I5,
legacy path and native standalone policy are retained. No persisted hints.

ClientBind opens its physical/detoured socket lazily; a successful logical
reset is not proof that the outer path or the remote endpoint is reachable.
The trials are opportunistic on existing handshake retries and do not force
an initial probe. No change to default activation, WARP Generator or WP Lite.
Automated regression coverage includes owner admission/fences, loopback Noise
exchange, ClientBind IPv4/IPv6 socket lifecycle, native standalone regressions
and the S10 recovery graph. Real Android/Windows chain and operator tests
remain separate from automated host/build checks.
