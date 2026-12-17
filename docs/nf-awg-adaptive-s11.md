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
