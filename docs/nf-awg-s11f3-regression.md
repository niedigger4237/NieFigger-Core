# S11F.3a — wire and compatibility regression coverage

Review range: S11 fork point 5388f693ab96cab8b0fd3cc65efb3ec66b2fabcc
through S11D.2 acdf5159f81a9d8daef79d31cd07a38270faf60e (13 commits,
33 files changed). S11D.2 run 50272945924: Linux codec and Windows listener
jobs and the Android ARM64 build succeeded. The Linux job ran
the owner Noise loopback 20 times and ClientBind IPv4 and IPv6 lifecycle
three times each without skips or reported race detector warnings.

## First regression block

The prior workflow covered CPS snapshots, dynamic buffer generation,
QUIC vectors, native transport, TCP listener and recovery graph tests.
It did not select the existing full legacy traffic/padding, keepalive
and UAPI regression suite. Add one Linux race run of these tests, together
with the native recovery ownership regressions. Add actual UDP sequence
checks for I1–I5 followed by Noise initiation, on IPv4 and IPv6;
dynamic I1 must replace only the first packet and fail closed if generation
fails. Add dual-direction IPv6 payload tests through plain WireGuard, legacy
CPS and dynamic I1. The new tests run in the Linux race and Windows host
jobs; no external endpoint or elevated networking is required.

Static review found a pre-existing IPv6 receive length overflow: adding
the 40-byte header to an unsigned 16-bit advertised payload length
could wrap, permitting a malformed decrypted packet to be truncated.
Widen before adding and reject a length exceeding the decrypted payload.
The new test sends a malformed encrypted IPv6 packet followed by valid
traffic; only the valid packet may reach the fake TUN. No unrelated
routing or profile behavior is changed.

## Cross-repository baseline

* Hub feature/awg-adaptive: 4a92bb0410d805200afd2f95bda919d37087f3b3,
  run 50252574035 succeeded. The core is pinned to 71ccb969.
* WP Toolkit feature/awg-adaptive: 05a94b28f55747b12bd1aaf9456785c702e160eb,
  run 50257498627 succeeded. Android/Windows Probe Lite share ba0bcd879.
  No Box or runtime recovery is introduced in Probe Lite.

Pins are not updated in this block; wait for the core regression results.
The experimental recovery flag remains an explicit full JSON option, not
an editor/generator default. No changes to main, releases or WARP Generator.

## Remaining final audit

The full S11F.3 audit is not complete: AWG 3.0/3.1 compatibility, standalone
Proton/WARP and chain verification, application import/export, Android
JNI/ROOT/VPN and Windows DLL packaging, Service Control, Start on Boot,
Doze, handover, external leak checks and comparison to upstream/LxBox
need their own evidence. Existing green CI is not a substitute for the
real device, carrier or Windows application matrix. Do not promote the
experimental defaults or publish a release on host tests alone.

### S11F.3a follow-up — first CI failure

Run 50274130270 failed in the new IPv6 fixture: it mutated the same
byte slice after handing it to the fake TUN, lacking a Go happens-before
edge, and configured an explicit I1 together with the dynamic generator,
which the production UAPI correctly rejected. The fixture now uses
independent buffers and a valid dynamic-only I1 configuration. No test
exclusion, production admission relaxation, or race-detector suppression.
Run 50274549992: Linux codec and Windows jobs succeeded, including 20
wire-sequence and IPv6 repetitions, and the legacy traffic sweep; no
race-detector warnings in the Linux log.

## LxBox comparison (source review, part 1)

Read the exact public references Leadaxe/sing-box lx
d5b7200f0eb148c8f95fcbd407c0fdff77c36e98 and Leadaxe/LxBox main
db4e4800174848f59e173bda0f0a8fc871a6f939.

| Area | Reference | NF Core |
| --- | --- | --- |
| Declarative IP/ID/IB | `transport/wireguard/masque_awg.go`, WireSock-inspired | Same concept, separately implemented CPS/RFC generators; explicit I1 conflict preserved |
| QUIC per handshake | `device_awg.go` callback emits a list of decoys | Atomic I1 generator owns slot 1; I2–I5 preserved; failure is fail-closed rather than silently sending without the configured decoy |
| Browser support | Chrome, Chrome-full, Firefox, cURL, generic | Generic, bounded Chrome/Firefox; no chrome-full or cURL, no exact capture parity claim |
| DNS/SIP domains | Optional generated pseudo-domain, allows underscore in validator | Explicit domain required, strict LDH; deliberately narrower |
| SIP | Current `masqueI1I2` emits standalone INVITE only; stale comment mentions old two-packet behavior | Standalone INVITE only; independent CPS construction |
| Detours | Current `option/lx.go` rejects removed `lx.awg_masquerade`; configured burst on all paths | Existing CPS behavior retained; S10 provides bounded opt-in generation-scoped trial ownership for eligible ClientBind |
| Relay sniff policy | Current `handshake_burst_lx.go` and `lx.sniff_guard.quic`; old `lx.quic_sniff_decoy` removed | Not added by S11; test chains fail closed rather than importing relay-specific policy without separate requirements |
| WARP quick candidate generation | App `app/lib/services/warp/quick_start_candidates.dart`: default 10 per transport, endpoint/port/domain variation, fixed AWG browser | Toolkit/Hub bounded native/legacy profile selection and separate network-scoped verified hints |

The separate LxBox scan path (`scan/candidate_generator.dart`) samples endpoint, port, protocol and domain from its pool; it is distinct from the quick-start candidate count.

This records design influence and implementation differences, not a
claim of byte-for-byte parity or proof of which whole-system mechanisms
are absent throughout LxBox. Native WG/AWG transport, CPS and dependency
history predate S11 in NF Core. Deeper upstream and real network
comparison, scan behavior and supported import/export paths remain open.

## S11F.3b — AWG 3.1 transport classification

The upstream documentation confirms that AWG 3.1 random trailers are
separate from CPS and must be accepted by the receiving peer. Upstream
[issue 186](https://github.com/amnezia-vpn/amneziawg-go/issues/186) and
[PR 183](https://github.com/amnezia-vpn/amneziawg-go/pull/183) describe
misclassification of transport data as a handshake when random trailers
relax the handshake length check and S offsets differ. NF's existing
classifier exhibits the same ambiguity. Direct inspection of upstream
master 1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11 confirmed the preliminary
control-first classifier and the same pre-existing IPv6 uint16 addition.
NF does not claim full interoperability with that revision from these host tests.

NF keeps the original first-pass classifier. Only when RandomTrailers
is enabled and the result is a control packet, an additional candidate
at the S4 offset is considered. It must match H4, resolve to a non-expired
transport key, and authenticate with that key before selecting transport.
In particular a matching receiver index alone is insufficient. This
check neither mutates the packet nor advances replay/session state; the
ordinary receive path still does its complete checks. No change to
unambiguous paths or default AWG settings. Ambiguous authenticated
transport incurs one extra authentication and temporary plaintext
allocation rather than a global classifier reorder.

Deterministic synthetic authenticated datagrams exercise both clear
and protected headers, wrong tags and retired keys, and verify packet
immutability. Extend the real encrypted traffic sweep with AWG 3.1
RandomTrailers/DisableCookies plus header protection and varied S
offsets. The test does not assert that every possible control/control
ambiguity is fixed, or replace interop with real upstream versions.
Source: https://github.com/amnezia-vpn/amneziawg-go#random-trailers-awg-31
