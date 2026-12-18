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
