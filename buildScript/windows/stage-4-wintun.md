# Stage 4.1 — Windows Wintun lifecycle

CI 49374253837 at 38ea67a passed 10 protocol and 5 WireGuard/AWG endpoint loopbacks, native WinRing IPv4/IPv6 byte preservation and the device packet sweep. The Windows-only RIO fix is confirmed by the failing AWG fixtures now passing.

Add an opt-in integration test using the real core Box lifecycle on an elevated disposable Windows runner. It creates a named Wintun adapter for each of system, gvisor and mixed, asserts MTU and a single TEST-NET IPv4 host route, sends three HTTP requests and three UDP echoes from normal OS sockets (no local proxy) through the TUN, then closes the Box and asserts adapter and route removal. The core rewrites the test destination to a loopback backend; no remote service or default route is needed. DNS mode disabled and strict_route false. Test is excluded from ordinary builds by an explicit build tag and additionally requires NF_WINDOWS_TUN_TEST=1. Do not run on a production machine. No runtime changes in this commit.

Scope limits: no all-traffic route, IPv6, WFP strict routing, system DNS modification, sleep/handover, crash cleanup or physical Windows 10 verification yet. Auto-route may temporarily adjust interface weak-host settings as in upstream; only disposable CI host is targeted here. The test drives the same core components directly rather than the standalone CLI process. New CI results pending.
