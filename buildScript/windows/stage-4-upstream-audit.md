# Windows TUN upstream comparison — 2026-12-14

Baseline: c9ce4192d34962200e75917b82ba4c06ff9fb6c0, CI 49380554056. All earlier protocol/regression blocks pass. All 12 narrow-route TUN lifecycles create/configure/remove adapter, IPv4/IPv6 MTU 1400, correct included/excluded route and UDP. gVisor HTTP and half-close pass in both families and cycles; System/Mixed HTTP and half-close time out with client SYN_SENT and no accepted forwarder connection. Device session failure rollback reproduces retained adapter. Full route plan, configure rollback, duplicate route cleanup and unconfigured child exit/reopen pass. Full Tunnel and WFP remain unverified.

Comparison against pinned upstream SagerNet/sing-tun adc31e26d330: stack_system.go, stack_system_windows.go, stack_mixed.go and internal/winfw/winfw.go byte-identical. tun_windows.go has Codex's injectable session start, while upstream also fails to close the adapter if StartSession fails. Fix explicit adapter.Close on that error only; preserve all other initialization behavior. Existing live injected-failure regression remains intact.

Sources: https://www.wintun.net/ ; https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipinterface_row ; https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules ; https://sing-box.sagernet.org/en/docs/configuration/inbound/tun/ ; https://github.com/SagerNet/sing-tun/commit/5de0fad41a7ef64ea76c3c72741c041a6e570e99 (upstream Windows test CI disables firewall, not a product fix).

The System/Mixed failure could be firewall policy or another shared TCP/NAT issue. Upstream fixWindowsFirewall errors are ignored. Do not rewrite the TCP stack or disable the host firewall. Keep the original baseline mandatory. If it fails, run a diagnostic subset with temporary inbound TCP allowance scoped to the test executable, TUN interface, local TUN address and synthetic peer address only. Remove test rule with cleanup; no permanent product firewall exception or policy changes. Diagnostic cannot make a failing baseline green. Results pending. Android sources and release pin untouched. Exact Extended intermediate fork not yet compared independently; no dependency upgrade.

## Follow-up: CI 49383383013

The adapter session rollback fix is confirmed by TestNFSessionRollback (PASS), and all route plan/rollback cases passed. Main TUN matrix remains unchanged: gVisor TCP/UDP and all UDP tests pass; System/Mixed TCP and half-close fail. The scoped firewall diagnostic never reached traffic: New-NetFirewallRule returned ERROR_INVALID_PARAMETER (87) for each case. Rule cleanup also reported errors on absent rules. This is not evidence for or against the firewall hypothesis.

Next diagnostic uses the same explicitly compiled executable for baseline and comparison (stable absolute path), and removes the interface alias selector while retaining inbound TCP, exact executable and local/synthetic remote addresses. This follows documented New-NetFirewallRule program/address filters; the exact cause of 87 is not yet isolated. Idempotent removal queries existing persistent rules first; CI final cleanup removes only the test rule namespace and the known test executable's upstream rule. No changes to runtime code, firewall profiles, or default policy. Baseline failure remains fatal. Reference: https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=windowsserver2025-ps . New CI pending.

## CI separation

General NF Core Windows x64 experiment retains the CLI build, artifact, all protocol loopbacks and existing non-privileged regressions. Privileged Wintun integration moves into .github/workflows/nf-core-windows-wintun.yml: independent system, gvisor and mixed matrix jobs (fail-fast disabled), plus separate lifecycle/rollback job. Each stack compiles its own test executable on a separate disposable runner and executes the original per-family two-cycle test matrix. Scoped firewall diagnostics run only after a failing system/mixed baseline; a failed baseline remains a failure. No runtime code changes. Wintun-only integration test edits and Wintun workflow edits no longer trigger general CI; shared source changes trigger both. Manual stack selection is configured; GitHub may require workflow registration on the default branch before dispatch is available, so do not change main. New CI results pending.

## Successful stack matrix and stage 4.4 safe prerequisites

CI 49389135914 at dce860d3777e3be404f68604c974ab6cc5631694 passed all four jobs. Logs prove 12 adapter lifecycles and 36 HTTP/UDP/HalfClose subtests across System, gVisor, Mixed, both IP families and two reconnect cycles. Extra firewall diagnostics were skipped; no runtime stack change was needed. Stable test executable / separate runners correlates with success, but the exact earlier TCP timeout cause is not established. General CI 49387664461 passed all previous regressions.

The pinned sing-tun Windows implementation configures native per-interface DNS for native/hijack, clears it for disabled, disables address registration, and uses dynamic WFP sessions. In strict_route, IPv4-only may block IPv6 host-wide; DNS hijack filters block port 53 outside allowed app/TUN. Do not enable these globally on a shared/control-connected CI host. Full Tunnel and end-to-end Strict Route/leak tests remain pending an isolated Windows host with recovery/control channel.

Add opt-in Windows tests for actual DNS interface settings in all three modes with AutoRoute off, verify DNS registration disabled and unchanged pre-existing interface DNS settings after teardown; this does not verify resolver traffic. Add a non-filtering dynamic WFP sublayer ownership test that closes the engine and re-adds the identical GUID in a second session; this verifies the platform cleanup contract without blocking traffic, not the product's complete Strict Route filter set. Sources: https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientserveraddress ; https://learn.microsoft.com/en-us/windows/win32/fwp/object-management ; https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0 ; https://sing-box.sagernet.org/en/docs/configuration/inbound/tun/ . New tests pending CI.

## DNS Disabled follow-up

CI 49390365661: all three stack jobs pass again; session rollback, route plan, native/hijack IPv4/IPv6 DNS, restoration/registration assertions and non-filtering WFP session lifecycle pass. Only disabled IPv6 failed: Windows returns fec0:0:0:ffff::1/2/3 despite clearing the explicit nameserver list. Go's Windows DNS implementation documents these default site-local DNS addresses when no IPv6 DNS address is set (https://go.googlesource.com/go/+/refs/tags/go1.24.9/src/net/dnsconfig_windows.go). Microsoft documents per-family DNS settings and reset-to-default behavior (https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-dns_interface_settings and https://learn.microsoft.com/en-us/powershell/module/dnsclient/set-dnsclientserveraddress). Correct the assertion for disabled IPv6 only: accept empty or exactly the three observed legacy default entries, reject other/additional addresses. No production change, no claim of blocked DNS queries. Strict Route and actual DNS leak tests remain outstanding.

## Wintun DNS data path

CI 49391317033 passed all four jobs, including the corrected legacy IPv6 DNS defaults assertion. Add real DNS data-path coverage within the existing per-stack/family/cycle narrow-route fixture: a private UDP DNS upstream on 127.0.0.1 with deterministic A and AAAA answers for .nf-wintun.invalid, modern UDP DNS transport (existing miekg/dns dependency), explicit scoped port-53 hijack-dns routing rule before direct route. The client sends UDP and TCP DNS requests to the documentation-only destination routed into Wintun, verifies transaction/question/answer and confirms upstream request counts with cache disabled. No external DNS, no default route change, dns_mode disabled remains in the fixture; the test validates explicit DNS routing, not OS automatic native resolver selection or platform strict_route filtering. Upstream references: https://sing-box.sagernet.org/en/docs/configuration/inbound/tun/ ; https://sing-box.sagernet.org/en/docs/configuration/route/rule_action/ ; https://sing-box.sagernet.org/en/docs/configuration/dns/server/udp/ . CI pending.

## WFP scoped enforcement

CI 49392499325: all four jobs passed; logs contain 24 successful DNS protocol/family/cycle scenarios (48 A/AAAA requests) across three stacks. Next test verifies real ALE_AUTH_CONNECT_V4/V6 enforcement using the existing WFP wrappers. Only the test executable, TCP, loopback address and one ephemeral listening port match a dynamic block filter. Require successful baseline, explicit WSAEACCES denial, successful sibling-port negative control, and restored connections after closing the dynamic session. This tests actual WFP enforcement and restoration without blocking host DNS or IPv6 globally. It does not validate the complete production Strict Route policy or leak protection. No runtime changes. References: https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers- ; https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer ; https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0 ; https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0 . Pending CI.

## Scoped WFP diagnostic follow-up

CI 49395048458: all three stack jobs, previous DNS tests, rollback and dynamic sublayer lifecycle pass; scoped filter adds successfully but same-process loopback connect is allowed for both address families (expected WSAEACCES, got nil). This does not establish a production Strict Route defect. Microsoft documents matching at ALE_AUTH_CONNECT and filter arbitration across sublayers; current logs cannot distinguish condition mismatch, arbitration, or another environment factor. Keep denial assertion mandatory and filter scope unchanged. Next test uses a separate client process with the identical executable identity and reads back the registered filter through FwpmFilterGetById0, verifying ID, layer, sublayer, action and condition count. This is a diagnostic refinement, not a proven fix. References: https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers ; https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration ; https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetbyid0 . No production edits.

## Replace ambiguous loopback enforcement with real routed enforcement

CI 49396221453 rollback job confirmed the loopback filter is installed at both ALE_AUTH_CONNECT layers, BLOCK (0x1001), four conditions, flags 0x40, yet a separate same-executable client connects successfully. This result remains unresolved. Microsoft documents special loopback condition flags and arbitration; no evidence establishes a general WFP failure or proves the reason for this loopback outcome. Do not modify product filters on this evidence.

Keep TestNFWindowsWFPScopedFilter as an explicit diagnostic (run manually from source/sing-tun-nf on an elevated disposable Windows machine: go test -tags=nf_windows_tun_integration -run '^TestNFWindowsWFPScopedFilter$' -v . with NF_WINDOWS_TUN_TEST=1). It is no longer in the mandatory rollback test regex, because it tests localhost rather than the routed traffic of the product. Replace its mandatory enforcement coverage with the WFP subtest inside each actual Wintun lifecycle, not a success waiver. The build-tag-only helper installs a block matching just the executable, TCP, documentation-only routed address, and ephemeral target port. Baseline must connect, matching TCP must return WSAEACCES, a sibling TCP port must remain functional with half-close, and connectivity must return after dynamic session close. Any failure is fatal. This is real routed enforcement but not the global product Strict Route/DNS-leak policy. No normal-build code modifications. References: https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration ; https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers- ; https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers . CI pending.


## Verified scoped WFP and isolated production IPv6 follow-up

CI 49396884560 and 49400380421 verified scoped routed WFP block and process-exit recovery (12/12 each). CI 49468473793 verified production Strict Route dual-stack narrow routes (12 TCP scenarios, six cleanups); 49469591264 verified all four actual permits and sublayer in six cycles. CI 49470368681 initially failed only on UDP socket error expectations; no blocked query reached the fixture. CI 49471576884 at 2800c98fd487fb015aa59ebfcf12a3f1c9f81b13 passed all four jobs and all 48 scoped DNS denials (24 TCP, 24 UDP), with 24 matching WFP CLASSIFY_DROP events. These do not certify global leak protection.

### Manual isolated IPv6 production test (not CI)

Run only on a disposable Windows guest with a snapshot and independent hypervisor console, on an isolated virtual network without an Internet/default gateway. Do not run on a workstation or through SSH/RDP alone. A separate controlled peer on that network must have address 2001:db8::77 and serve HTTP on port 18080 with exact response body `nf-isolated-ipv6-fixture` (no newline). The guest must have an on-link IPv6 address in the same /64, with working NDP and reachable peer before the test. Do not disable the firewall globally. No other sing-tun instance may run. WFP net-event collection must already be available; missing events fail the test. The test will install the original host-wide IPv6 block for a short time. Use the hypervisor console to terminate the test process if needed; revert the snapshot if cleanup fails. It rejects CI environments and requires explicit opt-in. The test is compiled by normal Wintun CI but is excluded from its run regex.

From source/sing-box in an elevated PowerShell guest console (Go 1.26.4, same tags as Wintun CI):

```powershell
$env:GOTOOLCHAIN = 'local'
$env:GOWORK = 'off'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
$tags = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,nf_windows_tun_integration'
$ldflags = (Get-Content release/LDFLAGS -Raw).Trim()
go test -c -mod=readonly "-tags=$tags" "-ldflags=$ldflags" -o nf-isolated.test.exe ./include
if ($LASTEXITCODE -ne 0) { throw 'Compile failed' }
$env:NF_WINDOWS_ISOLATED_VM_TEST = 'I_HAVE_INDEPENDENT_CONSOLE_AND_SNAPSHOT'
try {
  .\nf-isolated.test.exe '-test.run=^TestNFWindowsStrictRouteIsolatedIPv6$' '-test.v' '-test.timeout=5m' '-test.count=1'
  if ($LASTEXITCODE -ne 0) { throw 'Isolated test failed' }
} finally {
  Remove-Item Env:NF_WINDOWS_ISOLATED_VM_TEST -ErrorAction SilentlyContinue
}
```

For each stack, require the real production seven-filter policy, all NDP exception conditions, external curl TCP denial with matching CLASSIFY_DROP, same-executable IPv6 exemption, working IPv4 TUN data path, WFP/route/adapter cleanup and restored peer connectivity. No claim of UDP IPv6 or global DNS protection yet. Execution requires the isolated VM; no such VM is supplied by the hosted CI.


## Isolated Full Tunnel + production DNS policy

CI 49472519861 at 366995d07531da7acf6dd9c2454ee739794f81bc passed all four jobs; the manual IPv6 test compiled but was not run. Add TestNFWindowsStrictRouteIsolatedFullTunnelDNS, guarded by the same VM-only opt-in and explicit CI refusal. Use a disposable isolated guest with independent hypervisor console, snapshot, no Internet/default gateways and on-link IPv4 192.0.2.0/24 and IPv6 2001:db8::/64 connectivity. A separate peer must answer UDP AND TCP DNS on port 53 at 192.0.2.53 and 2001:db8::53, returning exactly one A record 192.0.2.99 for probe.nf-isolated.invalid. The test rejects pre-existing defaults and synthetic host routes. Do not disable any firewall globally. The test copies the integration executable to unique paths for external DNS probes; the core itself is not used as a leak client. Each family/transport requires baseline direct DNS, then matching production WFP CLASSIFY_DROP (filter ID, app ID, protocol and port), successful tunneled DNS with a distinct local fixture answer 192.0.2.42 and exact request count, then restored direct DNS after teardown. The two default routes must exist exclusively on Wintun, with external curl HTTP and TCP half-close to off-link synthetic IPv4/IPv6 destinations. All six production filters and sublayer are read back and removed on close. Test only on isolated VM; use the previous compile and opt-in instructions but change the run regex to '^TestNFWindowsStrictRouteIsolatedFullTunnelDNS$'. This test is compiled but not executed by hosted CI. Actual global DNS/IPv6/full-tunnel execution remains a release gate, not a passed check. No claim about DoH/DoT/QUIC leak protection or IPv6-only UDP denial.
