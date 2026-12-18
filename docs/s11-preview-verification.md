# S11G.2 — experimental build verification

The following immutable snapshots passed 10 jobs across three push runs.
The report commit is documentation only. Keep the application pins at
the tested core revision. No release or merge is implied.

| Component | Tested commit | Actions |
|---|---|---|
| NF Core | 0977990a113b854732d2562ef1329461d5f1ca09 | [54](https://github.com/niedigger4237/NieFigger-Core/actions/runs/50275836040) |
| Hub | fa7ea87851f3dbb99e8f6b4f0b15dba997d30abc | [65](https://github.com/niedigger4237/VladBox/actions/runs/50276914776) |
| WP Toolkit | b3d7f67fd97e8c86fda85c53e5522b78c1910fee | [56](https://github.com/niedigger4237/WARPGen-ProtonVPN-Converter-App/actions/runs/50276930756) |

## Evidence and scope

- Core Linux race runs included owner recovery, CPS and IPv6. Both clear
  and protected AWG 3.1 ambiguity cases passed 20 repetitions. The encrypted
  traffic matrix, TCP listener, Proton TCP, chain, recovery graph and MASQUE
  jobs or steps passed. Windows host tests and Android ARM64 compilation passed.
  See [wire regressions and LxBox comparison](nf-awg-s11f3-regression.md).
- Hub passed the recovery bridge, ROOT helpers, JVM regression task,
  provenance/Java ABI and signed APK payload checks. The separate compile-only
  Auto Select Kotlin-to-native contract was skipped by Preview conditions.
- Toolkit passed native lifecycle, Android unit tests and Lite Kotlin fixtures,
  MASQUE parser validation and APK verification. Windows passed three DLL
  lifecycle tests, portable package validation and executable smoke testing.
  Lite native profiles passed three repetitions on each CI host.
- Additional Linux checks on the application snapshots passed six Hub scripts
  under buildScript/test (root_process_guard, root_recovery_gate,
  root_service_handoff, root_sysctl_wal, boot_tether_parser and
  root_cleanup_journal) and 21 Python tests under Toolkit tools.
  The ROOT DNS cache preflight requires a root container and was not run here.

## Artifact identity

These are GitHub Actions archive digests from metadata. Verify the downloaded
archive before extraction. Individual binaries have different hashes.

| Artifact | ID | SHA-256 |
|---|---|---|
| APKs | 17218421732 | 20ccb835b2bc0d3bd48ec371190554ffd07caf107ec07f14a0785f7fa9d0b7cf |
| WPToolkit-android | 17217477755 | a23f7f90c0e5c34156d65439e769d87b670e750159bb77a6d97a9643e8894c52 |
| WPToolkit-1.1-preview-windows-x64.zip | 17217403874 | ca4f7592abd6c62dc16546338d4f2c46939e9f11165f3844c838d3bf34b9739a |

## Device acceptance remains open

Use the [Hub checklist](https://github.com/niedigger4237/VladBox/blob/fa7ea87851f3dbb99e8f6b4f0b15dba997d30abc/docs/s11-device-checks.md).
Cover VPN and all four ROOT modes, boot, Service Control, Doze, Wi-Fi/LTE
handover, stop cleanup, DNS and IPv4/IPv6 egress. Verify imports and exports
on the real apps, standalone and chained Proton/WARP, MASQUE, and Windows
on a physical network. Prior carrier observations do not validate these
builds. The S10 detour experiment stays off by default. Logical bind success
does not prove that a remote handshake or application request succeeded.
