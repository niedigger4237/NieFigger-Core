# Windows port — stage 2: regression inventory

Baseline: Android 1.0.2 NF Core pin 5b98d486532696626706ee117dca56e3384bef2e.
Stage 1 commit f9bc9dcb14408c503c1f16d74b3a080d012b86dc passed [Windows CI 49363938420](https://github.com/niedigger4237/NieFigger-Core/actions/runs/49363938420). The runner log confirms Windows/amd64 Go 1.26.4, CLI check, loopback HTTP mixed-to-direct forwarding, and native tests in protocol/group, protocol/group/autoselect, transport/v2rayxhttp and transport/v2raygrpclite.

## Findings and disposition

| Area | Source evidence | Stage 2 disposition |
| --- | --- | --- |
| Auto Select / XHTTP | protocol/group and transport/v2rayxhttp | Stage 1 native tests passed; keep as-is. |
| Traffic counters / chain | boxapi, common/chainstats, common/trafficcontrol, experimental/clashapi | Run existing NF tests on Windows. |
| WG/AWG / reserved / recovery | transport/wireguard, wireguard-nf/device, wireguard-nf/conn/bind_windows.go | Run NF test suites; inspect any failures before modifying runtime. Real remote handshake, physical network handover and sleep remain unverified. |
| DNS cache | dns/nf_persistent_network_context_test.go; common/androidcli/manageddns/client_stub.go | Test common cache logic; Android physical observer not available. Do not activate persistent disk cache on Windows until platform scope is implemented and validated. |
| Local DNS | dns/transport/local/systemconfig/source_windows.go | Enumerates active Windows adapters and filters owned interfaces; this is not Android managed DNS. |
| TUN / routing | sing-tun-nf/tun_windows.go, internal/wintun/dll_windows.go, monitor_windows.go, protocol/tun/nf_route_sets_test.go | Common route and monitor regressions only. Wintun uses in-memory embedded DLL loading; actual adapter/driver and WFP tests deferred. |
| Android-specific patches | adapter/nf_android_network_refresh.go, Android socket controls, managed DNS | Mock-level tests may pass; not evidence for a Windows implementation. |
| System proxy | common/settings/proxy_windows.go | WinINet Enable/Disable exists; prior proxy settings restoration and per-user service context must be designed/tested. |
| NaiveProxy | build tag omitted | Separate native Windows Cronet build required. |

Stage 2 adds native Windows test steps only. No Go runtime edits, no Android pipeline changes, no privileged TUN tests or system-wide proxy changes. The CI uses CGO=0 and does not claim race detector coverage. Existing test selection is based on NF/NieFigger/AutoSelect naming; package output and skips need review before declaring the stage validated. This is a regression inventory, not an exhaustive audit of every historical patch or proof of actual remote protocol support.

Next: review Windows CI outcomes, repair only demonstrated platform defects, then test real protocol loopbacks and TUN lifecycle on a Windows host. Keep main and the Android release pin unchanged.
