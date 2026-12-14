# Windows port — stage 3: protocol loopbacks

Stage 2 [CI 49365418128](https://github.com/niedigger4237/NieFigger-Core/actions/runs/49365418128) passed on Windows/amd64 at 369f8e8723529bd1376b2d777711fc1e9cb52e49. The verbose log contains 223 PASS lines (including subtests), no SKIP lines; route/rule and dns/transport/local/systemconfig reported no tests matching the filter. This is not exhaustive coverage. WireGuard device and transport tests passed, as did native DNS, traffic accounting and sing-tun monitor regressions.

Stage 3 runs two separate native nf-core.exe processes per case, using a local HTTP backend and a mixed inbound on the client with no direct fallback. Each case checks both configurations, listener readiness and three distinct end-to-end HTTP payloads. Cases: VLESS TCP, VLESS WS, VLESS XHTTP packet-up, VMess TCP, Shadowsocks AES-128-GCM, Trojan TLS, VLESS TLS with Firefox uTLS. TLS uses an ephemeral self-signed test certificate explicitly trusted by the client, without insecure mode. Only loopback traffic, no TUN/administrator/system proxy changes. Processes are terminated by the harness, not a graceful-stop test.

Run: python buildScript/windows/protocol_smoke.py dist/nf-core-windows/nf-core.exe

Not included in this batch: real Reality, WG/AWG end-to-end traffic, Hysteria2/TUIC, UDP data path, remote interoperability, TUN, network transitions, and NaiveProxy. CI outcomes pending. No runtime source changes.
