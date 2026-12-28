# S26A — Native unavailable-peer safety test

Prior results: Core S24B [five green CI jobs](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52303979798), Hub S25B [three green CI jobs](https://github.com/niedigger4237/VladBox/actions/runs/52307874010). The S23C physical screenshots showed independent diagnostics and refresh after stop/reconnect. The new freshness/ANSI presentation has CI evidence but has not been physically re-accepted.

A new test uses the existing synthetic TUN and a silent ephemeral localhost UDP receiver with no authenticated peer. It requires observed native UDP output, checks that the synthetic test payload is absent from all datagrams in a bounded observation window, verifies no Established state or plaintext delivery, then verifies ordinary native device retirement. It deliberately does not respond to WireGuard, perform route changes, use public VPN services or emulate a proxy.

The test is not a proof of encryption security, all-packet or OS-wide leak protection, connectivity, handoff behavior or any public exit IP. Existing authenticated loopback, MASQUE, optional feature and Java API tests remain in CI. No production code, pins or app builds are changed.

CI pending.
