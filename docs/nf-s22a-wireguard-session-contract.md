# S22A — WireGuard local session observation contract

Branch baseline: `88e3ee2092b6d98fa815e055de84fbdfba048908` (S20 WireGuard).
The MASQUE experiment remains independent: S21D at `c19f99d51b3c1b80f5cc064c612288b87e363421`, [CI 52285988300](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52285988300).

## Evidence and limitations

- [S20 local WireGuard CI](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52283125446) passed over real authenticated Noise sessions between ephemeral loopback peers, including native UDP rebinding and bidirectional packet exchange. Handshake timestamps remained unchanged. This does not establish third-party VPN interoperability or exit IP behavior.
- `source/sing-box/transport/wireguard/endpoint.go`: `selectBind` distinguishes native UDP, client UDP dialer, and Proton stream transports. The existing S20 test exercises native UDP only; the other transports are separate contracts.
- `TransportReady` is local data-plane initialization, not remote session establishment. `BindUpdate` is a socket lifecycle operation. The existing restart path performs Down/Up, intentionally retires key material and requests a fresh handshake. These must not be conflated with retained authenticated state.
- `source/wireguard-nf/device/device.go`: `SetSessionStateFunc` is a passive, per-peer ordered transition observer. It does not replay current state and must be installed before peer startup when a complete view is required. Callbacks must not call back into Device.
- `source/wireguard-nf/device/peer.go`: duplicate state transitions are suppressed. Explicit peer stop clears key material, retires its session and reports PeerSessionNone. Session establishment is distinct from socket availability.

## S22A regression

`TestNFS22WireGuardLocalSessionObserver` installs observers before starting two ephemeral local peers, verifies that local bind startup alone does not report establishment, exchanges authenticated packets in both directions, waits for Established on both peers, stops both devices, and verifies their respective transition to None. The observer retains state enums only, not keys, addresses or credentials. The existing S20 rebind test and native recovery regressions remain in CI; the S22A result is pending CI.

No WireGuard routing, cryptography, device behavior, dependency version, public VPN profile, or production branch is changed. No production transport handoff or Proton exit is established by this test.
