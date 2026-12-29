# S10 combined block 1 — protocol audit and resumable readiness

Baseline c0d9dd179d44bda3b0931c908af337b9b0031793, CI 50053009057 success.

## Additional source audit
- WireGuard: InterfaceUpdated schedules updateBind; embedded physical VPN calls RefreshAndroidNetwork separately. TransportReady is local startup/data-plane state, not proof that a particular rebind finished. Do not infer generation completion from it.
- MASQUE: ResetNetwork retires outer session, cancels pending setup and resets backoff; keeps inner device. Existing lazy session generation rejects stale setup. Do not require a remote session/ping before declaring local dispatch complete.
- WARP endpoint wrapper creates a private WireGuard child asynchronously; its wrapper has no forwarding InterfaceUpdated or RefreshAndroidNetwork in the inspected file. Needs lifetime-safe child forwarding contract.
- OpenConnect client and OpenVPN client invoke native RestartSession from InterfaceUpdated; the returned call does not prove remote connectivity or completion. OpenVPN server is a different lifecycle. Tailscale injects a netmon event. No new restart owner.
- Bond/Failover private children are created through UnsafeCreateOutbound and their References are not the same as registered Dependencies. Parser returns the underlying instance; Bridge delegates Start to backend. Tor/TrustTunnel/Call/AnyTLS/ShadowTLS have no direct InterfaceUpdated found in inspected outbound files; absence alone is not a readiness guarantee.
- Sudoku declares InterfaceUpdated() without context, so it cannot satisfy adapter.InterfaceUpdateListener. Corrected signature, canceled admission, compile assertion and targeted CI test. SSH unsynchronized clientConn reads in hook and cleanup remain a separate concurrency issue; connect holds clientAccess while dialing, so naive locking can make handover wait on a remote operation.
- Provider updates use registered Create/Remove, but their list publication and health callbacks remain separate.

## Resumable progress
RecoveryProgress.Pass separates Start and Poll, tracks ready/started/observed tags within one generation and avoids replay of successful operations. Independent paths can proceed. Router invalidation precedes newly admitted observers and only occurs when progress changes; no idle polling, timers or new goroutines. Callback errors terminate the generation. This is a synchronous state machine, not an actual native completion adapter. It requires a protected stable graph, caller serialization, and topology identity validation before continuation across leases; it cannot be used directly across arbitrary live manager changes. Tests cover pending readiness, no replay, independent observers, no idle reset, cancellation and terminal error.

## Remaining activation gate
This combined block is partial: native generation-specific completion adapters, topology revision/identity validation across leases, Busy scheduling and actual NetworkManager integration are still open. Upstream comparison and build-tag inventory incomplete. The new state machine is not called by ResetNetwork; only Sudoku listener correction changes a protocol hook. Android pin unchanged. No local execution, CI is the verification gate. Do not claim universal recovery until actual protocol adapters, runtime integration and device tests pass.
