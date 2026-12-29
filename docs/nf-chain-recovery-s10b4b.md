# S10B.4b — Box synchronous recovery shutdown barrier

Baseline f99c3d8d609fde8b4469b0f0e1810c8a568b2e45; CI 50042488126 succeeded (graph and serialization race steps, Android build).

Scope.Cancel separates lifetime cancellation from cleanup without changing existing Scope.Close behavior. Box.Close cancels the scope, then invokes NetworkManager.StopRecovery, then performs the existing reverse-order cleanup. StopRecovery permanently sets an atomic admission gate, cancels pending interface/power updates, clears pending reset, and drains resetRunAccess. Public resets reject immediately once stopping; lock-held paths recheck admission. Late monitor events are rejected; the Windows power entry has an early gate. This barrier covers synchronous NetworkManager reset hooks and monitor updateInterface, not arbitrary network environment callbacks or all asynchronous native workers.

Tests cover in-flight synchronous reset drain, prompt late rejection, monitor cancellation, repeated stop, stop before start, and actual Box.Close ordering against a cleanup callback. Existing route/native handover tests remain in CI; a root-package Box test step is added. No local run claimed.

Limits: no forced interruption of a legacy hook using an independent context; drain waits for it to finish. A hook must not reenter Box.Close/StopRecovery. Async workers, Android bridge's extra endpoint/DNS operations, live provider mutation, concurrent Start/Close, and complete upstream/call-site audit remain separate contracts. This does not activate graph-based recovery, change DNS policy, or claim universal transport readiness. No Android pin or main changes. Next: lifetime lease for live registered topology and nested/provider audit before graph execution.
