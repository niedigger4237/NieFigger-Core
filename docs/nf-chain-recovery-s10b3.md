# S10B.3 — serialize legacy NetworkManager reset entry points

Baseline a0853b1224ead110a37bdf556a111b42f0cb2e02. CI 50036459210 completed successfully (codec and Android); graph/generation race step succeeded.

## Confirmed source discrepancy

NetworkManager.updateInterface and Windows resume held resetRunAccess, but public ResetNetwork did not. CommandServer, Android bridge and Windows suspend used the public entry without that lock. This commit places the existing reset body behind a common mutex, preserving the internal lock-held path for monitor/resume. It rejects canceled request contexts and a canceled started lifetime at admission, including manual background-context calls after that lifetime is canceled. It does not alter transport order, observer order, DNS-only semantics, or start new recovery owners. No mid-hook interruption is attempted.

## Tests

Public entry lock ownership (TryLock inside router callback is a deterministic contract test that would fail on the old implementation), 32 concurrent public resets, canceled admission and canceled started lifetime, internal lock-held entry. Existing native network pause/recovery tests run with the new CI route step. No local baseline or new test execution claimed; CI is the verification gate.

## Limits

Synchronous reset serialization is not full Box shutdown serialization: Scope cancels and closes components in reverse order, and further lifetime auditing is needed. Reentrant reset from hooks must be excluded by complete call-site audit. Android bridge's subsequent DNS clear and endpoint refresh are still outside the NetworkManager mutex. Native async work is not joined or generation-gated by this change. No graph capture, partial reset, DNS-only split, backoff or nested protocol changes yet. S10A.2 remains open; optional transports, provider paths, native signal inventory and upstream comparison remain. Android pin stays at b07cdbb7; no app or WP Toolkit changes.

Next: verify CI, audit outstanding reset callers and Box shutdown ownership, then introduce a safe graph snapshot and phased coordination before enabling dependency-based recovery.
