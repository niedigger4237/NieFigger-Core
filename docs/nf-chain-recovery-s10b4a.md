# S10B.4a — registered recovery graph capture

Baseline eab9cf23775eee2adccb22633dd0a6a07c02a882, CI 50039140049 successful (codec including recovery serialization and Android standalone build).

Manager.RecoveryGraphSnapshot now uses startAccess and access in the existing Start lock order; it captures registered outbounds and endpoints and validates via RecoveryGraph. Scope cancellation is rejected at capture. Both public list accessors return independent slices, preventing external mutation of manager-owned backing storage. Endpoint registration remains append-only in the inspected manager. Tests use actual managers with synthetic registries: cross-manager topology, identity before/after replacement, duplicate tags, list isolation, concurrent capture/replacement, and canceled scope. CI includes the new tests through the existing TestNFRecoveryGraph pattern.

## Lifetime blocker found before reset integration

Box.preStart registers network before outbound/provider/endpoint/inbound. Scope.Close cancels its own context, then invokes cleanup callbacks in reverse registration order. NetworkManager's resetRunAccess drain is registered in its own scope, so endpoint/outbound teardown can already have started before the drain executes. A graph snapshot captures identity, not ownership; concurrent Create/Remove can close an instance after capture. Do not execute reset hooks based on this snapshot until Box-level admission/drain and mutation ownership are defined. Avoid holding manager access across arbitrary transport callbacks or assuming all callbacks are non-reentrant. Provider and nested private children are not represented by this API.

No ResetNetwork behavior changed here. No DNS-only, async native readiness, generation publication, retry or partial reset integration yet. S10A.2 remains open. Next: explicit Box shutdown admission/drain and mutation lease contract with deterministic tests, then graph-based phase execution. Android pin, WP Toolkit, and main unchanged. New tests not locally run.
