# S10B.2 — isolated recovery planning and generation tokens

Baseline 9d9b2d165b3c06daf9bf9d9885bd855867b20459; workflow 50034284454 (codec and Android) succeeded, including S10B.1 graph test step.

This change introduces an immutable registered-graph planning primitive in adapter/outbound. It reuses startup validation, copies tags/dependency slices, retains original transport objects, returns dependency-first full plans or reverse-transitive affected plans. Unknown changed tags reject the entire plan; empty is no-op. Healthy dependencies of a changed consumer are not reset. No dial, fallback, background work or transport mutation is performed. Snapshot capture must be performed by a future lifetime-safe manager integration; this does not itself pin or synchronize live objects.

RecoveryGenerations provides per-owner monotonic IDs, synchronous cancellation of superseded contexts, parent cancellation, and terminal Close. It is not a side-effect gate: checking Current then publishing is not atomic. The future coordinator must serialize resets/publication and carry the generation through asynchronous native operations. Do not use the token alone to claim stale publication impossible.

Tests exercise diamond/partial/empty/unknown plans, original identity, snapshot isolation, invalid graph, concurrent Begin and parent/close cancellation. Existing CI regex TestNFRecoveryGraph includes them. No local execution claimed.

Remaining: S10A.2 optional protocols, providers, nested children, native signal inventory and upstream comparison. S10B.3: deterministic tests for overlapping ResetNetwork entry points, lifetime-safe snapshot capture, reset ownership and separate DNS-only/physical phases. Nested private child identity and dynamic observers require explicit contracts. No wiring to NetworkManager, no Android pin update, no changes to AWG/MASQUE, no WP Toolkit changes.
