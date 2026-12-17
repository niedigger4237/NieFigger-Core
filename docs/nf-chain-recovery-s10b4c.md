# S10B.4c — registered outbound recovery mutation lease

Baseline c45738e170a73315273dd085188d340f198c595d, CI 50044398956 succeeded including graph, reset serialization, Box shutdown and Android build.

Provider audit: adapter/provider/adapter.go UpdateOutbounds constructs namespaced tags and uses the shared OutboundManager.Create; removal and Close use OutboundManager.Remove. Provider local and remote invoke their adapter through distinct lifecycle/update paths. Registered provider nodes therefore participate in the same manager mutation lock. A provider update is not a single atomic graph transaction: its own list publication, health checks and group callbacks are separate. Nested Bond/Failover private children remain outside this contract.

TryWithRecoveryGraph uses startAccess.TryLock and the existing snapshot helper. It retains the lock for one synchronous visitor, excluding manager Start/Create/Remove and old lifecycle removal while the visitor runs. The manager's access RWMutex is not held across visitor execution, so read-only lookups work. Busy is explicit, with no fallback or waiting; a future caller must preserve pending work and retry under a defined bounded policy. No runtime reset caller uses this lease yet. The visitor must not invoke mutations, recursively acquire snapshot/lease, wait on mutators or retain objects for asynchronous use. Box shutdown must independently drain the visitor before scope cleanup; this is not a general-purpose lifecycle pin. Endpoint list capture is frozen; append-only endpoint additions are not excluded by startAccess.

Tests use actual Manager lifecycle cleanup through Scope.Remove, exercising replacement/removal, lease ownership, busy and canceled admission, read-only lookup and visitor error release. Existing TestNFRecoveryGraph CI regex includes these tests. No local execution claimed.

Remaining before graph execution: audit InterfaceUpdated hooks for reentrant calls and indirect lock dependencies, define pending Busy handling and topology changes, keep DNS-only events separate, and verify generation ownership across asynchronous native work. S10A.2 not complete. Android pin, app, WP Toolkit and main unchanged.
