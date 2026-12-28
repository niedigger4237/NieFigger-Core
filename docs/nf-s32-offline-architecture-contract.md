# S32 — Isolated offline architecture contract

The physical acceptance of S28/S29 is explicitly deferred, not passed. S27 consolidated the green independent local lifecycle suite. S31 read-only comparison identified structural differences between NF Core 1.14 and the pinned Lx reference: MASQUE outbound versus endpoint, WireGuard backend and selected dependency versions.

This prototype runs only on `experiment/s32-architecture-contract`. No production module, runtime protocol, route, configuration, Core pin, APK or main branch is modified. It does not open sockets, download or compile the reference core, initiate a VPN, or contain a public service configuration. The reference JSON records factual source metadata from the previously inspected pinned revision, not copied routing logic.

The Python standard-library checker compares declared role and dependency metadata from the local source and the reference descriptor. Missing, malformed or unpinned evidence fails closed. A structural mismatch yields NO_GO_DIRECT_BACKPORT; even a textual match yields REVIEW_REQUIRED, never an assertion of runtime compatibility. The selected dependency versions are declarations, not resolved binaries or security findings.

The unit tests and CI produce an auditable JSON report. This is an **offline compatibility prototype**, not a network prototype of Handshake Detour. The existing local fixture evidence cannot establish external path availability or an exit IP.

No additional runtime tests are claimed.
