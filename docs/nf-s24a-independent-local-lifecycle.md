# S24A — Independent local lifecycle regression

## Prior evidence

- S22E Core revision `42595f5942111a4dc6ae885ecd07b019fc24732d`: CI green.
- S23C Hub revision `a9794b6e7b8ed2a5750ae542cff7fc4663ed102e`: [signed Preview CI](https://github.com/niedigger4237/VladBox/actions/runs/52297245252) green.
- User-provided OnePlus 13 screenshots show separate MASQUE HTTP/2 and HTTP/3 published sessions with zero consecutive setup failures, WireGuard transport ready with one established peer, and unavailable state on stop followed by an established sample on reconnect. This is evidence of local diagnostic presentation, not a reachability or exit-address measurement. ROOT, long-duration and other device checks remain unverified.

## Scope

Exercise the already-existing authenticated loopback fixtures for each protocol concurrently as **independent** Go test processes. Add deterministic diagnostic-only tests for delayed independent observation, concurrent snapshot copies, and retired states. The new libbox tests use in-memory provider doubles, never a shared or composed transport. A dual snapshot is not atomic across the two providers.

Retain existing native/feature matrix and Java ABI regressions. No runtime code, dependencies, application pins, routing policies, or production branch are changed. No public endpoint is queried, and no handoff, route change, or end-to-end composition is implemented or tested.

Result: pending CI.
