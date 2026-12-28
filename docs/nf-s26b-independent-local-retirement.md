# S26B — Synchronized independent local fixtures

S26A [all five CI jobs](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52314229339) passed. The new unavailable-peer test ran five times: each observed a local datagram, no synthetic plaintext marker, and no established state.

S24A previously ran the fixtures in parallel, without synchronized checkpoints. S26B uses the existing local MASQUE HTTP/3 and authenticated WireGuard observer fixtures in two separate test processes, with fresh directory markers used solely to coordinate test timing. For each of three runs, both local fixtures first report published/established state; MASQUE is explicitly closed and its peer read ends; the unrelated WireGuard fixture then samples its existing state and exchanges two synthetic test packets between its unchanged local peers. Both WireGuard devices are then retired normally.

There is no shared or composed transport, no external destination, no route change, no endpoint change, and no production code. Markers cannot alter networking. This establishes only the independence of these local fixtures at observed checkpoints, **not** handoff behavior, real-world exit IP, uninterrupted authentication between observations, or general traffic leak prevention. Existing regressions and feature matrix remain enabled. No app pin or APK changes.

CI pending.
