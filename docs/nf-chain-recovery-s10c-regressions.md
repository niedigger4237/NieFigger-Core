# S10C — concurrent runtime regressions, part 1

Baseline 90ec323b47c1db7622ed237db49cb78183117d31, CI 50069121159 passed.

Fixes: coordinated observer scope is separate from phase deadline, but now explicitly canceled on failure, next coordinated attempt (including legacy admission rejection), shutdown, or Box scope cancellation. ROOT WireGuard updateBind returns ErrNoRoute if no valid default interface, rather than falsely completing the local bind; legacy async entry continues to ignore the result. No new retry schedule.

Tests exercise the actual bridge API and real registered managers with controlled native completion: canceled event, stale completion arriving during new generation, concurrent replacement during native wait (lease released, identity rejected), shutdown without waiting for callback, failure cancellation of independent observers. These are host regression fixtures, not device tests. Existing route race regex includes tests; WireGuard native test checks missing default route. Existing graph/failclosed and group tests remain. No local runs claimed.

Limitations: native work already in flight is still owned by endpoint lifecycle; cancellation is cooperative. The coordinator does not freeze transport dependencies while native work runs, and the replacement test verifies rejection of subsequent dispatch, not that every native I/O is prevented. Periodic observer work and AutoSelect's existing lifetime-owned sweep are not forcibly joined by canceling the event context. Provider-backed/private child graphs still use legacy; full upstream audit and Android device matrix pending. No app pin or main changes.
