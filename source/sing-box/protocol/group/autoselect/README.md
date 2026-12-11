# NF Core Auto Select — selection policy

Independent selection policy; not registered as an outbound and not usable
by the application yet. Existing URLTest and selector are unchanged.

Reference semantics: XTLS/Xray-core at c932fd8f660513b27db4eed517317d98e59d25c8,
app/router/strategy_leastload.go, app/router/strategy_leastping.go,
app/observatory/burst/healthping_result.go and healthping.go.
The implementation is separate and uses no Xray dependency.

- LeastPing minimizes measured delay; leastLoad ranks by weighted population
  deviation, then average, failures, sample count, tag.
- A single successful burst sample uses half its RTT as deviation.
- Positive tolerance excludes failure ratios above the threshold; zero disables
  that filter. A node without any successful samples is never eligible.
- Baselines are traversed in supplied order; expected is a minimum pool size
  when positive, not a hard maximum. Each leastLoad call chooses uniformly within
  that pool. No baseline and zero expected means one candidate.
- Unobserved, expired and ambiguous observations cannot route traffic.
  Empty pool is fail-closed rather than the provider's direct fallback.
- LeastPing keeps the first minimum in whole milliseconds. Tolerance is
  compared at Xray protobuf float precision. Invalid inputs are rejected.
- ResolveCosts matches substrings or Go regexps against provider tags in order.
  A non-positive value extracts the first decimal in the matched text,
  defaulting to one. Empty matches are skipped. Invalid rules fail closed.

Next stage: bounded probe scheduling, observation freshness and cancellation;
then outbound registration, TCP/UDP dispatch and lifecycle integration.
Do not change the app's pinned core until end-to-end tests pass.
