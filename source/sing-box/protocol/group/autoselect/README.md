# NF Core Auto Select — stage 4A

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
  when positive, not a hard maximum. Selection within that pool belongs to the
  runtime. No baseline and zero expected means one candidate.
- Unobserved, expired and ambiguous observations cannot route traffic.
  Empty pool is fail-closed rather than the provider's direct fallback.
- LeastPing keeps the first minimum in whole milliseconds. Tolerance is
  compared at Xray protobuf float precision. Invalid inputs are rejected.
- Cost expressions and regex matching are not implemented here; the policy
  accepts resolved numeric weights. No unresolved cost expression should be
  silently discarded at the future import boundary.

Next stage: bounded probe scheduling, observation freshness and cancellation;
then outbound registration, TCP/UDP dispatch and lifecycle integration.
Do not change the app's pinned core until end-to-end tests pass.
