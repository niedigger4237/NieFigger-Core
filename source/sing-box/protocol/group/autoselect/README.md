# NF Core Auto Select (4A and 4B)

This package implements selection policy and an outbound observation scheduler.
It has no Xray Core dependency. Registration of the `auto_select` outbound,
connection dispatch and application integration are still pending. Keep the
existing application core pin and import restrictions until runtime and UI
checks pass.

The reference is [XTLS/Xray-core at c932fd8](https://github.com/XTLS/Xray-core/tree/c932fd8f660513b27db4eed517317d98e59d25c8),
particularly `app/router/strategy_leastload.go`, `strategy_leastping.go`,
`weight.go`, `app/observatory/observer.go`, the burst observer, health ping
and HTTP client under `app/observatory/burst`, and `infra/conf/router_strategy.go`.

## Selection

- Supply only resolved candidates that support the requested network.
  Use original provider tags for candidates, reports and weights. Never
  synthesize members from unmatched prefixes.
- `LeastPing` keeps the first minimum in whole milliseconds.
- `LeastLoadPool` ranks by population RTT deviation multiplied by the square
  root of the cost, then by average RTT, failures, descending sample count
  and tag. The strict maxRTT filter compares whole milliseconds. Positive
  tolerance excludes failure fractions above the configured protobuf float
  threshold. Zero disables this filter. All-failed members stay ineligible.
- Baselines apply in order with a strict upper bound. Positive expected
  counts establish a minimum when enough members qualify. A matching
  baseline can admit more members. With zero expected, exhausted baselines
  may return an empty pool. Without baselines the default pool size is one.
  `LeastLoad` draws uniformly from the resulting pool on each call.
- Call `ResolveCosts` once per definition. The first nonempty substring or
  Go regexp match wins. Non-positive rule values extract the first decimal
  in the matched text, defaulting to one. Invalid expressions fail validation.
- Empty tags and pools mean no route. Never implicitly apply a source
  fallback tag. An unobserved, ambiguous or expired member cannot qualify.

## Observer lifecycle

Call `StartObserver` with the core context and the resolved `Member` list.
Each original tag maps to a unique native proxy outbound. The constructor
validates the whole plan before starting any checks. Read `Snapshot()` for
each decision. Results appear incrementally and expire even without new
writes. An empty snapshot before the first success is normal. Call `Close()`
when stopping or replacing the group. It cancels timers and probes, waits
for all workers and makes subsequent snapshots empty. Outbounds must honor
dial context cancellation. Create a new observer when membership changes.

- **Observatory** sends GET and keeps only the latest outcome. For leastLoad
  the whole-millisecond delay is also the deviation. Sequential checks run
  in tag order with an interval between members. With concurrency enabled,
  the interval separates completed sweeps. Defaults are 10 seconds between
  checks and a 5 second timeout. NF expires results after two worst-case
  sweeps, including the timeout budget.
- **Burst Observatory** completes one immediate sweep before scheduling
  randomized checks. Each member gets `sampling` independent random offsets
  per `interval × sampling` window. The next window cancels unfinished work.
  The bounded ring retains the last `sampling` outcomes for at most two
  windows. A single success uses half its RTT as deviation. Defaults are
  HEAD, 10 samples, 1 minute interval (minimum 10 seconds) and 5 seconds
  per probe. The 8 hour, 1 sample case retains results for up to 16 hours.
- One dispatcher limits concurrent work to 8 workers by default, configurable
  up to 32. Limits are 1,024 members, 1,024 samples per member and 65,536
  total slots per observer. Oversized or overflowing plans fail validation.

## Network constraints

Only HTTP(S) HEAD and GET are supported. Checks dial the member directly
through its NF `DialContext` and use core certificate roots and time.
The transport ignores environment proxies, does no local target resolution
and never follows redirects. Any HTTP response establishes reachability.
Burst GET also reads the complete body. Ordinary GET measures through headers.

A blank `connectivity` disables secondary checks. Xray uses a direct path
for a configured control URL. NF requires an explicit proxy in
`ConnectivityOutbound` for that URL and rejects configurations missing one.
A failed control leaves the previous result to expire normally. A successful
control records the original failure. Neither path creates a fallback route.

## Verification

From `source/sing-box`, run `go test -race -count=3 ./protocol/group/autoselect`
and `go vet ./protocol/group/autoselect`. Tests use synthetic outbounds,
in-memory HTTP connections, virtual time and a local TLS test server.
