# NF Core Auto Select

NF Core registers the native `auto_select` outbound through the Extended
outbound registry. The parent `group` package integrates this policy and
observer with routing, lifecycle, Clash API and traffic accounting. No Xray
Core dependency is required. App configuration generation, import and UI
are separate work. Keep the existing app pin until integration is verified.

The reference is [XTLS/Xray-core at c932fd8](https://github.com/XTLS/Xray-core/tree/c932fd8f660513b27db4eed517317d98e59d25c8),
particularly `app/router/strategy_leastload.go`, `strategy_leastping.go`,
`weight.go`, `strategy_random.go`, `balancing.go`, `app/observatory/observer.go`, the burst observer, health ping
and HTTP client under `app/observatory/burst`, and `infra/conf/router_strategy.go`.

## Native configuration

The following outbound fragment assumes two existing TCP-capable proxies
named `nf-a` and `nf-b`. It does not create them or fetch a subscription.

```json
{
  "type": "auto_select",
  "tag": "auto",
  "members": [
    { "tag": "proxy-1", "outbound": "nf-a" },
    { "tag": "proxy-2", "outbound": "nf-b" }
  ],
  "strategy": "leastLoad",
  "least_load": {
    "max_rtt": "3s",
    "expected": 1,
    "baselines": ["3s"],
    "tolerance": 1
  },
  "observer": {
    "type": "burstObservatory",
    "destination": "https://connectivitycheck.gstatic.com/generate_204",
    "interval": "8h",
    "timeout": "3s",
    "sampling": 1
  }
}
```

Each member has a unique original `tag` for provider policy and a unique
`outbound` for the NF registry. References must resolve exactly. Startup
walks the dependency graph, including detours and the optional connectivity
outbound. Direct, unknown wrappers, nested groups, cycles, duplicate and
missing bindings fail validation. Supported proxies are VLESS, VMess, Trojan,
Shadowsocks, SOCKS, HTTP, WireGuard and Hysteria 1/2. A Selector can contain
Auto Select. All monitored members must support TCP for HTTP probes. Without
an observer, UDP-only proxies are allowed. Selection always filters by the
requested network. A live group pins its dependency graph. Rebuild the
group on membership changes, with a fresh observation history.

The strategy field is required. Only `leastLoad` accepts `least_load`,
including optional `costs` entries with `match`, `regexp` and `value`.
Both `leastLoad` and `leastPing` require `observer`. For `random` and
`roundRobin` it is optional. Following Xray, the latter two strategies
include unobserved members and exclude known failures. Round-robin order
follows the member array with separate TCP and UDP cursors.

Observer type is `observatory` or `burstObservatory`. Both accept
`destination`, `interval`, `timeout` and `parallelism`. Only ordinary probes
take `enable_concurrency`. Only burst probes take `http_method`, `sampling`,
`connectivity` and `connectivity_outbound`. Durations use Go duration strings.

## Routing and status

The manager resolves dependencies at StartStateStart and starts probes at
StartStateStarted. Scope cleanup cancels and joins the workers. Interface
updates invalidate the previous history and force a new sweep after transport
and DNS reset. Device and network pause events suspend checks and routing
until wake. If no successful sample remains after a completed sweep and the
interval exceeds one minute, a failed routing request can trigger a retry.
The minimum time between such sweeps is the larger of one minute and twice
the timeout. This retry preserves failure records and never retries the user's
connection through another outbound.

Each routed connection resolves its member once, including through an outer
Selector. Pre-match and status reads never advance rotation. Existing streams
remain on their original proxy. Normal core network resets and outer Selector
interruption settings still apply. Traffic trackers choose one configured
outbound counter from the captured chain, preferring the member, then the
group, then the enclosing selector.

Clash `GET /proxies/{tag}` and `GET /group/{tag}` report `type: AutoSelect`,
runtime tags in `all` and an empty `now`. The `auto_select` field contains
the strategy, observer mode, lifecycle state, `tcp_pool`, `udp_pool` and
members with provider and runtime tags, networks, state, last check, sample
and failure counts, delay and deviation in milliseconds when measured.
`GET /group/{tag}/delay` without a URL returns current native delays.
Explicit manual URL tests use the existing diagnostic path. They never
supply observation results to the routing policy.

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
writes. An empty snapshot before the first result is normal. Call `Close()`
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

From `source/sing-box`, run `go test -race -count=3 ./protocol/group/...`.
The repository workflow `.github/workflows/nf-auto-select.yml` includes
full registry and lifecycle tests with the Extended build tags, read-only
Clash queries, accounting, existing NF regressions, vet and Android ARM64
package compilation. The Reality fixture starts real VLESS TCP and gRPC
constructors against a local listener that withholds the handshake.
Successful dispatch and observation scenarios use synthetic peers and
virtual time. These checks do not include live subscription endpoints,
a device VPN or a production APK.
