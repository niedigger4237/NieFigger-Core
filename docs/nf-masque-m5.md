# M5 — optional automatic H3 → H2 fallback

Static CONNECT-IP credentials only. Keep use_http2=false, set auto_http2=true
and explicitly provide http2_address (literal IP) and http2_port. address
and port remain the H3 endpoint. Never infer an H2 endpoint from H3.
Manual H2/H3 retain their existing configuration and semantics.

First try H3. Only explicit pre-response network unreachability/refusal or
timeout may trigger H2. No fallback after any HTTP response, cancellation,
TLS authentication failure or ambiguous protocol error. Both attempts use
the same P-256 credentials and peer pin and independent handshake deadlines.
On H2 success stick to H2 for this tunnel's lifetime; restart tries H3 again.
A failed H2 attempt returns to the controlled reconnect loop. No background
probes, no concurrent handshakes, no automatic re-registration.

Tests exercise fallback policy, independent time budgets, sticky selection
and incompatible options. Existing local H2/H3 packet tests remain required.
No live Cloudflare network test is implied. Exporter integration is M6.
