# NF Core MASQUE M2 — pre-enrolled credentials

New opt-in outbound field: credentials (private_key, public_key, ipv4, ipv6).
Private key is Base64 SEC1 DER P-256; public_key is the enrolled peer's
Base64 SPKI DER P-256 (not the client's public key). At least one assigned
interface host address is required, either bare or /32 or /128 as appropriate.

Use explicit address (literal endpoint IP) and port. use_http2 selects
H2 rather than H3, independent of the credential family. Default SNI is the
existing Cloudflare CONNECT-IP SNI; peer key verification is mandatory.
Do not include profile, device ID, bearer token, license, or recreate flag.
Static mode currently requires system=false and use_l4_proxy=false.
There is no persistent credential cache write or registration fallback.
Existing automatic profile registration remains available.

Validation occurs during outbound construction (CLI check). Tests only
use synthetic P-256 credentials and never start a live tunnel.
This stage establishes the import contract, not network compatibility.
The existing Windows native DNS baseline remains an independent red gate
until verified on an appropriate underlay.
