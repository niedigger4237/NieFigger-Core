# MASQUE M3 transport audit

H2 uses Cloudflare CONNECT-IP over TCP/TLS with raw IP payload capsules
(the pinned connect-ip fork strips/adds the H3 context ID at the H2 boundary).
H3 uses UDP/QUIC and CONNECT-IP datagrams with a context ID. Do not substitute
generic CONNECT-UDP or change this provider-specific framing.

Changes: bounded H2 capsules, validate IPv4/IPv6 lengths, preserve caller
buffers, recalculate H2 IPv4 header checksums over the full IHL, isolate ALPN
per connection, reject empty peer certificates and missing pins, close rejected
H3 sessions and handle handshake cancellation. Loopback tests use synthetic
client/server P-256 certificates and local H2 and H3 CONNECT-IP servers.
They are not a live Cloudflare connectivity test. H3 IPv4 options checksum
handling remains in the pinned connect-ip dependency; inspect in M4 before
release. M4 will address tunnel shutdown, reconnect and cancellation ownership.
