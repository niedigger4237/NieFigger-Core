# M7A.6a — CONNECT-IP QUIC defaults

Reference: sing-box-lx d5b7200f0eb148c8f95fcbd407c0fdff77c36e98, protocol/masque/outbound.go and outer_packet_size_lx.go. NF Core baseline 360576c55eaed109d1a13d0357a9957f8c8404ef.

LX derives initial QUIC packet size as inner MTU + 51, bounded to [1200,1452]. Apply that default only to CONNECT-IP (1280 inner, 1331 initial). Preserve explicit initial size and its existing PMTUD behavior, L4 defaults, TLS authentication, Auto policy, and timeout settings. Match LX UDPFragmentDefault for H3/Auto CONNECT-IP, with explicit UDPFragment override honored by the existing shared dialer. H2-only and L4 use their original dialer options. Add config trace and test the derived/explicit/legacy defaults and local H3 roundtrip.

quic-go mod.15 versus mod.16 comparison exposes ErrNoMoreStreams after GOAWAY; no SETTINGS fix observed in the compared patch. Do not update global dependencies yet. LX uses DialEarly and an alternate CID/packet connection path; keep authenticated Dial for this controlled experiment. The MTU change targets datagram capacity and is not a demonstrated fix for the observed missing peer SETTINGS. Device tests and CI required; URL Test startup race remains separate.
