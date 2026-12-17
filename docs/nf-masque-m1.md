# NF Core MASQUE — stage M1

Experimental build activation only. Existing Android and Windows development
branches are not changed. No app integration, live WARP registration, static
credential import or H3-to-H2 fallback in this stage.

The checked-in extended 1.14.6 sources already implement MASQUE, including
CONNECT-IP over H2 and H3, a gVisor stack, and an optional system device.
The existing build scripts omitted the with_masque tag. The experiment adds it
without changing dependency revisions or the existing AWG/QUIC/gVisor flags.

CI constructs a MASQUE outbound for both HTTP modes without starting the box
(no Cloudflare API calls), then builds native Android ARM64 or Windows x64.
Windows also runs the existing platform regressions. This is a compile and
configuration gate only, not proof of a working tunnel.

Before enabling application export, implement a validated static credential
path that never re-enrolls the existing Cloudflare device, bypasses the
automatic profile cache for static imports, and supports both address families
without panics. Audit TLS pinning, endpoint selection, shutdown/reconnect,
and test actual H2/H3 traffic before considering fallback or release.
