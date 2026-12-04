# NieFigger-Core — December experimental snapshot

This branch contains the reviewed sing-box Extended 1.14.6-extended-2.7.4 source, WireGuard-go Extended, sing-tun and MetaCubeX uTLS. See source/PROVENANCE.txt and migration/patch-review.md. Historical patches are not reapplied; original December XHTTP is retained.

## Validation and standalone Android build

Pushes run targeted race regressions and the source contract check. The separate **NF-Core December Android build** workflow is restricted to experiment/nf-core-december and uploads standalone ROOT artifacts (no release or APK). ARM64-only and Native NaiveProxy are defaults; all three supported ABIs may be selected. Go 1.26.4, NDK 28.0.13004108, SDK platform 36 and build-tools 36.0.0 are required. The managed ROOT DNS helper is generated from Java and embedded during compilation. Artifacts include per-ABI module metadata, provenance and SHA256SUMS.

Local Linux x86_64 commands:

```sh
bash buildScript/december/check-source.sh
ROOTCORE_ABIS=arm64-v8a NATIVE_NAIVE=1 bash buildScript/december/build-root.sh
````

The legacy Patched ROOT Core workflow belongs to main and is not the December pipeline. The app-specific embedded VPN libcore AAR is built in VladBox; its migration to the identical pinned snapshot is a separate integration step. Do not install standalone artifacts as a replacement for the embedded VPN library. No production release is implied.

Preserve upstream licenses and notices in source directories.

A deliberate change to `buildScript/december/build-request.txt` also requests an ARM64 + Native Naive build on this branch, without requiring the workflow to exist on main. Ordinary source commits still run only regressions. Manual dispatch retains the ABI and Native Naive options when available.
