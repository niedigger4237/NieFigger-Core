# NF Core (NieFigger-Core)

The checked-in source of NF Core for [NieFigger Hub](https://github.com/niedigger4237/VladBox). The main branch contains the reviewed sing-box Extended 1.14.6-extended-2.7.4 snapshot, WireGuard-go Extended, sing-tun and MetaCubeX uTLS, with NF Core changes integrated directly in the source. No historical patch replay or runtime core replacement is required.

## Source and integration

- `source/sing-box`, `source/wireguard-nf`, `source/sing-tun-nf` and `source/utls-lx`: actual Go modules and their upstream notices.
- `source/PROVENANCE.txt`: pinned upstream revisions and historical review notes.
- `migration/patch-review.md`: historical migration and regression evidence, not build instructions.
- The Android app builds both standalone ROOT and embedded VPN from an immutable NF Core commit. Its verified runtime pin remains `087241f050cb23c58e23fe7b8ea6c58b3dec33a6` until an intentional source update. The app branch is `material-interface`.

## Validation and standalone Android builds

Pushes to main run targeted race regressions and persistent DNS regressions, without building Android artifacts. Use Actions → **NF Core Android build** → Run workflow on main for standalone ROOT artifacts. ARM64-only and Native NaiveProxy are defaults; all three supported ABIs may be selected. The workflow does not publish releases or build APKs.

Local Linux x86_64: Go 1.26.4, JDK 17, Android NDK 28.0.13004108, SDK platform 36 and build-tools 36.0.0.

```sh
bash buildScript/december/check-source.sh
ROOTCORE_ABIS=arm64-v8a NATIVE_NAIVE=1 bash buildScript/december/build-root.sh
```

Output: `dist/nf-core-december/` with binaries, build-info.txt, per-ABI module metadata and SHA256SUMS. The directory and script paths remain compatible with the app's pinned build contract. Do not use standalone artifacts to replace the embedded VPN library.

The old patch-based build, obsolete migration scripts and old core-only publishing workflow have been retired from main. Historical commits and experimental branches remain available. Original December XHTTP remains intact; deferred experimental XHTTP changes are not merged. Preserve upstream licenses and notices.
