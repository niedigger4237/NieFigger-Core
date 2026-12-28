# S22E — Android diagnostic library build

Baseline: `fef64238a97cead7317edb7af4e5b0f82fb8227b`.
S22D [CI 52289527580](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52289527580): 5/5 jobs passed, including optional feature builds and host Java binding generation. Java contract artifact: [18047332061](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52289527580/artifacts/18047332061).

Build an isolated, ARM64-only, Android API 24 diagnostic libbox AAR on the existing integration branch. Use Go 1.26.12, JDK 17, the existing Android NDK 28.0.13004108 and gomobile/gobind v0.1.13 pin from the project build tooling.

The diagnostic tag set includes the two transports already validated in S22, not the full application protocol/feature matrix. It deliberately excludes the native Cronet feature and is not a production pin or drop-in replacement for the current NF Hub AAR. No protocol routing logic is changed. No APK, signed release, distribution to devices or external VPN operation is part of this step.

The CI must inspect the AAR ZIP, compiled JVM methods and getter types through javap, and the actual native AArch64 ELF header before publishing the AAR as an Actions artifact with metadata and SHA-256 checksums. This does not constitute Android device execution, alignment certification, or public service interoperability.

Result: pending CI.
