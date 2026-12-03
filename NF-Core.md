# NF-Core (experimental source migration)

The experimental branch of NieFigger-Core is the proposed NF-Core source repository. The existing main branch and release workflow are unchanged.

The initial import takes the exact reviewed NieFigger Hub snapshot `0e185a963aa0a3723fa1ab9ea8a759292f60caa0` on sing-box-extended 1.14.3, applies the active sing-box, WireGuard-go and sing-tun patch series once and runs the existing host regression suite before committing the resulting source tree. All upstream license and attribution files are retained. The imported `source/` directory contains sibling Go modules with relative replacements, plus regression/support sources and the patch hash manifest. The old patch files in this repository are historical and must not be used to build the new source tree.

After a successful import, source edits should be committed directly, not added as new patch files. Next: pin the imported commit in the application's experimental branch, update its source preparation and fingerprint verification, then migrate to 1.14.6 with regression-only CI. The Android libcore bridge and ROOT helpers are separate components; no ABI or executable path change is intended. No release publication or production branch merge in this phase.

The import workflow is a one-time bootstrap; it refuses to overwrite an existing source tree. The GitHub repository URL remains unchanged until renamed by the owner.


## December 1 upgrade

The reviewed 1.14.3 source import succeeded at 293f0733d94fa9f5ca35f2da392ab9498e77bda0. User requested immediately targeting 1.14.6-extended-2.7.4 (ec8956ae07d2c0103b19d56b02f0c798e802a68b). One-time three-way source merge uses old upstream, imported NF-Core tree, and new upstream for sing-box, WireGuard 1.6.3 and sing-tun November 26. uTLS alpha.1 already equals the reviewed revision. Conflicts exported for explicit resolution, never automatically committed. Host regressions required before publishing merged source commit. Application pin remains unchanged until verified. No APK build or release.
