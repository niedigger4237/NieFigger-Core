# NF Core source migration

The migration from the historical patch-based build to checked-in NF Core sources is complete. See [README.md](README.md) for the current build and validation workflow and [migration/patch-review.md](migration/patch-review.md) for historical review evidence.

- Historical 1.14.3 imported source: `293f0733d94fa9f5ca35f2da392ab9498e77bda0`.
- December upstream: sing-box Extended 1.14.6-extended-2.7.4, `ec8956ae07d2c0103b19d56b02f0c798e802a68b`.
- Reviewed runtime checkpoint: `087241f050cb23c58e23fe7b8ea6c58b3dec33a6`.
- Reviewed December integration head: `3625fc47a86d6f37eee7c16f02ddd81b0bbfc4b1`.
- App main development branch: `material-interface`, verified three-ABI Preview [47555700446](https://github.com/niedigger4237/VladBox/actions/runs/47555700446).
- Deferred XHTTP experiments remain isolated on `experiment/nf-core-xhttp`.

The old one-time import and upgrade workflows, patch replay scripts and stale copied host entry points were retired during promotion. Current Go modules and active regression targets are preserved. Historical source remains in Git history; no force push or release publication is required.
