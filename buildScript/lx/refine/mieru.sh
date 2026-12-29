#!/usr/bin/env bash
# Run from source/sing-box on Linux, one output directory per process.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${NF572_DIR:?choose a fresh output directory}"
mkdir -p "$NF572_DIR"
export NF572_DIR=$(realpath "$NF572_DIR")
module=$(go list -mod=readonly -m -f '{{.Dir}}' github.com/enfein/mieru/v3)
# The Go toolchain disallows overlays under GOMODCACHE. Keep the cache
# read-only and use a byte-identical private module with two observer files.
test "$(go list -mod=readonly -m -f '{{.Version}}' github.com/enfein/mieru/v3)" = v3.33.0
private=$(mktemp -d "$NF572_DIR/module.XXXXXX")
cp -R "$module/." "$private/"
cp go.mod "$NF572_DIR/probe.mod"
cp go.sum "$NF572_DIR/probe.sum"
go mod edit -modfile="$NF572_DIR/probe.mod" -replace="github.com/enfein/mieru/v3=$private"
python3 - "$here" "$private" "$NF572_DIR" <<'PY'
import json,sys
from pathlib import Path
src,lib,out=map(Path,sys.argv[1:])
files={lib/'pkg/protocol/nf572_sizes.go':'cache.go.in',
       lib/'pkg/metrics/nf572_history.go':'history.go.in',
       Path.cwd()/'include/nf572_mieru_test.go':'mieru_test.go.in'}
assert not any(p.exists() for p in files)
(out/'overlay.json').write_text(json.dumps({'Replace': {str(k):str(src/v) for k,v in files.items()}}))
PY
tags=with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_masque
go test -c -mod=readonly -modfile="$NF572_DIR/probe.mod" -overlay "$NF572_DIR/overlay.json" -tags "$tags" -ldflags "$(cat release/LDFLAGS)" -o "$NF572_DIR/mieru.test" ./include
exec "$NF572_DIR/mieru.test" -test.run '^TestNFS572Lifecycle$' -test.memprofilerate=4096 -test.timeout=26m -test.v
