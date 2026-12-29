#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT/source/sing-box"

# SagerNet publishes both formats at the same module revision. Test the
# shipped Linux DSO here, since the host GNU linker cannot consume the static
# archive. The Android build continues to link its original ABI archives.
native_module=github.com/sagernet/cronet-go/lib/linux_amd64
native_version="$(go list -mod=readonly -m -f '{{.Version}}' "$native_module")"
native_dir="$(go mod download -json "$native_module@$native_version" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')"
test_dir="$(mktemp -d)"
test_mod="$(mktemp "$PWD/.cronet-ci.XXXXXXXX.mod")"
test_sum="${test_mod%.mod}.sum"
trap 'rm -f "$test_mod" "$test_sum"; rm -rf "$test_dir"' EXIT

cp go.mod "$test_mod"
cp go.sum "$test_sum"
cp "$native_dir/go.mod" "$test_dir/go.mod"
ln -s "$native_dir/libcronet.so" "$test_dir/libcronet.so"
cat > "$test_dir/libcronet_cgo.go" <<'GO'
package linux_amd64

// #cgo LDFLAGS: -L${SRCDIR} -Wl,-rpath,${SRCDIR} -lcronet
import "C"

const Version = "154.0.8037.49"
GO

go mod edit -modfile "$test_mod" -replace "$native_module=$test_dir"
export CGO_ENABLED=1 GOEXPERIMENT=cgocheck2
checks=(-race -count=5)
if [[ "${1:-}" == --asan ]]; then
    checks=(-asan -count=1)
fi

# The wrapper's own package tests do not import cronet-go/all, which normally
# brings in the native library. Link the same DSO explicitly for these tests.
CGO_LDFLAGS="${CGO_LDFLAGS:-} -L$test_dir -Wl,-rpath,$test_dir -lcronet" \
    go test -mod=readonly -modfile "$test_mod" "${checks[@]}" -timeout=3m \
        -ldflags "$(cat release/LDFLAGS)" github.com/sagernet/cronet-go

go test -mod=readonly -modfile "$test_mod" "${checks[@]}" -timeout=3m \
    -tags with_naive_outbound -ldflags "$(cat release/LDFLAGS)" \
    -run '^TestNative' ./protocol/naive

if [[ "${1:-}" != --asan ]]; then
    mkdir "$test_dir/terminal-probe"
    python3 "$ROOT/buildScript/december/cronet-terminal-overlay.py" "$ROOT" "$test_dir/terminal-probe"
    go test -mod=readonly -modfile "$test_mod" -race -count=1 -timeout=45s \
        -overlay "$test_dir/terminal-probe/terminal-overlay.json" -tags with_naive_outbound \
        -ldflags "$(cat release/LDFLAGS)" -run '^TestS19BTerminalProbe$' ./protocol/naive
fi
