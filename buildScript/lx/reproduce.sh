#!/usr/bin/env bash
# Run from source/sing-box in a fresh Actions job for one GOOS/GOARCH.
set -euo pipefail
out=${RUNNER_TEMP:?}/nf
cache=$(mktemp -d "$RUNNER_TEMP/rebuild.XXXXXXXX")
GOOS_NAME="$(go env GOOS)/$(go env GOARCH)"
args=(-mod=readonly -pgo=off -tags "${NF_TAGS:?}" -ldflags "$(cat release/LDFLAGS)")
go build "${args[@]}" -o "$out" ./cmd/sing-box
GOCACHE="$cache" go build "${args[@]}" -o "$out.repeat" ./cmd/sing-box
for file in "$out" "$out.repeat"; do
    go version -m "$file" | sed '1s/^[^:]*: //' > "$file.info"
    test -s "$file.info"
    echo "::notice title=Build::$GOOS_NAME file=$(basename "$file") SHA256=$(sha256sum "$file" | cut -d' ' -f1) info=$(sha256sum "$file.info" | cut -d' ' -f1) bytes=$(stat -c%s "$file")"
done
diff -u "$out.info" "$out.repeat.info"
cmp "$out" "$out.repeat"
