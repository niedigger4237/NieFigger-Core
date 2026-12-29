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
# A stock upstream package example is present in the import. Never embed
# its public credential in NF Core (including the decoded form).
python3 - "$out" <<'PY'
import base64
import json
import sys
from pathlib import Path

payload = Path(sys.argv[1]).read_bytes()
for entry in json.loads(Path("release/config/config.json").read_text()).get("inbounds", []):
    password = entry.get("password")
    if entry.get("type") == "shadowsocks" and password:
        if password.encode() in payload or base64.b64decode(password, validate=True) in payload:
            raise SystemExit("stock template credential in CLI")
PY
