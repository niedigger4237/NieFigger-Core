#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export GOTOOLCHAIN=local GOWORK=off
test "$(go env GOVERSION)" = go1.26.12
cd "$ROOT/source/sing-box"
go mod edit -json | python3 -c '
import json, pathlib, sys
m=json.load(sys.stdin)
assert m["Module"]["Path"] == "github.com/sagernet/sing-box"
assert m["Go"] == "1.26.12"
r={x["Old"]["Path"]:x["New"] for x in m["Replace"]}
expected={
    "github.com/sagernet/wireguard-go":"../wireguard-nf",
    "github.com/sagernet/sing-tun":"../sing-tun-nf",
    "github.com/metacubex/utls":"../utls-lx",
    "github.com/sagernet/cronet-go":"../cronet-go-nf",
}
for name, path in expected.items():
    assert r[name]["Path"] == path and not r[name].get("Version"), name
    assert (pathlib.Path(path)/"go.mod").read_text().splitlines()[0] == "module "+name, name
    assert (pathlib.Path(path)/"go.sum").is_file(), name
assert {k for k,v in r.items() if v["Path"].startswith(".")} == set(expected)
for name, version in {
    "github.com/sagernet/sing":"v0.9.7-extended-1.2.2",
    "github.com/sagernet/sing-mux":"v0.3.10-extended-1.1.1",
}.items():
    assert r[name]["Version"] == version, name
'
grep -Fx 'sing-box-tag=v1.14.6-extended-2.7.4' "$ROOT/source/PROVENANCE.txt"
grep -Fx 'wireguard=v0.0.8-extended-1.6.3' "$ROOT/source/PROVENANCE.txt"
grep -Fx 'sing-tun=v0.9.7-0.20261126024553-adc31e26d330' "$ROOT/source/PROVENANCE.txt"
grep -Fx 'utls=89a07ad380e263f7c3b406a3f7beb2a70dea263c' "$ROOT/source/PROVENANCE.txt"
test -s "$ROOT/source/support/SystemDnsHelper.java"
grep -F '//go:embed helper.dex' common/androidcli/manageddns/client_android.go
grep -F 'nf_root_android_dns' common/androidcli/manageddns/client_android.go
grep -F 'with_naive_outbound' include/naive_outbound.go
grep -Fx -- '-X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0' release/LDFLAGS
grep -F '$LDFLAGS_SHARED"' "$ROOT/buildScript/december/build-root.sh"
bash -n "$ROOT/buildScript/december/build-root.sh"
echo "December source contract validated (no Android build)"
