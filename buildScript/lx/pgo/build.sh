#!/usr/bin/env bash
# Run inside source/sing-box. The profile and binaries stay outside the tree.
set -euo pipefail
out=$(realpath "$1")
variant=$2
case "$variant" in
  off) profile=off ;;
  pgo) profile="$out/train.pprof"; test -s "$profile" ;;
  *) exit 2 ;;
esac
mkdir "$out/$variant"
tags=${NF_TAGS:?set NF_TAGS from nf-lx.yml}
common=(-mod=readonly -buildvcs=false -pgo="$profile" -ldflags "$(cat release/LDFLAGS)")
for path in include transport/wireguard transport/masque dns route; do
  go test -c "${common[@]}" -tags "$tags,nf_pgo_lab" -o "$out/$variant/${path##*/}.test" "./$path"
done
go build "${common[@]}" -tags "$tags" -o "$out/$variant/nf" ./cmd/sing-box
