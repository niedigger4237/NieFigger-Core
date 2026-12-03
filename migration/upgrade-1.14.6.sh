#!/usr/bin/env bash
# One-time three-way merge of direct source trees; never auto-resolve Go conflicts.
set -euo pipefail
export GOTOOLCHAIN=local
export GIT_AUTHOR_NAME='NF-Core migration'
export GIT_AUTHOR_EMAIL='41898282+github-actions[bot]@users.noreply.github.com'
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME"
export GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
BASE=293f0733d94fa9f5ca35f2da392ab9498e77bda0
OLD_SB=d9442d14b19ddd02605bf3ee893a171947038e19
NEW_SB=ec8956ae07d2c0103b19d56b02f0c798e802a68b
OLD_WG=v0.0.8-extended-1.6.2
NEW_WG=v0.0.8-extended-1.6.3
OLD_TUN=v0.9.7-0.20261009020158-bca4bf029237
NEW_TUN=v0.9.7-0.20261126024553-adc31e26d330
UTLS=89a07ad380e263f7c3b406a3f7beb2a70dea263c
ROOT="$(pwd)"
WORK="$(mktemp -d)"
REPORT="$ROOT/migration-report"
mkdir -p "$REPORT"
trap 'rm -rf "$WORK"' EXIT
git diff --quiet "$BASE" HEAD -- source
grep -Fx "sing-box=$OLD_SB" source/PROVENANCE.txt
git clone --no-checkout https://github.com/shtorm-7/sing-box-extended.git "$WORK/upstream"
test "$(git -C "$WORK/upstream" rev-parse 'v1.14.6-extended-2.7.4^{commit}')" = "$NEW_SB"
mkdir -p "$WORK/old/sing-box" "$WORK/new/sing-box"
git -C "$WORK/upstream" archive "$OLD_SB" | tar -xf - -C "$WORK/old/sing-box"
git -C "$WORK/upstream" archive "$NEW_SB" | tar -xf - -C "$WORK/new/sing-box"

module_snapshot() {
    local stage="$1" module="$2" version="$3" checksum="$4" dest="$5"
    local json
    json="$(go mod download -json "$module@$version")"
    test "$(jq -r .Sum <<< "$json")" = "$checksum"
    mkdir -p "$WORK/$stage/$dest"
    rsync -a "$(jq -r .Dir <<< "$json")/" "$WORK/$stage/$dest/"
    chmod -R u+w "$WORK/$stage/$dest"
}
(
cd "$WORK"
module_snapshot old github.com/shtorm-7/wireguard-go "$OLD_WG" 'h1:C/mw74RjTzE/sCRP+WvSFMDcMwhTSU729GunME9wnTk=' wireguard-nf
module_snapshot new github.com/shtorm-7/wireguard-go "$NEW_WG" 'h1:mR6EP0tatNN793A5xzuNFH8fIuGnX8jFx4ZRCoE3EaM=' wireguard-nf
module_snapshot old github.com/sagernet/sing-tun "$OLD_TUN" 'h1:B9tUcRf1FAatPyzN8sKEvIHMvKNkFMBZikeIOL4gqtQ=' sing-tun-nf
module_snapshot new github.com/sagernet/sing-tun "$NEW_TUN" 'h1:ZyIZMMum+/QYiN7BS7+Gdq6FbLYAsdGzdcq7/I9TLXg=' sing-tun-nf
)
mkdir -p "$WORK/merged"
failed=0
for module in sing-box wireguard-nf sing-tun-nf; do
    merge="$WORK/merged/$module"
    mkdir "$merge"
    rsync -a "$WORK/old/$module/" "$merge/"
    git -C "$merge" init -q -b upstream
    git -C "$merge" config core.autocrlf false
    git -C "$merge" add -f .
    git -C "$merge" commit -qm 'Old upstream baseline'
    git -C "$merge" branch nf
    rsync -a --delete --exclude=.git "$WORK/new/$module/" "$merge/"
    git -C "$merge" add -f -A
    git -C "$merge" commit -qm 'New upstream baseline'
    git -C "$merge" checkout -q nf
    rsync -a --delete --exclude=.git "$ROOT/source/$module/" "$merge/"
    if [ "$module" = sing-box ]; then
        # Recreate our verified local replacements and circl requirement below.
        cp "$WORK/old/$module/go.mod" "$WORK/old/$module/go.sum" "$merge/"
    fi
    git -C "$merge" add -f -A
    git -C "$merge" commit -qm 'Existing NF-Core changes'
    if ! git -C "$merge" -c merge.conflictStyle=diff3 merge --no-commit --no-ff upstream; then
        failed=1
        git -C "$merge" diff --name-only --diff-filter=U > "$REPORT/$module-conflicts.txt"
        git -C "$merge" diff --cc > "$REPORT/$module-conflicts.diff"
        git -C "$merge" ls-files -u > "$REPORT/$module-unmerged.txt"
        while IFS= read -r file; do
            for stage in 1 2 3; do
                out="$REPORT/$module-stages/$stage/$file"
                mkdir -p "$(dirname "$out")"
                if ! git -C "$merge" show ":$stage:$file" > "$out"; then rm -f "$out"; fi
            done
        done < "$REPORT/$module-conflicts.txt"
        cat "$REPORT/$module-conflicts.txt"
    fi
done
if [ "$failed" != 0 ]; then
    echo 'Merge conflicts require explicit resolution; original sources unchanged.' >&2
    exit 1
fi
for module in sing-box wireguard-nf sing-tun-nf; do
    rsync -a --delete --exclude=.git "$WORK/merged/$module/" "$ROOT/source/$module/"
done
(
cd source/sing-box
go mod edit -replace=github.com/sagernet/wireguard-go=../wireguard-nf \
    -replace=github.com/sagernet/sing-tun=../sing-tun-nf \
    -replace=github.com/metacubex/utls=../utls-lx
current="$(go list -m -f '{{.Version}}' github.com/cloudflare/circl 2>/dev/null || true)"
if [ -z "$current" ] || [ "$(printf '%s\n' "$current" v1.6.4 | sort -V | head -n1)" != v1.6.4 ]; then
    go mod edit -require=github.com/cloudflare/circl@v1.6.4
fi
go mod download github.com/cloudflare/circl
)
cp source/PROVENANCE.txt "$REPORT/previous-provenance.txt"
{
    printf 'source-parent=%s\nsing-box=%s\nsing-box-tag=v1.14.6-extended-2.7.4\nwireguard=%s\nsing-tun=%s\nutls=%s\n' "$BASE" "$NEW_SB" "$NEW_WG" "$NEW_TUN" "$UTLS"
    grep -E '^app=|^[0-9a-f]{64} ' "$REPORT/previous-provenance.txt"
} > source/PROVENANCE.txt
echo 'Source merge clean; host regression required.'
