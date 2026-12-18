#!/usr/bin/env bash
# Build only from the checked-in December source tree; no patch application.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SB="$ROOT/source/sing-box"
export GOTOOLCHAIN=local GOWORK=off
bash "$ROOT/buildScript/december/check-source.sh"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
test -n "$SDK"
NDK="${ANDROID_NDK_HOME:-$SDK/ndk/28.0.13004108}"
grep -Eq '^Pkg\.Revision[[:space:]]*=[[:space:]]*28\.0\.13004108[[:space:]]*$' "$NDK/source.properties"
export ANDROID_NDK_HOME="$NDK" ANDROID_NDK_ROOT="$NDK" NDK
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
ANDROID_JAR="$SDK/platforms/android-36/android.jar"
D8="$SDK/build-tools/36.0.0/d8"
test -f "$ANDROID_JAR" && test -x "$D8"
TAGS="with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_masque"
ANDROID_TAGS="$TAGS,nf_root_android_dns"
if [[ "${NF_S13_PREVIEW:-0}" == 1 ]]; then ANDROID_TAGS="$ANDROID_TAGS,s13"; fi
case "${NATIVE_NAIVE:-0}" in
  0) ;;
  1) ANDROID_TAGS="$ANDROID_TAGS,with_naive_outbound" ;;
  *) echo "Invalid NATIVE_NAIVE" >&2; exit 1 ;;
esac
VERSION="$(sed -n 's/^sing-box-tag=v//p' "$ROOT/source/PROVENANCE.txt")"
test -n "$VERSION"
# Use the same shared linker flags as the December upstream Makefile.
# badlinkname requires -checklinkname=0 (including oomkiller JSON caches).
LDFLAGS_SHARED="$(cat "$SB/release/LDFLAGS")"
ABIS="${ROOTCORE_ABIS:-arm64-v8a armeabi-v7a x86_64}"
for abi in $ABIS; do
  case "$abi" in arm64-v8a|armeabi-v7a|x86_64) ;; *) echo "Unsupported ABI: $abi" >&2; exit 1;; esac
done
OUT="$ROOT/dist/nf-core-december"
test ! -e "$OUT" || { echo "Remove prior output $OUT before rebuilding" >&2; exit 1; }
STAGE="$(mktemp -d)"
DEX="$SB/common/androidcli/manageddns/helper.dex"
test ! -e "$DEX" || { rm -rf "$STAGE"; echo "Unexpected existing helper.dex" >&2; exit 1; }
trap 'rm -rf "$STAGE"; rm -f "$DEX"' EXIT
mkdir -p "$STAGE/classes" "$STAGE/dex" "$STAGE/artifacts"
javac --release 8 -classpath "$ANDROID_JAR" -d "$STAGE/classes" "$ROOT/source/support/SystemDnsHelper.java"
mapfile -d '' classes < <(find "$STAGE/classes" -name '*.class' -print0)
test "${#classes[@]}" -gt 0
"$D8" --release --min-api 26 --lib "$ANDROID_JAR" --output "$STAGE/dex" "${classes[@]}"
test -s "$STAGE/dex/classes.dex"
test "$(find "$STAGE/dex" -name '*.dex' | wc -l)" -eq 1
cp "$STAGE/dex/classes.dex" "$DEX"
(
  cd "$SB"
  for module in github.com/metacubex/utls github.com/sagernet/wireguard-go github.com/sagernet/sing-tun; do
    actual="$(go list -mod=readonly -m -f '{{if .Replace}}{{.Replace.Dir}}{{end}}' "$module")"
    case "$module" in
      */utls) expected="$ROOT/source/utls-lx";;
      */wireguard-go) expected="$ROOT/source/wireguard-nf";;
      */sing-tun) expected="$ROOT/source/sing-tun-nf";;
    esac
    test "$(realpath "$actual")" = "$expected"
  done
  GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=0 go test -mod=readonly -count=1 -timeout=30s -v "$ROOT/source/support/testdata/firefox_wire_test.go"
  for abi in $ABIS; do
    case "$abi" in
      arm64-v8a) arch=arm64; cc=aarch64-linux-android; arm=; machine=AArch64;;
      armeabi-v7a) arch=arm; cc=armv7a-linux-androideabi; arm=7; machine=ARM;;
      x86_64) arch=amd64; cc=x86_64-linux-android; arm=; machine='Advanced Micro Devices X86-64';;
    esac
    binary="$STAGE/artifacts/niefigger-sing-box-android-$abi"
    CGO_ENABLED=1 GOOS=android GOARCH="$arch" GOARM="$arm" CC="$TOOLCHAIN/${cc}24-clang" \
      go build -mod=readonly -trimpath -buildvcs=false -tags "$ANDROID_TAGS" \
      -ldflags "-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=$VERSION $LDFLAGS_SHARED" \
      -o "$binary" ./cmd/sing-box
    test -s "$binary"
    "$TOOLCHAIN/llvm-readelf" -h "$binary" | grep -E "Machine:.*$machine"
    go version -m "$binary" > "$binary.modules.txt"
    grep -E -- '-tags=.*with_masque' "$binary.modules.txt"
    grep -F 'github.com/sagernet/wireguard-go' "$binary.modules.txt"
    grep -F 'github.com/sagernet/sing-tun' "$binary.modules.txt"
    grep -F 'github.com/metacubex/utls' "$binary.modules.txt"
  done
)
{
  printf 'source=%s\nversion=%s\nabis=%s\ntags=%s\ngo=%s\nndk=28.0.13004108\napi=24\n' "$(git -C "$ROOT" rev-parse HEAD)" "$VERSION" "$ABIS" "$ANDROID_TAGS" "$(go env GOVERSION)"
  printf 'ldflags-shared=%s\n' "$LDFLAGS_SHARED"
  cat "$ROOT/source/PROVENANCE.txt"
  printf 'helper-sha256=%s\n' "$(sha256sum "$DEX" | cut -d' ' -f1)"
} > "$STAGE/artifacts/build-info.txt"
(cd "$STAGE/artifacts" && sha256sum niefigger-sing-box-android-* build-info.txt > SHA256SUMS && sha256sum -c SHA256SUMS)
mkdir -p "$(dirname "$OUT")"
mv "$STAGE/artifacts" "$OUT"
