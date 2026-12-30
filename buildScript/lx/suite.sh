#!/usr/bin/env bash
# Run from source/sing-box. Module downloads are allowed during compilation.
# Each test binary receives a fresh network namespace with no external NICs.
set -euo pipefail
scripts="$GITHUB_WORKSPACE/buildScript/lx"
deps=(github.com/sagernet/wireguard-go/... github.com/sagernet/sing-tun/...)
flags=(-mod=readonly -tags "$NF_TAGS" -ldflags "$(cat release/LDFLAGS)")
log="$RUNNER_TEMP/$1.log"
check() {
  local name=$1
  shift
  if ! "$@" 2>&1 | tee "$log"; then
    echo "::error title=$name::Failed packages $(awk '$1 == "FAIL" && NF > 1 {print $2}' "$log" | paste -sd ' ')"
    grep -E '^([[:space:]]*--- FAIL|[[:space:]]+nf_h2_health_test\.go:[0-9]+: retained [0-9]+ closed sockets|panic:|WARNING: DATA RACE|# |go: [^d]|[^[:space:]]+\.go:[0-9]+:)' "$log" |
      grep -vE 'https?://|\?Signature=' | head -8 | cut -c1-240 |
      while read -r line; do echo "::error title=$name::$line"; done || true
    return 1
  fi
  if grep -q '^--- SKIP:' "$log"; then
    echo "::notice title=$name skipped::$(awk '/^--- SKIP:/ {print $3}' "$log" | paste -sd ' ')"
  fi
  echo "::notice title=$name::Packages passed $(grep -c '^ok[[:space:]]' "$log" || true), top-level tests $(grep -c '^--- PASS:' "$log" || true), skips $(grep -c '^--- SKIP:' "$log" || true)"
}
isolated=(go test -count=1 -v -timeout=5m -exec "$scripts/isolated.sh")
reliability=(./dns/transport ./protocol/mieru ./protocol/ssh ./protocol/bond ./protocol/failover
  ./transport/v2raygrpc ./transport/v2raygrpclite ./transport/v2rayxhttp ./transport/v2rayquic)
case "$1" in
  hd2)
    check HD2 "${isolated[@]}" -race "${flags[@]}" -count=3 -run '^TestHD[23]' ./transport/wireguard
    test "$(grep -c '^--- PASS: TestHD3AuthenticatedEvents ' "$log")" -eq 3
    for name in ConnectIP Continuity RekeyAfterCommit LateHelper CancelAcquire Stop; do
      test "$(grep -c "^--- PASS: TestHD2$name " "$log")" -eq 3
    done
    grep -m2 'CONNECT-IP h[23]: helper initiations' "$log" | while read -r line; do echo "::notice title=HD2::$line"; done
    go test -c "${flags[@]}" -o "$RUNNER_TEMP/hd2.test" ./transport/wireguard
    check HD2Resources "$scripts/isolated.sh" env NF_HD2_SOAK=100 "$RUNNER_TEMP/hd2.test" -test.v -test.timeout=4m -test.run '^TestHD2Resources$'
    grep -q '^HD2RES cycles=100 phase=settled ' "$log"
    grep '^HD2RES ' "$log" | while read -r line; do echo "::notice title=HD2::$line"; done
    ;;
  core)
    go list -mod=readonly -tags "$NF_TAGS" ./... "${deps[@]}" > "$RUNNER_TEMP/packages"
    mapfile -t packages < <(grep -vxE 'github.com/sagernet/(sing-box/common/netns|sing-tun/ping)' "$RUNNER_TEMP/packages")
    test "${#packages[@]}" -gt 0
    check Core "${isolated[@]}" "${flags[@]}" "${packages[@]}"
    lab=(./include ./route ./dns ./transport/masque ./transport/wireguard)
    go vet -mod=readonly -tags "$NF_TAGS,nf_pgo_lab" ./internal/nfbench "${lab[@]}"
    go vet -mod=readonly "$scripts/advisories.go"
    check Lab "${isolated[@]}" -mod=readonly -tags "$NF_TAGS,nf_pgo_lab" -pgo=off \
      -ldflags "$(cat release/LDFLAGS)" -run '^TestNFS65' "${lab[@]}"
    test "$(grep -c '^NF65,' "$log")" -eq 9
    go vet -mod=readonly -tags "$NF_TAGS" "$scripts/compat.go"
    go vet -mod=readonly -tags "$NF_TAGS,nf_lifecycle_lab" ./internal/nflifetime ./include
    check Lifetime "${isolated[@]}" -mod=readonly -tags "$NF_TAGS,nf_lifecycle_lab" \
      -ldflags "$(cat release/LDFLAGS)" -run '^TestNFS67Lifecycle$' ./include
    grep -q '^NF67,100,settle' "$log"
    echo "::notice title=Lifetime::$(grep '^NF67,' "$log" | tail -1)"
    ;;
  network)
    # The existing loopback integration tests use tcpdump. Install it
    # only on the ephemeral runner if the current image omits it.
    if ! command -v tcpdump >/dev/null; then
      sudo -n apt-get update -qq
      sudo -n apt-get install -y --no-install-recommends tcpdump
    fi
    check Network go test -count=1 -timeout=5m -v -exec "$scripts/privileged.sh" "${flags[@]}" \
      -run '^Test(UnshareNamespace|NetworkUpdateMonitorReceiveOverrun|Ping|IsClosed|DestinationIdleExpiry|NFOptionalRootDNSRejectsLinksAndWrongOwner|Integration.*)$' \
      ./common/netns ./common/tlsspoof ./experimental/cachefile github.com/sagernet/sing-tun github.com/sagernet/sing-tun/ping
    for name in UnshareNamespace NetworkUpdateMonitorReceiveOverrun Ping IsClosed DestinationIdleExpiry NFOptionalRootDNSRejectsLinksAndWrongOwner; do
      grep -q "^--- PASS: Test$name " "$log"
    done
    test "$(grep -c '^--- PASS: TestIntegration' "$log")" -ge 6
    grep -q -- '--- PASS: TestNFOptionalRootDNSRejectsLinksAndWrongOwner/wrong-owner ' "$log"
    if grep -q -- '--- SKIP:' "$log"; then
      echo "::error title=Unexpected skips::$(awk '/--- SKIP:/ {print $3}' "$log" | paste -sd ' ')"
      exit 1
    fi
    echo "::notice title=ICMP::$(grep -c -- '--- PASS: TestPing/ipv[46]/unprivileged/' "$log") unprivileged loopback cases"
    ;;
  faults)
    go test -c "${flags[@]}" -o "$RUNNER_TEMP/nf61.test" ./include
    # No host routes or qdiscs. Both veth peers die with their namespaces.
    sudo -n env NF61_PARENT_NET="$(readlink /proc/self/ns/net)" unshare --net -- \
      python3 "$scripts/fault.py" "$RUNNER_TEMP/nf61.test" | tee "$log"
    grep -q '^qdisc netem ' "$log"
    grep -q '^--- PASS: TestNFS61Link ' "$log"
    # Keep the complete matrix within Actions' per-step annotation limit.
    for phase in online outage switched impaired recovered; do
      rows=$(grep "^NF61,$phase," "$log")
      test "$(wc -l <<< "$rows")" -eq 5
      echo "::notice title=Network faults::$(paste -sd '|' <<< "$rows")"
    done
    grep -E '^NF61 train|^NF58,closed|^ Sent ' "$log" |
      while read -r line; do echo "::notice title=Network faults::$line"; done
    ;;
  race)
    check Race "${isolated[@]}" -race "${flags[@]}" "${reliability[@]}" . ./adapter ./adapter/outbound ./boxapi \
      ./common/androidcli/flowmeta ./common/androidcli/manageddns ./common/chainstats \
      ./common/dialer ./common/tls ./common/trafficcontrol ./common/wgbudget \
      ./dns ./dns/transport/local ./dns/transport/local/systemconfig ./experimental/clashapi ./experimental/libbox \
      ./include ./option ./protocol/group/... ./protocol/masque ./protocol/socks ./protocol/tun \
      ./protocol/vless/encryption ./protocol/wireguard ./route ./route/rule ./transport/masque ./transport/wireguard \
      github.com/sagernet/wireguard-go/... github.com/sagernet/sing-tun
    check Credentials go test "${flags[@]}" -race -count=3 -timeout=5m -v -exec "$scripts/isolated.sh" \
      -run '^TestNFS64' ./service/ccm ./service/ocm ./protocol/tor ./transport/call/vk
    test "$(grep -c '^--- PASS: TestNFS64' "$log")" -eq 12
    go vet -mod=readonly -tags "$NF_TAGS,with_manager" ./service/manager/... ./include
    check Manager go test -race -count=3 -mod=readonly -tags "$NF_TAGS,with_manager" -v -timeout=5m \
      -ldflags "$(cat release/LDFLAGS)" -exec "$scripts/isolated.sh" -run '^TestNFS66ManagerOwnership$' ./include
    test "$(grep -c '^--- PASS: TestNFS66ManagerOwnership ' "$log")" -eq 3
    check Shutdown go test "${flags[@]}" -race -count=5 -timeout=3m -v -exec "$scripts/isolated.sh" \
      -run '^TestNFS67' ./include
    test "$(grep -c '^--- PASS: TestNFS67' "$log")" -ge 10
    ;;
  optional)
    tags="$NF_TAGS,with_sudoku,with_openconnect,with_call,with_cloudflared,with_manager"
    check Optional "${isolated[@]}" -mod=readonly -tags "$tags" -ldflags "$(cat release/LDFLAGS)" \
      ./include ./protocol/sudoku ./transport/sudoku/... ./protocol/openconnect ./transport/call/... \
      ./protocol/cloudflare ./service/manager/repository/main/postgresql
    check Extra "${isolated[@]}" -mod=readonly -tags "$NF_TAGS,with_trusttunnel,with_openvpn,with_mtproxy,with_grpc" \
      -ldflags "$(cat release/LDFLAGS)" ./include ./protocol/trusttunnel ./protocol/openvpn ./protocol/mtproxy ./transport/v2raygrpc
    check Tailscale "${isolated[@]}" -mod=readonly -tags "$NF_TAGS,with_tailscale" \
      -ldflags "$(cat release/LDFLAGS)" ./protocol/tailscale/tailssh
    ;;
  cronet)
    export GOFLAGS="-exec=$scripts/isolated.sh -v"
    check Cronet bash "$GITHUB_WORKSPACE/buildScript/december/test-cronet.sh"
    grep -E 'released streams=|still blocked streams=|batch 2: heap=' "$log" | tail -4 |
      while read -r line; do echo "::notice title=Native::$line"; done
    ;;
  repeat)
    check Repeat go test "${flags[@]}" -race -count=3 -timeout=5m -v -exec "$scripts/isolated.sh" \
      -run '^Test(NFS(38|39|4[0-9]|50|631)|NFPatch0020|NFPatch0021|NFPatchZZRecovery|NFRecoveryNativeWireGuard|NFAWG|NFProtonTCP|NFMasque|NFH3HandshakeTrace|AutoSelectResolveNestedOnce|AutoSelectNetworkFiltering|NFPatch0015|NFPatch0025|NFAWGOwnerClientBindSocketLifecycle|NieFigger(Recovery(SocketErrorWhileBusy|SocketFollowupBound|ConcurrentIPCPeerReplacement|CloseJoinsWorkers|FailedNativeUpAfterPeerReplacement|VerifiedEventWhileBusy)|TimerPause))' \
      ./route github.com/sagernet/sing-tun github.com/sagernet/wireguard-go/conn github.com/sagernet/wireguard-go/device \
      ./protocol/wireguard ./transport/wireguard ./protocol/group ./transport/masque ./protocol/masque
    for name in SessionDiagnostics ConcurrentSessionReads LateSettings PassiveBlockedSetup FailureDiagnostics ManagedSnapshots; do
      test "$(grep -c "^--- PASS: TestNFMasque${name} " "$log")" -eq 3
    done
    cp "$log" "$RUNNER_TEMP/previous.log"
    check Reliability go test "${flags[@]}" -race -count=3 -timeout=5m -v -exec "$scripts/isolated.sh" \
      -run '^TestNFS(5[1-9]|6[0-3])' ./include ./dns ./route ./route/rule "${reliability[@]}"
    cat "$RUNNER_TEMP/previous.log" >> "$log"
    totals=""
    for stage in {38..63}; do
      passed=$(grep -Ec "^--- PASS: TestNFS${stage}[^0-9]" "$log")
      test "$passed" -ge 3
      totals+=" S$stage=$passed"
    done
    for name in 631ConcurrentRelease 631StoppedTimer 58LivePool 58LongSessions 58MieruIdleClose 58MieruDeadlines 59Transports 59CacheIsolation 59RequestOptions 59UDPSize 60OrderedRoutes 60NestedHTTP 60DomainEquivalence 61Recovery 62ConfigRoundTrip 63StreamReuse; do
      test "$(grep -c "^--- PASS: TestNFS${name} " "$log")" -eq 3
    done
    for extension in 571 572; do
      passed=$(grep -Ec "^--- PASS: TestNFS${extension}[^0-9]" "$log")
      test "$passed" -ge 3
      totals+=" S$extension=$passed"
    done
    for check in FrameProgress Health Release; do
      test "$(grep -c "^--- PASS: TestNFS501$check " "$log")" -eq 3
    done
    echo "::notice title=Stages::$totals S50.1=9"
    grep -E 'cycles=12 opens=|limit=3 accepted=|S50 .* cycles=' "$log" | tail -7 |
      while read -r line; do echo "::notice title=Lifecycle::$line"; done
    ;;
  *) exit 2 ;;
esac
