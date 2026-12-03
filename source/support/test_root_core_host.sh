#!/bin/bash
# Host regression only; no Android SDK/NDK or release binaries.
set -e
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SB="$ROOT/../sing-box"
TAGS="with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0"

# Verify the actual module selected by Go and its serialized ClientHello.
bash "$ROOT/libcore/verify_utls.sh" "$SB"
# Test the actual selected module without privileged netlink operations.
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -run '^TestNieFigger(AndroidRuleGroups|InterfaceCheck)' -v github.com/sagernet/sing-tun )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -tags "$TAGS" -run '^TestNieFigger(FirefoxFingerprint|RealityHybridOffer|RealityHybridRequiredRejectsUnsupportedFingerprint|RealityMldsa65)$' -v ./common/tls )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -run '^TestNieFiggerVlessRecordBounds$' -v ./protocol/vless/encryption )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -tags "$TAGS" -run '^TestNieFiggerXHTTP(AutoMode|Handover)' -v ./transport/v2rayxhttp )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -tags "$TAGS" -run '^(TestNieFigger(NetworkPauseRecovery|PlatformMonitorNoPause)|TestDisconnectedTCPHalfClose)$' -v ./route )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -tags "$TAGS" -run '^TestNieFiggerRootDial' -v ./common/dialer )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -tags "$TAGS" -run '^TestNieFiggerRootBind' -v ./protocol/wireguard )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -tags "$TAGS" -run '^TestNieFiggerUnderlayHint' -v ./experimental/clashapi )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -tags "$TAGS" -run '^TestNieFiggerAndroidNetworkRefresh' -v ./adapter )

# Test the actual selected WireGuard dependency, including byte order and packet offset.
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -run '^TestNieFiggerReserved' -v github.com/sagernet/wireguard-go/internal/nfreserved )

# Verify the core's JSON decoder accepts the Android byte array.
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -tags "$TAGS" -run '^TestNieFiggerReservedJSON$' -v ./option )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -v ./common/chainstats )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -tags "$TAGS" -run '^TestNieFiggerChainRoutedCounters$' -v ./common/trafficcontrol )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -tags "$TAGS" -run '^TestNieFiggerChainClientBindCounters$' -v ./transport/wireguard )
# Compile the real CPS parser and builders without unrelated stale upstream device tests.
( cd "$SB/../wireguard-nf" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -count=1 -run '^TestNieFiggerCPS' -v device/obf*.go device/nf_cps_test.go )
( cd "$SB/../wireguard-nf" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -run '^TestNieFigger(HandshakeDetector|Recovery)' -v device/nf_handshake_detector.go device/nf_handshake_detector_test.go device/nf_handshake_recovery_policy.go device/nf_handshake_recovery_test.go )
( cd "$SB/../wireguard-nf" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -run '^TestNieFiggerInterfaceCheckHook' -v device/nf_interface_check_hook.go device/nf_interface_check_hook_test.go )
( cd "$SB/../wireguard-nf" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=100 -run '^TestNieFiggerTimerPause' -v device/nf_timer_pause.go device/nf_timer_pause_test.go )

# Exercise the host-side wire codec and relay generation table before packaging
# an experimental native core. This is not an Android device stress test.
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 \
  go test -race -count=1 -v ./common/androidcli/flowmeta )

( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -v ./common/androidcli/manageddns ./dns/transport/local/systemconfig )
( cd "$SB" && GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" CGO_ENABLED=1 go test -race -count=1 -tags "$TAGS" -run '^TestNieFiggerManagedDNSCache' -v ./dns )

