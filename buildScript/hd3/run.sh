#!/usr/bin/env bash
set -euo pipefail
work="$RUNNER_TEMP/hd3"
mkdir -p "$work"/{lib/x86_64,assets,classes}
scripts="$GITHUB_WORKSPACE/buildScript/hd3"
export ANDROID_AVD_HOME="$work/avds"
mkdir -p "$ANDROID_AVD_HOME"
image='system-images;android-35;default;x86_64'
sudo chown "$USER" /dev/kvm
sdkmanager 'platforms;android-35' 'build-tools;35.0.1' platform-tools emulator "$image" 'ndk;27.2.12479018'
avdmanager create avd -n hd3 -k "$image" --device pixel_6 <<<no
bt="$ANDROID_HOME/build-tools/35.0.1"
jar="$ANDROID_HOME/platforms/android-35/android.jar"
phase=setup
cleanup() {
  adb emu kill >/dev/null 2>&1 || true
  if [[ -n "${host:-}" ]]; then kill "$host" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'echo "::error title=HD3::$phase failed at line $LINENO"' ERR
phase=java
javac -source 11 -target 11 -classpath "$jar" -d "$work/classes" "$scripts/Hd.java"
"$bt/d8" --min-api 28 --lib "$jar" --output "$work" "$work"/classes/org/nf/*.class
phase=native
cd source/sing-box
tags=with_gvisor,with_wireguard,with_quic,with_masque,badlinkname,tfogo_checklinkname0
go test -mod=readonly -tags "$tags,nf_hd3_host" -c -o "$work/host" ./transport/wireguard
CC="$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android28-clang" \
 GOOS=android GOARCH=amd64 CGO_ENABLED=1 go build -mod=readonly -buildmode=c-shared -ldflags '-checklinkname=0' \
 -tags "$tags,nf_hd3_lab,nf_hd3_vpn" -o "$work/lib/x86_64/libhd3.so" ./internal/hd3lab
cd "$work"
phase=boot
"$ANDROID_HOME/emulator/emulator" -avd hd3 -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader -camera-back none -camera-front none -cores 2 >emulator.log 2>&1 &
pid=$!
for i in {1..115}; do
  kill -0 "$pid"
  [[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" != 1 ]] || break
  sleep 3
done
adb shell input keyevent 82
phase=fixture
HD3_FIXTURE="$work/assets/fixture" ./host -test.run '^TestHD3Host$' -test.v >host.log 2>&1 &
host=$!
for i in {1..60}; do
  test ! -s assets/fixture || break
  kill -0 "$host"
  sleep .2
done
test -s assets/fixture
phase=apk
"$bt/aapt2" link -o lab.apk -I "$jar" --manifest "$scripts/AndroidManifest.xml" -A assets
zip -q lab.apk classes.dex lib/x86_64/libhd3.so
keytool -genkeypair -keystore lab.jks -alias lab -keyalg RSA -validity 1 -dname CN=DisposableLab -storepass android -keypass android
"$bt/apksigner" sign --ks lab.jks --ks-pass pass:android lab.apk
adb install lab.apk
phase=vpn
adb shell settings put global captive_portal_mode 0
adb shell appops set --user 0 org.nf ACTIVATE_VPN allow
adb shell appops get --user 0 org.nf ACTIVATE_VPN
sleep 2
adb logcat -c
adb shell am start -W -n 'org.nf/.Hd\$Start'
for i in {1..100}; do
  adb logcat -d -s HD3:I >events
  if grep -qE 'PASS|FAIL' events; then break; fi
  if grep -q AVD_consent events && [[ ! -f consent.done ]]; then
    # Only interact with the standard Android VPN consent in this disposable
    # AVD. No user data, no connection outside the runner.
    adb shell uiautomator dump /data/local/tmp/consent.xml >/dev/null
    if adb exec-out cat /data/local/tmp/consent.xml | python3 -c '
import re, subprocess, sys
import xml.etree.ElementTree as et
root=et.fromstring(sys.stdin.buffer.read())
for n in root.iter("node"):
    if n.get("package")=="com.android.vpndialogs" and n.get("resource-id")=="android:id/button1" and n.get("enabled")=="true":
        l,t,r,b=map(int,re.findall("[0-9]+",n.get("bounds")))
        subprocess.run(["adb","shell","input","tap",str((l+r)//2),str((t+b)//2)],check=True)
        sys.exit(0)
sys.exit(1)
'; then touch consent.done; fi
  fi
  sleep 1
done
grep 'HD3' events | cut -c1-140 | paste -sd '|' | while read -r line; do echo "::notice title=AVD::$line";done || true
if ! grep -q 'PASS detached' events; then
 adb logcat -d | grep -E 'AndroidRuntime: (java|Caused)|panic:|Fatal signal|linker:.*libhd3' | head -5 |cut -c1-190 |while read -r line; do echo "::error title=AVD::$line";done || true
 exit 1
fi
grep -q 'stage=direct_refused' events
test "$(grep -c 'stage=DIRECT_ACTIVE' events)" = 2
test "$(grep -c 'stage=DIRECT_PROBE' events)" = 3
test "$(grep -c 'stage=SESSION_CONFIRMED' events)" = 2
test "$(grep -c 'stage=generation_one' events)" = 2
test "$(grep -c 'stage=S49_teardown' events)" = 2
touch assets/fixture.done
if ! wait "$host"; then
  host=
  grep -E 'HD3_CHECK|peer_generation=|direct_drop_seen|^--- FAIL:|^panic:' host.log | cut -c1-180 | head -10 |while read -r line; do echo "::error title=Peer::$line";done || true
  exit 1
fi
host=
grep -q 'direct_drop_seen' host.log
grep -E 'direct_drop_seen|peer_generation=' host.log |while read -r line;do echo "::notice title=Peer::$line";done
test "$(grep -c 'peer_generation=1' host.log)" = 2
