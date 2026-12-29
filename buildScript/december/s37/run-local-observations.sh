#!/usr/bin/env bash
# Intended only for the disposable Linux GitHub CI runner.
# The privileged setup is limited to enabling loopback in a fresh namespace.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux ]]
[[ $# == 2 ]]
fixture_dir=$(realpath -- "$1")
workspace=$(realpath -- "$2")
uid=$(id -u)
gid=$(id -g)
[[ "$uid" != 0 ]]
[[ -x "$fixture_dir/wireguard.test" && -x "$fixture_dir/masque.test" && -x "$fixture_dir/replay.test" ]]
host_ns=$(readlink /proc/self/ns/net)

sudo unshare --net -- bash -euo pipefail -s -- "$fixture_dir" "$workspace" "$uid" "$gid" "$host_ns" <<'SETUP_NAMESPACE'
fixture_dir=$1
workspace=$2
uid=$3
gid=$4
host_ns=$5
isolated_ns=$(readlink /proc/self/ns/net)
[[ "$isolated_ns" != "$host_ns" ]]
ip link set lo up
python3 - <<'CHECK_INTERFACES'
import json, subprocess
links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
assert len(links) == 1 and links[0]["ifname"] == "lo" and "UP" in links[0]["flags"]
CHECK_INTERFACES
[[ -z "$(ip -4 route show default)" && -z "$(ip -6 route show default)" ]]
printf 'Isolated namespace: %s (runner namespace: %s)\n' "$isolated_ns" "$host_ns"
ip -brief link
exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
  --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
  bash -euo pipefail -s -- "$fixture_dir" "$workspace" "$isolated_ns" <<'RUN_TESTS'
fixture_dir=$1
workspace=$2
isolated_ns=$3
[[ "$(id -u)" != 0 ]]
[[ "$(readlink /proc/self/ns/net)" == "$isolated_ns" ]]
grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
unset NF_S26B_LOCAL_TEST_DIR
export NF_S37_OBSERVATION_DIR="$fixture_dir/observations"
mkdir -m 700 "$NF_S37_OBSERVATION_DIR"
cd "$workspace/source/wireguard-nf/device"
timeout 180s "$fixture_dir/wireguard.test" -test.v -test.count=1 -test.timeout=150s \
  -test.run '^TestNFS22WireGuardLocalSessionObserver$' | tee "$fixture_dir/wireguard.log"
grep -q '^--- PASS: TestNFS22WireGuardLocalSessionObserver ' "$fixture_dir/wireguard.log"
cd "$workspace/source/sing-box/transport/masque"
timeout 180s "$fixture_dir/masque.test" -test.v -test.count=1 -test.timeout=150s \
  -test.run '^TestNFS24MasqueLiveLoopbackSnapshot$' | tee "$fixture_dir/masque.log"
grep -q '^--- PASS: TestNFS24MasqueLiveLoopbackSnapshot ' "$fixture_dir/masque.log"
grep -Eq '^[[:space:]]+--- PASS: TestNFS24MasqueLiveLoopbackSnapshot/HTTP2 ' "$fixture_dir/masque.log"
grep -Eq '^[[:space:]]+--- PASS: TestNFS24MasqueLiveLoopbackSnapshot/HTTP3 ' "$fixture_dir/masque.log"
cd "$workspace/source/sing-box/experimental/nfsessionobserver/diagnostics"
timeout 180s "$fixture_dir/replay.test" -test.v -test.count=1 -test.timeout=150s \
  -test.run '^TestNFS37ReplayLocalObservations$' | tee "$fixture_dir/replay.log"
grep -q '^--- PASS: TestNFS37ReplayLocalObservations ' "$fixture_dir/replay.log"
for scenario in MASQUE_HTTP2 MASQUE_HTTP3 WireGuard_native; do
  grep -Eq "^[[:space:]]+--- PASS: TestNFS37ReplayLocalObservations/$scenario " "$fixture_dir/replay.log"
done
printf 'S37: six verified local captures replayed; no route or external connectivity verdict.\n'
RUN_TESTS
SETUP_NAMESPACE

[[ "$(readlink /proc/self/ns/net)" == "$host_ns" ]]
printf 'Exited isolated fixture namespace; runner namespace unchanged.\n'
