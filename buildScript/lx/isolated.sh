#!/usr/bin/env bash
# go test -exec wrapper. Build with module access, then run as the
# unprivileged runner in a new network namespace with only loopback.
set -euo pipefail
exec sudo -n unshare --net -- bash -eu -c '
  ip link set lo up
  test "$(ip -o link show | wc -l)" -eq 1
  # Auto Select pauses when the main routing table has no default
  # interface. Keep the only route inside this namespace on loopback.
  case "$1" in
    */include.test) ip route add default dev lo ;;
  esac
  export NF_TEST_LOOPBACK_TLS=1
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs -- "$@"
' nf-test "$@"
