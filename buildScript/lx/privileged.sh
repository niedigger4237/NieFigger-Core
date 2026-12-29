#!/usr/bin/env bash
# Only namespace creation, netlink overflow and loopback ICMP need privileges.
set -euo pipefail
exec sudo -n unshare --net -- bash -eu -c '
  ip link set lo up
  test "$(ip -o link show | wc -l)" -eq 1
  exec "$@"
' nf-netns "$@"
