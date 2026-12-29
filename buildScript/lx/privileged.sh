#!/usr/bin/env bash
# Run the root-only checks in their own namespace with only loopback.
set -euo pipefail
exec sudo -n unshare --net -- bash -eu -c '
  ip link set lo up
  test "$(ip -o link show | wc -l)" -eq 1
  # Linux initializes a new network namespace with ping sockets disabled.
  # Allow SOCK_DGRAM ICMP for just the test group, only in this namespace.
  case "$1" in
    */ping.test) sysctl -qw "net.ipv4.ping_group_range=0 0" ;;
  esac
  exec "$@"
' nf-netns "$@"
