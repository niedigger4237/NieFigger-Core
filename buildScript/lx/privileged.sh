#!/usr/bin/env bash
# Run the root-only checks in their own namespace with only loopback.
set -euo pipefail
exec sudo -n unshare --net -- bash -eu -c '
  ip link set lo up
  test "$(ip -o link show | wc -l)" -eq 1
  exec "$@"
' nf-netns "$@"
