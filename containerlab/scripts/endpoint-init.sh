#!/usr/bin/env bash
set -euo pipefail

address="${1:?IPv4 address required}"
gateway="${2:?gateway required}"
if [ "$#" -lt 3 ]; then
  printf 'At least one remote subnet is required.\n' >&2
  exit 1
fi

ip link set dev eth1 up
ip address replace "${address}/24" dev eth1
shift 2
for remote_subnet in "$@"; do
  ip route replace "${remote_subnet}" via "${gateway}"
done
