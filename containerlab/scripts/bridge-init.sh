#!/usr/bin/env bash
set -euo pipefail

ip link add name br0 type bridge
ip link set dev br0 up

for interface in "$@"; do
  ip link set dev "${interface}" up
  ip link set dev "${interface}" master br0
done
