#!/usr/bin/env bash
set -euo pipefail

address="${1:?IPv4 address required}"
gateway="${2:?gateway required}"
remote_subnet="${3:?remote subnet required}"

ip link set dev eth1 up
ip address replace "${address}/24" dev eth1
ip route replace "${remote_subnet}" via "${gateway}"
