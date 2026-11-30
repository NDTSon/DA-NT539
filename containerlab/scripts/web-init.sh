#!/usr/bin/env bash
set -euo pipefail

ip link set dev eth1 up
ip address replace 10.10.20.10/24 dev eth1
ip route replace 10.10.10.0/24 via 10.10.20.1
ip route replace 198.51.100.0/24 via 10.10.20.1

nginx -t
nginx
