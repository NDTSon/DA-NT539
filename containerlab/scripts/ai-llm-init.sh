#!/bin/sh
set -eu

ip link set dev eth1 up
ip address replace 10.10.40.10/24 dev eth1
ip route replace 10.10.60.0/24 via 10.10.40.1
