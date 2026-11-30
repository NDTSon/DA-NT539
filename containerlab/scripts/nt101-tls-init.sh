#!/bin/sh
set -eu

ip link set dev eth1 up
ip address replace 10.10.20.31/24 dev eth1
ip route replace 10.10.10.0/24 via 10.10.20.1
ip route replace 198.51.100.0/24 via 10.10.20.1

test -r /etc/nginx/nt101-tls/ca.crt
test -r /etc/nginx/nt101-tls/server.crt
test -r /etc/nginx/nt101-tls/server.key

nginx -t
nginx
