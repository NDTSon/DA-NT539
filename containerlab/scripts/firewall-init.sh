#!/usr/bin/env bash
set -euo pipefail

ip link set dev eth1 up
ip link set dev eth2 up
ip link set dev eth3 up
ip link set dev eth4 up
ip link set dev eth5 up
ip link set dev eth6 up
ip link set dev eth4 promisc on
ip address replace 10.10.10.1/24 dev eth1
ip address replace 10.10.20.1/24 dev eth2
ip address replace 198.51.100.1/24 dev eth3
ip address replace 10.10.40.1/24 dev eth5
ip address replace 10.10.60.1/24 dev eth6
sysctl -w net.ipv4.ip_forward=1

nft -f - <<'NFT'
flush ruleset

table inet filter {
  chain input {
    type filter hook input priority filter;
    policy accept;
  }

  chain forward {
    type filter hook forward priority filter;
    policy drop;

    ct state established,related accept
    iifname { "eth1", "eth3" } oifname "eth2" ip daddr 10.10.20.0/24 tcp dport { 80, 443 } ct state new accept
    iifname { "eth1", "eth3" } oifname "eth2" ip daddr 10.10.20.30 tcp dport 3005 ct state new accept
    iifname "eth1" oifname "eth6" ip saddr 10.10.10.10 ip daddr 10.10.60.10 tcp dport 8000 ct state new accept
    iifname "eth3" oifname "eth6" ip saddr 198.51.100.20 ip daddr 10.10.60.10 tcp dport 8000 ct state new accept
    iifname "eth6" oifname "eth5" ip saddr 10.10.60.10 ip daddr 10.10.40.10 tcp dport 11434 ct state new accept
    iifname { "eth1", "eth3" } oifname "eth2" ip protocol icmp accept
    iifname "eth2" oifname { "eth1", "eth3" } ip protocol icmp accept
  }
}
NFT

for interface in eth1 eth2 eth3 eth5 eth6; do
  tc qdisc replace dev "${interface}" clsact
  tc filter replace dev "${interface}" ingress pref 10 matchall \
    action mirred egress mirror dev eth4
done
