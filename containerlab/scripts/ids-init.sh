#!/usr/bin/env bash
set -euo pipefail

ip link set dev eth1 up
ip link set dev eth1 promisc on
mkdir -p /var/log/suricata

suricata -T -c /etc/suricata/suricata.yaml -l /var/log/suricata
suricata --af-packet=eth1 -c /etc/suricata/suricata.yaml -l /var/log/suricata -D
echo "Suricata is monitoring mirrored traffic on eth1."
