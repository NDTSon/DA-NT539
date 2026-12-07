#!/bin/sh
set -eu

api_container=clab-ids-lab-ai-api1
api_network=ai-monitoring
api_ip=172.30.30.4

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

docker inspect "$api_container" >/dev/null

old_inference_ip=$(docker inspect "$api_container" --format '{{with index .NetworkSettings.Networks "ai-inference"}}{{.IPAddress}}{{end}}')
test -z "$old_inference_ip" || docker network disconnect ai-inference "$api_container"

docker network inspect "$api_network" >/dev/null
is_internal=$(docker network inspect "$api_network" --format '{{.Internal}}')
subnet=$(docker network inspect "$api_network" --format '{{(index .IPAM.Config 0).Subnet}}')
test "$is_internal" = true || fail "Refusing to attach ai-api1: $api_network must be internal."
test "$subnet" = 172.30.30.0/24 || fail "Refusing to attach ai-api1: $api_network must use subnet 172.30.30.0/24."

api_attached_ip=$(docker inspect "$api_container" --format '{{with index .NetworkSettings.Networks "ai-monitoring"}}{{.IPAddress}}{{end}}')
if test -z "$api_attached_ip"; then
  if ! docker exec "$api_container" ip link show api_data >/dev/null 2>&1; then
    docker exec "$api_container" ip link set eth1 down
    docker exec "$api_container" ip link set eth1 name api_data
    docker exec "$api_container" ip link set api_data up
  fi
  docker network connect --ip "$api_ip" "$api_network" "$api_container"
else
  docker exec "$api_container" ip link show api_data >/dev/null 2>&1 ||
    fail "ai-api1 is attached to $api_network but its FW-API interface api_data is missing; redeploy the topology."
fi
api_attached_ip=$(docker inspect "$api_container" --format '{{with index .NetworkSettings.Networks "ai-monitoring"}}{{.IPAddress}}{{end}}')

test "$api_attached_ip" = "$api_ip" || fail "Refusing unexpected ai-api1 address on $api_network: $api_attached_ip (expected $api_ip)."

docker exec "$api_container" ip address replace 10.10.60.10/24 dev api_data
docker exec "$api_container" ip link set api_data up
for remote_subnet in 10.10.10.0/24 10.10.20.0/24 10.10.40.0/24 198.51.100.0/24; do
  docker exec "$api_container" ip route replace "$remote_subnet" via 10.10.60.1 dev api_data
done

dashboard_ip=$(docker inspect "$api_container" --format '{{with index .NetworkSettings.Networks "ids-dashboard"}}{{.IPAddress}}{{end}}')
test -z "$dashboard_ip" || fail "Refusing unexpected ai-api1 attachment to ids-dashboard."

docker exec "$api_container" python -c "import socket; [socket.gethostbyname(host) for host in ('prometheus', 'cadvisor', 'ai-ids')]"
printf 'ai-api1 joined the private monitoring network; Ollama remains routed through fw1.\n'
