#!/bin/sh
set -eu

network=ids-dashboard
monitoring_network=ai-monitoring
container=clab-ids-lab-ids-admin
monitoring_ip=172.30.30.6

docker network inspect "$network" >/dev/null
is_internal="$(docker network inspect "$network" --format '{{.Internal}}')"
if [ "$is_internal" != "true" ]; then
  printf 'Refusing to attach ids-admin: Docker network %s is not internal.\n' "$network" >&2
  exit 1
fi

docker inspect "$container" >/dev/null

if docker inspect "$container" --format '{{json .NetworkSettings.Networks}}' | grep -Fq '"ids-dashboard":'; then
  printf '%s is already attached to %s.\n' "$container" "$network"
else
  if docker exec "$container" ip link show eth1 >/dev/null 2>&1 && ! docker exec "$container" ip link show ids_data >/dev/null 2>&1; then
    docker exec "$container" ip link set eth1 down
    docker exec "$container" ip link set eth1 name ids_data
  fi
  docker network connect "$network" "$container"
fi

if docker exec "$container" ip link show ids_data >/dev/null 2>&1; then
  docker exec "$container" ip address replace 10.10.30.10/24 dev ids_data
  docker exec "$container" ip link set ids_data up
else
  docker exec "$container" ip address replace 10.10.30.10/24 dev eth1
  docker exec "$container" ip link set eth1 up
fi

docker network inspect "$monitoring_network" >/dev/null
monitoring_is_internal="$(docker network inspect "$monitoring_network" --format '{{.Internal}}')"
monitoring_subnet="$(docker network inspect "$monitoring_network" --format '{{(index .IPAM.Config 0).Subnet}}')"
if [ "$monitoring_is_internal" != "true" ] || [ "$monitoring_subnet" != "172.30.30.0/24" ]; then
  printf 'Refusing to attach ids-admin: %s must be internal with subnet 172.30.30.0/24.\n' "$monitoring_network" >&2
  exit 1
fi

attached_ip="$(docker inspect "$container" --format '{{with index .NetworkSettings.Networks "ai-monitoring"}}{{.IPAddress}}{{end}}')"
if [ -z "$attached_ip" ]; then
  docker network connect --ip "$monitoring_ip" "$monitoring_network" "$container"
elif [ "$attached_ip" != "$monitoring_ip" ]; then
  printf 'Refusing unexpected ids-admin address on %s: %s (expected %s).\n' \
    "$monitoring_network" "$attached_ip" "$monitoring_ip" >&2
  exit 1
fi

if curl --silent --fail --max-time 2 http://127.0.0.1:6083/vnc.html >/dev/null; then
  printf 'IDS admin desktop is already serving on localhost:6083.\n'
  exit 0
fi

docker exec -d "$container" /bin/sh -c \
  '/bin/sh /usr/local/sbin/ids-admin-init.sh > /tmp/ids-admin-init.log 2>&1; echo $? > /tmp/ids-admin-init.exit'

attempt=0
while [ "$attempt" -lt 90 ]; do
  if curl --silent --fail --max-time 2 http://127.0.0.1:6083/vnc.html >/dev/null; then
    printf 'IDS admin desktop is ready at http://localhost:6083/vnc.html\n'
    exit 0
  fi
  if docker exec "$container" test -f /tmp/ids-admin-init.exit; then
    docker exec "$container" cat /tmp/ids-admin-init.log >&2
    exit_code="$(docker exec "$container" cat /tmp/ids-admin-init.exit)"
    if [ "$exit_code" != "0" ]; then
      printf 'IDS admin desktop initialization failed (exit %s).\n' "$exit_code" >&2
      exit 1
    fi
  fi
  attempt=$((attempt + 1))
  sleep 1
done

docker exec "$container" cat /tmp/ids-admin-init.log >&2
printf 'Timed out waiting for IDS admin noVNC on localhost:6083.\n' >&2
exit 1
