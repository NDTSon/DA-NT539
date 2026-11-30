#!/bin/sh
set -eu

network=ids-dashboard
container=clab-ids-lab-ids-admin

docker network inspect "$network" >/dev/null
is_internal="$(docker network inspect "$network" --format '{{.Internal}}')"
if [ "$is_internal" != "true" ]; then
  printf 'Refusing to attach ids-admin: Docker network %s is not internal.\n' "$network" >&2
  exit 1
fi

docker inspect "$container" >/dev/null

if docker exec "$container" ip link show ids_data >/dev/null 2>&1; then
  if docker inspect "$container" --format '{{json .NetworkSettings.Networks}}' | grep -Fq '"ids-dashboard":'; then
    docker network disconnect "$network" "$container"
  fi
  docker exec "$container" ip link set ids_data name eth1
fi
docker exec "$container" ip address replace 10.10.30.10/24 dev eth1
docker exec "$container" ip link set eth1 up

if docker inspect "$container" --format '{{json .NetworkSettings.Networks}}' | grep -Fq '"ids-dashboard":'; then
  printf '%s is already attached to %s.\n' "$container" "$network"
else
  docker network connect "$network" "$container"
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
