#!/bin/sh
set -eu

host_gateway="$(ip -4 route show default | awk '$1 == "default" {print $3; exit}')"
if [ -z "$host_gateway" ]; then
  printf '%s\n' "No IPv4 default gateway is available for NT101 access." >&2
  exit 1
fi

wait_for_http() {
  url="$1"
  attempt=0
  while [ "$attempt" -lt 60 ]; do
    if curl -fsS --max-time 2 "$url" -o /dev/null >/dev/null 2>&1; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  printf 'Timed out waiting for %s\n' "$url" >&2
  return 1
}

wait_for_http "http://${host_gateway}:8082/"
wait_for_http "http://grafana:3000/api/health"

export CHROME_NO_SANDBOX=1
exec /usr/local/lib/ids-lab/desktop-init.sh \
  "http://${host_gateway}:8082" \
  "http://grafana:3000"
