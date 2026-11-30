#!/bin/sh
if [ "${CHROME_NO_SANDBOX:-0}" = "1" ]; then
  set -- --no-sandbox "$@"
fi

exec runuser -u browser -- env \
  HOME=/home/browser \
  USER=browser \
  DISPLAY="${DISPLAY:-:0}" \
  /usr/bin/google-chrome-stable \
  --disable-dev-shm-usage \
  --no-first-run \
  --no-default-browser-check \
  --disable-sync \
  "$@"
