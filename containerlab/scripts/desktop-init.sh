#!/bin/sh
set -eu

export DISPLAY=:0
mkdir -p /root/.config/xfce4
printf 'WebBrowser=google-chrome\n' > /root/.config/xfce4/helpers.rc

Xvfb :0 -screen 0 1280x800x24 -nolisten tcp -ac >/tmp/xvfb.log 2>&1 &

attempt=0
while [ ! -S /tmp/.X11-unix/X0 ] && [ "$attempt" -lt 10 ]; do
  sleep 1
  attempt=$((attempt + 1))
done

dbus-launch --exit-with-session startxfce4 >/tmp/xfce.log 2>&1 &
sleep 5
x11vnc -display :0 -forever -shared -nopw -rfbport 5900 -localhost >/tmp/x11vnc.log 2>&1 &
sleep 1
xterm -geometry 100x30+40+40 -e bash >/tmp/xterm.log 2>&1 &

update-ca-certificates
nssdb=/home/browser/.pki/nssdb
mkdir -p "$nssdb"
if [ ! -f "$nssdb/cert9.db" ]; then
  certutil -N --empty-password -d "sql:$nssdb"
fi
if ! certutil -L -d "sql:$nssdb" -n "NT101 Containerlab CA" >/dev/null 2>&1; then
  certutil -A -d "sql:$nssdb" -n "NT101 Containerlab CA" -t "C,," \
    -i /usr/local/share/ca-certificates/nt101-containerlab-ca.crt
fi
chown -R browser:browser /home/browser/.pki

grep -qE '(^|[[:space:]])nt101\.test([[:space:]]|$)' /etc/hosts || \
  printf '10.10.20.31 nt101.test\n' >> /etc/hosts

nt101_url=http://10.10.20.30:3005
if ip -4 -o addr show dev eth1 | grep -q '10.10.10.10/'; then
  nginx -t
  nginx
  nt101_url=https://nt101.test
fi
if [ "$#" -gt 0 ]; then
  nt101_url="$1"
fi

if [ "$#" -gt 1 ]; then
  google-chrome "$nt101_url" "$2" >/tmp/browser.log 2>&1 &
else
  google-chrome "$nt101_url" >/tmp/browser.log 2>&1 &
fi

websockify --web=/usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 >/tmp/websockify.log 2>&1 &
