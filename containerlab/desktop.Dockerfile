FROM local/ids-lab-node:1.0

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        dbus-x11 \
        libnss3-tools \
        novnc \
        websockify \
        x11vnc \
        xterm \
        xfce4 \
        xvfb \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb \
        -o /tmp/google-chrome.deb \
    && apt-get update \
    && apt-get install -y --no-install-recommends /tmp/google-chrome.deb \
    && useradd --create-home --shell /bin/bash browser \
    && rm -f /tmp/google-chrome.deb \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/desktop-init.sh /usr/local/lib/ids-lab/desktop-init.sh
COPY scripts/google-chrome.sh /usr/local/bin/google-chrome
COPY config/client1-nt101-proxy.conf /etc/nginx/conf.d/client1-nt101-proxy.conf

RUN chmod 0755 /usr/local/lib/ids-lab/desktop-init.sh /usr/local/bin/google-chrome
