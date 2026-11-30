FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bridge-utils \
        ca-certificates \
        curl \
        iproute2 \
        iputils-ping \
        nginx \
        nftables \
        procps \
        suricata \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/ /usr/local/lib/ids-lab/
COPY config/suricata.yaml /etc/suricata/suricata.yaml
COPY config/local.rules /etc/suricata/rules/local.rules
COPY config/index.html /var/www/html/index.html
COPY config/nginx-default.conf /etc/nginx/sites-available/default

RUN chmod 0755 /usr/local/lib/ids-lab/*.sh \
    && mkdir -p /var/log/suricata

CMD ["sleep", "infinity"]
