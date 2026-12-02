FROM debian:bookworm-slim

# Only what wg-quick plus our NAT/forward setup needs. No third-party VPN
# images, no web UI, no extra listeners: the box exists to route traffic.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      wireguard-tools iptables iproute2 kmod ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

# /etc/wireguard/wg0.conf is bind-mounted read-only by docker-compose
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
