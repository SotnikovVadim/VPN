#!/usr/bin/env bash
# Runs in the host network namespace (network_mode: host), so wg0 and every
# rule below belong to the host - Docker here is packaging, not isolation.
set -uo pipefail

IF=${IF:-wg0}
WG_NET=${WG_NET:-100.64.0.0/30}
CHAIN=${CHAIN:-WGFWD}
CONNTRACK_MAX=${CONNTRACK_MAX:-65536}
CONF=/etc/wireguard/$IF.conf

log() { printf 'wg-exit: %s\n' "$*" >&2; }

[ -r "$CONF" ] || { log "missing $CONF"; exit 1; }

modprobe ip_tunnel 2>/dev/null || true
modprobe wireguard 2>/dev/null || true

sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || log "could not set ip_forward"
if [ -e /proc/sys/net/netfilter/nf_conntrack_max ]; then
  cur=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
  # this box had 7680 at audit time; every tunneled session consumes an entry
  [ "${cur:-0}" -lt "$CONNTRACK_MAX" ] &&
    sysctl -qw net.netfilter.nf_conntrack_max="$CONNTRACK_MAX" 2>/dev/null
fi
# already loose (2) at audit time; keep it that way or the asymmetric return
# path gets dropped
sysctl -qw net.ipv4.conf.all.rp_filter=2 2>/dev/null || true

iptables -n -L FORWARD 2>/dev/null | grep -q "Chain ${CHAIN}" || iptables -N "$CHAIN" 2>/dev/null
iptables -F "$CHAIN" 2>/dev/null || exit 1
# keep tunnel users away from the provider's internal networks and metadata
iptables -A "$CHAIN" -i "$IF" -d 169.254.169.254/32 -j DROP
iptables -A "$CHAIN" -i "$IF" -d 172.31.0.0/16 -j DROP
iptables -A "$CHAIN" -o "$IF" -j ACCEPT
iptables -A "$CHAIN" -i "$IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A "$CHAIN" -j RETURN
iptables -C FORWARD -j "$CHAIN" 2>/dev/null || iptables -I FORWARD 1 -j "$CHAIN"

iptables -t nat -C POSTROUTING -s "$WG_NET" ! -o "$IF" -j MASQUERADE 2>/dev/null ||
  iptables -t nat -A POSTROUTING -s "$WG_NET" ! -o "$IF" -j MASQUERADE

cleanup() {
  log "taking $IF down"
  wg-quick down "$IF" 2>/dev/null
}
trap cleanup EXIT INT TERM

wg-quick up "$IF" && log "$IF is up" || { log "wg-quick failed"; exit 1; }

# hold the container; SIGTERM from docker stop triggers the trap above
while :; do sleep 3600 & wait $!; done
