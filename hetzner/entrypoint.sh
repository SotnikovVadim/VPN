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

sysctl -qw net.ipv4.ip_forward=1 2>/dev/null
if [ -e /proc/sys/net/netfilter/nf_conntrack_max ]; then
  cur=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
  # this box had 7680 at audit time; every tunneled session consumes an entry
  [ "${cur:-0}" -lt "$CONNTRACK_MAX" ] &&
    sysctl -qw net.netfilter.nf_conntrack_max="$CONNTRACK_MAX" 2>/dev/null
fi
# Docker mounts /proc/sys read-only inside the container and masks the net keys
# for host-networked containers, so the writes above are no-ops and the reads
# below usually return nothing at all. The values belong in
# /etc/sysctl.d/99-wg-exit.conf on the host; scripts/verify-hetzner.sh checks
# them there. This only shouts when something is actually visible and wrong.
check() {
  local have; have=$(sysctl -n "$1" 2>/dev/null)
  [ -n "${have:-}" ] || return 0
  [ "${have}" = "$2" ] || log "WARNING: $1 = $have, need $2"
}
check net.ipv4.ip_forward 1
check net.netfilter.nf_conntrack_max "$CONNTRACK_MAX"

iptables -n -L FORWARD 2>/dev/null | grep -q "Chain ${CHAIN}" || iptables -N "$CHAIN" 2>/dev/null
iptables -F "$CHAIN" 2>/dev/null || exit 1
# keep tunnel users away from the provider's internal networks and metadata
iptables -A "$CHAIN" -i "$IF" -d 169.254.169.254/32 -j DROP
iptables -A "$CHAIN" -i "$IF" -d 172.31.0.0/16 -j DROP
# everything else from the tunnel is forwarded and MASQUERADE'd out eth0. This
# line is not optional: dockerd sets "-P FORWARD DROP" on startup, so without an
# explicit accept the transit traffic dies in the FORWARD chain. The source is
# already bounded by the peer's AllowedIPs - only cloud.ru can be 100.64.0.1.
iptables -A "$CHAIN" -i "$IF" -j ACCEPT
# replies to the tunnel
iptables -A "$CHAIN" -o "$IF" -j ACCEPT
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
