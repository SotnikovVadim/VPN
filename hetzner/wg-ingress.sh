#!/usr/bin/env bash
# Clamps the WireGuard listener to the one peer that is allowed to reach it.
#
# The Hetzner Cloud Firewall panel offers no Source field for this rule set, so its
# inbound UDP/443 is open to the whole internet. This is the same restriction applied
# one hop later, on the host, which is what we can actually verify from here.
#
# Two things this deliberately does NOT touch:
#   * FORWARD - transit traffic through wg0 is handled by WGFWD in the container
#     entrypoint, and an INPUT rule cannot affect a forwarded packet.
#   * SSH - only --dport $PORT is filtered, and sshd listens elsewhere.
#
# No conntrack is needed: every packet this host accepts on $PORT must originate from
# $WG_SRC (WireGuard is initiated by cloud.ru), and the replies leave through OUTPUT,
# so a plain source match is complete.
#
# The IPv6 half is a straight drop. cloud.ru has no global IPv6 address and no default
# v6 route (checked 2026-12-02), so no legitimate peer can ever appear over v6 - while
# the exit does have a global v6 address and wg-quick binds [::]:443, leaving an
# unauthenticated handshake listener world-open for nothing.
#
#   sudo bash -s < hetzner/wg-ingress.sh          # install / re-assert
#   sudo PORT=443 WG_SRC=1.2.3.4/32 bash -s < ... # override
#   sudo bash -s remove < hetzner/wg-ingress.sh   # take it back out
set -uo pipefail

MODE=${1:-apply}
PORT=${PORT:-443}
CHAIN=${CHAIN:-WGIN}
WG_SRC=${WG_SRC:-192.144.14.239/32}
IF=${IF:-wg0}
FORCE=${FORCE:-0}

[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 1; }

remove() {
  iptables -D INPUT -p udp --dport "$PORT" -j "$CHAIN" 2>/dev/null
  iptables -F "$CHAIN" 2>/dev/null
  iptables -X "$CHAIN" 2>/dev/null
  ip6tables -D INPUT -p udp --dport "$PORT" -j DROP 2>/dev/null
  echo "wg-ingress: removed (UDP/$PORT is open to the world again on this host)"
}

if [ "$MODE" = remove ]; then remove; exit 0; fi

# Refuse to install a filter that would cut off the only peer. The live handshake
# proves which address cloud.ru actually uses; a typo here would mean a tunnel that
# never handshakes, and the mistake would look like a provider-side problem.
# "wg show IF peers" prints only public keys - the source address lives in "endpoints",
# which is "<pubkey>\t<ip>:<port>" per peer.
seen=$(wg show "$IF" endpoints 2>/dev/null | awk 'NR==1 {print $2}' | cut -d: -f1)
want=${WG_SRC%%/*}
if [ -n "${seen:-}" ] && [ "$seen" != "$want" ] && [ "$FORCE" != 1 ]; then
  echo "wg-ingress: REFUSED - wg0 is handshaking from $seen but WG_SRC is $want" >&2
  echo "            fix the value, or FORCE=1 if the peer is deliberately being moved" >&2
  exit 1
fi
if [ -z "${seen:-}" ]; then
  echo "wg-ingress: note - no handshake currently visible on $IF, cannot cross-check $want"
fi

# Re-running must be a no-op, not a flush: this is also called from a timer, and wiping
# the chain would reset the DROP counters that are the only evidence of scan traffic.
# Compare with `iptables -C`, which normalises the spec itself. An earlier version here
# string-compared an expected `iptables -S` line and lost permanently, because iptables
# prints the source first: `-A WGIN -s <src> -p udp -m udp --dport 443 -j ACCEPT`. The
# timer then flushed the chain every 5 minutes and the scan DROP counter never grew above
# zero (seen 2026-12-02).
same=1
iptables -C "$CHAIN" -p udp --dport "$PORT" -s "$WG_SRC" -j ACCEPT 2>/dev/null || same=0
iptables -C "$CHAIN" -p udp --dport "$PORT" -j DROP 2>/dev/null || same=0
[ "$(iptables -S "$CHAIN" 2>/dev/null | grep -c '^-A')" = 2 ] || same=0
if [ "$same" != 1 ]; then
  # build the chain completely before the jump exists, so there is no window where the
  # chain is empty and the default ACCEPT in INPUT would let the whole world through
  iptables -n -L "$CHAIN" >/dev/null 2>&1 || iptables -N "$CHAIN"
  iptables -F "$CHAIN"
  iptables -A "$CHAIN" -p udp --dport "$PORT" -s "$WG_SRC" -j ACCEPT
  iptables -A "$CHAIN" -p udp --dport "$PORT" -j DROP
fi
iptables -C INPUT -p udp --dport "$PORT" -j "$CHAIN" 2>/dev/null ||
  iptables -I INPUT 1 -p udp --dport "$PORT" -j "$CHAIN"
echo "wg-ingress: IPv4 UDP/$PORT -> $CHAIN (accept $WG_SRC, drop everything else)$([ "$same" = 1 ] && echo ', rules unchanged')"

# Idempotent on its own: -I twice would stack duplicates, so check first.
ip6tables -C INPUT -p udp --dport "$PORT" -j DROP 2>/dev/null ||
  ip6tables -I INPUT 1 -p udp --dport "$PORT" -j DROP
echo "wg-ingress: IPv6 UDP/$PORT -> DROP (no IPv6 peer is possible)"
