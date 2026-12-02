#!/usr/bin/env bash
# Policy-routing layer for the cloud.ru -> exit-server chain.
# All operations are idempotent: this script is run once at boot and again every
# 30s by the health timer, because /etc/rc.local restarts ipsec/xl2tpd after a
# 15s sleep and docker may rewrite its own FORWARD jumps at any time.
set -uo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=params.conf
. "$DIR/params.conf"

log() { printf 'vpn-chain: %s\n' "$*" >&2; }

table_routes_file() { printf '%s/ru-routes.list\n' "$DIR/lists"; }
applied_state_file() { printf '%s/ru.applied\n' "$DIR/lists"; }

# ---------------------------------------------------------------- ip rules ----
ensure_rules() {
  grep -qE "^${TABLE}[[:space:]]" /etc/iproute2/rt_tables 2>/dev/null ||
    printf '%s chain\n' "$TABLE" >> /etc/iproute2/rt_tables

  local i=0 prio
  for p in $POOLS; do
    prio=$((RULE_PRIO + i))
    ip -o rule show 2>/dev/null | grep -q "from $p lookup chain" ||
      ip rule add from "$p" table "$TABLE" priority "$prio" ||
      log "FAILED: ip rule add from $p table $TABLE prio $prio"
    prio=$((UNREACH_PRIO + i))
    ip -o rule show 2>/dev/null | grep -q "from $p unreachable" ||
      ip rule add from "$p" priority "$prio" unreachable ||
      log "FAILED: fail-close rule for $p (foreign traffic may go direct!)"
    i=$((i + 1))
  done
}

# ----------------------------------------------------------------- netfilter --
ensure_firewall() {
  iptables -n -L FORWARD 2>/dev/null | grep -q "Chain ${NAT_CHAIN}" ||
    iptables -N "$NAT_CHAIN" 2>/dev/null

  # rebuilt from scratch every run: the chain is ours alone, so flushing is safe
  iptables -F "$NAT_CHAIN" 2>/dev/null || return 1

  # outbound: client pool -> tunnel. The live FORWARD chain ends in an explicit
  # "-A FORWARD -j DROP" (from /etc/iptables.rules), so a plain append here would
  # be unreachable; the jump is inserted at position 1 below.
  local p
  for p in $POOLS; do
    iptables -A "$NAT_CHAIN" -s "$p" -o "$WG_IF" -j ACCEPT
    # return path for tunneled flows arrives on wg0 with the pre-NAT destination
    iptables -A "$NAT_CHAIN" -d "$p" -i "$WG_IF" \
      -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  done
  iptables -A "$NAT_CHAIN" -j RETURN

  iptables -C FORWARD -j "$NAT_CHAIN" 2>/dev/null ||
    iptables -I FORWARD 1 -j "$NAT_CHAIN"

  # if something re-appended rules after us, our jump could now sit below the
  # terminating DROP and be dead code -> move it back to the top
  local jump drop
  jump=$(iptables -S FORWARD 2>/dev/null | grep -n -- "-j ${NAT_CHAIN}\b" | cut -d: -f1 | head -1)
  drop=$(iptables -S FORWARD 2>/dev/null | grep -n -- "-j DROP" | tail -1 | cut -d: -f1)
  if [ -n "${jump:-}" ] && [ -n "${drop:-}" ] && [ "$jump" -gt "$drop" ]; then
    log "jump to $NAT_CHAIN sits below the FORWARD DROP, re-inserting at position 1"
    while iptables -C FORWARD -j "$NAT_CHAIN" 2>/dev/null; do
      iptables -D FORWARD -j "$NAT_CHAIN"
    done
    iptables -I FORWARD 1 -j "$NAT_CHAIN"
  fi

  # NAT towards the tunnel. hwdsl2's own rule is bound to "-o $DEV" and carries
  # "-m policy --dir out --pol none", so it cannot serve this path.
  for p in $POOLS; do
    iptables -t nat -C POSTROUTING -s "$p" -o "$WG_IF" -j MASQUERADE 2>/dev/null ||
      iptables -t nat -A POSTROUTING -s "$p" -o "$WG_IF" -j MASQUERADE
  done
}

# ------------------------------------------------------------------- sysctl ---
ensure_sysctl() {
  sysctl -qw net.ipv4.ip_forward=1 2>/dev/null
  # LibreSwan's _updown rewrites rp_filter on SA up/down; strict mode would drop
  # client packets whose symmetric path now lives in table $TABLE.
  sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null
  sysctl -qw net.ipv4.conf.default.rp_filter=0 2>/dev/null
  [ -e /proc/sys/net/ipv4/conf/"$DEV"/rp_filter ] &&
    sysctl -qw net.ipv4.conf."$DEV".rp_filter=0 2>/dev/null
  [ -e /proc/sys/net/ipv4/conf/"$WG_IF"/rp_filter ] &&
    sysctl -qw net.ipv4.conf."$WG_IF".rp_filter=0 2>/dev/null
  if [ -e /proc/sys/net/netfilter/nf_conntrack_max ]; then
    local cur; cur=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
    [ "${cur:-0}" -lt "$CONNTRACK_MAX" ] &&
      sysctl -qw net.netfilter.nf_conntrack_max="$CONNTRACK_MAX" 2>/dev/null
  fi
}

# ------------------------------------------------------- RU prefixes in table --
ensure_routes() {
  local desired="$DIR/lists/ru-prefixes.list"
  [ -s "$desired" ] || { log "no RU prefix list yet, skipping routes"; return 0; }

  local batch="$DIR/lists/ru-routes.batch"
  awk -v gw="$GW" -v dev="$DEV" -v src="$SRC" -v t="$TABLE" '
    /^[[:space:]]*#/ || !NF {next}
    {printf "route replace %s via %s dev %s src %s table %s\n", $1, gw, dev, src, t}' \
    "$desired" > "$batch"
  # iproute2 reads "ip -batch" without the leading "ip"
  sed -e 's/^route //' "$batch" | ip -force -batch - 2>/dev/null ||
    log "ip -batch reported errors (see $batch)"
}

# ------------------------------------------------------- tunnel state (health) --
tunnel_up() {
  ip route replace default dev "$WG_IF" table "$TABLE" 2>/dev/null
}

tunnel_down() {
  ip route del default table "$TABLE" 2>/dev/null
}

tunnel_healthy() {
  ip -o link show "$WG_IF" 2>/dev/null | grep -q "state UP" || return 1
  local hs now
  hs=$(wg show "$WG_IF" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
  case "${hs:-0}" in (''|0) return 1 ;; esac
  now=$(date +%s)
  [ $((now - hs)) -lt "$HANDSHAKE_MAX_AGE" ]
}

tunnel_check() {
  ensure_rules; ensure_firewall; ensure_sysctl
  if tunnel_healthy; then
    ip -o route show table "$TABLE" 2>/dev/null | grep -q '^default' || {
      tunnel_up; log "tunnel route added (handshake fresh)"; }
  else
    ip -o route show table "$TABLE" 2>/dev/null | grep -q '^default' && {
      tunnel_down; log "tunnel route removed (fail-close engaged)"; } || true
  fi
}

remove_all() {
  local i=0 prio p
  for p in $POOLS; do
    for prio in $((RULE_PRIO + i)) $((UNREACH_PRIO + i)); do
      while ip rule del priority "$prio" 2>/dev/null; do :; done
    done
    iptables -t nat -D POSTROUTING -s "$p" -o "$WG_IF" -j MASQUERADE 2>/dev/null
    i=$((i + 1))
  done
  while iptables -C FORWARD -j "$NAT_CHAIN" 2>/dev/null; do
    iptables -D FORWARD -j "$NAT_CHAIN"
  done
  iptables -F "$NAT_CHAIN" 2>/dev/null; iptables -X "$NAT_CHAIN" 2>/dev/null
  ip route del default table "$TABLE" 2>/dev/null
  while read -r r; do ip route del $r table "$TABLE" 2>/dev/null; done \
    < <(ip -o route show table "$TABLE" 2>/dev/null | sed -e 's/^[^ ]* //')
  log "removed rules, chain and routes (RU-direct NAT left as it was before)"
}

case "${1:-check}" in
  ensure)   ensure_rules; ensure_firewall; ensure_sysctl; ensure_routes; tunnel_check ;;
  rules)    ensure_rules ;;
  firewall) ensure_firewall ;;
  sysctl)   ensure_sysctl ;;
  routes)   ensure_routes ;;
  check)    tunnel_check ;;
  up)       tunnel_up ;;
  down)     tunnel_down ;;
  remove)   remove_all ;;
  *) printf 'usage: %s {ensure|rules|firewall|sysctl|routes|check|up|down|remove}\n' "$0" >&2; exit 2 ;;
esac
