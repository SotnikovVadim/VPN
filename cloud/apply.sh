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
  local batch="$DIR/lists/ru-routes.batch"
  : > "$batch"

  if [ -s "$desired" ]; then
    awk -v gw="$GW" -v dev="$DEV" -v src="$SRC" -v t="$TABLE" '
      /^[[:space:]]*#/ || !NF {next}
      {printf "route replace %s via %s dev %s src %s table %s\n", $1, gw, dev, src, t}' \
      "$desired" > "$batch"
  else
    log "no RU prefix list yet, skipping direct routes"
  fi

  # always-wg.list: these must leave through the tunnel even when they look RU.
  # An entry that is nested inside an RU prefix cannot be "subtracted", so it is
  # installed as a more specific route and longest-prefix match does the rest. If
  # wg0 is down the route simply fails to resolve, which keeps fail-close intact.
  local aw="$DIR/lists/always-wg.clean"
  grep -hvE '^[[:space:]]*(#|$)' "$DIR/always-wg.list" 2>/dev/null |
    sed -e 's/[[:space:]]*$//' -e '/^$/d' | sort -u > "$aw" || : > "$aw"
  awk -v i="$WG_IF" -v t="$TABLE" '{printf "route replace %s dev %s table %s\n", $1, i, t}' \
    "$aw" >> "$batch"

  # remove tunnel routes whose always-wg entry disappeared
  if [ -f "$DIR/lists/always.applied" ]; then
    comm -23 "$DIR/lists/always.applied" "$aw" | while read -r r; do
      [ -n "$r" ] && ip route del "$r" dev "$WG_IF" table "$TABLE" 2>/dev/null
    done
  fi
  cp "$aw" "$DIR/lists/always.applied"

  # each line already carries the object name ("route replace <cidr> ..."), which
  # is the exact form "ip -batch" wants - the leading "ip" is the only thing it
  # implies. An earlier version stripped "route " here and every line failed.
  ip -force -batch "$batch" 2>&1 | grep -v '^$' | head -5 |
    sed -e 's/^/vpn-chain: batch: /' || true
}

# ------------------------------------------------------- tunnel state (health) --
tunnel_up() {
  # no 2>/dev/null here: a failed replace used to be logged as "route added",
  # which made the flapping default route impossible to explain from the journal
  if ip route replace default dev "$WG_IF" table "$TABLE"; then
    return 0
  fi
  log "FAILED: ip route replace default dev $WG_IF table $TABLE"
  return 1
}

tunnel_down() {
  ip route del default table "$TABLE" 2>/dev/null
}

tunnel_healthy() {
  # a WireGuard interface reports "state UNKNOWN" (NOARP/POINTOPOINT), never
  # "state UP", so the admin flag in <...> is what has to be tested
  ip -o link show "$WG_IF" 2>/dev/null | grep -qE '<[^>]*\bUP\b' || return 1

  # Reachability is the real question, so ask it directly. The handshake timestamp
  # alone flaps: latest-handshake only moves when WireGuard rekeys, rekeying
  # happens REKEY_AFTER_TIME=148s after the previous handshake, and the health
  # timer runs every 30s, so a healthy idle link is regularly sampled as
  # "181s old" and fail-close would needlessly withdraw the default route.
  timeout 6 ping -c 1 -W 2 -I "$WG_IF" "$WG_PEER" >/dev/null 2>&1 && return 0

  # Fallback for an exit that does not answer ICMP: rekeys stop when a peer dies,
  # so the timestamp is still evidence, just slower. Erring towards "healthy"
  # leaks nothing - fail-open here means packets die on wg0, they cannot reach the
  # direct path, because the direct prefixes are separate routes in table $TABLE.
  local hs now
  hs=$(wg show "$WG_IF" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
  case "${hs:-0}" in (''|0) return 1 ;; esac
  now=$(date +%s)
  [ $((now - hs)) -lt "$HANDSHAKE_MAX_AGE" ]
}

# "ip -o route show table $TABLE | grep -q" is NOT usable under pipefail: grep -q
# exits at the first match, ip then dies of SIGPIPE (141) and pipefail reports the
# pipeline as failed even though the pattern matched. On this table (~11.5k routes)
# that made a healthy tunnel look fail-close-armed, at random. grep -c reads all
# input, so it cannot truncate the pipe.
default_present() {
  [ "$(ip -o route show table "$TABLE" 2>/dev/null | grep -c '^default ')" -gt 0 ]
}

tunnel_check() {
  ensure_rules; ensure_firewall; ensure_sysctl
  if tunnel_healthy; then
    default_present || { tunnel_up && log "tunnel route added (peer reachable)"; }
  else
    default_present && { tunnel_down; log "tunnel route removed (fail-close engaged)"; } || true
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
