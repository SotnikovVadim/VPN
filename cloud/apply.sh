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
  # Written to a temporary name and renamed, never rewritten in place. ru-prefixes.sh
  # calls "apply.sh routes" while the boot unit or a manual run can be reading the same
  # file, and a reader that meets a half-written line hands "ip -batch" something like
  # "route replace 155.212.248.0/" - which is the "Invalid prefix for given prefix
  # length" seen three times on 2026-12-02, with the routes themselves perfectly valid.
  local tmp="$batch.tmp.$$"
  : > "$tmp"

  if [ -s "$desired" ]; then
    awk -v gw="$GW" -v dev="$DEV" -v src="$SRC" -v t="$TABLE" '
      /^[[:space:]]*#/ || !NF {next}
      {printf "route replace %s via %s dev %s src %s table %s\n", $1, gw, dev, src, t}' \
      "$desired" > "$tmp"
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
    "$aw" >> "$tmp"

  # remove tunnel routes whose always-wg entry disappeared
  if [ -f "$DIR/lists/always.applied" ]; then
    comm -23 "$DIR/lists/always.applied" "$aw" | while read -r r; do
      [ -n "$r" ] && ip route del "$r" dev "$WG_IF" table "$TABLE" 2>/dev/null
    done
  fi
  cp "$aw" "$DIR/lists/always.applied"

  mv -f "$tmp" "$batch"

  # each line already carries the object name ("route replace <cidr> ..."), which
  # is the exact form "ip -batch" wants - the leading "ip" is the only thing it
  # implies. An earlier version stripped "route " here and every line failed.
  ip -force -batch "$batch" 2>&1 | grep -v '^$' | head -5 |
    sed -e 's/^/vpn-chain: batch: /' || true
}

# ------------------------------------------------------- tunnel state (health) --
# The direct prefix set shares its table with the tunnel default, so anything that
# reconfigures $DEV takes it away: when the interface's addresses go, the kernel drops
# every "dev $DEV" route in every table. Measured 2026-12-03/04 - unattended-upgrades
# restarts systemd-networkd near 06:1x MSK daily, and the table went 11529->1 and
# 11532->1 within 25-55 s of that restart. Nothing brought the prefixes back before the
# 04:20 ru-prefixes timer, so the RU split was silently off for 22 h with every
# availability metric green: fail-close only ever guards the default route.
#
# Half rather than exact equality, not for speed: a single prefix that refuses to install
# (conflict, stale assignment) would otherwise re-run the whole 11.5k batch every 30 s
# forever. The failure guarded here is a wiped table, not a missing /32.
routes_guard() {
  local want=0 have
  # not "grep -c . file || echo 0": on an existing but empty file grep prints "0" and still
  # exits 1, so the fallback appends a second line and the test below becomes a bash error
  [ -s "$DIR/lists/ru-prefixes.list" ] && want=$(grep -c . "$DIR/lists/ru-prefixes.list")
  [ "$want" -gt 0 ] || return 0
  # grep -c, not grep -q: see the pipefail note on default_present
  have=$(ip -o route show table "$TABLE" 2>/dev/null | grep -c "dev $DEV ")
  [ $((have * 2)) -lt "$want" ] || return 0

  log "direct routes dropped from table $TABLE ($have of $want), re-installing"
  ensure_routes
  have=$(ip -o route show table "$TABLE" 2>/dev/null | grep -c "dev $DEV ")
  if [ "$have" -ge "$want" ]; then
    log "direct routes restored in table $TABLE ($have of $want)"
    return 0
  fi
  log "FAILED: only $have of $want direct routes in table $TABLE after re-install"
  return 1
}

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

# Does the exit still reach the internet? Ping of the peer is not enough: 100.64.0.2
# is answered by the Hetzner kernel itself, so a host that is up with broken NAT or
# forwarding passes that test and client traffic then hangs in the tunnel instead of
# failing closed. -I wg0 forces the probe out through the tunnel.
egress_ok() {
  local t
  for t in $EGRESS_TARGETS; do
    timeout 6 ping -c 1 -W 2 -I "$WG_IF" "$t" >/dev/null 2>&1 && return 0
  done
  return 1
}

egress_fails() { cat "$EGRESS_STATE" 2>/dev/null || echo 0; }

# Health = "packets actually get to the internet", with a strike counter so one lost
# probe cannot cause an outage.
#
# Order matters. A successful egress probe is the strongest evidence there is: it
# traverses the tunnel, the exit's forwarding and its NAT, and comes back. Only when
# it fails do we have to tell "the exit is broken" from "the probe is blocked" -
# that is what the peer ping and the handshake timestamp are for, and both of those
# on their own used to declare a Hetzner with dead NAT healthy, because 100.64.0.2
# is answered by the exit's own kernel without touching the internet at all.
tunnel_healthy() {
  # a WireGuard interface reports "state UNKNOWN" (NOARP/POINTOPOINT), never
  # "state UP", so the admin flag in <...> is what has to be tested
  ip -o link show "$WG_IF" 2>/dev/null | grep -qE '<[^>]*\bUP\b' || return 1

  if egress_ok; then
    echo 0 > "$EGRESS_STATE" 2>/dev/null
    return 0
  fi

  # No egress. If nothing about the tunnel looks alive, fail closed at once.
  # Otherwise the link is up but the probe is unhappy, which needs the strike
  # counter: latest-handshake only moves when WireGuard rekeys (~148s after the
  # previous one) while this runs every 30s, so an idle-but-healthy link would
  # otherwise be sampled as dead and fail-close on a working tunnel.
  local alive=0 hs now
  timeout 6 ping -c 1 -W 2 -I "$WG_IF" "$WG_PEER" >/dev/null 2>&1 && alive=1
  if [ "$alive" = 0 ]; then
    hs=$(wg show "$WG_IF" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
    case "${hs:-0}" in
      ''|0) return 1 ;;
      *) now=$(date +%s); [ $((now - hs)) -lt "$HANDSHAKE_MAX_AGE" ] && alive=1 ;;
    esac
  fi
  [ "$alive" = 1 ] || return 1

  local n; n=$(egress_fails); n=$((n + 1)); echo "$n" > "$EGRESS_STATE" 2>/dev/null
  if [ "$n" -lt "$EGRESS_MAX_FAILS" ]; then
    log "egress probe failed ($n/$EGRESS_MAX_FAILS), route kept for now"
    return 0
  fi
  log "exit cannot reach the internet ($n failed probes), failing closed"
  return 1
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
  routes_guard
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
  guard)    routes_guard ;;
  check)    tunnel_check ;;
  up)       tunnel_up ;;
  down)     tunnel_down ;;
  remove)   remove_all ;;
  *) printf 'usage: %s {ensure|rules|firewall|sysctl|routes|check|up|down|remove}\n' "$0" >&2; exit 2 ;;
esac
