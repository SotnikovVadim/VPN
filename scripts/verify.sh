#!/usr/bin/env bash
# Verification for the cloud.ru chain node. Read-only unless invoked as
# "failclose", which deliberately breaks the tunnel for a few seconds to prove
# that fail-close works. Run from the workstation:
#   ssh cloud.ru 'sudo -n bash -s' < scripts/verify.sh
#   ssh cloud.ru 'sudo -n bash -s failclose' < scripts/verify.sh
set -uo pipefail

P=${1:-all}
PARMS=/opt/vpn-chain/params.conf
[ -r "$PARMS" ] || { echo "missing $PARMS - apply.sh is not installed yet"; exit 1; }
# shellcheck disable=SC1090
. "$PARMS"
MIN_PREFIXES=${MIN_PREFIXES:-5000}

ok=0; bad=0
pass()  { printf '  PASS  %s\n' "$*"; ok=$((ok+1)); }
fail()  { printf '  FAIL  %s\n' "$*"; bad=$((bad+1)); }
info()  { printf '  info  %s\n' "$*"; }
head_() { printf '\n== %s\n' "$*"; }

# expect <description> <needle> <cmd> [args...]
expect() {
  local d=$1 n=$2; shift 2
  local out; out=$("$@" 2>&1)
  if printf '%s' "$out" | grep -q -- "$n"; then pass "$d"; else
    fail "$d (wanted /$n/, got: ${out%%$'\n'*})"
  fi
}

# A client packet is simulated as forwarded traffic: the pool address is not
# local on this host, so "ip route get X from <pool>" only works with an iif.
route_of() { ip route get "$2" from "$1" iif "$DEV" 2>&1; }

# pipefail makes "ip -o route show table $TABLE | grep -q" lie on a large table:
# grep -q stops at the first match, ip takes SIGPIPE, the pipeline reports failure.
# grep -c consumes everything and cannot.
default_present() {
  [ "$(ip -o route show table "$TABLE" 2>/dev/null | grep -c '^default ')" -gt 0 ]
}

FOREIGN_SAMPLES="13.107.42.14 93.184.215.14"            # LinkedIn, example.com
RU_SAMPLES="5.255.255.5 77.88.55.242 185.32.187.114"   # Yandex DNS, RTRD, VK
TG_SAMPLES="149.154.167.91 149.154.175.53 185.76.151.112 91.108.56.212"
CLIENT=192.168.43.10                                    # first IKEv2/XAuth pool address

head_ "WireGuard tunnel"
expect "wg0 exists" "wg0" ip -o link show "$WG_IF"
# WG reports "state UNKNOWN"; only the <...> flags say whether it is admin-up
if ip -o link show "$WG_IF" 2>/dev/null | grep -qE '<[^>]*\bUP\b'; then
  pass "wg0 is admin-up"
else
  fail "wg0 is not admin-up: $(ip -o link show "$WG_IF" 2>&1 | cut -c1-80)"
fi
hs=$(wg show "$WG_IF" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
if [ -n "${hs:-}" ] && [ "$hs" != "0" ]; then
  age=$(( $(date +%s) - hs ))
  [ "$age" -lt "$HANDSHAKE_MAX_AGE" ] && pass "handshake $age s old" ||
    fail "handshake is $age s old (limit $HANDSHAKE_MAX_AGE)"
else
  fail "no handshake yet - the peer never answered"
fi
expect "endpoint is $ENDPOINT" "$ENDPOINT" wg show "$WG_IF" endpoints
info "transfer: $(wg show "$WG_IF" transfer 2>/dev/null | tr '\n' ' ')"
expect "ping over the tunnel" "bytes from $WG_PEER" \
  timeout 6 ping -c 2 -W 2 -I "$WG_IF" "$WG_PEER"

# The peer answering only proves the exit's kernel is alive. This is the probe that
# proves the chain actually reaches the internet, which is what apply.sh now keys
# fail-close on - if it fails while wg0 is up, the health timer will withdraw the
# route within EGRESS_MAX_FAILS runs and clients get EHOSTUNREACH instead of timeouts.
eg_ok=0
for t in $EGRESS_TARGETS; do
  if timeout 6 ping -c 1 -W 2 -I "$WG_IF" "$t" >/dev/null 2>&1; then eg_ok=1; break; fi
done
[ "$eg_ok" = 1 ] && pass "egress beyond the exit ($t answered through $WG_IF)" ||
  fail "no egress target answered through $WG_IF ($EGRESS_TARGETS) - exit NAT is broken"
if [ -r "$EGRESS_STATE" ]; then
  info "egress strikes: $(cat "$EGRESS_STATE") (route withdraws at $EGRESS_MAX_FAILS)"
fi

head_ "Policy rules"
i=0
for p in $POOLS; do
  expect "prio $((RULE_PRIO+i)): from $p -> table $TABLE" "from $p lookup chain" \
    sh -c "ip -o rule show"
  expect "prio $((UNREACH_PRIO+i)): fail-close rule for $p" "from $p unreachable" \
    sh -c "ip -o rule show"
  i=$((i+1))
done
expect "table $TABLE named 'chain'" "$TABLE chain" cat /etc/iproute2/rt_tables

head_ "Routing table $TABLE"
n=$(ip -o route show table "$TABLE" 2>/dev/null | grep -c 'via')
# MIN_PREFIXES alone is a weak floor: with ~11.5k expected, a 40% loss still passes it. The
# batch and the list are supposed to be equal, so compare with the list when there is one -
# this is the check that would have caught the table being emptied by a systemd-networkd
# restart (2026-12-03/04, docs/notes/state.md) instead of 22 h of silent wrong routing.
want=0; [ -s /opt/vpn-chain/lists/ru-prefixes.list ] && want=$(grep -c . /opt/vpn-chain/lists/ru-prefixes.list)
if [ "$want" -gt 0 ] && [ "$n" -lt "$want" ]; then
  fail "direct routes short: $n in table $TABLE, $want in lists/ru-prefixes.list - run /opt/vpn-chain/apply.sh guard"
elif [ "$n" -gt "$MIN_PREFIXES" ]; then pass "$n direct RU prefixes installed (expected $want)"
else fail "only $n RU prefixes installed - ru-prefixes.sh has not populated them"; fi
if default_present; then
  pass "default route present (tunnel considered healthy)"
  expect "default dev $WG_IF" "dev $WG_IF" \
    sh -c "ip -o route show table $TABLE | grep '^default'"
else
  info "no default route -> fail-close is armed right now"
fi
# The transit /30 connected route in main is expected and required (wg-quick
# creates it from "Address"); anything else pointing at wg0 would capture this
# host's own traffic, including ssh.
leak=$(ip -o route show table main 2>/dev/null | grep "dev $WG_IF" | grep -v "^$WG_NET " || true)
if [ -n "$leak" ]; then
  fail "main table leaked an unexpected $WG_IF route: $leak"
else
  pass "main table carries only the transit $WG_NET connected route"
fi
if ip -o route show table main 2>/dev/null | grep -q "^default dev $WG_IF"; then
  fail "main default route points at the tunnel - this host is hijacked"
else
  expect "main default still via $GW" "^default via $GW" sh -c "ip -o route show table main"
fi

head_ "Netfilter"
# "iptables -L FORWARD" does not name the chains it references, so query ours
expect "chain $NAT_CHAIN exists" "Chain $NAT_CHAIN" iptables -n -L "$NAT_CHAIN"
jump=$(iptables -S FORWARD 2>/dev/null | grep -n -- "-j $NAT_CHAIN" | cut -d: -f1 | head -1)
drop=$(iptables -S FORWARD 2>/dev/null | grep -n -- "-j DROP" | tail -1 | cut -d: -f1)
if [ -n "${jump:-}" ] && { [ -z "${drop:-}" ] || [ "$jump" -lt "$drop" ]; }; then
  pass "FORWARD jump at position $jump precedes the terminating DROP (${drop:-none})"
else
  fail "FORWARD jump (${jump:-absent}) missing or below the DROP (${drop:-none}) -> dead rule"
fi
for p in $POOLS; do
  expect "NAT $p out via $WG_IF" "-s $p -o $WG_IF -j MASQUERADE" \
    sh -c "iptables -t nat -S POSTROUTING"
done
expect "hwdsl2 NAT rule untouched" "-s 192.168.43.0/24 -o $DEV -m policy --dir out --pol none -j MASQUERADE" \
  sh -c "iptables -t nat -S POSTROUTING"
for p in $POOLS; do
  info "nat rules for $p: $(iptables -t nat -S POSTROUTING 2>/dev/null | grep -c -- "-s $p ")"
done
info "$NAT_CHAIN counters:"
iptables -L "$NAT_CHAIN" -v -n 2>/dev/null | sed -e 's/^/          /'

head_ "Sysctls"
expect "ip_forward=1" "net.ipv4.ip_forward = 1" sysctl net.ipv4.ip_forward
for intf in "$DEV" "$WG_IF"; do
  v=$(sysctl -n "net.ipv4.conf.$intf.rp_filter" 2>/dev/null)
  [ "$v" = "0" ] && pass "$intf rp_filter=0" || fail "$intf rp_filter=${v:-absent}"
done
info "conntrack $(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)/$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)"

head_ "Split decisions for a client at $CLIENT"
for a in $FOREIGN_SAMPLES; do
  r=$(route_of "$CLIENT" "$a")
  printf '%s' "$r" | grep -q "dev $WG_IF" && pass "foreign $a -> tunnel" ||
    fail "foreign $a -> $r (expected dev $WG_IF)"
done
for a in $RU_SAMPLES; do
  r=$(route_of "$CLIENT" "$a")
  printf '%s' "$r" | grep -q "via $GW" && pass "RU $a -> direct" ||
    fail "RU $a -> $r (expected via $GW)"
done
for a in $TG_SAMPLES; do
  r=$(route_of "$CLIENT" "$a")
  printf '%s' "$r" | grep -q "dev $WG_IF" && pass "telegram $a -> tunnel" ||
    fail "telegram $a -> $r (must not be classified as RU)"
done
r=$(ip route get 13.107.42.14 2>&1)
printf '%s' "$r" | grep -q "via $GW" && pass "host-origin traffic stays direct" ||
  fail "host-origin traffic changed path: $r"

head_ "IPsec layer (expected untouched)"
info "ipsec.service: $(systemctl is-active ipsec.service 2>&1)"
info "xl2tpd.service: $(systemctl is-active xl2tpd.service 2>&1)"
# LibreSwan 5 has no `ipsec statusall` ("unknown IPsec command"), so the SA counts come
# from briefstatus and the per-conn view from status. This matters beyond cosmetics: a
# conn the kernel refuses to install - mobike without CONFIG_XFRM_MIGRATE does exactly
# this - leaves the unit "active" and every other check green, and the only trace is one
# journal line. Hence: assert the conn is loaded, and assert nothing was rejected.
info "SAs: $(ipsec briefstatus 2>&1 | grep -oE 'IKE SAs: .*|IPsec SAs: .*' | tr '\n' ' ')"
# Read via command substitution, not `... | { read n; }`: a brace group after a pipe runs
# in a subshell, so its ok/bad increments were discarded — a dead conn printed FAIL while
# the summary still reported 0 failed.
n=$(ipsec status 2>&1 | grep -c '^"ikev2-cp"')
[ "${n:-0}" -gt 0 ] && pass "conn ikev2-cp loaded in pluto ($n lines)" ||
  fail "conn ikev2-cp is NOT loaded - clients cannot authenticate"
since=$(date -d "$(systemctl show -p ActiveEnterTimestamp --value ipsec.service 2>/dev/null)" \
        '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
rej=$(journalctl -u ipsec ${since:+--since "$since"} --no-pager 2>/dev/null | grep -c \
     'failed to add connection')
[ "${rej:-0}" = 0 ] && pass "no conns rejected since ipsec started" ||
  fail "$rej conns rejected since '$since' - journalctl -u ipsec | grep 'failed to add'"
info "modecfgdns: $(grep -h modecfgdns /etc/ipsec.conf /etc/ipsec.d/*.conf 2>/dev/null | tr -s ' ' | tr '\n' ' ')"
# Setting mobike=yes here would refuse to load the conn outright unless the kernel has
# the option, so record both halves of that pair wherever the mobike value is read.
info "mobike=$(grep -h mobike /etc/ipsec.conf /etc/ipsec.d/*.conf 2>/dev/null |
  sed -e 's/^ *//' | tr '\n' ' ') kernel CONFIG_XFRM_MIGRATE=$(
  grep -oE 'CONFIG_XFRM_MIGRATE=y' "/boot/config-$(uname -r)" 2>/dev/null || echo unset)"
info "ms-dns: $(grep -h ms-dns /etc/ppp/options.xl2tpd 2>/dev/null | tr -s ' ' | tr '\n' ' ')"

# The first pushed resolver decides whether name resolution survives an exit outage:
# if it is itself behind default dev wg0, every new hostname fails while Hetzner is
# down, including the RU sites that still have a direct route.
dns1=$(grep -h modecfgdns /etc/ipsec.conf /etc/ipsec.d/*.conf 2>/dev/null |
  sed -e 's/.*modecfgdns="//' -e 's/".*//' | awk '{print $1}' | head -1)
if [ -n "${dns1:-}" ]; then
  r=$(route_of "$CLIENT" "$dns1")
  printf '%s' "$r" | grep -q "via $GW" && pass "primary resolver $dns1 is reachable directly" ||
    fail "primary resolver $dns1 rides the tunnel ($r) - no name resolution if the exit dies"
else
  info "no modecfgdns found"
fi

head_ "Direct-bypass hosts"
# direct-hosts.list is the non-RU traffic that must not take the exit. Resolution is
# per-run, so an entry that stopped resolving is a warning, not a breakage.
DH=/opt/vpn-chain/direct-hosts.list
if [ -s "$DH" ]; then
  while read -r h; do
    case "$h" in (''|'#'*) continue ;; esac
    ips=$(getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | sort -u)
    [ -n "$ips" ] || { fail "$h does not resolve"; continue; }
    for a in $ips; do
      r=$(route_of "$CLIENT" "$a")
      printf '%s' "$r" | grep -q "via $GW" && pass "$h ($a) -> direct" ||
        fail "$h ($a) -> $r (expected via $GW, it is going through the exit)"
    done
  done < <(grep -hvE '^[[:space:]]*(#|$)' "$DH" | tr -d '\r')
else
  info "no direct-hosts.list, nothing bypasses the tunnel by name"
fi

# ------------------------------------------------------- transit / direct test --
# A synthetic client: the pool address is bound to lo so this host can originate
# from it, which puts the packet through exactly the same ip rule and table 100
# lookup that a real IPsec client uses.
TRANSIT=${TRANSIT:-192.168.43.253}
if [ "$P" = all ] || [ "$P" = transit ]; then
  head_ "Real traffic from a synthetic client ($TRANSIT)"
  if ! ip addr add "$TRANSIT/32" dev lo 2>/dev/null; then
    TRANSIT=
    fail "could not bind $TRANSIT on lo - a real client may be holding it"
  fi
  if [ -n "$TRANSIT" ]; then
    j=$(curl -s --max-time 20 --interface "$TRANSIT" 'http://ip-api.com/json/?fields=query,countryCode,asn' 2>/dev/null)
    case "$j" in
      *'"countryCode":"FI"'*) pass "foreign traffic exits in Finland: $j" ;;
      *"$SRC"*)                fail "foreign traffic leaked straight out of cloud.ru: $j" ;;
      *)                       fail "identity check empty (tunnel or egress broken): ${j:-no response}" ;;
    esac
    t=$(curl -s --max-time 20 --interface "$TRANSIT" https://1.1.1.1/cdn-cgi/trace 2>/dev/null)
    info "cloudflare trace: $(printf '%s' "$t" | tr '\n' ' ' | cut -c1-100)"
    code=$(curl -sI --max-time 25 --interface "$TRANSIT" -o /dev/null -w '%{http_code}' https://www.linkedin.com 2>/dev/null)
    case "$code" in 2*|3*) pass "linkedin.com via tunnel -> HTTP $code" ;; *) fail "linkedin.com -> HTTP ${code:-none}" ;; esac

    # the direct path is proven by absence: a RU destination must not touch wg0
    pre=$(wg show "$WG_IF" transfer 2>/dev/null | awk '{print $2}' | head -1)
    curl -s --max-time 20 --interface "$TRANSIT" -o /dev/null http://yandex.ru/ 2>/dev/null
    post=$(wg show "$WG_IF" transfer 2>/dev/null | awk '{print $2}' | head -1)
    d=$(( ${post:-0} - ${pre:-0} ))
    [ "$d" -lt 1000 ] && pass "yandex.ru stayed direct (wg0 delta ${d} B)" ||
      fail "yandex.ru moved $d bytes across wg0 - it is missing from the direct set"
    ip addr del "$TRANSIT/32" dev lo 2>/dev/null
  fi
fi

head_ "Summary"
printf '  %d passed, %d failed\n' "$ok" "$bad"
cat <<'CHECK'

  Device side, after connecting to cloud.ru over IPsec:
    curl -s 'http://ip-api.com/json/?fields=query,country'  -> Hetzner IP, Finland
      (in a phone browser use https://api.ipify.org instead: free ip-api is HTTP-only,
       Chrome upgrades to HTTPS and gets `{}`, which reads as "the tunnel is broken")
    curl -sI https://www.linkedin.com                       -> 200/301, no reset
    dig +short TXT whoami.cloudflare @1.1.1.1 -c CH          -> Hetzner IP (proves DNS too)
    dig +short chat.qwen.ai                                 -> answers, from the RU resolver
    curl -s https://chat.qwen.ai                            -> must be cloud.ru, NOT Hetzner
    curl -s https://api64.ipify.org?format=json              -> must NOT be cloud.ru
    Telegram text + voice + a call; on cloud.ru:
      tcpdump -ni wg0 -c 40 'net 149.154.160.0/20 or net 91.108.56.0/21'
    Yandex / Gosuslugi / any .ru service -> fast, no wg0 traffic in tcpdump
    With Hetzner stopped: yandex.ru must still open (the primary resolver is direct)
CHECK
[ "$bad" -eq 0 ] || exit 1

if [ "$P" = "failclose" ]; then
  head_ "Fail-close drill (disruptive, self-restoring)"
  systemctl stop wg-quick@wg0.service
  /opt/vpn-chain/apply.sh check
  default_present &&
    fail "default route survived a dead tunnel" || pass "default route withdrawn"
  r=$(route_of "$CLIENT" 13.107.42.14)
  printf '%s' "$r" | grep -qi 'unreachable' && pass "foreign traffic dies locally" ||
    fail "foreign traffic is still routed: $r"
  r=$(route_of "$CLIENT" 5.255.255.5)
  printf '%s' "$r" | grep -q "via $GW" && pass "RU traffic still direct" ||
    fail "RU traffic broke while the tunnel was down: $r"
  # the direct-bypass hosts are routed by /32, so unlike the default they must keep
  # working through an exit outage - that is the point of the Qwen bypass
  dh=$(grep -hvE '^[[:space:]]*(#|$)' /opt/vpn-chain/direct-hosts.list 2>/dev/null | head -1)
  if [ -n "${dh:-}" ]; then
    a=$(getent ahostsv4 "$dh" 2>/dev/null | awk '{print $1; exit}')
    r=$(route_of "$CLIENT" "${a:-0.0.0.0}")
    printf '%s' "$r" | grep -q "via $GW" && pass "$dh still direct with the tunnel down" ||
      fail "$dh lost its direct route while the tunnel was down: $r"
  fi
  # host-origin egress must survive: "$SRC" itself resolves to "local ... dev lo",
  # so ask about a foreign address leaving through the public interface instead
  expect "ssh path intact" "via $GW dev $DEV" ip route get 1.1.1.1 oif "$DEV"
  systemctl start wg-quick@wg0.service
  # recovery is polled, not guessed: wg-quick has to recreate the link and the
  # first handshake has to land before apply.sh check considers the tunnel healthy
  restored=no
  for i in 1 2 3 4 5 6 7 8; do
    sleep 5
    /opt/vpn-chain/apply.sh check
    if default_present; then
      restored=yes; break
    fi
  done
  if [ "$restored" = yes ]; then
    pass "tunnel route restored in $((i*5)) s"
  else
    fail "the tunnel did not come back in 40 s: link=$(ip -o link show "$WG_IF" 2>&1 | cut -c1-60) hs=$(wg show "$WG_IF" latest-handshakes 2>&1 | tr '\n' ' ')"
  fi
fi
