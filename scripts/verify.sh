#!/usr/bin/env bash
# Verification for the cloud.ru chain node. Read-only unless invoked as
# "failclose", which deliberately breaks the tunnel for a few seconds to prove
# that fail-close works. Run from the workstation:
#   ssh -p 38573 vadim@192.144.14.239 'sudo -n bash -s' < scripts/verify.sh
#   ssh -p 38573 vadim@192.144.14.239 'sudo -n bash -s failclose' < scripts/verify.sh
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

route_of() { ip route get "$2" from "$1" 2>&1; }

FOREIGN_SAMPLES="13.107.42.14 93.184.215.14"            # LinkedIn, example.com
RU_SAMPLES="5.255.255.5 77.88.55.242 185.32.187.114"   # Yandex DNS, RTRD, VK
TG_SAMPLES="149.154.167.91 149.154.175.53 185.76.151.112 91.108.56.212"
CLIENT=192.168.43.10                                    # first IKEv2/XAuth pool address

head_ "WireGuard tunnel"
expect "wg0 exists" "wg0" ip -o link show "$WG_IF"
expect "wg0 is UP" "state UP" ip -o link show "$WG_IF"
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
if [ "$n" -gt "$MIN_PREFIXES" ]; then pass "$n direct RU prefixes installed"
else fail "only $n RU prefixes installed - ru-prefixes.sh has not populated them"; fi
if ip -o route show table "$TABLE" 2>/dev/null | grep -q '^default'; then
  pass "default route present (tunnel considered healthy)"
  expect "default dev $WG_IF" "dev $WG_IF" \
    sh -c "ip -o route show table $TABLE | grep '^default'"
else
  info "no default route -> fail-close is armed right now"
fi
if ip -o route show table main 2>/dev/null | grep -q "dev $WG_IF"; then
  fail "main table leaked a $WG_IF route - this host would route its own traffic into the tunnel"
else
  pass "main table clean (no $WG_IF route)"
fi
expect "this host's own egress unchanged" "via $GW" ip route get 8.8.8.8

head_ "Netfilter"
expect "chain $NAT_CHAIN exists" "Chain $NAT_CHAIN" iptables -n -L FORWARD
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
info "SAs now: $(ipsec statusall 2>/dev/null | grep -c '^ ')"
info "modecfgdns: $(grep -h modecfgdns /etc/ipsec.conf /etc/ipsec.d/*.conf 2>/dev/null | tr -s ' ' | tr '\n' ' ')"
info "ms-dns: $(grep -h ms-dns /etc/ppp/options.xl2tpd 2>/dev/null | tr -s ' ' | tr '\n' ' ')"

head_ "Summary"
printf '  %d passed, %d failed\n' "$ok" "$bad"
cat <<'CHECK'

  Device side, after connecting to cloud.ru over IPsec:
    curl -s 'http://ip-api.com/json/?fields=query,country'  -> Hetzner IP, Finland
    curl -sI https://www.linkedin.com                       -> 200/301, no reset
    dig +short TXT whoami.cloudflare @1.1.1.1 -c CH          -> Hetzner IP (proves DNS too)
    curl -s https://api64.ipify.org?format=json              -> must NOT be cloud.ru
    Telegram text + voice + a call; on cloud.ru:
      tcpdump -ni wg0 -c 40 'net 149.154.160.0/20 or net 91.108.56.0/21'
    Yandex / Gosuslugi / any .ru service -> fast, no wg0 traffic in tcpdump
CHECK
[ "$bad" -eq 0 ] || exit 1

if [ "$P" = "failclose" ]; then
  head_ "Fail-close drill (disruptive, self-restoring)"
  systemctl stop wg-quick@wg0.service
  /opt/vpn-chain/apply.sh check
  ip -o route show table "$TABLE" 2>/dev/null | grep -q '^default' &&
    fail "default route survived a dead tunnel" || pass "default route withdrawn"
  r=$(route_of "$CLIENT" 13.107.42.14)
  printf '%s' "$r" | grep -qi 'unreachable' && pass "foreign traffic dies locally" ||
    fail "foreign traffic is still routed: $r"
  r=$(route_of "$CLIENT" 5.255.255.5)
  printf '%s' "$r" | grep -q "via $GW" && pass "RU traffic still direct" ||
    fail "RU traffic broke while the tunnel was down: $r"
  expect "ssh path intact" "via $GW" ip route get "$SRC" oif "$DEV"
  systemctl start wg-quick@wg0.service
  sleep 8
  /opt/vpn-chain/apply.sh check
  ip -o route show table "$TABLE" 2>/dev/null | grep -q '^default' &&
    pass "tunnel route restored" || fail "the tunnel did not come back"
fi
