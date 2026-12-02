#!/usr/bin/env bash
# Read-only checks for the exit server. These run on the host, not in the
# container, because Docker masks /proc/sys for host-networked containers and the
# sysctls here are set by /etc/sysctl.d/99-wg-exit.conf.
#
#   ssh hetzner.com 'sudo -n bash -s' < scripts/verify-hetzner.sh
set -uo pipefail

WG_NET=${WG_NET:-100.64.0.0/30}
IF=${IF:-wg0}
CHAIN=${CHAIN:-WGFWD}

ok=0; bad=0
pass()  { printf '  PASS  %s\n' "$*"; ok=$((ok+1)); }
fail()  { printf '  FAIL  %s\n' "$*"; bad=$((bad+1)); }
info()  { printf '  info  %s\n' "$*"; }
head_() { printf '\n== %s\n' "$*"; }
chk()   { local d=$1 n=$2; shift 2
          if "$@" 2>/dev/null | grep -q -- "$n"; then pass "$d"; else fail "$d (wanted /$n/)"; fi; }

head_ "container"
if command -v docker >/dev/null; then
  st=$(docker inspect -f '{{.State.Status}} {{.State.Restarting}}' wg-exit 2>/dev/null)
  case "${st:-}" in running\ false*) pass "wg-exit running ($st)";; *) fail "wg-exit not healthy: ${st:-absent}";; esac
  info "last log lines:"; docker logs --tail 6 wg-exit 2>&1 | sed -e 's/^/          /'
else
  fail "docker is not installed"
fi

head_ "wireguard interface"
chk "wg0 exists" "$IF" ip -o link show "$IF"
chk "wg0 has 100.64.0.2" "inet 100.64.0.2" ip -o addr show dev "$IF"
chk "listening on UDP 443" ":443 " ss -lun
info "peer: $(wg show "$IF" peers 2>/dev/null | tr '\n' ' ')"
hs=$(wg show "$IF" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
if [ -n "${hs:-}" ] && [ "$hs" != "0" ]; then
  age=$(( $(date +%s) - hs ))
  [ "$age" -lt 180 ] && pass "handshake from cloud.ru $age s old" ||
    info "handshake is $age s old - cloud.ru is not connected yet"
else
  info "no handshake yet - cloud.ru side is not up (expected before step 2)"
fi
info "transfer: $(wg show "$IF" transfer 2>/dev/null | tr '\n' ' ')"

head_ "host sysctls (/etc/sysctl.d/99-wg-exit.conf)"
[ "$(sysctl -n net.ipv4.ip_forward)" = 1 ] && pass "ip_forward=1" || fail "ip_forward=$(sysctl -n net.ipv4.ip_forward)"
ct=$(sysctl -n net.netfilter.nf_conntrack_max)
[ "${ct:-0}" -ge 65536 ] && pass "nf_conntrack_max=$ct" || fail "nf_conntrack_max=$ct (need >= 65536)"
hsz=$(cat /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null)
[ "${hsz:-0}" -ge 16384 ] && pass "hashsize=$hsz" || info "hashsize=${hsz:-?} (modprobe.d value applies after reboot)"
chk "persisted in sysctl.d" "net.ipv4.ip_forward" cat /etc/sysctl.d/99-wg-exit.conf
chk "persisted in modprobe.d" "hashsize=16384" cat /etc/modprobe.d/nf-conntrack.conf
# the Hetzner image defaults this to 1, which makes a working tunnel look dead
[ "$(sysctl -n net.ipv4.icmp_echo_ignore_all)" = 0 ] && pass "answers ICMP echo" ||
  fail "icmp_echo_ignore_all=$(sysctl -n net.ipv4.icmp_echo_ignore_all) - ping tests will lie"
info "conntrack usage $(cat /proc/sys/net/netfilter/nf_conntrack_count)"

head_ "forwarding rules"
jump=$(iptables -S FORWARD 2>/dev/null | grep -n -- "-j $CHAIN" | cut -d: -f1 | head -1)
[ -n "${jump:-}" ] && [ "$jump" -le 2 ] && pass "FORWARD jumps to $CHAIN at position $jump" ||
  fail "no early jump to $CHAIN (position ${jump:-none})"
# the transit accept is what overcomes dockerd's "-P FORWARD DROP"
chk "transit from $IF is accepted" "-i $IF -j ACCEPT" iptables -S "$CHAIN"
chk "metadata is blocked" "169.254.169.254/32" iptables -S "$CHAIN"
chk "provider net is blocked" "172.31.0.0/16" iptables -S "$CHAIN"
chk "MASQUERADE for the transit net" "-s $WG_NET ! -o $IF -j MASQUERADE" iptables -t nat -S POSTROUTING
[ "$(iptables -S FORWARD | head -1)" = "-P FORWARD ACCEPT" ] && info "FORWARD policy ACCEPT" ||
  info "FORWARD policy is $(iptables -S FORWARD | head -1) -> the $CHAIN accept rule is load-bearing"

head_ "egress identity"
if command -v curl >/dev/null; then
  info "as seen by ip-api: $(curl -s --max-time 15 'http://ip-api.com/json/?fields=query,countryCode,asn' || echo 'curl failed')"
else
  info "no curl on the exit host"
fi

printf '\n== Summary\n  %d passed, %d failed\n' "$ok" "$bad"
[ "$bad" -eq 0 ] || exit 1
