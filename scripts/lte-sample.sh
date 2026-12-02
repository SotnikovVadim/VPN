#!/usr/bin/env bash
# Attribute a mobile client's traffic to the tunnel or to the direct path, while it is
# actually loading something.
#
# Read-only: only reads sysfs counters, wg/xfrm state and the journal. Installs nothing,
# changes nothing.
#
# Why counters and not flows: cloud.ru has `# CONFIG_NF_CONNTRACK_PROCFS is not set` and
# no `conntrack` binary, so per-flow evidence (/proc/net/nf_conntrack, conntrack -L) is
# simply not available there. Confirmed 2026-12-02 while testing a phone over LTE.
#
# The arithmetic is approximate by construction and labelled as such: every tunneled
# byte also crosses enp3s0 (ESP-in-UDP to Hetzner, then WireGuard UDP to Hetzner), so
# enp3s0 carries direct traffic *plus* the encapsulated tunnel. Subtracting the tunnel
# term gives the direct volume, but the encapsulation overhead (~55 B per packet) is
# inside enp3s0 and not in the wg0/xfrm counters, so the direct figure is biased high
# by roughly that much. The intent is to tell "mostly tunnel" from "mostly direct" for
# one site at a time, not to account for every byte.
#
#   ssh cloud.ru 'sudo -n bash -s' < scripts/lte-sample.sh
#   SECONDS=20 POOL=192.168.43.0/24 ... to change the observation window
set -uo pipefail

SEC=${SEC:-15}
WG_IF=${WG_IF:-wg0}
WAN=${WAN:-enp3s0}
LABEL=${LABEL:-sample}

rb() { cat "/sys/class/net/$1/statistics/$2"; }
snap() { printf '%s %s %s %s' "$(rb "$WAN" tx_bytes)" "$(rb "$WAN" rx_bytes)" \
                               "$(rb "$WG_IF" tx_bytes)" "$(rb "$WG_IF" rx_bytes)"; }

echo "== $LABEL: measuring ${SEC}s, one site at a time on the phone"
w0=$(wg show "$WG_IF" transfer | awk 'NR==1{print $2" "$3}')
x0=$(ip -s xfrm state 2>/dev/null | awk '/\(bytes\)/{gsub(/[^0-9,]/,"",$1); gsub(",","",$1); print $1}' |
     paste -sd+ | bc)
before=$(snap)
sleep "$SEC"
after=$(snap)
x1=$(ip -s xfrm state 2>/dev/null | awk '/\(bytes\)/{gsub(/[^0-9,]/,"",$1); gsub(",","",$1); print $1}' |
     paste -sd+ | bc)
w1=$(wg show "$WG_IF" transfer | awk 'NR==1{print $2" "$3}')

read -r e1tx e1rx g1tx g1rx <<<"$after"
read -r e0tx e0rx g0tx g0rx <<<"$before"
dt_eg=$((e1tx - e0tx)); dt_er=$((e1rx - e0rx))
dt_gtx=$((g1tx - g0tx)); dt_grx=$((g1rx - g0rx))
dt_x=$(( ${x1:-0} - ${x0:-0} ))
direct_tx=$((dt_eg - dt_gtx)); [ "$direct_tx" -lt 0 ] && direct_tx=0
direct_rx=$((dt_er - dt_grx)); [ "$direct_rx" -lt 0 ] && direct_rx=0

printf '  ipsec SA delta (inner, both dirs)  %s B\n' "$dt_x"
printf '  wg0      delta (inner, tun->exit)  tx=%s B  rx=%s B\n' "$dt_gtx" "$dt_grx"
printf '  %-7s delta (all WAN)              tx=%s B  rx=%s B\n' "$WAN" "$dt_eg" "$dt_er"
printf '  => via tunnel  tx=%s B  rx=%s B\n' "$dt_gtx" "$dt_grx"
printf '  => direct      tx<=%s B  rx<=%s B   (upper bound, encap overhead included)\n' \
  "$direct_tx" "$direct_rx"
printf '  wg0 peer: %s -> %s sent/recv since boot\n' "$w0" "$w1"
hs=$(wg show "$WG_IF" latest-handshakes 2>/dev/null | awk 'NR==1{print $2}')
[ -n "${hs:-}" ] && printf '  wg handshake age: %ss\n' "$(( $(date +%s) - hs ))"

# The phone's own SA: whether it is still there at all decides whether the numbers mean
# anything, so report it rather than let a silent disconnect look like a routing result.
if [ "${IDS:-1}" = 1 ]; then
  live=$(ip xfrm state 2>/dev/null | grep -c "src $WAN")
  n=$(journalctl -u ipsec --since "-${SEC}s" --no-pager 2>/dev/null |
      grep -cE 'deleting (IKE SA|connection instance)|IPsec SA established')
  printf '  ipsec events in the window: %s%s\n' "$n" \
    "$( [ "$n" != 0 ] && echo '  <- check the journal, the SA may have changed underneath' )"
  printf '  xfrm states total: %s\n' "$live"
fi
