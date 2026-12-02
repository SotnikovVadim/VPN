#!/usr/bin/env bash
# Watch a roaming client from the server side: which outer address the IKE/Child SAs are
# pinned to, and for how long there are none at all. Read-only.
#
# The gap between "SA gone" and "SA back" is what a user feels as downtime, and it is not
# derivable from the journal alone - pluto logs the delete and the new IKE_AUTH, but the
# client's own reconnect timer sits in between, and that interval is the actual outage.
# Hence 2s sampling of xfrm.
#
# Measured with this on 2026-12-02 (phone, LTE -> Wi-Fi, VPN untouched): delete of the old
# IKE SA and a complete IKE_SA_INIT + IKE_AUTH + Child SA from the new address in the same
# second, same lease reissued, no stale second SA.
#
#   ssh cloud.ru 'sudo -n bash -s' < scripts/roam-watch.sh
#   LEFT=<host ip> N=<iterations> ...
set -uo pipefail
LEFT=${LEFT:-192.144.14.239}   # this host's own IP, as it appears in the xfrm states
N=${N:-450}                    # 450 * 2s = 15 min
IF=${IF:-wg0}
prev=""
printf '%-9s %-4s %-28s %9s %9s %s\n' time sas peer:natt_port wg0_rx wg0_tx note
for i in $(seq 1 "$N"); do
  # `ip xfrm state` prints, per direction:
  #   src <local> dst <peer> proto esp ...
  #           ... encap type espinudp sport 4500 dport 19290 addr 0.0.0.0
  # so the peer is field 4 of the src line ($5 would be the word "proto"), and the client's
  # NAT-T port is the field after "dport" - comparing it across samples separates a real
  # network change (new IP) from a CGNAT re-spin (same IP, new port); both kill the SA here.
  peers=$(ip xfrm state 2>/dev/null | awk -v left="$LEFT" '
    $1 == "src" && $2 == left { peer = $4 }
    $1 == "encap" && $3 == "espinudp" {
      for (f = 1; f < NF; f++) if ($f == "dport") { dp = $(f+1); break }
      if (peer != "") { print peer ":" dp; peer = "" }
    }' | sort -u | paste -sd, -)
  nas=$(ip xfrm state 2>/dev/null | grep -c '^src')
  wrx=$(cat "/sys/class/net/$IF/statistics/rx_bytes")
  wtx=$(cat "/sys/class/net/$IF/statistics/tx_bytes")
  note=""
  if [ "$peers" != "$prev" ]; then note="CHANGED (was: ${prev:-none})"; prev="$peers"; fi
  printf '%-9s %-4s %-28s %9s %9s %s\n' "$(date +%H:%M:%S)" "$nas" "${peers:-NONE}" "$wrx" "$wtx" "$note"
  sleep 2
done
