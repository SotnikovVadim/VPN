#!/usr/bin/env bash
# Read-only sweep: which well-known Russian services currently take the tunnel?
#
# A site whose IP is registered outside RU is classified as foreign and detoured
# through the exit node. That works for ordinary web traffic but breaks anything
# that geo-checks the client (banks, payment portals) and adds ~25 ms. Anything
# this script reports as TUNNEL belongs in cloud/ru-extra.list.
#
#   ssh cloud.ru 'sudo -n bash -s' < scripts/ru-sweep.sh
set -uo pipefail

PARMS=/opt/vpn-chain/params.conf
[ -r "$PARMS" ] || { echo "missing $PARMS"; exit 1; }
# shellcheck disable=SC1090
. "$PARMS"

# vhosting with a foreign registration is the common failure mode, so this list is
# deliberately weighted towards .ru services on CDN/cloud IPs.
SITES=${SITES:-"
sberbank.ru tbank.ru alfa-bank.ru gazprombank.ru vtb.ru psbank.ru
ozon.ru wildberries.ru avito.ru cian.ru headhunter.ru li.ru
mts.ru beeline.ru megafon.ru russianpost.ru dns-shop.ru citilink.ru mvideo.ru
yandex.ru vk.com ok.ru kinopoisk.ru tass.ru ria.ru lenta.ru rbc.ru
drom.ru auto.ru profi.ru domain.ru timeweb.com selectel.ru
"}

PROBE=${PROBE:-192.168.43.10}          # an address inside the IKEv2 pool
tunnel=0; direct=0

for s in $SITES; do
  addrs=$(dig +short A "$s" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u | head -3)
  [ -n "$addrs" ] || { printf '  ?       %s (no A record)\n' "$s"; continue; }
  for a in $addrs; do
    r=$(ip route get "$a" from "$PROBE" iif "$DEV" 2>&1)
    if printf '%s' "$r" | grep -q "dev $WG_IF"; then
      tunnel=$((tunnel+1))
      printf '  TUNNEL  %-16s %s  %s\n' "$s" "$a" \
        "$(curl -s --max-time 8 "http://ip-api.com/json/${a}?fields=countryCode,isp" 2>/dev/null)"
    else
      direct=$((direct+1))
      printf '  direct  %-16s %s\n' "$s" "$a"
    fi
  done
done

printf '\n  %s addresses direct, %s through the exit\n' "$direct" "$tunnel"
[ "$tunnel" -eq 0 ] || printf '  add the TUNNEL ones to /opt/vpn-chain/ru-extra.list, then run ru-prefixes.sh\n'
