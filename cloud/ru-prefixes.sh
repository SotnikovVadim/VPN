#!/usr/bin/env bash
# Builds the "goes direct from cloud.ru" prefix set (CC=RU in RIR delegation
# stats) and installs it as the contents of routing table $TABLE.
#
# Delegation file layout, verified against the live files on 2026-12-02 - note it
# does NOT match the published RIPE schema:
#   RIR|CC|type|prefix|address_count|date|status      (count, not prefix length!)
# ARIN's extended file appends an 8th field (a per-record hash); the parser below
# only reads fields 2-5, so that is harmless. ARIN publishes no plain
# "delegated-arin-latest" - that URL 404s, only the extended file exists.
set -uo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=params.conf
. "$DIR/params.conf"

LISTS="$DIR/lists"
MIN_PREFIXES=5000          # sanity floor: a truncated download must never widen the tunnel
MAX_TIME=${MAX_TIME:-1200} # ftp.apnic.net answers at ~70 KB/s from Moscow
EXTRA_TIME=${EXTRA_TIME:-420}
EXTRA_CACHE="$LISTS/extra"

# Checked on every run. RIPE held 11485 CC=RU records on 2026-12-02; the other four
# registries held none at all, so they are only polled weekly - see EXTRA_SOURCES.
PRIMARY_SOURCES=(
  "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest|$MAX_TIME"
)
# Once a week (Sunday, or with --all) instead of daily: these four files are 22 MB
# and currently contribute zero prefixes, but if a block ever transfers into one of
# them with CC=RU, the Sunday run finds it. Its prefixes then live on in
# EXTRA_CACHE, so the six daily runs in between keep routing them direct - a
# weekly-only source must not be allowed to silently drop its own contribution.
EXTRA_SOURCES=(
  "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest|$EXTRA_TIME"
  "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest|$EXTRA_TIME"
  "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest|$EXTRA_TIME"
  "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest|$EXTRA_TIME"
)

ALL_SOURCES=0
[ "${1:-}" = "--all" ] && ALL_SOURCES=1
[ "$(date +%u)" = 7 ] && ALL_SOURCES=1

mkdir -p "$LISTS" "$EXTRA_CACHE"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

FILE=
# fetch <max-time> <url>  ->  leaves the local path in $FILE, or clears it
#
# --speed-time/--speed-limit is what makes this survivable: the mirrors are known
# to open a connection, transfer a few hundred KB, then stall forever. Without a
# stall threshold --max-time is the only backstop, so one dead connection burns the
# whole budget (observed 2026-12-02: RIPE hung at 274 KB for 20 minutes). Abort
# anything under 5 KB/s for 30 s and let --retry open a fresh connection.
fetch() {
  local t=$1 u=$2
  FILE="$TMP/$(basename "$u")"
  if curl -fsS --retry 3 --retry-delay 5 --connect-timeout 15 \
       --speed-limit 5120 --speed-time 30 --max-time "$t" -o "$FILE" "$u"; then
    printf 'fetch ok: %s (%s lines, %s RU records)\n' "$u" "$(wc -l < "$FILE")" \
      "$(awk -F'|' '$2 == "RU" && $3 == "ipv4"' "$FILE" | wc -l)"
    return 0
  fi
  printf 'fetch FAILED: %s\n' "$u" >&2
  FILE=
  return 1
}

# extract <file>  ->  CC=RU ipv4 records as CIDRs on stdout
#
# The address_count in a delegation record is not always aligned to the prefix it
# implies (live sample from 2026-12-02: "ripencc|RU|ipv4|157.22.164.0|2048" would
# be 157.22.164.0/21, which is not a valid prefix and "ip route" rejects it).
# Rather than dropping those networks - they are Russian and would silently detour
# through the exit - the range is expanded into the minimal set of valid CIDRs.
extract() {
  awk -F'|' '
    function ip2n(s,  a) { split(s, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
    function n2ip(b) { return int(b/16777216) "." int(b/65536)%256 "." int(b/256)%256 "." int(b%256) }
    function plen(size,  l) { l = 32; while (size > 1) { size = size / 2; l-- } return l }
    $3 == "ipv4" && $2 == "RU" && $4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $5 + 0 > 0 {
      b = ip2n($4); n = int($5)
      while (n > 0) {
        size = 1
        while (size * 2 <= n && (b % (size * 2)) == 0) size = size * 2
        printf "%s/%d\n", n2ip(b), plen(size)
        b = b + size; n = n - size
      }
    }
  ' "$1"
}

: > "$TMP/ru.raw"

# Non-RU addresses that must still go direct - see direct-hosts.list. Done before the
# registry fetches and applied on its own, because these routes must not depend on
# RIPE being reachable: if it is not, this run exits early and keeps the old list, and
# tying them to that path would silently send the traffic back through the exit.
# Resolved on every run because they are load balancers whose addresses rotate; a
# hardcoded prefix would rot the same way. /32 and not the covering /24 on purpose -
# an over-broad entry could drag a genuinely blocked destination onto the direct
# path, while a missing one only makes the route longer.
DIRECT_HOSTS="$DIR/direct-hosts.list"
: > "$TMP/hosts"
if [ -s "$DIRECT_HOSTS" ]; then
  while read -r h; do
    case "$h" in (''|'#'*) continue ;; esac
    ips=$(getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | sort -u)
    [ -n "$ips" ] || { printf 'direct host %s: no A record, it will take the tunnel\n' "$h" >&2; continue; }
    for a in $ips; do printf '%s/32\n' "$a"; done >> "$TMP/hosts"
    printf 'direct host %s -> %s\n' "$h" "$(printf '%s ' $ips)"
  done < <(grep -hvE '^[[:space:]]*(#|$)' "$DIRECT_HOSTS" | tr -d '\r')
  while read -r p; do
    ip route replace "$p" via "$GW" dev "$DEV" src "$SRC" table "$TABLE" 2>/dev/null ||
      printf 'direct host route %s: FAILED\n' "$p" >&2
  done < "$TMP/hosts"
  cat "$TMP/hosts" >> "$TMP/ru.raw"
fi

primary_ok=0
for entry in "${PRIMARY_SOURCES[@]}"; do
  if fetch "${entry##*|}" "${entry%%|*}"; then
    extract "$FILE" >> "$TMP/ru.raw"
    primary_ok=$((primary_ok + 1))
  fi
done
if [ "$primary_ok" -eq 0 ]; then
  printf 'no primary source reachable - keeping the previous list, tunnel scope unchanged\n' >&2
  exit 1
fi

if [ "$ALL_SOURCES" = 1 ]; then
  printf 'weekly pass: polling the other four registries\n'
  for entry in "${EXTRA_SOURCES[@]}"; do
    u="${entry%%|*}"; cache="$EXTRA_CACHE/$(basename "$u").ru"
    if fetch "${entry##*|}" "$u"; then
      extract "$FILE" > "$TMP/extra.new"
      # written even when empty: a registry that no longer lists a block as RU must
      # be able to take it back out of the direct set
      cat "$TMP/extra.new" > "$cache"
      printf 'cached %s prefixes from %s\n' "$(wc -l < "$cache")" "$(basename "$u")"
    else
      printf 'keeping the cached %s (%s prefixes from the last good pass)\n' \
        "$(basename "$u")" "$(wc -l < "$cache" 2>/dev/null || echo 0)" >&2
    fi
  done
else
  printf 'daily pass: RIPE only (extra registries are polled on Sundays, or with --all)\n'
fi

# the weekly extras persist across the six daily runs that do not fetch them
for cache in "$EXTRA_CACHE"/*.ru; do
  [ -f "$cache" ] && cat "$cache" >> "$TMP/ru.raw"
done

grep -hvE '^[[:space:]]*(#|$)' "$DIR/ru-extra.list" 2>/dev/null > "$TMP/extra" || : > "$TMP/extra"
grep -hvE '^[[:space:]]*(#|$)' "$DIR/always-wg.list" 2>/dev/null | sed -e 's/[[:space:]]*$//' \
  > "$TMP/always" || : > "$TMP/always"

sort -u "$TMP/ru.raw" "$TMP/extra" > "$TMP/all"

# an always-wg entry must win over RU prefixes it contains, otherwise longest
# prefix match would still send those /24s direct
awk -v AW="$TMP/always" '
  function ip2n(s,  a) { split(s, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
  BEGIN {
    na = 0
    while ((getline line < AW) > 0) {
      if (line ~ /^[[:space:]]*(#|$)/) continue
      split(line, p, "/"); ab[na] = ip2n(p[1]); al[na] = (p[2] == "" ? 32 : p[2] + 0); na++
    }
    close(AW)
  }
  {
    split($1, c, "/"); x = ip2n(c[1]); m = (c[2] == "" ? 32 : c[2] + 0)
    for (j = 0; j < na; j++) {
      if (m >= al[j]) { d = 2 ^ (32 - al[j]); if (int(ab[j] / d) == int(x / d)) next }
    }
    print $1
  }
' "$TMP/all" > "$LISTS/ru-prefixes.new"

cnt=$(wc -l < "$LISTS/ru-prefixes.new")
if [ "$cnt" -lt "$MIN_PREFIXES" ]; then
  printf 'only %s prefixes parsed, expected >= %s - refusing to replace the list\n' \
    "$cnt" "$MIN_PREFIXES" >&2
  exit 1
fi

# drop routes that disappeared from the list (a stale direct route is a leak)
if [ -f "$LISTS/ru.applied" ]; then
  comm -23 <(sort -u "$LISTS/ru.applied") <(sort -u "$LISTS/ru-prefixes.new") > "$TMP/stale"
  nstale=$(wc -l < "$TMP/stale")
  while read -r r; do
    [ -n "$r" ] && ip route del "$r" table "$TABLE" 2>/dev/null
  done < "$TMP/stale"
  printf 'removed %s stale direct routes\n' "$nstale"
fi

mv "$LISTS/ru-prefixes.new" "$LISTS/ru-prefixes.list"
sort -u "$LISTS/ru-prefixes.list" > "$LISTS/ru.applied"
printf 'installed %s prefixes into table %s\n' "$cnt" "$TABLE"

"$DIR/apply.sh" routes
