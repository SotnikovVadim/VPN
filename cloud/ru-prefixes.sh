#!/usr/bin/env bash
# Builds the "goes direct from cloud.ru" prefix set (CC=RU in RIR delegation
# stats) and installs it as the contents of routing table $TABLE.
#
# Delegation file layout, verified against the live files on 2026-12-02 - note it
# does NOT match the published RIPE schema:
#   RIR|CC|type|prefix|address_count|date|status      (count, not prefix length!)
# ARIN's extended file appends an 8th field (a per-record hash); the parser below
# only reads fields 2-5, so that is harmless.
set -uo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=params.conf
. "$DIR/params.conf"

LISTS="$DIR/lists"
MIN_PREFIXES=5000          # sanity floor: a truncated download must never widen the tunnel
MAX_TIME=${MAX_TIME:-1200} # ftp.apnic.net answers at ~70 KB/s from Moscow
# All five RIRs, not just the two that hold Russian space today. Checked on
# 2026-12-02: delegated-arin-extended-latest (205739 lines), delegated-lacnic-latest
# (48590) and delegated-afrinic-latest (10038) contain zero "|RU|" records, so they
# add no prefixes - but ARIN/LACNIC do receive transfers, and a block moving its CC
# to RU would otherwise stay in the tunnel forever without anyone noticing.
# ARIN publishes no plain "delegated-arin-latest" (404); only the extended file.
SOURCES=(
  "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest"
  "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
  "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"
  "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest"
  "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest"
)

mkdir -p "$LISTS"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

got=0
for u in "${SOURCES[@]}"; do
  f="$TMP/$(basename "$u")"
  if curl -fsS --retry 2 --max-time "$MAX_TIME" -o "$f" "$u"; then
    got=$((got + 1))
    # the RU record count per source is the early warning that a file changed shape
    # or that an RIR stopped publishing - "fetch ok" alone would hide both
    printf 'fetch ok: %s (%s lines, %s RU ipv4 records)\n' "$u" "$(wc -l < "$f")" \
      "$(awk -F'|' '$2 == "RU" && $3 == "ipv4"' "$f" | wc -l)"
  else
    printf 'fetch FAILED: %s\n' "$u" >&2
  fi
done
if [ "$got" -eq 0 ]; then
  printf 'no source reachable - keeping the previous list, tunnel scope unchanged\n' >&2
  exit 1
fi

# CC=RU records -> CIDR notation.
#
# The address_count in a delegation record is not always aligned to the prefix it
# implies (live sample from 2026-12-02: "ripencc|RU|ipv4|157.22.164.0|2048" would
# be 157.22.164.0/21, which is not a valid prefix and "ip route" rejects it).
# Rather than dropping those networks - they are Russian and would silently detour
# through the exit - the range is expanded into the minimal set of valid CIDRs.
: > "$TMP/ru.raw"
for f in "$TMP"/delegated-*; do
  [ -f "$f" ] || continue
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
  ' "$f" >> "$TMP/ru.raw"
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
