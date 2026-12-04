#!/usr/bin/env bash
# Does the live node still use the same lists that are in git?
#
# WHY THIS EXISTS (docs/notes/backlog.md, item 3). The three lists are inputs that only
# humans edit - ru-prefixes.sh reads ru-extra.list and always-wg.list and resolves
# direct-hosts.list into the generated lists/ru-prefixes.list, it never writes back into
# any of them - yet they were also edited on the machine during incidents. So the repo copy
# can be quietly older than the running system, and `git diff` then describes something that
# is not in production. This is the check that makes that visible before it bites, and it is
# the only reason to run it: the answer either is "the repo is the truth" or is a list to
# merge. Since all three are pure inputs, the direction of a merge is always repo -> node.
#
# Read-only on both sides - it never writes to the host, because pushing a list would change
# routing on a machine with clients on it. Copy by hand, or run apply.sh routes on the node:
#
#   bash scripts/sync-lists.sh                    # compare (default host cloud.ru)
#   HOST=cloud.ru bash scripts/sync-lists.sh
#
# Exit code: 0 identical, 1 any difference, 2 cannot reach the host or a file is missing.
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
HOST=${HOST:-cloud.ru}
DIR=/opt/vpn-chain
FILES=(always-wg.list ru-extra.list direct-hosts.list)

case "${1:---check}" in
  --check) : ;;
  *) printf 'usage: %s [--check]\n' "$0" >&2; exit 2 ;;
esac

ssh -o ConnectTimeout=10 "$HOST" true || { echo "cannot reach $HOST" >&2; exit 2; }

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
# One round trip for all three files. The marker lines are split back out locally, so a
# filename never has to survive a second layer of quoting. The marker also carries the
# modification time as an epoch number: a second ssh for `stat` has to push "'$//'" through
# a command substitution and a remote shell at once, and that is what printed
# "unexpected EOF while looking for matching `''" here. Digits survive any number of layers,
# so the timestamp is formatted locally instead.
ssh "$HOST" "for f in ${FILES[*]}; do printf '@@@ %s %s\n' \"\$f\" \"\$(stat -c %Y $DIR/\"\$f\" 2>/dev/null)\"; cat $DIR/\"\$f\" 2>/dev/null; done" \
  > "$TMP/raw" || { echo "reading $DIR failed" >&2; exit 2; }
awk -v tmp="$TMP" '/^@@@ /{out=tmp"/"$2; print $3 > (out ".mtime"); next} {print > out}' "$TMP/raw"

rc=0
data_drift=0
mtimes=""
printf '%-22s %-8s %-8s %s\n' file repo host verdict
for f in "${FILES[@]}"; do
  local_f="$HERE/cloud/$f"
  [ -r "$local_f" ] || { printf '%-22s %-8s %-8s %s\n' "$f" "-" "-" "not in git"; rc=1; continue; }
  [ -r "$TMP/$f" ] || { printf '%-22s %-8s %-8s %s\n' "$f" "-" "-" "not on $HOST"; rc=1; continue; }
  a=$(md5sum < "$local_f" | cut -c1-32)
  b=$(md5sum < "$TMP/$f" | cut -c1-32)
  # comments carry the reasoning and drift more easily than the data, so the verdict on a
  # differing pair says whether the actual prefixes differ or only the prose around them
  ga=$(grep -hvE '^[[:space:]]*(#|$)' "$local_f" | tr -d '\r' | sort -u)
  gb=$(grep -hvE '^[[:space:]]*(#|$)' "$TMP/$f"  | tr -d '\r' | sort -u)
  if [ "$a" = "$b" ]; then
    verdict="same"
  elif [ "$ga" = "$gb" ]; then
    verdict="comment-only (data identical)"
    rc=1
  else
    verdict="ENTRIES DIFFER"
    rc=1
    data_drift=1
  fi
  printf '%-22s %-8s %-8s %s\n' "$f" "${a:0:8}" "${b:0:8}" "$verdict"
  # UTC, because every other timestamp this project writes is UTC (docs/notes/logging.md);
  # the host's own clock is MSK and printing "%F %T" from it reads like a repo timestamp.
  e=$(head -1 "$TMP/$f.mtime" 2>/dev/null)
  if [ -n "$e" ]; then mtimes+="$f=$(date -ud "@$e" +%FT%TZ) "; else mtimes+="$f=? "; fi
  if [ "$verdict" = "ENTRIES DIFFER" ]; then
    diff <(printf '%s\n' "$ga") <(printf '%s\n' "$gb") |
      sed -e 's/^</  repo only:/' -e 's/^>/  host only:/' -e '/^[^-]/d' | head -20
  fi
done

echo
# Line counts are of non-empty lines. awk is used rather than "grep -c . file || echo 0":
# on an existing but empty file grep prints 0 and still exits 1, and the fallback then
# appends a second value to the variable (the same trap as in apply.sh and verify.sh).
counts=""
for f in "${FILES[@]}"; do
  counts+="$f=$(awk 'NF' "$HERE/cloud/$f" 2>/dev/null | wc -l) "
done
echo "repo entries: $counts"
echo "host mtimes: $mtimes"
if [ "$data_drift" = 1 ]; then
  echo "verdict: the node routes differently than git says - merge before trusting a diff"
elif [ "$rc" = 1 ]; then
  echo "verdict: same routes on both sides, only comments differ (cosmetic)"
else
  echo "verdict: git describes the live lists"
fi
exit "$rc"
