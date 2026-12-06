#!/usr/bin/env bash
# Read-only availability log for the chain node. Touches no route, no iptables rule,
# no ipsec object; the only thing it writes is /var/lib/vpn-chain.
#
# WHY IT EXISTS. apply.sh already logs its own transitions and pluto logs every
# authentication, but journald on this host rotates by size, not by meaning, and 44%
# of the ipsec journal is a watchdog line. Anything that has to be averaged over time
# (minutes dead, sessions per certificate) was therefore only reconstructible by hand,
# and the hand reconstruction of 2026-12-02 was wrong by ~50x because the window was
# wrong. This turns that number into one command.
#
# RESOLUTION. The poll samples state, so a change shorter than its 60s interval cannot
# be seen by it - proved on 2026-12-02, where a drill withdrew the route for 5s and
# events.log recorded nothing. Outage *durations* therefore come from the journal as
# well: apply.sh logs every route transition it makes with a 1-second timestamp, and
# summary() pairs those with the polled ones. The poll still earns its keep for changes
# nobody logged - a manual "apply.sh down", a reboot, a route lost by something else.
#
#   /opt/vpn-chain/events.sh sample               # one poll, run by the timer
#   /opt/vpn-chain/events.sh status               # snapshot + last events
#   /opt/vpn-chain/events.sh summary [YYYY-MM-DD] # aggregate one day (default: yesterday)
#
# All timestamps in events.log are UTC (journalctl --utc + date -u): the host itself
# logs in MSK, and mixing the two in one file is how the wrong-window error happened.
set -uo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=params.conf
. "$DIR/params.conf"

STATE_DIR=/var/lib/vpn-chain
LOG=$STATE_DIR/events.log
SNAP=$STATE_DIR/snapshot
CUR_IPSEC=$STATE_DIR/cursor.ipsec
CUR_CHAIN=$STATE_DIR/cursor.chain
CNMAP=$STATE_DIR/clients.map
LOG_MAX=5242880      # 5 MB of transitions only; rotated, never truncated in place
BLIND_AFTER=300      # s; a longer hole than this in the polling becomes a "blind" event

IPSEC_UNIT="-u ipsec"
CHAIN_UNITS="-u vpn-chain.service -u vpn-chain-health.service"
MAP_MAX=500          # peer:sa -> CN pairs kept so a teardown can name its certificate

mkdir -p "$STATE_DIR"
touch "$LOG" "$SNAP"

utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
emit() { printf '%s\n' "$1" >> "$LOG"; }

# ------------------------------------------------------------------ snapshot ----
# These fields are the state machine: only a *change* writes a line, which is what
# keeps events.log small enough to read and to commit.
read_snapshot() {
  local r hs
  r=$(ip -o route show table "$TABLE" 2>/dev/null)
  snap_route=$(printf '%s\n' "$r" | grep -c '^default ')
  [ "${snap_route:-0}" -gt 0 ] && snap_route=present || snap_route=absent
  snap_prefixes=$(printf '%s\n' "$r" | grep -c .)
  snap_fails=$(cat "$EGRESS_STATE" 2>/dev/null || echo NA)
  # Backlog item 10. The line this replaces grepped pool addresses out of `ip xfrm state`,
  # and that output carries only the peer's OUTER address (measured: `src 192.144.14.239
  # dst 91.78.45.0` with a live phone in the tunnel), so it returned 0 whatever the number
  # of clients was - and that 0 was read as "nobody is connected" while a window for an
  # IPsec restart was chosen (docs/notes/logging.md). briefstatus counts authenticated
  # Child SAs, which is the thing meant, and does not count half-open states from scanners.
  #
  # A failed probe must never be recorded as a state. Measured on this host (root vs the
  # login user, same commands): as root all of them exit 0; as uid 1000 `ipsec briefstatus`
  # and `ipsec status` exit 33 with "no right to communicate with pluto", and `wg show` exits
  # 1 with "Unable to access interface". Read as values those would be conn_missing and
  # no_handshake - an outage report that is indistinguishable from the real thing, caused by
  # nothing but the wrong User= in a unit file. probe_failed says who ran it instead.
  sa=$(ipsec briefstatus 2>/dev/null); sa_rc=$?
  [ "$sa_rc" = 0 ] || sa=
  snap_clients=$(printf '%s\n' "$sa" | sed -n 's/.*IPsec SAs: total(\([0-9]*\)).*/\1/p')
  [ -n "${snap_clients:-}" ] || snap_clients=NA

  # Backlog item 9: the row watched the route, xfrm and wg0, and none of those react to
  # pluto dying. A day with `ikev2-cp` not loaded (the mobike experiment: unit "active",
  # every other field green, one line in the journal) read as "no client bothered". Three
  # states, because "unit down" and "unit up with no conn" are different failures with
  # different fixes. Cost is ~10 ms each; `ipsec status` is 212 lines here and is read
  # whole, never through head - that is how the journal filled with false Broken pipe.
  if ! systemctl is-active --quiet ipsec.service; then
    snap_ipsec=unit_inactive
  else
    st=$(ipsec status 2>/dev/null)
    if [ $? != 0 ]; then
      snap_ipsec=probe_failed
    elif [ "$(printf '%s\n' "$st" | grep -c '^"ikev2-cp"')" -gt 0 ]; then
      snap_ipsec=conn_loaded
    else
      snap_ipsec=conn_missing
    fi
  fi
  wl=$(wg show "$WG_IF" latest-handshakes 2>/dev/null)
  if [ $? != 0 ]; then
    snap_wg=probe_failed
  else
    hs=$(printf '%s\n' "$wl" | awk '{print $2}' | head -1)
    case "${hs:-0}" in
      ''|0) snap_wg=no_handshake ;;
      *) if [ $(( $(date +%s) - hs )) -lt "$HANDSHAKE_MAX_AGE" ]; then
           snap_wg=fresh
         else
           snap_wg=stale
         fi ;;
    esac
  fi
}

json_state() {
  # clients is quoted because it can be NA when pluto does not answer, and a bare NA would
  # make the line invalid JSON - which the collector would then silently skip.
  printf '"route":"%s","prefixes":%s,"egress_fails":"%s","clients":"%s","wg":"%s","ipsec":"%s"' \
    "$snap_route" "$snap_prefixes" "$snap_fails" "$snap_clients" "$snap_wg" "$snap_ipsec"
}

field() { printf '%s' "$2" | sed -n "s/.*\"$1\":\([a-zA-Z0-9_\".]*\).*/\1/p" | tr -d '"'; }

sample_state() {
  local prev now_json f old new t
  prev=$(cat "$SNAP" 2>/dev/null)
  read_snapshot
  now_json=$(json_state)
  if [ "$prev" = "$now_json" ]; then
    t=$(date +%s)
  else
    if [ -z "$prev" ]; then
      emit "{\"ts\":\"$(utc)\",\"ev\":\"baseline\",$now_json}"
    else
      for f in route prefixes egress_fails clients wg ipsec; do
        old=$(field "$f" "$prev"); new=$(field "$f" "$now_json")
        if [ -n "$old" ] && [ "$old" != "$new" ]; then
          emit "{\"ts\":\"$(utc)\",\"ev\":\"$f\",\"from\":\"$old\",\"to\":\"$new\",$now_json}"
        fi
      done
    fi
    printf '%s\n' "$now_json" > "$SNAP"
    t=$(date +%s)
  fi
  # A log that cannot say "I was not looking" is worse than no log: it turns downtime
  # into a clean stretch of nothing. So any hole in the polling is itself an event.
  local last gap
  last=$(cat "$STATE_DIR/last_poll" 2>/dev/null)
  if [ -n "$last" ]; then
    gap=$((t - last))
    [ "$gap" -gt "$BLIND_AFTER" ] && emit "{\"ts\":\"$(utc)\",\"ev\":\"blind\",\"seconds\":$gap,$now_json}"
  fi
  printf '%s\n' "$t" > "$STATE_DIR/last_poll"
  [ "$(stat -c %s "$LOG" 2>/dev/null || echo 0)" -gt "$LOG_MAX" ] && mv "$LOG" "$LOG.1"
  return 0
}

# ------------------------------------------------------------------- journal ----
# -o short-iso because "-o iso" is not a format (the first draft of this observer died
# on that), --utc because the journal prints local time by default.
# Sets J_LINES to a file of new lines and advances the stored cursor.
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
read_journal() {
  local units=$1 cfile=$2 tag=$3 raw cur
  J_LINES="$WORK/lines.$tag"
  raw="$WORK/raw.$tag"
  if [ -s "$cfile" ]; then
    # shellcheck disable=SC2086
    journalctl $units --after-cursor "$(cat "$cfile")" --no-pager -o short-iso --utc \
      --show-cursor > "$raw" 2>/dev/null
  else
    # first run: start at the end of the archive, never replay 14 months of it
    # shellcheck disable=SC2086
    journalctl $units --no-pager -o short-iso --utc -n0 --show-cursor > "$raw" 2>/dev/null
  fi
  awk '!/^-- cursor: /' "$raw" > "$J_LINES"
  cur=$(awk '/^-- cursor: /{sub(/^-- cursor: /, ""); print; exit}' "$raw")
  if [ -n "$cur" ]; then
    printf '%s\n' "$cur" > "$cfile"
  else
    # A cursor that journalctl refuses (rotated past it, unit renamed, or a bad argument
    # like the "-u -u ipsec" that silenced this observer once) must not become a permanent
    # silent zero: re-anchor at the end of the archive and leave a mark in the log, so the
    # hole reads as a hole instead of as a clean stretch of nothing.
    cur=$(journalctl $units --no-pager -o short-iso --utc -n0 --show-cursor 2>/dev/null |
      awk '/^-- cursor: /{sub(/^-- cursor: /, ""); print; exit}')
    [ -n "$cur" ] && printf '%s\n' "$cur" > "$cfile"
    emit "{\"ts\":\"$(utc)\",\"ev\":\"reanchor\",\"units\":\"$units\"}"
  fi
}

# pluto's session vocabulary, taken from 27160 real lines of this host's journal on
# 2026-12-02 (a guessed pattern here produces a silent zero, see docs/notes/pitfalls.md):
#   up    "ikev2-cp"[392] 91.78.43.163 #1057: responder established IKE SA; authenticated
#         peer certificate 'CN=VadimPhone, O=IKEv2 VPN' and 3072-bit ...
#   up    the same line, but the peer named by NSS nickname:
#         ... authenticated peer certificate '@Elizaveta' and 3072-bit PKCS#1 1.5 RSA with
#         SHA1 signature issued by 'CN=IKEv2 VPN CA, O=IKEv2 VPN'   (seen 2026-12-06 13:17Z)
#   down  #1044: deleting IKE SA (established IKE SA)   / (ESTABLISHED_IKE_SA)
#         / deleting lingering IKE SA (...)
# Teardown lines carry no certificate name, so #<sa id> seen on the way up is remembered
# in clients.map and looked up on the way down. Scanner churn ("sent IKE_SA_INIT
# response", "larval unsecured IKE SA responder") is excluded: those had no client.
sample_clients() {
  read_journal "$IPSEC_UNIT" "$CUR_IPSEC" ipsec
  [ -s "$J_LINES" ] || return 0
  local out="$WORK/clients"
  TZ=UTC0 awk -v map="$CNMAP" '
    BEGIN { while ((getline l < map) > 0) { split(l, p, " "); cn[p[1]] = p[2] } }
    {
      # --utc prints an explicit "+00:00", so the zone must be removed before adding Z,
      # otherwise the file carries "2026-12-02T17:03:54+00:00Z" and parses nowhere
      ts = $1; sub(/[+-][0-9][0-9]:[0-9][0-9]$/, "", ts)
      id = ""; peer = ""
      if ($4 ~ /^"/) { peer = $5; if ($6 ~ /^#[0-9]+:$/) id = substr($6, 2, length($6) - 2) }
      # pluto numbers IKE SAs from 1 on every start, so the id alone is not unique
      # across a restart - the peer address makes it so.
      key = peer ":" id
      if (index($0, "authenticated peer certificate")) {
        # Take the name out of the quoted certificate string, not out of the first CN= on
        # the line: pluto writes the peer as CN=VadimPhone, O=IKEv2 VPN when it knows the
        # subject, but sometimes as the NSS nickname @Elizaveta - and then the first CN= on
        # the line is the issuing CA (CN=IKEv2 VPN CA), which filed that session under a
        # phantom client "IKEv2" and poisoned the certs column.
        # No apostrophes anywhere in this program, including comments: it is passed to awk
        # inside single quotes, and one apostrophe silently truncates the program.
        pc = index($0, "peer certificate ")
        if (pc > 0) {
          rest = substr($0, pc + 18)
          e = index(rest, sprintf("%c", 39))
          cert = (e > 1 ? substr(rest, 1, e - 1) : rest)
          if (substr(cert, 1, 3) == "CN=") name = substr(cert, 4)
          else if (substr(cert, 1, 1) == "@") name = substr(cert, 2)
          else name = cert
          sub(/,.*/, "", name); sub(/^[ \t]+|[ \t]+$/, "", name)
          if (name == "") name = "?"
          if (id != "") { cn[key] = name; print key, name >> map }
          printf "{\"ts\":\"%sZ\",\"ev\":\"client_up\",\"cn\":\"%s\",\"peer\":\"%s\",\"sa\":\"%s\"}\n", ts, name, peer, id
        }
      } else if (match($0, /deleting (lingering )?IKE SA \((established IKE SA|ESTABLISHED_IKE_SA)\)/)) {
        printf "{\"ts\":\"%sZ\",\"ev\":\"client_down\",\"cn\":\"%s\",\"peer\":\"%s\",\"sa\":\"%s\"}\n", ts, (key in cn ? cn[key] : "?"), peer, id
      }
    }
  ' "$J_LINES" > "$out"
  grep '^{' "$out" >> "$LOG" || :
  # Probe volume is not counted any more. The tally existed to answer "is
  # ikev1-policy=drop worth the edit" (backlog 0.1), that question was answered on
  # 2026-12-06, and the rule since is that the daily summary covers this project's own
  # certificates and nothing else - a stranger's packet is not an event about a client.
  # The evidence is still in the journal when it is needed. Window unit is lowercase:
  # "--since -24H" fails to parse, journalctl prints nothing, and the count reads as a
  # quiet internet (pitfalls.md).
  #   journalctl -u ipsec --since "-24h" --utc | grep -c "larval unsecured IKE SA"
  [ -f "$CNMAP" ] && tail -n "$MAP_MAX" "$CNMAP" > "$CNMAP.t" && mv "$CNMAP.t" "$CNMAP"
  return 0
}

# apply.sh writes the *reason* for every fail-close decision; polling can only see the
# effect, so this is what separates "failed closed" from "route came back on its own",
# and it is the only place the batch-install errors show up as data.
sample_chain() {
  read_journal "$CHAIN_UNITS" "$CUR_CHAIN" chain
  [ -s "$J_LINES" ] || return 0
  grep -E 'vpn-chain: (tunnel route|exit cannot|egress probe|FAILED|removed|batch|no RU prefix|direct routes)' \
    "$J_LINES" |
    while read -r line; do
      ts=$(printf '%s' "$line" | cut -d' ' -f1 | sed -E 's/[+-][0-9][0-9]:[0-9][0-9]$//')
      msg=$(printf '%s' "$line" | sed -E 's/^[^ ]+ [^ ]+ [^ ]+: //; s/^vpn-chain: //')
      key=$(printf '%s' "$msg" | sed -E 's/ ?\(.*//; s/[0-9]+/N/g' |
        tr ' ' '_' | tr -cd 'a-zA-Z0-9_:')
      val=$(printf '%s' "$msg" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
      printf '{"ts":"%sZ","ev":"apply","key":"%s","msg":"%s"}\n' "$ts" "$key" "$val"
    done >> "$LOG"
  return 0
}

# ------------------------------------------------------------------- summary ----
# One JSON line per day. Down time pairs a "route went away" with the next "route came
# back" and clips both ends to the day, so an outage spanning midnight still charges
# each day the minutes it actually owned.
summary() {
  local day=${1:-$(date -ud 'yesterday' +%Y-%m-%d)}
  local nday gap want
  nday=$(date -ud "$day + 1 day" +%Y-%m-%d)
  # ip route prints a host route as "1.2.3.4", the batch writes "1.2.3.4/32" - without
  # normalising both sides the diff reports the direct-hosts entries as missing.
  gap=$(comm -23 <(awk '$1=="route" && $2=="replace" {print $3}' "$DIR/lists/ru-routes.batch" 2>/dev/null |
            sed -E 's|/32$||' | sort -u) \
         <(ip -o route show table "$TABLE" 2>/dev/null | awk '{print $1}' |
            sed -E 's|/32$||' | grep -v '^default$' | sort -u) | wc -l)
  # Backlog item 13.2: down_minutes counts missing DEFAULT routes, so the 22 h of wrong
  # routing on 2026-12-03 - table 100 down to one route, everything else green - cost
  # 0,0 minutes in this row. `routes_missing_from_table` was already computed and already
  # useless: a number with no threshold gets read only when someone opens it by accident.
  # Not "grep -c . file || echo 0": on an existing but empty file that prints 0 twice.
  want=0
  [ -s "$DIR/lists/ru-prefixes.list" ] && want=$(grep -c . "$DIR/lists/ru-prefixes.list")
  TZ=UTC0 awk -v day="$day" -v nday="$nday" -v gap="$gap" \
      -v want="$want" '
    function ep(s,  x) { x = s; gsub(/[-:TZ]/, " ", x); return mktime(x) }
    BEGIN { d0 = ep(day "T00:00:00Z"); d1 = ep(nday "T00:00:00Z"); pmin = -1; pre = -1; pmax = 0 }
    function cl(t) { if (t < d0) return d0; if (t > d1) return d1; return t }
    # "ts":" is 6 characters and index() is 1-based, so the value starts at +6; at +7 the
    # year loses its first digit, mktime returns a year-0 epoch and every line falls
    # outside the day window - which is how this file briefly reported a quiet month.
    function tsof(l) { l = substr(l, index(l, "\"ts\":\"") + 6, 19); return ep(l) }
    # The day gate is what makes a daily line a day and not a running total. Lines
    # before the day are still read, for exactly one reason: an outage that opened
    # yesterday and closed today owns today up to midnight, and dropping its opening
    # line would lose those minutes.
    { t = tsof(l = $0); if (t >= d1) next; inw = (t >= d0) }
    # Down time is paired over BOTH observers. The poll sees the effect at 60s
    # resolution; apply.sh names the cause with a 1s journal timestamp. On 2026-12-02
    # the journal held three fail-close episodes of 100s, 31s and 61s that the polled
    # state never caught, each one ending between two samples. One shared "open" flag
    # means the two sources agreeing on a change cannot count it twice.
    index(l, "\"ev\":\"route\"") || index(l, "\"ev\":\"apply\"") {
      if (index(l, "\"to\":\"absent\"") || index(l, "\"key\":\"tunnel_route_removed\"")) {
        if (!open) { open = 1; from = t; if (inw) n++ }
      } else if (index(l, "\"to\":\"present\"") || index(l, "\"key\":\"tunnel_route_added\"")) {
        if (open) {
          open = 0
          if (cl(t) > cl(from)) down += cl(t) - cl(from)
          if (inw) n++
        }
      }
    }
    inw && index(l, "\"ev\":\"client_up\"") { un++
      if (match(l, /"cn":"[^"]*"/)) seen[substr(l, RSTART + 6, RLENGTH - 7)]++ }
    inw && index(l, "\"ev\":\"client_down\"") { dn++ }
    inw && index(l, "\"ev\":\"apply\"") {
      if (index(l, "fail-close")) fc++
      if (index(l, "route kept")) kp++
      if (index(l, "\"key\":\"batch")) be++
    }
    # Both halves matter here. A change line inside the day is the obvious one; the value
    # carried in from yesterday is what catches a break that opened the day before, which is
    # exactly the shape of 2026-12-03 -> 04 (broken at 03:14Z, restored at 01:23Z, broke
    # again at 03:24Z): without `pre` the second day would look like one event out of 11532.
    index(l, "\"ev\":\"prefixes\"") {
      v = substr(l, index(l, "\"to\":\"") + 6); v = v + 0
      if (inw) {
        px++
        if (pmin < 0 || v < pmin) pmin = v
        if (v > pmax) pmax = v
      } else if (t < d0) pre = v
    }
    # A baseline line is evidence about the direct set too, and for 2026-12-02 - the day the
    # observer was installed - it is the only evidence: nothing changed that day, so with the
    # rule above alone the host answered "no evidence" (-1) while collect-logs.sh, which reads
    # baselines as it always has, answered 11524/healthy. The disagree-check would fire on its
    # first run over a difference nobody meant as a bug. Apostrophes are banned in here too:
    # one closed this single-quoted program once already, see pitfalls.md. Counted for the
    # min and the carried-in value, deliberately never for px: a baseline is not a change.
    index(l, "\"ev\":\"baseline\"") {
      if (index(l, "\"prefixes\":")) {
        v = substr(l, index(l, "\"prefixes\":") + 11); v = v + 0
        if (inw) {
          if (pmin < 0 || v < pmin) pmin = v
          if (v > pmax) pmax = v
        } else if (t < d0) pre = v
      }
    }
    inw && index(l, "\"ev\":\"blind\"") { bl++
      if (match(l, /"seconds":[0-9]+/)) bls += substr(l, RSTART + 10, RLENGTH - 10) + 0 }
    inw && index(l, "\"ev\":\"reanchor\"") { ra++ }
    END {
      if (open) down += d1 - cl(from)
      # lim prefers the list the routes are built from, and falls back to the maximum of
      # that day so a summary still means something on a host without the list.
      lim = (want > 0 ? want : pmax)
      pm = pmin
      if (pre >= 0 && (pm < 0 || pre < pm)) pm = pre
      # -1 = no prefixes evidence inside this row at all (the day predates the observer).
      # Printing it as 0 would be the plausible-zero mistake this file keeps hitting; printing
      # it as lim would claim the day was healthy. collect-logs.sh derives the same pair from
      # the committed JSON and prints -1 in exactly this case too - the two sides have to
      # agree on what "unknown" looks like, or its disagree-check reports noise instead.
      if (pm < 0) { pm = -1; broken = -1 }
      else broken = (lim > 0 && pm * 2 < lim) ? 1 : 0
      s = ""
      for (c in seen) s = s (s == "" ? "" : ",") "\"" c "\":" seen[c]
      # This line IS the daily schema: collect-logs.sh renders its TSV from exactly these
      # keys. ikev1_probes and ikev1_peers were dropped from it on 2026-12-06 - the summary
      # covers the certificates of this project, and the counters for packets from strangers
      # are still present in every daily line written before that date. No apostrophes in
      # here: the program is passed in single quotes and one closes it mid-comment.
      printf "{\"ts\":\"%s\",\"ev\":\"daily\",\"day\":\"%s\",\"down_minutes\":%.1f,\"route_transitions\":%d,\"client_up\":%d,\"client_down\":%d,\"certs\":{%s},\"failclose_decisions\":%d,\"probe_kept\":%d,\"batch_errors\":%d,\"prefix_changes\":%d,\"routes_missing_from_table\":%d,\"prefixes_min\":%d,\"direct_broken\":%d,\"blind_events\":%d,\"blind_seconds\":%d,\"reanchor\":%d}\n", \
        day "T00:00:00Z", day, down / 60, n + 0, un + 0, dn + 0, s, fc + 0, kp + 0, be + 0, px + 0, gap + 0, pm + 0, broken + 0, bl + 0, bls + 0, ra + 0
    }
  ' "$LOG"
}

# ------------------------------------------------------------------------ cli ----
case "${1:-sample}" in
  sample)
    sample_state
    sample_clients
    sample_chain
    # Roll over each day that passed while the host was down, not just the one before
    # today - a second timer for a fixed 09:00 summary would simply not have run.
    last=$(cat "$STATE_DIR/last_summary" 2>/dev/null)
    today=$(date -u +%Y-%m-%d)
    if [ -z "$last" ]; then
      last=$(date -ud "$today -1 day" +%Y-%m-%d)
    fi
    d=$last
    i=0
    while [ "$d" != "$today" ] && [ "$i" -lt 8 ]; do
      # a day is summarised once; re-running the loop after a manual backfill must not
      # stack a second line on top of the first
      if ! grep -q "\"ev\":\"daily\",\"day\":\"$d\"" "$LOG" 2>/dev/null; then
        line=$(summary "$d")
        [ -n "$line" ] && emit "$line"
      fi
      i=$((i + 1))
      d=$(date -ud "$d + 1 day" +%Y-%m-%d)
    done
    # The retired per-day scanner files (scan.*, peers.*) stopped being written on
    # 2026-12-06 and were removed from the host by hand; nothing here touches them, so a
    # leftover copy would simply be an old file, not a counter.
    printf '%s\n' "$today" > "$STATE_DIR/last_summary"
    ;;
  status)
    read_snapshot
    printf 'snapshot: %s\n' "$(json_state)"
    printf 'events: %s lines, last 10:\n' "$(wc -l < "$LOG")"
    tail -10 "$LOG"
    ;;
  summary) summary "${2:-}" ;;
  *) printf 'usage: events.sh [sample|status|summary [YYYY-MM-DD]]\n' >&2; exit 2 ;;
esac
