#!/usr/bin/env bash
# Pulls the availability history off cloud.ru into logs/, so the record of whether this
# tunnel is any good lives in git and not only on a machine whose journal rotates by
# size. Read-only on the host apart from asking systemd for its own status.
#
#   bash scripts/collect-logs.sh              # default host and window
#   HOST=cloud.ru DAYS=120                    # more of the raw log
#
# Two files come out of it:
#   logs/<host>.events.log   raw transition lines, newest DAYS*40 of them
#   logs/<host>.daily.tsv    one row per day, ready to plot or diff by eye
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
HOST=${HOST:-cloud.ru}
DAYS=${DAYS:-90}
DIR=/var/lib/vpn-chain
cd "$HERE"

if ! ssh -o ConnectTimeout=10 "$HOST" true; then
  echo "cannot reach $HOST" >&2
  exit 1
fi

ssh "$HOST" "sudo -n cat $DIR/events.log" 2>/dev/null | tail -n $((DAYS * 40)) > "logs/$HOST.events.log"
n=$(wc -l < "logs/$HOST.events.log")
echo "logs/$HOST.events.log: $n lines"

# The host renders nothing extra on purpose: the TSV is derived here, so the same numbers
# can always be recomputed from the committed JSON instead of trusting a stale file.
python3 - "logs/$HOST.events.log" "logs/$HOST.daily.tsv" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
cols = ["down_minutes", "route_transitions", "client_up", "client_down",
        "failclose_decisions", "probe_kept", "batch_errors", "prefix_changes",
        "routes_missing_from_table", "prefixes_min", "direct_broken",
        "blind_events", "blind_seconds", "reanchor"]

# ikev1_probes / ikev1_peers were columns here until 2026-12-06, when the daily summary
# was scoped to this project's own certificates: the volume of other people's packets is
# not a fact about a client. Nothing is lost by dropping them from the TSV - the TSV is
# derived, and the numbers are still in the committed daily lines, so the old series is
# one command away:
#   python3 -c 'import json;[print(d["day"],d.get("ikev1_probes"),d.get("ikev1_peers")) \
#     for d in map(json.loads,open("logs/cloud.ru.events.log")) if d.get("ev")=="daily"]'

# direct_broken / prefixes_min are derived here instead of read from the daily line. Two
# reasons: the field only entered summary() on 2026-12-04, while the event lines that prove
# the 2026-12-03 outage were in the log all along - so deriving makes 22 hours of wrong
# routing visible for a day that was summarised before anyone thought to ask; and a number
# recomputed from the committed JSON stays checkable, which is the point of this file.
# A day without a single prefixes line gets -1, not 0: an unknown must not print as healthy.
vals = []
for line in open(src):
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        continue
    if d.get("ev") == "prefixes" and str(d.get("to", "")).isdigit():
        vals.append((d["ts"], int(d["to"])))
    elif d.get("ev") == "baseline" and str(d.get("prefixes", "")).isdigit():
        vals.append((d["ts"], int(d["prefixes"])))
vals.sort()
ref = max((v for _, v in vals), default=0)     # the size of an intact direct set
day_vals, cur = {}, None
for ts, v in vals:
    day = ts[:10]
    if cur is not None:
        day_vals.setdefault(day, []).append(cur)   # value in effect when the day opened
    day_vals.setdefault(day, []).append(v)
    cur = v

rows, certs = [], set()
for line in open(src):
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        continue
    if d.get("ev") != "daily":
        continue
    certs.update(d.get("certs", {}))
    rows.append(d)
rows.sort(key=lambda d: d["day"])
disagree = []
with open(dst, "w") as f:
    f.write("\t".join(["day"] + cols + ["certs"]) + "\n")
    for d in rows:
        c = ",".join("%s=%d" % (k, d.get("certs", {}).get(k, 0)) for k in sorted(certs))
        host_broken = d.get("direct_broken")      # what summary() computed on the host
        vs = day_vals.get(d["day"], [])
        d["prefixes_min"] = min(vs) if vs else -1
        d["direct_broken"] = -1 if not vs else (1 if ref and min(vs) * 2 < ref else 0)
        if host_broken is not None and host_broken != d["direct_broken"]:
            disagree.append("%s (host %s vs derived %s)" % (d["day"], host_broken, d["direct_broken"]))
        f.write("\t".join([d["day"]] + [str(d.get(k, 0)) for k in cols] + [c]) + "\n")
print("%s: %d days" % (dst, len(rows)))
print("direct set: expected ~%s routes, broken days: %s" % (
    ref or "unknown",
    ", ".join(d["day"] for d in rows if d["direct_broken"] == 1) or "none"))
if disagree:
    print("  host and derived disagree: %s" % "; ".join(disagree))
if rows:
    tot = {k: sum(d.get(k, 0) for d in rows) for k in cols}
    print("totals: down=%s min, failclose=%s, batch_errors=%s, sessions=%s, "
          "blind=%s s" % (
              tot["down_minutes"], tot["failclose_decisions"], tot["batch_errors"],
              tot["client_up"], tot["blind_seconds"]))
PY

git -C "$HERE" status --porcelain logs/ | sed -e 's/^/  /'
