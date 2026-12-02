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
        "routes_missing_from_table", "ikev1_probes", "ikev1_peers",
        "blind_events", "blind_seconds", "reanchor"]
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
with open(dst, "w") as f:
    f.write("\t".join(["day"] + cols + ["certs"]) + "\n")
    for d in rows:
        c = ",".join("%s=%d" % (k, d.get("certs", {}).get(k, 0)) for k in sorted(certs))
        f.write("\t".join([d["day"]] + [str(d.get(k, 0)) for k in cols] + [c]) + "\n")
print("%s: %d days" % (dst, len(rows)))
if rows:
    tot = {k: sum(d.get(k, 0) for d in rows) for k in cols}
    print("totals: down=%s min, failclose=%s, batch_errors=%s, sessions=%s, "
          "ikev1_probes=%s, blind=%s s" % (
              tot["down_minutes"], tot["failclose_decisions"], tot["batch_errors"],
              tot["client_up"], tot["ikev1_probes"], tot["blind_seconds"]))
PY

git -C "$HERE" status --porcelain logs/ | sed -e 's/^/  /'
