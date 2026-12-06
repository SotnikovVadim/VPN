#!/usr/bin/env bash
# Runs summary() from cloud/events.sh against the COMMITTED logs/cloud.ru.events.log,
# on this machine, before the collector is deployed.
#
# Why this exists: every awk program in events.sh is passed inside single quotes, so one
# apostrophe in a comment closes the program mid-line and awk dies with "(END OF FILE)".
# bash -n does not see it - the shell just sees two strings that happen to concatenate -
# so the defect only surfaced after upload, on the host (docs/notes/pitfalls.md). This
# script runs the same programs over real lines and fails here instead.
#
#   bash scripts/dryrun-summary.sh                    # yesterday
#   bash scripts/dryrun-summary.sh 2026-12-04 2026-12-05
#   EVENTS=temp/candidate-events.sh bash scripts/dryrun-summary.sh   # a file not yet saved
#
# Read-only: summary() only prints. emit() is never reached from here, so the committed
# log cannot gain a line. routes_missing_from_table is computed from `ip route` on THIS
# machine and therefore will not match the host - every other field will.
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
EVENTS=${EVENTS:-$HERE/cloud/events.sh}
[ -r "$EVENTS" ] || { echo "cannot read $EVENTS" >&2; exit 1; }

DIR=$HERE/cloud
STATE_DIR=$HERE/temp/dryrun
LOG=$HERE/logs/cloud.ru.events.log
TABLE=100
EGRESS_STATE=$STATE_DIR/egress

[ -r "$LOG" ] || { echo "no $LOG - run scripts/collect-logs.sh first" >&2; exit 1; }
mkdir -p "$STATE_DIR"

# take the function text verbatim out of the collector, so this can never drift from it
eval "$(awk '/^summary\(\) \{/,/^\}/' "$EVENTS")"

for day in "${@:-$(date -ud 'yesterday' +%Y-%m-%d)}"; do
  summary "$day" || { echo "summary $day failed" >&2; exit 1; }
done
