#!/usr/bin/env bash
# Installs (or removes) the availability collector on cloud.ru.
#
# The collector is a pure observer: installing it restarts nothing, and this script
# demonstrates that by printing the tunnel's own state before and after. That matters
# more here than it sounds - every other change in this project had to be tested on the
# phone first because it could take the tunnel down; this one has to be shown not to.
#
#   bash scripts/apply-events.sh              # install or update
#   REMOVE=1 bash scripts/apply-events.sh     # take it back out
#   HOST=cloud.ru                             # target
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
HOST=${HOST:-cloud.ru}
DIR=/opt/vpn-chain
UNITS=(vpn-chain-events.service vpn-chain-events.timer)

# project convention: the script body travels over stdin, so no nested quoting layer
# gets to eat a $ or a backtick
sshrun() { ssh "$HOST" 'sudo -n bash -s' <<<"$1"; }

tunnel_state() {
  # clients used to be counted the way the observer counted them before backlog 10 - pool
  # addresses in `ip xfrm state`, an output that never contains them - so this line printed
  # "clients=0" with a phone in the tunnel. Worse than useless here: this is the before/after
  # proof that installing the observer disturbed nothing, and a constant 0 proves nothing.
  sshrun 'printf "route=%s conns=%s clients=%s\n" \
    "$(ip -o route show table 100 | grep -c "^default ")" \
    "$(ipsec status 2>/dev/null | grep -c "^\"ikev2-cp\"")" \
    "$(ipsec briefstatus 2>/dev/null | sed -n "s/.*IPsec SAs: total(\([0-9]*\)).*/\1/p")"'
}

if [ "${REMOVE:-0}" = 1 ]; then
  echo "removing collector from $HOST"
  sshrun 'systemctl disable --now vpn-chain-events.timer
          rm -f /etc/systemd/system/vpn-chain-events.service /etc/systemd/system/vpn-chain-events.timer
          systemctl daemon-reload'
  echo "state left in $DIR/../vpn-chain (events.log survives; delete it by hand if you want the history gone)"
  tunnel_state
  exit 0
fi

bash -n "$HERE/cloud/events.sh" || { echo "events.sh does not parse, nothing uploaded" >&2; exit 1; }
# bash -n is necessary and not sufficient: an apostrophe in an awk comment closes the
# single-quoted program, the shell sees two strings that concatenate, and the file parses
# fine and then dies on the host at runtime (docs/notes/pitfalls.md, third time 2026-12-06).
# So run the aggregation over the committed log first - a broken program costs nothing here.
[ -r "$HERE/logs/cloud.ru.events.log" ] ||
  { echo "no logs/cloud.ru.events.log, cannot dry-run summary()" >&2; exit 1; }
bash "$HERE/scripts/dryrun-summary.sh" >/dev/null ||
  { echo "summary() fails locally, nothing uploaded" >&2; exit 1; }

echo "before: $(tunnel_state)"
sshrun "mkdir -p $DIR/backup
if [ -f $DIR/events.sh ]; then
  cp -a $DIR/events.sh $DIR/backup/events.sh.\$(date +%Y%m%dT%H%M%S)
fi"

ssh "$HOST" "sudo -n tee $DIR/events.sh >/dev/null" < "$HERE/cloud/events.sh"
for u in "${UNITS[@]}"; do
  ssh "$HOST" "sudo -n tee /etc/systemd/system/$u >/dev/null" < "$HERE/cloud/$u"
done

sshrun "chmod 0755 $DIR/events.sh
chmod 0644 /etc/systemd/system/vpn-chain-events.service /etc/systemd/system/vpn-chain-events.timer
bash -n $DIR/events.sh || { echo 'uploaded copy does not parse'; exit 1; }
systemctl daemon-reload
systemctl enable --now vpn-chain-events.timer"

echo "--- one poll by hand, so a failure is visible here and not in a timer log ---"
sshrun "$DIR/events.sh sample"
sshrun "$DIR/events.sh status"
ssh "$HOST" 'systemctl list-timers --all | grep vpn-chain-events || echo "TIMER NOT LISTED"'

echo "after:  $(tunnel_state)"
sshrun 'systemctl is-active vpn-chain-health.timer vpn-chain-events.timer'
