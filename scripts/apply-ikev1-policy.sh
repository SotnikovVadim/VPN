#!/usr/bin/env bash
# Retires the IKEv1 / L2TP / XAUTH / PSK contour on cloud.ru (docs/notes/backlog.md 0.1).
#
# WHAT THIS CHANGES, AND WHY IT IS SAFE
#
# hwdsl2 leaves three IKEv1 connections in /etc/ipsec.conf - shared, l2tp-psk, xauth-psk -
# all of them authby=secret, plus a wildcard PSK (%any %any) in /etc/ipsec.secrets, and
# ikev1-policy=accept so pluto answers strangers' Main Mode and negotiates algorithms with
# them. Nothing has ever authenticated through that contour: across every log we keep, the
# number of established SAs on l2tp-psk and xauth-psk is zero, and the user confirms all
# clients are certificate-only IKEv2. So the contour is not a feature on standby, it is an
# extra way in - one credential (the PSK) that any peer who sees a packet can spend guessing
# at - plus ~11-25 scanner addresses a day of log noise.
#
# The conn the clients actually use, /etc/ipsec.d/ikev2.conf, does NOT reference also=shared:
# it is self-contained. That is what makes deleting the three IKEv1 blocks a no-op for IKEv2,
# and the script checks the assumption instead of trusting it.
#
# virtual-private keeps 192.168.43.0/24 even though xauth-psk's pool used it too - ikev2-cp
# assigns its leases from the same range (rightaddresspool=192.168.43.10-192.168.43.250).
#
# THE COST: `systemctl restart ipsec.service` tears down every SA. Connected phones reconnect
# on their own, but that is the moment of truth, so run this in a window where that is fine.
#
# The mode is the FIRST ARGUMENT, written into the ssh command line:
#
#   ssh cloud.ru 'sudo -n bash -s check'    < scripts/apply-ikev1-policy.sh  # validate, write
#                                           # nothing to /etc (this is the default answer to
#                                           # "can we do this?")
#   ssh cloud.ru 'sudo -n bash -s stage'    < scripts/apply-ikev1-policy.sh  # write /etc, do
#                                           # not restart: pluto keeps running the old config
#   ssh cloud.ru 'sudo -n bash -s apply'    < scripts/apply-ikev1-policy.sh  # the change
#   ssh cloud.ru 'sudo -n bash -s rollback' < scripts/apply-ikev1-policy.sh  # undo from backup
#
# NOT `APPLY=1 ssh cloud.ru 'sudo -n bash -s' < ...`, and that is not a style point: ssh does
# not forward the caller's environment (SendEnv/AcceptEnv is off by default), so a variable
# put in front of the ssh command sets nothing on the remote side. The first run of this
# script was meant to be a check, was invoked as `RESTART=0 ssh ...`, silently ran with the
# default instead, and restarted the tunnel. Arguments survive because they are part of the
# remote command line; variables are not.
#
#   OBSERVE=60 ... seconds to watch the journal after the restart for IKEv1 traffic
#                   (0 to skip; OBSERVE is a real environment variable only when set in the
#                   remote command line, same reason as above)
set -uo pipefail

MODE=${1:-${MODE:-apply}}
STAGE_FILES=0
case "$MODE" in
  check)    RESTART=0 ;;
  stage)    RESTART=0; STAGE_FILES=1 ;;
  apply)    RESTART=1 ;;
  rollback) RESTART=${RESTART:-1}; export ROLLBACK=1 ;;
  *) echo "mode must be check|stage|apply|rollback" >&2; exit 2 ;;
esac

BACKUP=${BACKUP:-/opt/vpn-chain/backup}
ROLLBACK=${ROLLBACK:-0}
OBSERVE=${OBSERVE:-60}
CONNS=${CONNS:-ikev2-cp}
IKEV1_CONNS='shared|l2tp-psk|xauth-psk'

say() { printf 'ikev1-policy: %s\n' "$*"; }

conn_loaded() {
  # Never `ipsec status | grep -q`: pipefail turns grep's early exit (SIGPIPE on a listing
  # this long) into a false negative, which would abort a valid change. grep -c reads the
  # whole stream, and its "printed 0 but exited 1" habit is harmless inside a test.
  [ "$(ipsec status 2>&1 | grep -c "^\"$CONNS\":")" -gt 0 ]
}

state() {
  # Every field is one pluto/one file answer, not an inference: conns from pluto's own list,
  # the PSK from its loaded secret table, the policy from the text it was configured from.
  local policy conns ikev1 psk sa
  policy=$(grep -oE '^[[:space:]]*ikev1-policy=[a-z]+' /etc/ipsec.conf 2>/dev/null | tail -1 | cut -d= -f2)
  conns=$(ipsec status 2>/dev/null | sed -nE 's/^"([^"]+)":.*/\1/p' | sort -u | tr '\n' ' ')
  ikev1=$(ipsec status 2>/dev/null | sed -nE "s/^\"($IKEV1_CONNS)\":.*/\1/p" | sort -u | tr '\n' ' ')
  psk=$(ipsec listall 2>/dev/null | grep -c 'PSK %any %any')
  sa=$(ipsec briefstatus 2>/dev/null | grep -oE 'IPsec SAs: total\([0-9]+\)' | head -1)
  printf '  file policy=%s  conns=[%s]  ikev1 conns=[%s]  wildcard PSK=%s  %s\n' \
    "${policy:-unset}" "$conns" "${ikev1:-none}" "$psk" "${sa:-IPsec SAs: total(0)}"
  printf '  xl2tpd: %s\n' "$(systemctl is-active xl2tpd 2>/dev/null)"
}

restore() {
  local f last
  for f in /etc/ipsec.conf /etc/ipsec.secrets; do
    last=$(ls -t "$BACKUP/$(basename "$f")."* 2>/dev/null | head -1)
    if [ -n "${last:-}" ]; then
      cp -a "$last" "$f" && say "restored $f from $(basename "$last")"
    else
      say "NO BACKUP FOUND for $f - not touching it" >&2
    fi
  done
}

# prospective target state, built from the live file so an edit made by hand on the host is
# carried over instead of being reverted by a copy from the repo
prospective_conf() {
  awk -v skip=0 '
    /^conn ('"$IKEV1_CONNS"')([[:space:]]|$)/ { skip=1; next }
    skip==1 && /^[^[:space:]]/ { skip=0 }
    skip==0 {
      if ($0 ~ /^[[:space:]]*ikev1-policy=/) sub(/ikev1-policy=[a-z]+/, "ikev1-policy=drop")
      print
    }'
}

prospective_secrets() {
  # the value stays in the file (commented), so rollback is a one-line uncomment and the
  # secret never has to be printed anywhere - least of all into a repo or a log
  sed -E 's|^([[:space:]]*%any[[:space:]]+%any[[:space:]]*:)|# retired '"$(date +%Y-%m-%d)"' by apply-ikev1-policy.sh, see backlog 0.1: \1|'
}

if [ "$ROLLBACK" = 1 ]; then
  say "rolling back to the last backup in $BACKUP"
  restore
  [ -e /etc/ipsec.d/ikev2.conf ] || say "WARNING: ikev2.conf is not on disk" >&2
  systemctl enable xl2tpd 2>/dev/null; systemctl start xl2tpd 2>/dev/null
  say "xl2tpd: active=$(systemctl is-active xl2tpd) udp/1701 listeners=$(ss -lun 2>/dev/null | grep -c ':1701')"
  if [ "$RESTART" = 1 ]; then
    systemctl restart ipsec.service || { say "restart FAILED after rollback" >&2; exit 1; }
    sleep 3
    state
    conn_loaded || say "WARNING: $CONNS not loaded" >&2
  else
    say "no restart: the files are restored but pluto is still running the retired config"
  fi
  exit 0
fi

say "current state:"
state

# Never edit the config of a tunnel that is not already up: if $CONNS is not loaded now,
# whatever is wrong is not this change's fault and this script would only hide it.
if ! conn_loaded; then
  say "ABORT: conn $CONNS is not loaded before the change - fix that first" >&2
  exit 1
fi

# The assumption this whole change rests on. If some file ever adds also=shared back to an
# IKEv2 conn, deleting the IKEv1 blocks would delete the tunnel too.
mixed=""
for f in /etc/ipsec.conf /etc/ipsec.d/*.conf; do
  [ -f "$f" ] || continue
  if grep -E '^[[:space:]]*also=shared' "$f" >/dev/null 2>&1 &&
     grep -E '^[[:space:]]*ikev2=insist' "$f" >/dev/null 2>&1; then mixed=$f; fi
done
if [ -n "$mixed" ]; then
  say "ABORT: $mixed mixes ikev2=insist with also=shared - $CONNS would lose its parameters" >&2
  exit 1
fi

mkdir -p "$BACKUP" && chmod 700 "$BACKUP"

say "prospective /etc/ipsec.conf:"
prospective_conf < /etc/ipsec.conf > /tmp/ikev1-prospective.conf
diff -u /etc/ipsec.conf /tmp/ikev1-prospective.conf | sed -e 's/^/  /'
say "prospective /etc/ipsec.secrets (only the leading text is shown, never the secret):"
prospective_secrets < /etc/ipsec.secrets > /tmp/ikev1-prospective.secrets
sed -E 's/(PSK[[:space:]]+).*/\1<hidden>/' /etc/ipsec.secrets | sed -e 's/^/  was: /'
sed -E 's/(PSK[[:space:]]+).*/\1<hidden>/' /tmp/ikev1-prospective.secrets | sed -e 's/^/  now: /'

# Parse the target before it exists on disk. checkconfig --config honours the file it is
# given (verified against a deliberately broken one: "syntax error", exit 3), so a typo in
# the awk/sed output is caught here instead of at the restart that clients are watching.
if ! ipsec checkconfig --config /tmp/ikev1-prospective.conf > /tmp/ikev1-check.log 2>&1; then
  say "checkconfig FAILED on the prospective config, nothing on disk was changed:" >&2
  sed -e 's/^/  /' /tmp/ikev1-check.log >&2
  exit 1
fi
say "  checkconfig ok"

# Idempotence guard, and it is not laziness: without it a second run of `apply` would diff
# nothing, restart pluto anyway, and tear down every SA for no change at all.
left=$(ipsec status 2>/dev/null | sed -nE "s/^\"($IKEV1_CONNS)\"[:(].*/x/p" | wc -l)
if cmp -s /etc/ipsec.conf /tmp/ikev1-prospective.conf &&
   cmp -s /etc/ipsec.secrets /tmp/ikev1-prospective.secrets && [ "$left" = 0 ]; then
  say "already retired (policy=drop in the file, no IKEv1 conns loaded, no wildcard PSK):"
  say "  no edit, and specifically no restart - the tunnels stay up."
  rm -f /tmp/ikev1-prospective.conf /tmp/ikev1-prospective.secrets
  exit 0
fi

if [ "$RESTART" != 1 ]; then
  say "mode=$MODE: no restart. To apply for real, rerun with the argument apply in a window"
  say "  where the reconnect is acceptable."
  if [ "$STAGE_FILES" = 1 ]; then
    cp -a /etc/ipsec.conf "$BACKUP/ipsec.conf.$(date +%Y%m%dT%H%M%S)"
    cp -a /etc/ipsec.secrets "$BACKUP/ipsec.secrets.$(date +%Y%m%dT%H%M%S)"
    cp -a /tmp/ikev1-prospective.conf /etc/ipsec.conf
    cp -a /tmp/ikev1-prospective.secrets /etc/ipsec.secrets
    say "  staged: /etc now holds the new config, pluto is still running the previous one."
    say "  A reboot before the apply would come up with it - validated by checkconfig, not"
    say "  yet by pluto's loader, which is the half apply-mobike.sh learned to distrust."
  else
    say "  nothing was written to /etc in this run."
  fi
  rm -f /tmp/ikev1-prospective.conf /tmp/ikev1-prospective.secrets
  exit 0
fi

mark=$(date +%Y%m%dT%H%M%S)
cp -a /etc/ipsec.conf "$BACKUP/ipsec.conf.$mark"
cp -a /etc/ipsec.secrets "$BACKUP/ipsec.secrets.$mark"
say "backed up as .$mark in $BACKUP (secrets stay on this host, mode 700 dir)"
xl2tpd_was=$(systemctl is-active xl2tpd 2>/dev/null)

cp -a /tmp/ikev1-prospective.conf /etc/ipsec.conf
cp -a /tmp/ikev1-prospective.secrets /etc/ipsec.secrets
rm -f /tmp/ikev1-prospective.conf /tmp/ikev1-prospective.secrets

say "restarting ipsec (this drops every SA; clients reconnect by themselves)"
journalctl -u ipsec --since "-1s" --no-pager >/dev/null 2>&1   # establishes the log cursor
if ! systemctl restart ipsec.service; then
  say "restart FAILED, restoring backups" >&2
  restore
  systemctl restart ipsec.service
  exit 1
fi
sleep 3

# The check that matters, per apply-mobike.sh: not "is the unit active" but "did pluto
# install the conn". If it did not, this config is what locked everyone out - put the old
# one back and restart again rather than leaving the tunnel down.
if ! conn_loaded; then
  say "FAILED: conn $CONNS is not loaded. Journal says:" >&2
  journalctl -u ipsec --since "-30s" --no-pager 2>&1 |
    grep -E 'failed to add|ERROR|FATAL' | sed -e 's/^/  /' >&2
  say "restoring backups and restarting again"
  restore
  systemctl restart ipsec.service
  sleep 3
  if conn_loaded; then say "  recovered: $CONNS loaded"
  else say "  STILL NOT LOADED - manual intervention needed" >&2; fi
  exit 1
fi
say "  conn $CONNS loaded"

if [ "$xl2tpd_was" = active ]; then
  # `systemctl disable --now xl2tpd` on this host only disabled it: xl2tpd is a sysv unit,
  # and systemctl redirects the verb to systemd-sysv-install, which has no notion of
  # "now". The daemon kept listening on 0.0.0.0:1701 - visible in the state report below as
  # "xl2tpd: active" right after the line that was supposed to stop it. Stop it, and prove
  # the socket is gone rather than trusting the unit state.
  systemctl disable xl2tpd 2>/dev/null
  systemctl stop xl2tpd 2>/dev/null || service xl2tpd stop 2>/dev/null
  sleep 2
  say "  xl2tpd: active=$(systemctl is-active xl2tpd) enabled=$(systemctl is-enabled xl2tpd 2>/dev/null) udp/1701 listeners=$(ss -lun 2>/dev/null | grep -c ':1701')"
fi

say "state after:"
state

# Effect check for ikev1-policy=drop: pluto must stop logging Main Mode traffic from peers
# that never authenticate. Silence here is the proof; the reverse (a reply) would mean the
# policy did not take. This is the falsifiable half that a crafted probe from the workstation
# could not give - pluto does not answer our synthetic I1 even with the policy on "accept"
# ("no connection has been authorized with authby=none"), so absence of a reply proved
# nothing about the change. Counting what real scanners make pluto log does.
if [ "$OBSERVE" != 0 ]; then
  say "watching the journal ${OBSERVE}s for IKEv1 traffic (scanners arrive on their own)..."
  end=$(( $(date +%s) + OBSERVE ))
  mm=0
  while [ "$(date +%s)" -lt "$end" ]; do
    n=$(journalctl -u ipsec --since "-1min" --no-pager 2>/dev/null |
        grep -cE 'Main Mode|sending Informational|no connection has been authorized')
    [ "$n" -gt "$mm" ] && mm=$n
    sleep 5
  done
  say "  IKEv1/Main-Mode journal lines in the window: $mm (with the policy on accept these"
  say "  appeared for every scanner; 0 means pluto no longer even parses them)"
fi

say "now confirm from a client, not from this host:"
say "  ssh cloud.ru 'sudo -n bash -s' < scripts/verify.sh"
say "  and that the phone's tunnel came back: ipsec briefstatus | head"
say "to undo: ssh cloud.ru 'sudo -n bash -s rollback' < scripts/apply-ikev1-policy.sh"
