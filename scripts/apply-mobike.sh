#!/usr/bin/env bash
# Mobile-client tuning for the IKEv2 connection: MOBIKE where the kernel allows it, plus
# the dead-peer keys that LibreSwan 5 actually honours.
#
# WHY MOBIKE IS USUALLY NOT AN OPTION HERE. hwdsl2 ships `mobike=no`. Without MOBIKE
# (RFC 4555) the IKE SA is pinned to the client's source address, so when a phone moves
# LTE->Wi-Fi, or the carrier re-spins a CGNAT binding, the tunnel dies and needs a full
# reconnect. That sounds like a clear win to switch on - and on this host it is a
# disaster: LibreSwan refuses to load the conn *at all*, so no client can authenticate:
#
#   "ikev2-cp": failed to add connection: MOBIKE support is not enabled for xfrm
#       kernel interface: requires option CONFIG_XFRM_MIGRATE
#
# `ipsec auto --checkconfig` passes such a config; only pluto's load refuses it, and the
# unit still reports "active". So this script checks the kernel first and verifies the
# load afterwards, because a config that parses is not a config that works.
#
# The dead-peer half is NOT dpdaction. LibreSwan 5 removed that keyword and warns about
# it on every start ("obsolete keyword ignored: dpdaction=restart"), and for IKEv2
# `dpdtimeout` is ignored too. What governs it there is `dpddelay` (interval of the IKEv2
# liveness probes) plus `retransmit-timeout` (how long without an answer counts as dead).
# hwdsl2 sets 300s. Measured on a real phone in LTE (2026-12-02): the session survived
# ~4 minutes of browsing and ended with a clean client-initiated DELETE, no DPD expiry -
# so 300s is not currently a problem, and lowering it is a preference, not a fix.
#
#   ssh cloud.ru 'sudo -n bash -s' < scripts/apply-mobike.sh
#   MOBIKE=no  ... skip MOBIKE, only clean up dpdaction / retransmit-timeout
#   RETRANSMIT_TIMEOUT=120s ... to change the dead-peer window
set -uo pipefail

BACKUP=${BACKUP:-/opt/vpn-chain/backup}
RESTART=${RESTART:-1}
MOBIKE=${MOBIKE:-auto}
RETRANSMIT_TIMEOUT=${RETRANSMIT_TIMEOUT:-300s}
CONNS=${CONNS:-ikev2-cp}

# Kernel capability. Two independent tests: the shipped config file and the live symbol
# table, because a commented-out `# CONFIG_XFRM_MIGRATE is not set` is a "no" that a
# careless pattern reads as a match.
have_migrate=0
grep -q '^CONFIG_XFRM_MIGRATE=y' "/boot/config-$(uname -r)" 2>/dev/null && have_migrate=1
if [ "$have_migrate" = 0 ] && grep -qw xfrm_migrate /proc/kallsyms 2>/dev/null; then
  have_migrate=1
fi

case "$MOBIKE" in
  auto) [ "$have_migrate" = 1 ] || MOBIKE=no ;;
  yes)  if [ "$have_migrate" != 1 ]; then
          echo "MOBIKE=yes requested but this kernel has no CONFIG_XFRM_MIGRATE:" >&2
          grep -o '.*CONFIG_XFRM_MIGRATE.*' "/boot/config-$(uname -r)" 2>/dev/null |
            sed -e 's/^/  config: /' -e '1q' >&2
          echo "  xfrm_migrate in /proc/kallsyms: $(grep -cw xfrm_migrate /proc/kallsyms 2>/dev/null)" >&2
          echo "Applying it would make pluto refuse the conn and lock every client out." >&2
          echo "Rebuild the kernel with the option, or run with MOBIKE=no." >&2
          exit 1
        fi ;;
  no)   : ;;
  *)    echo "MOBIKE must be auto|yes|no"; exit 1 ;;
esac
echo "MOBIKE=$MOBIKE (kernel CONFIG_XFRM_MIGRATE: $([ "$have_migrate" = 1 ] && echo present || echo absent))"

backup() {
  local f=$1
  [ -e "$f" ] || return 0
  cp -a "$f" "$BACKUP/$(basename "$f").$(date +%Y%m%dT%H%M%S)"
}

changed=0
for f in /etc/ipsec.conf /etc/ipsec.d/*.conf; do
  [ -f "$f" ] || continue
  # One backup per file, taken before its first edit, so the copy on disk is always the
  # pristine one - a per-change backup would overwrite itself with an already-edited file.
  backed=0
  touch_once() {
    [ "$backed" = 1 ] || { backup "$f"; backed=1; }
  }

  # MOBIKE is IKEv2-only (RFC 4555); the ikev1 conns must not get the key.
  if [ "$MOBIKE" = yes ]; then
    if grep -qE '^[[:space:]]*mobike[[:space:]]*=' "$f"; then
      grep -qE '^[[:space:]]*mobike[[:space:]]*=[[:space:]]*yes' "$f" || {
        touch_once
        sed -i -E 's|^([[:space:]]*)mobike[[:space:]]*=.*|\1mobike=yes|' "$f"
        printf '  %s -> mobike=yes\n' "$f"
        changed=1
      }
    elif grep -q '^[[:space:]]*ikev2=insist' "$f"; then
      touch_once
      sed -i -E '/^[[:space:]]*ikev2=insist/a\  mobike=yes' "$f"
      printf '  %s -> mobike=yes (added after ikev2=insist)\n' "$f"
      changed=1
    fi
  fi

  # LibreSwan 5 ignores dpdaction but warns about it on every start, and the warning
  # hides the ones that matter. Remove it, including one written by an earlier version
  # of this script.
  if grep -qE '^[[:space:]]*dpdaction[[:space:]]*=' "$f"; then
    touch_once
    sed -i -E '/^[[:space:]]*dpdaction[[:space:]]*=/d' "$f"
    printf '  %s -> removed obsolete dpdaction (ignored by LibreSwan 5)\n' "$f"
    changed=1
  fi

  # The IKEv2 dead-peer timeout. Only files that already set it - inventing the key in
  # the IKEv1 block would change behaviour that was never measured.
  if grep -qE '^[[:space:]]*retransmit-timeout[[:space:]]*=' "$f" &&
     ! grep -qE "^[[:space:]]*retransmit-timeout[[:space:]]*=$RETRANSMIT_TIMEOUT" "$f"; then
    touch_once
    sed -i -E "s|^[[:space:]]*retransmit-timeout.*|  retransmit-timeout=$RETRANSMIT_TIMEOUT|" "$f"
    printf '  %s -> retransmit-timeout=%s\n' "$f" "$RETRANSMIT_TIMEOUT"
    changed=1
  fi
done

[ "$changed" = 1 ] || { echo "MOBIKE/DPD already as desired, nothing to restart"; exit 0; }

restore() {
  for f in /etc/ipsec.conf /etc/ipsec.d/*.conf; do
    [ -f "$f" ] || continue
    last=$(ls -t "$BACKUP/$(basename "$f")."* 2>/dev/null | head -1)
    [ -n "${last:-}" ] && [ "$(stat -c %Y "$last")" -ge "$(( $(date +%s) - 120 ))" ] &&
      cp -a "$last" "$f" && printf '  restored %s from %s\n' "$f" "$(basename "$last")"
  done
}

# Parse before restarting: a rejected config would take every client down, not just this
# connection. checkconfig is necessary but NOT sufficient - see the header.
if ! ipsec auto --checkconfig >/tmp/mobike-check.log 2>&1; then
  echo "config check FAILED, restoring backups and leaving ipsec alone:" >&2
  sed -e 's/^/  /' /tmp/mobike-check.log >&2
  restore
  exit 1
fi
echo "  config check ok"

echo
echo "Existing IPsec SAs will be torn down - the device has to reconnect once."
if [ "$RESTART" != 1 ]; then
  echo "  RESTART=0: restart ipsec, then confirm the conn loaded:"
  echo "  ipsec status | grep '^\"$CONNS\"'   and   journalctl -u ipsec | grep 'failed to add'"
  exit 0
fi
systemctl restart ipsec.service || { echo "restart failed, restoring"; restore; exit 1; }
systemctl is-active --quiet xl2tpd.service &&
  { systemctl restart xl2tpd.service; echo "  xl2tpd restarted"; }
sleep 3

# The check the mobike incident actually needed: not "is the unit active" but "did pluto
# install the conn". If it did not, the new config is what broke it - put the old one
# back and restart again, rather than leaving everyone locked out.
if ! ipsec status 2>&1 | grep -q "^\"$CONNS\""; then
  echo "FAILED: conn $CONNS is not loaded after restart. Journal says:" >&2
  journalctl -u ipsec --since "-30s" --no-pager 2>&1 |
    grep -E 'failed to add|ERROR' | sed -e 's/^/  /' >&2
  echo "restoring backups and restarting again" >&2
  restore
  systemctl restart ipsec.service
  sleep 3
  if ipsec status 2>&1 | grep -q "^\"$CONNS\""; then echo "  recovered: $CONNS loaded"
  else echo "  STILL NOT LOADED - manual intervention needed" >&2; fi
  exit 1
fi
echo "  conn $CONNS loaded, config accepted by the kernel"
printf '  %s\n' "$(ipsec briefstatus 2>&1 | grep -oE 'IKE SAs: .*' | head -1)"
