#!/usr/bin/env bash
# Push foreign resolvers to IPsec/L2TP clients and keep everything else intact.
#
# Why this matters for the split: the resolver the client uses decides whether a
# blocked domain resolves at all. 8.8.8.8 reached from Moscow is polluted by the
# TSPU. 1.1.1.1 is not a RU prefix, so the client's DNS queries themselves ride
# the WireGuard tunnel and Cloudflare answers as seen from Helsinki.
#
# Deliberately no local resolver on cloud.ru: host-origin queries would go out
# directly (main table) and get poisoned, and we would inherit that cache.
#
#   ssh -p 38573 vadim@192.144.14.239 'sudo -n bash -s' < scripts/apply-dns.sh
set -uo pipefail

DNS="${1:-1.1.1.1 9.9.9.9}"
BACKUP=${BACKUP:-/opt/vpn-chain/backup}
RESTART=${RESTART:-1}
read -r D1 D2 _ <<<"$DNS"
[ -n "${D2:-}" ] || { echo "need at least two resolvers in '$DNS'"; exit 2; }

backup() {
  mkdir -p "$BACKUP"
  local f=$1
  [ -e "$f" ] || return 0
  cp -a "$f" "$BACKUP/$(basename "$f").$(date +%Y%m%dT%H%M%S)"
}

changed=0
for f in /etc/ipsec.conf /etc/ipsec.d/*.conf; do
  [ -f "$f" ] || continue
  grep -q '^[[:space:]]*modecfgdns' "$f" || continue
  grep -q "modecfgdns=\"$DNS\"" "$f" && continue
  backup "$f"
  sed -i "s|^[[:space:]]*modecfgdns.*|  modecfgdns=\"$DNS\"|" "$f"
  printf '  %s -> modecfgdns="%s"\n' "$f" "$DNS"
  changed=1
done

f=/etc/ppp/options.xl2tpd
if [ -f "$f" ] && grep -q '^ms-dns' "$f"; then
  if ! grep -q "^ms-dns $D1$" "$f" || ! grep -q "^ms-dns $D2$" "$f"; then
    backup "$f"
    awk -v a="$D1" -v b="$D2" '
      BEGIN { n = 0 }
      /^ms-dns/ { n++; if (n == 1) { print "ms-dns " a; next }
                  if (n == 2) { print "ms-dns " b; next }
                  next }          # anything beyond two resolvers is dropped
      { print }' "$f" > "$f.new" && mv "$f.new" "$f"
    printf '  %s -> ms-dns %s / ms-dns %s\n' "$f" "$D1" "$D2"
    changed=1
  fi
fi

[ "$changed" = 1 ] || { echo "DNS already as desired, nothing to restart"; exit 0; }
echo
echo "Existing IPsec/L2TP SAs will be torn down - the device has to reconnect once."
if [ "$RESTART" = 1 ]; then
  systemctl restart ipsec.service && echo "  ipsec.service restarted"
  systemctl is-active --quiet xl2tpd.service &&
    { systemctl restart xl2tpd.service; echo "  xl2tpd restarted"; }
else
  echo "  RESTART=0: restart ipsec (and xl2tpd if used) before testing"
fi
