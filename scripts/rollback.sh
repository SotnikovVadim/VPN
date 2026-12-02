#!/usr/bin/env bash
# Undo everything this project added. The IPsec VPN itself is never touched:
# hwdsl2's rules, /etc/iptables.rules, ipsec.secrets and the CA stay as they
# were, so after a rollback cloud.ru behaves exactly like before the chain.
#
#   ssh -p 38573 vadim@192.144.14.239 'sudo -n bash -s' < scripts/rollback.sh
#   ssh -p 23674 vadim@2.29.96.88   'sudo -n bash -s' < scripts/rollback.sh
#
# ROLE=cloud|hetzner forces the target if both markers are somehow present.
set -uo pipefail

ROLE=${ROLE:-auto}
if [ "$ROLE" = auto ]; then
  [ -d /opt/vpn-chain ] && ROLE=cloud
  [ -d /opt/wg-exit ] && ROLE=hetzner
fi
[ "$ROLE" = cloud ] || [ "$ROLE" = hetzner ] || { echo "cannot tell which host this is"; exit 2; }

say() { printf 'rollback(%s): %s\n' "$ROLE" "$*"; }

if [ "$ROLE" = cloud ]; then
  [ -r /opt/vpn-chain/params.conf ] || { echo "no /opt/vpn-chain on this host"; exit 1; }
  # shellcheck disable=SC1091
  . /opt/vpn-chain/params.conf

  say "stopping units"
  systemctl disable --now vpn-chain-health.timer 2>/dev/null
  systemctl disable --now vpn-chain.service 2>/dev/null
  systemctl disable --now ru-prefixes.timer 2>/dev/null

  say "removing ip rules, $NAT_CHAIN, per-pool NAT and table $TABLE contents"
  /opt/vpn-chain/apply.sh remove

  say "bringing the tunnel down"
  systemctl disable --now wg-quick@${WG_IF:-wg0}.service 2>/dev/null
  ip link show "${WG_IF:-wg0}" 2>/dev/null && ip link del "${WG_IF:-wg0}"

  # DNS: restore the newest backup of each file we edited, if any
  for b in /opt/vpn-chain/backup/*.20[0-9][0-9]T*; do
    [ -e "$b" ] || continue
    orig=${b##*/}; orig=${orig%%.20*}
    case "$orig" in
      ipsec.conf)      t=/etc/ipsec.conf ;;
      ikev2.conf)      t=/etc/ipsec.d/ikev2.conf ;;
      options.xl2tpd)  t=/etc/ppp/options.xl2tpd ;;
      *) continue ;;
    esac
    latest=$(ls -1 /opt/vpn-chain/backup/"$orig".* 2>/dev/null | tail -1)
    [ -n "$latest" ] && { cp -a "$latest" "$t"; say "restored $t from $(basename "$latest")"; }
  done
  if ls /opt/vpn-chain/backup/*.20[0-9][0-9]T* >/dev/null 2>&1; then
    say "restarting ipsec so the old resolvers are pushed again"
    systemctl restart ipsec.service
    systemctl is-active --quiet xl2tpd.service && systemctl restart xl2tpd.service
  fi

  say "unit files removed from systemd (kept on disk for redeploy)"
  rm -f /etc/systemd/system/vpn-chain.service \
        /etc/systemd/system/vpn-chain-health.{service,timer} \
        /etc/systemd/system/ru-prefixes.service /etc/systemd/system/ru-prefixes.timer
  systemctl daemon-reload
  say "kept /opt/vpn-chain and /etc/wireguard/wg0.conf for inspection; delete them by hand to finish"

  echo
  echo "post-rollback state:"
  echo "  ip rules:   $(ip -o rule show | grep -c "$TABLE")"
  echo "  table $TABLE: $(ip -o route show table "$TABLE" 2>/dev/null | wc -l) routes"
  echo "  chains:     $(iptables -S FORWARD | grep -c "$NAT_CHAIN") VPNCHAIN jumps"
  echo "  ipsec:      $(systemctl is-active ipsec.service)"
  echo "  wg0:        $(ip link show "$WG_IF" 2>/dev/null | wc -l) (0 = gone)"
fi

if [ "$ROLE" = hetzner ]; then
  say "stopping the container (its trap runs wg-quick down)"
  if command -v docker >/dev/null && [ -d /opt/wg-exit ]; then
    docker compose -f /opt/wg-exit/docker-compose.yml down 2>/dev/null ||
      docker-compose -f /opt/wg-exit/docker-compose.yml down
  fi
  ip link show wg0 2>/dev/null && wg-quick down wg0 2>/dev/null

  say "flushing netfilter"
  while iptables -C FORWARD -j WGFWD 2>/dev/null; do iptables -D FORWARD -j WGFWD; done
  iptables -F WGFWD 2>/dev/null; iptables -X WGFWD 2>/dev/null
  while iptables -t nat -C POSTROUTING -s 100.64.0.0/30 ! -o wg0 -j MASQUERADE 2>/dev/null; do
    iptables -t nat -D POSTROUTING -s 100.64.0.0/30 ! -o wg0 -j MASQUERADE
  done

  say "leaving ip_forward=1 and the docker installation in place (harmless, not part of the chain)"
  echo
  echo "post-rollback state:"
  echo "  wg0:        $(ip link show wg0 2>/dev/null | wc -l) (0 = gone)"
  echo "  WGFWD:      $(iptables -S FORWARD | grep -c WGFWD) jumps"
  echo "  nat:        $(iptables -t nat -S POSTROUTING | grep -c 100.64.0.0) rules"
  echo "  containers: $(docker ps -q 2>/dev/null | wc -l)"
fi
