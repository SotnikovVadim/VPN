#!/usr/bin/env bash
# Read-only system audit for the IPsec -> WireGuard chain project.
# Usage: ssh <host> 'sudo -n bash -s' < scripts/audit.sh
# Writes nothing, changes nothing.
set -u

sep() { printf '\n### %s\n' "$*"; }
cmd() { printf '$ %s\n' "$*"; }

sep "host"
cmd "uname -a; systemd-detect-virt"
uname -a
echo "virt=$(systemd-detect-virt 2>/dev/null)"
grep -m1 PRETTY_NAME /etc/os-release
echo "uptime=$(uptime -p 2>/dev/null)"

sep "relevant packages"
dpkg -l 2>/dev/null | awk '/libreswan|strongswan|wireguard|xl2tpd|iptables|nftables|ufw|netfilter-persistent|docker/{print $1, $2, $3}'

sep "ipsec version and status"
cmd "ipsec --version; ipsec status"
ipsec --version 2>&1 | head -1
# LibreSwan 5 removed `ipsec statusall`. The old line here was worse than missing data:
# `statusall 2>/dev/null | head -40` exits 0 even when the command is rejected, so the
# `||` fallback never ran and the audit logged an empty IPsec section.
ipsec briefstatus 2>&1 | head -6
ipsec status 2>&1 | head -40

sep "/etc/ipsec.conf"
cat /etc/ipsec.conf 2>/dev/null

sep "config files under /etc/ipsec.d"
ls -la /etc/ipsec.d/ 2>/dev/null

sep "conn definitions in /etc/ipsec.d/*.conf"
for f in /etc/ipsec.d/*.conf; do
  [ -f "$f" ] || continue
  echo "--- $f"
  sed -e 's/^/    /' "$f"
done 2>/dev/null

sep "dns-related config (modecfgdns / rightdns / hardcoded resolvers)"
grep -rniE 'modecfgdns|rightdns|cfgdns|8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|9\.9\.9\.9' \
  /etc/ipsec.conf /etc/ipsec.d/ /etc/ppp/options.xl2tpd 2>/dev/null

sep "pools and subnets"
grep -rniE 'leftaddresspool|rightaddresspool|leftsubnet|rightsubnet|left=|right=|leftid' \
  /etc/ipsec.conf /etc/ipsec.d/*.conf 2>/dev/null | grep -v '^Binary'

sep "secrets files (names only, contents NOT printed)"
ls -la /etc/ipsec.secrets /etc/ipsec.d/*.secrets /etc/ipsec.d/passwd \
  /var/lib/ipsec/pass.txt /etc/ppp/chap-secrets 2>/dev/null

sep "network interfaces"
ip -br addr
ip -d link show 2>/dev/null | grep -E '^[0-9]+:|mode |encap |if_id'

sep "routing: main table and rules"
ip route show
ip rule show
echo "--- table 100 (if exists)"
ip route show table 100 2>/dev/null | head -5
echo "--- rt_tables"
grep -vE '^\s*#|^\s*$' /etc/iproute2/rt_tables 2>/dev/null

sep "sysctl: forwarding / rp_filter / mtu / redirect"
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding \
  net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter \
  net.ipv4.conf.all.send_redirects net.ipv4.ip_no_pmtu_disc 2>/dev/null
sysctl -a 2>/dev/null | grep -E '^net\.ipv4\.conf\..*\.rp_filter'
echo "--- sysctl files mentioning forward/rp_filter"
grep -rniE 'ip_forward|rp_filter' /etc/sysctl.conf /etc/sysctl.d/ /usr/lib/sysctl.d/ 2>/dev/null | grep -v '^Binary'

sep "firewall backend"
echo "iptables alternative: $(update-alternatives --query iptables 2>/dev/null | awk '/^Value:/{print $2}')"
for s in firewalld ufw nftables ipsec xl2tpd docker; do
  printf '%s=%s ' "$s" "$(systemctl is-active "$s" 2>/dev/null)"
done; echo
echo "ufw status: $(ufw status 2>/dev/null | head -1)"

sep "iptables (filter/nat/mangle)"
iptables -S 2>/dev/null
echo "--- nat"
iptables -t nat -S 2>/dev/null
echo "--- mangle"
iptables -t mangle -S 2>/dev/null
echo "--- FORWARD counters"
iptables -L FORWARD -n -v --line-numbers 2>/dev/null | head -30

sep "nftables rulesets"
nft list rulesets 2>/dev/null | head -80

sep "firewalld zones/services (if active)"
firewall-cmd --state 2>/dev/null; firewall-cmd --list-all 2>/dev/null | head -30

sep "persistence mechanisms present"
ls -la /etc/iptables.rules /etc/ip6tables.rules /etc/iptables/ /etc/sysconfig/iptables \
  /etc/rc.local /etc/network/if-pre-up.d/ 2>/dev/null
systemctl list-unit-files 2>/dev/null | grep -iE 'iptables|netfilter|rc-local|vpn|ipsec|chain' | head

sep "wireguard availability"
echo "modinfo: $(modinfo -F version wireguard 2>/dev/null || echo 'module not found')"
lsmod 2>/dev/null | grep -E 'wireguard|udp_tunnel' || echo "(wg module not loaded)"
echo "binaries: $(command -v wg || echo no-wg) $(command -v wg-quick || echo no-wg-quick)"
ls -la /etc/wireguard/ 2>/dev/null
echo "--- existing wg peers"
wg show 2>/dev/null | head -20

sep "kernel xfrm state (mode of ipsec)"
ip xfrm policy 2>/dev/null | head -20
ip xfrm state 2>/dev/null | head -12
echo "--- xfrm_stat errors"
cat /proc/net/xfrm_stat 2>/dev/null | awk '$2+0>0 {print}' | head -15

sep "listening sockets (udp 443 / 500 / 4500 / 51820)"
ss -lunp 2>/dev/null | head -25
ss -lnp 2>/dev/null | head -25

sep "connectivity sanity"
ip -4 route get 1.1.1.1 2>/dev/null
ip -4 route get 8.8.8.8 2>/dev/null
ip -6 route get 2606:4700:4700::1111 2>/dev/null || echo "(no ipv6 route)"
curl -s --max-time 8 http://ip-api.com/json/?fields=status,country,regionName,city,query,as || echo "(ip-api failed)"
echo

sep "conntrack capacity"
echo "count=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null) max=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)"

sep "audit done"
echo "no changes made"
