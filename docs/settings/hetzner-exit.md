# hetzner.com — узел выхода

Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, адрес `2.29.96.88` (Хельсинки).
WireGuard работает **внутри Docker-контейнера** в host-netns. Значения сняты с машины
2026-12-02.

## Контейнер (`/opt/wg-exit/docker-compose.yml`)

| параметр | значение | зачем |
|---|---|---|
| `image` | `vpnchain/wg-exit:1` (собран из локального `Dockerfile`) | свой минимальный образ, а не готовый `linuxserver/wireguard` |
| `container_name` | `wg-exit` | |
| `restart` | `unless-stopped` | пережил reboot Hetzner: ssh вернулся через 45 с, контейнер поднялся сам |
| `network_mode` | `host` | в bridge-netns wg0 не слушал бы публичный адрес, а пакет натурился бы дважды |
| `cap_add` | `NET_ADMIN`, `NET_RAW`, `SYS_MODULE`, `SYS_ADMIN` | modprobe wireguard; `wg-quick` трогает sysctl интерфейса (`src_valid_mark`) |
| `environment` | `IF=wg0`, `WG_NET=100.64.0.0/30`, `CHAIN=WGFWD`, `CONNTRACK_MAX=65536` | `entrypoint.sh` читает только их |
| `volumes` | `wg0.conf → /etc/wireguard/wg0.conf:ro`, `/lib/modules:ro` | |
| без `/proc/sys` | runc отказывается монтировать («is inside /proc»), Docker его маскирует | sysctl живут на хосте в `/etc/sysctl.d/99-wg-exit.conf`, проверка — `scripts/verify-hetzner.sh` **снаружи** контейнера |
| `logging` | `json-file`, `max-size: 5m`, `max-file: 2` | потолок ~10 МБ; фактически журнал контейнера 4 КБ — контейнер молчалив в норме |

## WireGuard (`/opt/wg-exit/wg0.conf`, права 600, владелец vadim)

```
[Interface]
Address     = 100.64.0.2/30
ListenPort  = 443          # не 51820: цепочка выглядит как QUIC, и такой egress в РФ не режут
MTU         = 1420
[Peer]                     # узел входа
PublicKey = ZJX6DH1FNhNpE+CA4aUqM+BKxH0Z+W2PUw2V5YfIJkg=
AllowedIPs = 100.64.0.1/32
```

`PrivateKey` и `PresharedKey` намеренно не переписаны никуда — `umask 077`, ключ живёт
только на exit. `AllowedIPs = 100.64.0.1/32` — единственное, что ограничивает, кто может
пользоваться этим exit: без приватного ключа чужой пакет нечем подписать.

Проверка состояния:

```bash
ssh hetzner.com 'sudo -n wg show wg0 latest-handshakes; sudo -n wg show wg0 endpoints'
# endpoint: 192.144.14.239:51820, хендшейк свежий (WireGuard обновляет его сам)
```

## sysctl (`/etc/sysctl.d/99-wg-exit.conf`)

| параметр | значение | зачем |
|---|---|---|
| `net.ipv4.ip_forward` | `1` | docker это тоже поднимает, но не полагаться на docker |
| `net.netfilter.nf_conntrack_max` | `65536` | на момент аудита было 7680 |
| `net.ipv4.conf.all.rp_filter` | `0` | обратный путь туннелированных потоков асимметричен по замыслу |
| `net.ipv4.conf.default.rp_filter` | `0` | то же для новых интерфейсов |
| `net.ipv4.conf.all.send_redirects` / `default` | `0` | хост — маршрутизатор для туннеля, redirects это шум |
| `net.ipv4.icmp_echo_ignore_all` | `0` | **без этого туннель выглядит мёртвым**: байты в `wg0` идут, ответов нет |

## Транзит и ingress

| что | как | где |
|---|---|---|
| `FORWARD` по умолчанию | `DROP` (политика Docker, `DOCKER-USER`) | транзит работает только из-за явного `WGFWD` ACCEPT, который `entrypoint.sh` ставит при старте контейнера |
| `WGFWD` | прыжок из `FORWARD` на позиции **1**, разрешает `100.64.0.0/30` ↔ мир | проверяется `verify-hetzner.sh` (там же ловилась ошибка на 1 из-за `grep -n` по `iptables -S`) |
| `WGIN` (clamp UDP/443) | `-I INPUT 1 -p udp --dport 443 -j WGIN`; внутри ACCEPT `-s 192.144.14.239/32`, затем DROP | `hetzner/wg-ingress.sh`, ре-ассерт таймером каждые 5 мин |
| IPv6 на 443 | `ip6tables -I INPUT -p udp --dport 443 -j DROP` | у cloud.ru нет глобального IPv6, а exit слушает `[::]:443` — открыт был бы даром |
| idempotency | сравнение правил **через `iptables -C`**, не текстом `iptables -S` | первая версия сравнивала строки, не совпадать не могла, и таймер каждые 5 мин делал `-F WGIN`, обнуляя счётчик сканирования |

Состояние на 2026-12-02: `23423 pkt / 11M ACCEPT` с cloud.ru против `1 pkt / 39 B DROP`
(тот самый контрольный пакет с рабочей станции). Счётчик DROP не обнуляется таймером —
это и есть доказательство, что фильтр живой и не стреляет в себя.

Юниты: `wg-ingress.service` (`Type=oneshot`, `Environment=PORT=443`,
`WG_SRC=192.144.14.239/32`, `CHAIN=WGIN`, `After=network-online docker`),
`wg-ingress.timer` (`OnBootSec=30`, `OnUnitActiveSec=5min`, `AccuracySec=30`).

`wg-ingress.sh` перед установкой читает `wg show wg0 endpoints` и отказывается ставить
фильтр по несовпадающему адресу, если не задан `FORCE=1`. Развернуть:
`sudo bash -s < hetzner/wg-ingress.sh` (или `… remove` — снять).

## Панель Hetzner Cloud Firewall

Правила заводит только пользователь — у сервера нет ни токена, ни `hcloud`, ни
tokenless-metadata (`169.254.0.1/latest/meta-data/` отвечает пусто), а сама панель **не даёт
поле Source** (проверено дважды, 2026-12-02, в том числе с `Ip version: IPv4`).

| направление | правило | состояние |
|---|---|---|
| Ingoing | TCP `23674` (ssh) | есть, **сузить нельзя**: прямой админ приходит с динамического адреса провайдера `95.130.129.24`, а ssh клиентов идёт через туннель и приходит на sshd как `100.64.0.1` |
| Ingoing | UDP `443` | есть, со всех адресов — сужение до `192.144.14.239/32` панелью не выражается, поэтому сделано хостовой цепочкой `WGIN` |
| Ingoing | ICMP | есть — без него health-check и диагностика показывали «мёртвый» туннель |
| Outgoing | без ограничений | как задумано: exit должен отдавать трафик наружу |

Если когда-нибудь появится API-токен: `GET /v1/firewalls/<id>` → `PUT /v1/firewalls/<id>/set_rules`,
и `set_rules` **заменяет весь ruleset**, а не дополняет.

## Что делать при ребуте / падении контейнера

```bash
ssh hetzner.com 'sudo -n docker ps -a --format "{{.Names}} {{.Status}}"'
ssh hetzner.com 'sudo -n docker logs --tail 40 wg-exit'
ssh hetzner.com 'sudo -n bash -c "cd /opt/wg-exit && docker compose up -d"'
ssh hetzner.com 'sudo -n bash -s' < scripts/verify-hetzner.sh    # 22 PASS / 0 FAIL
```

После старта контейнера обязательно проверить, что `WGFWD` вернулся в `FORWARD` — без него
`-P FORWARD DROP` отключит транзит, при этом `wg show` останется зелёным.
