# Split-routing поверх готового IPsec: cloud.ru → Hetzner

Твой телефон подключается к `cloud.ru` по IPsec (LibreSwan 5.4.1, hwdsl2).
`cloud.ru` решает, куда дальше отправить пакет: российские сети — прямо наружу,
всё остальное — в WireGuard-туннель на `hetzner` (Helsinki) и наружу уже оттуда.

```
device --IPsec--> cloud.ru ─┬─ RU prefix (table 100) ──> enp3s0 ──> RU internet
                            │
                            └─ всё остальное (default в table 100)
                                        │  wg0, UDP 443
                                        v
                                   hetzner (docker, wg-exit) ──> eth0 ──> internet
```

## Почему именно так

Вся логика сплита живёт в **одной таблице маршрутизации (100), двух `ip rule` и
одной цепочке netfilter**. Файлы и демон hwdsl2 не редактируются (кроме одной
строки с DNS), `vpnsetup.sh` больше не запускается никогда — он регенерирует PSK
и CA. Отсюда:
* рабочий VPN остаётся рабочим при любой ошибке с нашей стороны;
* откат — одна команда;
* транспорт заменяем: WireGuard можно поменять на AmneziaWG/VLESS-Reality, не трогая маршрутизацию.

Механика fail-close встроенная, а не «по таймеру»:

| приоритет | правило | смысл |
|---|---|---|
| 100, 101 | `from <pool> table 100` | клиентский пул смотрит в таблицу 100 |
| 200, 201 | `from <pool> unreachable` | если в 100 нет `default`, трафик умирает на месте, а не уходит напрямую |

`default dev wg0 table 100` существует **только** пока туннель реально работает:
health-таймер (30 с) шлёт `ping -I wg0 <peer>` и снимает маршрут при неудаче.
Порог свежести хендшейка (`HANDSHAKE_MAX_AGE=600`) остался запасным вариантом для
случая, когда exit не отвечает на ICMP — полагаться только на него нельзя, потому
что WireGuard делает rekey примерно раз в 148 с и без трафика таймстемп
`latest-handshake` спокойно переваливает за любые короткие лимиты. Российские
префиксы при этом остаются в таблице — то есть при падении Hetzner сидит в РФ
только заблокированное, а не весь интернет. SSH (38573) не затрагивается:
`wg0.conf` содержит `Table = off`, поэтому в main-таблицу не попадает ничего.

## Ключевые детали, найденные аудитом

* `FORWARD` на cloud.ru **заканчивается явным `-j DROP`** (`/etc/iptables.rules`) —
  потому правила живут в отдельной цепочке `VPNCHAIN`, на которую сделан
  `iptables -I FORWARD 1 -j VPNCHAIN`, плюс явный ACCEPT обратного пути
  (`-d <pool> -i wg0 -m conntrack --ctstate RELATED,ESTABLISHED`).
* `virtual-private=` в `/etc/ipsec.conf` покрывает 10/8, 172.16/12, 192.168/16 —
  транзитная сеть туннеля поэтому **100.64.0.0/30**, а не 10.x.
* NAT в hwdsl2 привязан к `-o enp3s0 -m policy --dir out --pol none` и для пути
  через `wg0` не работает — добавлен свой `MASQUERADE -s <pool> -o wg0` на каждый пул.
* DNS пушейтся через **`modecfgdns=`** (это LibreSwan, не strongSwan — `rightdns=` тут не работает).
* На Hetzner `docker-ce` нет в репозитории Ubuntu 26.04 (`resolute`) → ставится дистрибутивный `docker.io`.
* `nf_conntrack_max` на Hetzner был **7680** → поднимается (каждая сессия теперь в conntrack дважды).
* `FORWARD` на Hetzner пуст, но политика принятия — наша цепочка `WGFWD`, в которой
  туннельным клиентам закрыт доступ в `172.31.0.0/16` и к metadata `169.254.169.254`.

## Telegram

Отдельно делать ничего не нужно. `149.154.160.0/21…` в RIPE/APNIC имеют CC=`AG`/`VG`,
`91.108.56.0/21`, `185.76.151.0/22` — тоже не RU, то есть они не попадают в
direct-список и уходят через туннель автоматически. Это единственный работающий
способ: клиенты Telegram резолвят домены встроеным механизмом и используют
хардкодные IP дата-центров, так что DNS-сплит их не касается, а по доменам их не
отфильтровать. Проверка — в `scripts/verify.sh` (4 DC-адреса).

## Файлы

```
cloud/params.conf              топология: интерфейсы, пулы, таблицы, приоритеты
cloud/apply.sh                 ensure|rules|firewall|sysctl|routes|check|up|down|remove
cloud/ru-prefixes.sh           RIPE ежедневно + 4 реестра по воскресеньям -> table 100
cloud/ru-extra.list            ручные добавки в direct (RU-хостинг с чужим CC)
cloud/always-wg.list           ручные исключения из direct
cloud/wg0.conf                 шаблон (ключ приватный генерится на хосте)
cloud/*.service|timer          загрузка при старте, health-таймер, ежедневное обновление списков
hetzner/Dockerfile             debian-slim + wireguard-tools/iptables/iproute2
hetzner/entrypoint.sh          sysctl + WGFWD + MASQUERADE + wg-quick up
hetzner/docker-compose.yml     network_mode: host, NET_ADMIN/NET_RAW/SYS_MODULE/SYS_ADMIN
hetzner/wg0.conf               шаблон
scripts/audit.sh               read-only снимок состояния хоста (уже выполнено -> logs/)
scripts/apply-dns.sh           modecfgdns/ms-dns -> 1.1.1.1 9.9.9.9, с бэкапом
scripts/verify.sh              ~40 проверок; аргумент failclose — деструктивный дрill
scripts/rollback.sh            откат на обоих хостах, IPsec не трогает
logs/*.audit.txt               исходное состояние (до любых изменений)
```

`lists/` и любые `*.key`/`*.pem` в `.gitignore` — приватные ключи WireGuard не
покидают хосты.

## Порядок развёртывания

Hetzner первым, чтобы endpoint существовал в момент подъёма `wg0` на cloud.ru.

```bash
C='ssh cloud.ru'; H='ssh hetzner.com'    # алиасы из ~/.ssh/config, руками -p не нужен

# 1. Hetzner: docker + ключи + контейнер
$H 'sudo -n bash -s' < ...                    # пакетный установка, см. ниже
$H 'umask 077; wg genkey ...'                  # ключ генерится НА хосте
# -> /opt/wg-exit/{docker-compose.yml,entrypoint.sh,Dockerfile,wg0.conf}
$H 'cd /opt/wg-exit && sudo docker compose up -d --build'
$H 'sudo wg show wg0 latest-handshakes'

# 2. cloud.ru: ключи, конфиг, юниты
$C 'umask 077; wg genkey ...'
# -> /opt/vpn-chain/*, /etc/wireguard/wg0.conf (0600, реальные pubkey)
$C 'sudo systemctl enable --now wg-quick@wg0 vpn-chain vpn-chain-health.timer ru-prefixes.timer'

# 3. DNS и первая проверка
$C 'sudo -n bash -s' < scripts/apply-dns.sh
$C 'sudo -n bash -s' < scripts/verify.sh
$C 'sudo -n bash -s failclose' < scripts/verify.sh
```

Публичный ключ cloud.ru подставляется в `hetzner/wg0.conf`, ключ hetzner — в
`cloud/wg0.conf`. Оба приватных ключа остаются только на своих хостах.

## Что нужно проверить в панели провайдера

Hetzner Cloud Firewall (включён, на самой машине локальной фильтрации нет вообще):
входящий **UDP 443** и **ICMP** на 2.29.96.88 — добавлены 2026-12-02. В этом
разделе панели нет поля Source, поэтому UDP 443 открыт со всех адресов; ограничивает
это только `AllowedIPs = 100.64.0.1/32` на выходе и приватный ключ — без него
пакеты просто некем подписать. Если правила убрать, хендшейка не будет никогда —
`verify.sh` покажет это как «no handshake yet».

## Проверено на серверах (2026-12-02)

| проверка | результат |
|---|---|
| `scripts/verify.sh failclose` | 33 PASS / 0 FAIL |
| `scripts/verify-hetzner.sh` | 16 PASS / 0 FAIL |
| direct-префиксы в table 100 | 11517, без отклонённых CIDR; все они дают только RIPE (11485 записей CC=RU), у APNIC/ARIN/LACNIC/AFRINIC — ноль |
| расписание списков | ежедневный прогон = один RIPE, 133 с; `--all` = все пять реестров, 86 с; кеш недельных источников проверен на синтетическом префиксе — в daily-прогоне он попал в direct, после опустошения кеша был удалён как stale |
| синтетический клиент 192.168.43.253 | наружу — `{"countryCode":"FI","query":"2.29.96.88"}`, Cloudflare `colo=HEL` |
| linkedin.com через туннель | HTTP 200 |
| yandex.ru | остался прямым (дельта wg0 — 288 байт) |
| Telegram DC (4 адреса) | уходят в `wg0` |
| fail-close | default снят, foreign → unreachable, RU прямо, ssh жив; восстановление за 5 с |
| MTU | 1400 байт проходит, 1428 отбивается (`Frag needed and DF set`), прямой путь — полные 1500 |
| IPv6 | `net.ipv6.conf.all.forwarding=0`, глобального адреса нет → утечки нет, но туннель IPv4-only |

| ребут Hetzner | ssh вернулся через 45 с, контейнер поднят `restart: unless-stopped`, `verify-hetzner.sh` 16 PASS / 0 FAIL, туннель восстановился сам |
| ребут cloud.ru | таблица 100 = 11518 маршрутов, `VPNCHAIN` снова на позиции 1 (выше терминального `DROP`), маршрут добавлен на 14-й секунде загрузки, `verify.sh failclose` 33 PASS / 0 FAIL |

Проверено с реального устройства (подключение IKEv2, lease из пула 192.168.43.0/24) —
пользователь подтвердил работоспособность.

Осталось желательным: сузить правило Hetzner Cloud Firewall (в панели Source появился
только при `Ip version: IPv4`, а не dual-stack) и периодически сверять
`scripts/ru-sweep.sh` — он ловит российские сервисы, уезжающие в Хельсинки.

## Почему на Hetzner нужен был ICMP

Hetzner-образ отдаёт `net.ipv4.icmp_echo_ignore_all=1`, из-за чего рабочий туннель
выглядел мёртвым: байты в `wg0` шли, `IcmpInEchos` рос, ответов не было. Плюс
`TcpExtIPReversePathFilter` растёт, пока `rp_filter` не переведён в loose. Оба
выпарены в `hetzner/99-wg-exit.conf`.

## Эксплуатация

| что | как |
|---|---|
| добавить сеть в direct | `echo 5.181.0.0/16 >> /opt/vpn-chain/ru-extra.list && /opt/vpn-chain/ru-prefixes.sh` |
| наоборот, забрать в туннель | `/opt/vpn-chain/always-wg.list` + тот же скрипт |
| состояние туннеля | `wg show wg0 latest-handshakes`; `journalctl -u vpn-chain-health` |
| почему что-то не работает | `journalctl -u vpn-chain -u ru-prefixes -u wg-quick@wg0 --since -1h` |
| списки обновляются | ежедневно 04:20 MSK (`OnCalendar` в `ru-prefixes.timer`) качается только RIPE (~130 с); APNIC/ARIN/LACNIC/AFRINIC — по воскресеньям, их результат лежит в `lists/extra/*.ru` и подмешивается в список все последующие дни, пока не придёт следующий воскресный прогон. Можно пнуть вручную: `/opt/vpn-chain/ru-prefixes.sh --all`. При полном отказе источников остаётся прошлый список (защита от fail-open) |
| откат | `sudo -n bash -s` < `scripts/rollback.sh` |
| перезагрузка | оба хоста после ребута проверяются `verify.sh`; `restart: unless-stopped` + юниты поднимают всё сами |

Перезагрузка хостов и `ipsec restart` не требуют ручных действий: `vpn-chain.service`
идёт после `load-iptables-rules`, `ipsec`, `xl2tpd`, `docker`, а health-таймер каждые
30 с заново выставляет sysctl, прыжок в `FORWARD` и `default` — это защита от того,
что `/etc/rc.local` перезапускает ipsec через `sleep 15` и от перезаписи цепочек докером.
