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

`default dev wg0 table 100` существует **только** пока хендшейк WireGuard свежее
180 с; таймер `vpn-chain-health.timer` (30 с) добавляет/снимает его мгновенно.
Российские префиксы при этом остаются в таблице — то есть при падении Hetzner
сидит в РФ только заблокированное, а не весь интернет. SSH (38573) не затрагивается:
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
cloud/ru-prefixes.sh           RIPE+APNIC -> lists/ru-prefixes.list -> table 100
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
C='ssh -p 38573 vadim@192.144.14.239'; H='ssh -p 23674 vadim@2.29.96.88'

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

Hetzner Cloud Firewall: входящий **UDP 443** на 2.29.96.88. Если фильтрация включена
и порт закрыт, хендшейка не будет никогда — `verify.sh` это покажет как
«no handshake yet».

## Эксплуатация

| что | как |
|---|---|
| добавить сеть в direct | `echo 5.181.0.0/16 >> /opt/vpn-chain/ru-extra.list && /opt/vpn-chain/ru-prefixes.sh` |
| наоборот, забрать в туннель | `/opt/vpn-chain/always-wg.list` + тот же скрипт |
| состояние туннеля | `wg show wg0 latest-handshakes`; `journalctl -u vpn-chain-health` |
| почему что-то не работает | `journalctl -u vpn-chain -u ru-prefixes -u wg-quick@wg0 --since -1h` |
| списки обновляются | ежедневно 04:20 MSK, `OnCalendar` в `ru-prefixes.timer`; при полном отказе всех источников остаётся прошлый список (защита от fail-open) |
| откат | `sudo -n bash -s` < `scripts/rollback.sh` |
| перезагрузка | оба хоста после ребута проверяются `verify.sh`; `restart: unless-stopped` + юниты поднимают всё сами |

Перезагрузка хостов и `ipsec restart` не требуют ручных действий: `vpn-chain.service`
идёт после `load-iptables-rules`, `ipsec`, `xl2tpd`, `docker`, а health-таймер каждые
30 с заново выставляет sysctl, прыжок в `FORWARD` и `default` — это защита от того,
что `/etc/rc.local` перезапускает ipsec через `sleep 15` и от перезаписи цепочек докером.
