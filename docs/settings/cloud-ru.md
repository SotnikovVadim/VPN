# cloud.ru — узел входа

Значения сняты с живой машины 2026-12-02 (`ssh cloud.ru`), не из замысла. Колонка
«чем менять» говорит, трогать ли это вообще.

## Топология (`/opt/vpn-chain/params.conf`)

| параметр | значение | чем менять |
|---|---|---|
| `DEV` | `enp3s0` — публичный интерфейс, на него же прилетает расшифрованный трафик клиентов | статично, аппаратное имя |
| `SRC` | `192.144.14.239` — единственный IPv4-адрес хоста | смена = переписать `leftid`/`leftcert` и все клиентские профили |
| `GW` | `192.144.14.1` | шлюз провайдера |
| `WG_IF` / `WG_LOCAL` / `WG_PEER` | `wg0` / `100.64.0.1` / `100.64.0.2` | менять только вместе с `hetzner/wg0.conf` |
| `WG_NET` | `100.64.0.0/30` | намеренно вне `10/8`, `172.16/12`, `192.168/16` — их `virtual-private=` в `ipsec.conf` считает «сетью за IPsec-пиром» |
| `ENDPOINT` | `2.29.96.88:443` | адрес exit |
| `POOLS` | `192.168.43.0/24 192.168.42.0/24` | пулы клиентов, для которых действует таблица 100 |
| `TABLE` | `100` (имя `chain` в `/etc/iproute2/rt_tables`) | имя зарегистрировано, иначе `lookup chain` не работает |
| `RULE_PRIO` / `UNREACH_PRIO` | `100` / `200` | приоритеты `ip rule`; ниже 100 не опускать — там `local`/`main` |
| `NAT_CHAIN` | `VPNCHAIN` | цепочка в `FORWARD` |
| `HANDSHAKE_MAX_AGE` | `600` с | резервный критерий живости, когда exit не отвечает на ICMP. WireGuard переключает ключи через ~148 с после хендшейка, поэтому значение около 150–180 заставало бы fail-close дёргаться на здоровом туннеле |
| `EGRESS_TARGETS` | `1.1.1.1 8.8.8.8` | health-check судит не по «пир ответил», а по «пакет вышел наружу через exit» |
| `EGRESS_MAX_FAILS` | `2` | 30 с × 2 = маршрут снимается через минуту мёртвого egress; один потерянный пакет сам по себе аварию не устраивает |
| `EGRESS_STATE` | `/run/vpn-chain-egress-fails` | счётчик неудач, перезаписывается на каждом прогоне, не переживает reboot (намеренно) |
| `CONNTRACK_MAX` | `131072` | было 65536; каждый туннелированный поток стоит две записи |

## Policy routing (живой вывод)

```
# ip rule show
0:      from all lookup local
100:    from 192.168.43.0/24 lookup chain
101:    from 192.168.42.0/24 lookup chain
200:    from 192.168.43.0/24 unreachable
201:    from 192.168.42.0/24 unreachable

# ip route show table 100 | wc -l
11532
```

* `default dev wg0 scope link` в таблице 100 присутствует **только пока health-check проходит** —
  снятый маршрут и означает fail-close, а правила 200/201 не дают трафику утечь в main.
* `200/201 unreachable` важнее, чем кажется: без них при мёртвом туннеле пакет ушёл бы
  из main-таблицы напрямую, с российским адресом, туда, куда клиент просил за границу.
* Таблица 100 подключена по `from <pool>`, поэтому действует **только на клиентов IPsec**.
  Трафик самой машины (администрирование, ssh на exit) в эти пулы не попадает.
* **Direct-набор хрупкий не из-за туннеля, а из-за интерфейса.** Когда `enp3s0`
  переконфигурируется, ядро снимает все маршруты `dev enp3s0` во **всех** таблицах, а
  `default dev wg0` не трогает. `unattended-upgrades` перезапускает `systemd-networkd`
  почти каждые сутки (~06:1x MSK), и 2026-12-03/04 таблица так и опустошалась — до 22 часов
  подряд при полностью зелёных метриках доступности (fail-close стережёт только default).
  С 2026-12-04 это закрыто в health-пути: `routes_guard()` в `apply.sh` сравнивает число
  `dev $DEV`-маршрутов с `lists/ru-prefixes.list` и при потере больше половины перезаписывает
  батч. Замер учением на живой таблице: маршруты восстановлены за **25 с** (один цикл таймера),
  `logs/2026-12-04.direct-routes-drill.cloud.ru.txt`.

## RU-префиксы (`ru-prefixes.sh`, `lists/`)

| что | значение |
|---|---|
| источник | RIR delegation stats (RIPE/APNIC/ARIN/LACNIC/AFRINIC), не зеркала «руских списков» |
| расписание | будни — один RIPE (~133 с); воскресенье — все пять реестров (~86 с, `--all`) |
| кеш недельных источников | `/opt/vpn-chain/lists/extra/*.ru` — без него понедельник обнулил бы вклад APNIC/ARIN/LACNIC/AFRINIC |
| результат | `lists/ru-prefixes.list` (11517 CIDR), `lists/ru-routes.batch` (batch-файл `ip route`) |
| как пишется батч | `apply.sh routes` делает это во временное имя `$batch.tmp.$$` и потом `mv -f`: перезапись на месте давала `Invalid prefix for given prefix length` на валидных маршрутах, если читатель попадал в середину строки |
| учёт результата | `/opt/vpn-chain/ru-prefixes.log`: `fetch ok: … 11485 RU ipv4 records`, `installed 11517 prefixes`, `removed N stale direct routes` |

Ручные списки, все три читаются тем же `ru-prefixes.sh`:

| файл | смысл | текущее содержимое |
|---|---|---|
| `ru-extra.list` | дополнить direct тем, чего нет в статистике | пусто (файл в репо идентичен живому, md5 `0220970…`) |
| `direct-hosts.list` | хосты, которые всегда прямо, даже если их IP не RU | `chat.qwen.ai`, `auth.qwen.ai`, `api.qwen.ai`, `token-plan.ap-southeast-1.maas.aliyuncs.com` → ставятся как `/32`, поэтому переживают ротацию адресов провайдера |
| `always-wg.list` | наоборот, всегда через exit, даже если CC=RU | пусто (`# no manual exceptions yet`) |

Приоритет длинной маски работает в обе стороны: `/32` из `direct-hosts.list` побеждает
накрывающий его RU-/24, а запись в `always-wg.list` вычитается из direct-списка.

## systemd

| юнит | состояние | что делает |
|---|---|---|
| `vpn-chain.service` | enabled | `apply.sh ensure` при загрузке; `After=network-online ipsec xl2tpd docker`, `RemainAfterExit=yes` |
| `vpn-chain-health.timer` | enabled | каждые **30 с** (`OnUnitActiveSec=30`, `AccuracySec=5s`), старт через 90 с после boot → `apply.sh check` |
| `ru-prefixes.timer` | enabled | **ежедневно 04:20** + `RandomizedDelaySec=1500`, `Persistent=true` (догонит пропущенный прогон) |
| `vpn-chain-events.timer` | enabled | каждые **60 с** (`OnUnitActiveSec=60`, `AccuracySec=10s`), старт через 45 с после boot → `events.sh sample`; разрешение ряда = 1 минута |
| ufw | `Status: inactive` | фильтрации на входе нет; всё решают `iptables` и правила LibreSwan |

## Наблюдатель доступности (`/opt/vpn-chain/events.sh`)

Только читает состояние и журналы; пишет исключительно в `/var/lib/vpn-chain`. Ставится и
снимается скриптом `scripts/apply-events.sh` (`REMOVE=1` — снять), ряды выгружает в git
`scripts/collect-logs.sh`.

| файл | что |
|---|---|
| `events.log` | смены состояния + события из журналов, одна JSON-строка на событие; ротация `mv` в `.1` при 5 МБ |
| `snapshot` | предыдущий снимок — сравнение с ним и решает, писать ли строку |
| `cursor.ipsec`, `cursor.chain` | курсоры `journalctl`, чтобы читать журнал инкрементально, а не заново |
| `clients.map` | `peer:sa-id → CN`, чтобы teardown умел назвать сертификат (номера SA перезапускаются) |
| `last_poll`, `last_summary` | защита от «меня не было» и от повторной сводки за сутки |
| `scan.<дата>`, `peers.<дата>` | суточный счёт IKEv1-проб и адресов, откуда они; удаляются через 40 суток |

Команды: `events.sh sample` (таймер), `events.sh status`, `events.sh summary 2026-12-02`.
Почему это отдельный юнит, а не строки в `apply.sh` — в `docs/notes/logging.md`.

## IPsec (`/etc/ipsec.conf`, `/etc/ipsec.d/ikev2.conf`)

Наш надстрочный conn — только `ikev2-cp`. Остальное осталось от исходной установки.

Версия — **Libreswan 5.4.2** (обновлён 2026-12-02 21:06 UTC с 5.4.1, простой 54 с;
процедура и откат — runbook, п.9). `apt` её не обновляет и не увидит никогда: сборка лежит
в `/usr/local`, `dpkg -S /usr/local/sbin/ipsec` на неё не указывает, поэтому обновление —
ручное действие по watermark'у на `libreswan.org/security/`. `ike=`/`phase2alg=` внутри
`conn shared` совпадают с тем, что считает правильным скрипт обновления, — правок конфига
апгрейд не потребовал (diff с копией в `/opt/vpn-chain/backup/pre-ipsec-20261202T210204Z/`
пуст).

| параметр | значение | зачем |
|---|---|---|
| `leftid` / `leftcert` | `192.144.14.239` | сертификат сервера лежит в NSS под этим ником |
| `rightid` | `%fromcert` | клиент опознаётся по сертификату, пароль не участвует |
| `rightaddresspool` | `192.168.43.10-192.168.43.250` | пул lease'ов; `192.168.43.10` был у телефона |
| `modecfgdns` | `77.88.8.8 1.1.1.1` | первым Russian-резолвер: достижим и в режиме туннеля, и без него, и не отравляется TSPU |
| `encapsulation` | `yes` | NAT-T обязателен — телефон за CGNAT оператора |
| `mobike` | **`no`** | на этом ядре `mobike=yes` **ломает загрузку conn целиком** (см. `docs/notes/state.md`) |
| `dpddelay` / `retransmit-timeout` | `30` / `300s` | измерено: смена сети переживает полное переподключение менее чем за секунду, снижать `retransmit-timeout` незачем |
| `auto` | `add` | conn ждёт инициативы клиента, сам туннель не поднимает |
| `rekey` | `no` | пересогласование SA по таймеру отключено |
| `ikelifetime` / `salifetime` | `24h` | SA живёт сутки |
| `pfs` | `no` | как в исходной конфигурации hwdsl2 |
| `narrowing` | `yes` | клиент сужает `0.0.0.0/0` до своего трафика |
| `ike` | `aes_gcm_c_256-hmac_sha2_256-ecp_256,aes256-sha2,…` | телефон согласовал `xfrm=AES_GCM_16_128`, IKE `AES_CBC_256-HMAC_SHA2_256_128-MODP2048` |

Из `shared` (IKEv1-наследие, не трогать): `ikev1-policy=accept`, `uniqueids=no`,
`virtual-private=…`, `dpdtimeout=300` (работает только для IKEv1), `sha2-truncbug=no`.

`dpdaction` в LibreSwan 5 **удалён** — в чужих инструкциях молча игнорируется как obsolete.

## Сертификаты (NSS: `/etc/ipsec.d/cert9.db`, `key4.db`)

| ник | роль | действует до | последняя аутентификация |
|---|---|---|---|
| `IKEv2 VPN CA` | корневой | 2035-10-03 | — |
| `192.144.14.239` | сервер | 2035-10-03 | — |
| `VadimPhone` | клиент | 2035-10-03 | 2026-12-02 |
| `VadimDesktop` | клиент | 2035-10-03 | 2026-12-02 |
| `SergeyPhone` | клиент | 2035-10-03 | 2026-10-18 |
| `SergeyDesktop` | клиент | 2035-10-03 | 2026-08-29 |
| `Mother` | клиент | 2036-12-04 | 2026-12-04 (первый живой запуск с телефона) |
| `Elizaveta` | клиент | 2036-12-04 | ещё не подключался (перевыпущен 2026-12-04 без пароля) |
| ~~`vpnclient`~~ | клиент | **отозван** 2025-10-03, удалён из базы 2026-12-03 | 2025-10-03 11:33 UTC |

За последние 30 суток подключались `VadimPhone`, `VadimDesktop` и — с 2026-12-04 — `Mother`
(одна сессия, 20 с, `logs/2026-12-04.mother-first-connect.cloud.ru.txt`). **Решение
2026-12-02: `SergeyPhone` и `SergeyDesktop` не отзывать — «Sergey свой»** (см.
`docs/notes/backlog.md`, п. 0.2).

Процедура отзыва **проверена 2026-12-03** — и, вопреки более раннему предположению этой
сессии, CRL в этой установке существует с 2025-10-03: он лежит в `cert9.db` и виден только
`crlutil -L -d sql:/etc/ipsec.d -n "IKEv2 VPN CA"` (в `certutil -L` его нет, а каталога
`/etc/ipsec.d/crls` на этом хосте не существует вовсе). Единственная запись там — серий
`00:c8:07:b7:04`, то есть `vpnclient`, дата `2025-10-03 11:37:08Z`. Журнал pluto за тот же
час показывает принятые подключения до этой отметки и `SEC_ERROR_REVOKED_CERTIFICATE` после,
при одном и том же PID демона — значит LibreSwan 5 список отзыва применяет, а рестарт не нужен.
У CRL нет поля Next Update, поэтому просрочиться он не может.

Пароль к базе — `/etc/ipsec.d/passwd`, права 600. Список: `certutil -d sql:/etc/ipsec.d -L`,
детали: `-L -n <ник>`. `/etc/ipsec.d/certs` и `private` пустые — LibreSwan держит всё в NSS.

## Как проверить, что не съехало

```bash
ssh cloud.ru 'sudo -n bash -s' < scripts/verify.sh           # 48 проверок, ничего не меняет
ssh cloud.ru 'sudo -n bash -s' < scripts/verify.sh failclose  # + учения по fail-close
ssh cloud.ru 'sudo -n bash -s' < scripts/ru-sweep.sh          # российские сервисы: 0 в туннеле
ssh cloud.ru 'sudo -n ipsec auto --status | sed -n 1,15p'     # liveness / dpddelay / retransmit-timeout
```
