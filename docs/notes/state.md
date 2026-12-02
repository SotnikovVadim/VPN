# Замеренное состояние (2026-12-02)

Числа, снятые с живых машин, а не из замысла. Если следующая сессия собирается менять
что-то из этого — сначала сверить, что значение ещё то же.

## Отпечатки окружения

| | cloud.ru | hetzner.com |
|---|---|---|
| роль | узел входа, split, NAT | узел выхода |
| OS | Ubuntu 24.04.5 LTS | Ubuntu 26.04.1 LTS |
| kernel | 6.8.0-151-generic | 7.0.0-44-generic |
| VPN | LibreSwan 5.4.2 с 2026-12-02 21:06 UTC (до этого 5.4.1), `/usr/local/sbin/ipsec` (из исходников) | WireGuard в Docker, `vpnchain/wg-exit:1` |
| публичный адрес | 192.144.14.239 (единственный IPv4, `enp3s0`) | 2.29.96.88 |
| sshd | TCP 38573 | TCP 23674 |
| локальная фильтрация ingress | ufw inactive; `iptables` + LibreSwan | только `WGIN` (всё остальное — панель Hetzner) |
| egress клиента | 2.29.96.88 (Финляндия), Cloudflare `colo=HEL` | — |

## Туннель и маршрутизация

| метрика | значение |
|---|---|
| таблица 100 | 11524 маршрута (`ip route show table 100 \| wc -l`) |
| из них из RIR-статистики | 11517 префиксов + 4 хоста из `direct-hosts.list` как /32 + default |
| RU-записей в RIPE | 11485 (в APNIC/ARIN/LACNIC/AFRINIC — **ноль**, поэтому они и обновляются раз в неделю) |
| `ip rule` | 100/101 `lookup chain`, 200/201 `unreachable` |
| wg0 MTU | 1420 с обеих сторон |
| хендшейк wg0 в простое | возраст ~150–180 с — это норма (rekey), а не зависание |
| `WGIN` на exit | 23423 pkt / 11M ACCEPT против 1 pkt / 39 B DROP |

## IPsec: что согласуется фактически

```
IKE:  AES_CBC_256-HMAC_SHA2_256_128-MODP2048
xfrm: AES_GCM_16_128
ESP traffic information: in=6MiB out=33MiB     # одна LTE-сессия телефона
IKEv2 fragmentation: 4 SKF фрагмента
NAT-T: ESPinUDP sport 4500 dport <порт клиента>, NATD=<адрес телефона>:<порт>, DPD=active
```

* NAT-T работает через CGNAT оператора **без** `forceencaps` — достаточно `encapsulation=yes`.
* Lease `192.168.43.10` выдаётся заново после освобождения (`assigning unused lease`).
* Клиент сам присылает `N(INITIAL_CONTACT)` при переподключении.
* При `mobike=no` сервер **отклоняет** детское уведомление клиента `N(MOBIKE_SUPPORTED)`.

## Роуминг: измерено, а не предположено

Смена LTE → Wi-Fi на телефоне, конфиг сервера не менялся:

| время | событие |
|---|---|
| 22:27:49 | сессия живёт на LTE-адресе `91.78.44.70:31117` |
| 22:28:13 | `DELETE` старой IKE SA, и в **ту же секунду** завершены `IKE_SA_INIT` + `IKE_AUTH` + Child SA с нового адреса |
| после | egress снова `2.29.96.88`, `api.ipify.org` отвечает с первого раза |

Вывод, который меняет план работ: **полное переподключение стоит меньше секунды и
происходит автоматически**, без тычка в профиль, без окна DPD, без висячей SA. Значит
`retransmit-timeout=300s` снижать незачем — этот рычаг решал проблему, которой нет.

## MOBIKE: почему его нет (опровергнутая доработка)

Ядро `6.8.0-151-generic`: `CONFIG_XFRM_MIGRATE` не задан; `grep -cw xfrm_migrate /proc/kallsyms` = 0.

```
"ikev2-cp": failed to add connection: MOBIKE support is not enabled for xfrm kernel
interface: requires option CONFIG_XFRM_MIGRATE
```

Ключевая ловушка: с `mobike=yes` LibreSwan **не грузит conn целиком** — не «просто
игнорирует миграцию». `ipsec auto --checkconfig` при этом проходит,
`systemctl is-active ipsec` = `active`, и ни один клиент не может аутентифицироваться.
Отсюда — обязательная проверка в `verify.sh`:

```bash
ipsec status | grep -c '^"ikev2-cp"'   # 0 = conn не загружен = VPN мёртв
```

`scripts/apply-mobike.sh` теперь сам определяет возможность (`/boot/config-$(uname -r)`
или `xfrm_migrate` в `/proc/kallsyms`), при `MOBIKE=yes` на неподходящем ядре выходит 1
с доказательством, после рестарта проверяет загрузку conn и **откатывает** конфиг, если её нет.

## Cloudflare/Telegram/Qwen — где на самом деле

| сервис | путь | примечание |
|---|---|---|
| Telegram DC (4 адреса) | через exit (`wg0`) | отдельно для Telegram настраивать ничего не нужно |
| Qwen API | прямо | /32 из `direct-hosts.list`, по просьбе пользователя — токен подписки не светится в Хельсинки |
| LinkedIn | через exit | зарегистрирован не на RU-префиксах, split по IP его «русским» не считает |

## Что намеренно не измерялось

* **MTU 1420 поверх LTE/CGNAT.** LTE-сессия уже прогнала `in=6MiB out=33MiB` через
  ESP-in-UDP поверх WireGuard, тяжёлые страницы открывались. Предельное число («1412
  проходит, 1420 нет») не изменило бы ни одну настройку. Замер нужен только если
  конкретный сайт грузится, а тяжёлая страница обрывается.
* **Поведение при пересине CGNAT посреди сессии.** Требует, чтобы телефон долго висел в LTE;
  `roam-watch.sh` для этого готов (печатает `peer:NAT-T порт`, что и отличает пересин от
  смены сети), но это наблюдение, а не проверка.

## Видимость трафика на cloud.ru (почему нельзя «просто посмотреть conntrack»)

* бинарник `conntrack` отсутствует;
* `/proc/net/nf_conntrack` нет (`# CONFIG_NF_CONNTRACK_PROCFS is not set`), хотя
  `nf_conntrack_count=215`;
* остаётся атрибутировать по счётчикам sysfs/xfrm и `ip route get <addr> from <pool> iif <dev>`;
* на `enp3s0` считаются и прямой трафик, и инкапсулированный, поэтому «direct» как
  разность biased вверх на overhead инкапсуляции — `scripts/lte-sample.sh` это описывает.

## Наблюдение: установлено 2026-12-02 вечером

Снимок состояния после внедрения `events.sh` — чтобы следующая сессия сверялась по числам,
а не по памяти:

```
systemctl is-active vpn-chain-events.timer        active      (OnUnitActiveSec=60, AccuracySec=10s)
systemctl show vpn-chain-events.service -p NRestarts  0
/opt/vpn-chain/events.sh status                   route=present prefixes=11524 egress_fails=0 clients=0 wg=fresh
du -sh /var/lib/vpn-chain                         256K,  410 строк events.log, 15 строк daily
длительность одного прогона sample                0,179 с на 60-секундном цикле (~0,3%)
```

Ряд за 2026-11-18…12-02 (`logs/cloud.ru.daily.tsv`): `down_minutes` 0,0 тринадцать суток и
**3,2 минуты 2026-12-02** — три эпизода `tunnel route removed (fail-close engaged)` по
100, 31 и 61 с, все от учений этого вечера. `client_up` 180 (`VadimPhone` 176,
`VadimDesktop` 4), `probe_kept` 12, `ikev1_probes` 203 со 145 адресов, `blind` 0,
`reanchor` 0. 5 из 184 teardown-строк не смогли назвать сертификат: их поднятие старше якоря
курсора.

`batch_errors` = 5 — это **один** прогон `ip -batch` в 16:23:55Z, а не пять аварий:
оборванные строки `ru-routes.batch` №558 и №641, каждая даёт пару `Error:` +
`Command failed`, а `head -5` в `apply.sh` отрезает третьей ошибке её пояснение. Все пять
строк старше атомарной записи батча (она легла в 20:35Z), в остальные 13 суток — ноль.

Попутно: `apply.sh` на хосте заменён (md5 `a3b70ed…` → `1778aa6…`, бэкап в
`/opt/vpn-chain/backup/`), `ru-routes.batch` после замены побайтно тот же
(md5 `05594427c651a02aba1204e3012fa4e1`), осевших `.tmp` нет. `verify.sh failclose`
перезапускался уже после всего этого — 6/6 PASS, маршрут восстановлен за 5 с.

**Что этот ряд ещё не видит:** аварию короче интервала опроса, если её не залогировал
`apply.sh`. Учение с ручным `apply.sh down/up` на 5 секунд в `route_transitions` не
отразилось совсем — это и есть цена разрешения в 60 с, зафиксированная в `logging.md`.
Второй незакрытый глаз — тот же вечер, 21:05:26: плановый рестарт IPsec при обновлении
LibreSwan (следующий раздел) дал `client_down` без `route_transitions`: маршрутизация
цепочки была жива, а VPN нет. `down_minutes` про это молчит — он про маршрут, не про pluto.

## Апгрейд LibreSwan 5.4.1 → 5.4.2 (2026-12-02, 21:05–21:06 UTC)

Причина — не «новая версия», а две CVE в 5.4.1, закрытые в 5.4.2: отказ pluto на пустом
PKCS#7 (`x509` NULL-deref, диапазоны 3.24–5.4.1) и обход аутентификации через
`IKE_INTERMEDIATE` (5.4–5.4.1). Обе достижимы извне: на `udp/500+4500` в `INPUT` нет
ограничения по источнику, а собственный ряд за 14 суток насчитал 145 адресов сканеров.

Замеренный ход работ (`logs/2026-12-02.ipsec-upgrade.cloud.ru.txt`):

| что | значение |
|---|---|
| способ | `extras/vpnupgrade_ubuntu.sh` с пином `VPN_UPDATE_SWAN_VER=5.4.2`, а **не** `vpnsetup.sh` |
| простой | pluto остановлен в 21:05:26, поднят в 21:06:20 — **54 с**, а не 3–10 мин, как прогнозировалось |
| порядок | `service ipsec stop` действительно остановил демон **до** перезаписи бинарников (первый сэмпл 21:05:32 уже `pluto=DOWN`, новый `pluto` — 21:06:18) |
| `/etc/ipsec.conf` | diff с бэкапом **пустой**: `sed`'ы скрипта идемпотентны, их результат лег ровно в ноябрьской установке |
| `/etc/ipsec.d/ikev2.conf` | без изменений (наш `ikev2-cp` живёт там и `also=shared` не имеет, поэтому `ike=`/`phase2alg=` не перезаписаны) |
| `ipsec.secrets` | побайтно совпадает с бэкапом |
| NSS | `certutil -L` — те же 9 записей, ни одной лишней, ни одной потерянной |
| conn | загружен: 27 строк `"ikev2-cp"` в `ipsec status` |
| после | `verify.sh` — 48 passed / 0 failed, `ru-sweep.sh` — 46 direct / 0 tunnel, `ip rule` = 4, таблица 100 = 11524 |
| откат | `/usr/local/sbin/ipsec~` и `~`-копии в `/usr/local/libexec/ipsec/` — это ровно **5.4.1** (`pluto~ --version` проверено), их сделал сам установщик при перезаписи |

Клиентские следствия: единственный живой на тот момент клиент (`VadimPhone`,
`95.130.129.24`) потерял SA в 21:05:26 и не поднял сам — после рестарта pluto это штатно
(runbook, п.5), нужен один тычок в профиль. `ikev1-policy=accept` в `config setup` скрипт
не тронул — пункт 0.1 backlog по-прежнему открыт и по-прежнему ждёт теста на телефоне.
Что версия не изменила: `ipsec statusall` на 5.4.2 всё так же «unknown IPsec command»,
`CONFIG_XFRM_MIGRATE` в ядре нет (то есть MOBIKE по-прежнему недоступен, и правило №2 в
`docs/settings/README.md` действует независимо от версии LibreSwan). Пост-квантовый ML-KEM
при сборке выключен: нужен NSS ≥ 3.118.1, а в Ubuntu 24.04 — 3.98.
