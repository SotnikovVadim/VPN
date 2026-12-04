# Runbook

Порядок действий для штатных и нештатных случаев. Всё, что помечено «только чтение»,
безопасно в любой момент.

## 1. «Всё вообще работает?»

```bash
ssh cloud.ru   'sudo -n bash -s' < scripts/verify.sh          # 48 PASS / 0 FAIL — узел входа, split, fail-close, IPsec
ssh cloud.ru   'sudo -n bash -s' < scripts/verify.sh failclose # 44 PASS + 6 проверок учения (короткая реальная авария)
ssh hetzner.com 'sudo -n bash -s' < scripts/verify-hetzner.sh  # 22 PASS / 0 FAIL — контейнер, транзит, clamp, egress
ssh cloud.ru   'sudo -n bash -s' < scripts/ru-sweep.sh         # 46 direct / 0 tunnel — российские сервисы не уехали
```

`verify.sh failclose` намеренно рвёт маршрут на несколько секунд: с живым клиентом в туннеле
это заметит пользователь. Делать либо когда клиентов нет, либо предупреждённому телефону.
## 2. Быстрые проверки-одиночки

| вопрос | команда | что видно |
|---|---|---|
| conn загружен? | `ssh cloud.ru 'sudo -n ipsec status \| grep -c \'^"ikev2-cp\"\''` | 0 = клиенты **не могут** аутентифицироваться, при этом unit остаётся `active` |
| SA живые? | `ssh cloud.ru 'sudo -n ipsec briefstatus'` | `IKE SAs: total(N) …`; 0 в простое — норма |
| параметры conn | `ssh cloud.ru 'sudo -n ipsec auto --status \| sed -n 1,15p'` | `liveness: active; dpddelay:30s; retransmit-timeout:300s`. `sed`, а не `head`: `head` закрывает stdout раньше, чем pluto успевает вывод дописать, и в журнале появляется `whack error: Broken pipe` (см. `docs/notes/logging.md`) |
| кто подключён снаружи | `ssh cloud.ru 'sudo -n ip xfrm state \| grep -c \'^src\''` | 2 записи на один Child SA (in+out) |
| маршрут клиента | `ssh cloud.ru 'sudo -n ip route get 13.107.42.14 from 192.168.43.10 iif enp3s0'` | `dev wg0 table chain` = в туннеле; `via 192.144.14.1` = прямо |
| туннель цел? | `ssh hetzner.com 'sudo -n wg show wg0 latest-handshakes'` | возраст хендшейка; ~150 с в простое — норма, сотни секунд — проблемы |
| clamp цел? | `ssh hetzner.com 'sudo -n iptables -L WGIN -vn'` | ACCEPT растёт, DROP стабильно 1 (иначе кто-то стучится) |
| сколько RU-маршрутов | `ssh cloud.ru 'sudo -n ip route show table 100 \| wc -l'` | ≈ 11532 (11531 direct + default). 1 — значит direct-набор слетел, см. строку ниже |
| direct-набор цел? | `ssh cloud.ru 'sudo -n /opt/vpn-chain/apply.sh guard'` | тихо = цел; `direct routes dropped … re-installing` = ядро сняло маршруты `dev enp3s0` (это делает `systemd-networkd` при рестарте) и guard уже вернул их |

`ipsec statusall` в LibreSwan 5 **не существует** («unknown IPsec command»). Рабочие:
`status`, `briefstatus`, `listall`, `connectionstatus`, `showstates`, `trafficstatus`,
`checkconfig`, `auto --status`.

## 3. Изменить состав direct/tunnel

Все три списка — на cloud.ru в `/opt/vpn-chain/`, применяются `ru-prefixes.sh`:

| хочу | файл | формат |
|---|---|---|
| чтобы **всегда шло через exit**, даже если IP подписан на RU | `always-wg.list` | CIDR, вычитается из direct-списка |
| чтобы **шло прямо**, хотя адрес не российский | `direct-hosts.list` | **имена хостов** → `/32` на каждом прогоне (для балансировщиков, у которых меняются IP) |
| добавить российский префикс вручную | `ru-extra.list` | CIDR |

Порядок:

```bash
ssh cloud.ru 'sudo -n tee -a /opt/vpn-chain/ru-extra.list' <<< '45.12.34.0/24   # сервис X, 2026-12-02'
ssh cloud.ru 'sudo -n /opt/vpn-chain/ru-prefixes.sh'
ssh cloud.ru 'sudo -n bash -s' < scripts/ru-sweep.sh
```

Живые списки и версии в репозитории надо держать синхронно: `ru-extra.list` и
`direct-hosts.list` на 2026-12-02 совпадали по md5, `always-wg.list` различался
комментариями (на машине — `# no manual exceptions yet`). Проверка:

```bash
ssh cloud.ru 'sudo -n md5sum /opt/vpn-chain/{always-wg,ru-extra,direct-hosts}.list'
md5sum cloud/{always-wg,ru-extra,direct-hosts}.list
```

## 4. Телефон: подключение, смена сети, «что-то не грузится»

1. Проверить egress: `https://api.ipify.org` (не `ip-api.com` — см. `clients.md`).
2. Смена сети обрабатывается сама: полное переподключение < 1 с, без тычка в профиль.
   Если туннель после смены сети не поднялся — выключить/включить VPN один раз.
3. После `ipsec restart` на сервере SA рвутся: клиент поднимет туннель сам, но когда сам
   попробует (замер — 10 минут). Быстрее — выключить/включить профиль вручную.
4. Если отдельный сайт грузится, а тяжёлая страница обрывается — подозревать MTU,
   это единственный не замеренный случай (`docs/notes/backlog.md`).

Наблюдать сервером во время теста телефона (только чтение, не мешая):

```bash
ssh cloud.ru 'sudo -n bash -s' < scripts/roam-watch.sh      # 2 с шаг: peer:NAT-T порт, wg0 счётчики
ssh cloud.ru 'sudo -n bash -s' < scripts/lte-sample.sh      # 15 с окно: дельты wg0/enp3s0/xfrm
ssh cloud.ru 'sudo -n journalctl -u ipsec -f -o short-iso'  # -o iso неверный формат
```

## 5. Перезапуски и их цена

| действие | цена |
|---|---|
| `systemctl restart ipsec.service` | все SA рвутся, клиенты переподключаются; после `mobike`-эксперимента именно так выглядит «VPN сломался» |
| `apply.sh down` / `up` | fail-close / возврат маршрута; проверка восстановления ≤ 15 с |
| `docker compose up -d` на exit | пересоздание контейнера, `WGFWD` ставится entrypoint'ом заново |
| ребут Hetzner | ssh вернулся через 45 с, контейнер поднялся сам (`restart: unless-stopped`) |
| ребут cloud.ru | таблица 100 восстанавливается на ~14-й секунде, `VPNCHAIN` снова на позиции 1 |

## 6. Откат

```bash
ssh cloud.ru    'sudo -n bash -s' < scripts/rollback.sh   # снимает всё, что добавил проект
ssh hetzner.com 'sudo -n bash -s' < scripts/rollback.sh
```

IPsec-VPN при этом не трогается: правила hwdsl2, `/etc/iptables.rules`, `ipsec.secrets`
и CA остаются как были, cloud.ru возвращается к поведению «до цепочки». Копии конфигов
IPsec — в `/opt/vpn-chain/backup/` с timestamp в имени (`apply-mobike.sh` делает её сам
перед первой правкой и сам же возвращает файл, если conn не загрузился).

## 7. Где логи

| событие | где смотреть |
|---|---|
| IKE/Child SA, аутентификация, отказы загрузки conn | `journalctl -u ipsec --since -1h` (pluto пишет в syslog/journal, отдельных файлов нет) |
| решения health-check'а (`exit cannot reach the internet (2 failed probes)`) | `journalctl -u vpn-chain-health.service` |
| обновление префиксов | `/opt/vpn-chain/ru-prefixes.log` + `journalctl -u ru-prefixes.service` |
| clamp ingress | `journalctl -u wg-ingress.service -o short-iso` |
| контейнер exit | `docker logs --tail 100 wg-exit` (json-file, 5 МБ × 2) |
| общие syslog | `/var/log/syslog*`, `auth.log*`, `fail2ban.log*` на cloud.ru (rtsyslog-ротация, 4 копии) |
| аудиторские снапшоты состояния | в репозитории: `logs/cloud.ru.audit.txt`, `logs/hetzner.com.audit.txt` |
| **ряд доступности** | на хосте `/var/lib/vpn-chain/events.log`; в репозитории `logs/cloud.ru.events.log` и `logs/cloud.ru.daily.tsv` |
| копии конфигов перед правкой | `/opt/vpn-chain/backup/` |

Что с этим не так (окно ретеншена, шум watchdog'а, чего в рядах по-прежнему нет) —
в `docs/notes/logging.md`.

## 8. Доступность: одной командой

```bash
ssh cloud.ru '/opt/vpn-chain/events.sh status'          # текущий снимок + последние события
ssh cloud.ru '/opt/vpn-chain/events.sh summary 2026-12-02'  # сводка за сутки (UTC-граница)
bash scripts/collect-logs.sh                            # ряды в репозиторий (read-only на хосте)
```

Вопросы, которые теперь имеют ответ без ручной раскрутки журнала:

| вопрос | где |
|---|---|
| сколько минут туннель был мёртв такого-то числа | `daily.tsv`, колонка `down_minutes` |
| fail-close сработал или маршрут вернулся сам | `failclose_decisions` против `route_transitions`; там же `probe_kept` — «зонд упал, маршрут оставили» |
| кто подключался и как часто | `client_up` / `client_down`, `certs` |
| скан-фон растёт | `ikev1_probes`, `ikev1_peers` |
| ошибался ли `ip -batch` | `batch_errors` (в `events.log` — полная строка с текстом ошибки) |
| наблюдатель сам не молчал | `blind_events`, `blind_seconds`, `reanchor` — должны быть нулями |

Граница суток — UTC, а журнал хоста пишется в MSK; между ними 3 часа, и путать их нельзя
(именно так одна «авария» оказалась учением трёхчасовой давности).

Одно поле в этом снимке не верьте: `clients` тождественно нулю (фильтр ищет пуловой адрес
там, где в выводе бывают только внешние адреса). Сколько клиентов на самом деле —
`sudo -n ipsec briefstatus` → `IPsec SAs: total(N)`. Разбор и пункт починки:
`docs/notes/logging.md`, `docs/notes/backlog.md` (10).

## 9. Обновить LibreSwan

`apt` эту установку не обновляет никогда: пакеты собраны из исходников в `/usr/local`
(`dpkg -S /usr/local/sbin/ipsec` → «no path found»), а `unattended-upgrades` доходят только
до `libnss3`. Значит обновления — намеренное действие, и повод для него — security-адреса на
`libreswan.org/security/`, а не вышел новый релиз. Проверено на 5.4.1 → 5.4.2
(2026-12-02, `logs/2026-12-02.ipsec-upgrade.cloud.ru.txt`): простой 54 с, конфиг не изменился
вообще, сертификаты и секреты целы.

Нельзя: `vpnsetup.sh` (затрёт `ipsec.conf`, `iptables.rules`, `ipsec.secrets`). Можно и
проверено: **update**-ветка того же проекта.

```bash
# 0) пока клиенты есть — не делать; иначе предупредить, что телефон надо перетыкнуть
ssh cloud.ru 'sudo -n ipsec briefstatus'                  # IKE SAs: total(0) — клиентов нет
B=/opt/vpn-chain/backup/pre-ipsec-$(date -u +%Y%m%dT%H%M%SZ); sudo -n mkdir -p $B   # на хосте
ssh cloud.ru "sudo -n cp -a /etc/ipsec.conf /etc/ipsec.d/ikev2.conf /etc/ipsec.secrets $B/"
ssh cloud.ru "sudo -n certutil -d sql:/etc/ipsec.d -L > $B/nss-list.txt"
ssh cloud.ru "sudo -n ipsec status > $B/ipsec-status.txt 2>&1; sudo -n ip route show table 100 | wc -l | sudo tee $B/route-count.txt"

# 1) скрипт сначала прочитать самому (он делает sed по /etc/ipsec.conf!), затем на хост
curl -sL https://raw.githubusercontent.com/hwdsl2/setup-ipsec-vpn/master/extras/vpnupgrade_ubuntu.sh -o temp/vpnupgrade_ubuntu.sh
ssh cloud.ru 'sudo -n tee /root/vpnupgrade.sh >/dev/null' < temp/vpnupgrade_ubuntu.sh
ssh cloud.ru 'sudo -n md5sum /root/vpnupgrade.sh'; md5sum temp/vpnupgrade_ubuntu.sh   # побайтно тот же

# 2) пин версии + запуск в фоне (обрыв SSH не должен оставить половину установленной сборки)
ssh cloud.ru 'sudo -n bash -s' <<'EOS'
setsid bash -c 'printf "\n" | VPN_UPDATE_SWAN_VER=5.4.2 bash /root/vpnupgrade.sh > /root/vpnupgrade.log 2>&1' </dev/null >/dev/null 2>&1 &
EOS

# 3) дождаться конца и проверить ровно то, что решает «VPN жив»
ssh cloud.ru 'sudo -n tail -3 /root/vpnupgrade.log'
ssh cloud.ru 'sudo -n /usr/local/sbin/ipsec --version'                 # Libreswan 5.4.2
ssh cloud.ru 'sudo -n bash -s' < scripts/verify.sh                     # 48 passed, 0 failed
ssh cloud.ru 'sudo -n bash -s' < scripts/ru-sweep.sh                   # 46 direct / 0 tunnel
```

Ответ скрипта на «Do you want to continue?» — пустая строка тоже «да» (`[yY]|''`), поэтому
`printf "\n"` безопаснее, чем `yes`. Пин `VPN_UPDATE_SWAN_VER` обязателен: без него скрипт
берёт версию с удалённого ресурса `vpn-extras/releases` и может принести то, чего вы не
выбирали. Сборка останавливает `ipsec` **до** `make install` — это хорошо (иначе бинарники
легли бы под живой демон), но означает, что время сборки = время простоя.

Откат: сами `~`-копии — это предыдущая версия, установщик делает их при перезаписи
(`pluto~ --version` на 2026-12-02 = `Libreswan 5.4.1`). Конфиг при откате не нужен: правки
`sed`'ов идемпотентны, а копия на всякий случай лежит в `$B`.

```bash
ssh cloud.ru 'sudo -n bash -s' <<'EOS'
for f in /usr/local/sbin/ipsec~ /usr/local/libexec/ipsec/*~; do
  [ -e "$f" ] || continue; t=${f%\~}; cp -a "$f" "$t"; done
service ipsec restart; /usr/local/sbin/ipsec --version; ipsec status | grep -c '^"ikev2-cp"'
EOS
```

После любого рестарта `pluto` живые SA рвутся, и клиент поднимает туннель **сам**, но только
когда сам попробует: измерено 2026-12-02 — `client_down` в 21:05:26, `client_up` в 21:15:20,
ровно десять минут без VPN. Чтобы не ждать — выключить/включить профиль на телефоне и проверить
`https://api.ipify.org` (п.4). Сам рестарт ряд доступности не увидит: `down_minutes` считает
маршрут, а не демон (`docs/notes/logging.md`, пункт 6).

## 10. Выпустить клиента / отозвать клиента

Проверено 2026-12-03 на выпуске `Mother` и `Elizaveta` **при живом клиенте в туннеле**: сервис
не перезапускается, SA не рвётся (`logs/2026-12-03.certs.cloud.ru.txt`). Средство — `ikev2.sh`
(`/usr/bin/ikev2.sh` → `/opt/src/ikev2.sh`, обновлён вместе с LibreSwan), а **не** `vpnsetup.sh`.

```bash
# 0) состояние базы и живые SA — до
ssh cloud.ru 'sudo -n ikev2.sh --listclients'
ssh cloud.ru 'sudo -n certutil -K -d sql:/etc/ipsec.d | grep -c rsa'
ssh cloud.ru 'sudo -n ipsec briefstatus'                    # IKE SAs: total(N) — это клиенты

# 1) бэкап того, что меняется (NSS-база целиком, а не только списки)
ssh cloud.ru 'sudo -n bash -s' <<'EOS'
B=/root/vpn-backup-certs-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p $B && chmod 700 $B
cp -a /etc/ipsec.d/{cert9,key4}.db /etc/ipsec.d/passwd /etc/ipsec.d/pkcs11.txt $B/
cp -a /etc/ipsec.conf /etc/ipsec.d/ikev2.conf /etc/ipsec.secrets $B/
certutil -L -d sql:/etc/ipsec.d > $B/nss-list.txt 2>&1
crlutil -L -d sql:/etc/ipsec.d -n "IKEv2 VPN CA" > $B/crl-before.txt 2>&1
md5sum /etc/ipsec.conf /etc/ipsec.d/ikev2.conf /etc/ipsec.secrets > $B/md5-files.txt
printf '%s\n' $B > /root/vpn-backup-certs-latest
EOS

# 2) выпуск БЕЗ пароля: пароля не будет ни в .p12, ни в .sswan, ни в .mobileconfig
ssh cloud.ru 'sudo -n bash -c "test ! -e /etc/ipsec.d/.vpnconfig || rm -f /etc/ipsec.d/.vpnconfig; ikev2.sh --addclient Mother"' < /dev/null
#    скрипт напечатает пути /home/vadim/Mother.{p12,sswan,mobileconfig} и НЕ напечатает пароль.
#    Появление блока "*IMPORTANT* Password" = use_config_password почему-то стал 1: проверить,
#    что /etc/ipsec.d/.vpnconfig отсутствует (он включает пароль сам по себе, без флага).
#    VPN_PROTECT_CONFIG=yes здесь не нужен: он ломает мобильные профили, см. docs/settings/clients.md

# 3) скачать в проект (каталог certs/ вне git: в .sswan/.mobileconfig ключ зашит base64)
mkdir -p certs && chmod 700 certs && scp 'cloud.ru:/home/vadim/Mother.*' certs/

# 4) проверить, что локальный файл — тот же сертификат, что на сервере, и что пароль пустой
ssh cloud.ru 'sudo -n certutil -L -d sql:/etc/ipsec.d -n Mother' | sed -n '/Serial Number/,+1p;/Not After/p'
openssl pkcs12 -in certs/Mother.p12 -passin pass: -nokeys -clcerts | openssl x509 -noout -serial -subject -issuer
openssl pkcs12 -in certs/Mother.p12 -passin pass:wrong -nokeys -clcerts   # обязан быть "Mac verify error"

# 5) убедиться, что демон и конфиги не шелохнулись
ssh cloud.ru 'sudo -n bash -s' <<'EOS'
pgrep -a pluto; systemctl show ipsec.service -p NRestarts; ipsec briefstatus | sed -n 2,3p
md5sum /etc/ipsec.conf /etc/ipsec.d/ikev2.conf /etc/ipsec.secrets
crlutil -L -d sql:/etc/ipsec.d -n "IKEv2 VPN CA"       # записей отзыва стать больше не должно
EOS
ssh cloud.ru 'sudo -n rm -f /etc/ipsec.d/.vpnconfig'
ssh cloud.ru 'sudo -n bash -s' < scripts/verify.sh          # 48 passed, 0 failed
```

Отзыв — в этом порядке и только так:

```bash
ssh cloud.ru 'sudo -n ikev2.sh --revokeclient Mother'             # CRL + ipsec crls, без рестарта
ssh cloud.ru 'sudo -n ikev2.sh --deleteclient Mother --yes'       # убрать сертификат, ключ и файлы
ssh cloud.ru 'sudo -n crlutil -L -d sql:/etc/ipsec.d -n "IKEv2 VPN CA"'   # серий обязан появиться
```

`--deleteclient` сам по себе доступ **не** убирает (клиент со своим `.p12` продолжит
подключаться) — об этом скрипт пишет предупреждение, и это подтверждено журналом 2025 года.
Отсюда правило выбора, которое применили 2026-12-04 при перевыпуске `Mother`/`Elizaveta`:
отзыв нужен ровно тогда, когда ключ мог оказаться чужим; если в журнале за всю жизнь сертификата
нет ни одной аутентификации этим `CN`, достаточно удаления — иначе в списке, который нельзя
разжать, появится запись ради ключа, который никуда не уходил.
Бесплатная проверка отзыва без устройства: `--exportclient` на отозванный ник отказывает
(`Certificate '…' has been revoked`).

Почему рестарт не нужен (прочитано в коде до запуска, проверено замером). Ветка `--addclient`
зовёт `create_client_cert` + `export_client_config` и сама `restart_ipsec_service` не вызывает.
Единственный достижимый рестарт — внутри `update_ikev2_conf`: он матчит
`ike=aes256-sha2,aes128-sha2,aes256-sha1,aes128-sha1$` с якорем по концу строки, а наша
начинается с `aes_gcm_c_256-…` — значит ни `sed`, ни рестарт. `--revokeclient` зовёт только
`ipsec crls`, `--deleteclient` — только `certutil`. Побочный вывод: если `ikev2.conf` когда-либо
вернётся к дефолту скрипта, выпуск клиента начнёт перезапускать pluto и рвать SA клиентов.

Не запускать: `--removeikev2` (снесёт CA, серверный сертификат и конфиг) и `vpnsetup.sh`.

Откат копией базы возможен **пока в CRL не появилась запись**: удаление ника из `cert9.db` не
убирает его из уже подписанного списка, а переподписать список задним числом нечем.

```bash
ssh cloud.ru 'sudo -n bash -s' <<'EOS'
B=$(cat /root/vpn-backup-certs-latest); service ipsec stop
cp -a $B/cert9.db $B/key4.db $B/passwd $B/pkcs11.txt /etc/ipsec.d/
cp -a $B/ipsec.conf /etc/ipsec.conf; cp -a $B/ikev2.conf /etc/ipsec.d/ikev2.conf; cp -a $B/ipsec.secrets /etc/ipsec.secrets
service ipsec restart; ipsec status | grep -c '^"ikev2-cp"'
EOS
```
