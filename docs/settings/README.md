# Настройки: справочник владельца

Здесь только то, что **сейчас настроено и работает**: точные значения, где они лежат,
чем управлять и какой командой убедиться, что не съехали. Обоснования и история —
в `README.md` проекта и в `docs/notes/`.

Две машины, три документа:

| файл | о чём |
|---|---|
| [`cloud-ru.md`](cloud-ru.md) | узел входа: IPsec-сервер, таблица 100, NAT, split-маршрутизация, health-check |
| [`hetzner-exit.md`](hetzner-exit.md) | узел выхода: контейнер WireGuard, sysctl, clamp ingress, правила в панели Hetzner |
| [`clients.md`](clients.md) | клиенты: профили, сертификаты, DNS, пул адресов, поведение в мобильной сети |
| [`runbook.md`](runbook.md) | типовые операции: проверить, переключить сеть, добавить исключение, откатить, где логи |

## Карта одним взглядом

```
телефон/ноутбук ──IKEv2/UDP500+4500──▶ cloud.ru (192.144.14.239, Selectel, Москва)
                                          │
                        таблица 100 «chain»: 11524 маршрута
                                          ├─ RU-префиксы ──▶ прямо через 192.144.14.1
                                          ├─ qwen /32 ─────▶ прямо (в обход exit)
                                          ├─ всё остальное ─▶ wg0 ──WireGuard/UDP443──▶ Hetzner (2.29.96.88, Хельсинки) ──▶ интернет
                                          └─ туннеля нет ──▶ unreachable (fail-close)
```

| узел | что это | доступ |
|---|---|---|
| `ssh cloud.ru` | Ubuntu 24.04.5 LTS, kernel 6.8.0-151-generic, LibreSwan 5.4.2 (`/usr/local/sbin/ipsec`, собран из исходников), sshd на TCP **38573** | `sudo -n` без пароля |
| `ssh hetzner.com` | Ubuntu 26.04.1 LTS, kernel 7.0.0-44-generic, Docker, exit в контейнере, sshd на TCP **23674** | `sudo -n` без пароля |

## Где лежит всё настроенное

| на машине | путь | что там |
|---|---|---|
| cloud.ru | `/opt/vpn-chain/params.conf` | единый источник топологии (интерфейсы, пулы, таблица, приоритеты, цели health-check) |
| cloud.ru | `/opt/vpn-chain/apply.sh` | ставит правила, NAT, маршрут; режимы `ensure\|rules\|firewall\|sysctl\|routes\|check\|up\|down\|remove` |
| cloud.ru | `/opt/vpn-chain/ru-prefixes.sh` + `lists/` | генерация RU-префиксов из RIR-статистики |
| cloud.ru | `/opt/vpn-chain/{ru-extra,direct-hosts,always-wg}.list` | ручные исключения (см. runbook) |
| cloud.ru | `/opt/vpn-chain/backup/` | копии `ipsec.conf`/`ikev2.conf` перед каждой правкой, с timestamp в имени |
| cloud.ru | `/etc/ipsec.conf`, `/etc/ipsec.d/ikev2.conf` | сам VPN (не трогать `vpnsetup.sh`) |
| cloud.ru | `/etc/ipsec.d/cert9.db`, `key4.db` | NSS-хранилище CA, серверного и клиентских сертификатов |
| cloud.ru | `/etc/iptables.rules` | правила hwdsl2 + наша `VPNCHAIN` (через `load-iptables-rules.service`) |
| cloud.ru | systemd: `vpn-chain.service`, `vpn-chain-health.timer`, `vpn-chain-events.timer`, `ru-prefixes.timer` | поднятие после загрузки, ре-ассерт каждые 30 с, снимок доступности каждые 60 с, обновление префиксов ежедневно в 04:20 |
| hetzner.com | `/opt/wg-exit/` | `Dockerfile`, `docker-compose.yml`, `entrypoint.sh`, `wg0.conf` (ключи — только там, права 600) |
| hetzner.com | `/etc/sysctl.d/99-wg-exit.conf` | ip_forward, conntrack, rp_filter, ICMP |
| hetzner.com | `/opt/wg-exit/wg-ingress.sh` + `wg-ingress.{service,timer}` | clamp UDP/443 до cloud.ru, ре-ассерт каждые 5 мин |

## Правила, которые нарушать нельзя

1. **Не запускать `vpnsetup.sh` повторно.** Он затирает `/etc/ipsec.conf`,
   `/etc/iptables.rules` и `ipsec.secrets` — вместе с надстройкой цепочки.
2. **`mobike=no` не менять на `yes`** на текущем ядре: `CONFIG_XFRM_MIGRATE` нет,
   LibreSwan 5 отказывается грузить conn целиком (на 5.4.1 и 5.4.2 проверено одинаково —
   дело в ядре, не в версии), и все клиенты теряют VPN (детали: `docs/notes/state.md`).
3. **Не удалять коннекты `l2tp-psk` и `xauth-psk`** из `/etc/ipsec.conf` — это часть
   исходной установки; наш split вешается на `ikev2-cp`.
4. **Приватные ключи не покидают свою машину** (`.gitignore` на это и заведен).
5. **Любое изменение живого конфига — сначала прогон на телефоне**, потом на сервере.

## Цифры, по которым видно, что всё на месте

| проверка | ожидаемое значение |
|---|---|
| `ipsec --version` на cloud.ru | `Libreswan 5.4.2` (обновлять по runbook, п.9) |
| `ip route show table 100 \| wc -l` | ≈ 11524 |
| `ip rule show` | 100/101 `lookup chain`, 200/201 `unreachable` |
| `scripts/verify.sh` | `48 passed, 0 failed` — считать по этой строке, а не по своему `grep -c PASS`: число проверок плавает вместе с количеством A-записей у проверяемых хостов |
| `scripts/verify-hetzner.sh` | 22 PASS / 0 FAIL |
| `scripts/ru-sweep.sh` | 0 адресов «TUNNEL» из 46 |
| wg0 MTU (обе стороны) | 1420 |
