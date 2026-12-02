# Ловушки инструментов

Половина «сетевых проблем» этого проекта была ошибками измерения, а не сети. Список того,
что уже подвело, — чтобы не платить повторно.

## LibreSwan 5.4.1

| ловушка | как выглядит | что делать |
|---|---|---|
| нет `ipsec statusall` | `/usr/local/sbin/ipsec: unknown IPsec command "statusall"` | `status`, `briefstatus`, `listall`, `connectionstatus`, `showstates`, `trafficstatus`, `checkconfig`, `auto --status`. **Важно:** в `audit.sh` старый вариант `statusall 2>/dev/null \| head -40 \|\| fallback` никогда не уходил в fallback (пайплайн возвращает 0) — аудит писал пустую секцию, и это выглядело как «SA нет» |
| `dpdaction` удалён | `obsolete keyword ignored` в журнале | для IKEv2 работают `dpddelay` + `retransmit-timeout`; `dpdtimeout` — только IKEv1 |
| `mobike=yes` на ядре без `CONFIG_XFRM_MIGRATE` | pluto: `failed to add connection: MOBIKE support is not enabled for xfrm kernel interface`; при этом `checkconfig` проходит и unit `active` | проверять загрузку conn (`ipsec status \| grep -c '^"ikev2-cp"'`), не статус службы |
| `ipsec auto` deprecated | `WARNING: ipsec auto has been deprecated` в каждой строке вывода | пока нормально, но скрипты не должны парсить stderr как данные |

## iptables

| ловушка | почему | правильно |
|---|---|---|
| сравнение текста `iptables -S` | он печатает `-A WGIN -s 192.144.14.239/32 -p udp -m udp --dport 443 -j ACCEPT` — `-s` **до** `-p`, плюс дублированный `-m udp`. Строка, собранная руками, не совпадёт никогда | `iptables -C <chain> …` как проверка существования |
| `grep -n` по `iptables -S` для позиции прыжка | первая строка вывода — `-P CHAIN POLICY`, поэтому счётчик смещён на 1 (показывал «position 2» там, где 1) | `iptables -L <chain> -n --line-numbers` |
| идемпотентный скрипт, который сравнивает вывод | если сравнение не совпало, скрипт делает `-F CHAIN` и **обнуляет счётчики**, которые должен был беречь. Именно так `wg-ingress.sh` каждые 5 минут стирал собственный `DROP` | после починки проверять журналом («rules unchanged») и тем, что счётчик пережил прогон таймера |
| `sysctl` внутри контейнера | Docker маскарует `/proc/sys`, runc отказывается его монтировать | sysctl на хосте (`/etc/sysctl.d/99-wg-exit.conf`), проверка снаружи контейнера |

## bash

| ловушка | как проявляется | правильно |
|---|---|---|
| `set -o pipefail` + `grep -q` | `cmd \| grep -q pat` на большом выводе даёт ложный негатив: SIGPIPE убивает `cmd`, пайплайн ненулевой | читать результат в переменную (`n=$(cmd \| grep -c pat)`), как сделано в `verify.sh` |
| `pkill -f 'journalctl -u ipsec -f'` | паттерн матчится собственным shell'ом команды → убивает себя (exit 0, Signal 15, пустой вывод) | литерал в скобках: `'journalctl -uipse[c]'` |
| `$VAR` внутри awk-регистра | `sed -e "s|X|$LEFT|g"` помещает `$LEFT` в regex-константу, где она не раскрывается | передавать через `awk -v left="$LEFT"` и сравнивать полями (`$1=="src" && $2==left`), а не регэкспом |
| `journalctl -o iso` | `Unknown output format 'iso'`, фоновый наблюдатель умирает мгновенно, а уведомление приходит с кодом 0 | `-o short-iso` |

## Измерение наружу

| ловушка | факт | замена |
|---|---|---|
| `ip-api.com` по HTTPS | бесплатный тариф отвечает `{}` (по HTTP отвечает нормально: `{"countryCode":"FI","query":"2.29.96.88"}`). Chrome на Android молча апгрейдит → выглядит как сломанный туннель | `https://api.ipify.org`, `https://ipinfo.io/json` |
| «клиенты ни разу не аутентифицировались» | `grep -E 'client authenticated\|IPsec SA established'` даёт 0 на журнале, где их тысячи: pluto 5.4.1 пишет это другими словами | искать `responder established IKE SA; authenticated peer certificate 'CN=…'` |
| «pluto пишет 950 строк в час» | неверное окно: замер делался в час после reboot, куда попадают self-test-таблицы. По 14 суткам — ~1940 строк в сутки | считать длинным окном и указывать окно в выводах |
| `curl` к SSH-порту | curl парсит баннер и молчит | читать python-сокетом |
| `conntrack -L` на cloud.ru | бинарник отсутствует, `/proc/net/nf_conntrack` нет (`CONFIG_NF_CONNTRACK_PROCFS` не задан), хотя `nf_conntrack_count=215` | атрибутировать по sysfs/xfrm-дельтам и `ip route get <addr> from <pool> iif <dev>` |
| «телефон льёт трафик мимо туннеля» | enp3s0 считает и прямой, и инкапсулированный трафик; direct как разность biased вверх на overhead | `scripts/lte-sample.sh` |
| «VPN не работает, SA нет» | `ip xfrm state` в простое действительно пуст | это норма, а не поломка. Проверять загрузку conn и `Accepting new IKE connections` |

## Поле 4, а не 5

В выводе `ip xfrm state` строка вида `src <local> dst <peer> proto esp …` — адрес пира это
поле **4** ($5 — слово `proto`). В `roam-watch.sh` это давало `peer_outer NONE` при живых SA.
NAT-T порт берётся из строки `encap type espinudp sport … dport <порт>` ниже, и сравнение
порта между снапшотами отличает настоящую смену сети (новый адрес) от пересина CGNAT
(тот же адрес, новый порт) — оба на этом ядре рвут SA.
