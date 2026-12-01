# Срок сертификата TLS-периметра: как мерится, что значит краснота и что делать (TZ §12.4, `T-716`, `ADR-036`)

Применяется к периметру `tbot.rusiksoft.ru:443` (краевой прокси Caddy, `deploy/caddy/Caddyfile`,
сертификат выпускает Let's Encrypt через ACME). Документ отвечает на три вопроса: где смотреть срок,
что означает конкретный красный ответ и какие действия разрешены (`AGENTS.md`, стоп-лист по
площадке и по лимиту Let's Encrypt).

## 1. Где смотреть: три места, один порог

| Где | Что отвечает | Как выглядит зелёный ответ |
| --- | --- | --- |
| workflow `perimeter-tls` (ежедневный проб с чужой машины, `03:17 UTC`) | «что видит чужой клиент»: доверие цепочки + остаток срока | job зелёный, в артефакте `perimeter-tls.json` — `verdict: verified`, `expiry: EXPIRY_OK` |
| `python scripts/tls_trust_probe.py --host tbot.rusiksoft.ru --expect verified --min-days-left 14` | тот же вопрос, вручную, с любой своей машины | две строки: `[verified ]` и `[expiry-ok ] … срок до … (осталось N дн., порог 14 дн.)` |
| строка `perimeter_cert` хозяйского входа гейта | «какой лист раздаёт этой машине её же прокси» | `[OK ] perimeter_cert … EXPIRY_OK: срок до … (осталось N дн., порог 14 дн.)` |

Порог один — `MIN_LEAF_DAYS_LEFT = 14` в `scripts/ca_policy.py`; это то же число, что в таблице
алертов `TZ` §12.4. Порог нигде не переопределяется: в workflow, в гейте и в пробе числа нет, его
достаётся из модулей политики (контрактный тест режет литералы).

Ярусов срока четыре, они замкнуты: `EXPIRY_OK`, `EXPIRY_SOON`, `EXPIRY_EXPIRED`, `EXPIRY_UNKNOWN`
(`ADR-036`). Пятого нет, и «мы не измерили» — отдельный ярус, а не зелёный.

Опорные значения на момент среза (замер 2026-12-01, проба с dev-машины):

```text
verdict   = verified
notAfter  = Feb 18 15:36:29 2027 GMT   (≈79 суток на момент замера)
issuer    = Let's Encrypt (ACME у Caddy)
перевод   = автоматический, за 30 суток до конца срока
```

Из этого следует полезная проверка себя: остаток меньше 14 суток возможен только если **перевод
сломался** — Caddy заводит новый лист за 30 суток до конца. Значит `EXPIRY_SOON` — это не «скоро
истечёт, подождём», а «что-то мешает переводу, ищи причину».

## 2. Красная строка: что она значит и куда смотреть

| Ответ | Причина | Первое действие |
| --- | --- | --- |
| `EXPIRY_SOON` (гейт — замечание, ежедневный проб — красный) | перевод не произошёл в срок; лист ещё обслуживает | раздел 4: логи ACME у Caddy, том `caddy_data`, доступность 80/443 |
| `unverified` + в тексте `certificate has expired` | срок листа прошёл: HTTPS периметра не работает (OpenSSL обрывает рукопожатие до выдачи листа, поэтому срока мы не видим) | раздел 5 |
| `unverified` + другая причина (`unable to get local issuer certificate`, `self signed certificate`, подменённый адрес) | цепочка не проходит штатный набор доверия: нет корня в связке клиента, подмена листа, другой endpoint | раздел 6 |
| `unreachable` | рукопожатия нет вовсе: DNS, группа безопасности облака, `ufw`, или `caddy` не слушает 443 | раздел 7 |
| `EXPIRY_UNKNOWN` при `verified` | рукопожатие прошло, а срок не разобрался (чужой TLS-стек, пустое поле) | разбор: `--json` и `openssl x509 -noout -dates` по цепочке |

Важная деталь, о которой спотыкаются: **истёкший лист приходит как `unverified`, а не как
`EXPIRY_EXPIRED`**. Клиент не отдаёт сертификат, который не прошёл проверку, поэтому в выводе нет
ни даты, ни яруса `EXPIRY_EXPIRED`. Это не значит, что «срок ни при чём»: причина в тексте
 (`certificate has expired`). Ярус `EXPIRY_EXPIRED` существует в политике как страховка разбора и
путь теста с подставной датой; в гейте обе ветки красятся одинаково.

## 3. Проверка вручную (никуда не заходя и ничего не меняя)

```bash
# 1) наружная половина: доверие + остаток, той же пробой, что исполняет ежедневный job
python scripts/tls_trust_probe.py --host tbot.rusiksoft.ru --port 443 \
    --expect verified --min-days-left 14 --json

# 2) тот же ответ глазами OpenSSL (для сверки даты и выпускающего)
openssl s_client -servername tbot.rusiksoft.ru -connect tbot.rusiksoft.ru:443 </dev/null 2>/dev/null \
    | openssl x509 -noout -dates -issuer -subject

# 3) ежедневный проб вне расписания (GitHub): Actions → perimeter-tls → Run workflow
#    нужен после долгого затишья: GitHub снимает `schedule` у репозитория без коммитов 60 суток
```

Срок из пункта 2 обязан совпадать со сроком из пункта 1 до секунды: расхождение означает, что
пробы идут к разным endpoint (DNS, балансировщик, кэш), и это отдельная поломка.

На самой площадке (строка хозяйского входа; полный порядок — `docs/runbook/stand-deploy.md §8`):

```bash
sudo env TBOT_CONTOUR=production TBOT_CONFIRM_PRODUCTION=true \
    python3 /opt/tbot/scripts/deploy_check_host.py --json \
    --chrony-tracking /tmp/tbot-chrony-tracking.txt | grep -A2 perimeter_cert
```

Строка мерит `127.0.0.1:443` с SNI боевого имени. До `docker compose up` (и при остановленном
`caddy`) она красная `unreachable` — это честный ответ на вопрос «что отвечает этой машине сейчас»,
а не поломка периметра; наружную половину строка не мерит и говорит об этом списком вне зоны
(`perimeter_external_path`).

## 4. `EXPIRY_SOON`: перевод не произошёл

Порядок действий (все шаги — чтение):

1. Убедиться, что лист действительно старый, а не проба врёт: сравнение пункта 3.1 и 3.2.
2. Посмотреть, что говорит ACME:

   ```bash
   sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
       --env-file deploy/tbot.prod.env logs --since 48h caddy 2>&1 | grep -iE 'acme|certificate|obtain'
   ```

3. Проверить, что том с материалами ACME на месте и не пересоздан (в нём аккаунт Let's Encrypt и
   сертификат; удаление = повторный выпуск при лимите 5 сертификатов в неделю):

   ```bash
   sudo docker volume inspect tbot_caddy_data
   sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml ps caddy
   ```

4. Проверить проходимость challenge: `80/tcp` и `443/tcp` (`docs/acceptance/tls-edge.md`,
   `docs/runbook/yandex-sg.md`), и что DNS указывает на нужный адрес:

   ```bash
   curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' http://tbot.rusiksoft.ru/
   ss -ltnp | grep ':443'          # на ВМ: слушает ли caddy
   sudo ufw status numbered         # набор 22/tcp, 80/tcp, 443/tcp, 443/udp
   ```

5. Если логи ACME пустые, а лист старый — обычное средство: перезапуск прокси (перевод пробует
   снова при старте). `restart docker` и рестарт контейнеров — по допуску заказчика (`ADR-003`).

Чего не делать: не удалять томы `caddy_data`/`caddy_config` (аккаунт и сертификат там; лимит
выпуска), не править security group Yandex Cloud (его правит только заказчик), не добавлять
правила `ufw` сверх утверждённого набора, не снижать порог 14 суток и не «отключать» ежедневный
workflow — число и расписание относятся к контракту (`TZ` §12.4), их правка — новый ADR и решение
заказчика.

## 5. `certificate has expired`: HTTPS периметра не работает

Это аварийная ветка: панель недоступна по HTTPS, браузер показывает ошибку сертификата.

1. Зафиксировать состояние журналами (не перезапуская всё подряд):

   ```bash
   sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
       --env-file deploy/tbot.prod.env logs --since 24h caddy 2>&1 | tail -80
   ```

2. Проверить конфигурацию прокси тем же образом, что на площадке, без выпуска сертификата
   (тот же приём, что в job `prod-config`):

   ```bash
   caddy_digest=$(grep -m1 '^CADDY_DIGEST=' deploy/tbot.prod.env | cut -d= -f2)
   sudo docker run --rm --network none -v "$PWD/deploy/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
       --entrypoint caddy "caddy@$caddy_digest" \
       validate --config /etc/caddy/Caddyfile --adapter caddyfile
   ```

3. Перезапустить `caddy` (перевыпуск начинается при старте) и дождаться листа; затем повторить
   пробы пункта 3.
4. Если выпуск не произошёл — искать причину в проходимости 80/443 и в лимите Let's Encrypt
   (5 уникальных попыток выпуска на один набор имён в неделю, `AGENTS.md`). Доказательство лимита
   — текст ошибки ACME в логах; при лимите повторные попытки только сжигают окно, нужен перерыв до
   снятия ограничения.

Деплой новой версии поверх мёртвого периметра не «чинит» сертификат: `deploy_check_host.py` строкой
`perimeter_cert` на этом месте отказывает, и обходить отказ нельзя (`ADR-036`).

## 6. `unverified` не по сроку: цепочка не доверена

Возможные причины: в связке доверия клиента нет нужного корня; лист подменён (свой CN, другой
выпускающий); проба ушла не на тот endpoint (hosts-файл, прокси, кэш DNS).

```bash
# отпечаток и выпускающий того, что отдаёт периметр
openssl s_client -servername tbot.rusiksoft.ru -connect tbot.rusiksoft.ru:443 </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 -issuer -dates
# куда реально уходит имя
getent hosts tbot.rusiksoft.ru
```

Отпечатки листов Let's Encrypt меняются при каждом переводе — сверять надо выпускающего и срок, а
не отпечаток с прошлой недели. Подозрение на подмену (другой выпускающий, самоподписанный лист,
чужой адрес) — остановиться и не «обновлять сертификат»: это признак перехвата или подмены адреса, и
разбирается заказчиком. К корню НУЦ из `ADR-007` это отношения не имеет: периметр живёт на публичной
web PKI, а корень НУЦ нужен брокерскому каналу (`docs/runbook/nucc-ca.md`) — путать эти два разбора
нельзя.

## 7. `unreachable`: рукопожатия нет

```bash
getent hosts tbot.rusiksoft.ru          # DNS (OQ-2)
curl -sSI --max-time 10 https://tbot.rusiksoft.ru/healthz || echo "наружу не проходит"
ss -ltnp | grep -E ':(443|80)\b'        # на ВМ: слушает ли прокси
sudo ufw status numbered
sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml ps
```

Порядок разбора и права на правку: группа безопасности облака — только заказчик
(`docs/runbook/yandex-sg.md`), `ufw` — только утверждённый набор `22/tcp`, `80/tcp`, `443/tcp`,
`443/udp` (стоп-лист `AGENTS.md`), публикация портов — `deploy/compose.prod.yaml`.

## 8. Что здесь не является алертом

- Строка `perimeter_cert` в выводе гейта — доклад перед деплоем, не алерт (прямая оговорка
  `TZ` §12.4 про печать срока в `deploy-check`).
- Доставка сообщения с кодом `SYSTEM` по §10.3 сегодня не работает: бот `tgbot` не поднят, задача
  `T-714` открыта. Носитель алерта — красный ежедневный прогон `perimeter-tls` и письма Actions от
  него. Пока доставки нет, «тихий провал» прикрывает именно этот прогон, поэтому его расписание и
  репетицию красноты ослаблять нельзя.
- Второй независимый канал — письма Let's Encrypt о переводе: он требует ACME-почты в
  `deploy/caddy/Caddyfile` (строка `tls ops@rusiksoft.ru` закомментирована, ящик обязан дать
  заказчик). Пока ящика нет, канал отсутствует, и это открытое действие заказчику
  (`docs/HANDOFF.md` §4).

## 9. Связанные документы

- `docs/adr/ADR-036-perimeter-certificate-expiry-alert.md` — решение, уровни вердиктов, почему два
  носителя и почему `EXPIRY_SOON` не блокирует деплой;
- `docs/adr/ADR-033-host-gate-without-app-dependencies.md` (поправка) — что входит в зону
  хозяйского входа и что в ней осталось вне зоны;
- `docs/runbook/stand-deploy.md §8` — порядок запуска хозяйского входа на площадке;
- `docs/acceptance/tls-edge.md`, `docs/runbook/yandex-sg.md` — наружная половина периметра;
- `docs/runbook/nucc-ca.md` — корень НУЦ для брокерского канала (другой разбор, не периметр);
- `TZ` §12.4 (строка алертов, код `SYSTEM`), §10.3 (коды оповещений), §8.3 (параметры TLS).
