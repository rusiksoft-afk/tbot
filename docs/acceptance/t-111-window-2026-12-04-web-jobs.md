# Окно обновления 2026-12-04: пересъём digest парой «прогон → коммит», разворот `web`/`jobs` на набор `82bcc13`, живая строка штампосборки и живой же след `integrity-check` (`T-111` R2–R7 на площадке, `ADR-040`, `ADR-042`, `TZ` §12.2, §12.7)

Дата — 2026-12-04, площадка `153.51.172.30` (`tbot.rusiksoft.ru`, 2 vCPU / 3.8 ГиБ, `/dev/vda1` 72 ГиБ).
Допуск — решение заказчика от 2026-12-04 (ask `e87673db-e7a9-4e75-aa85-586b72cfa379`, ответ на вопрос о
следующем окне обновления — `now_web_jobs`): открыть окно сегодня и переключить **только** `web` и
`jobs`. `engine` и `tgbot` в этом окне не поднимаются: их поднятие — отдельный допуск (прежний выбор
`with_platform` от 2026-12-03 закрывает живую строку `tbot_build_info` у `tgbot` именно им).
Время в протоколе — UTC. Контур состава — `sandbox` (`TBOT_CONTOUR` в `deploy/tbot.prod.env` нет,
`deploy/compose.prod.yaml` подставляет `${TBOT_CONTOUR:-sandbox}`). Значений секретов в протоколе нет:
только имена, размеры, права, digest и контрольные значения.

## 1. Наборы образов и предпосылка «оба на диске»

| Набор | Пин | Сборка | `web` | `jobs` |
|---|---|---|---|---|
| прежний (стоял на площадке до окна, он же набор отката) | `cfdb6e0` | из `753337e`, `Image 47105648665` | `sha256:3cce6e4b…7687` | `sha256:8cd67afa…b07f` |
| новый (развёрнут этим окном) | `499cdc9` | из `82bcc13`, `Image 47268177160` | `sha256:5ad7fc54…5425` | `sha256:78af5eec…b61b` |

Полные digest — в `deploy/tbot.prod.env`; они же подтверждены на площадке `docker image inspect` по
digest **до** остановки состава: новое (`5ad7fc54e491…`, `78af5eeced37…`) и откат (`3cce6e4bc4bc…`,
`8cd67afaaa31…`) — все четыре прочитались как `ghcr.io/rusiksoft-afk/tbot-{web,jobs}@sha256:…`
(`ADR-002`: откат по digest требует оба набора). `docker rmi` и `docker system prune -a` в окне не
исполнялись. Свободное место: до `pull` — 55 ГиБ свободных (24 % занято), после `pull` — 54 ГиБ
(25 %); требование ранбука «не меньше 15 ГиБ на два набора» выполнено с запасом. Строка
`images_by_digest` прод-разбора подтверждает, что все образы заданы `@sha256:…`, а локальной сборки
нет ни в одной форме.

## 2. Преддеплойные предпосылки

| Шаг | Значение замера |
|---|---|
| предпосылки окна (`ADR-040`, обёртка `scripts/dev.py deploy`) | «пин `499cdc9` (прогон Image 47268177160) собран из `82bcc13`; предыдущий пин `cfdb6e0`; образов меняется: 4 (web, engine, jobs, tgbot); пара «прогон → коммит» подтверждена, набор отката читаем из истории»; «между `cfdb6e0` и головой ревизий Alembic не добавлено — схема совпадает»; план отката печатает четыре digest прежнего пина |
| состав правки пина | `git diff --name-only 82bcc1343c9a00a2e9e57d146790f1d65838afe3..HEAD` на клоне площадки → `deploy/tbot.prod.env` (иного содержания в коммите пина нет — `ADR-040` п. 1) |
| прогоны по голове сборки и по пину | `82bcc13`: Image `47268177160` (номер 353, 04:39:31Z → 04:40:24Z) и CI `47268177120` (номер 355, 04:39:31Z → 04:44:12Z) — зелёные с первого прогона; `499cdc9`: CI `47268996136` и Image `47268996009` — зелёные |
| `secrets-setup.sh --check` | код `0`: шесть файлов состава названы по форме и правам (`db_password` 48 Б `640 root:tbot`, `db_url` 97 Б `640 root:tbot`, `ghcr_token` 40 Б `600 root:root`, `telegram_token` 46 Б `640 root:tbot`, `backup_key` 64 Б `640 root:systemd-journal`, `telegram_socks_pass` 24 Б `640 root:tbot`) |
| `keys_setup.py --check` | код `0`: `kek.json` 158 Б, `640`, владелец `0:10001`, формат 1, ключей 1 (версии: 1), активная 1, длина ключа 32 байта; прав каталога `0700` касается строка `kek_file` хозяйского входа (`ADR-041`) |
| `docker compose config --quiet` | код `0` (на старом клоне `cfdb6e0` и на новом `499cdc9`) |
| `prod_compose_check.py` | код `0`, 15 строк `OK`, «боевой состав разобран без замечаний»: лимиты памяти 2880 МиБ при потолке 3072 МиБ и CPU 4.0 при 4.0, `stop_grace_period` у `engine` 60 с, WAL-архивация (параметры, монтирование, ключ), read-only корень у всех процессов, секреты ровно там, где читаются, `deploy/tbot.prod.env` вне образа |
| хозяйский вход гейта ДО переключения | код `0`, «итог: блокирующих замечаний нет»: `secret_files`/`secret_shapes OK`, `kek_file KEK_OK`, `ca_artifact`/`ca_trust_store OK` (корень НУЦ `d26d2d0231b7c39f…`), `broker_tls OK` (обе точки, срок до 2027-08-24, 263 дн.), `perimeter_cert EXPIRY_OK` (срок до 2027-02-18 15:36 UTC, 76 дн. при пороге 14), `telegram_path OK`, `chronyd`/`chrony_enabled OK`, `clock_offset` — смещение не измерено (снимок `chronyc tracking` не подавался), `swap 4.00 GiB` + `swap_fstab` + `swappiness 10`, `resources` CPU=2 / RAM 3.82 ГиБ / диск 71.03 ГиБ (свободно 53.39 ГиБ). Единственный `warn` — `backup_copies COPIES_INCOMPLETE` (см. §5) |
| предпосылка копии (`backup.sh --check`) | код `0`, вердикт `ARCHIVE_OK`: `archive_mode=on`, `archive_timeout=600`, «ломается сейчас» — нет (заархивировано 30 сегментов, неудачных попыток 0), WAL на месте базы 7 файлов 100 663 635 Б, носитель 14 170 428 Б из потолка 21 474 836 480 Б (0 %), `pg_dump 16.4`, `gpg 2.4.4` |
| pre-deploy-копия (`--kind pre-deploy`) | создана `tbot-20261204T044806Z-pre-deploy.dump.gpg`: открытого 55 996 Б, шифртекста 26 370 Б, sha256 шифртекста `a3904ef322a3…`; открытого дампа на раздел нет (`pg_dump` сразу в `gpg --symmetric --cipher-algo AES256`, `ADR-029`); ретенция сработала по классу: лежат 3 pre-deploy (`04.12`, `03.12 12:36`, `03.12 05:25`), удалена четвёртая — `20261202T071332Z-pre-deploy` (освобождено 16 402 Б, 3 файла); всего копий 4 (daily 1, weekly 0, pre-deploy 3), 85 615 Б |
| репер схемы и сухая прогонка | штатным сервисом `migrate`: `alembic current` → `0007 (head)` (и до переключения на прежнем образе, и после — на новом); `alembic upgrade 0007:head --sql` → `BEGIN;` `COMMIT;`, то есть пустой план: новых ревизий в окне нет (`ADR-022`: следующий свободный слот — `0008`, его займёт взятая в работу `T-108`) |
| роли базы | `deploy/postgres/roles.sql` между пинами не менялся (`git diff --name-only 753337e..82bcc13 -- migrations/ deploy/postgres/roles.sql` пуст), поэтому порядок «миграции → `roles.sql` → приложение» сворачивается к первому шагу с пустым планом |
| Runtime-дифф нового набора | двадцать прикладных файлов (замер `git diff --name-only 753337e..82bcc13`, без `docs/`, `tests/`, `tasks/`, `AGENTS.md`, `.github/`): `apps/web/main.py`, `apps/web/query_params.py`, `apps/web/routes/{admin_security,admin_users,profile,sessions}.py`, `apps/web/security/sessions.py`, `apps/web/store.py`, `apps/web/ui_labels.py`, `apps/web/static/tbot.css`, шаблоны `admin_security.html`, `admin_users.html`, `base.html`, `fragments/sessions_list.html`, `profile.html`, `security.html`, `session_revoke.html`, `sessions.html`, `packages/identity/audit.py`, `packages/storage/audit_store.py`. Это читающая половина `T-111`: сеансы на странице профиля, статус 2FA и кодов, колонки списка администратора, страница журнала аудита с выгрузкой, навигация и фильтр состояния, окно очереди приглашений |

## 3. Переключение и его длительность

```
sudo sh -c 'cd /opt/tbot && docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
  --env-file deploy/tbot.prod.env up -d --wait --wait-timeout 240 web jobs'
```

Старт `04:51:38.643Z`, конец `04:51:47.009Z` — **8 362 мс** при границе политики RTO 300 с
(`ADR-002`).compose напечатал `Started` для `web` и `jobs` и `Healthy` для `postgres`, `jobs`, `web`.
После: `tbot-web-1` — `ghcr.io/rusiksoft-afk/tbot-web@sha256:5ad7fc54e491…`, `tbot-jobs-1` —
`tbot-jobs@sha256:78af5eeced37…` (оба `Up … (healthy)`), `tbot-postgres-1` и `tbot-caddy-1` —
прежние контейнеры (`Up 2 days`, `Up 13 days`), их digest не менялись: база и прокси в этом окне
не пересоздавались.

Живые строки ряда сборки (`TZ` §12.2, `ADR-042`) — читались изнутри контейнеров, значение, а не
наличие метки:

```
web  (127.0.0.1:8080/metrics): tbot_build_info{build_time="2026-12-04T04:39:44Z",
      commit="82bcc1343c9a00a2e9e57d146790f1d65838afe3", contour="sandbox",
      revision="82bcc1343c9a00a2e9e57d146790f1d65838afe3", version="0.0.0"} 1.0
jobs (127.0.0.1:9103/metrics): tbot_build_info{build_time="2026-12-04T04:39:50Z",
      commit="82bcc1343c9a00a2e9e57d146790f1d65838afe3", contour="sandbox",
      revision="82bcc1343c9a00a2e9e57d146790f1d65838afe3", version="0.0.0"} 1.0
```

`commit` совпал с полным SHA головы сборки, названной в заголовке пина, `build_time` не `unknown`,
`contour` — `sandbox` (значение контура окном не менялось). Живых строк `engine` и `tgbot` нет: эти
процессы на площадке не подняты.

Готовность процессов после переключения: `python -m packages.common.health_probe --url
http://127.0.0.1:8080/healthz --liveness` и `--url http://127.0.0.1:8080/readyz` у `web` — код `0`;
у `jobs` — `OK http://127.0.0.1:9103/healthz status=200 {"status": "alive", "app": "jobs"}`, код `0`.
Репер схемы после переключения — `0007 (head)`, `pg_isready -U tbot_app` в сети состава —
`accepting connections`.

След `живого` `integrity-check` (`ADR-026`, `ADR-034`): процесс `jobs` выполнил ежедневную проверку
при старте, счётчики `tbot_job_runs_total{job="integrity-check",state="ok"} 1.0` и
`{job="rate_bucket_purge",state="ok"} 1.0`; в журнале — `verdict: intact`, строк 121 (диапазон id
`3..123`), находок 0, заметок 0, `disk_free_percent: 75` (`57 330 077 696` из `76 267 479 040` Б),
`disk_state: ok`, `wal_archiving_state: ok`, `wal_ceiling_state: ok`. Хозяйский вход гейта ПОСЛЕ
переключения — код `0`, «итог: блокирующих замечаний нет», единственный `warn` — тот же
`backup_copies COPIES_INCOMPLETE`.

## 4. Приёмка периметра снаружи (с dev-машины)

| Адрес | Ответ |
|---|---|
| `https://tbot.rusiksoft.ru/healthz` | `200` |
| `https://tbot.rusiksoft.ru/login` | `200` |
| `https://tbot.rusiksoft.ru/profile` | `302` → `/login` |
| `https://tbot.rusiksoft.ru/admin/users` | `302` → `/login` |
| `https://tbot.rusiksoft.ru/admin/users?state=pending&page=2` | `302` → `/login` (параметры фильтра состояния и окна приняты, `ADR-049` и поправка 1) |
| `https://tbot.rusiksoft.ru/admin/security` | `302` → `/login`, а не `404`: маршрут среза `R5` (`ADR-048`) приехал на площадку |
| `https://tbot.rusiksoft.ru/admin/security?action=session.login` | `302` → `/login` (параметр фильтра принят) |

Наружный TLS-лист (рукопожатие с dev-машины, SNI `tbot.rusiksoft.ru`): `CN=tbot.rusiksoft.ru`,
издатель `Let's Encrypt, CN=YE1`, `notAfter=Feb 18 15:36:29 2027 GMT`, sha256-отпечаток
`3E:A9:75:83:27:68:B1:21:3C:EE:B4:8E:E6:D6:39:C4:A8:23:7D:65:DB:72:C5:1C:46:68:FB:67:C4:D4:E8:BE` —
тот же лист, что зафиксирован в протоколе `t-720-update-window-build-stamp.md`: сертификат и том
`caddy_data` в этом окне не трогались (повторный выпуск при лимите Let's Encrypt не понадобился).
Рукопожатие с самой ВМ (`127.0.0.1:443`, SNI боевого имени) даёт `subject=CN=tbot.rusiksoft.ru` и
тот же `notAfter` — строка `perimeter_cert` хозяйского входа согласуется с наружной пробой.

## 5. Чего это окно НЕ доказывает и что остаётся названным

- **Наружный простой в этом окне не замерялся.** Замерено внутреннее переключение — 8 362 мс;
  значения ≈6.5 с и ≈5.8 с из протокола `t-717-rollback-rto-and-deploy.md` к этому окну не
  переносятся (перенос чужого замера = подделка замера). Циклической пробы наружу во время
  переключения не вели: окно начиналось с того, что `up -d --wait` поднимает замену параллельно,
  а не с проб простоя.
- **Blue/green с двумя живыми `web` по-прежнему не измерен.** Замена делалась одним контейнером
  с пробой готовности после (`docs/runbook/deploy.md §3` п. 4).
- **Разворот версии не исполнялся** — это отдельный допуск (`T-717` исполнен 2026-12-03), и в этом
  окне он не нужен был: предпосылка «оба набора на диске» проверена, команда отката напечатана
  планом `--rollback-plan`, но переключения на `cfdb6e0` и обратно не делали.
- **Глубина отката по данным ограничена возрастом копий-основ**: `backup_copies
  COPIES_INCOMPLETE` (`warn`, код `0`): daily 1/3, weekly 0/2, pre-deploy 3/3, основы 2/2,
  глубина отката ≈2 суток, нижняя граница WAL `000000010000000000000002`. Планировщик копий на ВМ
  заводит только заказчик (`ADR-003`); в пакете ответов от 2026-12-04 заказчик оставил его ручным
  в рамках текущего контура (`docs/HANDOFF.md §4`, §1.110 позиция 8). Это названный риск
  `ADR-029` п. 35, а не «починено».
- **`engine` и `tgbot` на площадке не подняты**, их набор переснят только для согласованности пина и
  разбора состава; живых строк `tbot_build_info` у них нет, вопрос `tbot_build_info` у `tgbot`
  остаётся закрытым вместе с будущим допуском на их разворачивание (`ADR-042` поправка 1).
- **Журнальные строки учений и приёмочных записей не правились**, том `pgdata`, тома Caddy, `ufw`,
  security groups Yandex Cloud, узел B и `tbot-tunnel` не трогались; секреты, KEK и `roles.sql`
  не менялись; `telegram_token` и `ghcr_token` не ротируются (стоящее решение заказчика).

## 6. Итог

Площадка переведена на пин `499cdc9`: `web` и `jobs` исполняются на реестровых digest сборки
`82bcc13`, клон `/opt/tbot` обновлён до пина и чист, схема — `0007 (head)` без применения ревизий,
состав и права секретов зелёные, живой след `integrity-check` — `intact` (121 строка, находок 0),
наружные пробы отвечают, сертификат периметра прежний. Прежний набор `cfdb6e0` остаётся на диске и
в истории как набор отката; удаление образов запрещено. Из приехавшего на площадку содержательного
новое для пользователя — читающая половина `TZ` §9.3 пп. 4–7 в консоли: сеансы на самой странице
профиля, статус 2FA и резервных кодов, колонки «Последний вход»/«2FA»/«Telegram» со списком записей,
фильтр состояния и переходы по страницам, страница журнала аудита с фильтрами и CSV-выгрузкой
(`GET /admin/security`, `GET /admin/security/journal.csv`) и окно очереди приглашений.
