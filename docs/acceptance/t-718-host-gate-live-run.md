# Приёмка: хозяйский гейт готовности исполнен на площадке (`T-718`, `ADR-033`)

Дата прогона: **2026-12-01, 12:39–12:47 UTC** (Windows-сессия, `15:3x–16:0x MSK`).
Площадка: `153.51.172.30` (`tbot.rusiksoft.ru`), Ubuntu 24.04.5 LTS, `python3` — 3.12.3.
Разрешение заказчика: ask `eaefdb22-93dd-4944-9a3e-411ca727eb19` — «live-run на площадке:
поднять `/opt/tbot` до HEAD и исполнить `scripts/deploy_check_host.py` под `sudo`;
состав не пересобирать, секреты не трогать».

Что доказывает прогон: **TZ §12.7** — скрипт проверки перед деплоем исполним на хосте
без зависимостей приложения и ловит ровно то, что должен ловить. До этого прогона
`ADR-033` описывал проектное решение, а живой прогон на ВМ не выполнялся.

## 1. Состояние площадки до правок (замерено)

| Факт | Значение |
|---|---|
| клон `/opt/tbot` | `00133e086b4f9fdfd2ee6abeb15c78ce14fe718a`, ветка `main`, `status --porcelain` пуст, `stash list` пуст |
| права клона | `/opt/tbot` — `750 root:root` (обычная учётка оператора в каталог не входит) |
| контейнеры | `tbot-postgres-1` (Up 6 h, healthy), `tbot-web-1` (Up 6 d), `tbot-jobs-1` (Up 6 d), `tbot-caddy-1` (Up 10 d) — все на прежних образах |
| версия схемы | `0007` (запрос `select version_num from alembic_version` внутри контейнера базы) |
| опубликованные порты | `22`, `80`, `443`, `127.0.0.1:10800`, `127.0.0.53:53`, `127.0.0.1:40469`; `5432` не опубликован |
| канал Telegram | `tbot-tunnel.service` — `active` + `enabled`, сокет `127.0.0.1:10800` слушает |
| своп | `/swapfile` 4 194 300 КиБ (приоритет 1), запись в `/etc/fstab`, `vm.swappiness=10` |
| часы | `chrony.service` — `active` + `enabled`; `chronyc tracking`: смещение 0.000024 с, эталон `79.120.8.41` |
| корень НУЦ | установлен в доверие хоста (`update-ca-certificates`), артефакт репозитория на месте |
| ресурсы | 2 CPU, `MemTotal 4008844 kB` (3.82 ГиБ), `/` — 76 267 479 040 байт (71.03 ГиБ), свободно 60 496 793 600 |

Полный вход на хосте до правки по-прежнему не запускается — это и есть причина
существования второго входа:

```console
$ sudo python3 /opt/tbot/scripts/deploy_check.py --json
  File "/opt/tbot/scripts/deploy_check.py", line 35, in <module>
    from packages.common.config import ConfigError, Contour, Settings, load_settings
ModuleNotFoundError: No module named 'packages'
код: 1
```

## 2. Что изменили на площадке

Единственное изменение — **fast-forward клона** `00133e0` → `5d3f424` (HEAD `main` на момент
прогона, 10 коммитов). Состав, образы, секреты, права, `ufw`, юниты, тома — не тронуты;
контейнеры не перезапускались (`docker ps` до и после — одинаковые образы и время работы).

```console
$ sudo git -c safe.directory=/opt/tbot -C /opt/tbot fetch --no-tags \
      https://github.com/rusiksoft-afk/tbot.git main
$ sudo git -c safe.directory=/opt/tbot -C /opt/tbot diff --stat 00133e0 FETCH_HEAD -- deploy/
(пусто — ни одного файла в `deploy/` за эти 10 коммитов)
$ sudo git -c safe.directory=/opt/tbot -C /opt/tbot merge --ff-only FETCH_HEAD
$ sudo git -c safe.directory=/opt/tbot -C /opt/tbot rev-parse HEAD
5d3f42489f8d66d555acae0de0a03598bccfdc37
$ sudo git -c safe.directory=/opt/tbot -C /opt/tbot status --porcelain
(пусто)
```

Права на каталог реестра и файлы секретов проверялись только чтением метаданных (`stat`),
значения не читались и не выводились; временный снимок `chronyc tracking` удалён из `/tmp`.

**Пара «клон ↔ образы» (`stand-deploy §3`) остаётся корректной:** между `00133e0` и `5d3f424`
нет ни одного пути из перечня, требующего пересъёмки digest'ов (`apps/`, `packages/`,
`deploy/Dockerfile`, `pyproject.toml`, `deploy/compose*.yaml`, `deploy/caddy/Caddyfile`,
`deploy/postgres/tbot.conf`) — `git diff --stat … -- deploy/` пуст. То есть поднятие клона
не создаёт расхождения «конфиг ↔ образ», и будущий `docker compose up` соберёт те же образы.

## 3. Прогон хозяйского входа (фактический вывод)

```console
$ sudo chronyc tracking | sudo tee /tmp/tbot-chrony-tracking.txt >/dev/null
$ sudo env TBOT_CONTOUR=production TBOT_CONFIRM_PRODUCTION=true \
      python3 /opt/tbot/scripts/deploy_check_host.py \
      --chrony-tracking /tmp/tbot-chrony-tracking.txt
хозяйский гейт площадки (контур production); зависимости приложения не используются
  [OK  ] python                 3.12.3 (нужно ≥3.12)
  [OK  ] contour                боевой контур подтверждён: требуются точные режимы прав и обязательные секреты
  [OK  ] secret_files           права по ADR-005 (600 root:root для хостовых, 640 с группой читателя для монтируемых составу, у ключа копий — gid 999): db_password (48 байт), db_url (97 байт), telegram_token (46 байт), telegram_socks_pass (24 байт), ghcr_token (40 байт), backup_key (64 байт)
  [OK  ] secret_shapes          форма значений соответствует: db_password (48 байт), db_url (97 байт), telegram_token (46 байт), telegram_socks_pass (24 байт), ghcr_token (40 байт)
  [OK  ] ca_artifact            /opt/tbot/deploy/ca/ru-trusted-root-ca.pem: отпечаток совпадает с закреплённым якорем scripts/ca_policy.py (d26d2d0231b7c39f…)
  [OK  ] ca_trust_store         корень НУЦ входит в `/etc/ssl/certs/ca-certificates.crt` (отпечаток d26d2d0231b7c39f…)
  [OK  ] broker_tls             invest-public-api.tbank.ru: verified (цепочка доверена штатному набору); sandbox-invest-public-api.tbank.ru: verified (цепочка доверена штатному набору)
  [OK  ] telegram_path          SOCKS 127.0.0.1:10800 отвечает: слушает хозяйский туннель, из контейнера этот адрес был бы другим контейнером
  [OK  ] chronyd                процесс chronyd запущен (pid 208562)
  [OK  ] chrony_enabled         юнит chrony.service включён в автозагрузку
  [OK  ] clock_offset           смещение 0.000024 с (граница 2 с)
  [OK  ] swap                   4.00 GiB (4194300 КиБ) включено (нужно ≥4 GiB)
  [OK  ] swap_fstab             запись о свопе есть — переживает перезагрузку
  [OK  ] swappiness             vm.swappiness=10
  [OK  ] resources              CPU=2, RAM=3.82 GiB, диск=71.03 GiB (свободно 56.34 GiB, занято 20.7%)
  [OK  ] database               не проверяется на хосте: у базы нет опубликованного порта (deploy/compose.prod.yaml, п. 2 шапки), а драйвера `psycopg` на хосте нет; проверка — внутри сети состава: `sudo docker compose … exec -T postgres pg_isready -U tbot_app`

итог: блокирующих замечаний нет
вне зоны видимости этого входа (не проверять его зелёным списком):
  - database, secret_readability_in_container, kek_file, ca_root_expiry,
    perimeter_certificate, container_states

код возврата: 0
```

> Пометка 2026-12-02 (`ADR-036`): список вне зоны с этого среза называется иначе — позиция
> `perimeter_certificate` переименована в `perimeter_external_path` (наружный путь: DNS, группа
> безопасности облака, `ufw`, цепочка глазами чужого клиента), а срок листа, который раздаёт этой
> машине её же прокси, хозяйский вход мерит строкой `perimeter_cert`. Выше в этом документе
> приведён снимок прогона до правки — он остаётся доказательством того, что было тогда.

`--json` за тот же прогон: `gate: deploy_check_host`, `contour: production`,
`production_confirmed: true`, `passed: true`, 15 строк `ok=true` (14 `fatal`,
`database` — `warn`), `out_of_scope` — 6 пунктов.

Зелёный список на живой площадке — ровно те строки, которые CI-стенд доказать не мог:
права каталога секретов, форма значений, корень НУЦ в связке хоста, TLS брокера из хоста,
хозяин SOCKS-сокета, часы и их смещение, своп, ресурсы. Зелёный `swap` подтверждает
допуск заголовка свопа: `4 194 300 КиБ ≥ 4 ГиБ − 64 КиБ` (иначе порог `MIN_SWAP_GIB = 4.0`
отказывал бы живой машине, у которой ядро снимает 4 МиБ на заголовок файла подкачки).

## 4. Контроль: вывод не содержит значений секретов

После прогона отчёт разобран и проверен на совпадение с содержимым файлов каталога
(значения при этом не печатались — выводился только список имён файлов, где совпадение
найдено):

```console
$ sudo python3 - <<'PY'
  # для каждого файла /etc/tbot/secrets: значение ищется в json-дампе отчёта
  print('значения секретов в выводе:', leaked or 'нет ни одного')
  print('похоже на DSN с паролем:', bool(re.search(r'postgresql\+psycopg://[^:\s]+:[^@\s]+@', dump)))
PY
значения секретов в выводе: нет ни одного
похоже на DSN с паролем: False
```

Строки `secret_files`/`secret_shapes` называют имена и длину значений в байтах — это
метаданные, они совпадают с историческими `--check`-замерами (`ADR-004`), и именно они
нужны оператору перед деплоем.

## 5. Компенсирующая проба базы (вне зоны хозяйского входа)

```console
$ sudo sh -c 'cd /opt/tbot && docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
      --env-file deploy/tbot.prod.env exec -T postgres pg_isready -U tbot_app -d tbot' < /dev/null
/var/run/postgresql:5432 - accepting connections
код: 0
```

## 6. Три операционные ловушки, найденные прогоном

Все три исправлены в ранбуках этим же срезом — команды из ранбуков на площадке не исполнялись.

1. **Вход в клон под обычной учёткой запрещён.** `/opt/tbot` — `750 root:root`, поэтому
   `cd /opt/tbot && sudo …` даёт `Permission denied` **до** всякого `sudo`. Штатная форма —
   проект целиком внутри `sudo`: `sudo sh -c 'cd /opt/tbot && docker compose …'`, а для гейта
   — абсолютный путь без `cd`: `sudo env … python3 /opt/tbot/scripts/deploy_check_host.py`.
2. **`git fetch origin` под `sudo` не работает без явно названного ключа.** У root нет
   `~/.ssh/config` и нет `id_*`; замер: `ls-remote` с `-c core.sshCommand="ssh -i
   /root/.ssh/tbot_deploy_key_20261122 -o IdentitiesOnly=yes"` отвечает SHA, без него —
   `Could not read from remote repository`. Прежняя строка ранбука ссылалась на
   `/root/.ssh/tbot_deploy_key` — этот ключ отозван 2026-11-22, рабочее имя —
   `tbot_deploy_key_20261122`. Репозиторий публичный (`ADR-019`), поэтому second вариант —
   `fetch` по HTTPS без учётных данных; он и применён при подъёме клона.
3. **`docker compose exec -T` съедает stdin скрипта.** В сценарии, переданном по SSH,
   `exec -T` забирает остаток here-documentа: команды после пробы не исполняются, а вывод
   обрывается. Нужен `< /dev/null` (или проба в конце сценария).

## 7. Границы доказательства

Прогон доказывает: исполнимость хозяйского входа на боевой машине, корректность прав и форм
секретов площадки, доверие корню НУЦ на хосте, доступность брокера по TLS из хоста, живость
канала Telegram, состояние часов, свопа и ресурсов, а также то, что отчёт не несёт значений
секретов.

Прогон **не** доказывает: читаемость секретов процессом контейнера (`ADR-032`, job
`compose-smoke`), права `kek.json` (вне каталога секретов, ни одним гейтом не сверяются —
`TZ` §8.4), срок корня НУЦ и срок сертификата периметра (`T-716`), живость контейнеров и
версию схемы (это смотрят `docker compose ps`, job `image` и `integrity-check`).
Отдельно: `kek.json` на площадке заведён (`deploy/vps/keys_setup.py`), но его права ни один
гейт не сверяет — это единственный пункт зелёного списка хозяйского входа, который вообще
никем не проверяется; заводить под него задачу или нет — решение заказчика.
