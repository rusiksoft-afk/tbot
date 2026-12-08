# Деплой на рабочую ВМ: порядок шагов (`T-712`, `T-713`, `ADR-001`, `ADR-003`)

Площадка одна и она боевая (`docs/adr/ADR-001-stand-is-prod-vm.md`), поэтому порядок здесь — часть
безопасности: сначала то, что можно проверить без запуска (разбор состава, digest, права секретов),
потом запуск одного среза (`postgres` + `web` + `caddy`), потом приёмок.

Площадка с 2026-12-08 — `45.81.255.153`, боевое имя `bot-trading.ru` (`docs/adr/ADR-083`); прежняя
машина выведена из боя, и все команды ниже адресованы новой. Вход на неё — `root` (решение
заказчика `keep_password_auth`: отдельного пользователя с `sudo` на этой машине нет, парольный
вход не отключён, публичный ключ dev-машины добавлен вторым способом). Норма `ADR-003 §3` («в
группу `docker` не добавлять, сокет не перенастраивать») выполняется в форме «команды исполняются
от `root`»; там, где команда написана с `sudo`, она остаётся верной и читается одинаково при
обоих способах входа.

Рабочий каталог: `/opt/tbot` (корень репозитория). Команды compose — из него же.

## 1. Готовность: что обязано быть зелёным до первого запуска

| # | Условие | Чем проверяется |
| --- | --- | --- |
| 1 | Площадка подготовлена (пакеты, время, диск, swap, сертификаты НУЦ) | `python3 scripts/prod_bootstrap_check.py` — `docs/acceptance/prod-bootstrap.md` |
| 2 | `ufw` = deny incoming + `22/tcp`, `80/tcp`, `443/tcp`, `443/udp` | `sudo ufw status verbose` — `docs/acceptance/prod-firewall.md` |
| 3 | Секреты лежат, права правильные | `sudo bash deploy/vps/secrets-setup.sh --check` — `docs/runbook/secrets-on-host.md §3` |
| 3.1 | Файл ключей TOTP лежит, права и владелец правильные (нужен для `R4c`; поднимать состав он не мешает, но преддеплойный гейт в боевом контюре отказывает строкой `kek_file` — `ADR-041`) | `sudo python3 deploy/vps/keys_setup.py --check` — `docs/runbook/kek-keys.md §3`; та же норма — строка `kek_file` у `scripts/deploy_check_host.py` (§8) |
| 4 | Digest'ы в `deploy/tbot.prod.env` соответствуют последнему зелёному `Image` | `docs/runbook/ghcr-pull.md §2` |
| 5 | Разбор состава зелёный на **этой** машине (compose тут `2.40.3`, в CI `v5.1.3`) | шаги 3 и 4 ниже |
| 6 | Репозиторий разобран CI: `prod-config`, `compose-smoke`, `tests`, `quality` | `gh run list --repo rusiksoft-afk/tbot --branch main` |

Если пункт 3 или 4 красный — деплой не начинается: `up -d` с пустым секретом или без образа даёт не
ошибку подготовки, а полуживой контур.

## 2. Клон репозитория на площадку

Репозиторий с 2026-11-22 **публичный** (`docs/adr/ADR-019`), и с 2026-12-08 канал клона —
**анонимный HTTPS** (решение заказчика `anon_https`, `docs/adr/ADR-083` п. 4): право чтения
публичного репозитория не даёт ничего лишнего, а deploy-ключ — это ещё одна пара ключей на
площадке, которую надо заводить, хранить и отзывать. На новой машине deploy-ключа **нет**: замер
2026-12-09 — в `/root/.ssh` лежат только `authorized_keys` и его копия от 2026-12-08.
Запрет прежней половины абзаца остаётся в силе: токен в URL (`https://<token>@github…`) попал бы
в `.git/config`, в argv и в логи.

```bash
sudo install -d -m 750 /opt/tbot
# проверка, что канал чтения работает без ключа и без токена (answer: SHA головы main)
git ls-remote https://github.com/rusiksoft-afk/tbot HEAD
sudo git clone https://github.com/rusiksoft-afk/tbot.git /opt/tbot
cd /opt/tbot && git log --oneline -1
# обновление клона перед сверкой хэша с дайджестами (`/opt/tbot` — 750 root:root)
sudo git -C /opt/tbot pull --ff-only
sudo git -C /opt/tbot remote -v          # origin обязан быть https://github.com/rusiksoft-afk/tbot.git
```

Замер 2026-12-09 на новой площадке: `origin` — `https://github.com/rusiksoft-afk/tbot.git`,
анонимный `git ls-remote` из самой машины отдаёт голову `main`, клон — `main...origin/main`.

**История канала клона (прежняя машина, выведена 2026-12-08 — `docs/adr/ADR-083`).** Абзацы ниже
описывают прежнюю площадку и её deploy-ключи: на новой машине ключ не заводится, а запись
`prod-vm-tbot-2026-11-22` в списке deploy keys репозитория обязан отозвать заказчик (позиция
`docs/HANDOFF.md §4` п. 3). Отзывы прежних значений — действие заказчика; приватная половина
уничтожена вместе с машиной.

**Статус на 2026-11-22 (ротация после перехода в публичный режим, `ADR-019`):** ключ от 2026-11-20 **отозван**: запись deploy key удалена из репозитория агентом по решению заказчика о ротации (ask `1dc0e2a8-b664-458e-ab28-6b8b06be17fb`). Рабочий файл на ВМ — `/root/.ssh/tbot_deploy_key_20261122` (600 `root:root`, `.pub` 644), в репозитории — deploy key `prod-vm-tbot-2026-11-22` (id `170741500`) с `read_only=true`, отпечаток `SHA256:IyvhuQQybp8m2dtinPdw/dAUw1EAz9dvidK/ninEj90`. Прежний deploy key `prod-vm-tbot` (id `170553844`, отпечаток `SHA256:bYb6ZnLlpjbjQoAG3GomNid/zWuRgL0yXvr8N6KVYxI`) удалён, проба им после отзыва даёт `Permission denied (publickey)` — это и есть доказательство отзыва. Файлы прежнего ключа сохранены на ВМ как `tbot_deploy_key{,.pub}.revoked-20261122`: отозванная приватная часть бесполезна, публичная нужна для сопоставления отпечатка в приёмке. Процедура целиком — `docs/runbook/secret-rotation.md` §4. Абзац «Статус на 2026-11-20» ниже описывает историю, а не рабочее состояние.

**Статус на 2026-11-20:** ключ уже создан на ВМ (`/root/.ssh/tbot_deploy_key` 600 root:root,
`.pub` 644), пересоздавать его нельзя — публичная часть будет добавлена заказчиком как deploy key
и повторная генерация рассинхронизирует её с GitHub. Замеренные значения:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINLDO6mbx5f5R1gtTC3wqbVygUWDXHuUpMnRbKGe7MpX deploy-key/tbot-vm-2026-11-20
отпечаток: SHA256:bYb6ZnLlpjbjQoAG3GomNid/zWuRgL0yXvr8N6KVYxI
```

`known_hosts` для `github.com` на ВМ **уже есть** — запись добавлена probe-сеансом 2026-11-20 с
`StrictHostKeyChecking=accept-new`. До этого её не было, и это была реальная причина падения
неинтерактивного клона: `git` спрашивает подтверждение ключа хоста и в неинтерактивном прогоне
отказывается. Если ключ хоста в известном каталоге появится другим (смена балансировщика GitHub),
клон упадёт с `HOST KEY CHANGE` — править запись надо вручную, а не «принимать снова вслепую».

**Замер 2026-11-20 14:05:** deploy key добавлен заказчиком и **работает** — но только при явном
`-i /root/.ssh/tbot_deploy_key -o IdentitiesOnly=yes`: без них ssh предлагает только
`/root/.ssh/id_*` (их нет) и отвечает `Permission denied (publickey)`. Первая проба без
ключей дала ложный вывод «ключ не добавлен» — это ловушка, а не состояние площадки. Порядок на этом этапе: заказчик добавляет
публичную часть как read-only deploy key → агент делает `sudo git clone` и дальше идёт по
ранбуку. Секретов на площадке тоже ещё нет (`--check` красный по четырём файлам), но скрипт
ввода уже лежит на ВМ как `/tmp/secrets-setup.sh` с совпадающей контрольной суммой
(`sha256:89005d59c960c1733b3b5dc14512bef6927443414552d30f4c98791013e3370b`), так что секреты
можно завести до клона.

**Замер 2026-11-20 14:23 UTC:** клон подтянут до `f67ab76` (`sudo git -C /opt/tbot pull --ff-only`,
дерево чистое; команда в скобках неполная — `pull` требует явного ключа, см. абзац ниже). Грабля, из-за которой первая попытка выглядела как «репозиторий сломан»:
`/opt/tbot` — 750 `root:root`, и под `rusiksoft` в него нельзя войти: `cd /opt/tbot` →
`Permission denied`, а следом `git` отвечает `not a git repository`. Правильный порядок для
не-root-сессии: `sudo git -C /opt/tbot …` и абсолютные пути ко всем файлам (`sudo bash
/opt/tbot/deploy/vps/secrets-setup.sh`, `sudo python3 /opt/tbot/scripts/…`). Git-операции на ВМ требуют того же ключа, что и клон: `sudo git -C /opt/tbot -c core.sshCommand="ssh -o
IdentitiesOnly=yes -i /root/.ssh/tbot_deploy_key" pull --ff-only` — замер 2026-11-20 15:10 UTC:
без `-c core.sshCommand` `pull` отвечает `git@github.com: Permission denied (publickey)`,
потому что в `/root/.ssh` нет `config` и ключ по умолчанию не предлагается.
`sha256sum` скрипта ввода на ВМ — `b8266865bcb5f0672224c8a4589af114f767cfa1b6afcd9b95457bed52f9191f`,
совпадает с репозиторной версией. После правки заголовка скрипта по ADR-004 (2026-11-20, только
комментарии) репозиторная версия — `5499b18679ea466aab06f23322beb17bb30dff8cff44dfcfa57adb04f7fe7f35`:
перед сверкой нужен `sudo git -C /opt/tbot -c core.sshCommand="ssh -o IdentitiesOnly=yes -i
/root/.ssh/tbot_deploy_key" pull --ff-only`.
**Замер 2026-11-20 15:10 UTC:** клон подтянут до `4f837b0`; `sha256sum` скрипта на ВМ =
`5499b18679ea466aab06f23322beb17bb30dff8cff44dfcfa57adb04f7fe7f35` — совпал с репозиторной
версией после правки заголовка по ADR-004; `--check` уже на новой версии скрипта: четыре `OK`
(`db_password` 48, `db_url` 93, `telegram_token` 46, `telegram_socks_pass` 24) и `FAIL`
по `ghcr_token`, код 1; `prod_bootstrap_check.py` → `ГОТОВО` (диск 71.03 ГиБ, свободно
63.66 ГиБ). CI на `4f837b0` — 9 job'ов `success` (run 44760258594), включая `gitleaks`.

**Актуальный `sha256sum` скрипта ввода (2026-11-20, ADR-005):**
`ee9c4b208380a67b2c89b43a5397aa5712ba4f3a075f6423e3b8fc8b8359b610` — в скрипте появились политика
прав (`CONTAINER_GID`, `apply_policy`) и режим `--remed`. Прежние значения (`b8266865…9191f` и
`5499b18679…fe7f35`) остаются в тексте как история: сверять надо актуальное, и для этого клон
обязан быть подтянут (`sudo git -C /opt/tbot pull --ff-only`, выше).

Проверка, что клон соответствует ожидаемому commit: хеш из `git log --oneline -1` обязан совпадать
с commit, из которого собраны digest'ы в `deploy/tbot.prod.env` (иначе на площадку поедет чужой
конфиг при своих образах). Разрешённое исключение замерено 2026-11-20 14:21 UTC: набор собран из
`1ce4be6`, клон — `f67ab76`, а `git diff --name-only 1ce4be6..f67ab76` даёт только `.github`,
`deploy/tbot.prod.env`, `deploy/vps/secrets-setup.sh`, `scripts/deploy_check.py`, тесты и
документы — ни одного пути из перечня ниже, значит образы собирались из того же кода.

Если пересъёмка не делана, а различия затрагивают `apps/`, `packages/`, `deploy/Dockerfile`,
`pyproject.toml`, `deploy/compose*.yaml`, `deploy/caddy/Caddyfile` или `deploy/postgres/tbot.conf`,
деплоить такой набор нельзя: нужна пересъёмка digest'ов прямо перед деплоем.

Ситуация, которая возникла прямо сейчас: HEAD `main` ушёл вперёд (`d2a19fc` — правки только
документов и `deploy/tbot.prod.env`), а закреплённый набор собран из `b235d29`. Прямой проверки
«хеш == commit дайджестов» для этого не выдерживает, и правильно поступить не «закрывать глаза», а
сделать пересъёмку набора прямо перед деплоем одним коммитом (`docs/runbook/ghcr-pull.md §2`):
клон обновляется до этого коммита, и дальше хеш снова обязан совпадать. Если пересъёмка уже
сделана и с неё не менялся код (`apps/`, `packages/`, `deploy/Dockerfile`, `pyproject.toml`,
`deploy/compose*.yaml`), деплоить можно и предыдущий закреплённый набор — он собирается из того же
кода, просто с другими метками слоёв.

## 3. Разбор состава на площадке (без запуска)

```bash
cd /opt/tbot
sudo docker compose version
sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
  --env-file deploy/tbot.prod.env config --quiet
sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
  --env-file deploy/tbot.prod.env config --format json | python3 scripts/prod_compose_check.py
```

`config --quiet` — проверка, что overlay в этой версии compose сливается вообще; вторая команда —
17 проверок разобранной модели (поры, digest, сети, секреты, лимиты, `read_only`, три проверки архивации WAL — `ADR-029` `R2c`).
Ожидается
`OK` по всем строкам и код возврата `0`; при `FAIL` деплой останавливается, а вывод
`docker compose config` без `--quiet` прикладывается к разбору.

Проверка перед запуском обязательна именно на площадке: CI проверяет разбор своей версией compose,
а правила слияния overlay между версиями различаются (`docs/acceptance/tls-edge.md §5`).

**Замер 2026-11-20 14:10 (compose площадки 2.40.3):** этот шаг проходит с exit 0 и 13/13
замечаний нет даже тогда, когда `/etc/tbot/secrets` пуст. У compose v5.1.3 (CI-раннёр) поведение
другое — там `config` требует существования файлов, и в job `prod-config` создаются пустышки.
Значит зелёный `config` на площадке не заменяет проверку секретов: перед `up` обязателен
`sudo bash /opt/tbot/deploy/vps/secrets-setup.sh --check` — с 2026-11-20 он отвечает и за форму
значений, и за пятый файл состава (`telegram_socks_pass`). Копию скрипта в `/tmp` использовать
нельзя: она старше репозитория и принимает значения любой формы (замер sha256
`89005d59…3370b` против `b8266865…9191f` в репозитории).

**Переснято 2026-11-20 14:22 UTC на HEAD `f67ab76`** (compose тот же — 2.40.3): `config --quiet` →
exit 0, `config --format json | python3 scripts/prod_compose_check.py` → 13/13 `OK`,
«ГОТОВО: боевой состав разобран без замечаний». Там же ещё раз подтверждён пункт 1 готовности:
`sudo python3 /opt/tbot/scripts/prod_bootstrap_check.py` → `ГОТОВО`, exit 0, `clock_offset`
0.000068 с. Отдельная грабля этого пункта: снимок `chronyc tracking` нельзя сохранять под
фиксированным именем `/tmp/chrony-tracking.txt` — если такой файл остался от прошлого замера,
`sudo tee` его не перезапишет, и проверка часов молча прочитает **старый** снимок (первый прогон
дал 0.001092 с именно так). Имя снимка — уникальное, например `/tmp/tbot-chrony-$(date +%s).txt`.
А вот `--check` по тому же каталогу секретов красный: четыре `FAIL` (три значения не по форме,
нет `telegram_token`) и один `OK` (`telegram_socks_pass`), код 1. При красном `--check` ранбук
останавливается здесь, а не на §5: `up` с мусорным `db_url` даёт полуживой контур вместо
отказа подготовки.

## 4. Образы: вход в реестр и pull по digest

Логин через stdin: значение не попадает ни в argv, ни в историю, ни в лог
(`docs/runbook/secrets-on-host.md`).

```bash
sudo sh -c 'docker login ghcr.io --username <логин_владельца_токена> \
  --password-stdin < /etc/tbot/secrets/ghcr_token'
sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
  --env-file deploy/tbot.prod.env pull
sudo docker images --digests | grep -E 'tbot|postgres|caddy'
```

**Замер 2026-12-02: прежняя форма отказывала.** Перенаправление
`--password-stdin < /etc/tbot/secrets/ghcr_token` осталось снаружи от `sudo`, поэтому его
выполняет не-root оболочка, а файл — `600 root:root`:
`bash: line 3: /etc/tbot/secrets/ghcr_token: Permission denied`.
Опасность в том, что `pull` после такого отказа всё равно проходит — на сохранённых в
`/root/.docker/config.json` кредсах прежнего входа, поэтому отказ выглядит как «строка
ранбука необязательна», а через несколько недель — как загадочный `denied`. Рабочая форма —
редирект **внутри** `sudo sh -c` (см. блок выше): на площадке она даёт `Login Succeeded`.
Значение по-прежнему не попадает ни в `argv`, ни в историю, ни в логи (`ADR-004`).
Тот же корень у второй ловушки: `docker compose` резолвит относительные `-f` и `--env-file`
от текущего каталога, а в `/opt/tbot` под учёткой оператора не войти (§2, §5) — отсюда
`open /home/rusiksoft/deploy/compose.prod.yaml: no such file or directory` и
`couldn't find env file: /home/rusiksoft/deploy/tbot.prod.env`. Лечится тем же порядком:
весь проект целиком внутри `sudo sh -c 'cd /opt/tbot && docker compose …'`.

`<логин_владельца_токена>` — имя учётной записи, выпустившей токен (для пакетов организации токен
участника работает с **своим** логином, а не с именем организации). Собранный набор digest обязан
совпасть со значениями в `deploy/tbot.prod.env` — это и есть доказательство, что на площадку
приехали те же образы, что проверял CI.

Свободное место перед pull: `df -h /var/lib/docker` — не меньше 15 ГиБ свободных (два набора
образов нужны одновременно: откат по digest, `ADR-002`).

## 5. Миграция, затем запуск первого среза

**До первой команды раздела — привести права файлов секретов (ADR-005).** Если каталог создан до
2026-11-20, все файлы лежат в `600 root:root`, и процесс контейнера под `uid/gid 10001` свои секреты
не прочитает: первый `run --rm migrate` даёт `PermissionError: [Errno 13] Permission denied:
'/run/secrets/db_url'` при полностью зелёном `--check`. Приводка прав ничего не меняет в значениях:

```bash
sudo bash /opt/tbot/deploy/vps/secrets-setup.sh --remed
sudo bash /opt/tbot/deploy/vps/secrets-setup.sh --check
```

**Файл ключей TOTP (`/etc/tbot/keys/kek.json`).** Состав монтирует его в `web` (`secrets: kek_file`).
Отсутствующий файл запуску не мешает: compose площадки (`2.40.3`) не требует, чтобы
файловые секреты существовали, — в отличие от compose CI-раннёра (`v5.1.3`, §3), где шаг создания
секретов стоит обязательным. Пока привязки TOTP нет в интерфейсе (`R4c`), приложение ключ не читает,
и деплой не падает. Оставлять площадку без файла всё равно нельзя: «панель не создаёт привязку»
появится в момент, когда `R4c` заработает, а значение ключа задним числом уже не создать — привязки,
зашифрованные первым значением, читаются только им.

```bash
sudo python3 /opt/tbot/deploy/vps/keys_setup.py --check    # зелёный вердикт = файл готов
```

Красный по правам — `--remed` (значения не трогаются). Файла нет — создание описано в
`docs/runbook/kek-keys.md §3`; перезапись существующего означает потерю уже зашифрованных привязок.

```bash
# в `/opt/tbot` под учёткой оператора не войти (`750 root:root`, §2), поэтому смена
# каталога — внутри `sudo`; относительные `-f` и `--env-file` compose резолвит от cwd,
# поэтому порядок «`cd /opt/tbot`, а потом `sudo …`» не работает (замер 2026-12-02 — см. §4).
# `< /dev/null` обязателен: `run` и `exec -T` забирают остаток here-document'а, когда
# сценарий передан по SSH (замер 2026-12-02: из-за этого `backup.sh --check` проглотил
# остаток сценария, а pre-deploy-копия в первой попытке не создалась). Дело не в словах
# `run`/`exec`: хозяйские скрипты площадки (`backup.sh`, `restore-verify.sh`, `keys_setup.py`)
# читают stdin точно так же, и без редиректа молча съедают следующий шаг сценария.
COMPOSE="cd /opt/tbot && docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml --env-file deploy/tbot.prod.env"
sudo sh -c "$COMPOSE up -d postgres" < /dev/null
sudo sh -c "$COMPOSE ps postgres" < /dev/null          # ждать healthy, не up
sudo sh -c "$COMPOSE run -T --rm migrate" < /dev/null  # alembic upgrade head
sudo sh -c "$COMPOSE up -d web caddy" < /dev/null
sudo sh -c "$COMPOSE ps" < /dev/null
```

Порядок не косметический: `migrate` до `web` иначе первая же миграция накладывается поверх
одновременного старта панели, а `caddy` последним — выпуск сертификата Let's Encrypt идёт через
`http://bot-trading.ru/.well-known/acme-challenge/`, и порт 80 обязан отвечать уже после старта.

**`up -d postgres` нельзя делать раньше финальных секретов.** compose передаёт базе
`POSTGRES_PASSWORD_FILE: /run/secrets/db_password` (`deploy/compose.yaml`, сервис `postgres`), а
образ читает этот файл только при `initdb` — пароль роли остаётся в томе `pgdata` навсегда.
Поднять базу с негодным паролем, а потом перезалить `db_password` — значит получить `migrate` с
отказом аутентификации; правка файла секрета ничего не меняет, а единственный ремонт — новый том,
то есть потеря данных. Поэтому `--check` (§3) обязан быть зелёным до первой команды этого раздела,
а проверку «состав поднимается после `systemctl restart docker`» делают уже на рабочей базе.

Первый выпуск сертификата — отдельная точка риска: у Let's Encrypt лимит 5 выпусков на домен в
неделю, а сертификат живёт в томе `caddy_data`. Прежде чем удалять том, см. `ADR-002` и
`docs/acceptance/tls-edge.md`.

**Контур первого среза — `sandbox`** (замер на площадке 2026-11-20 14:29 UTC, compose 2.40.3 с
`--env-file deploy/tbot.prod.env`): разобранный состав подставляет всем процессам
`TBOT_CONTOUR: sandbox` и `TBOT_CONFIRM_PRODUCTION: "false"`, потому что в
`deploy/tbot.prod.env` этих переменных нет, а `deploy/compose.prod.yaml` задаёт их как
`${TBOT_CONTOUR:-sandbox}` и `${TBOT_CONFIRM_PRODUCTION:-false}`. Следствия: (1) требование
TZ §14.7 шаг 3 — бэкапы и WAL-архив (T-702) до первого **боевого** запуска — этот срез не
блокирует, но и торговать он не будет: это панель, база и прокси; (2) включение `paper` или
`production` — отдельный шаг с явным `TBOT_CONTOUR` в env-файле, а для `production` ещё
`TBOT_CONFIRM_PRODUCTION=true` и закрытая T-702, иначе `check_contour` в образе не пропустит старт.

`engine` и `tgbot` в первый срез не входят: контуры `paper`/`production` включаются отдельно (`TBOT_CONTOUR`, `TBOT_CONFIRM_PRODUCTION`), торговля — только после приёмки периметра (§14 TZ). `jobs` поднят 2026-11-24 отдельно: секретов брокера он не читает, торговлю не включает, а нужен для ежедневной `integrity-check` (§8.7, `ADR-026`) и чистки протёкших окон счётчика (§8.3) — см. §13

## 6. Приёмка периметра и TLS (снаружи, с dev-машины)

```bash
curl -sS -o /dev/null -w 'healthz=%{http_code}\n' https://bot-trading.ru/healthz
curl -sS -o /dev/null -w '%{http_code} -> %{redirect_url}\n' http://bot-trading.ru/
curl -sS -o /dev/null -w '%{http_code} -> %{redirect_url}\n' https://www.bot-trading.ru/
openssl s_client -connect 45.81.255.153:443 -servername bot-trading.ru -tls1_2 </dev/null
openssl s_client -connect 45.81.255.153:443 -servername bot-trading.ru -tls1_1 </dev/null   # обязан отказать
sudo ss -lntp 'sport = :80 or sport = :443'      # на площадке: слушатель только у docker-proxy
```

`/healthz` принимает только `GET`: `curl -sSI` (это `HEAD`) даёт `405` с заголовком `Allow: GET` —
это не отказ периметра, а метод запроса. Замер 2026-12-09 на новой площадке: `healthz=200`,
`http` — `308` на `https`, `www` — `301` на голое имя.

Ожидаемый набор заголовков на `https`-ответе: `strict-transport-security: max-age=63072000;
includeSubDomains`, CSP из TZ §8.3, `x-content-type-options: nosniff`, `x-frame-options: DENY`,
`referrer-policy: same-origin`, `permissions-policy`, `cache-control: no-store`; заголовка `Server`
нет. Редирект с `http` — `308` на `https` (не `301`: метод и тело обязаны сохраниться).

Сертификат: выпускатель `Let's Encrypt`, SAN ровно одно имя — голое. `www` получает **отдельный**
лист с отдельным SAN (замер 2026-12-08, `docs/adr/ADR-083` §7: выпущено два листа, срок до
2027-03-08); мерит периметр daily-job и хозяйский вход по голому имени (`ADR-036`):

```bash
echo | openssl s_client -connect 45.81.255.153:443 -servername bot-trading.ru 2>/dev/null \
  | openssl x509 -noout -issuer -subject -ext subjectAltName -dates
```

Срок этого сертификата контролируется не ручным `openssl`, а двумя носителями (`ADR-036`,
строка алертов `TZ` §12.4): ежедневным прогоном workflow `perimeter-tls` (проб публичного
имени с чужой машины; имя, порт и порог 14 суток читаются на лету из `deploy_policy.py` и
`ca_policy.py`) и строкой `perimeter_cert` хозяйского входа гейта (§8 ниже — срок листа,
который раздаёт этой машине её же прокси). Порядок действий при красном ответе и разбор
причин — `docs/runbook/tls-perimeter-cert.md`.

HTTP/3 (после того как `443/udp` подтверждён в SG и `ufw`, `ADR-003 §5`). Доказательство — живой
UDP-слушатель, а не заголовок `Alt-Svc`: `Alt-Svc` появляется и тогда, когда QUIC никто не слушает
(так и было на площадке до `ba6d687`, см. §11). `curl` без nghttp3 здесь бесполезен, поэтому проба —
QUIC Initial с заведомо неизвестным version: сервер обязан ответить Version Negotiation.

```bash
# площадка: слушатель обязан быть и v4, и v6
sudo ss -lntup | grep ':443'          # нужен и tcp, и udp
# dev-машина (любой python, без nghttp3): ждём ~35-байтный ответ с version_field=0
.venv/Scripts/python.exe - <<'PY'
import socket, os
dcid, scid = os.urandom(8), os.urandom(8)
pkt = bytearray([0xC0]) + (0x0a0a0a0a).to_bytes(4, 'big')
pkt += bytes([8]) + dcid + bytes([8]) + scid + b'\x00\x00\x00\x00' + os.urandom(1179)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(bytes(pkt), ('45.81.255.153', 443))
try:
    d, _ = s.recvfrom(4096)
    print('quic_reply=', len(d), 'VN=', int.from_bytes(d[1:5], 'big') == 0)
except Exception as e:
    print('quic_reply=FAIL', type(e).__name__)   # ConnectionResetError = UDP/443 не публикуется
PY
# альтернатива, если curl собран с HTTP/3:
curl -sS -o /dev/null -w '%{http_code}\n' --http3 https://bot-trading.ru/healthz
```

Замер 2026-11-20 16:41 UTC на **прежней** машине: `quic_reply= 35 VN= True`; до исправления
публикации — `ConnectionResetError` (ICMP port unreachable). На новой площадке публикация
`443:443/udp` входит в утверждённый набор брандмауэра, а `Alt-Svc: h3=":443"` отвечает на обоих
именах (замер 2026-12-09).

Журнал прокси: `sudo docker logs tbot-caddy-1` (имя контейнера на площадке — с префиксом состава,
просто `caddy` его не находит) — в строках доступа query-параметры `token`, `key`, `sig` и
заголовок `X-Api-Key` обязаны быть `REDACTED` (TZ §8.4). Проверить можно на своём же запросе с
фиктивным токеном в query: значение в логе найтись не должно.

## 7. Устойчивость и откат

- **Список сервисов в `up` — обязателен.** Голый `docker compose … up -d` поднимает **весь** состав,
  включая `engine`, `jobs` и `tgbot`. Замер 2026-11-20 16:56 UTC: после `down` + `up -d` без списка
  сервисов `engine` и `jobs` оказались `healthy` (без секретов брокера они просто работают
  вхолостую, и это выглядит как успех), а `tgbot` ушёл в цикл рестартов из-за дефекта SOCKS-схемы
  (`docs/acceptance/tg-egress.md §4.1`). Первый срез — `up -d postgres`, потом `run --rm migrate`,
  потом `up -d web caddy`; остальные сервисы поднимаются только по своим задачам (`T-009`/`M1`,
  `T-714`) и после их приёмки.
- Замер RTO на известном хорошем наборе digest (`down` без `-v` → `up -d` → все `healthy`):
  `down_seconds=2`, `up_to_healthy_seconds=16`, `total_rto_seconds=18` — в пределах заявленных
  в `ADR-002` ≤5 мин. Том `tbot_pgdata` переживает `down` (он и после `down` в списке томов),
  `-v` не используется никогда: он удаляет тома, включая базу.
- `sudo systemctl restart docker` (требует согласия оператора: контейнеры перезапустятся) — состав
  обязан подняться сам (`restart: always`), том `caddy_data` переживает перезапуск, сертификат
  остаётся. Замер 2026-11-20 16:41 UTC: три контейнера `healthy` через 6 с, `notBefore` сертификата
  не изменился (повторного выпуска ACME не было, лимит не потрачен).
- Ребут ВМ — только по отдельному согласованию (учения §13.5 TZ). Выполнен 2026-11-20 17:09:54 UTC в
  согласованном окне (ask `5087f489`): загрузка в 17:10:33, ssh доступен в 17:10:55, простой наружного
  HTTPS ≈60 с. `docker.service` `enabled` и `restart: always` сделали своё: состав поднялся сам, `web`
  и `caddy` стали `healthy` без ручных команд, `notBefore` сертификата не изменился (ACME не
  перевыпускался), тома целы, `tbot-tunnel` `active`. Проверить после ребута
  `sudo docker compose ... ps`, наличие слушателя на 80/443 (и udp — §11), выпуск сертификата не
  требуется заново.
- **`stop` не переживает перезапуск docker и ребут:** контейнеры с `restart: always` поднимаются снова.
  После ребута 17:10 `engine`/`jobs`/`tgbot`, остановленные ранее через `compose stop`, снова работали
  (а `tgbot` — в цикле рестартов, §4.1 приёмки `tg-egress`). Если часть состава ещё не принята, её надо
  убирать (`compose rm -f -s engine jobs tgbot`), а не останавливать: убранные контейнеры не вернутся
  до следующего `up -d`.
- Границу TLS нельзя проверять «просто» `openssl s_client -tls1_1`: клиент OpenSSL 3.x отказывает сам
  (`no protocols available`), и проверка становится ложно-зелёной. Способ с `OPENSSL_CONF` — в
  `docs/acceptance/tls-edge.md §9.2`.
- Откат по версии: в `deploy/tbot.prod.env` предыдущий набор digest лежит в истории git
  (`docs/runbook/ghcr-pull.md §2`). Форма — прочитать значения набора из истории без движения
  клона и переключиться этим env-файлом со списком сервисов (RTO ≤5 мин по `ADR-002`):

  ```bash
  sudo sh -c 'git -C /opt/tbot show <пин отката>:deploy/tbot.prod.env > /var/tmp/tbot-rollback.env'
  diff <(sudo git -C /opt/tbot show HEAD:deploy/tbot.prod.env | grep -E 'POSTGRES_DIGEST|CADDY_DIGEST') \
       <(grep -E 'POSTGRES_DIGEST|CADDY_DIGEST' /var/tmp/tbot-rollback.env)   # обязан быть пустым
  sudo sh -c 'cd /opt/tbot && docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
      --env-file /var/tmp/tbot-rollback.env up -d --wait --wait-timeout 240 web jobs' < /dev/null
  ```

  `checkout` клона на коммит-пин посреди окна не делается: клон начинает отставать от задеплоенного
  набора — ровно то расхождение, которое сторожит §2. Данные при этом не трогаются: том `pgdata`
  не удаляется ни при каком откате, `down` (тем более `-v`) в откате по версии не участвует.
- **Живой разворот формы выше исполнен 2026-12-03** (допуск заказчика ask
  `f7b0bef3-6b6e-4ae4-92e7-1f9c468c7b29`, протокол
  `docs/acceptance/t-717-rollback-rto-and-deploy.md`). На диске лежали оба набора — предпосылка
  проверена `docker image inspect` по digest до остановки, поэтому `pull` в развороте не
  участвовал. Переключение `web`/`jobs` на набор отката `4f26df4` и возврат на `b14ad4c` — по
  **8 с** (код `0`); простой, видимый снаружи через периметр (`GET /readyz` с шагом 0.4 с, отказ =
  `502` от Caddy), — ≈6.5 с и ≈5.8 с при границе 300 с. После каждого хода: контейнер исполняется
  на реестровом digest целевого набора (`RepoDigests`), готовность штатным `health_probe`,
  ревизия `0007(head)` читается и изнутри прежнего образа, нынешняя схема читается ORM-кодом
  прежнего образа (10 таблиц, 0 не читается), кольцо ключей KEK читается прежним образом
  (`версии [1], активная 1`), тома и контейнеры базы/прокси не тронуты (`restarts=0`).
  Это первый замер RTO переключения версии именно на площадке: 7 с — замер CI-раннёра
  (`ADR-040` поправка 2), а 18 с выше — другой сценарий (`down` без `-v` → `up -d`, с остановкой
  базы и прокси). Число 8 с blue/green не доказывает: замена по-прежнему делается одним контейнером.
- **Важно про цель отката (замер 2026-11-20 16:55 UTC).** Проба предыдущего набора digest
  (`1ce4be6`, Image run 44721673799) через `docker compose run` с подменой образа `web`: контейнер
  стартует, `/healthz` отвечает `200`, но `/readyz` — `503` с `postgres недоступен:
  ProgrammingError` (дефект формы DSN, исправленный только в `d35f957`), то есть healthcheck не
  проходит и `caddy` по `depends_on` не поднимется. Ретроспектива по git: `check_database` с прямым
  `psycopg.connect` есть с самого каркаса `9f55120`, значит **любой** набор digest до `d35f957`
  непригоден как цель отката на текущей площадке. Практический вывод: цель отката — последний
  заведомо рабочий набор, а не «предыдущий в истории»; учебный кросс-версионный откат становится
  возможным только тогда, когда появится второй рабочий набор (после следующего изменения кода), и
  именно тогда его надо выполнить. Это выполнено 2026-12-03: вторым заведомо рабочим набором стал
  пин `4f26df4` (сборка `a0732ef`), разворот на него и обратно замерены на площадке (пункт выше),
  и с этого момента наборов известного хорошего состояния на диске три — нынешний, формальный
  набор отката и учебный `4f26df4`.
- Полная остановка контура: `$COMPOSE down` (без `-v`: `-v` удаляет тома, включая `pgdata`).

## 8. Имена файлов секретов в `scripts/deploy_check.py`

Раньше `check_secret_files` искал в каталоге секретов имена **конфигурации** — `tg_bot_token`,
`tg_socks_password`, `db_url`, — а на площадке файлы названы по `deploy/compose.prod.yaml`:
`telegram_token`, `telegram_socks_pass`, `db_url`. Запуск на хосте давал красный
`secret_files: tg_bot_token: файла нет; tg_socks_password: файла нет` при полностью готовой
площадке. Это не ошибка подготовки и не повод создавать в `/etc/tbot/secrets` файлы с именами из
конфигурации.

Исправлено 2026-11-20 вместе с замером на площадке: в `scripts/deploy_check.py` появились слоты
`SECRET_SLOTS` — логический секрет, его допустимые имена (хостовое первым, имя конфигурации как
альтернатива для dev-стенда) и обязан ли он существовать в этом контуре. Боевой контур требует
`db_password`, `db_url`, `telegram_token`, `telegram_socks_pass` и `ghcr_token`; не-боевые контуры
принимают и имена конфигурации, а `ghcr_token` не требуют. Отдельная проверка `secret_shapes`
сверяет **форму** значений, печатая только имя файла, длину и подсказку формата.

Какое именно имя закрывает слот, решает `slot_names(slot, settings)`, а не порядок в кортеже:
в боевом контуре принимается только хостовое имя, а `slot_foreign_names` добавляет отдельную
претензию на лишний файл (`tg_bot_token: файл с именем контейнера, а не хоста — этот контур читает
telegram_token (deploy/compose.prod.yaml)`). Прежняя подсказка «допустимые имена: telegram_token,
tg_bot_token» звала создать в `/etc/tbot/secrets` файл, который compose не прочитает, и из-за того
же перебора обоих имён боевой контур считался готовым там, где лежали только имена конфигурации.
`secret_shapes` читает то же имя, что и проверка наличия. Это десятый случай болезни «шаг
выполняется, но проверяет не то» и первый, пойманный CI, а не dev-машиной: POSIX-ветки тестов на
Windows пропускаются (прогон `44746558946`, разбор — `docs/HANDOFF.md §1.12`).

Проверить форму на хосте можно и без python-окружения приложения — `--check` из
`docs/runbook/secrets-on-host.md §3` делает то же самое на чистом bash.

С 2026-12-01 у гейта два входа, и путать их нельзя (`ADR-033`):

- `scripts/deploy_check.py` (`make deploy-check`, в CI — job `deploy-check`) — полный гейт:
  разбирает `.env`, состав и конфиг базы, требует pydantic/SQLAlchemy/cryptography/psycopg, то есть
  живёт на dev-машине и в CI. На боевой ВМ он отказывает на импорте приложения
  (`ModuleNotFoundError: No module named 'packages'` — замер 2026-12-01): хостовый `python3`
  дистрибутива этих пакетов не содержит, а `pip`, `ensurepip` и пакет `python3-venv` на хосте
  отсутствуют. Поэтому строка `ADR-001` «`make deploy-check` … на хосте ВМ до начала шагов 6–7»
  до этого среза не исполнялась ни разу, а её зелёный статус в приёмке `prod-bootstrap.md` был
  мнением.
- `scripts/deploy_check_host.py` — хозяйский вход: только stdlib, только чтение, дочерних
  процессов нет. Он и исполняется на площадке перед подниманием состава:

  ```bash
  # `/opt/tbot` — 750 root:root: вход в клон под учёткой оператора закрыт, поэтому путь
  # абсолютный, а `sudo` — на всю команду; `sudo env`, потому что `sudo` переменные не пробрасывает
  sudo chronyc tracking | sudo tee /tmp/tbot-chrony-tracking.txt >/dev/null
  sudo env TBOT_CONTOUR=production TBOT_CONFIRM_PRODUCTION=true \
      python3 /opt/tbot/scripts/deploy_check_host.py --json \
      --chrony-tracking /tmp/tbot-chrony-tracking.txt
  sudo rm -f /tmp/tbot-chrony-tracking.txt
  ```

  Подтверждение боевого контура обязательно (`ADR-033` п. 21): без `TBOT_CONFIRM_PRODUCTION=true`
  вход отказывает, а не тихо проверяет ожидания «песочницы»; `--contour` по умолчанию уже
  `production`. Снимок `chronyc tracking` на площадке обязателен: часами здесь правит `chronyd`,
  а не `systemd-timesyncd`, и без снимка строка `clock_offset` была бы `warn` «смещение не
  измерено». Форма `cd /opt/tbot && sudo …` с площадки снята 2026-12-01: `cd` отказывает ещё до
  `sudo` (`docs/acceptance/t-718-host-gate-live-run.md` §6).

  Он меряет: каталог секретов и его содержимое (набор имён, `640 root:gid 10001` у монтируемых
  составом, `600 root:root` у `ghcr_token`, `640 root:gid 999` у `backup_key`, претензия на лишний
  `kek_key` — `ADR-005` и `ADR-029` п. 19), права файла ключей `kek.json`, режим каталога
  `/etc/tbot/keys`, пару владельца и лишние имена в нём — строка `kek_file` (`ADR-041`: норма та
  же, что ставит `deploy/vps/keys_setup.py`, то есть `0640`/`0700` и `0:10001`, а не предел
  приложения; значение ключа наружу не печатается — только метаданные (`stat` и имена каталога)),
  форму значений без вывода значений, связку доверия
  хоста и закреплённый корень НУЦ в ней, живой TLS до точек брокера и доверие к нему, вход
  SOCKS-туннеля, синхронизацию часов (`chronyd`, unit `active`) и смещение против порога TZ 2 с,
  границы машины (`/proc/cpuinfo`, `/proc/meminfo`, `swap`, `disk_usage("/")`, `vm.swappiness`),
  состав копий на носителе (`ADR-035`) и рукопожатие с локальной публикацией 443 вместе со
  сроком полученного листа — строка `perimeter_cert` (`ADR-036`: SNI боевого имени, порог и
  ярусы срока — `scripts/ca_policy.py`, уровень решает общий `scripts/deploy_policy.py`).
  Разбор политик — общий с полным гейтом (`scripts/deploy_policy.py`), якорь корня — общий с
  `scripts/ca_policy.py` (`ADR-007`): третьих копий правил заводить нельзя.

  Компенсирующая проба базы — внутри состава, потому что `5432` в боевом разборе на хосте не
  публикуется (`ADR-002` п. 3): хозяйский вход обязан сказать «база вне зоны этого входа», а не
  «база не отвечает» и не зелёная строка. Штатный вызов с хоста — проект целиком внутри `sudo`,
  а stdin пробы закрыт:

  ```bash
  sudo sh -c 'cd /opt/tbot && docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
      --env-file deploy/tbot.prod.env exec -T postgres pg_isready -U tbot_app -d tbot' < /dev/null
  ```

  `< /dev/null` обязателен, когда проба стоит в сценарии, переданном по SSH: `exec -T` забирает
  остаток here-document'а, команды после неё не исполняются, а вывод обрывается (замерено
  2026-12-01). Зелёный ответ площадки — `/var/run/postgresql:5432 - accepting connections`,
  код `0`.

  ```bash
  sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
      exec -T postgres pg_isready -U tbot_app -d tbot
  ```

  Вне зоны хозяйского входа (список он печатает сам): состояние контейнеров (состава перед гейтом
  нет), связка доверия образа (её меряет `scripts/prod_bootstrap_check.py` и job
  `prod-bootstrap-check`), читаемость секретов процессом внутри контейнера (job `compose-smoke`,
  `ADR-032`), срок действия корня НУЦ (полный гейт с `--require-trust` и §5
  `docs/runbook/nucc-ca.md`) и наружный путь до периметра — DNS, группу безопасности облака,
  `ufw` и цепочку, которую видит чужой клиент (позиция `perimeter_external_path`: её мерят
  ежедневный проб `perimeter-tls` и приёмка `docs/acceptance/tls-edge.md`, `ADR-036`).

  CI исполняет хозяйский вход на Linux-раннере: job `deploy-check` строит каталог секретов
  эталонным скриптом ввода (`secrets-setup.sh` с подменой пути на `/etc/tbot/secrets`) и требует
  зелёного вердикта, а затем портит один файл (`chmod 600 db_password`) и требует красный отказ
  именно по режиму читателя — с дампом `stat`, иначе отказ ничего не доказывает (урок зелёной
  фальши `46622066288`).

## 9. Секрет примонтирован, но не читается: `600 root:root` + `USER 10001` (ADR-005)

Симптом: `migrate` падает с `PermissionError: [Errno 13] Permission denied: '/run/secrets/db_url'`,
при этом `--check` зелёный, состав разобран без замечаний, а файл секрета на месте. Разбор и
замеры — `docs/adr/ADR-005-secret-file-modes-for-container-readability.md`; коротко: bind-маунт
приносит хозяйские права, процесс в образе non-root (`USER 10001:10001`), а compose 2.40.3 не
принимает `uid`/`gid`/`mode` у file-секретов. Лечение на площадке — `secrets-setup.sh --remed`
(права: `640` + группа с `gid 10001` для монтируемых файлов, `600 root:root` для `ghcr_token`).
Попытка «просто сделать 644» запрещена политикой: файл секретов не обязан читаться локальными
пользователями. Проверка, что `CONTAINER_GID` в скрипте и числовая `USER` в `deploy/Dockerfile`
совпадают, закреплена контрактом
`test_права_монтируемых_секретов_совпадают_с_gid_процесса_в_образе`;
факт чтения изнутри контейнера с 2026-12-01 проверяет шаг job`а `compose-smoke` (`T-715`,
`ADR-032`):
каталог собирается эталонным скриптом в боевой форме, читает процесс образа. При `600 root:root`
и чужом `gid` ключа копий проба
отказывает, а при `644` обязана показать чтение — контроль чувствительности: зелёный вердикт
отвечает за права файла, а не за факт монтирования. Тот же замер руками на площадке —
`docs/runbook/secrets-on-host.md §2.1`.

## 10. `web` unhealthy, `caddy` не стартует: форма DSN и прямое подключение psycopg3

Симптом: `up -d web caddy` отвечает `dependency failed to start: container tbot-web-1 is
unhealthy`, в журнале healthcheck'а — `FAIL http://127.0.0.1:8080/readyz status=503
…"postgres недоступен: ProgrammingError"`, при этом uvicorn запущен и слушает 8080, а база
`healthy` и миграции применены.

Диагностика без вывода значения (DSN читается из секрета внутри контейнера, в вывод идут только
схема, тип ошибки и длина):

```bash
sudo sh -c "cd /opt/tbot && docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml \
  --env-file deploy/tbot.prod.env run --rm --no-deps --entrypoint python web - <<'PY' | \
  sed -E 's#(://[A-Za-z0-9_]+:)[^@[:space:]]+@#\1***@#g'
import pathlib, psycopg
dsn = pathlib.Path('/run/secrets/db_url').read_text(encoding='utf-8').strip()
print('scheme=', dsn.split('://', 1)[0], 'len=', len(dsn))
try:
    psycopg.conninfo.make_conninfo(dsn)
    print('conninfo=OK')
except Exception as exc:
    print('conninfo=FAIL', type(exc).__name__)
PY"
```

Что это значит: psycopg3 собственный парсер conninfo **не принимает** диалектную приставку, в
которой проект хранит адрес (`postgresql+psycopg://`, TZ §14.9) — ошибка
`missing "=" after "postgresql+psycopg://…" in connection info string`. Alembic и SQLAlchemy этой
проблемы не видят (для них существует `sqlalchemy_url`), а прямые подключения — `check_database` в
`apps/web/main.py` (проба `/readyz`, на которой держится healthcheck и, через `depends_on`, старт
`caddy`) и `database`-проба в `scripts/deploy_check.py` — обязаны проходить через
`packages.common.db.psycopg_dsn`. Проверено на площадке и на dev-машине с одним и тем же
пиннингом (`psycopg 3.2.13`), то есть к подготовке ВМ это отношения не имеет.

Ремонт — только через пересъёмку образов: `Image` workflow собирает образы на push в `main`, затем
`deploy/tbot.prod.env` получает новые digest'ы (пара «прогон → коммит», `AGENTS.md`), и только
потом `pull` и `up -d web caddy` на площадке. Правка «на живую» (пересборка образа руками на ВМ)
ломает прослеживаемость деплоя и приёмку по digest — так делать нельзя.

## 11. `Alt-Svc: h3` при отсутствующем UDP-слушателе: публикация `443:443/udp` (2026-11-20)

Симптом: в ответе есть `Alt-Svc: h3=":443"; ma=2592000`, `ufw` пропускает `443/udp`, в Caddyfile —
`protocols h1 h2 h3`, и при этом probe на UDP/443 получает ICMP port unreachable
(`ConnectionResetError`), а `sudo ss -lntup` не показывает ни одного udp-слушателя на 443. Браузер
после первого визита получает `Alt-Svc`, уходит в QUIC и получает тайм-аут: часть клиентов видит
нерабочий сайт при полностью «зелёной» приёмке tcp.

Причина: Docker публикует UDP **только отдельной строкой** с суффиксом `/udp`. Строка `"443:443"`
публикует tcp; UDP-публикации нет — значит docker-proxy не поднимает udp, хотя внутри контейнера
Caddy QUIC слушает. Проверки, которые это пропускали: `docker compose config --quiet` (конфиг
валиден), `prod_compose_check.py` (до `ba6d687` сводил публикации к паре `хостовый:контейнерный` без
протокола, поэтому `{80:80, 443:443}` совпадало с ожидаемым), контрактный тест `h3 ↔ ufw` (он сверяет
Caddyfile и `ufw.rules`, а не публикации) и `--check` секретов (к портам отношения не имеет).

Лечение: в `deploy/compose.prod.yaml` у `caddy` рядом с tcp-строками обязано стоять `"443:443/udp"`;
`scripts/prod_compose_check.py` требует `{80:80/tcp, 443:443/tcp, 443:443/udp}` и различает протоколы
в обеих формах записи портов; контракт `h3 ↔ ufw` дополнен проверкой публикации
(`tests/integration/test_compose_prod_contract.py`). После правки — `up -d caddy` и повторная проба
из §6 (`ss -lntup` + QUIC Version Negotiation). На площадке проба после исправления: udp 443 (v4/v6)
в `ss`, `quic_reply= 35 VN= True`.

Общий вывод для будущих проверок периметра: заголовок, правило файрвола и конфиг приложения — это
обещание транспорта; слушатель на хосте проверяется отдельной командой (`ss -lntup`, а не `ss -lntp`).

## 12. Завод первой учётной записи: пустая `users` и закрытый допуск (`T-112`, `ADR-023`)

Признак, что нужен этот раздел: панель поднята (§5 зелёный, `web` в `Up (healthy)`, `/login`
отвечает), а в `users` 0 строк. Первого администратора выпустить некому: приглашение создаёт
только администратор с полным сеансом (`ADR-021`), а раздел `/admin/users` и очередь одобрения
охраняет `require_admin_role` (`ADR-017`). Единственный легальный путь — операторская команда
`scripts/first_account.py`, которая вызывает домен в том же порядке, что церемония приёма
(`ADR-020` п. 4 и 5): `new_user` → `enqueue_for_approval` → `approve_account(approved_by =
собственный `id`)` → ровно один `commit`.

**Почему не `INSERT` руками (решение заказчика от 2026-11-22, ask `3f998543-38fd-479f-86d2-e77ab16d014f`).**
Правило пароля §8.1 (длина ≥ 12, словарь слабых, совпадение с логином и доменом), параметры
Argon2id, таблица переходов `STATE_TRANSITIONS` и отметки `approved_by`/`approved_at` живут в
`packages/identity/`. Ручная запись в таблицу — вторая реализация тех же правил, и она расходится
с доменом при первой же правке домена: CHECK `left(password_hash, 10) = '$argon2id$'` отловит
только грубый случай, а неверную длину, пароль-совпадающий-с-логином и состояние вне
`STATE_TRANSITIONS` — нет. Скрипт не добавляет ни одного правила: он только вызывает домен.

**Почему внутри образа `web`.** Зависимости (`sqlalchemy`, `psycopg`, `argon2-cffi`) есть только в
образе: на хосте площадки их нет. Адрес базы скрипт берёт из конфигурации контейнера — файла
секрета `/run/secrets/db_url` (`TBOT_SECRETS_DIR=/run/secrets` у сервиса `web` в
`deploy/compose.yaml`, права — `ADR-005`); из аргументов командной строки адрес не читается
никогда. Роль подключения — роль приложения (`ADR-006`): операции только DML, прав `tbot_app`
хватает, а роль-владелец схемы (`ADR-018`) здесь не нужна и не используется.

**Перед операцией — сверка ревизии: скрипт берётся из клона, домен — из образа.** В образе
каталога `scripts/` нет (`deploy/Dockerfile` копирует в рантайм `migrations`, `alembic.ini`,
`configs`, `apps`, `packages`), поэтому скрипт монтируется в контейнер read-only. Следствие,
которое нельзя пропустить: код обёртки живёт в клоне `/opt/tbot`, а доменные правила — в образе,
и они обязаны принадлежать одной ревизии. Иначе проверка пароля и таблица переходов придут из
одного коммита, а порядок вызовов — из другого: ровно тот класс расхождения, ради которого
существует `ADR-023`. Проверка — голова клона против источника образов тех дайджестов, что
подняты (`deploy/tbot.prod.env`, пара «прогон → коммит» — `AGENTS.md`, `docs/runbook/ghcr-pull.md §2`):

```bash
sudo git -C /opt/tbot rev-parse HEAD   # cd под rusiksoft недоступен: /opt/tbot — 750 root:root
# с dev-машины: какой прогон Image дал поднятые дайджесты
gh run list --workflow Image.yml --branch main --limit 3
gh run view <image-run-id> --json headSha
```

Расхождение — сначала деплой по §5/§7 и приёмка по digest, потом завод. Править клон на площадке
под эту операцию нельзя: дайджесты перестанут описывать исполняемый код.

**Шаг 1 — черновой прогон: код выхода `3`, запись не выполнялась.**

```bash
# /opt/tbot — 750 root:root: под rusiksoft нет ни cd, ни ls/grep по путям внутри, поэтому
# форма — sudo и абсолютные пути (замер 2026-11-23, протокол
# docs/acceptance/prod-deploy-t112-first-account.md §7). Вывод compose run в неинтерактивном
# канале теряется: он пишется в файл, код берётся из $?
COMPOSE="sudo docker compose -f /opt/tbot/deploy/compose.yaml -f /opt/tbot/deploy/compose.prod.yaml --env-file /opt/tbot/deploy/tbot.prod.env"
# запуск: … < /dev/null > /tmp/t112-dry.txt 2>&1; rc=$?; cat /tmp/t112-dry.txt; sudo rm -f /tmp/t112-dry.txt
$COMPOSE run --rm -v /opt/tbot/scripts:/srv/tbot/scripts:ro web python3 scripts/first_account.py
```

Ожидаемый вывод: отметка схемы (`схема: 0004`), счётчик (`живых администраторов (роль admin, не
archived): 0`) и описание порядка. Любое другое число — повод остановиться и смотреть таблицу, а не
запускать запись: рядом с живым `admin` (включая `awaiting_approval` и `suspended`) скрипт
откажет, и это не обход, а правило `ADR-020` п. 5 — самособранное одобрение возможно ровно один
раз. Отдельный признак: `адрес базы не настроен` (код `6`) означает, что контейнер не видит
`/run/secrets/db_url`, и чинится этот случай правами из §9, а не параметром командной строки.

**Шаг 2 — запись: флаг `--yes`.** Логин и e-mail читаются со стандартного ввода; подсказки уходят в
`stderr`, значения не попадают в `argv`, `ps`, историю оболочки и в вывод скрипта. Значение пароля
генерирует скрипт и печатает его ровно один раз.

```bash
$COMPOSE run --rm -v /opt/tbot/scripts:/srv/tbot/scripts:ro web python3 scripts/first_account.py --yes
# логин: ivan.petrov
# e-mail: ivan@example.test
```

**Кто запускает шаг 2.** Значение пароля существует только в том терминале, где запущена
команда: второго показа, файла и журнала процесса у скрипта нет (`ADR-023`). Если завод
выполняется через канал агента (ssh с перехватом вывода), значение попадает в журнал этого
канала — то есть нарушается `ADR-004`. Поэтому штатный порядок: интерактивная сессия
оператора (`ssh -t -i <ключ> -o IdentitiesOnly=yes root@45.81.255.153`) и запуск
команды в ней; агент после этого сверяет состояние базы запросами ниже и не видит значений.
Тот же смысл у запрета оборачивать запуск в `script`, `tee` или лог tmux: прокрутка терминала
остаётся у оператора, а копия в журнале — уже лишний носитель.

Коды выхода: `0` — заведено и значение показано; `2` — аргументы или формат значения (в том числе
переданный аргументами `--login`/`--email`: их скрипт не принимает); `3` — черновой прогон; `4` —
живой `admin` уже есть; `5` — логин или почта заняты (отказ неотличим по сути, транзакция
откачена); `6` — нет адреса, база не отвечает или схема не развёрнута; `1` — непредвиденная
ошибка (текст вычищен: ни DSN, ни связанных значений драйверного сообщения наружу не выходит).

Значение пароля переносится в хранилище паролей оператора **в момент показа**: второго показа нет,
в файл, в журнал процесса и в базу оно не пишется (в `password_hash` — Argon2id, §8.1), записи в
`audit_log` тоже нет (`T-109`), а «не переписали» означает потерю доступа к записи — см. ниже
«значение потеряно».

**Шаг 3 — первый вход: привязка второго фактора обязательна.** Под заведённой записью:
`/login` → пароль → `/totp` (страница кода; у записи без привязки — первичная привязка
`/mfa-enroll/start` → `/mfa-enroll/verify`) → консоль `/`. Принудительной смены пароля при первом
входе нет, и вместо неё работает компенсирующий контроль: сеанс остаётся на шаге `'password'`, а
`ensure_full_auth` (§8.2) дальше не пускает, поэтому без привязанного второго фактора консоль,
`/admin/users` и выпуск приглашения закрыты. Страница смены пароля — `/profile/security`
(`ADR-012`), и она тоже требует полный сеанс: сменить показанное значение на своё можно только
после привязки.

**Сверка после операции** (без DSN в argv и без значений паролей — тот же приём, что в приёмках):

```bash
# в неинтерактивном сценарии (ssh "bash -s" <<EOF) к каждому exec нужен < /dev/null:
# иначе первый же exec забирает остаток сценария как stdin контейнера и команды дальше
# молча не выполняются (замер 2026-11-23, протокол §7 п. 1)
$COMPOSE exec -T postgres psql -U tbot -d tbot -At -c \
  "select login, role, state, (approved_by = id) as bootstrap, approved_at is not null as approved \
   from users order by login;"
```

Ожидание: ровно одна строка — `admin`, `active`, `bootstrap = t`, `approved = t`. Второй прогон
шага 2 при этом обязан вернуть код `4` и не создать строку; повторить шаг 2 «на всякий случай»
нельзя.

**Если значение пароля потеряно до первого входа.** Штатного сброса нет: смена пароля требует
полного сеанса (`ADR-012`), полный сеанс — привязанного второго фактора, а привязки у этой записи
ещё нет. Единственный путь чинки — архивирование записи ролью-владельцем схемы и повторный завод:

```bash
$COMPOSE exec -T postgres psql -U tbot -d tbot -c \
  "update users set state = 'archived', updated_at = now() where login = 'ivan.petrov' and state = 'active';"
```

Дальше — шаг 1 и шаг 2, но с другим логином: `uq_users_login` на `citext` держит имя и у
архивной строки. Это операция того же последнего resort'а, что `ADR-018`: правку таблицы делает
владелец схемы, потому что отработанного маршрута нет; журнал (`T-109`) в этой операции пуст,
сеансы отзывать нечего (вход не выполнялся), а архивная строка остаётся в таблице навсегда
(§4.1 «строка не удаляется»). Прежде чем идти этим путём, стоит вспомнить, где оператор
переписывал значение: `journalctl -u ssh` и прокрутка терминала — первое место, где оно ещё может
быть.

**Чего этот раздел не даёт, и это принято осознанно (`ADR-023`).** Значение пароля не доставляется
ни одним каналом репозитория (ни e-mail, ни Telegram), завод не записывается в `audit_log`
(имена событий — `T-109`), смена пароля при первом входе не принуждается, второго показа значения
нет, отозвать показанное значение, не входя в консоль, нельзя. Всё это следует из того же,
что и запрет на ручную запись в таблицу: путь один, и он проходит через домен.

## 13. Ежедневная проверка цепочки журнала: исполняет `jobs`, ручной прогон — свертка и разбор (`T-109`, `R3.2`)

§8.7 техзадания требует ежедневную задачу `integrity-check` — сверку цепочки хэшей `audit_log` и
проверку свободных мест, с уведомлением администратора о находке. Исполняет её процесс `jobs`
(`apps/jobs/integrity.py`, запись в реестре задач), и с 2026-11-24 он на живой ВМ **поднят**
(протокол `docs/acceptance/prod-deploy-jobs-integrity.md`, §1.69 `HANDOFF`): контейнер
`tbot-jobs-1` на digest из `deploy/tbot.prod.env`, `Up (healthy)`, `restart: always`, первая попытка задачи —
сразу после старта процесса (окна между прогонами не копятся). Проверять надо две вещи, а не одну:
что readiness процесса показывает исполнителей (`$COMPOSE exec jobs python -m
packages.common.health_probe --url http://127.0.0.1:9103/readyz` → `job_executors` =
`rate_bucket_purge`, `integrity-check`) и что в журнале есть строки `integrity.audit_chain`
за последние сутки. Их отсутствие — это не «цепочка целая», а «проверка не запускалась».

Ручной прогон того же разбора остаётся инструментом свертки после деплоя и разбора инцидента
(копия дампа, ограниченный интервал `id`) и ничего в журнал не дописывает:
```bash
# форма — sudo и абсолютные пути (§0, замеры §12). `scripts/` в образ не входят (deploy/Dockerfile),
# каталог монтируется read-only; адрес базы и роль приложения (SELECT на audit_log) берёт состав
COMPOSE="sudo docker compose -f /opt/tbot/deploy/compose.yaml -f /opt/tbot/deploy/compose.prod.yaml --env-file /opt/tbot/deploy/tbot.prod.env"
$COMPOSE run --rm -v /opt/tbot/scripts:/srv/tbot/scripts:ro web python3 scripts/audit_verify.py \
  < /dev/null > /tmp/audit-verify.txt 2>&1; rc=$?; cat /tmp/audit-verify.txt; echo "rc=$rc"; sudo rm -f /tmp/audit-verify.txt
```

Код возврата `0` — находок нет, `1` — находки (`content_mismatch`/`broken_link`/`duplicate_parent`),
`2` — неверная выборка, `3` — база недоступна или схема не развёрнута, `4` — прочее (`ADR-025` п. 7).
Ручной прогон ничего в журнал не дописывает: строку `integrity.audit_chain` создаёт только задача,
поэтому ручной прогон и ежедневный не спорят о счётчиках. Периодичность выбирает оператор:
планировщик на ВМ (cron, systemd-таймер) агент не заводит — это отдельное решение (`ADR-003`).

После подъёма `jobs` (`T-714`) проверять надо две вещи, а не одну: что readiness процесса показывает
исполнителя `integrity-check` и что в журнале есть строки `integrity.audit_chain` за последние сутки.
Их отсутствие — это не «цепочка целая», а «проверка не запускалась». Разбор результата, запросы к
журналу и порядок действий при находке — `docs/runbook/audit-chain-check.md`; оформление решений —
`docs/adr/ADR-026-integrity-check-jobs.md`.
