#!/usr/bin/env bash
# Проверка восстановления копии: расшифровать, поднять во **временном** кластере, сверить манифест
# и контрольные значения (TZ §14.10 «Проверка», `ADR-002` п. 5, `ADR-029` пп. 12–17, задача `T-702`
# срез `R3`).
#
# Назначение — ответить не на вопрос «файл дампа лежит?», а на вопрос «восстановится ли то, что
# лежит, и то ли это». Ровно этот срез читается в TZ §14.10 строкой «перед первым боевым запуском,
# далее раз в месяц и после каждой миграции схемы»: до него носитель доказывал только запись
# (`ADR-029` п. 3), а «бэкап есть» означало «есть файл».
#
# Что проверяется по порядку (каждая граница — отдельный вердикт и отдельный код):
#   1. предпосылки: каталог и ключ площадки, `gpg`, `docker`, временные имена не совпадают с
#      боевой базой, временного контейнера из предыдущего прогона нет;
#   2. копия годится: тройка файлов, sha256 шифртекста против манифеста и против файла чек-суммы,
#      размеры, перечень контрольных значений против реестра (`--tool verify`) — вердикт
#      `COPY_UNUSABLE`, код 3;
#   3. копия расшифровывается **этим** ключом, а не «каким-нибудь»: байты и sha256 открытого
#      дампа сверяются с манифестом (значение ключа не печатается — `ADR-005`);
#   4. дамп поднимается во временном кластере (`pg_restore`), и тот же реестр из
#      `deploy/backup/control_queries.toml` снимается против восстановленной базы;
#   5. сверка значений (`--tool compare`): расхождение жёсткого яруса — `CONTROL_MISMATCH`, код 3;
#      отличие счётчиков — `CONTROL_ADVISED`, код 0 (`ADR-029` п. 5).
#
# Контур временного кластера (`ADR-029` п. 13). Единственное, что берется из состава, — **образ**
# службы `postgres` (он же образ, которым снят дамп: `pg_restore` обязан быть не старше дампа).
# Всё остальное своё: отдельное имя базы и роли, `--network none` (наружу нет пути, подключения
# идут через unix-сокет внутри контейнера), ни одного опубликованного порта, каталог данных на
# `tmpfs` (посуда не оставляет следов на разделе и не может принять копию боевого `pgdata`),
# `--read-only` + те же пять capability, что и у службы базы (`compose.yaml`, якорь `x-db-runtime`),
# `--rm`, и `postgres -c listen_addresses=''`: сервер не слушает TCP вовсе, а вход во
# временную базу — только unix-сокет внутри контейнера: дефолтный `localhost` обязал бы сервер
# поднимать TCP-сокет на loopback, а в изолированной сети loopback может и не подняться — это
# не отказ, а висячий прогон; пустое значение снимает и вопрос, и путь подключения на случай,
# если сеть когда-нибудь добавят. Ни том `pgdata`, ни точка монтирования каталога данных службы
# к временному контейнеру не прикладывается: единственный том `pgdata` знает только
# compose-файл.
# Конфигурация — Postgres по умолчанию, а не `deploy/postgres/tbot.conf`: тюнинг (shared_buffers,
# журналирование) к содержимому копии отношения не имеет, а лишняя точка монтирования — лишний
# путь что-то испортить. Имена ролей из `deploy/postgres/roles.sql` заводятся в временном
# кластере как страховка: дамп несёт `GRANT … TO tbot_app`, и без роли эти операторы падали бы
# посреди восстановления. Права при этом не проверяются вовсе — права проверяет `roles.sql`
# (`ADR-017`, `ADR-018`) и контракт `test_db_roles.py`, здесь сверяется содержимое.
#
# Открытый дамп на раздел не попадает и здесь (`ADR-029` п. 3): расшифровка идёт в конвейер
# `gpg --decrypt | docker exec -i … pg_restore`, файловая запись открытого дампа не выполняется.
# Значение ключа — только `--passphrase-file`; ни в argv (`ps`), ни в вывод, ни в журнал. Каждый
# вызов `gpg` обязано сопровождать `--batch --no-tty --lock-never --pinentry-mode loopback
# --passphrase-file`: без ключа `gpg` не отвечает ошибкой, а встаёт в ожидание фразы (замер на
# `gpg 2.4.9` 2026-11-30: вызов не завершился за 120 с), и под cron это висящий процесс с
# удержанным замком, а не отказ.
#
# Запуск на площадке (команда хозяйского доступа, как и `backup.sh`):
#   sudo bash deploy/backup/restore-verify.sh --check          # копия цела, восстановления нет
#   sudo bash deploy/backup/restore-verify.sh                  # самая свежая копия целиком
#   sudo bash deploy/backup/restore-verify.sh --dump tbot-20261130T030000Z-pre-deploy.dump.gpg
#   sudo bash deploy/backup/restore-verify.sh --image postgres:16.4   # если служба базы не запущена
#
# Флаги `--allow-non-root` и `--allow-perms` существуют только для репетиции на CI-раннере, где
# нет root и боевого каталога. На площадке они не применяются: проверка прав каталога и файла
# ключа — половина смысла `--check` (`ADR-005`).
#
# Разница кодов — не косметика, а смысл:
#   0 — копия восстановилась, жёсткий ярус контрольных значений совпал;
#   2 — неверные аргументы (в том числе имя копии вне грамматики);
#   3 — вердикт вынесен и требует человека: предпосылки не выполнены (в том числе коллизия
#       имён с боевой базой или чужой контейнер с именем проверки) либо копия не годится
#       (`COPY_UNUSABLE`), либо значения жёсткого яруса не совпали (`CONTROL_MISMATCH`);
#   4 — прогон не дошёл до сверки: расшифровка не получилась, временный кластер не поднялся,
#       `pg_restore` не завершился или инструмент каталога ответил нештатно.
# Код 1 не используется намеренно: у `scripts/audit_verify.py` это «найдены нарушения», и в cron
# два этих смысла слились бы в один (шапка `scripts/backup_catalog.py`).

set -Eeuo pipefail
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CATALOG_TOOL="$REPO_ROOT/scripts/backup_catalog.py"
ROLES_SQL="$REPO_ROOT/deploy/postgres/roles.sql"

: "${TBOT_BACKUP_DIR:=/var/backups/tbot}"
: "${TBOT_BACKUP_KEY_FILE:=/etc/tbot/secrets/backup_key}"
: "${TBOT_BACKUP_COMPOSE:=sudo docker compose -f /opt/tbot/deploy/compose.yaml -f /opt/tbot/deploy/compose.prod.yaml --env-file /opt/tbot/deploy/tbot.prod.env}"
: "${TBOT_BACKUP_DOCKER:=docker}"
: "${TBOT_BACKUP_DB:=tbot}"
: "${TBOT_BACKUP_DB_USER:=tbot}"
# Имена посуды. Отличаются от боевых специально: совпадение означало бы, что проверка может
# сесть на живую базу одним опечаткой в переменной.
: "${TBOT_VERIFY_DB:=tbot_verify}"
: "${TBOT_VERIFY_USER:=tbot_verify}"
: "${TBOT_VERIFY_CONTAINER:=tbot-restore-verify}"
: "${TBOT_VERIFY_TMPFS_SIZE:=1g}"
: "${TBOT_VERIFY_MEMORY:=512m}"
: "${TBOT_VERIFY_WAIT:=60}"

DUMPS_DIR="$TBOT_BACKUP_DIR/dumps"
LOCK_FILE="$TBOT_BACKUP_DIR/.lock"

MODE=verify
DUMP_NAME=""
IMAGE=""
ALLOW_NON_ROOT=0
ALLOW_PERMS=0
PROBLEMS=()

die() {
    echo "отказ: $*" >&2
    exit 2
}

note() {
    echo "$*"
}

fail_line() {
    PROBLEMS+=("$*")
    echo "не готово: $*" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --check) MODE=check ;;
        --dump) [ $# -ge 2 ] || die "--dump требует значение"; DUMP_NAME=$2; shift ;;
        --image) [ $# -ge 2 ] || die "--image требует значение"; IMAGE=$2; shift ;;
        --allow-non-root) ALLOW_NON_ROOT=1 ;;
        --allow-perms) ALLOW_PERMS=1 ;;
        -h | --help)
            sed -n '2,71p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "неизвестный аргумент $1" ;;
    esac
    shift
done

# Имя копии проверяется сразу за разбором аргументов — до предпосылок и до всякой работы с
# файлом: `--dump` — единственный параметр, который приходит от человека, а из него собираются
# путь и аргумент `gpg`. Отказ обязан быть кодом 2 («неверный аргумент»), а не кодом 3
# («вердикт о копии»): вердикт здесь не выносился. Тот же класс дефекта, что `TBOT_VERIFY_DB=tbot`:
# одна опечатка стоит чужого файла (или чужого каталога).
if [ -n "$DUMP_NAME" ]; then
    case "$DUMP_NAME" in
        "" | */* | *[!A-Za-z0-9._-]*)
            die "имя копии «$DUMP_NAME» вне грамматики tbot-<UTC>-<класс>.dump.gpg (без каталога и без «/»)"
            ;;
        *.dump.gpg) ;;
        *) die "имя копии «$DUMP_NAME» обязано заканчиваться на .dump.gpg" ;;
    esac
fi

# Ошибка оболочки не имеет права превращаться в «успех»: коды 1 (единичные утилиты) и прочие
# посторонние коды переводятся в 4, чтобы набор {0,2,3,4} оставался замкнутым и cron читался
# одинаково в `backup.sh`, `restore-verify.sh` и `audit_verify.py`.
map_code() {
    code=$1
    if [ "$code" -eq 0 ] || [ "$code" -eq 2 ] || [ "$code" -eq 3 ] || [ "$code" -eq 4 ]; then
        echo "$code"
    else
        echo 4
    fi
}

# ─── предпосылки ──────────────────────────────────────────────────────────────────────────────

preflight() {
    PROBLEMS=()

    if [ "$(id -u)" -ne 0 ] && [ "$ALLOW_NON_ROOT" -ne 1 ]; then
        fail_line "нужен root (дамп читается из каталога площадки и поднимает контейнер); для репетиции — --allow-non-root"
    fi

    if [ ! -d "$DUMPS_DIR" ]; then
        fail_line "каталог дампов $DUMPS_DIR не существует (его создаёт хозяйский срез, ADR-002 п. 1)"
    elif [ -L "$DUMPS_DIR" ]; then
        fail_line "$DUMPS_DIR — симлинк: каталог резервных копии не должен вести наружу"
    else
        perms=$(stat -c '%a' "$DUMPS_DIR")
        if [ "$ALLOW_PERMS" -ne 1 ] && [ "$perms" -gt 750 ]; then
            fail_line "права каталога $DUMPS_DIR = $perms (норма 700/750: там шифртексты копий)"
        fi
    fi

    if [ ! -f "$TBOT_BACKUP_KEY_FILE" ]; then
        fail_line "нет файла ключа шифрования $TBOT_BACKUP_KEY_FILE (его пишет только deploy/vps/secrets-setup.sh, ADR-004)"
    elif [ -L "$TBOT_BACKUP_KEY_FILE" ]; then
        fail_line "$TBOT_BACKUP_KEY_FILE — симлинк: значение секрета не должно читаться из чужого места"
    else
        key_perms=$(stat -c '%a' "$TBOT_BACKUP_KEY_FILE")
        key_owner=$(stat -c '%u' "$TBOT_BACKUP_KEY_FILE")
        key_group=$(stat -c '%g' "$TBOT_BACKUP_KEY_FILE")
        key_size=$(stat -c '%s' "$TBOT_BACKUP_KEY_FILE")
        if [ "$ALLOW_PERMS" -ne 1 ]; then
            # Правило точное, как в `backup.sh` и в архиваторе WAL (`ADR-029` п. 19): мировые биты
            # запрещены вовсе, групповое чтение ключа допустимо ровно для `gid 999` — пользователя
            # контейнера базы, которому тот же ключ выдаёт compose. Прежнее «не шире 600» отказало бы
            # ключу площадки после активации WAL-архивации, а `644` по-прежнему отказывает.
            if [ "$((8#$key_perms & 8#7000))" -ne 0 ]; then
                fail_line "на файле ключа $TBOT_BACKUP_KEY_FILE есть setuid/setgid/sticky бит ($key_perms)"
            elif [ "$((8#$key_perms & 8#007))" -ne 0 ]; then
                fail_line "права файла ключа $TBOT_BACKUP_KEY_FILE = $key_perms: мировые биты запрещены (ADR-005: наружу — только имя, размер и режим)"
            elif [ "$((8#$key_perms & 8#070))" -ne 0 ] && [ "$key_group" -ne 999 ]; then
                fail_line "права файла ключа $TBOT_BACKUP_KEY_FILE = $key_perms при gid $key_group: групповое чтение разрешено только gid 999 — пользователю контейнера базы (ADR-029 п. 19)"
            fi
        fi
        if [ "$ALLOW_NON_ROOT" -ne 1 ] && [ "$key_owner" -ne 0 ]; then
            fail_line "владелец файла ключа не root (uid $key_owner)"
        fi
        if [ "$key_size" -lt 16 ]; then
            fail_line "файл ключа короче 16 байт ($key_size) — значение не по форме"
        fi
    fi

    for tool in gpg sha256sum flock python3 stat mktemp awk; do
        command -v "$tool" >/dev/null 2>&1 || fail_line "на хосте нет $tool"
    done
    if ! command -v "$TBOT_BACKUP_DOCKER" >/dev/null 2>&1; then
        fail_line "нет docker ($TBOT_BACKUP_DOCKER): проверка восстановления поднимает отдельный контейнер"
    elif ! "$TBOT_BACKUP_DOCKER" info >/dev/null 2>&1; then
        fail_line "демон docker не отвечает через «$TBOT_BACKUP_DOCKER info»"
    fi

    # Коллизия имён — тот же класс дефекта, что «up со списком сервисов» (§1.20): временная база
    # обязана называться иначе, чем боевая, иначе один опечатка в переменной даёт команду писать
    # в живую базу.
    if [ "$TBOT_VERIFY_DB" = "$TBOT_BACKUP_DB" ] || [ "$TBOT_VERIFY_DB" = "$TBOT_BACKUP_DB_USER" ]; then
        fail_line "имя временной базы $TBOT_VERIFY_DB совпадает с боевой базой/ролью (TBOT_BACKUP_DB, TBOT_BACKUP_DB_USER)"
    fi
    if [ "$TBOT_VERIFY_USER" = "$TBOT_BACKUP_DB_USER" ] || [ "$TBOT_VERIFY_USER" = "$TBOT_BACKUP_DB" ]; then
        fail_line "имя временной роли $TBOT_VERIFY_USER совпадает с боевой ролью/базой"
    fi
    case "$TBOT_VERIFY_DB" in
        *[!a-z0-9_]* | "") fail_line "имя временной базы $TBOT_VERIFY_DB вне грамматики [a-z0-9_]" ;;
    esac
    case "$TBOT_VERIFY_USER" in
        *[!a-z0-9_]* | "") fail_line "имя временной роли $TBOT_VERIFY_USER вне грамматики [a-z0-9_]" ;;
    esac

    # Чужой контейнер с именем проверки: скрипт обязан отказаться, а не «затереть как своё».
    # Разбор — через переменную и `case`: конвейер с `grep -q` под `pipefail` даёт ложный отказ
    # (писатель ловит SIGPIPE), это измерено на репетиции дампа.
    if [ -z "$IMAGE" ]; then
        existing=$("$TBOT_BACKUP_DOCKER" ps -a \
            --filter "name=^/${TBOT_VERIFY_CONTAINER}\$" --format '{{.Names}}' 2>/dev/null || true)
        case "$existing" in
            *"$TBOT_VERIFY_CONTAINER"*)
                fail_line "контейнер $TBOT_VERIFY_CONTAINER уже существует (прошлый прогон убит не полностью): удалить его обязан оператор, а не этот скрипт"
                ;;
        esac
    fi

    if [ ${#PROBLEMS[@]} -gt 0 ]; then
        return 1
    fi
    note "готово: каталог $DUMPS_DIR, ключ $(basename "$TBOT_BACKUP_KEY_FILE") ($(stat -c '%a %U:%G %s' "$TBOT_BACKUP_KEY_FILE")), gpg $(gpg --version | awk 'NR==1 {print $3}'), временная база $TBOT_VERIFY_DB"
    return 0
}

preflight || exit 3

# ─── рабочая посуда и замок ────────────────────────────────────────────────────────────────────

mkdir -p "$TBOT_BACKUP_DIR"
exec 9>>"$LOCK_FILE"
if ! flock -n 9; then
    echo "отказ: другой прогон носителя (дамп или проверка восстановления) уже идёт (замок $LOCK_FILE)" >&2
    exit 3
fi

WORK_DIR=$(mktemp -d "$TBOT_BACKUP_DIR/.verify.XXXXXXXX")
GNUPG_HOME=$(mktemp -d "$WORK_DIR/gnupg.XXXXXXXX")
CONTAINER_UP=0

cleanup() {
    # Убираем ровно своё: рабочую посуду и контейнер, который подняли мы. Тот, что нашли до
    # прогона, предпосылки уже отвергли.
    if [ "$CONTAINER_UP" -eq 1 ]; then
        "$TBOT_BACKUP_DOCKER" rm -f "$TBOT_VERIFY_CONTAINER" >/dev/null 2>&1 || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# ─── какая копия проверяется ───────────────────────────────────────────────────────────────────

if [ -z "$DUMP_NAME" ]; then
    if ! LIST=$(python3 "$CATALOG_TOOL" --tool list --catalog "$DUMPS_DIR"); then
        echo "отказ: каталог $DUMPS_DIR не читаем или копий в нём нет" >&2
        exit 3
    fi
    DUMP_NAME=$(printf '%s\n' "$LIST" | awk 'NR==1 {print $3}')
    if [ -z "$DUMP_NAME" ]; then
        echo "отказ: инструмент не назвал ни одной копии" >&2
        exit 3
    fi
    note "проверяется самая свежая копия: $DUMP_NAME"
fi

STEM=${DUMP_NAME%.dump.gpg}
CIPHER="$DUMPS_DIR/$DUMP_NAME"
META_FILE="$DUMPS_DIR/$STEM.dump.meta"

# ─── копия цела до того, как мы что-то восстанавливаем ─────────────────────────────────────────

verify_rc=0
python3 "$CATALOG_TOOL" --tool verify --catalog "$DUMPS_DIR" --dump-name "$DUMP_NAME" ||
    verify_rc=$?
verify_rc=$(map_code "$verify_rc")
if [ "$verify_rc" -ne 0 ]; then
    echo "не готово: копия $DUMPS_DIR не годится для восстановления — восстановление не начинаем" >&2
    exit "$verify_rc"
fi

if [ "$MODE" = check ]; then
    note "готово (--check): копия $DUMP_NAME цела; расшифровка и восстановление не выполнялись"
    exit 0
fi

# ─── расшифровка: копия читается именно этим ключом ───────────────────────────────────────────

if ! PLAIN_BYTES=$(gpg --batch --no-tty --lock-never --quiet --homedir "$GNUPG_HOME" --pinentry-mode loopback \
    --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" | wc -c); then
    echo "не готово: копия $DUMP_NAME не расшифровывается ключом $TBOT_BACKUP_KEY_FILE — ключ не тот или шифртекст испорчен (значение ключа не печатается)" >&2
    exit 4
fi
if ! PLAIN_SHA=$(gpg --batch --no-tty --lock-never --quiet --homedir "$GNUPG_HOME" --pinentry-mode loopback \
    --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" | sha256sum | awk '{print $1}'); then
    echo "не готово: круговая расшифровка $DUMP_NAME не состоялась (sha256 не снят)" >&2
    exit 4
fi
if [ "$PLAIN_BYTES" -eq 0 ] || [ -z "$PLAIN_SHA" ]; then
    echo "не готово: расшифровка вернула 0 байт — шифртекст или ключ не годятся" >&2
    exit 4
fi

plain_rc=0
python3 "$CATALOG_TOOL" --tool verify --catalog "$DUMPS_DIR" --dump-name "$DUMP_NAME" \
    --plain-bytes "$PLAIN_BYTES" --plain-sha256 "$PLAIN_SHA" || plain_rc=$?
plain_rc=$(map_code "$plain_rc")
if [ "$plain_rc" -ne 0 ]; then
    echo "не готово: расшифрованная копия не совпала с манифестом — ключ или шифртекст подделаны/утеряны" >&2
    exit "$plain_rc"
fi

# ─── временный кластер: образ из состава, всё остальное своё ───────────────────────────────────

if [ -z "$IMAGE" ]; then
    if ! SOURCE_ID=$($TBOT_BACKUP_COMPOSE ps -q postgres | awk 'NR==1'); then
        echo "отказ: compose не назвал контейнер службы postgres (состав не разобран: проверьте TBOT_BACKUP_COMPOSE)" >&2
        exit 4
    fi
    if [ -z "$SOURCE_ID" ]; then
        echo "отказ: образ службы postgres не найден (служба не запущена): укажите --image или поднимите состав" >&2
        exit 4
    fi
    if ! IMAGE=$("$TBOT_BACKUP_DOCKER" inspect --format '{{.Config.Image}}' "$SOURCE_ID"); then
        echo "отказ: контейнер $SOURCE_ID не отвечает на inspect: образ временного кластера не получить" >&2
        exit 4
    fi
fi
if [ -z "$IMAGE" ]; then
    echo "отказ: не из чего собрать временный кластер (пустой образ базы)" >&2
    exit 4
fi
note "временный кластер: $IMAGE, каталог данных на tmpfs (${TBOT_VERIFY_TMPFS_SIZE}), сети нет"

if ! "$TBOT_BACKUP_DOCKER" run -d --rm --name "$TBOT_VERIFY_CONTAINER" \
    --network none --read-only --init \
    --memory "$TBOT_VERIFY_MEMORY" --pids-limit 128 \
    --security-opt no-new-privileges:true \
    --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
    --tmpfs "/var/lib/postgresql/data:size=${TBOT_VERIFY_TMPFS_SIZE},mode=1700" \
    --tmpfs "/var/run/postgresql:size=16m,mode=1777" \
    --tmpfs "/tmp:size=64m,mode=1777" \
    --env "POSTGRES_DB=$TBOT_VERIFY_DB" \
    --env "POSTGRES_USER=$TBOT_VERIFY_USER" \
    --env POSTGRES_HOST_AUTH_METHOD=trust \
    --env "POSTGRES_INITDB_ARGS=--auth-local=trust --auth-host=trust" \
    --env TZ=UTC --env PGTZ=UTC \
    "$IMAGE" postgres -c listen_addresses='' >/dev/null; then
    echo "не готово: временный контейнер $TBOT_VERIFY_CONTAINER не запустился" >&2
    exit 4
fi
CONTAINER_UP=1

ready=0
for _ in $(seq 1 "$TBOT_VERIFY_WAIT"); do
    if "$TBOT_BACKUP_DOCKER" exec "$TBOT_VERIFY_CONTAINER" pg_isready \
        -U "$TBOT_VERIFY_USER" -d "$TBOT_VERIFY_DB" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "не готово: временная база не приняла pg_isready за $TBOT_VERIFY_WAIT с" >&2
    "$TBOT_BACKUP_DOCKER" logs --tail 20 "$TBOT_VERIFY_CONTAINER" >&2 || true
    exit 4
fi

# Роли из файла прав заводятся как страховка: дамп несёт `GRANT … TO tbot_app`, и без такой роли
# оператор восстановления упал бы посреди дампа. Права не воссоздаются и не проверяются — этим
# занимается сам файл прав (`ADR-017`, `ADR-018`).
ROLE_SQL=""
if [ -f "$ROLES_SQL" ]; then
    for role_name in $(awk '$1 == "CREATE" && $2 == "ROLE" { print tolower($3) }' "$ROLES_SQL"); do
        case "$role_name" in
            *[!a-z0-9_]* | "")
                echo "отказ: имя роли $role_name из $ROLES_SQL вне грамматики [a-z0-9_]" >&2
                exit 3
                ;;
        esac
        if [ "$role_name" = "$TBOT_VERIFY_USER" ] || [ "$role_name" = postgres ]; then
            continue
        fi
        ROLE_SQL+="do \$\$ begin create role $role_name; exception when duplicate_object then null; end \$\$; "
    done
fi
if [ -n "$ROLE_SQL" ]; then
    if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_VERIFY_CONTAINER" psql --username "$TBOT_VERIFY_USER" \
        --dbname "$TBOT_VERIFY_DB" --no-psqlrc -q -v ON_ERROR_STOP=1 -c "$ROLE_SQL"; then
        echo "не готово: временная база не приняла служебные роли" >&2
        exit 4
    fi
fi

# ─── восстановление: расшифровка идёт прямо в pg_restore, открытого дампа на диске нет ─────────

RESTORE_SECONDS=$SECONDS
if ! gpg --batch --no-tty --lock-never --homedir "$GNUPG_HOME" --pinentry-mode loopback \
    --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" |
    "$TBOT_BACKUP_DOCKER" exec -i "$TBOT_VERIFY_CONTAINER" pg_restore \
        --username "$TBOT_VERIFY_USER" --dbname "$TBOT_VERIFY_DB" \
        --no-owner --no-privileges --exit-on-error; then
    echo "не готово: pg_restore не завершился — восстановление копии $DUMP_NAME не состоялось" >&2
    "$TBOT_BACKUP_DOCKER" logs --tail 20 "$TBOT_VERIFY_CONTAINER" >&2 || true
    exit 4
fi
RESTORE_SECONDS=$((SECONDS - RESTORE_SECONDS))

# ─── тот же реестр против восстановленной базы ────────────────────────────────────────────────

if ! CONTROL_SQL=$(python3 "$CATALOG_TOOL" --tool queries); then
    echo "не готово: реестр контрольных запросов не разобран (сверять нечем)" >&2
    exit 4
fi
ACTUAL_TSV="$WORK_DIR/actual.tsv"
if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_VERIFY_CONTAINER" psql --username "$TBOT_VERIFY_USER" \
    --dbname "$TBOT_VERIFY_DB" --no-psqlrc -v ON_ERROR_STOP=1 -At -c "$CONTROL_SQL" >"$ACTUAL_TSV"; then
    echo "не готово: пачка контрольных запросов не исполнилась против восстановленной базы" >&2
    exit 4
fi
if ! RESTORED_VERSION=$("$TBOT_BACKUP_DOCKER" exec "$TBOT_VERIFY_CONTAINER" psql \
    --username "$TBOT_VERIFY_USER" --dbname "$TBOT_VERIFY_DB" --no-psqlrc -At -c 'show server_version'); then
    echo "не готово: восстановленная база не отвечает на show server_version" >&2
    exit 4
fi

compare_rc=0
python3 "$CATALOG_TOOL" --tool compare --expected-meta "$META_FILE" --actual-tsv "$ACTUAL_TSV" ||
    compare_rc=$?
compare_rc=$(map_code "$compare_rc")

note "восстановление: $(stat -c '%s' "$CIPHER") Б шифртекста → ${PLAIN_BYTES} Б открытого дампа за ${RESTORE_SECONDS} с; временная база $TBOT_VERIFY_DB (postgres $RESTORED_VERSION)"
case "$compare_rc" in
    0)
        note "вердикт: копия восстановилась и контрольные значения совпали — носитель рабочий"
        ;;
    3)
        echo "не готово: контрольные значения восстановленной базы не совпали с манифестом копии (CONTROL_MISMATCH) — копия не годится, нужна проверка по TZ §12.3" >&2
        ;;
    *)
        echo "не готово: сверка контрольных значений не состоялась (код $compare_rc)" >&2
        ;;
esac
exit "$compare_rc"
