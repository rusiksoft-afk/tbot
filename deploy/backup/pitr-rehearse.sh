#!/usr/bin/env bash
# PITR-репетиция: копия-основа + архив WAL поднимаются во **временном** кластере до указанной точки,
# идентичность кластера и контрольные значения сверяются (TZ §14.10 «Проверка» и «восстановление из
# резервной копии», `ADR-002` пп. 2, 5, `ADR-029` пп. 25, 27, 28, задача `T-702` срез `R2b`).
#
# Назначение — ответить на вопрос, на который `restore-verify` (`R3`) не отвечает вообще: дамп
# доказывает, что логическая копия читается, но контрактный RPO ≤15 мин (TZ §4.13) держит replay WAL,
# а `pg_dump` WAL не воспроизводит физически (`ADR-029` п. 21). Значит «бэкап есть» становится
# проверяемым утверждением только здесь: копия-основа + сегменты архива → кластер, доигранный до
# конкретной минуты, в котором есть то, что было на ту минуту, и нет того, чего ещё не было.
#
# Что проверяется по порядку (каждая граница — отдельный вердикт и отдельный код):
#   1. предпосылки: каталог копий-основ, архив WAL, ключ, `docker`, имя временного контейнера свободно,
#      временные имена не совпадают с боевой базой;
#   2. копия-основа годится **до расшифровки**: тройка файлов, sha256 шифртекста против манифеста и
#      против файла чек-суммы, размеры, перечень контрольных значений против реестра и границы WAL в
#      грамматике (`--tool base-verify`) — вердикт `COPY_UNUSABLE`, код 3;
#   3. архив не обрывается под копией: сегменты `start_wal_file` и `stop_wal_file` из манифеста лежат
#      в архиве — вердикт `ARCHIVE_GAP`, код 3. Именно этот прогон проверяет, что ретенция WAL
#      (`scripts/wal_catalog.py`) не срезала нужный диапазон;
#   4. копия расшифровывается **этим** ключом и раскладывается во временный `pgdata` на `tmpfs`
#      (открытый tar на раздел не пишется — `ADR-029` п. 3);
#   5. идентичность кластера сверяется дважды и обе сверки дают вердикт `IDENTITY_MISMATCH`, код 3:
#      до подъёма любой посуды — манифест против живого источника (`pg_control_system()`), это ответ
#      на вопрос «копия снята с ЭТОГО кластера»; после восстановления — манифест против поднятого
#      кластера, это ответ на вопрос «то, что поднялось, — действительно разложенная копия»;
#   5а. временный кластер доигрывается до цели (`recovery.signal` + `restore_command` =
#      `deploy/postgres/wal-restore-command.sh`);
#   6. цель PITR выдержана: маркер, записанный ПОСЛЕ копии и ДО цели, в восстановленной базе есть;
#      маркер, записанный ПОСЛЕ цели, его нет — вердикт `RECOVERY_TARGET_MISMATCH`, код 3. Первый
#      маркер заодно доказывает, что replay архива действительно был (в копии `pg_wal` пуст: копия
#      снята с `--wal-method=none`);
#   7. тот же реестр `deploy/backup/control_queries.toml` против восстановленной базы и сверка с
#      манифестом копии (`--tool compare`): расхождение жёсткого яруса — `CONTROL_MISMATCH`, код 3;
#      отличие счётчиков — `CONTROL_ADVISED`, код 0. Счётчики здесь отличаются по физике: доигранный
#      WAL принёс изменения, которых не было в момент снятия копии, и это ожидаемо (п. 28 ADR-029).
#
# Контур временного кластера (`ADR-029` п. 27). Как в `R3`: из состава берётся только **образ**
# службы `postgres`; своё — имя контейнера, каталог данных на `tmpfs`, `--network none` (наружу нет
# пути, подключения идут только через unix-сокет внутри контейнера), ни одного опубликованного порта,
# `--read-only`, `--rm`, `--user 999:999` (uid/gid пользователя образа базы; entrypoint подавлен
# намеренно: `initdb` временному кластеру не нужен — каталог приходит из копии), те же capability, что
# у службы базы (`compose.yaml`, якорь `x-db-runtime`).
#
# Отличие от `R3` одно и оно принципиально: дамп восстанавливается в пустой кластер, а копия-основа
# ЕСТЬ кластер, поэтому порядок обратный — сначала положить tar в `tmpfs`, потом поднимать `postgres`.
# Отсюда три следствия, и каждое стоит в коде явно: (1) `initdb` обязан НЕ запускаться (для этого
# `--entrypoint sleep`, а не штатный вход образа); (2) каталог данных принадлежит uid 999 через опции
# `tmpfs` (entrypoint от root, который обычно и делает `chown`, у нас не работает); (3) аутентификация
# внутри временного кластера задаётся отдельным `hba_file` (именно так называется этот GUC;
# `pg_hba_file` Postgres не знает) со строкой `local all all trust`:
# `pg_hba` из копии могла бы требовать пароль, которого этот прогон читать не вправе (`ADR-005`:
# значение `db_password` живёт в секрете, смонтированном только базе), а сеть контейнеру уже закрыла
# `--network none` — тот же постур, что `POSTGRES_HOST_AUTH_METHOD=trust` в `R3`.
#
# Открытый сегмент и открытый tar. Ни того, ни другого на разделе нет: tar расшифровывается в
# конвейер `gpg --decrypt | docker exec -i … tar -x` и существует только в буферах конвейера и в
# `tmpfs` временного кластера; сегменты архива расшифровывает `wal-restore-command.sh`, и его вывод
# — `.tmp.*` → `sync` → `mv` внутри того же `tmpfs` (`ADR-029` пп. 3, 27). Значение ключа — только
# `--passphrase-file`; каждый вызов `gpg` несёт `--batch --no-tty --lock-never --pinentry-mode
# loopback`: без них `gpg` не отвечает ошибкой, а встаёт в ожидание фразы (замер `gpg 2.4.9`), и под
# cron это висящий процесс с удержанным замком, а не отказ.
#
# Запуск на площадке (команда хозяйского доступа, как `backup.sh` и `restore-verify.sh`):
#   sudo bash deploy/backup/pitr-rehearse.sh --check                    # копия и архив целы, восстановления нет
#   sudo bash deploy/backup/pitr-rehearse.sh                            # самая свежая копия, доигрывание до конца архива
#   sudo bash deploy/backup/pitr-rehearse.sh --target-time '2026-11-30 03:15:00+00'
#   sudo bash deploy/backup/pitr-rehearse.sh --base-name tbot-base-20261130T031500Z-full.base.tar.gpg
#   sudo bash deploy/backup/pitr-rehearse.sh --image postgres:16.4      # если служба базы не запущена
#
# Флаги `--allow-non-root` и `--allow-perms` — только для репетиции на CI-раннере, где нет root и
# боевого каталога. На площадке они не применяются: проверка прав каталога и файла ключа — половина
# смысла `--check` (`ADR-005`).
#
# Разница кодов — не косметика, а смысл (набор замкнут, `1` занят `scripts/audit_verify.py`):
#   0 — копия доигралась до цели, идентичность совпала, жёсткий ярус контрольных значений совпал;
#   2 — неверные аргументы (имя копии вне грамматики, цель не разбирается как метка времени);
#   3 — вердикт вынесен и требует человека: предпосылки не выполнены (коллизия имени контейнера,
#       архив обрывается под копией), копия не годится, идентичность не та, цель PITR не выдержана
#       или значения жёсткого яруса не совпали;
#   4 — прогон не дошёл до сверки: контейнер не поднялся, tar не разложился, база не приняла
#      `pg_isready`, пачка контрольных запросов не исполнилась.

set -Eeuo pipefail
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CATALOG_TOOL="$REPO_ROOT/scripts/backup_catalog.py"
RESTORE_CMD="$REPO_ROOT/deploy/postgres/wal-restore-command.sh"

: "${TBOT_BACKUP_DIR:=/var/backups/tbot}"
: "${TBOT_BACKUP_KEY_FILE:=/etc/tbot/secrets/backup_key}"
: "${TBOT_BACKUP_COMPOSE:=sudo docker compose -f /opt/tbot/deploy/compose.yaml -f /opt/tbot/deploy/compose.prod.yaml --env-file /opt/tbot/deploy/tbot.prod.env}"
: "${TBOT_BACKUP_DOCKER:=docker}"
: "${TBOT_BACKUP_DB:=tbot}"
: "${TBOT_BACKUP_DB_USER:=tbot}"
: "${TBOT_WAL_ARCHIVE_DIR:=$TBOT_BACKUP_DIR/wal}"
: "${TBOT_BASE_KEEP:=2}"
# Имена посуды. Совпадения с боевой базой допускать нельзя: та же ошибка классом, что `up` со списком
# сервисов (§1.20) — один неверный параметр даёт команду писать в живую базу.
: "${TBOT_PITR_CONTAINER:=tbot-pitr-rehearsal}"
: "${TBOT_PITR_TMPFS_SIZE:=2g}"
: "${TBOT_PITR_MEMORY:=1g}"
: "${TBOT_PITR_WAIT:=180}"
# Каталог данных временного кластера — внутри `tmpfs`, и свой: сам корень `tmpfs` мы не контролируем
# по правам, а `postgres` требует режим не шире 0700.
: "${TBOT_PITR_PGDATA:=/var/lib/postgresql/data/rehearsal}"

BASES_DIR="$TBOT_BACKUP_DIR/bases"
LOCK_FILE="$TBOT_BACKUP_DIR/.lock"

MODE=rehearse
BASE_NAME=""
TARGET_TIME=""
IMAGE=""
PROBE_TABLE=""
EXPECT_PRESENT=""
EXPECT_ABSENT=""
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
        --base-name)
            [ $# -ge 2 ] || die "--base-name требует значение"
            BASE_NAME=$2
            shift
            ;;
        --target-time)
            [ $# -ge 2 ] || die "--target-time требует значение"
            TARGET_TIME=$2
            shift
            ;;
        --image) [ $# -ge 2 ] || die "--image требует значение"; IMAGE=$2; shift ;;
        --probe-table)
            [ $# -ge 2 ] || die "--probe-table требует значение"
            PROBE_TABLE=$2
            shift
            ;;
        --expect-present)
            [ $# -ge 2 ] || die "--expect-present требует значение"
            EXPECT_PRESENT=$2
            shift
            ;;
        --expect-absent)
            [ $# -ge 2 ] || die "--expect-absent требует значение"
            EXPECT_ABSENT=$2
            shift
            ;;
        --allow-non-root) ALLOW_NON_ROOT=1 ;;
        --allow-perms) ALLOW_PERMS=1 ;;
        -h | --help)
            sed -n '2,77p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "неизвестный аргумент $1" ;;
    esac
    shift
done

# Имя копии проверяется сразу за аргументами — до предпосылок и до всякой работы с файлом: из него
# собираются путь и аргумент `gpg`, и отказ обязан быть кодом 2 («неверный аргумент»), а не кодом 3
# («вердикт о копии»). Грамматика — та же, что у `scripts/backup_catalog.py` (там же и живёт).
if [ -n "$BASE_NAME" ]; then
    case "$BASE_NAME" in
        "" | */* | *[!A-Za-z0-9._-]*)
            die "имя копии «$BASE_NAME» вне грамматики tbot-base-<UTC>-full.base.tar.gpg (без каталога и без «/»)"
            ;;
        *.base.tar.gpg) ;;
        *) die "имя копии «$BASE_NAME» обязано заканчиваться на .base.tar.gpg" ;;
    esac
fi

# Метка времени цели: её нельзя подставлять в shell-строку или в SQL-литерал как попало взятую
# строку — разбирается формой. Разрешены `ГГГГ-ММ-ДД` и ISO-8601 с временем и смещением; `T` допустим
# как разделитель (так её печатают инструменты каталога).
#
# Смещение принимается и как `±ЧЧ`, и как `±ЧЧ:ММ`/`±ЧЧММ`. Замер CI `46543185131`: цель берут из
# `psql -At -c 'select clock_timestamp()'`, а Postgres печатает смещение без минут, когда минут нет:
# `2026-12-01 00:14:04.524094+00`. Прежняя форма `[+-][0-9]{2}:?[0-9]{2}` требовала четыре цифры и
# отвергала `+00` кодом `2` — репетиция умирала на разборе собственного аргумента, не доходя до
# восстановления, а вывод скрипта ещё и терялся в присваивании переменной на шаге PITR.
if [ -n "$TARGET_TIME" ]; then
    # Регулярка — в отдельной переменной: внутри `[[ =~ ]]` литерал в квадратных скобках
    # (`[T\ ]`) читается как «T, обратный слеш или пробел», то есть принимает и обратный слеш.
    target_re='^[0-9]{4}-[0-9]{2}-[0-9]{2}([ T][0-9]{2}:[0-9]{2}(:[0-9]{2}(\.[0-9]{1,6})?)?([+-][0-9]{2}(:?[0-9]{2})?|Z)?)?$'
    if [[ ! $TARGET_TIME =~ $target_re ]]; then
        die "цель «$TARGET_TIME» не разбирается как метка времени (ГГГГ-ММ-ДД[ЧЧ:ММ[:СС[.дроб]][±ЧЧ[:ММ]]])"
    fi
fi
if [ -n "$PROBE_TABLE" ]; then
    case "$PROBE_TABLE" in
        *[!a-z0-9_]* | "") die "имя таблицы пробы «$PROBE_TABLE» вне грамматики [a-z0-9_]" ;;
    esac
    if [ -z "$EXPECT_PRESENT" ] && [ -z "$EXPECT_ABSENT" ]; then
        die "--probe-table имеет смысл только вместе с --expect-present и/или --expect-absent"
    fi
fi
for token in "$EXPECT_PRESENT" "$EXPECT_ABSENT"; do
    case "$token" in
        *[!A-Za-z0-9_-]*) die "маркер «$token» вне грамматики [A-Za-z0-9_-]" ;;
    esac
done

map_code() {
    code=$1
    if [ "$code" -eq 0 ] || [ "$code" -eq 2 ] || [ "$code" -eq 3 ] || [ "$code" -eq 4 ]; then
        echo "$code"
    else
        echo 4
    fi
}

# ─── предпосылки ───────────────────────────────────────────────────────────────────────────────

preflight() {
    PROBLEMS=()

    if [ "$(id -u)" -ne 0 ] && [ "$ALLOW_NON_ROOT" -ne 1 ]; then
        fail_line "нужен root (копия читается из каталога площадки и поднимает контейнер); для репетиции — --allow-non-root"
    fi

    for tool in gpg sha256sum flock python3 stat mktemp awk; do
        command -v "$tool" >/dev/null 2>&1 || fail_line "на хосте нет $tool"
    done

    if [ ! -d "$BASES_DIR" ]; then
        fail_line "каталог копий-основ $BASES_DIR не существует (его заводит хозяйский срез R2c, ADR-002 п. 1)"
    elif [ -L "$BASES_DIR" ]; then
        fail_line "$BASES_DIR — симлинк: каталог резервных копий не должен вести наружу"
    else
        perms=$(stat -c '%a' "$BASES_DIR")
        if [ "$ALLOW_PERMS" -ne 1 ] && [ "$perms" -gt 750 ]; then
            fail_line "права каталога $BASES_DIR = $perms (норма 700/750: там шифртексты копий)"
        fi
    fi

    if [ ! -d "$TBOT_WAL_ARCHIVE_DIR" ]; then
        fail_line "каталог архива WAL $TBOT_WAL_ARCHIVE_DIR не существует: без сегментов копия-основа не доигрывается"
    elif [ -L "$TBOT_WAL_ARCHIVE_DIR" ]; then
        fail_line "$TBOT_WAL_ARCHIVE_DIR — симлинк"
    fi

    if [ ! -f "$RESTORE_CMD" ]; then
        fail_line "нет скрипта restore_command $RESTORE_CMD: восстанавливаемый кластер остаётся без источника сегментов"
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
            # То же точное правило, что у `backup.sh`, `restore-verify.sh` и архиватора WAL
            # (`ADR-029` п. 19): мировых бит нет вовсе, групповое чтение — ровно gid 999.
            if [ "$((8#$key_perms & 8#7000))" -ne 0 ]; then
                fail_line "на файле ключа есть setuid/setgid/sticky бит ($key_perms)"
            elif [ "$((8#$key_perms & 8#007))" -ne 0 ]; then
                fail_line "права файла ключа = $key_perms: мировые биты запрещены (ADR-005: наружу — только имя, размер и режим)"
            elif [ "$((8#$key_perms & 8#070))" -ne 0 ] && [ "$key_group" -ne 999 ]; then
                fail_line "права файла ключа = $key_perms при gid $key_group: групповое чтение разрешено только gid 999 (ADR-029 п. 19)"
            fi
        fi
        if [ "$ALLOW_NON_ROOT" -ne 1 ] && [ "$key_owner" -ne 0 ]; then
            fail_line "владелец файла ключа не root (uid $key_owner)"
        fi
        if [ "$key_size" -lt 16 ]; then
            fail_line "файл ключа короче 16 байт ($key_size) — значение не по форме"
        fi
    fi

    if ! command -v "$TBOT_BACKUP_DOCKER" >/dev/null 2>&1; then
        fail_line "нет docker ($TBOT_BACKUP_DOCKER): PITR-репетиция поднимает отдельный контейнер"
    elif ! "$TBOT_BACKUP_DOCKER" info >/dev/null 2>&1; then
        fail_line "демон docker не отвечает через «$TBOT_BACKUP_DOCKER info»"
    fi

    case "$TBOT_PITR_PGDATA" in
        /*) ;;
        *) fail_line "каталог данных временного кластера обязан быть абсолютным: $TBOT_PITR_PGDATA" ;;
    esac

    # Чужой контейнер с именем репетиции: скрипт обязан отказаться, а не «затереть как своё»
    # (тот же смысл, что в `restore-verify.sh`). Разбор — через переменную и `case`: конвейер с
    # `grep -q` под `pipefail` даёт ложный отказ из-за SIGPIPE у писателя.
    if [ -z "$IMAGE" ]; then
        existing=$("$TBOT_BACKUP_DOCKER" ps -a \
            --filter "name=^/${TBOT_PITR_CONTAINER}\$" --format '{{.Names}}' 2>/dev/null || true)
        case "$existing" in
            *"$TBOT_PITR_CONTAINER"*)
                fail_line "контейнер $TBOT_PITR_CONTAINER уже существует (прошлый прогон убит не полностью): удалить его обязан оператор, а не этот скрипт"
                ;;
        esac
    fi

    free_kb=$(df -Pk "$TBOT_BACKUP_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -n "${free_kb:-}" ] && [ "$free_kb" -lt $((1024 * 1024)) ]; then
        fail_line "свободно ${free_kb} КиБ на разделе носителя — репетиция не начинается (ADR-002 «Последствия»)"
    fi

    if [ ${#PROBLEMS[@]} -gt 0 ]; then
        return 1
    fi
    note "готово: каталог $BASES_DIR, архив $TBOT_WAL_ARCHIVE_DIR, ключ $(basename "$TBOT_BACKUP_KEY_FILE") ($(stat -c '%a %U:%G %s' "$TBOT_BACKUP_KEY_FILE")), временный контейнер $TBOT_PITR_CONTAINER, restore_command $(basename "$RESTORE_CMD")"
    return 0
}

preflight || exit 3

# ─── рабочая посуда и замок ─────────────────────────────────────────────────────────────────────

mkdir -p "$TBOT_BACKUP_DIR"
exec 9>>"$LOCK_FILE"
if ! flock -n 9; then
    echo "отказ: другой прогон носителя (дамп, копия-основа или проверка) уже идёт (замок $LOCK_FILE)" >&2
    exit 3
fi

WORK_DIR=$(mktemp -d "$TBOT_BACKUP_DIR/.pitr.XXXXXXXX")
GNUPG_HOME=$(mktemp -d "$WORK_DIR/gnupg.XXXXXXXX")
CONTAINER_UP=0

cleanup() {
    # Убираем ровно своё: контейнер, который подняли мы, и рабочую посуду. Тот, что нашли до прогона,
    # предпосылки уже отвергли. Данные временного кластера живут на tmpfs — с контейнером они
    # исчезают из памяти, на раздел им попадать некуда.
    if [ "$CONTAINER_UP" -eq 1 ]; then
        "$TBOT_BACKUP_DOCKER" rm -f "$TBOT_PITR_CONTAINER" >/dev/null 2>&1 || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# ─── какая копия восстанавливается ─────────────────────────────────────────────────────────────

if [ -z "$BASE_NAME" ]; then
    if ! LIST=$(python3 "$CATALOG_TOOL" --tool base-list --bases-dir "$BASES_DIR"); then
        echo "отказ: каталог $BASES_DIR не читаем или копий-основ в нём нет" >&2
        exit 3
    fi
    BASE_NAME=$(printf '%s\n' "$LIST" | awk 'NR==1 {print $3}')
    if [ -z "$BASE_NAME" ]; then
        echo "отказ: инструмент не назвал ни одной копии-основы" >&2
        exit 3
    fi
    note "восстанавливается самая свежая копия-основа: $BASE_NAME"
fi

STEM=${BASE_NAME%.base.tar.gpg}
CIPHER="$BASES_DIR/$BASE_NAME"
META_FILE="$BASES_DIR/$STEM.base.tar.meta"

# ─── копия годится до того, как мы что-то поднимаем ─────────────────────────────────────────────

verify_rc=0
python3 "$CATALOG_TOOL" --tool base-verify --bases-dir "$BASES_DIR" --base-name "$BASE_NAME" ||
    verify_rc=$?
verify_rc=$(map_code "$verify_rc")
if [ "$verify_rc" -ne 0 ]; then
    echo "не готово: копия-основа $BASE_NAME не годится для восстановления (COPY_UNUSABLE) — PITR не начинаем" >&2
    exit "$verify_rc"
fi

# Границы и идентичность берёт инструмент каталога: разбор JSON манифеста в bash — тот же класс
# дефекта, что склейка суффиксов имён (одно поле переедет — и сверка молча сверяет не то).
FACTS_TSV=$(python3 "$CATALOG_TOOL" --tool base-facts --bases-dir "$BASES_DIR" \
    --base-name "$BASE_NAME") || {
    echo "не готово: манифест копии $BASE_NAME не читается инструментом каталога" >&2
    exit 4
}
START_WAL=$(printf '%s\n' "$FACTS_TSV" | awk -F'\t' '$1 == "start_wal_file" {print $2}')
STOP_WAL=$(printf '%s\n' "$FACTS_TSV" | awk -F'\t' '$1 == "stop_wal_file" {print $2}')
SYSTEM_ID=$(printf '%s\n' "$FACTS_TSV" | awk -F'\t' '$1 == "system_identifier" {print $2}')
if [ -z "$START_WAL" ] || [ -z "$STOP_WAL" ] || [ -z "$SYSTEM_ID" ]; then
    echo "не готово: в манифесте $META_FILE нет границ WAL или идентичности кластера — PITR не начинается (ADR-029 п. 25)" >&2
    exit 3
fi

# Требования источника к размерам кластера (`ADR-029` п. 32). Postgres сверяет эти параметры при
# восстановлении и отказывает, если кластер, который поднимается, меньше источника: `FATAL: recovery
# aborted because of insufficient parameter settings` и `DETAIL: max_connections = 40 is a lower
# setting than on the primary server, where its value was 60` (замер CI `46561445953` — временный
# кластер жил своими значениями и умер, не доиграв ни одной записи после цели). Значения берутся из
# манифеста копии: иного источника у офлайн-восстановления нет — `config_file` базы примонтирован вне
# каталога данных и в копию не попадает, а на площадке он повышается отдельным файлом override,
# которого в репозитории нет.
RECOVERY_ARGS=()
RECOVERY_SUMMARY=""
for guc in max_connections superuser_reserved_connections max_worker_processes max_wal_senders max_prepared_transactions max_locks_per_transaction; do
    guc_value=$(printf '%s\n' "$FACTS_TSV" | awk -F'\t' -v name="$guc" '$1 == name {print $2}')
    case "$guc_value" in
        "" | *[!0-9]*)
            echo "не готово: в манифесте $META_FILE нет recovery-параметра $guc — временный кластер может оказаться меньше источника, и Postgres оборвёт восстановление (ADR-029 п. 32)" >&2
            exit 3
            ;;
    esac
    RECOVERY_ARGS+=(-c "$guc=$guc_value")
    RECOVERY_SUMMARY="$RECOVERY_SUMMARY $guc=$guc_value"
done

# Архив обязан покрывать копию: ровно этот прогон и ловит случай, когда ретенция WAL срезала
# диапазон, нужный оставшейся копии (или когда сегменты не дошли до носителя). Проверка — по
# наличию двух границ, а не по «сколько файлов в каталоге».
for needed in "$START_WAL" "$STOP_WAL"; do
    if [ ! -r "$TBOT_WAL_ARCHIVE_DIR/$needed.gpg" ]; then
        echo "не готово: сегмента $needed нет в архиве $TBOT_WAL_ARCHIVE_DIR — копия $BASE_NAME не доигрывается ни до своей точки, ни дальше (ARCHIVE_GAP)" >&2
        exit 3
    fi
done

if [ "$MODE" = check ]; then
    note "готово (--check): копия-основа $BASE_NAME цела, архив покрывает её границы ($START_WAL … $STOP_WAL); восстановление не выполнялось"
    exit 0
fi

# ─── временный кластер: образ из состава, всё остальное своё ────────────────────────────────────

# Контейнер службы базы нужен всегда, даже когда образ задан явно (`--image`): по нему сверяется
# идентичность источника. `compose ps -q` ничего не запускает и состояние состава не меняет.
if ! SOURCE_ID=$($TBOT_BACKUP_COMPOSE ps -q postgres | awk 'NR==1'); then
    echo "отказ: compose не назвал контейнер службы postgres (состав не разобран: проверьте TBOT_BACKUP_COMPOSE)" >&2
    exit 4
fi
if [ -z "$SOURCE_ID" ]; then
    echo "отказ: служба postgres не запущена: идентичность копии сверить не с чем, а образ временного кластера взять не из чего (поднимите состав; при --image всё равно нужен живой источник)" >&2
    exit 4
fi
if [ -z "$IMAGE" ]; then
    if ! IMAGE=$("$TBOT_BACKUP_DOCKER" inspect --format '{{.Config.Image}}' "$SOURCE_ID"); then
        echo "отказ: контейнер $SOURCE_ID не отвечает на inspect: образ временного кластера не получить" >&2
        exit 4
    fi
fi
if [ -z "$IMAGE" ]; then
    echo "отказ: не из чего собирать временный кластер (пустой образ базы)" >&2
    exit 4
fi
if [ ! -r "$TBOT_BACKUP_KEY_FILE" ]; then
    echo "отказ: файл ключа не читается этим прогоном — расшифровка невозможна" >&2
    exit 4
fi

# Ранняя сверка идентичности (`ADR-029` п. 25). Это не дубль поздней сверки после восстановления:
# поздняя отвечает на вопрос «то, что поднялось, — действительно разложенная копия» (подменённый
# каталог данных), ранняя — на вопрос «копия снята с ЭТОГО кластера». Ранняя стоит один запрос и
# отсекает подменённый `system_identifier` до создания контейнера: замер CI `46568254498` — проба
# с подменённым идентификатором дошла до поднятия временного кластера (а в том шаге состав не был
# разобран) и умерла вердиктом про compose, так и не произнеся `IDENTITY_MISMATCH`. Проверка
# состояния «копия чужого кластера» не должна стоить поднятия кластера и не должна становиться
# проверкой разбора состава.
if ! SOURCE_SYSTEM_ID=$($TBOT_BACKUP_COMPOSE exec -T postgres psql         --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At         -c "select system_identifier from pg_control_system()"); then
    echo "отказ: живой кластер не ответил на select system_identifier: идентичность копии сверить не с чем (роли $TBOT_BACKUP_DB_USER нужен pg_monitor, как при снятии копии)" >&2
    exit 4
fi
case "$SOURCE_SYSTEM_ID" in
    "" | *[!0-9]*)
        echo "отказ: идентификатор источника не разбирается: <$SOURCE_SYSTEM_ID> — идентичность копии сверить не с чем" >&2
        exit 4
        ;;
esac
if [ "$SOURCE_SYSTEM_ID" != "$SYSTEM_ID" ]; then
    echo "отказ: копия $BASE_NAME снята не этого кластера: в манифеста $SYSTEM_ID, у источника $SOURCE_SYSTEM_ID (IDENTITY_MISMATCH) — поднят был бы чужой кластер, а контрольные значения сверялись бы не с тем, чем надо" >&2
    exit 3
fi
note "идентичность подтверждена до подъёма кластера: копия и источник — одна система ($SYSTEM_ID)"

note "временный кластер: $IMAGE, каталог данных на tmpfs (${TBOT_PITR_TMPFS_SIZE}), сети нет, цель ${TARGET_TIME:-конец архива}"
note "требования источника к размерам кластера (из манифеста копии):$RECOVERY_SUMMARY"

# `--entrypoint sleep` — намеренно: штатный вход образа запускает `initdb` для пустого каталога, а
# нам нужен обратный порядок (сначала tar из копии, потом `postgres`). `--user 999:999` — uid/gid
# пользователя образа базы: без root-entrypoint правами каталога данных управляем мы сами.
if ! "$TBOT_BACKUP_DOCKER" run -d --rm --name "$TBOT_PITR_CONTAINER" \
    --entrypoint sleep --user 999:999 \
    --network none --read-only --init \
    --memory "$TBOT_PITR_MEMORY" --pids-limit 128 \
    --security-opt no-new-privileges:true \
    --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
    --tmpfs "/var/lib/postgresql/data:size=${TBOT_PITR_TMPFS_SIZE},uid=999,gid=999,mode=0700" \
    --tmpfs "/var/run/postgresql:size=16m,mode=1777" \
    --tmpfs "/tmp:size=64m,mode=1777" \
    --volume "$TBOT_WAL_ARCHIVE_DIR:/var/backups/tbot/wal:ro" \
    --volume "$TBOT_BACKUP_KEY_FILE:/run/secrets/backup_key:ro" \
    --volume "$RESTORE_CMD:/etc/postgresql/wal-restore-command.sh:ro" \
    --env TZ=UTC --env PGTZ=UTC \
    "$IMAGE" infinity >/dev/null; then
    echo "не готово: временный контейнер $TBOT_PITR_CONTAINER не запустился" >&2
    exit 4
fi
CONTAINER_UP=1

if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" tar --version >/dev/null 2>&1; then
    echo "не готово: в образе $IMAGE нет tar — копию-основу некуда разложить" >&2
    exit 4
fi

# Разложение копии: расшифровка идёт сразу в `tar`, открытого тара на разделе нет (`ADR-029` п. 3).
if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" mkdir -m 700 -p "$TBOT_PITR_PGDATA"; then
    echo "не готово: временный кластер не создал каталог данных $TBOT_PITR_PGDATA" >&2
    exit 4
fi
REHEARSAL_SECONDS=$SECONDS
if ! gpg --batch --no-tty --lock-never --homedir "$GNUPG_HOME" --pinentry-mode loopback \
    --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" |
    "$TBOT_BACKUP_DOCKER" exec -i "$TBOT_PITR_CONTAINER" tar -x -C "$TBOT_PITR_PGDATA" -f -; then
    echo "не готово: tar копии $BASE_NAME не разложился — шифртекст испорчен или образ не годится" >&2
    "$TBOT_BACKUP_DOCKER" logs --tail 20 "$TBOT_PITR_CONTAINER" >&2 || true
    exit 4
fi
REHEARSAL_SECONDS=$((SECONDS - REHEARSAL_SECONDS))
if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" test -f "$TBOT_PITR_PGDATA/global/pg_control"; then
    echo "не готово: разложенный каталог не похож на кластер (нет global/pg_control)" >&2
    exit 4
fi
# С `--wal-method=none` копия приходит без содержимого `pg_wal`: весь диапазон обязана дать архивная цепочка.
# Именно поэтому каталог создаётся здесь явно, а «если он есть» — не проверка, а условие старта.

# Свой `pg_hba` — см. шапку: пароль из копии этот прогон читать не вправе, сети у контейнера нет.
if ! printf 'local all all trust\n' |
    "$TBOT_BACKUP_DOCKER" exec -i "$TBOT_PITR_CONTAINER" \
        sh -c 'cat > "$1"' sh "$TBOT_PITR_PGDATA/rehearsal_pg_hba.conf"; then
    echo "не готово: временный кластер не принял собственный pg_hba" >&2
    exit 4
fi
if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" mkdir -m 700 -p "$TBOT_PITR_PGDATA/pg_wal"; then
    echo "не готово: временный кластер не создал pg_wal для сегментов из архива" >&2
    exit 4
fi
if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" rm -f "$TBOT_PITR_PGDATA/postmaster.pid"; then
    echo "не готово: временный кластер не снял postmaster.pid из копии" >&2
    exit 4
fi
# Флаг восстановления: без него `postgres` открыл бы кластер как основной, и копия поехала бы вперёд
# без replay (а заодно начала бы писать свою линию времени в архив, которого у неё нет).
if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" touch "$TBOT_PITR_PGDATA/recovery.signal"; then
    echo "не готово: временный кластер не принял recovery.signal" >&2
    exit 4
fi

# ─── доигрывание: recovery.signal + restore_command поверх копии ───────────────────────────────
# Все параметры уходят аргументами `postgres`, а не правкой `postgresql.conf` из копии: копия обязана
# остаться той, что снята с площадки, а настройка репетиции — остаться в прогоне. `archive_mode = off`
# обязана быть здесь: восстановленный кластер не имеет права писать в архив (он примонтирован :ro), и
# уж конечно не имеет права сделать боевой архив своей новой линией времени.
PG_ARGS=(
    -D "$TBOT_PITR_PGDATA"
    -c listen_addresses=
    -c archive_mode=off
    -c 'unix_socket_directories=/var/run/postgresql'
    # Абсолютный путь обязателен: относительное значение `hba_file` Postgres разбирает не относительно
    # каталога данных, а относительно каталога конфигурации/рабочего каталога процесса. Замер CI
    # `46551523348`: `hba_file=rehearsal_pg_hba.conf` дал `could not open file "/rehearsal_pg_hba.conf"`
    # и `FATAL: could not load /rehearsal_pg_hba.conf` — файл лежит в каталоге данных, а искался в корне.
    -c "hba_file=$TBOT_PITR_PGDATA/rehearsal_pg_hba.conf"
    -c 'restore_command=bash /etc/postgresql/wal-restore-command.sh %f %p'
    -c 'recovery_target_action=promote'
    # Размеры кластера — те, что были у источника (см. выше): Postgres требует «не меньше», а не
    # «как удобно прогону».
    "${RECOVERY_ARGS[@]}"
)
# Путь архива и файл ключа уходят окружением процесса `postgres`, а не параметром `-c`: Postgres не
# принимает незнакомые имена конфигурации, а `restore_command` наследует окружение постмастера. Так
# путь архива остаётся заданным в одном месте — в скрипте `restore_command` (`ADR-029` п. 27).
PG_ENV=(-e TBOT_WAL_ARCHIVE_DIR=/var/backups/tbot/wal -e TBOT_WAL_KEY_FILE=/run/secrets/backup_key)
if [ -n "$TARGET_TIME" ]; then
    # Цель ставится строго ДО первой записи, чей коммит не раньше цели (`inclusive = false`): со
    # штатным `inclusive = true` остановка происходит ПОСЛЕ первой транзакции после цели (docs/16),
    # и маркер, записанный через несколько секунд после цели, вошёл бы в восстановленную базу — проба
    # «его быть не должно» была бы заведомо красной. Смысл PITR «на минуту назад» — не вернуть запись,
    # сделанную после цели, поэтому цель здесь exclusive, а не inclusive.
    PG_ARGS+=(-c "recovery_target_time=$TARGET_TIME" -c recovery_target_inclusive=false)
else
    note "внимание: цель не задана — доигрывание идёт до конца архива; PITR «на минуту назад» этим прогоном не проверяется"
fi

# `bash -c 'exec postgres "$@" …' bash "${PG_ARGS[@]}"` — параметры уходят позиционными аргументами
# без экранирования: в `restore_command` есть пробелы и `%f`/`%p`, и любое цитирование внутри
# строки-программы было бы местом, где они теряются. Журнал процесса — в `/tmp` (tmpfs), чтобы
# отказ восстановления читался, а не молча пропадал в `-d`.
if ! "$TBOT_BACKUP_DOCKER" exec -d "${PG_ENV[@]}" "$TBOT_PITR_CONTAINER" \
    bash -c 'exec postgres "$@" >> /tmp/rehearsal.log 2>&1' bash "${PG_ARGS[@]}"; then
    echo "не готово: postgres временного кластера не запущен" >&2
    exit 4
fi

# Программа раннего отказа — отдельная строка для sh внутри контейнера: команды разделены
# переводами строк, а не обратными слешами, потому что внутри одинарных кавычек слеш с переводом
# строки стал бы частью аргумента.
CRASH_PROBE='grep -q "database system is shut down" "$1" ||
             grep -v -e "database system is starting up" -e "not yet accepting connections" "$1" |
             grep -q FATAL'
ready=0
crashed=0
for _ in $(seq 1 "$TBOT_PITR_WAIT"); do
    if "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" pg_isready \
        -U "$TBOT_BACKUP_DB_USER" -d "$TBOT_BACKUP_DB" >/dev/null 2>&1; then
        ready=1
        break
    fi
    # Ранний отказ: постмастер умер — ждать весь таймаут бессмысленно. Замер CI 46547474183:
    # параметр, которого Postgres не знает, даёт FATAL unrecognized configuration parameter за
    # секунду, а прогон ждал 180 с и выглядел как «восстановление не завершилось».
    #
    # Но FATAL в журнале порождает и сама проба готовности: пока кластер доигрывает архив, каждая
    # pg_isready получает отказ, и postmaster пишет «FATAL: the database system is starting up»
    # (чуть позже — not yet accepting connections). Замер CI 46557514818: восстановление шло
    # (starting backup recovery with redo LSN 0/6000028, restore_command уже вызывался за
    # сегментами), а прогон оборвался вердиктом о завершении постмастера — grep поймал отказ
    # нашей же пробы. Поэтому ранний отказ ставится на строку «database system is shut down»,
    # которую postmaster пишет при выходе (и удачном, и аварийном), либо на FATAL, отказом
    # готовности не являющийся.
    if "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" sh -c "$CRASH_PROBE" sh /tmp/rehearsal.log 2>/dev/null; then
        crashed=1
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    if [ "$crashed" -eq 1 ]; then
        echo "не готово: постмастер временного кластера завершился (цель ${TARGET_TIME:-конец архива}, границы $START_WAL … $STOP_WAL) — журнал ниже" >&2
    else
        echo "не готово: временный кластер не принял pg_isready за $TBOT_PITR_WAIT с — восстановление не завершилось (цель ${TARGET_TIME:-конец архива}, границы $START_WAL … $STOP_WAL)" >&2
    fi
    "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" tail -n 30 /tmp/rehearsal.log >&2 || true
    exit 4
fi

# Идентичность: восстановленный кластер обязан быть копией ЭТОГО кластера. `system_identifier`
# пишется в манифест именно для этого (`ADR-029` п. 25); совпадение значит «копия из этой же
# системы», расхождение — «в архиве лежит чужой кластер», и никакая сверка счётчиков этого не
# заменит.
RECOVERED_ID=$("$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" psql \
    --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
    -c 'select system_identifier from pg_control_system()') || {
    echo "не готово: восстановленный кластер не отвечает на select system_identifier" >&2
    exit 4
}
VERDICT_RC=0
if [ "$RECOVERED_ID" != "$SYSTEM_ID" ]; then
    echo "не готово: идентичность кластера не совпала: копии $SYSTEM_ID, восстановленный $RECOVERED_ID (IDENTITY_MISMATCH) — контрольные значения сравнивать не с чем" >&2
    VERDICT_RC=3
fi

# ─── цель PITR: маркер после копии обязан быть, маркер после цели — его нет ────────────────────
if [ -n "$PROBE_TABLE" ] && [ "$VERDICT_RC" -eq 0 ]; then
    if [ -n "$EXPECT_PRESENT" ]; then
        found=$("$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" psql \
            --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
            -c "select count(*) from $PROBE_TABLE where token = '$EXPECT_PRESENT'") || {
            echo "не готово: маркер $EXPECT_PRESENT не читается из восстановленной базы" >&2
            exit 4
        }
        if [ "${found:-0}" -eq 0 ]; then
            echo "не готово: маркер $EXPECT_PRESENT, записанный до цели, в восстановленной базе не найден (RECOVERY_TARGET_MISMATCH) — replay архива не дошёл до нужной точки" >&2
            VERDICT_RC=3
        else
            note "replay подтверждён: маркер $EXPECT_PRESENT (записан после копии) в восстановленной базе есть"
        fi
    fi
    if [ -n "$EXPECT_ABSENT" ]; then
        later=$("$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" psql \
            --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
            -c "select count(*) from $PROBE_TABLE where token = '$EXPECT_ABSENT'") || {
            echo "не готово: маркер $EXPECT_ABSENT не читается из восстановленной базы" >&2
            exit 4
        }
        if [ "${later:-0}" -ne 0 ]; then
            echo "не готово: маркер $EXPECT_ABSENT, записанный после цели, вернулся в восстановленную базу (RECOVERY_TARGET_MISMATCH) — доигрывание проехало цель" >&2
            VERDICT_RC=3
        else
            note "цель выдержана: маркер $EXPECT_ABSENT (записан после цели) в восстановленной базе отсутствует"
        fi
    fi
elif [ -z "$PROBE_TABLE" ]; then
    note "внимание: таблица пробы не задана (--probe-table) — что доигрывание остановилось ровно на цели, этим прогоном не проверяется"
fi

# ─── тот же реестр против восстановленной базы ──────────────────────────────────────────────────
if [ "$VERDICT_RC" -eq 0 ]; then
    if ! CONTROL_SQL=$(python3 "$CATALOG_TOOL" --tool queries); then
        echo "не готово: реестр контрольных запросов не разобран (сверять нечем)" >&2
        exit 4
    fi
    ACTUAL_TSV="$WORK_DIR/actual.tsv"
    if ! "$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" psql --username "$TBOT_BACKUP_DB_USER" \
        --dbname "$TBOT_BACKUP_DB" --no-psqlrc -v ON_ERROR_STOP=1 -At -c "$CONTROL_SQL" \
        >"$ACTUAL_TSV"; then
        echo "не готово: пачка контрольных запросов не исполнилась против восстановленной базы" >&2
        exit 4
    fi
    if ! RESTORED_VERSION=$("$TBOT_BACKUP_DOCKER" exec "$TBOT_PITR_CONTAINER" psql \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
        -c 'show server_version'); then
        echo "не готово: восстановленная база не отвечает на show server_version" >&2
        exit 4
    fi

    compare_rc=0
    python3 "$CATALOG_TOOL" --tool compare --expected-meta "$META_FILE" --actual-tsv "$ACTUAL_TSV" ||
        compare_rc=$?
    compare_rc=$(map_code "$compare_rc")
    case "$compare_rc" in
        0) note "контрольные значения восстановленной базы совпали с манифестом копии (advisory-отличия допустимы: доигранный WAL принёс изменения после копии)" ;;
        3)
            echo "не готово: жёсткий ярус контрольных значений не совпал с манифестом копии (CONTROL_MISMATCH) — копия не годится, нужна проверка по TZ §12.3" >&2
            VERDICT_RC=3
            ;;
        *)
            echo "не готово: сверка контрольных значений не состоялась (код $compare_rc)" >&2
            VERDICT_RC=4
            ;;
    esac
    note "PITR: $(stat -c '%s' "$CIPHER") Б шифртекста → кластер за ${REHEARSAL_SECONDS} с (postgres $RESTORED_VERSION), цель ${TARGET_TIME:-конец архива}"
fi

case "$VERDICT_RC" in
    0) note "вердикт: копия-основа плюс архив WAL доигрались до цели — носитель рабочий, RPO проверяем" ;;
    3) note "вердикт: PITR-репетиция не пройдена — нужен человек (см. строки «не готово» выше)" ;;
    4) note "вердикт: прогон не дошёл до сверки — повторить после проверки предпосылок" ;;
esac
exit "$VERDICT_RC"
