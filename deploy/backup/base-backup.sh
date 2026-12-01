#!/usr/bin/env bash
# Копия-основа (`pg_basebackup`) + шифрование до записи + манифест с границами WAL + ретенция
# копий и архива WAL (TZ §14.10, `ADR-002`, `ADR-029` пп. 21, 24–29, задача `T-702` срез `R2b`).
#
# Назначение — закрыть то, чего дамп не даёт физически: контрактный RPO ≤15 мин (TZ §4.13) держит
# replay WAL, а `pg_dump` WAL не воспроизводит. Копия-основа плюс архив сегментов — единственная
# схема, в которой «восстановить на 14 минут назад» вообще означает что-то проверяемое (`ADR-029`
# п. 21). Дампы остаются на своём месте: логическая копия, per-deploy срез и перенос между кластерами.
#
# Где физически снимается копия (замер 2026-11-30): `pg_basebackup` есть в образе `postgres:16.4`
# (`/usr/bin/pg_basebackup`), на хосте его нет — как и `pg_dump`. Поэтому копия идёт так же, как дамп
# `R1`: хозяйский скрипт вызывает `compose exec -T postgres pg_basebackup`, а поток tar сразу уходит
# в `gpg` хоста. Открытая копия на раздел не попадает вообще: существует только конвейер
# `pg_basebackup --pgdata=- | gpg --output <шифртекст>` (`ADR-029` п. 3, п. 24).
#
# `--wal-method=none` — сознательно: WAL в самой копии не нужен, когда есть архив, а его объём на носителе
# 2 vCPU / 3.8 ГиБ / 72 ГиБ — это ещё одна копия всего `pg_wal` на каждую копию-основу. Отказ
# платит связностью: копия без архива сегментов не воспроизводится **вовсе**, и именно поэтому
# предпосылки здесь жёстче, чем у дампа: `archive_mode = off` для дампа — предупреждение, для копии-
# основы — отказ (см. `--check`). Это же причина, по которой команда остаётся gated до `R2c`: на
# площадке архивации нет, и копия-основа была бы там бесполезным грузом на диске.
#
# Границы WAL в манифесте (`ADR-029` п. 25). `start_wal_file` читается ДО запуска копии: это сегмент,
# открытый в момент `pg_current_wal_lsn()`. Он заведомо не ниже реальной точки REDO копии, потому что
# `--checkpoint=fast` заставляет чекпоинт позже этого чтения — граница получается консервативной
# (хранить лишний сегмент дешевле, чем потерять нужный). `stop_wal_file` — сегмент финиша копии: его
# имя даёт метка копии `<сегмент>.<смещение>.backup` (файл метки — копия записи `pg_backup_stop()`),
# сегмент финиша принудительно закрывается `pg_switch_wal()` и дожидается в `pg_stat_archiver` — без
# него копия не доигрывается до своего конца. Разрыв в архиве обнаруживается здесь, а не через сутки
# на восстановлении.
#
# Ретенция (п. 28 этого ADR). Глубина копий-основ — `TBOT_BASE_KEEP` (по умолчанию 2): одна рабочая и
# вторая страховка от нечитаемой свежей копии; контрактного числа для копий-основ в TZ §14.10 нет,
# поэтому число — предложение среза, меняется решением заказчика, а не кодом. Нижняя граница архива
# WAL = минимум по `start_wal_file` среди **хранимых** копий; сегменты строго ниже границы удаляются,
# не ниже — никогда. Метки копий и файлы истории линии времени не удаляются: они весят килобайты, а
# по ним `pg_archivecleanup` понимает, где начинается нужный диапазон (`ADR-029` п. 28).
#
# Что при этом НЕ делается этим срезом (границы `R2b`, п. 30): площадка (каталог `bases/`, ключ,
# включение архивации, рестарт контейнера базы) — это `R2c` с отдельным допуском; расписание — `R4`;
# команды `make backup`, `make restore-verify` и `make base-backup` остаются gated (`ADR-029` п. 9);
# счётчик копий-основ в ежедневной `integrity-check` — отдельный срез.
#
# Запуск на площадке (значений секретов скрипт не читает вслух и не берёт из argv — `ADR-004`):
#   sudo bash deploy/backup/base-backup.sh --check             # предпосылки, копии нет
#   sudo bash deploy/backup/base-backup.sh --dry-run           # имена и оба плана ретенции без правок
#   sudo bash deploy/backup/base-backup.sh                     # копия + манифест + ретенция
#   sudo bash deploy/backup/base-backup.sh --skip-retention     # копия, уборка не трогается
#
# Флаги `--allow-non-root` и `--allow-perms` — только для репетиции на CI-раннере, где нет root и
# боевого каталога. На площадке они не применяются: проверка прав каталога и файла ключа — половина
# смысла `--check` (`ADR-005`).
#
# Коды возврата (набор замкнут, `1` занят `scripts/audit_verify.py`):
#   0 — копия готова и ретенция отработала без алертов;
#   2 — неверные аргументы (в том числе `--keep` вне области);
#   3 — предпосылки не выполнены (в том числе архивации нет) либо алерт политики (`NO_BASE_COPY`,
#       `BOUNDARY_UNKNOWN`, незаархивированный конечный сегмент);
#   4 — сбой инструмента: копия не снялась, расшифровка не состоялась, реестр не разобран.

set -Eeuo pipefail
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CATALOG_TOOL="$REPO_ROOT/scripts/backup_catalog.py"
WAL_TOOL="$REPO_ROOT/scripts/wal_catalog.py"

: "${TBOT_BACKUP_DIR:=/var/backups/tbot}"
: "${TBOT_BACKUP_KEY_FILE:=/etc/tbot/secrets/backup_key}"
: "${TBOT_BACKUP_COMPOSE:=sudo docker compose -f /opt/tbot/deploy/compose.yaml -f /opt/tbot/deploy/compose.prod.yaml --env-file /opt/tbot/deploy/tbot.prod.env}"
: "${TBOT_BACKUP_DB:=tbot}"
: "${TBOT_BACKUP_DB_USER:=tbot}"
# Каталог архива WAL — тот же путь, что у `deploy/postgres/wal-archive-command.sh`: правило уборки
# обязан видеть ровно тот каталог, который пишет архиватор. Расхождение путей дало бы «пустой архив»
# и молчаливое отсутствие уборки.
: "${TBOT_WAL_ARCHIVE_DIR:=$TBOT_BACKUP_DIR/wal}"
: "${TBOT_BASE_KEEP:=2}"
: "${TBOT_BASE_KEEP_SEGMENTS:=4}"
: "${TBOT_BASE_MIN_FREE_KIB:=2097152}"
: "${TBOT_BASE_ARCHIVE_WAIT:=120}"
# Ограничение скорости для площадки (2 vCPU, один диск): пусто — не ограничивать. Значение вида `20M`
# задаёт оператор прод-среза; в стенде и CI оно не нужно.
: "${TBOT_BASE_MAX_RATE:=}"

BASES_DIR="$TBOT_BACKUP_DIR/bases"
LOCK_FILE="$TBOT_BACKUP_DIR/.lock"

MODE=copy
DRY_RUN=0
SKIP_RETENTION=0
SKIP_WAL_CLEANUP=0
ALLOW_NON_ROOT=0
ALLOW_PERMS=0
CHECKPOINT=fast
LABEL=tbot-base
KEEP=$TBOT_BASE_KEEP
KEEP_SEGMENTS=$TBOT_BASE_KEEP_SEGMENTS
PLAN_RC=0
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
        --dry-run) DRY_RUN=1 ;;
        --skip-retention) SKIP_RETENTION=1 ;;
        --skip-wal-cleanup) SKIP_WAL_CLEANUP=1 ;;
        --keep) [ $# -ge 2 ] || die "--keep требует значение"; KEEP=$2; shift ;;
        --keep-segments)
            [ $# -ge 2 ] || die "--keep-segments требует значение"
            KEEP_SEGMENTS=$2
            shift
            ;;
        --checkpoint) [ $# -ge 2 ] || die "--checkpoint требует значение"; CHECKPOINT=$2; shift ;;
        --label) [ $# -ge 2 ] || die "--label требует значение"; LABEL=$2; shift ;;
        --allow-non-root) ALLOW_NON_ROOT=1 ;;
        --allow-perms) ALLOW_PERMS=1 ;;
        -h | --help)
            sed -n '2,64p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "неизвестный аргумент $1" ;;
    esac
    shift
done

case "$CHECKPOINT" in
    fast | spread) ;;
    *) die "--checkpoint обязан быть fast или spread; получено $CHECKPOINT" ;;
esac
# Метка уходит в `pg_basebackup --label` и в манифест; то же значение попадает в имя файла истории
# копии (`<сегмент>.<tli>.backup`) в каталоге архива — поэтому без слэшей, пробелов и прочего, что
# сломает имя файла.
case "$LABEL" in
    "" | *[!A-Za-z0-9._-]*) die "метка «$LABEL» вне грамматики [A-Za-z0-9._-]" ;;
esac
case "$KEEP" in
    *[!0-9]* | "") die "--keep обязан быть целым числом не меньше 1; получено $KEEP" ;;
esac
if [ "$KEEP" -lt 1 ]; then
    die "--keep обязан быть не меньше 1 (иначе копия-основа снимается, чтобы её тут же удалить)"
fi
case "$KEEP_SEGMENTS" in
    *[!0-9]* | "") die "--keep-segments обязан быть целым числом не меньше 0" ;;
esac

# Посторонние коды оболочки переводятся в 4, чтобы набор {0,2,3,4} оставался замкнутым и cron читался
# одинаково в `backup.sh`, `restore-verify.sh`, этом скрипте и `audit_verify.py`.
map_code() {
    code=$1
    if [ "$code" -eq 0 ] || [ "$code" -eq 2 ] || [ "$code" -eq 3 ] || [ "$code" -eq 4 ]; then
        echo "$code"
    else
        echo 4
    fi
}

psql_out() {
    # Один прогон psql с одним или несколькими `-c`: psql исполняет операторы в порядке перечисления,
    # а `-At` даёт голые значения без рамки — их разбирает скрипт, а не человек.
    $TBOT_BACKUP_COMPOSE exec -T postgres psql \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At "$@"
}

# ─── предпосылки ───────────────────────────────────────────────────────────────────────────────

preflight() {
    PROBLEMS=()

    if [ "$(id -u)" -ne 0 ] && [ "$ALLOW_NON_ROOT" -ne 1 ]; then
        fail_line "нужен root (копия читает кластер и пишет в каталог площадки); для репетиции — --allow-non-root"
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
        if [ ! -w "$BASES_DIR" ]; then
            fail_line "каталог $BASES_DIR недоступен для записи"
        fi
    fi

    # Каталог архива WAL обязана показать база, а не этот скрипт: права 0770 root:gid 999 задаёт
    # хозяйский порядок (ADR-029 п. 19), и «каталог появился сам с umask раннера» — не тот случай.
    if [ ! -d "$TBOT_WAL_ARCHIVE_DIR" ]; then
        fail_line "каталог архива WAL $TBOT_WAL_ARCHIVE_DIR не существует: без архива сегментов копия-основа не воспроизводится вообще"
    elif [ -L "$TBOT_WAL_ARCHIVE_DIR" ]; then
        fail_line "$TBOT_WAL_ARCHIVE_DIR — симлинк"
    else
        wal_perms=$(stat -c '%a' "$TBOT_WAL_ARCHIVE_DIR")
        if [ "$ALLOW_PERMS" -ne 1 ]; then
            if [ "$((8#$wal_perms & 8#007))" -ne 0 ]; then
                fail_line "права каталога архива WAL $TBOT_WAL_ARCHIVE_DIR = $wal_perms: мировые биты запрещены (ADR-005)"
            elif [ "$wal_perms" -gt 770 ]; then
                fail_line "права каталога архива WAL $TBOT_WAL_ARCHIVE_DIR = $wal_perms (норма 0770 root:gid 999)"
            fi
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
            # То же точное правило, что у `backup.sh` и архиватора WAL (`ADR-029` п. 19): мировые биты
            # запрещены вовсе, групповое чтение — ровно gid 999.
            if [ "$((8#$key_perms & 8#7000))" -ne 0 ]; then
                fail_line "на файле ключа $TBOT_BACKUP_KEY_FILE есть setuid/setgid/sticky бит ($key_perms)"
            elif [ "$((8#$key_perms & 8#007))" -ne 0 ]; then
                fail_line "права файла ключа $TBOT_BACKUP_KEY_FILE = $key_perms: мировые биты запрещены (ADR-005: наружу — только имя, размер и режим)"
            elif [ "$((8#$key_perms & 8#070))" -ne 0 ] && [ "$key_group" -ne 999 ]; then
                fail_line "права файла ключа $TBOT_BACKUP_KEY_FILE = $key_perms при gid $key_group: групповое чтение разрешено только gid 999 (ADR-029 п. 19)"
            fi
        fi
        if [ "$ALLOW_NON_ROOT" -ne 1 ] && [ "$key_owner" -ne 0 ]; then
            fail_line "владелец файла ключа не root (uid $key_owner)"
        fi
        if [ "$key_size" -lt 16 ]; then
            fail_line "файл ключа короче 16 байт ($key_size) — значение не по форме"
        fi
    fi

    if ! psql_out -c "select 1" >/dev/null 2>&1; then
        fail_line "база не отвечает через «$TBOT_BACKUP_COMPOSE exec -T postgres psql»"
    fi

    # Инструмент копии живёт в образе базы, не на хосте (замер 2026-11-30). Версия читается из
    # `--version` тем же вызовом: если бинарника нет, вызов не проходит, и это предпосылка, а не
    # «попробуем и посмотрим».
    if ! PGBB_VERSION=$($TBOT_BACKUP_COMPOSE exec -T postgres pg_basebackup --version 2>/dev/null |
        awk 'NR==1'); then
        PGBB_VERSION=""
    fi
    if [ -z "$PGBB_VERSION" ]; then
        fail_line "в образе службы postgres нет pg_basebackup: копия-основа снимается внутри контейнера (замер: на хосте его тоже нет)"
    fi

    # Идентичность кластера и стартовая граница. `pg_control_system()` и `pg_walfile_name()` требуют
    # `pg_monitor`/суперюзера: под ролью приложения они не читаются, и это не «потеря одной цифры», а
    # невосстановимая копия — манифест без идентичности не отвечает, ЧЕЙ это кластер (п. 25).
    identity=$($TBOT_BACKUP_COMPOSE exec -T postgres psql \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
        -c "select system_identifier from pg_control_system()" \
        -c "select pg_walfile_name(pg_current_wal_lsn())" 2>/dev/null) || identity=""
    if [ -z "$identity" ]; then
        fail_line "не прочитаны system_identifier и pg_walfile_name(pg_current_wal_lsn()): роли $TBOT_BACKUP_DB_USER нужны права pg_monitor (или владение кластером)"
    fi

    # ─── архивация WAL: для копии-основы это предпосылка, а не предупреждение ───────────────────
    # Значения GUC читаются из `pg_settings` с множителем по колонке `unit`: `show archive_timeout`
    # отвечает в единицах настройки (`10min`), и числовое сравнение на такой строке молча ложно —
    # это измерено на репетиции пробы `R2a` (CI `46471675469`).
    archive_state=$($TBOT_BACKUP_COMPOSE exec -T postgres psql \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
        -c "select setting from pg_settings where name = 'archive_mode'" \
        -c "select coalesce((select setting::numeric * case coalesce(unit, '') when 'ms' then 0.001 when 's' then 1 when 'min' then 60 when 'h' then 3600 else 1 end from pg_settings where name = 'archive_timeout'), -1)" \
        -c "select setting from pg_settings where name = 'archive_command'" \
        -c "select archived_count, failed_count, coalesce(last_failed_time > last_archived_time, false), coalesce(last_failed_wal, '-'), coalesce(last_archived_wal, '-') from pg_stat_archiver" \
        2>/dev/null) || archive_state=""
    if [ -z "$archive_state" ]; then
        fail_line "не прочитано состояние WAL-архивации (pg_settings, pg_stat_archiver): копия-основа без архива сегментов не воспроизводится"
    else
        mapfile -t ARCHIVE_LINES <<<"$archive_state"
        archive_mode=${ARCHIVE_LINES[0]:-?}
        archive_timeout=${ARCHIVE_LINES[1]:-?}
        archive_command=${ARCHIVE_LINES[2]:-?}
        IFS='|' read -r archived_count failed_count failed_is_latest failed_wal last_archived \
            <<<"${ARCHIVE_LINES[3]:-0|0|f|-|-}"
        case "$archive_mode" in
            on | always) ;;
            off)
                fail_line "archive_mode = off: копия-основа без архива WAL не воспроизводится вообще — архивацию включает прод-срез R2c по допуску заказчика (ADR-029 п. 21)"
                ;;
            *) fail_line "archive_mode = $archive_mode: ожидались on или always" ;;
        esac
        case "$archive_command" in
            "" | ";") fail_line "archive_command не задан: постмастер не пишет сегменты на носитель" ;;
        esac
        if [ "$failed_is_latest" = "t" ]; then
            fail_line "WAL-архивация ломается сейчас: неудачная попытка новее удачной (failed_count=$failed_count, последний сбой — сегмент $failed_wal) — копия-основа будет неполной, а база meanwhile копит WAL в PGDATA (ADR-002 «Последствия»)"
        fi
        case "$archive_timeout" in
            *[!0-9.]* | "")
                fail_line "archive_timeout = $archive_timeout: значение не читается числом — проверка не имеет права молча считать это нормой"
                ;;
            0)
                note "внимание: archive_timeout = 0 — сегмент закрывается только по заполнению 16 МиБ и явным переключением; верхняя граница RPO по времени держится не архивацией, а этим прогоном"
                ;;
        esac
        note "WAL: режим $archive_mode, archive_timeout ${archive_timeout} с, заархивировано $archived_count, неудачных $failed_count, последний заархивированный ${last_archived:-нет}"
    fi

    free_kb=$(df -Pk "$TBOT_BACKUP_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -z "${free_kb:-}" ]; then
        fail_line "не прочитан свободный объём раздела $TBOT_BACKUP_DIR"
    elif [ "$free_kb" -lt "$TBOT_BASE_MIN_FREE_KIB" ]; then
        fail_line "свободно ${free_kb} КиБ на разделе носителя — копия-основа это весь кластер, а не логический снимок; порог ${TBOT_BASE_MIN_FREE_KIB} КиБ (ADR-002 «Последствия»)"
    fi

    if [ ${#PROBLEMS[@]} -gt 0 ]; then
        return 1
    fi
    note "готово: каталог $BASES_DIR, архив $TBOT_WAL_ARCHIVE_DIR, ключ $(basename "$TBOT_BACKUP_KEY_FILE") ($(stat -c '%a %U:%G %s' "$TBOT_BACKUP_KEY_FILE")), $PGBB_VERSION, gpg $(gpg --version | awk 'NR==1 {print $3}'), свободно ${free_kb} КиБ"
    return 0
}

# ─── только предпосылки ────────────────────────────────────────────────────────────────────────

if [ "$MODE" = check ]; then
    if preflight; then
        exit 0
    fi
    exit 3
fi

if [ "$DRY_RUN" -eq 1 ]; then
    note "репетиция (--dry-run): копия не снимается, каталоги не меняются"
elif ! preflight; then
    exit 3
fi

# ─── план уборки: и до копии, и после (в репетиции — единственный разбор) ──────────────────────

# Счётчик копий-основ нужен, чтобы различить два разных «3»: «копий на носителе ещё нет» (репетиция
# до первой копии — ожидаемое состояние носителя: планировать нечем, удалять нечего) и «копии есть, но
# граница не вычисляется» (`BOUNDARY_UNKNOWN` — манифесты копий не читаются, нужен человек).
# Основание — `--tool base-list`: он печатает по строке на копию и отвечает `3` на пустом каталоге,
# то есть пустой каталог и отсутствие копий здесь — одно и то же, без разбора манифестов в оболочке.
count_bases() {
    set +e
    listing=$(python3 "$CATALOG_TOOL" --tool base-list --bases-dir "$BASES_DIR" 2>/dev/null)
    set -e
    printf '%s' "$(printf '%s\n' "$listing" | awk 'NF {c++} END {print c + 0}')"
}


show_plan() {
    apply_flag=$1
    # Второй аргумент — «это репетиция»: в ней отсутствие копий-основ не имеет права становиться
    # кодом `3`, иначе `--dry-run` на свежем носителе всегда красный и оператор перестаёт верить
    # коду. Настоящий прогон после снятие копии обязан получить `3`, если граница не вычислилась.
    rehearsal=${2:-0}
    present=$(count_bases)
    # Худший из кодов политики уходит в вердикт прогона: `3` означает «нужен человек» (нет копии-
    # основы, граница не вычислилась), и cron обязан увидеть это кодом, а не строкой в журнале.
    set +e
    python3 "$CATALOG_TOOL" --tool base-retention --bases-dir "$BASES_DIR" --keep "$KEEP" $apply_flag
    rc=$(map_code "$?")
    set -e
    if [ "$rc" -eq 3 ]; then
        if [ "$rehearsal" -eq 1 ] && [ "$present" -eq 0 ]; then
            note "копий-основ на носителе ещё нет: в репетиции это ожидаемо, граница уборки появится вместе с первой копией (ADR-029 п. 23)"
        else
            echo "АЛЕРТ: копий-основ на носителе нет — нижняя граница WAL не вычисляется (ADR-029 п. 23)" >&2
            PLAN_RC=3
        fi
    elif [ "$rc" -ne 0 ]; then
        PLAN_RC=$rc
    fi
    if [ "$SKIP_WAL_CLEANUP" -eq 1 ]; then
        note "уборка архива WAL пропущена по флагу (--skip-wal-cleanup)"
        return 0
    fi
    set +e
    python3 "$WAL_TOOL" --archive-dir "$TBOT_WAL_ARCHIVE_DIR" --bases-dir "$BASES_DIR" \
        --keep-bases "$KEEP" --keep-segments "$KEEP_SEGMENTS" $apply_flag
    rc=$(map_code "$?")
    set -e
    if [ "$rc" -eq 3 ]; then
        if [ "$rehearsal" -eq 1 ] && [ "$present" -eq 0 ]; then
            note "граница архива WAL не вычисляется по той же причине: копий-основ нет, сегменты не удалены"
        else
            echo "АЛЕРТ: граница архива WAL не вычисляется — сегменты не удаляются (ADR-029 пп. 23, 28)" >&2
            PLAN_RC=3
        fi
    elif [ "$rc" -ne 0 ] && [ "$PLAN_RC" -eq 0 ]; then
        PLAN_RC=$rc
    fi
    return 0
}

if [ "$DRY_RUN" -eq 1 ]; then
    UTC_NOW=$(date -u +%Y%m%dT%H%M%SZ)
    mapfile -t NAMES < <(python3 "$CATALOG_TOOL" --tool base-name --utc "$UTC_NOW")
    note "имя копии, которое дал бы этот прогон: ${NAMES[0]:-?}"
    show_plan "" 1
    exit "$PLAN_RC"
fi

# ─── копия-основа ──────────────────────────────────────────────────────────────────────────────

mkdir -p "$BASES_DIR"
exec 9>>"$LOCK_FILE"
if ! flock -n 9; then
    echo "отказ: другой прогон носителя (дамп, проверка восстановления или копия-основа) уже идёт (замок $LOCK_FILE)" >&2
    exit 3
fi

UTC_NOW=$(date -u +%Y%m%dT%H%M%SZ)
# Имена даёт инструмент: `--tool base-name` печатает копию, чек-сумму и манифест подряд. Суффиксы
# обязано знать одно место — иначе политика удаления смотрит на одни имена, а запись делает другие.
mapfile -t NAMES < <(python3 "$CATALOG_TOOL" --tool base-name --utc "$UTC_NOW")
if [ "${#NAMES[@]}" -ne 3 ]; then
    echo "отказ: инструмент вернул не три имени копии-основы" >&2
    exit 4
fi
BASE_NAME=${NAMES[0]}
SHA_NAME=${NAMES[1]}
META_NAME=${NAMES[2]}

TMP_DIR=$(mktemp -d "$BASES_DIR/.tmp.XXXXXXXX")
GNUPG_HOME=$(mktemp -d "$TMP_DIR/gnupg.XXXXXXXX")
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

CIPHER="$TMP_DIR/$BASE_NAME"
SHA_FILE="$TMP_DIR/$SHA_NAME"
META_FILE="$TMP_DIR/$META_NAME"
CONTROL_TSV="$TMP_DIR/control.tsv"
RECOVERY_TSV="$TMP_DIR/recovery.tsv"
COPY_LABEL="$LABEL-$UTC_NOW"

# Граница начала — ДО копии и до чекпоинта, который заставит `--checkpoint=fast`: сегмент, открытый
# сейчас, заведомо не ниже точки REDO будущей копии (п. 25).
identity=$($TBOT_BACKUP_COMPOSE exec -T postgres psql \
    --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
    -c "select system_identifier from pg_control_system()" \
    -c "select pg_walfile_name(pg_current_wal_lsn())")
SYSTEM_ID=${identity%%$'\n'*}
START_WAL=${identity##*$'\n'}

MAX_RATE_ARGS=()
if [ -n "$TBOT_BASE_MAX_RATE" ]; then
    MAX_RATE_ARGS+=(--max-rate="$TBOT_BASE_MAX_RATE")
fi

COPY_SECONDS=$SECONDS
# `pipefail` включён сверху и обязан оставаться: обрыв `pg_basebackup` внутри конвейера иначе дал бы
# «успешный» пустой шифртекст. Ключ — только `--passphrase-file` (не в argv: видно в `ps`) и только с
# `--batch --no-tty --lock-never --pinentry-mode loopback --homedir`: без них `gpg` не отвечает
# ошибкой, а встаёт в ожидание фразы (замер `gpg 2.4.9`, CI `46418204788`), а под cron это висящий
# процесс с удержанным замком. `--output` обязан стоять ДО `--decrypt`/списков операндов: после
# операнда `--output` не считается опцией (замер CI `46471675469`). Имя опции отказа от WAL —
# `--wal-method=none`: `--no-wal` у `pg_basebackup` не существует (замер CI `46500248182`:
# `unrecognized option '--no-wal'`), и «похожий флаг» здесь читается как намерение, а не как ошибка.
# Копия стекается клиенту и уходит в `gpg` конвейером: в 16.4 это `--pgdata=-` плюс `--format=tar`.
# Серверный target (`--target=…`) не используется: в 16.4 он исключает и `-D`, и `--format` (замеры
# CI `46501204909`: `cannot specify both format and backup target`, и `46502179441`: `cannot specify
# both output directory and backup target`), а перечень target'ов страницы `docs/16` знает только
# `client`, `server:<путь>` и `blackhole` — формы `server-tar` в ней нет. `--compress=none` — явный
# несжатый поток: шифрует его `gpg`, а не tar (`ADR-029` п. 3). `--dbname` — строка соединения
# (conninfo), а не имя базы: «просто имя» отвергает libpq ещё до соединения (замер CI `46504237638`:
# `missing "=" after "tbot" in connection info string`), при этом само имя базы `pg_basebackup`
# игнорирует (`docs/16`: снимок берётся отдельным соединением), так что форма `dbname=…` здесь —
# единственная честная, а не украшение. `--verbose` — не украшение тоже: сообщения о фазах
# («initiating base backup, waiting for checkpoint to complete», «backup end point») идут в stderr,
# и без них копия, застрявшая на чекпойнте, неотличима от копии, которая идёт (замер CI `46507841130`:
# 22 минуты тишины вместо отказа).
# Журнал `pg_basebackup -v` пишется в отдельный файл: из него читаются точки старта и финиша
# копии (ниже) и по нему же разбирается зависшая копия. Временный каталог удаляется ловушкой.
BB_LOG="$TMP_DIR/pg_basebackup.log"
if ! $TBOT_BACKUP_COMPOSE exec -T postgres pg_basebackup \
    --pgdata=- --format=tar --compress=none --wal-method=none \
    --checkpoint="$CHECKPOINT" --label="$COPY_LABEL" --no-password --verbose \
    --username "$TBOT_BACKUP_DB_USER" --dbname "dbname=$TBOT_BACKUP_DB" "${MAX_RATE_ARGS[@]}" \
    2>"$BB_LOG" |
    gpg --batch --no-tty --lock-never --homedir "$GNUPG_HOME" \
        --pinentry-mode loopback --passphrase-file "$TBOT_BACKUP_KEY_FILE" \
        --symmetric --cipher-algo AES256 --output "$CIPHER"; then
    echo "отказ: pg_basebackup не завершился — копия-основа не состоялась" >&2
    exit 4
fi
COPY_SECONDS=$((SECONDS - COPY_SECONDS))

if [ ! -s "$CIPHER" ]; then
    echo "отказ: шифртекст пуст — копия-основа не состоялась" >&2
    exit 4
fi

# Круговая проверка на месте: размер и sha256 открытой копии снимаются расшифровкой записанного
# шифртекста, открытая копия на раздел не пишется. Проходов два (`wc -c` и `sha256sum`) вместо
# `>(…)`-подстановки: оболочка НЕ ждёт завершения подстановки процесса, и усечённый хэш в манифесте
# хуже, чем лишний проход по копии (`ADR-029` п. 24). Заодно это проверка, что копия читается ИМЕННО
# этим ключом: кривой ключ виден сейчас, а не на `pitr-rehearse` через сутки.
PLAIN_BYTES=$(gpg --batch --no-tty --lock-never --quiet --homedir "$GNUPG_HOME" \
    --pinentry-mode loopback --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" | wc -c)
PLAIN_SHA=$(gpg --batch --no-tty --lock-never --quiet --homedir "$GNUPG_HOME" \
    --pinentry-mode loopback --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" |
    sha256sum | awk '{print $1}')
if [ "${PLAIN_BYTES:-0}" -eq 0 ] || [ -z "$PLAIN_SHA" ]; then
    echo "отказ: круговая расшифровка вернула 0 байт — шифртекст или ключ не годятся" >&2
    exit 4
fi
CIPHER_BYTES=$(stat -c '%s' "$CIPHER")
CIPHER_SHA=$(cd "$TMP_DIR" && sha256sum "$BASE_NAME" | awk '{print $1}')
printf '%s  %s\n' "$CIPHER_SHA" "$BASE_NAME" >"$SHA_FILE"

# ─── Границы WAL копии ───────────────────────────────────────────────────────────────────────
# Нижняя граница — сегмент, открытый ДО копии и до чекпойнта, который заставит `--checkpoint=fast`:
# он заведомо не ниже точки REDO будущей копии (п. 25), то есть граница консервативная и WAL под
# копию срежется чуть позже, чем мог бы. Верхняя граница — сегмент финиша копии: архив обязан
# дотянуться до него, иначе копия не доигрывается до собственного конца и воспроизводить её нельзя.
#
# Верхнюю границу даёт имя метки копии (`<сегмент>.<смещение>.backup`): файл метки — копия записи
# `pg_backup_stop()`, и сегмент, названный в её имени, содержит финиш копии по построению. Точки
# старта и финиша из журнала `pg_basebackup -v` («write-ahead log start point: 0/…», «write-ahead
# log end point: 0/…») служат сверкой и запасным путём.
#
# Прежняя верхняя граница — «сегмент, открытый вставкой LSN сразу после копии» — оказалась неверной;
# замер CI 46524979075: копия отказала `WAL_NOT_ARCHIVED` на `000000010000000000000007`, хотя сегмент
# её финиша `000000010000000000000006` и метка `000000010000000000000006.00000028.backup` ушли в
# архив за секунды (`archived_count = 6`, `failed_count = 0`). Причина: LSN вставки стоял в самом
# начале следующего файла — файл пустой, архивация его не видит, а `pg_switch_wal()` на пустом
# текущем файле ничего не делает (docs/16: «if there has been no write-ahead log activity since the
# last WAL switch, pg_switch_wal does nothing»). Ждали архивации сегмента, в котором архивировать
# нечего. Переключение WAL остаётся — это штатная идиома сразу после копии (закрыть сегмент финиша,
# не дожидаясь `archive_timeout`), но повторяется оно внутри цикла ожидания и только пока текущий
# сегмент не ушёл дальше границы; успех ожидания от него не зависит.
STOP_WAL=''
BOUNDARY_SOURCE=''
label=$(psql_out -c "select name from pg_ls_archive_statusdir() where name like '%.backup.done' order by name desc limit 1" 2>/dev/null || true)
label=${label%.done}
if [ -n "$label" ]; then
    STOP_WAL=${label%%.*}
    BOUNDARY_SOURCE='сигнал архивации метки копии'
fi
if [ -z "$STOP_WAL" ]; then
    label=$(ls -1 "$TBOT_WAL_ARCHIVE_DIR" 2>/dev/null |
        sed -n -E '/^[0-9A-Fa-f]{24}\.[0-9A-Fa-f]{8}\.backup\.gpg$/p' | sort | tail -1 || true)
    label=${label%.gpg}
    if [ -n "$label" ]; then
        STOP_WAL=${label%%.*}
        BOUNDARY_SOURCE='имя метки копии на носителе'
    fi
fi
if [ -z "$STOP_WAL" ]; then
    bb_end_lsn=$(sed -n -E 's/^pg_basebackup: (write-ahead log|WAL) end point: ([^ ]+).*$/\2/p' "$BB_LOG" 2>/dev/null || true)
    if [ -n "$bb_end_lsn" ]; then
        STOP_WAL=$(psql_out -c "select pg_walfile_name('$bb_end_lsn'::pg_lsn)" 2>/dev/null || true)
        [ -n "$STOP_WAL" ] && BOUNDARY_SOURCE='журнал pg_basebackup'
    fi
fi
if [ -z "$STOP_WAL" ]; then
    echo 'отказ: сегмент финиша копии не вычислился — ни сигнала метки в archive_status, ни имени на носителе, ни точки финиша в журнале pg_basebackup (WAL_BOUNDARIES_UNKNOWN)' >&2
    exit 3
fi

bb_start_lsn=$(sed -n -E 's/^pg_basebackup: (write-ahead log|WAL) start point: ([^ ]+).*$/\2/p' "$BB_LOG" 2>/dev/null || true)
if [ -n "$bb_start_lsn" ]; then
    tool_start=$(psql_out -c "select pg_walfile_name('$bb_start_lsn'::pg_lsn)" 2>/dev/null || true)
    [ -n "$tool_start" ] && START_WAL="$tool_start"
fi
if [ "$START_WAL" \> "$STOP_WAL" ]; then
    echo "отказ: границы копии перевёрнуты: начало $START_WAL позже конца $STOP_WAL (WAL_BOUNDARIES_UNKNOWN)" >&2
    exit 3
fi
echo "границы WAL копии: $START_WAL … $STOP_WAL (источник верхней: ${BOUNDARY_SOURCE:-нет})"
psql_out -c "select pg_switch_wal()" >/dev/null

archived_ok=0
for _ in $(seq 1 "$TBOT_BASE_ARCHIVE_WAIT"); do
    last_archived=$(psql_out -c "select coalesce(last_archived_wal, '') from pg_stat_archiver")
    current_wal=$(psql_out -c "select pg_walfile_name(pg_current_wal_lsn())")
    # Сверка по первым 24 символам: в `last_archived_wal` легитимно стоит имя метки копии
    # (`<сегмент>.<смещение>.backup`), а метка уходит в архив после своего сегмента — значит её
    # префикс и есть доказательство того, как далеко ушла архивация.
    archived_upto=${last_archived:0:24}
    if [ -n "$archived_upto" ] &&
        { [ "$archived_upto" \> "$STOP_WAL" ] || [ "$archived_upto" = "$STOP_WAL" ]; }; then
        archived_ok=1
        break
    fi
    # Пока сегмент границы — текущий (незакрытый), его закрытие нельзя отдавать `archive_timeout`
    # (в стенде 600 с): переключение повторяется. Это подстраховка, а не условие успеха: пустой
    # текущий файл переключением не закрывается (см. выше).
    if [ "$current_wal" \< "$STOP_WAL" ] || [ "$current_wal" = "$STOP_WAL" ]; then
        psql_out -c "select pg_switch_wal()" >/dev/null
    fi
    sleep 1
done
if [ "$archived_ok" -ne 1 ]; then
    # Отдельный вердикт и отдельный код: копия на носителе остаётся (её сняли честно), но она не
    # доигрывается до своего конца, и убирать сегменты под неё нельзя.
    failed_info=$(psql_out -c "select 'сбой на ' || coalesce(a.last_failed_wal, 'нет') || ', всего неудач ' || a.failed_count || ', последний сбой — ' || coalesce(a.last_failed_time::text, 'нет') || ', заархивировано ' || a.archived_count || ', переключений WAL ' || w.wal_switches || ', текущий сегмент ' || pg_walfile_name(pg_current_wal_lsn()) from pg_stat_archiver a cross join pg_stat_wal w" || true)
    signals=$(psql_out -c "select coalesce(string_agg(name, ' '), 'пусто') from pg_ls_archive_statusdir() where name like '$STOP_WAL%'" || true)
    echo "не готово: сегмент $STOP_WAL не заархивирован за $TBOT_BASE_ARCHIVE_WAIT с (последний заархивированный ${last_archived:-нет}; сигналы архивации по границе: ${signals:-нет}; $failed_info) — копия $BASE_NAME лежит на носителе, ретенция WAL в этом прогоне не применяется (WAL_NOT_ARCHIVED)" >&2
    exit 3
fi

# Контрольные значения — одной пачкой (`psql -c` с несколькими операторами = один имплицитный
# транзакт, все значения сняты с одного снимка) и уже после копии: это факты о структуре кластера на
# момент конца копии, с ними и сверяется воспроизведённая копия (`ADR-029` пп. 5, 25).
CONTROL_SQL=$(python3 "$CATALOG_TOOL" --tool queries)
psql_out -v ON_ERROR_STOP=1 -At -c "$CONTROL_SQL" >"$CONTROL_TSV"
PG_VERSION=$(psql_out -c 'show server_version')

# Требования источника к размерам кластера (`ADR-029` п. 32): Postgres отказывает восстановлению,
# если временный или standby-кластер меньше того, что было у источника в момент снятие копии:
# `recovery aborted because of insufficient parameter settings` и `DETAIL: max_connections = 40 is
# a lower setting than on the primary server, where its value was 60` (замер CI `46561445953`).
# Значения источника снимаются здесь и ложатся в манифест копии: это единственный источник таких
# значений, доступный восстановлению офлайн — `config_file` базы примонтирован вне каталога данных
# и в копию не попадает, а на площадке он повышается ещё и отдельным файлом override.
psql_out -v ON_ERROR_STOP=1 -F $'\t' -c "
    select name, setting from pg_settings
     where name in ('max_connections', 'superuser_reserved_connections', 'max_worker_processes',
                    'max_wal_senders', 'max_prepared_transactions', 'max_locks_per_transaction')
     order by name" >"$RECOVERY_TSV"

python3 "$CATALOG_TOOL" --tool base-meta \
    --out "$META_FILE" --utc "$UTC_NOW" --base-name "$BASE_NAME" \
    --plain-bytes "$PLAIN_BYTES" --cipher-bytes "$CIPHER_BYTES" \
    --cipher-sha256 "$CIPHER_SHA" --plain-sha256 "$PLAIN_SHA" \
    --pg-version "postgres $PG_VERSION" --pgbb-version "$PGBB_VERSION" \
    --gpg-version "gpg $(gpg --version | awk 'NR==1 {print $3}')" \
    --control-tsv "$CONTROL_TSV" \
    --start-wal-file "$START_WAL" --stop-wal-file "$STOP_WAL" \
    --system-identifier "$SYSTEM_ID" --recovery-tsv "$RECOVERY_TSV" \
    --label "$COPY_LABEL" \
    --checkpoint "$CHECKPOINT" --wal-included no

mv "$CIPHER" "$BASES_DIR/$BASE_NAME"
mv "$SHA_FILE" "$BASES_DIR/$SHA_NAME"
mv "$META_FILE" "$BASES_DIR/$META_NAME"

(cd "$BASES_DIR" && sha256sum -c "$SHA_NAME" >/dev/null)

# Само-проверка собранной копии на месте: тройка, хэши, перечень контрольных значений против реестра
# и ГЛАВНОЕ — границы WAL в грамматике. Копия с кривой границей выглядит как копия, а ретенция по ней
# вырежет сегменты, без которых она не воспроизведётся.
verify_rc=0
python3 "$CATALOG_TOOL" --tool base-verify --bases-dir "$BASES_DIR" --base-name "$BASE_NAME" \
    --plain-bytes "$PLAIN_BYTES" --plain-sha256 "$PLAIN_SHA" || verify_rc=$?
verify_rc=$(map_code "$verify_rc")
if [ "$verify_rc" -ne 0 ]; then
    echo "не готово: собранная копия-основа не проходит само-проверку каталога — ретенция не применяется" >&2
    exit "$verify_rc"
fi

note "копия $BASE_NAME: открытой ${PLAIN_BYTES} Б, шифртекста ${CIPHER_BYTES} Б за ${COPY_SECONDS} с, sha256 шифртекста ${CIPHER_SHA:0:12}…, границы WAL $START_WAL … $STOP_WAL"

# ─── ретенция: сначала копии, потом архив WAL ───────────────────────────────────────────────────
# Порядок не косметика: граница считается по **оставшимся** копиям. Если бы архив режется раньше,
# под удалённую старейшую копию остались бы лишние сегменты (безвредно), а под оставшуюся свежую —
# граница уехала бы вперёд до копии, которую ещё не проверили (ADR-029 п. 28).

if [ "$SKIP_RETENTION" -eq 1 ]; then
    note "ретенция копий-основ пропущена по флагу (--skip-retention); архив WAL в этом прогоне не убирается"
    exit 0
fi

if [ "$SKIP_WAL_CLEANUP" -ne 1 ]; then
    # Граница печатается до удаления сегментов: прогон обязан оставить в журнале, по какой копии он
    # её вычислил (вывод `wal_catalog.py`).
    set +e
    python3 "$CATALOG_TOOL" --tool base-boundary --bases-dir "$BASES_DIR" --keep "$KEEP" |
        awk 'NR <= 2 || /^вердикт/ {print}'
    set -e
fi

show_plan "--apply"
exit "$PLAN_RC"
