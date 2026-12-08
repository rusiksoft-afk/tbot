#!/usr/bin/env bash
# Дамп базы + шифрование + манифест + ретенция: носитель резервных копий (TZ §14.10, `ADR-002`,
# `ADR-029`, задача `T-702` срез `R1`).
#
# Назначение — закрыть первую половину `ADR-002` п. 2 и п. 5: `pg_dump -Fc` шифруется **до записи**
# в каталог, рядом ложатся чек-сумма шифртекста и манифест с контрольными значениями, затем
# применяется ретенция «3 ежедневных + 2 еженедельных + 3 pre-deploy» с потолком носителя
# (число держит `scripts/backup_catalog.py`: `ADR-002` п. 4 в редакции `ADR-084`).
#
# Почему дамп снимает хозяйский скрипт, а не процесс `jobs` (`ADR-029` п. 2): `pg_dump` есть только
# в образе базы (замер 2026-11-30: на хосте `pg_dump` ABSENT, в образе `postgres:16.4` —
# `/usr/bin/pg_dump`; в образе `jobs` его нет). Вызывать Docker из контейнера — это смонтировать
# сокет Docker API в процесс, который и так пишет в журнал, и ещё один `#nosec` при зафиксированном
# уровне подавлений 14. Счётчик «сколько дампов и какие» живёт не здесь, а в ежедневной
# `integrity-check` (срез `R2`).
#
# Состав артефакта на каждую копию (каталог `$TBOT_BACKUP_DIR/dumps`):
#   tbot-<UTC>-<kind>.dump.gpg     — шифртекст (`gpg --symmetric --cipher-algo AES256`)
#   tbot-<UTC>-<kind>.dump.sha256  — sha256 шифртекста, формат `sha256sum -c`
#   tbot-<UTC>-<kind>.dump.meta    — JSON: размеры, sha256, версии инструментов, контрольные значения
# Открытый дамп на диск не попадает вообще: конвейер `pg_dump | gpg` существует только в памяти
# (`ADR-029` п. 3). Шифрование делает хостовый `gpg` (на хосте и в образе `age` нет — замер;
# TZ §8.4 допускает age/gpg, пакет не ставим).
#
# Запуск на площадке (значения секретов скрипт не читает вслух и не берёт из argv — `ADR-004`):
#   sudo bash deploy/backup/backup.sh --check                  # только предпосылки, дампа нет
#   sudo bash deploy/backup/backup.sh --kind pre-deploy        # обязательный перед деплоем
#   sudo bash deploy/backup/backup.sh --kind daily             # ночной прогон (03:00 UTC, срез R4)
#   sudo bash deploy/backup/backup.sh --kind weekly --dry-run  # разбор решения ретенции без правок
#
# Состояние WAL-архивации читается в `--check` (срез `R2a`): RPO ≤15 мин (TZ §4.13) держит архив,
# а не дамп, и молча сломанная архивация — это не «копия чуть старше», а заполненный сегментами
# раздел (`ADR-002` «Последствия»: раздел кончается на WAL, а не на данных). Берётся состояние из
# живой базы, а не из файла конфигурации: «в файле написано» ещё не значит «postmaster принял».
# Если архивации нет вовсе (`archive_mode = off`), это не отказ дампа, а предупреждение: копия
# всё равно нужна, но отвечать за RPO ≤15 мин она не может.
#
# Сам этот скрипт архивацию не включает: `archive_mode` — уровень postmaster (нужен рестарт
# контейнера базы, отдельный допуск заказчика), а правило «какие сегменты уже можно вырезать»
# задаёт копия-основа `pg_basebackup`, которой ещё нет — вырезанные до неё сегменты означали бы
# молча потерянный RPO. Порядок срезов держит `ADR-029` п. 21: `R2a` (скрипт архивации + стенд),
# `R2b` (base backup + ретенция WAL), `R2c` (площадка: каталог, ключ, рестарт базы).
#
# Счётчик `pg_wal` читается функцией `pg_ls_waldir()`, которой нужна роль с `pg_monitor` (в
# составе это владелец схемы `tbot`, под ним же идёт и `pg_dump`): если роль дампа когда-нибудь
# станет `tbot_app`, счётчик надо отдавать отдельной выдачей права, а не молча терять.
#
# Права файла ключа проверяются точно, а не «не шире 600»: мировые биты запрещены вовсе,
# групповое чтение допустимо ровно для `gid 999` — пользователя контейнера базы, которому тот же
# ключ выдаёт compose (`ADR-029` п. 19). Прежнее правило отказало бы ключу площадки после
# активации WAL-архивации, хотя именно такую форму задаёт `ADR-005` для монтируемых секретов.
#
# Каталог дампов скрипт не создаёт: он обязан существовать и быть 700/750 (`ADR-002` п. 1 — его
# заводит хозяйский порядок, и «каталог появился сам с umask раннера» — не тот случай).
#
# Флаги `--allow-non-root` и `--allow-perms` существуют только для репетиции на CI-раннере, где нет
# root и боевого каталога. На площадке они не применяются: именно проверка прав каталога и файла
# ключа — половина смысла `--check` (`ADR-005` вырос из «права неверные, а выглядит зелёным»).
#
# Коды возврата: 0 — копия готова (или вердикт `--check` «готово»); 2 — неверные аргументы;
# 3 — предпосылки не выполнены либо сработал алерт ретенции (`CAP_EXCEEDED`); 4 — сбой инструмента.

set -Eeuo pipefail
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CATALOG_TOOL="$REPO_ROOT/scripts/backup_catalog.py"

: "${TBOT_BACKUP_DIR:=/var/backups/tbot}"
: "${TBOT_BACKUP_KEY_FILE:=/etc/tbot/secrets/backup_key}"
: "${TBOT_BACKUP_COMPOSE:=sudo docker compose -f /opt/tbot/deploy/compose.yaml -f /opt/tbot/deploy/compose.prod.yaml --env-file /opt/tbot/deploy/tbot.prod.env}"
: "${TBOT_BACKUP_DB:=tbot}"
: "${TBOT_BACKUP_DB_USER:=tbot}"
: "${TBOT_BACKUP_CAP_GIB:=20}"

DUMPS_DIR="$TBOT_BACKUP_DIR/dumps"
LOCK_FILE="$TBOT_BACKUP_DIR/.lock"

KIND=daily
MODE=dump
DRY_RUN=0
SKIP_RETENTION=0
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
        --kind) [ $# -ge 2 ] || die "--kind требует значение"; KIND=$2; shift ;;
        --dry-run) DRY_RUN=1 ;;
        --skip-retention) SKIP_RETENTION=1 ;;
        --allow-non-root) ALLOW_NON_ROOT=1 ;;
        --allow-perms) ALLOW_PERMS=1 ;;
        -h | --help)
            sed -n '2,61p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "неизвестный аргумент $1" ;;
    esac
    shift
done

case "$KIND" in
    daily | weekly | pre-deploy) ;;
    *) die "класс копии обязан быть daily, weekly или pre-deploy; получено $KIND" ;;
esac

# ─── предпосылки: каталог, ключ, инструменты, база, диск ──────────────────────────────────────

preflight() {
    PROBLEMS=()

    if [ "$(id -u)" -ne 0 ] && [ "$ALLOW_NON_ROOT" -ne 1 ]; then
        fail_line "нужен root (дамп читает базу и пишет в каталог площадки); для репетиции — --allow-non-root"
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
        if [ ! -w "$DUMPS_DIR" ]; then
            fail_line "каталог $DUMPS_DIR недоступен для записи"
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

    for tool in gpg sha256sum flock python3 stat mktemp; do
        command -v "$tool" >/dev/null 2>&1 || fail_line "на хосте нет $tool"
    done
    if ! $TBOT_BACKUP_COMPOSE exec -T postgres pg_isready -U "$TBOT_BACKUP_DB_USER" -d "$TBOT_BACKUP_DB" >/dev/null 2>&1; then
        fail_line "база не отвечает через «$TBOT_BACKUP_COMPOSE exec -T postgres pg_isready»"
    fi

    # ─── WAL-архивация: за счёт чего этот контур вообще держит RPO ≤15 мин (TZ §4.13, ADR-002) ───
    # Один вызов `psql` с тремя операторами: `archive_mode`, `archive_timeout` и строка
    # `pg_stat_archiver`. Отдельно читается `pg_ls_waldir()` — она требует `pg_monitor`, и её
    # недоступность не имеет права превращать проверку архивации в отказ дампа.
    archive_state=$($TBOT_BACKUP_COMPOSE exec -T postgres psql \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
        -c "select current_setting('archive_mode')" \
        -c "select current_setting('archive_timeout')" \
        -c "select archived_count, failed_count, coalesce(last_failed_time > last_archived_time, false), coalesce(last_failed_wal, '-'), coalesce(extract(epoch from (now() - last_failed_time))::int, -1) from pg_stat_archiver" \
        2>/dev/null) || archive_state=""
    if [ -z "$archive_state" ]; then
        fail_line "не прочитано состояние WAL-архивации (pg_stat_archiver): без него прогон не отвечает за RPO (TZ §4.13)"
    else
        mapfile -t ARCHIVE_LINES <<<"$archive_state"
        archive_mode=${ARCHIVE_LINES[0]:-?}
        archive_timeout=${ARCHIVE_LINES[1]:-?}
        IFS='|' read -r archived_count failed_count failed_is_latest failed_wal failed_age \
            <<<"${ARCHIVE_LINES[2]:-0|0|f|-|-1}"
        case "$archive_mode" in
            on | always)
                # Разница между «падало когда-то и уже починилось» и «ломается сейчас» — по порядку
                # последних попыток: failed_count растёт и у исправленной поломки, а вечный красный
                # отказ из-за истории обесценивает проверку.
                if [ "$failed_is_latest" = "t" ]; then
                    fail_line "WAL-архивация ломается сейчас: неудачная попытка новее удачной (failed_count=$failed_count, последний сбой — сегмент $failed_wal, $failed_age с назад) — Postgres копит WAL в PGDATA, и раздел 72 ГиБ кончится раньше, чем закончится RPO (ADR-002 «Последствия»)"
                fi
                ;;
            off)
                note "внимание: archive_mode = off — RPO этого контура равен возрасту ночного дампа (до 24 ч), а не 15 мин (TZ §4.13). Архивацию включает прод-срез после копии-основы и правила ретенции WAL (ADR-029 п. 21)."
                ;;
            *)
                fail_line "archive_mode = $archive_mode: ожидались on, always или off"
                ;;
        esac
        if [ "${failed_count:-0}" -gt 0 ] && [ "$failed_is_latest" != "t" ]; then
            note "внимание: в pg_stat_archiver есть $failed_count когда-либо неудачных попыток архивации (сейчас последняя попытка удачнее неудачной — разбор нужен наблюдению, а не этому прогону)"
        fi
        note "WAL: режим $archive_mode, archive_timeout ${archive_timeout} с, заархивировано $archived_count, неудачных попыток $failed_count"
    fi

    waldir_counters=$($TBOT_BACKUP_COMPOSE exec -T postgres psql \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At \
        -c "select count(*), coalesce(sum(size), 0) from pg_ls_waldir()" 2>/dev/null) || waldir_counters=""
    if [ -n "$waldir_counters" ]; then
        note "WAL на месте базы: ${waldir_counters%%|*} файл(ов), ${waldir_counters##*|} Б (копить их начинает именно сломанная архивация)"
    else
        note "внимание: pg_ls_waldir() недоступна роли $TBOT_BACKUP_DB_USER — счётчик сегментов на месте базы пропущен (нужен pg_monitor)"
    fi

    free_kb=$(df -Pk "$TBOT_BACKUP_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -n "${free_kb:-}" ] && [ "$free_kb" -lt $((1024 * 1024)) ]; then
        fail_line "свободно ${free_kb} КиБ на разделе каталога дампов — дамп останавливаем, диск кончается (ADR-002 «Последствия»)"
    fi

    # ─── потолок носителя: то же число, что у ретенции, и порог 60/80% (`ADR-034`, `T-702` R2c) ─
    # Свободное место раздела и объём копий на носителе — разные величины: раздел ещё не
    # кончился, а копия уже легла бы сверх положенного потолка носителя (`ADR-002` п. 4). Строка
    # печатается намеренно: `df` отвечает за «диск не закончится прямо сейчас», за «носитель не
    # раздут» отвечает вердикт наблюдения, и в журнале прогона видно оба ответа.
    #
    # Это НЕ предпосылка дампа: `ARCHIVE_CRITICAL` и `ARCHIVE_PARTIAL` сюда только печатаются.
    # Отказать в копии из-за переполнения носителя означало бы остаться вовсе без копий — потолок
    # исполняет ретенция в конце прогона (её `CAP_EXCEEDED` — код 3 и алерт), а наблюдение отвечает
    # кодом там, где его спрашивают отдельно: `python3 scripts/backup_catalog.py --tool observe`.
    carrier_rc=0
    carrier_report=$(python3 "$CATALOG_TOOL" --tool observe --carrier-dir "$TBOT_BACKUP_DIR" 2>&1) || carrier_rc=$?
    carrier_verdict=$(printf '%s\n' "$carrier_report" | awk 'END {print}')
    if [ -z "${carrier_verdict:-}" ]; then
        note "внимание: наблюдение за потолком носителя не ответило (код $carrier_rc) — носитель сегодня не измерен; подробности: python3 scripts/backup_catalog.py --tool observe --carrier-dir $TBOT_BACKUP_DIR"
    else
        note "носитель: $carrier_verdict (код наблюдения $carrier_rc; покаталожная разбивка — python3 scripts/backup_catalog.py --tool observe --carrier-dir $TBOT_BACKUP_DIR)"
    fi

    if [ ${#PROBLEMS[@]} -gt 0 ]; then
        return 1
    fi
    note "готово: каталог $DUMPS_DIR, ключ $(basename "$TBOT_BACKUP_KEY_FILE") ($(stat -c '%a %U:%G %s' "$TBOT_BACKUP_KEY_FILE")), $($TBOT_BACKUP_COMPOSE exec -T postgres pg_dump --version | awk 'NR==1'), gpg $(gpg --version | awk 'NR==1 {print $3}'), свободно ${free_kb} КиБ"
    return 0
}

# ─── репетиция без записи ──────────────────────────────────────────────────────────────────────

if [ "$MODE" = check ]; then
    if preflight; then
        exit 0
    fi
    exit 3
fi

# ─── дамп ──────────────────────────────────────────────────────────────────────────────────────

if [ "$DRY_RUN" -eq 1 ]; then
    note "репетиция (--dry-run): дамп и шифрование не выполняются, ретенция разбирается по тому, что лежит"
elif ! preflight; then
    exit 3
fi

if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$DUMPS_DIR"
    exec 9>>"$LOCK_FILE"
    if ! flock -n 9; then
        echo "отказ: другой прогон дампа уже идёт (замок $LOCK_FILE)" >&2
        exit 3
    fi
fi

UTC_NOW=$(date -u +%Y%m%dT%H%M%SZ)
# Имена всех трёх файлов даёт инструмент: `--tool name` печатает дамп, чек-сумму и манифест
# подряд. Оркестратор их не склеивает — иначе суффиксы разъехались бы с политикой удаления.
mapfile -t NAMES < <(python3 "$CATALOG_TOOL" --tool name --kind "$KIND" --utc "$UTC_NOW")
if [ "${#NAMES[@]}" -ne 3 ]; then
    echo "отказ: инструмент вернул не три имени копии" >&2
    exit 4
fi
DUMP_NAME=${NAMES[0]}
SHA_NAME=${NAMES[1]}
META_NAME=${NAMES[2]}
TMP_DIR=$(mktemp -d "$DUMPS_DIR/.tmp.XXXXXXXX")

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

CIPHER="$TMP_DIR/$DUMP_NAME"
SHA_FILE="$TMP_DIR/$SHA_NAME"
META_FILE="$TMP_DIR/$META_NAME"
CONTROL_TSV="$TMP_DIR/control.tsv"

if [ "$DRY_RUN" -eq 1 ]; then
    note "имя копии, которое дал бы этот прогон: $DUMP_NAME"
else
    # Ключ только через --passphrase-file: значение не попадает ни в argv (видно в `ps`), ни в вывод
    # (§8.4 «красное правило», ADR-004). --homedir на временном каталоге: чужой ~/.gnupg трогать
    # нельзя, а без него gpg создаёт каталог ключей в домашней папке вызывающего.
    GNUPG_HOME=$(mktemp -d "$TMP_DIR/gnupg.XXXXXXXX")
    # `pipefail` включён сверху (`set -Eeuo pipefail`) и обязан оставаться включённым: без него
    # обрыв `pg_dump` внутри конвейера дал бы «успешный» пустой шифртекст.
    $TBOT_BACKUP_COMPOSE exec -T postgres pg_dump \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" \
        --format custom --compress=6 --no-password \
        | gpg --batch --no-tty --lock-never --homedir "$GNUPG_HOME" \
              --pinentry-mode loopback --passphrase-file "$TBOT_BACKUP_KEY_FILE" \
              --symmetric --cipher-algo AES256 --output "$CIPHER"

    if [ ! -s "$CIPHER" ]; then
        echo "отказ: шифртекст пуст — дамп не состоялся" >&2
        exit 4
    fi

    # Круговая проверка сразу на месте: расшифровать то, что записали. Это и проверка, что файл
    # читается этим же ключом (кривой ключ обнаруживается сейчас, а не на `restore-verify` через
    # сутки), и источник размера/хэша открытого дампа.
    PLAIN_BYTES=$(gpg --batch --quiet --homedir "$GNUPG_HOME" --pinentry-mode loopback \
        --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" | wc -c)
    PLAIN_SHA=$(gpg --batch --quiet --homedir "$GNUPG_HOME" --pinentry-mode loopback \
        --passphrase-file "$TBOT_BACKUP_KEY_FILE" --decrypt "$CIPHER" | sha256sum | awk '{print $1}')
    if [ "$PLAIN_BYTES" -eq 0 ] || [ -z "$PLAIN_SHA" ]; then
        echo "отказ: круговая расшифровка вернула 0 байт — шифртекст или ключ не годятся" >&2
        exit 4
    fi
    CIPHER_BYTES=$(stat -c '%s' "$CIPHER")
    CIPHER_SHA=$(cd "$TMP_DIR" && sha256sum "$DUMP_NAME" | awk '{print $1}')
    printf '%s  %s\n' "$CIPHER_SHA" "$DUMP_NAME" >"$SHA_FILE"

    # Контрольные значения — одной пачкой и до переноса файла в каталог: `psql -c` с несколькими
    # операторами исполняет их в одном имплицитном транзакте, поэтому все значения сняты с одного
    # снимка, а не из разных моментов (реестр — deploy/backup/control_queries.toml).
    CONTROL_SQL=$(python3 "$CATALOG_TOOL" --tool queries)
    $TBOT_BACKUP_COMPOSE exec -T postgres psql \
        --username "$TBOT_BACKUP_DB_USER" --dbname "$TBOT_BACKUP_DB" \
        --no-psqlrc -At -c "$CONTROL_SQL" >"$CONTROL_TSV"
    PG_VERSION=$($TBOT_BACKUP_COMPOSE exec -T postgres psql --username "$TBOT_BACKUP_DB_USER" \
        --dbname "$TBOT_BACKUP_DB" --no-psqlrc -At -c 'show server_version')

    python3 "$CATALOG_TOOL" --tool meta \
        --out "$META_FILE" --kind "$KIND" --utc "$UTC_NOW" --dump-name "$DUMP_NAME" \
        --plain-bytes "$PLAIN_BYTES" --cipher-bytes "$CIPHER_BYTES" \
        --cipher-sha256 "$CIPHER_SHA" --plain-sha256 "$PLAIN_SHA" \
        --pg-version "postgres $PG_VERSION" --gpg-version "gpg $(gpg --version | awk 'NR==1 {print $3}')" \
        --control-tsv "$CONTROL_TSV"

    mv "$CIPHER" "$DUMPS_DIR/$DUMP_NAME"
    mv "$SHA_FILE" "$DUMPS_DIR/$SHA_NAME"
    mv "$META_FILE" "$DUMPS_DIR/$META_NAME"

    # Само-проверка на месте: формат файла чек-сумм совместим с `sha256sum -c`, поэтому проверка
    # «файл цел» не требует инструмента площадки.
    (cd "$DUMPS_DIR" && sha256sum -c "$SHA_NAME" >/dev/null)
    note "копия $DUMP_NAME: открытого ${PLAIN_BYTES} Б, шифртекста ${CIPHER_BYTES} Б, sha256 шифртекста ${CIPHER_SHA:0:12}…"
fi

# ─── ретенция ──────────────────────────────────────────────────────────────────────────────────

if [ "$SKIP_RETENTION" -eq 1 ]; then
    note "ретенция пропущена по флагу (--skip-retention)"
    exit 0
fi

RETENTION_ARGS=(--tool retention --catalog "$DUMPS_DIR" --cap-gib "$TBOT_BACKUP_CAP_GIB")
if [ "$DRY_RUN" -eq 0 ]; then
    RETENTION_ARGS+=(--apply)
fi
set +e
python3 "$CATALOG_TOOL" "${RETENTION_ARGS[@]}"
rc=$?
set -e
if [ "$rc" -eq 3 ]; then
    echo "АЛЕРТ: ретенция не покрывает потолок — нужно решение заказчика (TZ §15.5, ADR-002 п. 3)" >&2
fi
exit "$rc"
