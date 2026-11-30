#!/usr/bin/env bash
# restore_command: шифртекст сегмента из архива возвращается кластеру только расшифрованным на месте
# (TZ §14.10, `ADR-002` п. 4, `ADR-029` пп. 18–20, 27, задача `T-702` срез `R2b`).
#
# Парная половина `deploy/postgres/wal-archive-command.sh`. Вызывается postmaster процесса
# восстановления (в репетиции — временного кластера на `tmpfs`) от имени пользователя `postgres`,
# которым в образе `postgres:16` является uid/gid 999. Строка `restore_command` поэтому короткая и
# одна и та же в репетиции и в будущем боевом порядке:
#
#   bash /etc/postgresql/wal-restore-command.sh %f %p
#
# Почему снова скрипт, а не конвейер прямо в строке Postgres: Postgres подставляет `%f`/`%p` внутрь
# shell-строки, и кавычки в этой строке — место, где имя файла становится частью пути. Скрипт держит
# аргументы раздельно и проверяет грамматику имени ДО подстановки в путь: имя вне грамматики WAL —
# отказ, а не чтение `../../../../etc/tbot/secrets/backup_key`.
#
# Что скрипт обязан гарантировать (то же, что у архиватора, только в обратную сторону):
#   * открытый сегмент появляется только там, где ему и положено быть — в `pg_wal` восстанавливаемого
#     кластера. На носителе и на разделе реплики открытый сегмент не появляется: расшифровка идёт в
#     `.tmp.*` в каталоге назначения (в репетиции это `tmpfs`) → `sync` → `mv` (`ADR-029` пп. 3, 27);
#   * повтор вызова ничего не портит: если файл назначения уже на месте и он непустой — код `0`,
#     ничего не меняется (Postgres повторяет вызов после сбоя);
#   * отсутствие сегмента в архиве — это код `1` («нет доступа ещё»), а не `2`: Postgres обязан
#     отличать «файла нет» от «вызов собран неверно», иначе резервная реплика вставала бы на штатной
#     паузе как на поломке. Обратно то же самое: неверный путь назначения (вне `pg_wal`, с переходом
#     вверх, в несуществующем каталоге) — код `2`, а не `1`, иначе поломка конфигурации притворяется
#     ожиданием сегмента;
#   * значение ключа — только `--passphrase-file`, ни в argv, ни в вывод. Каждый вызов `gpg` несёт
#     `--batch --no-tty --lock-never --homedir --pinentry-mode loopback`: без них `gpg` встаёт в
#     ожидание фразы (замер `gpg 2.4.9`), а под postmaster это висящий процесс восстановления с
#     удержанной базой, а не отказ. `--output` стоит ДО операндов: после операнда он не считается
#     опцией (замер CI `46471675469`), и `gpg` печатает usage вместо работы.
#
# Переменные (обе нужны только репетиции и прод-порядку, значения по умолчанию — боевые):
#   TBOT_WAL_ARCHIVE_DIR — каталог архива, по умолчанию /var/backups/tbot/wal: тот же путь, что у
#                          архиватора и у `scripts/wal_catalog.py`. Расхождение путей означало бы
#                          «сегмента нет в архиве» при полностью целом архиве.
#   TBOT_WAL_KEY_FILE    — файл парольной фразы, по умолчанию /run/secrets/backup_key: та же точка
#                          монтирования, что у архиватора (`ADR-029` п. 10 — ключ видит только база).
#   TBOT_WAL_STRICT_PERMS=0 — снимает проверку прав каталога архива. Нужна репетиции PITR: архив
#                          монтируется во временный контейнер только на чтение (`:ro`), и право
#                          «0770 root:gid 999» там не воспроизводится — владелец на хосте тот же, а
#                          вот группа в контейнере другая. Проверка прав каталога имеет смысл там, где
#                          в него пишут (архиватор), а здесь читатель.
#
# Коды возврата: 0 — сегмент на месте в `pg_wal`; 1 — сегмента нет в архиве или расшифровка не
# удалась (Postgres трактует любой ненулевой код как «достать нечем», для Standby это штатная пауза;
# различить «ещё нет» и «носитель сломан» протоколу restore_command недоступно — различает их вывод
# здесь, и поэтому «нет в архиве» и «не расшифровалось» печатаются разными строками); 2 — неверные
# аргументы, имя вне грамматики, путь не абсолютный или каталога назначения нет: повторять нечем.

set -Eeuo pipefail
umask 077

: "${TBOT_WAL_ARCHIVE_DIR:=/var/backups/tbot/wal}"
: "${TBOT_WAL_KEY_FILE:=/run/secrets/backup_key}"
: "${TBOT_WAL_STRICT_PERMS:=1}"

reject() {
    printf 'wal-restore: отказ: %s\n' "$*" >&2
    exit 2
}

missing() {
    # Код 1 = «файла нет в архиве (ещё или уже)». Postgres трактует его как «достать нечем» и
    # останавливает восстановление по цели, а не падает.
    printf 'wal-restore: нет файла: %s\n' "$*" >&2
    exit 1
}

fail_restore() {
    printf 'wal-restore: сбой: %s\n' "$*" >&2
    exit 1
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    sed -n '2,52p' "${BASH_SOURCE[0]}"
    exit 0
fi

[ $# -eq 2 ] || reject "нужны два аргумента: <имя сегмента (%f)> <путь назначения (%p)>"
WAL_NAME=$1
WAL_TARGET=$2

# Та же грамматика, что у архиватора: имена, которые архиватор принял, обязаны читаться обратно —
# включая метку копии `<сегмент>.<tli>.backup`, которую база запрашивает у `restore_command` при
# восстановлении из копии (замер CI 46514686095: архиватор эту метку отвергал, копия не доигрывалась).
# Разбор — регуляркой bash, а не конвейером с `grep -q`: под `set -o pipefail` такой конвейер даёт
# ложный отказ из-за SIGPIPE у писателя (замер CI 46418204788).
if [[ ! $WAL_NAME =~ ^([0-9A-Fa-f]{24}(\.[0-9A-Fa-f]{8}(\.backup)?)?|[0-9A-Fa-f]{8}\.history)$ ]]; then
    reject "имя «$WAL_NAME» не по грамматике WAL (24 hex, опционально .8hex и у метки копии ещё .backup, или 8hex.history)"
fi
# Путь назначения задаёт postmaster, и он НЕ абсолютный: `%p` — это путь, куда надо положить файл,
# и он относительный каталога данных (docs/19.5.5: «any %p is replaced by the copy destination path
# name on the server. (The path name is relative to the current working directory, i.e., the cluster's
# data directory.)»), то есть обычный вид — `pg_wal/<сегмент>`. Прежняя проверка требовала абсолютный
# путь и отвергла бы каждый настоящий вызов восстановления кодом `2` — восстановление остановилось бы
# на первом же сегменте, а отказ выглядел бы как «скрипт не годится». Разбор: путь обязан вести в
# `pg_wal` (относительно каталога данных или абсолютно) и не иметь переходов вверх по дереву;
# каталог назначения обязан существовать. Несуществующий каталог — код `2`, а не `1`
# («сегмента нет ещё»): под кодом `1` база поставила бы поломку конфигурации на штатную паузу
# ожидания и ждала бы сегмент, которого нет и не будет (`ADR-029` п. 27).
case "$WAL_TARGET" in
    "" | .. | ../* | */.. | */../*)
        reject "путь назначения «$WAL_TARGET» содержит переход вверх по дереву"
        ;;
esac
case "$WAL_TARGET" in
    pg_wal/* | */pg_wal/*) ;;
    *)
        reject "путь назначения «$WAL_TARGET» не внутри pg_wal: postmaster выдаёт pg_wal/<сегмент> относительно каталога данных"
        ;;
esac
dest_dir=${WAL_TARGET%/*}
if [ "$dest_dir" = "$WAL_TARGET" ]; then
    reject "у пути назначения «$WAL_TARGET» нет каталога: ожидался pg_wal/<сегмент>"
fi
if [ ! -d "$dest_dir" ]; then
    reject "каталог назначения $dest_dir не существует: восстановление пишет временный файл в уже готовый pg_wal, а не создаёт каталоги"
fi

ARCHIVE_SOURCE="$TBOT_WAL_ARCHIVE_DIR/$WAL_NAME.gpg"

# Идемпотентность — первой проверкой: второй вызов не должен переписывать уже принятый сегмент.
if [ -e "$WAL_TARGET" ]; then
    if [ -s "$WAL_TARGET" ]; then
        printf 'wal-restore: готово: %s уже на месте (%s Б)\n' "$WAL_NAME" \
            "$(stat -c '%s' "$WAL_TARGET")"
        exit 0
    fi
    fail_restore "в назначении лежит пустой файл $WAL_TARGET: восстановление не продолжится молча"
fi

if [ ! -d "$TBOT_WAL_ARCHIVE_DIR" ]; then
    missing "нет каталога архива $TBOT_WAL_ARCHIVE_DIR (TBOT_WAL_ARCHIVE_DIR)"
fi
if [ "$TBOT_WAL_STRICT_PERMS" = "1" ] && [ ! -L "$TBOT_WAL_ARCHIVE_DIR" ]; then
    DIR_MODE=$(stat -c '%a' "$TBOT_WAL_ARCHIVE_DIR")
    if [ "$((8#$DIR_MODE & 8#007))" -ne 0 ]; then
        fail_restore "права каталога архива $TBOT_WAL_ARCHIVE_DIR = $DIR_MODE: мировые биты запрещены (ADR-005)"
    fi
fi
if [ ! -r "$ARCHIVE_SOURCE" ]; then
    missing "сегмент $WAL_NAME не читается в архиве $TBOT_WAL_ARCHIVE_DIR (имени нет, прав нет, или каталог примонтирован не туда)"
fi

if [ ! -f "$TBOT_WAL_KEY_FILE" ]; then
    fail_restore "нет файла ключа $TBOT_WAL_KEY_FILE: в контейнере его монтирует compose только службе базы (ADR-029 п. 10)"
fi
if [ -L "$TBOT_WAL_KEY_FILE" ]; then
    fail_restore "$TBOT_WAL_KEY_FILE — симлинк: значение секрета не должно читаться из чужого места"
fi
KEY_MODE=$(stat -c '%a' "$TBOT_WAL_KEY_FILE")
KEY_GID=$(stat -c '%g' "$TBOT_WAL_KEY_FILE")
if [ "$((8#$KEY_MODE & 8#7000))" -ne 0 ]; then
    fail_restore "на файле ключа $TBOT_WAL_KEY_FILE есть setuid/setgid/sticky бит ($KEY_MODE)"
fi
if [ "$((8#$KEY_MODE & 8#007))" -ne 0 ]; then
    fail_restore "права файла ключа $TBOT_WAL_KEY_FILE = $KEY_MODE: мировые биты запрещены (значение читают все)"
fi
if [ "$((8#$KEY_MODE & 8#070))" -ne 0 ] && [ "$KEY_GID" -ne 999 ]; then
    fail_restore "групповое чтение ключа разрешено только gid 999 (пользователь контейнера базы), сейчас gid $KEY_GID (ADR-029 п. 19)"
fi
KEY_SIZE=$(stat -c '%s' "$TBOT_WAL_KEY_FILE")
if [ "$KEY_SIZE" -lt 16 ]; then
    fail_restore "файл ключа короче 16 байт ($KEY_SIZE) — значение не по форме"
fi

TARGET_DIR=$(dirname "$WAL_TARGET")
if [ ! -d "$TARGET_DIR" ]; then
    # Отказ, а не «сегмента нет»: путь выдан кривой, и повторять попытку бессмысленно — postmaster
    # ждал бы вечно. Код 2, та же семья, что «неверные аргументы» (`ADR-029` п. 27).
    reject "нет каталога назначения $TARGET_DIR (postmaster указал путь вне pg_wal?)"
fi
if [ ! -w "$TARGET_DIR" ]; then
    fail_restore "каталог назначения $TARGET_DIR недоступен для записи пользователем $(id -u)"
fi

# Домашний каталог ключей `gpg` — в /tmp (в репетиционном контейнере это tmpfs): чужой `~postgres`
# трогать нельзя, а без `--homedir` gpg создаёт каталог ключей в домашней папке вызывающего и падает
# на «keyblock resource … No such file or directory», если каталога нет (замер CI `46471675469`).
GNUPG_HOME=$(mktemp -d /tmp/wal-restore-gnupg.XXXXXXXX)
TMP_TARGET=$(mktemp "$TARGET_DIR/.tmp.$WAL_NAME.XXXXXXXX")

cleanup() {
    rm -rf "$GNUPG_HOME"
    rm -f "$TMP_TARGET"
}
trap cleanup EXIT

chmod 700 "$GNUPG_HOME"

if ! gpg --batch --no-tty --lock-never --quiet --homedir "$GNUPG_HOME" \
    --pinentry-mode loopback --passphrase-file "$TBOT_WAL_KEY_FILE" \
    --yes --decrypt --output "$TMP_TARGET" "$ARCHIVE_SOURCE"; then
    fail_restore "gpg не расшифровал $ARCHIVE_SOURCE: ключ не тот, шифртекст испорчен или это другой ключ (значение не печатается)"
fi
if [ ! -s "$TMP_TARGET" ]; then
    fail_restore "расшифровка вернула 0 байт: $WAL_NAME не восстановлен"
fi

# Права как у сегмента в `pg_wal` (0600) и sync до переименования: успешный возврат restore_command
# означает для postmaster «сегмент доступен», и он вправе продолжить чтение дальше по цепочке.
chmod 600 "$TMP_TARGET"
sync
mv "$TMP_TARGET" "$WAL_TARGET"

printf 'wal-restore: готово: %s: шифртекст %s Б → сегмент %s Б (%s)\n' "$WAL_NAME" \
    "$(stat -c '%s' "$ARCHIVE_SOURCE")" "$(stat -c '%s' "$WAL_TARGET")" "$WAL_TARGET"
exit 0
