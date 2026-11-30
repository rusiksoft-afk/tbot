#!/usr/bin/env bash
# archive_command: сегмент WAL уходит на носитель только зашифрованным (TZ §14.10 «и дампы, и WAL
# шифруются до записи», `ADR-002` п. 4, `ADR-029` пп. 18–20, задача `T-702` срез `R2a`).
#
# Вызывает сам postmaster (процесс archiver) внутри контейнера базы от имени пользователя
# postgres — в образе `postgres:16` это uid/gid 999 (`gosu postgres` в entrypoint; замеры
# 2026-11-30 на площадке: `gpg=/usr/bin/gpg` 2.2.40, `bash=/usr/bin/bash`, `pg_wal` = 17M,
# `archive_mode = off`). Строка `archive_command` поэтому короткая и одна и та же в dev-стенде
# и на площадке:
#
#   bash /etc/postgresql/wal-archive-command.sh %f %p
#
# Почему скрипт, а не конвейер прямо в строке Postgres: Postgres подставляет `%f`/`%p` внутрь
# shell-строки, и кавычки в этой строке — место, где теряются сегменты и где имя файла становится
# частью пути. Скрипт держит аргументы раздельно и проверяет грамматику имени ДО того, как имя
# попадёт в путь на носителе: имя вне грамматики WAL — это отказ, а не запись `../../../../etc`.
#
# Что скрипт обязан гарантировать (половина смысла — проверка, а не намерение):
#   * открытого сегмента на носителе не появляется вообще: единственный создаваемый файл —
#     шифртекст `gpg` (симметричный AES256, ключ из файла парольной фразы); открытый сегмент
#     живёт только в `pg_wal`, где он и так лежит;
#   * запись атомарная: `.tmp.*` в том же каталоге → `sync` → `mv`. Иначе оборванный прогон
#     оставил бы «сегмент» в половину размера, а `restore-verify` позже принял бы дыру в
#     середине WAL как нормальную копию;
#   * повтор вызова не плодит дублей: `archive_command` обязан быть идемпотентным, потому что
#     Postgres повторяет вызов после сбоя, а уже принятый сегмент возвращает код `0`, ничего не меняя;
#   * значение ключа не попадает ни в argv (видно в `ps`), ни в вывод (§8.4 «красное правило»,
#     `ADR-004`): только `--passphrase-file`. Каждый вызов `gpg` несёт `--batch --no-tty
#     --lock-never --homedir --pinentry-mode loopback`: без этих флагов `gpg` не отвечает ошибкой,
#     а встаёт в ожидание фразы (замер 2026-11-30: >120 с), и под archiver'ом это висящий процесс
#     с удержанным сегментом, из-за которого WAL перестаёт уходить в архив молча;
#   * права: каталог архива не имеет мировых бит (там шифртекст всего потока изменений), файл
#     ключа не имеет ни мировых, ни групповых лишних бит сверх читателя.
#
# Формы прав на площадке (`ADR-029` п. 19, замеры 2026-11-30): каталог архива — `root:gid 999`
# и режим `0770`. Владельцем `999` он быть не должен: на хосте площадки есть учётная запись с
# uid 999 — `tbot-tunnel:x:999:988` (сервисный аккаунт туннеля), и «владелец 999» выдал бы ей
# запись в архив. Файл ключа — `640 root:gid 999`: тот же приём, что `ADR-005` для монтируемых
# секретов (доступ выдаётся группой, мировых бит нет), потому что читатель — процесс базы. Правило,
# которое проверяет этот скрипт, точное: мировые биты запрещены вовсе, а групповое чтение
# допустимо ровно для `gid 999` — пользователя контейнера базы, которому ключ выдаёт compose.
#
# Переменные (обе нужны только репетиции и прод-порядку, значения по умолчанию — боевые):
#   TBOT_WAL_ARCHIVE_DIR — каталог архива, по умолчанию /var/backups/tbot/wal (TZ §14.10);
#   TBOT_WAL_KEY_FILE    — файл парольной фразы, по умолчанию /run/secrets/backup_key: это точка
#                          монтирования того же значения, которое на хосте лежит в
#                          /etc/tbot/secrets/backup_key. `ADR-029` п. 10: единственный контейнер,
#                          который видит этот ключ, — база; ни одной другой службе он не
#                          монтируется, и за этим следит контрактный тест.
#
# Ретенция WAL здесь не делается сознательно: правило «какие сегменты ещё нужны» задаёт не
# архиватор, а копия-основа (`pg_basebackup`), которой пока нет. Сегменты, вырезанные до её
# появления, означали бы молча потерянный RPO, поэтому потолок каталога и уборка — срез `R2b`
# (`ADR-029` п. 21), а прод-активация архивации — только после неё (`R2c`).
#
# Коды возврата: 0 — сегмент в архиве (или уже был там); 1 — сбой (Postgres повторит вызов и
# продолжит копить WAL, поэтому диагноз пишется в stderr: он попадает в журнал базы);
# 2 — неверные аргументы или имя сегмента вне грамматики.

set -Eeuo pipefail
umask 077

: "${TBOT_WAL_ARCHIVE_DIR:=/var/backups/tbot/wal}"
: "${TBOT_WAL_KEY_FILE:=/run/secrets/backup_key}"

reject() {
    printf 'wal-archive: отказ: %s\n' "$*" >&2
    exit 2
}

fail_archiver() {
    printf 'wal-archive: сбой: %s\n' "$*" >&2
    exit 1
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    sed -n '2,58p' "${BASH_SOURCE[0]}"
    exit 0
fi

[ $# -eq 2 ] || reject "нужны два аргумента: <имя сегмента (%f)> <путь к файлу (%p)>"
WAL_NAME=$1
WAL_SOURCE=$2

# Грамматика имени: сегмент WAL (24 hex), метка копии (24 hex + '.' + 8 hex, у современной метки —
# дополнительно '.backup') и файл истории (8 hex + '.history'). Проверка регуляркой bash, а не через
# pipe с grep: `printf | grep -q` под `set -o pipefail` даёт ложный отказ из-за SIGPIPE у писателя.
#
# Ветку `.backup` сюда принёс не каприз, а прогон: замер CI 46514686095. `pg_basebackup` — даже с
# `--wal-method=none` — останавливается в фазе `waiting for wal archiving to finish`: принудительный
# чекпойнт создаёт `000000010000000000000004.00000028.backup`, а при `archive_mode = on` база ждёт,
# чтобы метка копии ушла в архив. Прежняя грамматика отвергала это имя кодом 2, archiver уходил
# в бесконечный повтор (`failed_count = 16`, `WARNING: archiving ... failed too many times`), копия
# стояла до предела, а `last_failed_wal` навечно ломала предпроверку `base-backup.sh`.
# Отвергать имя безопасно только для имён, которых база не выдаёт: имя вне грамматики — попытка
# записать за пределы архива, а метка копии — легитимный объект архива без неё копия не доигрывается.
if [[ ! $WAL_NAME =~ ^([0-9A-Fa-f]{24}(\.[0-9A-Fa-f]{8}(\.backup)?)?|[0-9A-Fa-f]{8}\.history)$ ]]; then
    reject "имя «$WAL_NAME» не по грамматике WAL (24 hex, опционально .8hex и у метки копии ещё .backup, или 8hex.history)"
fi

ARCHIVE_DEST="$TBOT_WAL_ARCHIVE_DIR/$WAL_NAME.gpg"

# Идемпотентность проверяется первой: Postgres вызывает архиватор повторно после сбоя, и второй
# вызов не должен ни ругаться, ни менять уже принятый шифртекст.
if [ -e "$ARCHIVE_DEST" ]; then
    if [ -s "$ARCHIVE_DEST" ]; then
        printf 'wal-archive: готово: %s уже в архиве (%s Б)\n' "$WAL_NAME" \
            "$(stat -c '%s' "$ARCHIVE_DEST")"
        exit 0
    fi
    fail_archiver "в архиве лежит пустой файл $ARCHIVE_DEST: нужен человек, а не перезапись"
fi

if [ -L "$TBOT_WAL_ARCHIVE_DIR" ]; then
    fail_archiver "каталог архива $TBOT_WAL_ARCHIVE_DIR — симлинк: архив не должен вести наружу"
fi
if [ ! -d "$TBOT_WAL_ARCHIVE_DIR" ]; then
    fail_archiver "нет каталога архива $TBOT_WAL_ARCHIVE_DIR (его заводит хозяйский порядок, ADR-002 п. 1)"
fi
if [ ! -w "$TBOT_WAL_ARCHIVE_DIR" ]; then
    fail_archiver "каталог архива $TBOT_WAL_ARCHIVE_DIR недоступен для записи пользователем $(id -u)"
fi
DIR_MODE=$(stat -c '%a' "$TBOT_WAL_ARCHIVE_DIR")
if [ "$((8#$DIR_MODE & 8#007))" -ne 0 ]; then
    fail_archiver "права каталога архива $TBOT_WAL_ARCHIVE_DIR = $DIR_MODE: мировые биты запрещены (там шифртексты WAL)"
fi

if [ ! -f "$TBOT_WAL_KEY_FILE" ]; then
    fail_archiver "нет файла ключа $TBOT_WAL_KEY_FILE: в контейнере его монтирует compose только службе postgres (ADR-029 п. 10)"
fi
if [ -L "$TBOT_WAL_KEY_FILE" ]; then
    fail_archiver "$TBOT_WAL_KEY_FILE — симлинк: значение секрета не должно читаться из чужого места"
fi
KEY_MODE=$(stat -c '%a' "$TBOT_WAL_KEY_FILE")
KEY_GID=$(stat -c '%g' "$TBOT_WAL_KEY_FILE")
if [ "$((8#$KEY_MODE & 8#7000))" -ne 0 ]; then
    fail_archiver "на файле ключа $TBOT_WAL_KEY_FILE есть setuid/setgid/sticky бит ($KEY_MODE)"
fi
if [ "$((8#$KEY_MODE & 8#007))" -ne 0 ]; then
    fail_archiver "права файла ключа $TBOT_WAL_KEY_FILE = $KEY_MODE: мировые биты запрещены (значение читают все)"
fi
if [ "$((8#$KEY_MODE & 8#070))" -ne 0 ] && [ "$KEY_GID" -ne 999 ]; then
    fail_archiver "групповое чтение ключа разрешено только gid 999 (пользователь контейнера базы), сейчас gid $KEY_GID (ADR-029 п. 19)"
fi
KEY_SIZE=$(stat -c '%s' "$TBOT_WAL_KEY_FILE")
if [ "$KEY_SIZE" -lt 16 ]; then
    fail_archiver "файл ключа короче 16 байт ($KEY_SIZE) — значение не по форме"
fi

if [ ! -f "$WAL_SOURCE" ]; then
    fail_archiver "нет файла сегмента $WAL_SOURCE (archiver указал несуществующий путь)"
fi
if [ ! -r "$WAL_SOURCE" ]; then
    fail_archiver "сегмент $WAL_SOURCE не читается пользователем $(id -u)"
fi

# Рабочая посуда — в /tmp: в составе это tmpfs (`tmpfs: /tmp:size=64m`), поэтому расшифровка
# контрольного прогона и домашний каталог gpg не пишут ничего на раздел с базой.
SCRATCH_DIR=$(mktemp -d /tmp/wal-archive.XXXXXXXX)
GNUPG_HOME="$SCRATCH_DIR/gnupg"
TMP_DEST=$(mktemp "$TBOT_WAL_ARCHIVE_DIR/.tmp.$WAL_NAME.XXXXXXXX")

cleanup() {
    rm -rf "$SCRATCH_DIR"
    rm -f "$TMP_DEST"
}
trap cleanup EXIT

mkdir -p -m 700 "$GNUPG_HOME"
PLAIN_BYTES=$(stat -c '%s' "$WAL_SOURCE")

if ! gpg --batch --no-tty --lock-never --quiet --homedir "$GNUPG_HOME" \
    --pinentry-mode loopback --passphrase-file "$TBOT_WAL_KEY_FILE" \
    --symmetric --cipher-algo AES256 --yes --output "$TMP_DEST" "$WAL_SOURCE"; then
    fail_archiver "gpg не зашифровал сегмент $WAL_NAME: ключ или домашний каталог ключей недоступны (значение не печатается)"
fi
if [ ! -s "$TMP_DEST" ]; then
    fail_archiver "шифртекст пуст — сегмент $WAL_NAME не зашифрован"
fi

# sync до переименования: успешный возврат archive_command для Postgres означает «сегмент можно
# выбросить из pg_wal». Если бы файл переименовался до сброса буферов, падение контейнера
# оставило бы в архиве дыру, а pg_wal — уже без сегмента.
sync
mv "$TMP_DEST" "$ARCHIVE_DEST"

printf 'wal-archive: готово: %s: сегмент %s Б → шифртекст %s Б (%s)\n' "$WAL_NAME" \
    "$PLAIN_BYTES" "$(stat -c '%s' "$ARCHIVE_DEST")" "$ARCHIVE_DEST"
exit 0
