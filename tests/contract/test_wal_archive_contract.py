"""Контракт WAL-архивации: архиватор, форма прав, границы среза и репетиции в `compose-smoke`
(`T-702` срез `R2a`, `ADR-029` пп. 18–22, `ADR-002` п. 4, `TZ` §14.10 «Копии WAL»).

Почему это контракт, а не детали скрипта. `archive_command` живёт в конфиге базы и вызывается без
человека, поэтому его дефекты тихие и оплачиваются в момент восстановления:

* сегмент обязан шифроваться **до** появления на носителе (`TZ` §14.10: «и дампы, и WAL шифруются
  до записи»). Достаточно `cp "%p" "$ARCHIVE_DIR/%f"` — и открытые сегменты всего потока изменений
  лежат в архиве, а «шифрование» превращается в постобработку, которую никто не запускает;
* `%f` приходит извне: без грамматики имени это путь, и `../../..` пишет за пределы архивного
  каталога;
* Postgres повторяет `archive_command` после сбоя: без идемпотентности каталог заполняется
  дублями, а без атомарной записи (`tmp` в том же каталоге → `sync` → `mv`) в архиве остаётся
  полусегмент, и будущая точка восстановления читает дыру как нормальный WAL;
* `gpg` без `--pinentry-mode loopback --passphrase-file` не отказывает, а встаёт в ожидание фразы
  (замер: >120 с) — под archiver'ом это висящий процесс и молча остановленная архивация (урок
  среза `R3`, CI `46418204788`);
* права каталога и ключа — часть модели секретов: мировой доступ к каталогу или ключу обнуляет
  `ADR-005`, а «владелец 999» на площадке выдал бы запись в архив сервисному аккаунту туннеля
  (замер: `tbot-tunnel:x:999:988`);
* архивация без копии-основы и правила уборки — не бекап, а растущий каталог: `pg_dump` WAL не
  воспроизводит физически, поэтому общий конфиг базы обязан оставаться с `archive_mode = off`,
  пока не готовы `R2b` (копия-основа + ретенция) и `R2c` (площадка).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any, cast

import pytest
import yaml

from tests.paths import (
    COMPOSE_BASE,
    COMPOSE_PROD,
    POSTGRES_CONF,
    ROOT,
    load_compose_yaml,
)

CI = ROOT / ".github" / "workflows" / "ci.yml"
ARCHIVER = ROOT / "deploy" / "postgres" / "wal-archive-command.sh"
RESTORER = ROOT / "deploy" / "postgres" / "wal-restore-command.sh"
BACKUP_TOOL = ROOT / "deploy" / "backup" / "backup.sh"
OVERRIDE = ROOT / "deploy" / "compose.override.yaml"
ADR = ROOT / "docs" / "adr" / "ADR-029-backup-dump-carrier.md"
GIT = shutil.which("git")
BASH = shutil.which("bash")

# Путь внутри контейнера базы: его называет `archive_command`, его же задаёт монтирование.
CONTAINER_SCRIPT = "/etc/postgresql/wal-archive-command.sh"
ARCHIVE_TARGET = "/var/backups/tbot/wal"


def _override() -> dict[str, Any]:
    data = load_compose_yaml(OVERRIDE)
    assert isinstance(data, dict)
    return data


def _postgres_service() -> dict[str, Any]:
    services = _override()["services"]
    return cast(dict[str, Any], services["postgres"])


def _postgres_command() -> list[str]:
    command = _postgres_service()["command"]
    assert isinstance(command, list)
    return [str(item) for item in command]


def _service(data: dict[str, Any], name: str) -> dict[str, Any]:
    services = data.get("services") or {}
    spec = services.get(name)
    assert isinstance(spec, dict), f"в составе нет сервиса {name}"
    return cast(dict[str, Any], spec)


def _command_pairs(spec: dict[str, Any]) -> dict[str, str]:
    """Пары `-c <параметр>=<значение>` из `command` сервиса (список заменяется целиком)."""
    команда = spec.get("command")
    assert isinstance(команда, list), "у базы нет списка command в явном виде"
    пары: dict[str, str] = {}
    очередь = [str(item) for item in команда]
    индекс = 0
    while индекс < len(очередь):
        if очередь[индекс] == "-c":
            assert индекс + 1 < len(очередь), f"висячий `-c` в команде базы: {очередь}"
            имя, _, значение = очередь[индекс + 1].partition("=")
            пары[имя] = значение
            индекс += 2
            continue
        индекс += 1
    return пары


def _volume_strings(spec: dict[str, Any]) -> list[str]:
    return [str(item) for item in spec.get("volumes") or []]


def _secret_names(spec: dict[str, Any]) -> list[str]:
    return [
        item if isinstance(item, str) else str(item.get("source", ""))
        for item in spec.get("secrets") or []
    ]


def _wal_steps() -> list[dict[str, Any]]:
    data = yaml.safe_load(CI.read_text(encoding="utf-8"))
    steps = data["jobs"]["compose-smoke"]["steps"]
    return [
        step
        for step in steps
        if isinstance(step, dict) and str(step.get("name", "")).startswith("wal-архив:")
    ]


def _gpg_command_blocks(code: str) -> list[str]:
    """Команды `gpg` вместе с продолжениями (строки, оканчивающиеся на `\\`)."""
    blocks: list[str] = []
    raw = code.splitlines()
    for index, line in enumerate(raw):
        stripped = line.strip()
        if not re.match(r"^(?:if ! )?gpg\s", stripped):
            continue
        block = stripped
        cursor = index
        while block.endswith("\\") and cursor + 1 < len(raw):
            cursor += 1
            block += " " + raw[cursor].strip()
        blocks.append(re.sub(r"\\\s*", " ", block))
    return blocks


@pytest.mark.skipif(BASH is None, reason="bash недоступен")
def test_архиватор_разбирается_оболочкой_и_справка_печатает_всю_шапку() -> None:
    """Синтаксическая ошибка в archiver'е — это сорванная архивация, а не отказ при запуске.

    Справка обязана печатать шапку целиком: обрезанная шапка теряет объяснение того, почему ретенции
    здесь нет и чем заполняется `pg_wal` при отказе архивации.
    """
    assert ARCHIVER.is_file()
    code = ARCHIVER.read_text(encoding="utf-8")
    assert BASH is not None
    parsed = subprocess.run(
        [BASH, "-n", str(ARCHIVER)], capture_output=True, text=True, encoding="utf-8", check=False
    )
    assert parsed.returncode == 0, parsed.stderr

    match = re.search(r"sed -n '2,(\d+)p'", code)
    assert match is not None, "у архиватора нет окна справки"
    window_end = int(match.group(1))
    lines = code.splitlines()
    first_code = next(i for i, line in enumerate(lines, start=1) if line.startswith("set -Eeuo"))
    last_header = max(
        i for i, line in enumerate(lines[: first_code - 1], start=1) if line.startswith("#")
    )
    assert window_end == last_header, (
        f"справка печатает строки 2..{window_end}, а шапка кончается на {last_header}: "
        "часть объяснений наружу не печатается"
    )


def test_архиватор_шифрует_до_записи_и_не_выводит_открытый_сегмент_на_носитель() -> None:
    """`TZ` §14.10: «WAL-сегменты шифруются до записи» (`ADR-002` п. 4).

    Глазами дефект не виден: `cp "%p" "$ARCHIVE_DIR/%f"` короче, «работает», и архив наполняется
    открытыми сегментами — то есть всей историей изменений базы на разделе без шифрования.
    """
    code = ARCHIVER.read_text(encoding="utf-8")
    assert "--symmetric" in code
    assert "--cipher-algo AES256" in code
    for forbidden in (
        'cp "$WAL_SOURCE"',
        'cp "%p"',
        '--output "$ARCHIVE_DEST"',
        'cat "$WAL_SOURCE"',
        'dd if="$WAL_SOURCE"',
    ):
        assert forbidden not in code, f"архиватор переписывает открытый сегмент: {forbidden}"
    assert 'rm -f "$TMP_DEST"' in code, "убрать за собой tmp-шифртекст нечем"


def test_вызов_gpg_один_и_на_нём_весь_набор_нечитаемого_режима() -> None:
    """Архиватор вызывается из postmaster'а, терминала у него нет.

    `gpg` без `--batch --no-tty --lock-never --homedir --pinentry-mode loopback --passphrase-file`
    не отвечает ошибкой, а ждёт фразу (замер `gpg 2.4.9` на dev-машине: >120 с; в образе базы
    `gpg 2.2.40` — те же правила). Для archiver'а это висящий процесс, остановленный отток WAL и
    растущая `pg_wal`. Второй, «попроще», вызов gpg — типовой способ потерять эти флаги.
    """
    code = ARCHIVER.read_text(encoding="utf-8")
    blocks = _gpg_command_blocks(code)
    assert len(blocks) == 1, f"вызовов gpg должно быть один, найдено {len(blocks)}: {blocks}"
    invocation = blocks[0]
    for flag in (
        "--batch",
        "--no-tty",
        "--lock-never",
        "--homedir",
        "--pinentry-mode loopback",
        '--passphrase-file "$TBOT_WAL_KEY_FILE"',
        "--symmetric",
        "--cipher-algo AES256",
        '--output "$TMP_DEST"',
    ):
        assert flag in invocation, f"в вызове gpg нет {flag}: {invocation}"
    assert '--output "$ARCHIVE_DEST"' not in invocation


def test_имя_сегмента_проходит_грамматику_до_того_как_стать_путём() -> None:
    """`%f` приходит извне: без грамматики имени это путь, и `../../..` пишет вне архива.

    Грамматика — имя сегмента WAL (24 hex, опционально `.8hex`) и файл истории (`8hex.history`).
    Проверка делается оператором bash, а не конвейером с `grep -q`: под `set -o pipefail`
    `grep -q` закрывает канал после первого совпадения, писатель ловит SIGPIPE, и отказ становится
    ложным.
    """
    code = ARCHIVER.read_text(encoding="utf-8")
    assert "[[ ! $WAL_NAME =~" in code, "грамматика имени перестала проверяться оператором bash"
    assert "[0-9A-Fa-f]{24}" in code
    assert ".history" in code
    assert r"(\.[0-9A-Fa-f]{8}(\.backup)?)?" in code, (
        "метка копии `<сегмент>.<смещение>.backup` выпала из грамматики: при `archive_mode = on` база "
        "не выпускает копию, пока её метка не ушла в архив (замер CI 46514686095)"
    )
    assert code.index("[[ ! $WAL_NAME =~") < code.index(
        "ARCHIVE_DEST="
    ), "имя обязано пройти грамматику до того, как из него построен путь на носителе"


def test_запись_атомарна_а_повторный_вызов_не_плодит_дублей() -> None:
    """Postgres повторяет `archive_command` после сбоя, и дыра в архиве стоит точки восстановления.

    Порядок: сначала проверка «уже в архиве», потом шифрование; запись — в `mktemp` внутри того же
    каталога (переезд между разделами не атомарен), затем `sync`, и только потом `mv`: успешный
    возврат `archive_command` для Postgres означает «сегмент можно выбросить из `pg_wal`».
    """
    code = ARCHIVER.read_text(encoding="utf-8")
    idempotent = code.index("уже в архиве")
    gpg_at = code.index("if ! gpg ")
    sync_at = code.index("\nsync\n")
    move_at = code.index('mv "$TMP_DEST"')
    assert idempotent < gpg_at, "идемпотентность обязана проверяться до шифрования"
    assert gpg_at < sync_at < move_at, "порядок записи: шифрование → sync → mv"
    assert (
        'mktemp "$TBOT_WAL_ARCHIVE_DIR/.tmp.$WAL_NAME.XXXXXXXX"' in code
    ), "временный файл обязан лежать в архивном каталоге: mv между разделами не атомарен"
    assert "trap cleanup EXIT" in code
    assert "umask 077" in code


def test_правила_прав_точные_и_учитывают_gid_999() -> None:
    """Ключ — `640 root:gid 999`, каталог — `0770`, владельцем 999 быть не должен (`ADR-029` п. 19).

    Замер площадки 2026-11-30: uid 999 занят сервисным аккаунтом туннеля
    (`tbot-tunnel:x:999:988`), gid 999 — группой `systemd-journal` без членов. Поэтому доступ
    процессу контейнера базы даёт группа 999, а владельцем каталога остаётся root: «владелец 999»
    выдал бы архив на запись чужой учётной записи хоста. Правило в скрипте точное: мировые биты
    запрещены вовсе, групповое чтение ключа допустимо ровно для gid 999.
    """
    code = ARCHIVER.read_text(encoding="utf-8")
    for guard in (
        "8#$DIR_MODE & 8#007",
        "8#$KEY_MODE & 8#007",
        "8#$KEY_MODE & 8#7000",
        "8#$KEY_MODE & 8#070",
    ):
        assert guard in code, f"исчезла проверка прав: {guard}"
    assert (
        '$KEY_GID" -ne 999' in code
    ), "групповое чтение ключа перестало быть привязанным к gid 999"
    assert (
        "tbot-tunnel:x:999:988" in code
    ), "причина, по которой владельцем не может быть 999, вымарана"
    assert "режим `0770`" in code, "форма прав каталога исчезла из объяснения скрипта"
    assert "640 root:gid 999" in code, "форма прав ключа исчезла из объяснения скрипта"


def test_общий_файл_состава_не_активирует_архивацию() -> None:
    """`deploy/compose.yaml` не знает ни про стендовую, ни про боевую активацию (`ADR-029` п. 20).

    Активация живёт в дополнениях: у dev-стенда — `deploy/compose.override.yaml`, у площадки —
    `deploy/compose.prod.yaml` (срез `R2c`). Общий файл — единственное место, где одна правка
    включила бы архивацию сразу везде: на живой ВМ это случилось бы ровно в момент перекатки HEAD,
    без архивного каталога, без ключа в контейнере и без правила уборки WAL.
    """
    data = load_compose_yaml(COMPOSE_BASE)
    secrets = data.get("secrets") or {}
    volumes = data.get("volumes") or {}
    assert "backup_key" not in secrets, "общий состав объявляет ключ шифрования копий"
    assert ARCHIVE_TARGET not in repr(volumes), "общий состав объявляет архивный том"
    for name, spec in (data.get("services") or {}).items():
        текст = repr(spec)
        assert "wal-archive-command.sh" not in текст, f"{name}: общий состав знает про архиватор"
        assert "archive_command" not in текст, f"{name}: общий состав задаёт archive_command"
        assert ARCHIVE_TARGET not in текст, f"{name}: общий состав монтирует каталог архива"


def test_боевой_контур_активирует_архивацию_площадки() -> None:
    """Активация на площадке — срез `R2c` (`ADR-029` пп. 19–21 и п. 35, ask `88a962db-…`).

    Проверяется не факт присутствия, а полнота цикла: параметры postmaster, монтирование архиватора
    по тому же пути, что называет `archive_command`, архивный каталог хоста (не именованный том)
    на запись и ключ, выданный ровно базе. Любой из четырёх элементов по отдельности даёт «зелёный
    деплой без резервного контура»: без параметров архивации нет вовсе, без монтирований ей некуда
    писать, без ключа `archive_command` падает на шифровании, и Postgres в обоих последних случаях
    только предупреждает в журнале, копя WAL в `pg_wal` (раздел 72 ГиБ, замер: 15 ГиБ занято).

    `archive_timeout` закреплён значением 600 с (решение заказчика ask `84f96739-…`, выбор `600`):
    на холостом кластере сегмент заполняется сутками, и без таймера контрактный RPO ≤15 мин
    (TZ §4.13) недостижим, а 0 означает «таймера нет вообще».
    """
    data = load_compose_yaml(COMPOSE_PROD)
    база = _service(data, "postgres")

    пары = _command_pairs(база)
    assert пары.get("config_file") == "/etc/postgresql/tbot.conf", (
        "overlay заменяет список `command` целиком: без повтора `config_file` общий конфиг базы "
        "(shared_buffers, wal_level, max_wal_size) на площадке не читается"
    )
    assert пары.get("archive_mode") == "on", f"archive_mode = {пары.get('archive_mode')!r}"
    assert пары.get("archive_command") == f"bash {CONTAINER_SCRIPT} %f %p", (
        f"archive_command = {пары.get('archive_command')!r}: строка обязана совпадать с монтированием "
        "и с той же строкой, что в стенде (`ADR-029` п. 18)"
    )
    таймер = int(пары.get("archive_timeout", "0"))
    assert 0 < таймер <= 600, (
        f"archive_timeout = {таймер}: значение среза 600 с (ask `84f96739-…`), контрактный предел "
        "RPO — 900 с (TZ §4.13); 0 — таймера нет, простаивающий кластер сегменты не отдаёт"
    )

    тома = _volume_strings(база)
    assert (
        f"./postgres/wal-archive-command.sh:{CONTAINER_SCRIPT}:ro" in тома
    ), f"архиватор не примонтирован к {CONTAINER_SCRIPT}: база зовёт скрипт, которого в контейнере нет"
    assert f"{ARCHIVE_TARGET}:{ARCHIVE_TARGET}:rw" in тома, (
        f"каталог архива не смонтирован как хостовый путь {ARCHIVE_TARGET} на запись: шифртексты WAL "
        "в именованном томе недоступны ни `base-backup.sh`, ни `restore_command`, ни ретенции "
        "(`ADR-002` п. 1, TZ §14.10)"
    )
    assert not any(
        item.startswith("./") and item.endswith(ARCHIVE_TARGET) for item in тома
    ), "архивный каталог из каталога репозитория: копии WAL окажутся внутри дерева сборки"

    секреты = data.get("secrets") or {}
    assert str(секреты["backup_key"]["file"]) == "/etc/tbot/secrets/backup_key", (
        "ключ обязан читаться из каталога секретов площадки: его заводит `secrets-setup.sh`, "
        "а те же значения читают хозяйские `backup.sh` и `base-backup.sh`"
    )
    for name, spec in (data.get("services") or {}).items():
        if name == "postgres":
            continue
        assert "backup_key" not in _secret_names(
            spec
        ), f"служба {name} получила ключ шифрования копий"
    assert "backup_key" in _secret_names(база), "база не получает ключ шифрования архива"


def test_общий_конфиг_базы_остаётся_без_архивации() -> None:
    """`deploy/postgres/tbot.conf` читают и стенд, и площадка: активация там включила бы прод.

    Это постоянная граница, а не временная пауза: единственный безопасный способ включить
    архивацию в отдельном контуре — аргументы `postgres -c` в дополнении (`ADR-029` п. 20; приоритет
    командной строки выше файла). Общий файл — общая поверхность для двух контуров, и `archive_mode =
    on` в нём означал бы, что архивация включается на живой ВМ в момент перекатки HEAD, без
    архивного каталога, без ключа в контейнере и без правила уборки WAL.

    `archive_mode` — уровень postmaster: на площадке её включение стоит рестарта (из-за нового
    монтируемого секрета — пересоздания) контейнера базы, и это отдельный прод-срез с допуском
    заказчика (ask `a51f2b30-…` и `84f96739-…`).
    """
    conf = POSTGRES_CONF.read_text(encoding="utf-8")
    values = {
        match.group(1): match.group(2)
        for match in re.finditer(r"(?m)^\s*([a-z_]+)\s*=\s*(.+?)\s*(?:#.*)?$", conf)
    }
    assert values["archive_mode"] == "off", (
        "общий конфиг обязан держать `archive_mode = off`: его монтируют и dev-стенд, и площадка, "
        "а активация принадлежит контурам (`deploy/compose.override.yaml`, `deploy/compose.prod.yaml`)"
    )
    assert "archive_command" not in values, (
        "в общем конфиге появилась строка `archive_command`: тот же файл читают оба контура, а "
        "строка принадлежит дополнениям контуров (`ADR-029` п. 20)"
    )
    assert values["wal_level"] == "replica", "архивации нужен wal_level не ниже replica"


def test_команда_базы_в_стенде_собрана_по_грамматике_и_включает_архивацию() -> None:
    """Список `command` compose заменяет целиком, а не дополняет.

    Лишний `-c` (например оставленный рядом с комментарием) превращается в аргумент postgres
    `-c -c`: параметр не разобран, база не стартует, и вся репетиция стенда падает по причине,
    далёкой от бэкапов. Поэтому проверяется сама форма списка, а не только наличие настроек.
    """
    command = _postgres_command()
    assert command[0] == "postgres"
    tail = command[1:]
    assert len(tail) % 2 == 0, f"пары `-c <параметр>` нарушены: {command}"
    flags = tail[0::2]
    settings = tail[1::2]
    assert all(flag == "-c" for flag in flags), f"ожидались пары -c: {command}"
    assert (
        "config_file=/etc/postgresql/tbot.conf" in settings
    ), "dev-дополнение заменяет команду целиком: без повторного config_file конфиг базы не читается"
    assert "archive_mode=on" in settings, "в стенде архивация не включена"
    timeouts = [item for item in settings if item.startswith("archive_timeout=")]
    assert len(timeouts) == 1, f"archive_timeout объявлен один раз: {timeouts}"
    value = int(timeouts[0].split("=", 1)[1])
    assert 0 < value <= 600, (
        f"archive_timeout = {value}: контрактный RPO ≤15 мин (TZ §4.13) требует незаполненный "
        "сегмент в архиве не реже 900 с, а 0 означает «таймера нет»"
    )
    archive_command = [item for item in settings if item.startswith("archive_command=")]
    assert archive_command == [f"archive_command=bash {CONTAINER_SCRIPT} %f %p"], archive_command


def test_архиватор_смонтирован_туда_же_куда_его_вызывает_archive_command() -> None:
    """Строка `archive_command` и монтирование обязаны называть один и тот же путь — в обоих контурах.

    Расхождение — это «архивация работает в стенде и красная на площадке» (или наоборот): база
    зовёт скрипт, которого в контейнере нет, а `archive_command` падает, и Postgres молча копит WAL.
    Отличия контуров при этом разрешены и названы: в стенде архив — именованный том (проверяется
    конвейер шифрования, а не путь), на площадке — хостовый каталог TZ §14.10.
    """
    for путь, сервис in (
        (OVERRIDE, _service(_override(), "postgres")),
        (COMPOSE_PROD, _service(load_compose_yaml(COMPOSE_PROD), "postgres")),
    ):
        тома = _volume_strings(сервис)
        пары = _command_pairs(сервис)
        assert f"./postgres/wal-archive-command.sh:{CONTAINER_SCRIPT}:ro" in тома, путь
        вызов = пары["archive_command"]
        assert (
            CONTAINER_SCRIPT in вызов
        ), f"{путь.name}: `archive_command` зовёт не смонтированный путь"
    тома_боевые = _volume_strings(_service(load_compose_yaml(COMPOSE_PROD), "postgres"))
    assert (
        тома_боевые.count(f"{ARCHIVE_TARGET}:{ARCHIVE_TARGET}:rw") == 1
    ), f"каталог архива обязан быть ровно одним монтированием {ARCHIVE_TARGET}"
    тома_стенда = _volume_strings(_postgres_service())
    assert (
        тома_стенда.count(f"wal_archive:{ARCHIVE_TARGET}") == 1
    ), f"в стенде архив обязан быть ровно одним монтированием именованного тома в {ARCHIVE_TARGET}"


def test_ключ_дампов_видит_только_база_в_обоих_контурах() -> None:
    """Тот же `backup_key`, что шифрует дампы (`ADR-029` п. 10, п. 19 и п. 35, ask `33b4a4bb…`).

    Archiver исполняется внутри контейнера базы, поэтому ключ выдаётся базе. Ни `web`, ни `engine`,
    ни `jobs`, ни `migrate`, ни `tgbot` его не получают ни в dev-стенде, ни на площадке. В стенде
    ключ объявлен файлом `./secrets/backup_key` — это пустышка, а не боевое значение, и лежит она
    вне пути площадки; на площадке — `/etc/tbot/secrets/backup_key`, тот же файл, что читают
    хозяйские `backup.sh` и `base-backup.sh`.
    """
    for путь, данные in ((OVERRIDE, _override()), (COMPOSE_PROD, load_compose_yaml(COMPOSE_PROD))):
        for name, spec in (данные.get("services") or {}).items():
            if name == "postgres":
                continue
            assert "backup_key" not in _secret_names(
                spec
            ), f"{путь.name}: служба {name} получила ключ шифрования копий"
        assert "backup_key" in _secret_names(_service(данные, "postgres")), путь.name
    declared = _override()["secrets"]["backup_key"]
    assert declared == {
        "file": "./secrets/backup_key"
    }, "dev-ключ обязан быть файлом вне боевого пути: репетиция не подменяет площадочный файл"
    assert "wal_archive" in _override()["volumes"]


@pytest.mark.skipif(GIT is None, reason="git недоступен")
def test_dev_ключ_закрыт_правилом_git() -> None:
    """Репозиторий публичный (`ADR-019`): файл ключа не имеет права попасть в историю.

    Проверка идёт `git check-ignore` — тем же правилом, которым пользуется git, а не поиском
    подстроки в файле правил.
    """
    assert GIT is not None
    for probe in ("deploy/secrets/backup_key", "deploy/secrets/db_password"):
        result = subprocess.run(
            [GIT, "check-ignore", "-q", probe],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"{probe} не закрыт правилом git"


def test_ci_репетирует_архивацию_и_её_отказы() -> None:
    """Без прогона «WAL шифруется» — обещание, а не факт: локально ни Docker, ни archiver'а нет.

    Позитивная репетиция обязана видеть настройки живой базы (а не compose-файла), рост счётчика
    archiver'а, отсутствие новых сбоев, AES256 в пакете gpg, сравнение с эталоном из `pg_wal` и
    отсутствие открытого сегмента на носителе. Негативная — что скрипт отказывает на имени вне
    грамматики, отсутствующем ключе, ключе с мировыми битами и каталоге с мировыми битами, а
    повторный вызов для уже принятого сегмента возвращает 0 и ничего не добавляет.
    """
    steps = _wal_steps()
    assert len(steps) == 2, f"ожидались две репетиции WAL-архивации, найдено {len(steps)}"
    positive = next(s for s in steps if "уходит на носитель" in str(s["name"]))
    negative = next(s for s in steps if "обязаны отказывать" in str(s["name"]))

    for token in (
        "show archive_mode",
        "show archive_command",
        "pg_switch_wal()",
        "archived_count from pg_stat_archiver",
        "before_failed",
        "last_failed_wal",
        "chown root:999 " + ARCHIVE_TARGET,
        "chmod 770 " + ARCHIVE_TARGET,
        f"ls -1A {ARCHIVE_TARGET}",
        ":symkey",
        "wal_segment_size",
        CONTAINER_SCRIPT,
    ):
        assert token in positive["run"], f"в позитивной репетиции WAL нет {token!r}"

    for token in (
        "bash \"$ARCHIVER\" '../../../etc/passwd'",
        "TBOT_WAL_KEY_FILE=/no-such-key",
        "chmod 644 deploy/secrets/backup_key",
        f"chmod 777 {ARCHIVE_TARGET}",
        f"chmod 770 {ARCHIVE_TARGET}",
        "grep '^\\.tmp\\.'",
    ):
        assert token in negative["run"], f"в негативной репетиции WAL нет {token!r}"


def test_числовые_сравнения_проб_читаются_в_базовых_единицах_и_не_молчат() -> None:
    """Две ловушки, пойманные первым же прогоном CI по этому срезу, — обе «тихая зелёность».

    `show archive_timeout` отвечает `10min`, а не 600: `[ "$x" -gt 600 ]` на такой строке не
    сравнивает ничего (bash пишет «integer expected» в stderr), условие оказывается ложным, и
    проба выглядит зелёной, не проверяя ничего. Поэтому таймер читается из `pg_settings` с учётом
    единицы измерения, а нечисловое значение — отказ пробы, а не молчаливый пропуск.

    Вторая ловушка той же природы: `gpg --decrypt <файл> --output <файл>` после операнда не
    считает `--output` опцией (`Note: '--output' is not considered an option`), печатает usage и
    отвечает ошибкой — под `|| true` это выглядело бы как «ключ не тот». Порядок флагов закрепляется
    здесь же.
    """
    steps = _wal_steps()
    positive = next(s for s in steps if "уходит на носитель" in str(s["name"]))
    run = str(positive["run"])
    assert (
        "-At -c 'show archive_timeout'" not in run
    ), "единицы настройки ломают числовое сравнение: значение обязано приходить в секундах"
    assert "pg_settings where name = 'archive_timeout'" in run
    assert "coalesce(unit, '')" in run, "единица измерения pg_settings обязана учитываться"
    assert "*[!0-9]*" in run, "нечисловое значение обязано быть отказом пробы, а не молчанием"
    assert "--output /tmp/wal-probe.bin --decrypt" in run
    assert (
        '--decrypt "$1" --output' not in run
    ), "после операнда gpg не считает --output опцией: расшифровка отказала бы до любого замера"


def test_носитель_осматривается_после_тишины_а_не_по_одному_снимку() -> None:
    """Первый же зелёный прогон не поймал гонку, поймал её второй — и был красный без всякой порчи.

    `pg_switch_wal()` закрывает один сегмент, но в очереди archiver'а мог стоять второй
    (накопленный до наведения прав): счётчик прирастает на единицу, второй сегмент пишется в этот
    момент, и его `.tmp.<сегмент>.XXXXXXXX` — нормальное промежуточное состояние, исчезающее после
    `mv`. Одиночный осмотр каталога после прироста счётчика ловит этот снимок и ругается на него.
    Поэтому «временных файлов нет» проверяется только после ожидания тишины, а зависший
    временный файл (пауза истекла) — по-прежнему отказ: иначе проба перестала бы видеть
    незакрытый мусор.

    Второе следствие той же гонки: в отрицательной пробе архив сравнивается списком имён, а не
    числом файлов через `wc -l`. Счётчик не различает «появился лишний файл» и «архиватор дописал
    сегмент из очереди», то есть делал бы пробу то красной, то зелёной на одном коде.
    """
    steps = _wal_steps()
    positive = next(s for s in steps if "уходит на носитель" in str(s["name"]))
    negative = next(s for s in steps if "обязаны отказывать" in str(s["name"]))
    pos = str(positive["run"])
    neg = str(negative["run"])

    wait_loop = f'ls -1A {ARCHIVE_TARGET} | grep "^\\.tmp\\."'
    assert wait_loop in pos, "позитивная проба не ждёт тишины на носителе"
    assert pos.index(wait_loop) < pos.index(
        "grep '^\\.tmp\\.'"
    ), "проверка остатков обязана идти после ожидания, а не до него"
    assert "не успокоилась за 60 с" in pos, "истёкшая пауза обязана оставаться отказом"

    assert f"ls -1A {ARCHIVE_TARGET}" in neg
    assert "| wc -l'" not in neg, "счётчик файлов вместо списка имён — та же гонка"
    assert "name_list" in neg


def test_пробы_wal_не_зовут_инструментов_которых_нет_в_образе_базы() -> None:
    """Отдельно от общего гейта `test_ci_workflows.py`: шаги WAL новые, и именно в них проще всего
    написать то, чего в `postgres:16.4` нет (`python3`, `age`, `jq`, `perl`).

    Проверка сделана запретом отсутствующих инструментов, а не белым списком вызываемых: белый
    список обязан разбирать shell-синтаксис (`;`, конвейеры, `$( )`, `-u postgres postgres bash`),
    и на первом же варианте даёт ложный отказ вместо диагноза. Запрет ловит ровно тот класс дефекта,
    из которого вырос общий гейт: шаг «выглядит зелёным», а проба внутри базы не исполнялась вовсе.
    Список запрещённых подстрок совпадает с общим гейтом плюс то, чего тоже в образе нет.
    """
    forbidden = ("python3", "python ", "curl", "wget", "nc ", " age ", "perl ", "jq ", "pip ")
    steps = _wal_steps()
    assert len(steps) == 2
    for step in steps:
        run = str(step["run"])
        for missing in forbidden:
            assert missing not in run, f"{step['name']}: в образе базы нет {missing.strip()}"
        assert "exec -T" in run, f"{step['name']}: проба перестала заходить в контейнер базы"
        assert "bash" in run, f"{step['name']}: внутри базы вызывается bash — он в образе есть"


def test_ключ_стенда_заводится_группой_999_и_без_мировых_бит() -> None:
    """Права dev-ключа совпадают с площадочной нормой: `640 root:gid 999` (`ADR-029` п. 19).

    Если оставить `600 root:root`, архиватор в контейнере (gid 999) ключ не читает, и стенд
    «не архивирует» по причине, которой на площадке нет. Если `644`, как у строковых секретов выше
    по шагам, — проверка прав ключа обходилась бы прямо в репетиции. `chgrp` требует sudo: группа
    999 раннёр-пользователю не принадлежит.
    """
    text = CI.read_text(encoding="utf-8")
    assert "printf 'ci-stand-backup-key-not-a-secret' > deploy/secrets/backup_key" in text
    assert "chmod 640 deploy/secrets/backup_key" in text
    assert "sudo chgrp 999 deploy/secrets/backup_key" in text


def test_предпосылки_дампа_отвечают_за_состояние_архивации() -> None:
    """Сломанная архивация копит WAL в `pg_wal` и съедает раздел: `--check` обязан это видеть.

    Разделение ярусов — контракт, а не вкусовщина: `archive_mode = off` сегодня есть норма
    (площадку активируют срезом `R2c`), поэтому это предупреждение, а не отказ. А неудачная попытка
    новее удачной — активный отказ: «готовая копия» в такой момент не тянет обещанный RPO, и молча
    переполняется раздел 72 ГиБ.
    """
    code = BACKUP_TOOL.read_text(encoding="utf-8")
    assert "pg_stat_archiver" in code
    assert "last_failed_wal" in code, "у представления колонка называется last_failed_wal"
    assert (
        'note "внимание: archive_mode = off' in code
    ), "выключенная архивация не имеет права валить предпосылки дампа: её включает срез `R2c`"
    assert 'fail_line "WAL-архивация ломается сейчас' in code
    assert "pg_ls_waldir()" in code
    assert "pg_monitor" in code
    for guard in ("8#$key_perms & 8#007", "8#$key_perms & 8#070", '"$key_group" -ne 999'):
        assert guard in code, f"в предпосылках дампа исчезла проверка прав ключа: {guard}"
    assert (
        '[ "$key_perms" -gt 600 ]' not in code
    ), "прежнее правило «не шире 600» отказало бы ключу площадки формы 640 root:gid 999"


def test_документация_держит_очерёдность_срезов_форму_прав_и_физическую_дыру() -> None:
    """Решение «сначала копия-основа и ретенция, потом активация на площадке» — письменно.

    Иначе следующий срез видит «архивация уже есть в стенде» и заводит её на площадке без
    `pg_basebackup` и без правила уборки, а контрактный RPO ≤15 мин при этом по-прежнему не
    исполняется: `pg_dump` не воспроизводит WAL физически, и об этом обязано быть сказано прямо.
    """
    adr = ADR.read_text(encoding="utf-8")
    for token in (
        "archive_command",
        "pg_basebackup",
        "pg_archivecleanup",
        "gid 999",
        "0770",
        "R2b",
        "R2c",
        "tbot-tunnel",
        "pg_stat_archiver",
    ):
        assert token in adr, f"в `ADR-029` нет описания {token!r}"
    assert (
        "не воспроизводит" in adr
    ), "физическая причина, по которой дамп + WAL не дают RPO без копии-основы, в ADR не записана"


def test_метка_копии_не_выпадает_из_грамматики_ни_на_запись_ни_на_возврат() -> None:
    """Отказ имени, которое база выдаёт легитимно, превращает снятие копии в вечное ожидание.

    Замер CI 46514686095: `pg_basebackup` — даже с `--wal-method=none` — встал в фазе
    `waiting for wal archiving to finish`. Принудительный чекпойнт заводит в `pg_wal` файл
    `000000010000000000000004.00000028.backup`, и при `archive_mode = on` база ждёт, пока метка копии
    уйдёт в архив. Прежняя грамматика принимала `24hex` и `24hex.8hex`, но имя с суффиксом `.backup`
    отвергала кодом 2, и archiver ушёл в бесконечный повтор: `failed_count = 16`,
    `WARNING: archiving write-ahead log file "…backup" failed too many times`. Копия стояла бы до
    предела job'а, а `last_failed_wal` (успехом не очищается) навечно ломала бы предпроверку
    `base-backup.sh`: каждая следующая копия отказывала бы по причине, которой уже нет.

    Ветка закреплена и в архиваторе, и в `restore_command`: при восстановлении из копии база спрашивает
    у `restore_command` именно это имя, поэтому «принять на запись, но не отдать обратно» — та же дыра,
    что и отказ.
    """
    archiver = ARCHIVER.read_text(encoding="utf-8")
    restorer = RESTORER.read_text(encoding="utf-8")
    grammar = r"^([0-9A-Fa-f]{24}(\.[0-9A-Fa-f]{8}(\.backup)?)?|[0-9A-Fa-f]{8}\.history)$"
    for script, name in ((archiver, "архиватор"), (restorer, "restore_command")):
        assert grammar in script, f"{name}: грамматика имени перестала принимать метку копии"
    assert (
        "waiting for wal archiving to finish" in archiver
    ), "причина, по которой метка копии обязана архивироваться, вымарана из скрипта"
    assert (
        "46514686095" in archiver
    ), "замер, из которого выросла ветка `.backup`, исчез из объяснения"
    assert (
        "restore_command" in restorer or "архиватор" in restorer
    ), "обязанность читать обратно те же имена, что принимает архиватор, исчезла из объяснения"


def test_путь_назначения_от_postmaster_принимается_а_неверный_разбирается_кодом_два() -> None:
    """`%p` от postmaster — путь внутри каталога данных, и он НЕ абсолютный.

    docs/19.5.5: «any %p is replaced by the copy destination path name on the server. (The path name
    is relative to the current working directory, i.e., the cluster's data directory.)». Прежняя
    проверка требовала абсолютный путь и отвергала `pg_wal/<сегмент>` кодом `2` — настоящее
    восстановление остановилось бы на первом же сегменте. До замера CI `46534478728` это не всплывало
    только потому, что шаг `restore_command` падал раньше (на выборе исходника пробы).
    """
    script = RESTORER.read_text(encoding="utf-8")
    assert "не абсолютный: postmaster" not in script, (
        "путь назначения снова требуется абсолютным: postmaster выдаёт pg_wal/<сегмент> "
        "относительно каталога данных"
    )
    assert (
        "pg_wal/* | */pg_wal/*" in script
    ), "цель восстановления не сверяется с pg_wal: отсюда открытый сегмент мог бы появиться где угодно"
    assert "переход вверх по дереву" in script, "путь с переходом вверх по дереву не отвергается"
    assert "каталог назначения" in script, (
        "несуществующий каталог назначения не разбирается: под кодом 1 («сегмента нет ещё») база "
        "поставила бы поломку конфигурации на штатную паузу ожидания"
    )
    # Порядок проверок — часть смысла: «нет каталога назначения» обязан быть аргументом (код 2),
    # а не выводом поиска шифртекста (код 1).
    assert (
        script.index("каталог назначения") < script.index("не читается в архиве")
    ), "отсутствие каталога назначения оказывается под кодом 1: вызов собран неверно, а не «сегмента нет»"


def test_после_наведения_прав_archiver_проверяется_с_чистого_состояния() -> None:
    """Том архива создаётся `root:root 755`, а права ему дают уже после подъёма базы.

    Первые попытки архивации поэтому падают («каталог архива … недоступен для записи пользователем
    999»), а `WARNING: archiving write-ahead log file "…" failed too many times, will try again later`
    отправляет archiver'а в паузу повторного прогона. Замер CI 46522575688: из-за этой паузы сегмент
    конечной границы копии-основы не дошёл до архива за 60 с, и копия отказала `WAL_NOT_ARCHIVED` по
    причине, которой к моменту отказа уже не было (права наведены раньше). Дальше по job'у идут
    копия-основа, `restore_command`, PITR и ретенция WAL — все они работают в предположении, что
    архивация работает; оставить их ждать «archiver когда-нибудь повторит» нельзя.

    Разбор — ровно тот порядок, который требует приёмка `R2c` (`ADR-029` п. 30): каталог и права
    заводятся до включения архивации. В стенде этого нельзя добиться «до подъёма» (том создаётся вместе
    с контейнером), поэтому шаг завершается перезапуском службы со сбросом статистики и явной
    проверкой, что один полный цикл архивации прошёл без единой неудачи. Это же доказывает, что
    архивация переживает рестарт базы, — на площадке она включается рестартом.
    """
    steps = _wal_steps()
    negative = next(s for s in steps if "обязаны отказывать" in str(s["name"]))
    run = str(negative["run"])
    for token in (
        "$COMPOSE restart postgres",
        "pg_isready -U tbot -d tbot -q",
        "select pg_stat_reset()",
        "select pg_switch_wal()",
        "archived_count, failed_count",
    ):
        assert token in run, f"в негативной репетиции WAL нет {token!r}"
    assert (
        "chmod 770 /var/backups/tbot/wal" in run
    ), "перезапуск обязан идти после восстановления прав"
    assert run.index("chmod 770 /var/backups/tbot/wal") < run.index(
        "$COMPOSE restart postgres"
    ), "перезапуск до наведения прав оставил бы archiver'а в том же состоянии повторов"
