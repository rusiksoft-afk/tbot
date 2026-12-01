"""Контракт копии-основы и доигрывания архива: скрипты, каталожные программы, пробы CI (`T-702` R2b).

Почему это контракт, а не детали скриптов. Срез `R2b` добавляет то, чего в дампах нет физически:
физический слепок каталога данных плюс архив WAL, без которого этот слепок — просто архив каталога.
Ни `mypy`, ни юнит-тесты не видят половину дефектов этого среза:

* `pg_basebackup` есть только в образе базы (замер 2026-11-30: на хосте его нет), поэтому копия
  снимается внутри контейнера, а шифрование делает хозяйский `gpg` — конвейер между ними обязан быть
  трубкой: открытый tar на разделе нарушение `ADR-029` п. 3, и выглядит оно как успех;
* копия-основа без WAL-архива не воспроизводится вообще: `pg_dump` WAL не воспроизводит физически,
  и контрактный RPO ≤15 мин (`TZ` §4.13) появляется только вместе с парой «копия + архив сегментов»;
* нижняя граница уборки архива берётся из манифеста копии, а не из возраста сегментов: возрастная
  граница режет нужный копии диапазон и тихо уменьшает RPO (`ADR-029` п. 28);
* `restore_command` отличается от архиватора семантикой отказа: «сегмента ещё нет» для Postgres —
  штатная пауза, а не сбой, и смешать эти кода значит потерять либо восстановление, либо дыру в архиве;
* PITR без цели («кластер поднялся») ничего не доказывает: цель доказывает маркер, записанный после
  копии и до цели, и отсутствие маркера, записанного после цели.

Здесь проверяются тексты скриптов, связь с каталожными программами (имена, манифест, границы —
один источник) и наличие проб в job'е `compose-smoke`, включая отрицательные.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.paths import COMPOSE_OVERRIDE, COMPOSE_PROD, POSTGRES_CONF, ROOT

BASH = shutil.which("bash")
CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
BASE_BACKUP = ROOT / "deploy" / "backup" / "base-backup.sh"
PITR_REHEARSE = ROOT / "deploy" / "backup" / "pitr-rehearse.sh"
WAL_RESTORE = ROOT / "deploy" / "postgres" / "wal-restore-command.sh"
WAL_ARCHIVE = ROOT / "deploy" / "postgres" / "wal-archive-command.sh"
CATALOG_TOOL = ROOT / "scripts" / "backup_catalog.py"
WAL_TOOL = ROOT / "scripts" / "wal_catalog.py"
MAKEFILE = ROOT / "Makefile"
DEV_CLI = ROOT / "scripts" / "dev.py"


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _steps() -> list[dict[str, object]]:
    data = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    return list(data["jobs"]["compose-smoke"]["steps"])


def _step(name_part: str) -> str:
    """Текст шага `compose-smoke` по фрагменту имени: шаг обязан существовать."""
    matches = [
        str(step.get("run", "")) for step in _steps() if name_part in str(step.get("name", ""))
    ]
    assert matches, f"в job'e `compose-smoke` нет шага, содержащего «{name_part}»"
    assert (
        len(matches) == 1
    ), f"шагов, содержащих «{name_part}», больше одного: непонятно, что проверять"
    return matches[0]


def _code_only(path: Path) -> str:
    """Скрипт без шапки-документации: то, что действительно исполняется.

    Шапка этого среза объясняет решения и обязана упоминать запрещённые варианты («так не делаем»),
    поэтому запрещённую конструкцию искать по всему файлу — значит проверять, что комментарий
    написан правильно. Проверяется тело.
    """
    lines = _text(path).splitlines()
    body = [line for line in lines if not line.lstrip().startswith("#")]
    return "\n".join(body)


# ─── копия-основа: как она снимается и что обязана знать о себе ────────────────────────────────


def test_копия_основы_снимается_внутри_контейнера_базы_и_не_требует_утилит_хоста() -> None:
    script = _text(BASE_BACKUP)
    assert "exec -T postgres pg_basebackup" in script
    # Версия инструмента читается вызовом из образа: если бинарника нет, предпосылка отказывает, а не
    # «попробуем и посмотрим».
    assert "pg_basebackup --version" in script
    for tool in ("pg_dump",):
        assert tool not in _code_only(BASE_BACKUP).replace(
            "pg_basebackup", ""
        ), f"копия-основа не должна звать {tool}: это другой вид копии, у него своя программа"


def test_копия_основы_уходит_в_шифртекст_трубой_а_не_через_открытый_tar() -> None:
    """Открытый tar на разделе не появляется ни на секунду: `pg_basebackup` → `gpg` конвейером.

    Это то место, где «работает» и «нарушает контракт» выглядят одинаково, если смотреть на код
    возврата: `--pgdata=<файл>` дал бы валидную копию и открытое содержимое базы на носителе.
    """
    script = _text(BASE_BACKUP)
    assert "--pgdata=-" in script, "копия обязана писаться на stdout, иначе tar ложится на раздел"
    assert "--format=tar" in script, "формат tar обязателен: копия стекается клиенту потоком tar"
    assert (
        "--compress=none" in script
    ), "поток tar идёт несжатым: шифрует его `gpg`, а не сам `pg_basebackup` (`ADR-029` п. 3)"
    # Серверный target в 16.4 не используется: он исключает и `--pgdata`, и `--format` (замеры CI
    # 46501204909 — `cannot specify both format and backup target`, и 46502179441 — `cannot specify
    # both output directory and backup target`), а перечень target'ов `docs/16` знает только `client`,
    # `server:<путь>` и `blackhole`. Сверяется по исполняемым строкам, а не по комментариям.
    assert "--target=" not in _code_only(
        BASE_BACKUP
    ), "`--target` в 16.4 не сочетается с `-D` и `--format`: копия стекается клиенту (`-D -`)"
    # `--wal-method=none`: копия не дублирует сегменты внутри себя. Цена — копия требует архива, и предпосылка
    # обязана это проверять (см. следующий тест).
    assert "--wal-method=none" in script
    # Такого флага у `pg_basebackup` нет (замер CI 46500248182: `unrecognized option '--no-wal'`),
    # а в комментарии он выглядит как намерение: проверятся только исполняемые строки.
    assert (
        "--no-wal" not in _code_only(BASE_BACKUP)
    ), "`--no-wal` — несуществующая опция `pg_basebackup`: отказ от WAL называется `--wal-method=none`"
    # `-d`/`--dbname` у `pg_basebackup` — строка соединения (conninfo), а не имя базы: «просто имя»
    # отвергает libpq до соединения (замер CI 46504237638: `missing "=" after "tbot" in connection
    # info string`), а само имя базы инструментом игнорируется (`docs/16`).
    assert (
        '--dbname "dbname=' in script
    ), "`--dbname` обязан быть conninfo (`dbname=…`), а не «именем базы»: libpq требует `=`"
    assert "--symmetric --cipher-algo AES256" in script
    block = re.search(r"pg_basebackup(?:.*\\n)*.*?gpg[^\n]*", script, re.S)
    assert block is not None, "между `pg_basebackup` и `gpg` нет конвейера: копия пишется в файл"
    assert "|" in block.group(0), "конвейер между снятием копии и шифрованием потерян"
    body = _code_only(BASE_BACKUP)
    assert not re.search(
        r"--pgdata=(?!-)[\"']?[^\s|]+", body
    ), "`pg_basebackup` пишет tar на раздел: открытый слепок каталога данных (`ADR-029` п. 3)"


def test_копия_основы_не_снимается_без_архива_WAL_и_без_свежей_архивации() -> None:
    """`archive_mode = off` — отказ копии-основы, а не предупреждение дампа.

    Логический дамп самодостаточен и без архива; физическая копия без сегментов WAL не поднимается
    вообще, поэтому та же настройка для неё обязана означать разное (`ADR-029` пп. 21, 24).
    """
    script = _text(BASE_BACKUP)
    assert "archive_mode" in script
    assert "always" in script
    assert "archive_command" in script
    assert (
        "last_failed_wal" in script
    ), "текущий сбой архивации обязан отказывать, а не предупреждать"
    assert "archive_timeout" in script
    assert "pg_settings" in script, (
        "единичный `show archive_timeout` отвечает значение в единицах настройки (`10min`) — "
        "числовая проверка на такой строке не сравнивает ничего (CI 46471675469)"
    )


def test_копия_не_считается_готовой_пока_её_последний_сегмент_не_ушёл_в_архив() -> None:
    """Без закрытого сегмента копия не воспроизводится до своего конца: нужен `pg_switch_wal()` и ожидание archiver'а."""
    script = _text(BASE_BACKUP)
    assert "pg_switch_wal()" in script
    assert "last_archived_wal" in script
    assert "WAL_NOT_ARCHIVED" in script
    # Переключение обязано повторяться внутри ожидания: единственное переключение до цикла не
    # закрывает сегмент, если архивация простаивает, а отказ ждать нельзя (`ADR-029` п. 25).
    loop = script[script.index('for _ in $(seq 1 "$TBOT_BASE_ARCHIVE_WAIT")') :]
    assert "pg_switch_wal()" in loop.split("done", 1)[0], (
        "внутри ожидания сегмента границы нет повторного `pg_switch_wal()`: незакрытый сегмент "
        "архивация не видит вовсе, а при простое кластера он закрылся бы только по `archive_timeout` "
        "(в стенде 600 с)"
    )
    assert "${last_archived:0:24}" in script, (
        "архивация сверяется по полному имени: `last_archived_wal` легитимно держит метку копии "
        "`<сегмент>.<смещение>.backup`, и без отсечения по 24 символа сверка врёт"
    )
    assert "pg_ls_archive_statusdir()" in script, (
        "отказ копии не разбирается по сигнальным файлам архивации (`.ready`/`.done`): "
        "«сегмент не закрыт» неотличимо от «archiver в паузе повторного прогона»"
    )
    assert (
        "wal_switches" in script
    ), "в отказе нет счётчика переключений WAL: не видно, пытался ли скрипт закрыть сегмент"


def test_сегмент_финиша_копии_не_подменяется_открытым_сегментом_вставки() -> None:
    """Верхняя граница — сегмент финиша копии (имя метки), а не «открытый сейчас» сегмент вставки.

    Замер CI 46524979075: копия отказала `WAL_NOT_ARCHIVED` на `000000010000000000000007`, хотя её
    сегмент финиша `…0006` и метка `…0006.00000028.backup` ушли в архив за секунды
    (`archived_count = 6`, `failed_count = 0`). LSN вставки стоял в самом начале следующего файла:
    файл пустой, архивация его не видит, а `pg_switch_wal()` на пустом текущем файле ничего не делает
    (docs/16: «if there has been no write-ahead log activity since the last WAL switch,
    pg_switch_wal does nothing»). Ждали архивации сегмента, в котором архивировать нечего.
    """
    script = _text(BASE_BACKUP)
    assert "pg_walfile_name(pg_current_wal_insert_lsn())" not in script, (
        "сегмент текущей вставки снова требует верхней границы: он может быть пустым и тогда не "
        "архивируется никогда"
    )
    assert "pg_ls_archive_statusdir()" in script, "сегмент финиша копии не берётся из сигнала метки"
    assert r"\.backup\.gpg$" in script or ".backup\\.gpg$" in script, (
        "сегмент финиша не извлекается из имени метки на носителе: это запасной путь, когда сигнал "
        "архивации уже удалён"
    )
    assert "WAL_BOUNDARIES_UNKNOWN" in script, (
        "граница конца не вычислилась — и копия всё равно принята: манифест с неверной границ "
        "отравляет ретенцию WAL и воспроизведение"
    )
    assert (
        "end point" in script
    ), "точки финиша из журнала `pg_basebackup -v` не разбираются: это и сверка, и запасной путь"
    assert "start point" in script, "точка старта копии из журнала не разбирается"
    assert "bb_start_lsn" in script, "точка старта копии из журнала не используется даже как сверка"
    assert "pg_walfile_name" in script, "LSN точки копии не переводится в имя сегмента"


def test_границы_WAL_копии_снимаются_до_копии_и_уходят_в_манифест_через_программу() -> None:
    script = _text(BASE_BACKUP)
    assert "pg_current_wal_lsn()" in script, "начало копии берётся до снятие: точка REDO не раньше"
    assert "system_identifier" in script
    assert "--tool base-meta" in script
    assert "--start-wal-file" in script
    assert "--stop-wal-file" in script


def test_имена_и_суффиксы_копии_даёт_каталожная_программа_а_не_оболочка() -> None:
    script = _text(BASE_BACKUP)
    assert "--tool base-name" in script
    # Оболочка не собирает имя сама: рассинхрон имени записи с именем, которое удаляет ретенция, —
    # это «копия лежит, а политика её не видит».
    assert "_base.tar." not in _code_only(
        BASE_BACKUP
    ), "суффиксы копии-основы дописываются в оболочке: их должен давать `--tool base-name`"


def test_план_уборки_собирается_программой_и_в_порядке_сначала_копии_потом_архив() -> None:
    script = _text(BASE_BACKUP)
    base_call = script.index("--tool base-retention")
    # Сравниваются места ВЫЗОВОВ, а не упоминаний: путь к инструменту объявляется в шапке скрипта,
    # и искать по имени файла — значит получить «архив убирается раньше копий» из-за строки `WAL_TOOL=`.
    archive_call = script.index('"$WAL_TOOL" --archive-dir')
    boundary_call = script.index("--tool base-boundary")
    assert base_call < archive_call, (
        "архив WAL убирается раньше ретенции копий: граница считается по копии, которую уже сняли "
        "(`ADR-029` п. 28)"
    )
    # Порядок внутри одного прогона задаёт не порядок строк в файле, а момент вызова: граница
    # печатается до `show_plan`, то есть до того как удалён хоть один сегмент.
    show_plan_call = script.index('show_plan "--apply"')
    assert boundary_call < show_plan_call, (
        "граница не напечатана до уборки архива: в журнале прогона не видно, по какой копии она "
        "вычислена"
    )
    assert "--keep-bases" in script
    assert "--keep-segments" in script


def test_репетиция_без_копий_основ_не_становится_кодом_три() -> None:
    """Два разных «3» обязаны различаться: «копий на носителе ещё нет» и «копии есть, но граница не
    вычисляется».

    Первый случай — норма для `--dry-run` на свежем носителе: планировать уборку нечем, правок нет,
    и красная репетиция до первой копии обесценивает код для оператора (первый прогон CI этого среза
    упал именно на этом: `NO_BASE_COPY` ушёл в вердикт репетиции). Второй случай — манифест копии не
    читается, и он обязан оставаться кодом `3` в любом режиме.
    """
    script = _text(BASE_BACKUP)
    assert 'show_plan "" 1' in script, "репетиция не передаёт признак «это репетиция» в план уборки"
    assert 'show_plan "--apply"' in script, "настоящий прогон обязан планировать уборку без скидок"
    assert (
        "count_bases" in script
    ), "признак «копий-основ нет» берётся у каталожной программы, а не из догадки"
    assert (
        "--tool base-list" in script
    ), "основание для различения — `base-list`: пустой каталог и нет копий"
    assert '[ "$present" -eq 0 ]' in script
    assert (
        "BOUNDARY_UNKNOWN" in script
    ), "второй случай (`граница не вычисляется`) обязан называться словом"
    assert (
        script.count("PLAN_RC=3") == 2
    ), "скидка репетиции не имеет права снять код `3` целиком: он обязан остаться в обеих ветках"


def test_права_носителя_и_ключа_читаются_по_норме_площадки_без_их_исправления() -> None:
    for script_path in (BASE_BACKUP, PITR_REHEARSE):
        script = _text(script_path)
        assert "ADR-005" in script or "миров" in script
        assert "999" in script, "групповое чтение ключа разрешено только gid 999 (`ADR-029` п. 19)"
        assert not re.search(
            r"chmod[^\n]*BACKUP_KEY", _code_only(script_path)
        ), "инструмент правит права файла секрета: режим ставит только `deploy/vps/secrets-setup.sh`"


@pytest.mark.parametrize("path", [BASE_BACKUP, PITR_REHEARSE])
def test_коды_возврата_хозяина_замкнуты_и_единица_не_занята(path: Path) -> None:
    """Коды замкнуты `{0, 2, 3, 4}`: `1` занят `scripts/audit_verify.py`.

    У `wal-restore-command.sh` своя семантика (Postgres), он здесь исключён сознательно: там `1` —
    «сегмента ещё нет», и это часть протокола `restore_command`, а не код хозяйского инструмента.
    """
    body = _code_only(path)
    assert "exit 1" not in body, f"{path.name}: код 1 занят другим инструментом"
    header = _text(path)
    for code in ("2", "3", "4"):
        assert re.search(rf"\bкод {code}\b", header) or re.search(
            rf"\b{code}\b\s*[—-]", header
        ), f"{path.name}: код {code} не описан в шапке — прогон читается как «что-то упало»"


def test_ключ_шифрования_копии_не_монтируется_прикладным_службам() -> None:
    """`backup_key` нужен архиватору внутри контейнера базы и хозяйским скриптам; прикладным службам
    он не монтируется (`ADR-029` п. 10). В YAML лишнее монтирование выглядит как «удобно».
    """
    data: dict[str, Any] = yaml.safe_load(COMPOSE_OVERRIDE.read_text(encoding="utf-8"))
    services: dict[str, Any] = data["services"]

    def _names(service: dict[str, Any]) -> list[str]:
        return [
            item if isinstance(item, str) else str(item.get("source", ""))
            for item in service.get("secrets") or []
        ]

    assert "backup_key" in _names(
        services["postgres"]
    ), "копия-основа закрывается сегментами архива, а архиватор исполняется внутри базы"
    for name, spec in services.items():
        if name == "postgres":
            continue
        assert "backup_key" not in _names(spec), f"служба {name} получила ключ шифрования копий"


# ─── обратная половина архиватора: `restore_command` ─────────────────────────────────────


def test_имя_сегмента_разбирается_до_того_как_скрипт_дотронулся_до_файловой_системы() -> None:
    """`restore_command` вызывается строкой из конфигурации базы: первым делом — разбор имени.

    Имя попадает в путь назначения, и проверка «файла нет в архиве» раньше грамматики означала бы,
    что кривое имя (`../../etc/passwd`) уже участвовало в разборе пути.
    """
    script = _code_only(WAL_RESTORE)
    grammar = script.index("=~ ^([0-9A-Fa-f]{24}")
    first_fs_touch = min(script.index('! -d "$TARGET_DIR"'), script.index('ARCHIVE_SOURCE="'))
    assert grammar < first_fs_touch, "грамматика имени после обращения к файловой системе"
    assert (
        ".history" in script[grammar : grammar + 120]
    ), "файлы истории линии времени — часть грамматики архиватора: обратно они обязаны читаться"


def test_повтор_вызова_не_трогает_уже_лежащий_на_месте_сегмент() -> None:
    """`restore_command` вызывается повторно (откат к точке, повторная попытка) — идемпотентность.

    Перезапись уже принятого сегмента означала бы гонку с читающим его postmaster'ом.
    """
    script = _code_only(WAL_RESTORE)
    assert '-s "$WAL_TARGET"' in script or '[ -s "$WAL_TARGET" ]' in script
    assert "уже" in script


def test_сегмент_расшифровывается_в_временный_файл_и_переходит_на_место_после_sync() -> None:
    """Атомарность та же, что у архиватора: `.tmp.*` → `sync` → `mv` (`ADR-029` п. 15).

    Успешный возврат `restore_command` значит для postmaster «сегмент доступен»: halfway-файл с
    нулями посередине читается как настоящий WAL.
    """
    script = _code_only(WAL_RESTORE)
    tmp_at = script.index(".tmp.$WAL_NAME.")
    sync_at = script.index("\nsync\n")
    mv_at = script.index('mv "$TMP_TARGET" "$WAL_TARGET"')
    assert tmp_at < sync_at < mv_at, "порядок записи сегмента нарушен"
    assert (
        "chmod 600" in script
    ), "сегмент в pg_wal обязан иметь права сегмента, а не umask вызывающего"
    for flag in ("--batch", "--no-tty", "--lock-never", "--homedir", "--pinentry-mode loopback"):
        assert flag in script, f"неинтерактивный вызов gpg потерял {flag} (CI 46471675469)"
    assert "--passphrase-file" in script, "фраза не должна попадать в argv"


def test_коды_возврата_restore_command_разделяют_дыру_в_архиве_и_сбой_инструмента() -> None:
    """Код 1 — «достать нечем» (Postgres ставит восстановление на паузу), 2 — аргументы/путь.

    Если оба случая уйти в один код, Postgres будет вечно ждать сегмент там, где криво настроен
    `restore_command`, и наоборот: настоящая дыра в архиве станет «ошибкой настройки».
    """
    script = _code_only(WAL_RESTORE)
    assert re.search(r"reject\(\)\s*\{[^}]*exit 2", script, re.S)
    assert re.search(r"missing\(\)\s*\{[^}]*exit 1", script, re.S)
    header = _text(WAL_RESTORE)
    assert "restore_command" in header
    assert "пауза" in header


# ─── PITR: копия плюс архив должны давить в проверяемую точку ────────────────────────────


def test_копия_основы_раскладывается_во_временном_кластере_без_сети_и_без_записи_на_раздел() -> (
    None
):
    script = _code_only(PITR_REHEARSE)
    assert "recovery.signal" in script, "без файла-сигнала копия поднялась бы как первичный кластер"
    assert "restore_command=bash /etc/postgresql/wal-restore-command.sh" in script
    assert (
        "archive_mode=off" in script
    ), "репетиции нельзя писать в архив: иначе проба начнёт сама себе готовить сегменты"
    assert "--network none" in script
    assert "--read-only" in script
    assert "--tmpfs" in script
    assert "/var/lib/postgresql/data" in script
    assert (
        ":/var/backups/tbot/wal:ro" in script
    ), "репетиционный кластер не имеет права писать в архив"
    assert ":/run/secrets/backup_key:ro" in script


def test_расшифрованный_tar_не_ложится_на_раздел_а_идёт_трубой_в_контейнер() -> None:
    script = _code_only(PITR_REHEARSE)
    block = re.search(r"gpg[^\n]*(?:.*\\\n)*?.*tar -x", script, re.S)
    assert block is not None, "между расшифровкой и раскладкой тара нет конвейера"
    assert "|" in block.group(0)
    assert "exec -i" in script, "тар раскладывается внутри временного контейнера (tmpfs)"
    assert not re.search(
        r"--output\s+[^|\n]+\.tar", script
    ), "разложенный tar сохраняется на разделе в открытом виде (`ADR-029` п. 3)"


def test_прежде_чем_что_то_поднимать_репетиция_проверяет_копию_и_покрытие_архива() -> None:
    script = _code_only(PITR_REHEARSE)
    assert script.index("--tool base-verify") < script.index("docker") or "run -d" in script
    assert (
        "--tool base-facts" in script
    ), "границы читаются из манифеста программой, а не jq в оболочке"
    assert "ARCHIVE_GAP" in script, "дырка в архиве обязана отличаться от «копия не читается»"
    assert (
        "IDENTITY_MISMATCH" in script
    ), "без сверки идентичности кластера копия соседнего кластера выглядит как наша"


def test_цель_доигрывания_доказывает_ся_маркерами_а_не_фактом_что_кластер_поднялся() -> None:
    """`recovery_target_time` без маркеров ничего не значит: «поднялось» ≠ «остановилось там, где просили».

    Маркер, записанный после копии и до цели, обязан вернуться (доказывает, что replay архива был: в
    копии с `--wal-method=none` сегментов нет), маркер после цели — исчезнуть. Отказ — отдельный вердикт
    `RECOVERY_TARGET_MISMATCH` и код 3 (`ADR-029` п. 27).
    """
    script = _code_only(PITR_REHEARSE)
    assert "recovery_target_action=promote" in script
    # Цель ставится строго ДО первой записи, чей коммит не раньше цели: со штатным `inclusive = true`
    # остановка происходит ПОСЛЕ такой транзакции (docs/16), и маркер `B`, записанный через несколько
    # секунд после цели, вернулся бы в восстановленную базу — проба «его быть не должно» была бы
    # заведомо красной, а PITR «на минуту назад» означал бы возврат записи, сделанной после цели.
    assert "recovery_target_inclusive=false" in script
    assert (
        "recovery_target_inclusive=true" not in script
    ), "inclusive-цель возвращает первую транзакцию после цели: маркер-после-цели стал бы присутствующим"
    assert "RECOVERY_TARGET_MISMATCH" in script
    assert "--expect-present" in script
    assert "--expect-absent" in script
    assert "recovery_target_time" in script
    assert (
        "CONTROL_MISMATCH" in script
    ), "сверка контрольных значений восстановленной базы обязательна"


def test_временный_кластер_не_может_занять_имя_боевого_контейнера() -> None:
    script = _code_only(PITR_REHEARSE)
    assert "TBOT_PITR_CONTAINER" in script
    assert "tbot-pitr" in script
    assert re.search(
        r"(уже существует|не будет удалён|colli)", _text(PITR_REHEARSE)
    ), "коллизия имени временного контейнера обязана быть отказом, а не перезапуском чужого контейнера"


# ─── каталожные программы остаются одним источником ────────────────────────────────


def test_граница_архива_не_дублируется_в_инструменте_уборки_и_в_оболочке() -> None:
    wal = _text(WAL_TOOL)
    assert (
        "wal_boundary" in wal
    ), "правило границы живёт в `backup_catalog.py`, инструмент уборки его читает"
    assert "from backup_catalog import" in wal
    # Граница не выводится из возраста файлов: возраст — единственный аргумент, который здесь неверен.
    body = _code_only(WAL_TOOL)
    assert "getmtime" not in body
    assert (
        "st_mtime" not in body
    ), "ретенция WAL смотрит на время файла: нижняя граница задаётся копиями-основами (`ADR-029` п. 28)"
    assert (
        "CARRIER_SUFFIX" in body
    ), "грамматика носителя — имя Postgres плюс .gpg: без этого архив пуст"


def test_грамматики_дампа_и_копии_основы_не_перекрываются_в_программе() -> None:
    catalog = _text(CATALOG_TOOL)
    assert "KIND_BASE" in catalog
    assert "BASE_CLASSES" in catalog
    assert catalog.index("_BASE_NAME_RE") > 0
    for name in (
        "base-name",
        "base-meta",
        "base-verify",
        "base-facts",
        "base-list",
        "base-retention",
        "base-boundary",
    ):
        assert (
            f'"{name}"' in catalog
        ), f"у инструмента нет подкоманды {name} — оркестратору нечем её вычислить"


def test_носитель_один_и_тот_же_для_копий_и_для_архива() -> None:
    """`bases/` и `wal/` — один носитель: копия и её WAL уходят и возвращаются вместе (`ADR-002` п. 5)."""
    for path in (BASE_BACKUP, PITR_REHEARSE):
        script = _code_only(path)
        assert "$TBOT_BACKUP_DIR/bases" in script or "TBOT_BACKUP_DIR}/bases" in script, path.name
        assert (
            "$TBOT_BACKUP_DIR/wal" in script
            or "TBOT_WAL_ARCHIVE_DIR:=$TBOT_BACKUP_DIR/wal" in _text(path)
        ), path.name


def test_общий_конфиг_держится_выключенным_а_боевой_контур_и_команды_открыты() -> None:
    """Граница сдвинута срезом `R2c` — и проба переписывается вместе с ней, осознанно.

    Прежняя версия пробы требовала, чтобы в Makefile и dev-CLI не было `base-backup` и
    `pitr-rehearse`: скрипты среза `R2b` существовали, но исполнить их было негде — на площадке не
    было ни архивного каталога, ни ключа, ни архивации (`ADR-029` п. 21). Срез `R2c` заводит всё три
    (решение заказчика ask `88a962db-…`, команды — ask `84f96739-…`, выбор `all-four`), поэтому
    закрытые цели стали бы враньём: «инструмента нет» при готовом резервном контуре.

    При этом общий конфиг базы обязан остаться с `archive_mode = off` навсегда: его монтируют и
    dev-стенд, и площадка (`ADR-029` п. 20), и активация в нём включила бы архивацию на живой ВМ
    при любой перекатке HEAD. Активация проверяется в боевом дополнении — там, где рядом с ней
    появляются каталог архива, ключ и смонтированный архиватор.
    """
    conf = _text(POSTGRES_CONF)
    assert (
        "archive_mode = off" in conf
    ), "общий конфиг базы включил бы архивацию на живой ВМ без каталога, ключа и ретенции"
    прод = _text(COMPOSE_PROD)
    assert (
        "archive_mode=on" in прод
    ), "активация в боевом контуре потеряна: RPO ≤15 мин (TZ §4.13) держит архив WAL, а не дамп"
    assert "wal-archive-command.sh" in прод, "боевой контур не монтирует архиватор"
    make = _text(MAKEFILE)
    for target in ("backup:", "restore-verify:", "base-backup:", "pitr-rehearse:"):
        assert target in make, f"в Makefile нет цели `make {target[:-1]}`"
    обёртка = _text(ROOT / "make.ps1")
    for verb in ("backup", "restore-verify", "base-backup", "pitr-rehearse"):
        assert f"'{verb}'" in обёртка, f"в make.ps1 нет команды {verb}"
    dev = _text(DEV_CLI)
    for script in ("backup.sh", "restore-verify.sh", "base-backup.sh", "pitr-rehearse.sh"):
        assert script in dev, f"dev-CLI не привязан к скрипту {script}"
    assert '"base-backup"' in dev, "dev-CLI не объявил команду base-backup"
    assert '"pitr-rehearse"' in dev, "dev-CLI не объявил команду pitr-rehearse"


# ─── пробы в job'е `compose-smoke`: срез проверяется поведением, а не текстом скриптов ─────


def test_копия_основы_снимается_в_пробе_и_оставляет_на_носителе_только_триплет() -> None:
    """Прогон обязан видеть и отрицательные исходы: «скрипт отработал» ничего не доказывает.

    Заодно проверяется главное условие носителя: после снятие копии на ней нет ни открытого тара,
    ни части тар-архива, ни временного файла — иначе резервная копия базы читается как обычный архив.
    """
    step = _step("копия-основа: pg_basebackup")
    for token in (
        "--check",
        "--dry-run",
        "--checkpoint fast",
        "--skip-retention",
        "--tool base-verify",
        "--tool base-facts",
        "sha256sum -c",
        "--list-packets",
        "*.base.tar.gpg",
        "*.base.tar.sha256",
        "*.base.tar.meta",
    ):
        assert token in step, f"в пробе копии-основы нет {token!r}"
    # откат по открытому остатку конвейера: ни tar, ни .part, ни .tmp.* на носителе не остаётся
    for leftover in ("'*.tar'", "'*.part'", "'.tmp.*'", "'*.base.tar'"):
        assert leftover in step, f"проба копии-основы не ищет открытый остаток {leftover!r}"
    # Границы обязан читать и CI, иначе «копия есть» не отвечает на вопрос «какой WAL ей нужен».
    for token in ("start_wal_file", "stop_wal_file", "system_identifier"):
        assert token in step, f"проба копии-основы не сверяет поле манифеста {token!r}"
    assert "16#$stop_wal" in step, "порядок границ копии проверяется численно, по основанию 16"
    # Ключ пробы — тот же, что у стенда: иначе репетиция проверяла бы восстановление на ключе,
    # которого на площадке нет.
    assert "deploy/secrets/backup_key" in step


def test_проба_копии_основы_не_снимает_копию_с_выключенным_архивом_и_проверяет_предпосылки() -> (
    None
):
    step = _step("копия-основа: pg_basebackup")
    assert "--check" in step
    assert "--dry-run" in step
    assert "TBOT_WAL_ARCHIVE_DIR" in step


def test_проба_restore_command_разделяет_идемпотентность_кривое_имя_и_отсутствие_сегмента() -> None:
    """Именно здесь всплывает «тихая зелёность»: без разбора единиц и без разных кодов пробы зелёные,
    пока восстановление не начали по-настоящему.
    """
    step = _step("restore_command: повтор вызова")
    for token in (
        "bash /tmp/wal-restore-command.sh",
        "уже",
        "16777216",
        "probe 2",
        "probe 1",
        'probe 2 "имя с путевыми сегментами принято',
        'probe 1 "отсутствие сегмента не отличено от сбоя',
        'probe 0 "файл истории не дошёл до расшифровки',
        "открытый сегмент без .gpg принят как исходник восстановления",
    ):
        assert token in step, f"в пробе restore_command нет {token!r}"
    # Подставные файлы архива обязаны быть шифртекстами, заведёнными тем же ключом и тем же uid, что у
    # архиватора: открытый файл под именем `*.history.gpg` дал бы отказ «не расшифровалось», и «история
    # не читается» была бы неотличима от «ключ не тот».
    assert "--symmetric --cipher-algo AES256" in step
    assert "-u 999:999 postgres" in step
    # Имя метки копии (`<сегмент>.<tli>`) грамматикой принято — отказывает оно кодом 1 («достать
    # нечем»), а не 2: иначе проба ругалась бы на имя, которое архиватор принимает.
    assert 'probe 1 "имя метки копии принято грамматикой' in step
    # Внутри контейнера нет python3/curl/wget — пробы это bash и утилиты образа (`test_ci_workflows`).
    assert "python3" not in step, "проба внутри контейнера базы зовёт python3: в образе его нет"
    assert (
        "в архиве появились файлы не шифртекста" in step
    ), "проба не сверяет грамматику архива: сегменты обязаны лежать на носителе только зашифрованными"
    assert (
        "ls -1A /var/backups/tbot/wal" in step
    ), "список имён архива, а не счётчик: только список различает лишний файл и дописанный сегмент"
    # Исходником пробы обязан быть настоящий сегмент (`<24hex>.gpg`), а не `last_archived_wal`:
    # archiver легитимно останавливается на имени метки копии, и после снятия копии-основы в этой
    # колонке стоит метка (`….backup`) — расшифровка 339 Б не равна сегменту в 16 МиБ, и проба
    # красится на собственном успешно заархивированном объекте (замер CI 46531519283).
    assert (
        "select last_archived_wal" not in step
    ), "проба берёт исходник запросом к `pg_stat_archiver`: там легитимно стоит имя метки копии"
    assert (
        r"/^[0-9A-Fa-f]{24}\.gpg$/ {print}" in step
    ), "среди имён архива не выбирается открытый сегмент: проба обязана расшифровывать именно его"

    # Цели проб — внутри pg_wal: `restore_command` вызывается postmaster, и `%p` — путь назначения
    # внутри каталога данных (docs/19.5.5). Цель вне pg_wal проверяла бы сценарий, которого
    # восстановление не делает (замер 46534478728).
    assert (
        "mkdir -p /var/lib/postgresql/data/pg_wal/restore-probe" in step
    ), "каталог проб в pg_wal не заводится: цели restore_command уехали бы в /tmp"
    assert (
        "/var/lib/postgresql/data/pg_wal/restore-probe/seg-a.out" in step
    ), "расшифровка сегмента проверяется вне pg_wal — там, где postmaster её не делает"
    assert (
        "rm -rf /var/lib/postgresql/data/pg_wal/restore-probe" in step
    ), "каталог проб с расшифрованными сегментами остаётся в каталоге данных"


@pytest.mark.skipif(
    os.name != "posix", reason="разбор аргументов исполняет bash: на Windows пропуск"
)
def test_метка_цели_PITR_принимает_смещение_postgres_и_отвергает_мусор() -> None:
    """Postgres печатает смещение без минут: `+00`, а не `+00:00` — это ходовой формат цели PITR.

    Замер CI `46543185131`: цель берут из `psql -At -c 'select clock_timestamp()'` как
    `2026-12-01 00:14:04.524094+00`, а прежняя форма разбора требовала четыре цифры смещения:
    `pitr-rehearse.sh` отвечал код `2` («неверный аргумент»), и репетиция не начиналась. Проверка
    поводится поведением, а не текстом регулярки: разбор аргументов исполняется до предпосылок и до
    всякой работы с Docker, поэтому код отказа различим и на машине без контейнеров (носитель
    подставлен несуществующий, чтобы штатный отказ предпосылок был кодом `3`, а не `2`).
    """
    assert BASH is not None
    carrier = "/nonexistent-tbot-r2b-probe"
    env = {
        "TBOT_BACKUP_DIR": carrier,
        "TBOT_WAL_ARCHIVE_DIR": f"{carrier}/wal",
        "TBOT_BACKUP_KEY_FILE": f"{carrier}.key",
    }

    def run(target: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                BASH,
                str(PITR_REHEARSE),
                "--allow-non-root",
                "--allow-perms",
                "--target-time",
                target,
            ],
            cwd=ROOT,
            env={**dict(os.environ), **env},
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )

    accepted = run("2026-12-01 00:14:04.524094+00")
    assert accepted.returncode != 2, (
        "цель с смещением `+00`, как её печатает Postgres, отвергнута аргументом: "
        f"{(accepted.stdout + accepted.stderr)[:400]}"
    )
    rejected = run("вчера-в-шесть")
    assert rejected.returncode == 2, "метка цели, которая меткой времени не является, принята"
    assert "не разбирается как метка времени" in rejected.stdout + rejected.stderr


def test_проба_копии_сверяет_требования_источника_в_манифеста_с_живой_базой() -> None:
    """Снятые значения требований источника обязаны совпадать с источником, а не «быть в манифесте».

    Шаг снятие копии сравнивает каждый параметр закрытого перечня с `show <параметр>` живой базы:
    манифест с чужими значениями дал бы репетицию PITR, которая восстанавливает копию в кластере
    другой вместимости, и отказ Postgres (`ADR-029` п. 32) был бы неотличим от дефекта репетиции.
    """
    step = _step("pg_basebackup")  # шаг снятие копии-основы
    assert "--tool base-facts" in step
    for guc in (
        "max_connections",
        "superuser_reserved_connections",
        "max_worker_processes",
        "max_wal_senders",
        "max_prepared_transactions",
        "max_locks_per_transaction",
    ):
        assert guc in step, f"шаг копии не сверяет требование источника {guc}"
    assert "show $guc" in step, "требования источника в манифеста не сверяются со значениями базы"
    assert (
        "не несёт требование источника" in step
    ), "отсутствие требования источника в манифеста не оформлено отказом шага"


def test_копия_несёт_требования_источника_а_PITR_поднимает_кластер_не_меньше_него() -> None:
    """Postgres сверяет размеры кластера при восстановлении: «не меньше источника» — условие.

    Замер CI `46561445953`: временный кластер запускался с `max_connections = 40`, у источника было
    60, и реплей оборвался `FATAL: recovery aborted because of insufficient parameter settings`
    (`DETAIL: … is a lower setting than on the primary server`), не дойдя до цели. Единственный
    источник таких значений офлайн — манифест копии: `config_file` базы примонтирован вне каталога
    данных и в копию не попадает, а на площадке он повышается отдельным файлом override, которого
    в репозитории нет. Поэтому значения снимаются в момент снятие копии и едут в манифесте.
    """
    copy_script = _code_only(BASE_BACKUP)
    for guc in (
        "max_connections",
        "superuser_reserved_connections",
        "max_worker_processes",
        "max_wal_senders",
        "max_prepared_transactions",
        "max_locks_per_transaction",
    ):
        assert guc in copy_script, f"копия-основа не снимает требование источника {guc}"
    assert "pg_settings" in copy_script, "требования источника читаются не из pg_settings источника"
    assert "--recovery-tsv" in copy_script, "требования источника не уходят в манифест копии-основы"

    rehearse = _code_only(PITR_REHEARSE)
    assert "max_connections=40" not in rehearse, (
        "размеры временного кластера заданы прогоном: Postgres требует «не меньше источника», а не "
        "«как удобно прогону»"
    )
    assert '"${RECOVERY_ARGS[@]}"' in rehearse, (
        "требования источника из манифеста не применяются к временному кластеру: PITR умеет "
        "восстанавливаться только в кластер своего размера"
    )
    assert (
        "нет recovery-параметра" in rehearse
    ), "манифест без требований источника не оформляется отказом: прогон дошёл бы до FATAL Postgres"


def test_шаг_ретенции_сверяет_токены_которые_инструмент_действительно_печатает() -> None:
    """Машинные имена, которые ищет шаг, обязаны существовать в коде печатающего их инструмента.

    Замер CI `46569272852`: шаг ретенции искал в выводе `NO_BASE_COPY`, а `wal_catalog.py` печатал
    только пересказ того же вердикта. Отказ пробы выглядел как «политики границы нет», хотя
    политика отработала правильно (код 3, файлов не тронуто). Разница между «политики нет» и
    «политика есть, а строка вердикта другой формы» для пробы неразличима, поэтому форма строки
    вердикта закрепляется здесь: каждое имя, которое сверяет шаг, обязано встречаться в исходном
    коде инструментов среза.
    """
    step = _step("ретенция WAL")
    tools = "".join(
        path.read_text(encoding="utf-8")
        for path in (WAL_TOOL, CATALOG_TOOL, BASE_BACKUP, PITR_REHEARSE)
    )
    wanted = set(re.findall(r"'([A-Z][A-Z0-9_]{6,})'", step))
    assert wanted, "в шаге ретенции не осталось сверяемых машинных имён — проба выродилась"
    for token in sorted(wanted):
        assert token in tools, (
            f"шаг ищет вердикт {token}, которого ни один инструмент среза не печатает: "
            "сверка строки вердикта и кода разъехалась"
        )


def test_подменённая_идентичность_отсекается_до_подъёма_кластера_а_состав_пробы_разобран() -> None:
    """Сверка идентичности не имеет права стоить поднятия кластера и проверки разбора состава.

    Замер CI `46568254498`: проба с подменённым `system_identifier` в манифеста дошла до подъёма
    временного кластера и умерла на `couldn't find env file: /opt/tbot/deploy/tbot.prod.env` —
    в шаге не был разобран состав стенда (у инструмента по умолчанию боевой состав площадки).
    Отказ выглядел как дефект прогона, а вердикт `IDENTITY_MISMATCH` так и не прозвучал: проба
    проверяла не то.
    """
    rehearse = _code_only(PITR_REHEARSE)
    assert rehearse.count("IDENTITY_MISMATCH") >= 2, (
        "сверка идентичности обязана быть двусторонней: манифест против источника (до подъёма) "
        "и манифест против восстановленного кластера (после)"
    )
    early = rehearse.index("IDENTITY_MISMATCH")
    assert "pg_control_system()" in rehearse[:early], (
        "ранняя сверка идентичности не читает `system_identifier` живого источника: "
        "подменённый манифест отсекается только после полного восстановления"
    )
    assert early < rehearse.index('"$TBOT_BACKUP_DOCKER" run -d'), (
        "сверка идентичности идёт после запуска временного контейнера: проверка состояния "
        "«копия чужого кластера» стоит поднятия кластера"
    )

    step = _step("подмена идентичности")
    assert "export TBOT_BACKUP_COMPOSE=" in step, (
        "шаг пробы подмены не разбирает состав стенда: инструмент возьмёт боевой состав площадки, "
        "и отказ будет про env-файл, а не про подменённую копию"
    )
    assert "deploy/compose.override.yaml" in step, "состав пробы разбирается не стендовым файлом"


def test_параметры_временного_кластера_знает_postgres_а_ожидание_отказывается_рано() -> None:
    """Имя GUC — то, которое знает Postgres: `hba_file`, а не `pg_hba_file`.

    Замер CI `46547474183`: `-c pg_hba_file=…` даёт `FATAL: unrecognized configuration parameter
    "pg_hba_file"` за секунду, а прогон ждал `pg_isready` все 180 с и выглядел как «восстановление не
    завершилось», хотя кластер не запускался вовсе. Поэтому проверяются и имя параметра, и ранний
    отказ по `FATAL` в журнале временного кластера.

    Замер CI `46551523348` — прогон того же шага после правки имени: относительное значение
    `hba_file` Postgres разрешает не относительно каталога данных, и выходило
    `could not open file "/rehearsal_pg_hba.conf"` и
    `FATAL: could not load /rehearsal_pg_hba.conf`. Файл правил входа задаётся абсолютным путём
    внутри каталога данных, и пробой это зафиксировано.

    Третья замеренная ловушка того же шага (CI `46557514818`): признак раннего отказа сам
    оказался ложным. `grep -q FATAL` по журналу временного кластера ловит `FATAL: the database
    system is starting up` — его postmaster пишет на отказ каждой нашей `pg_isready`, пока идёт
    доигрывание. Восстановление шло (`restore_command` уже вызывался за сегментами), а прогон
    умер с вердиктом о завершении постмастера. Поэтому ранний отказ ставится на строку
    `database system is shut down` и на FATAL за пределами отказов готовности.
    """
    script = _code_only(PITR_REHEARSE)
    assert (
        "pg_hba_file=" not in script
    ), "временному кластеру задаётся `pg_hba_file`: такого параметра Postgres не знает"
    assert "hba_file=$TBOT_PITR_PGDATA/rehearsal_pg_hba.conf" in script, (
        "собственный pg_hba временному кластеру не задан абсолютным путём: относительное "
        "значение Postgres ищет не в каталоге данных — CI 46551523348 показал FATAL: could "
        "not load /rehearsal_pg_hba.conf"
    )
    assert "grep -q FATAL /tmp/rehearsal.log" not in script, (
        "ранний отказ по голому FATAL ловит и отказ собственной пробы готовности: во время "
        "доигрывания архива postmaster пишет FATAL the database system is starting up на "
        "каждую pg_isready — живой прогон оборван (CI 46557514818)"
    )
    for token in (
        'sh -c "$CRASH_PROBE" sh /tmp/rehearsal.log',
        'grep -q "database system is shut down"',
        'grep -v -e "database system is starting up" -e "not yet accepting connections"',
        "grep -q FATAL",
    ):
        assert token in script, f"признак завершения постмастера потерян: {token}"
    assert (
        "не готово: постмастер временного кластера завершился" in script
    ), "сбой запуска не отличается от «восстановление не завершилось»: вердикт врёт о причине"


def test_любой_вызов_gpg_в_пробе_имеет_явный_homedir() -> None:
    """В контейнере базы корень примонтирован `read_only`: `gpg` без `--homedir` гибнет на ~/.gnupg.

    Замер CI `46538990166`: проба, заводящая шифртекст файла истории, звала `gpg --batch …` без
    `--homedir`, и шаг красился сообщением `gpg: Fatal: can't create directory
    '/var/lib/postgresql/.gnupg': Read-only file system` — падение на подготовке исходника, а не на
    проверке. Архиватор и `restore_command` заводят homedir в tmpfs сами; проба обязана делать то же.
    """
    checked = 0
    for step in _steps():
        text = str(step.get("run", ""))
        for match in re.finditer(r"gpg --batch", text):
            window = text[match.start() : match.start() + 420]
            assert "--homedir" in window, (
                "в пробе есть `gpg` без `--homedir`: в контейнере базы корень read_only, и gpg "
                "попытается завести ~/.gnupg (шаг умрёт до проверки)"
            )
            checked += 1
    assert (
        checked >= 6
    ), "проверка не нашла ожидаемого числа вызовов `gpg` в пробах: тест деградирует молча"


def test_репетиция_PITR_доказывает_точку_остановки_двумя_маркерами() -> None:
    """Без пары «маркер до цели обязан вернуться / маркер после цели обязан исчезнуть» прогон
    подтверждает лишь то, что кластер поднялся.

    Отдельно проверяется, что архив живой на момент репетиции (`last_failed_time`), иначе PITR
    доигрывает архив, который стенд уже не успевает закрыть, и это выглядит как успех.
    """
    step = _step("PITR: копия-основа доигрывается архивом")
    for token in (
        "pitr-rehearse.sh --check",
        "--target-time",
        "--expect-present A",
        "--expect-absent B",
        "--expect-present B",
        "clock_timestamp()",
        "pg_switch_wal()",
        "if ! pitr_out=$(",
        "RECOVERY_TARGET_MISMATCH",
        "ARCHIVE_GAP",
        "last_failed_time",
        "docker ps -a --filter name=tbot-pitr",
    ):
        assert token in step, f"в пробе PITR нет {token!r}"
    # Маркер и цель разделяются паузой: иначе «маркер раньше цели» зависит от того, как база
    # проставила метку времени транзакции, и прогон становится плавающим (CI 46475360760).
    assert "sleep 3" in step, "между маркером и целью обязана быть пауза, различимая replay'ем"
    # Вывод инструмента обязан печататься и при отказе: присваивание `pitr_out=$(…)` под `set -e`
    # красит шаг молча, и причина не попадает в журнал (замер 46543185131).
    assert (
        "printf '%s\\n' \"$pitr_out\"" in step
    ), "при репетиции PITR не видно вывода инструмента: отказ оформляется пустым шагом"


def test_подмена_манифеста_копии_разбирается_как_отказ_а_не_как_иная_база() -> None:
    """Отрицательные пробы обязательны: `COPY_UNUSABLE` и `IDENTITY_MISMATCH` — разные вердикты.

    Без них подправленный манифест (или копия соседнего кластера) проходит как обычная копия, и
    «восстановление» проверяется на данных, которых в бою нет.
    """
    step = _step("подмена идентичности кластера")
    for token in (
        "COPY_UNUSABLE",
        "IDENTITY_MISMATCH",
        "не-сегмент",
        'TBOT_BACKUP_DIR="$fake"',
        "system_identifier",
        "не-сегмент",
    ):
        assert token in step, f"в пробе подлога манифеста нет {token!r}"
    assert (
        "docker ps -a --filter name=tbot-pitr" in step
    ), "после отказа временный контейнер обязан быть удалён: иначе следующий прогон поднимет чужой"
    # Имя копии — из glob'а по шифртексту: `ls -1 | awk 'END {print}'` даёт последний по алфавиту
    # `.sha256`, и проба правил бы чек-сумму вместо копии. Тройка копируется по основанию имени
    # (`${BASE_NAME%.gpg}`), иначе в подставный каталог приехал бы один файл из трёх.
    assert 'BASE_NAME=$(basename "$CARRIER"/bases/*.base.tar.gpg)' in step
    assert '"$CARRIER/bases/${BASE_NAME%.gpg}"*' in step


def test_ретенция_WAL_разбирается_пробой_на_границе_и_на_метках_копии() -> None:
    """Нижняя граница — из манифеста копии; `.backup`/`.history`/`.historybackup` не удаляются.

    Отсутствие копий-основ — отказ, а не «ничего не удалили, зелёный». Открытый сегмент на носителе
    останавливает уборку целиком.
    """
    step = _step("ретенция WAL: граница задаётся копией-основой")
    for token in (
        "--tool base-boundary",
        "NO_BASE_COPY",
        "--keep-segments 0",
        "PLAIN_SEGMENT_ON_CARRIER",
        "00000002.history.gpg",
        ".backup.gpg",
    ):
        assert token in step, f"в пробе ретенции WAL нет {token!r}"
    # Ожидание тишины архиватора перед сверкой списка имён: `.tmp.*` пишущего очередь сегмента —
    # нормальное состояние, и снимок каталога в этот момент невоспроизводим (CI 46475360760).
    assert (
        "wait_quiet" in step
    ), "сверка архива без ожидания тишины archiver'а даёт плавающий прогон"
    assert "ls -1A" in step, "список имён, а не счётчик"
    # Имя копии — снова из glob'а по шифртексту (тот же дефект, что в пробе подлога): «последняя
    # строка каталога» — это `.sha256`, а не копия.
    assert 'BASE_NAME=$(basename "$TBOT_BACKUP_DIR"/bases/*.base.tar.gpg)' in step


def test_копия_в_пробе_ограничена_по_времени_и_её_фазы_видны_в_журнале() -> None:
    """Зависший `pg_basebackup` не имеет права выглядеть как работающая копия.

    Замер CI 46507841130: шаг копии стоял 22 минуты и не оставил в журнале ни одной строки — без
    `--verbose` фазы («initiating base backup, waiting for checkpoint to complete») не печатаются, а
    job CI стоит до своего предела, и прогон не различает «идёт» и «встал». Поэтому проба ограничена
    `timeout`, отдельно проверяется сам инструмент (копия без оболочки и без шифрования), а при
    отказе печатается состояние архиватора, прогресса копии и размер `pg_wal`.
    """
    step = _step("копия-основа: pg_basebackup уходит")
    for token in (
        "timeout --preserve-status",
        "--label=tbot-smoke",
        "pg_stat_progress_basebackup",
        "pg_stat_archiver",
        "export TBOT_BASE_ARCHIVE_WAIT=180",
    ):
        assert token in step, f"в пробе копии нет {token!r}"
    assert (
        "--verbose" in _code_only(BASE_BACKUP)
    ), "без `-v` копия, застрявшая на чекпойнте, неотличима от идущей: сообщения о фазах уходят в stderr"


def test_проба_копии_видит_метку_копии_в_архиве_и_её_возврат() -> None:
    """Метка копии — часть архива, и прогон обязан показывать её след в обе стороны.

    Чекпойнт, который принудительно делает `pg_basebackup`, заводит `<сегмент>.<смещение>.backup`, и
    при `archive_mode = on` база не выпускает копию, пока метка не заархивирована (замер CI
    46514686095: фаза `waiting for wal archiving to finish`, `failed_count = 16`). Проверять только
    сегменты границы (`start_wal_file`, `stop_wal_file`) недостаточно: копия с принятой границей и
    непревзойдённым archiver'ом выглядит снятой, а доигрывается до своего конца не она.

    Поэтому шаг копии ждёт появления `*.backup.gpg` и требует, чтобы archiver не кончал неудачей
    (`last_failed_wal is null` — колонка не очищается успехом, то есть пропущенная метка отравляет и
    все прогоны дальше по job'y), а проба `restore_command` читает метку обратно: именно её база
    запрашивает при восстановлении из копии.
    """
    copy_step = _step("копия-основа: pg_basebackup уходит")
    # Мерка — «неудача новее последней удачи», а не `last_failed_wal is null`: колонка успехом не
    # очищается, а стенд оставляет неудачи на первом сегменте (права каталога архива наводят после
    # подъёма базы), то есть «is null» ругалась бы на историю, созданную самим прогоном, и красила бы
    # каждый следующий прогон.
    assert (
        "last_failed_wal is null" not in copy_step
    ), "липкая колонка `pg_stat_archiver` не может быть критерием «ломается сейчас»"
    for token in (
        '"$TBOT_WAL_ARCHIVE_DIR/*.backup.gpg"',
        "label_seen",
        "last_failed_time > last_archived_time",
        "export TBOT_BASE_ARCHIVE_WAIT=180",
        "pg_wal/archive_status",
    ):
        assert token in copy_step, f"в пробе копии нет {token!r}"
    restore_step = _step("restore_command: повтор вызова")
    for token in (
        r"/\.backup\.gpg$/ {print; exit}",
        "label_name",
        "метка копии читается из архива так же, как сегмент",
    ):
        assert token in restore_step, f"в пробе возврата нет {token!r}"


def test_проба_restore_command_не_копируется_в_контейнер_через_docker_cp() -> None:
    """Корень контейнера базы примонтирован `read_only`, и `docker cp` в него отказывает.

    Замер CI 46521276506: первым же шагом пробы `$COMPOSE cp … postgres:/tmp/wal-restore-command.sh`
    отвечает `Error response from daemon: container rootfs is marked read-only` — шаг падал, не дойдя
    ни до одной проверки. При этом `/tmp` в службе — tmpfs и доступен на запись, поэтому скрипт
    передаётся по stdin. Хэсы хостового и контейнерного файла сверяются обязательно: передача по stdin
    без сверки могла бы обрезать файл на границе канала или оставить в `/tmp` прошлую версию, и проба
    проверяла бы не тот сценарий, который лежит в репозитории.
    """
    step = _step("restore_command: повтор вызова")
    assert (
        "$COMPOSE cp " not in step
    ), "в контейнер базы с read-only корнем нельзя копировать файлами: скрипт передаётся по stdin"
    for token in (
        "cat > /tmp/wal-restore-command.sh",
        "< deploy/postgres/wal-restore-command.sh",
        "host_sha",
        "in_sha",
    ):
        assert token in step, f"в пробе нет {token!r}"
