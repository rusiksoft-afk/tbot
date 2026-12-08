"""Контракт носителя резервных копий: скрипт, реестр контрольных запросов, CI-репетиция (`T-702` R1).

Почему это контракт, а не детали скрипта. Половина дефектов этого среза не видна ни `mypy`, ни
юнит-тестам:

* `pg_dump` есть только в образе базы (замер 2026-11-30: на хосте `pg_dump` отсутствует, в образе
  `postgres:16.4` — `/usr/bin/pg_dump`), а `age` нет ни там, ни там: скрипт обязан звать `gpg` и
  обязан звать утилиты базы внутри контейнера, иначе прогон падает на площадке, а не на стенде;
* открытый дамп на диске — нарушение `ADR-029` п. 3, и выглядит оно как успех;
* реестр контрольных запросов живёт рядом со схемой: таблица появилась, а контрольного значения нет —
  `restore-verify` молча «не заметил» потерянную таблицу;
* шаги CI, которые «репетируют бэкап», но не проверяют отказ, неотличимы от шага `echo ok`.

Здесь проверяются текст скрипта (что он делает), coupling с compose-составом и со схемой,
регистрация команды в dev-CLI и наличие обеих проб в job'е `compose-smoke`.
"""

from __future__ import annotations

import importlib
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Final

import pytest
import yaml

from packages.storage.base import Base
from tests.paths import (
    COMPOSE_BASE,
    COMPOSE_OVERRIDE,
    COMPOSE_PROD,
    ROOT,
    load_compose_yaml,
    load_script,
    run_text,
)

BACKUP_DIR = ROOT / "deploy" / "backup"
SCRIPT = BACKUP_DIR / "backup.sh"
REGISTRY = BACKUP_DIR / "control_queries.toml"
TOOL = ROOT / "scripts" / "backup_catalog.py"
CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
DEV_CLI = ROOT / "scripts" / "dev.py"
# Строка вызова «только предпосылки» — ровно одна, вне `if`: это базовая проба в отрицательном
# шаге, по ней отделяется «проверка прав сработала» от «сломано окружение шага».
_CHECK_CALL = "bash deploy/backup/backup.sh --check --allow-non-root"

#: Колонки, где лежит материал проверочных значений и шифртексты (§8.4, `ADR-029` п. 15,
#: `ADR-043` п. 8, `ADR-051` п. 7). Содержимое этих колонок не имеет смысла в манифесте копии и
#: делает манифест второй поверхностью утечки: он на том же носителе, что и копия, и под тем же
#: ключом. `token_cipher` и `mask` внесены срезом `T-108` R1 — маска это шесть знаков значения.
SECRET_MATERIAL_COLUMNS: Final[tuple[str, ...]] = (
    "password_hash",
    "token_hash",
    "code_hash",
    "secret_enc",
    "dedup_key",
    "token_cipher",
    "mask",
)

module = load_script("backup_catalog")

BASH = shutil.which("bash")
GIT = shutil.which("git")

#: Инструменты, которые есть в образе базы (`postgres:16.4`, замеры на стенде и на площадке).
CONTAINER_TOOLS: frozenset[str] = frozenset({"pg_isready", "pg_dump", "psql", "pg_restore"})


def _script_text() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _script_code() -> str:
    """Скрипт без строк-комментариев: шапка описывает конвейер словами, и искать в ней `>` —
    значит искать смысл там, где его нет."""
    return "\n".join(
        line
        for line in _script_text().splitlines()
        if not line.lstrip().startswith("#") and line.strip()
    )


def _ci_smoke_steps() -> list[dict[str, Any]]:
    payload = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    steps = payload["jobs"]["compose-smoke"]["steps"]
    assert isinstance(steps, list), "в job`е compose-smoke шаги должны быть списком"
    return [step for step in steps if isinstance(step, dict)]


def _joined_lines(text: str) -> list[str]:
    """Строки скрипта со склеенными продолжениями (обратный слэш в конце строки).

    Вызов gpg занимает несколько строк; проверять его по одной строке — значит не увидеть флаг,
    стоящий на второй, и принять рабочий вызов за «вызов без ключа».
    """
    chunks: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        chunks.append((pending + line).strip())
        pending = ""
    if pending:
        chunks.append(pending.strip())
    return [chunk for chunk in chunks if chunk]


def _without_comments(text: str) -> str:
    """Текст шага без строк-комментариев: ловушки в комментариях описаны словами, и искать их
    описание вместо кода — значит находить то, чего в шаге нет."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _ci_run_texts() -> list[str]:
    return [str(step["run"]) for step in _ci_smoke_steps() if step.get("run")]


# ─── артефакты среза ──────────────────────────────────────────────────────────────────────────


def test_артефакты_носителя_существуют() -> None:
    for path in (SCRIPT, REGISTRY, TOOL):
        assert path.is_file(), f"нет файла {path}"
        assert path.read_text(encoding="utf-8").strip(), f"{path.name} пуст"


@pytest.mark.skipif(BASH is None, reason="bash недоступен (Windows без Git Bash)")
def test_скрипт_разбирается_оболочкой_без_запуска() -> None:
    """Синтаксис оболочки ни `ruff`, ни `mypy` не видят: ошибка всплывает только на прогоне.

    На площадке это команда хозяйского доступа, и падать она должна до дампа, а не посреди
    конвейера `pg_dump | gpg`.
    """
    assert BASH is not None
    completed = run_text([BASH, "-n", str(SCRIPT)], capture_output=True, check=False)
    assert completed.returncode == 0, completed.stderr


def test_скрипт_обязан_останавливаться_при_первой_ошибке_и_писать_в_своих_правах() -> None:
    """`set -Eeuo pipefail` и `umask 077` — не стилилизация.

    Без `pipefail` обрыв `pg_dump` внутри конвейера с `gpg` дал бы «успешный» пустой шифртекст, а
    без `umask 077` файлы копии создавались бы с правами раздела: `ADR-005` вырос именно из
    «выглядит зелёным, а права неверные».
    """
    text = _script_text()
    assert "set -Eeuo pipefail" in text
    assert "umask 077" in text
    assert "set +o pipefail" not in text, (
        "отключать pipefail внутри скрипта нельзя: обрыв pg_dump внутри конвейера с gpg дал бы "
        "«успешный» пустой шифртекст"
    )
    assert "| head " not in text, (
        "`head` закрывает канал раньше писателя: под pipefail это SIGPIPE и несуществующий "
        "отказ; замена — awk NR==1"
    )
    assert "trap cleanup EXIT" in text, "временный каталог обязан сниматься и по отказу"
    assert 'mktemp -d "$DUMPS_DIR/.tmp.' in text
    assert "flock -n" in text, "параллельные прогоны дампа должны отказывать, а не смешиваться"
    assert "--check" in text, "режим «только предпосылки» обязателен"
    assert "preflight" in text


def test_открытый_дамп_на_диск_не_пишется_а_шифрует_gpg_с_ключом_из_файла() -> None:
    """`ADR-029` п. 3 и `TZ` §8.4: дамп шифруется до записи, ключ не попадает ни в argv, ни в вывод.

    Проверка текстовая, потому что «мы же шифруем» из зелёного прогона не выводится: один символ `>`
    после `pg_dump` превращает носитель в открытый дамп на разделе базы.
    """
    text = _script_code()
    assert re.search(r"pg_dump[\s\S]{0,600}\|\s*gpg", text), "дамп обязан уходить в gpg конвейером"
    assert not re.search(r"pg_dump[^|]*>", text), "вывод pg_dump не перенаправляется в файл"
    assert "--file" not in text, "у pg_dump не должно быть --file: это открытый дамп на диске"
    assert "--format custom" in text, "формат дампа — custom (`pg_restore -l` на срезе R3)"
    assert "--symmetric --cipher-algo AES256" in text, "шифр обязан быть AES256 (TZ §8.4)"
    assert "--passphrase-file" in text
    assert "--passphrase " not in text, "значение ключа запрещено передавать в argv"
    assert 'cat "$TBOT_BACKUP_KEY_FILE"' not in text, "содержимое ключа нельзя поднимать в вывод"
    assert "secrets-setup.sh" in text, "источник файла ключа — ADR-004, а не руки оператора"


def test_наружу_о_файле_ключа_сообщаются_только_имя_режим_владелец_и_размер() -> None:
    """`ADR-005` и `ADR-004`: и агент, и журналы видят права и размер, но не значение.

    Ровно этот набор выводит `--check`. Если вместо `stat` появится `cat`, «диагностика» вынесет
    значение ключа в вывод площадки и в логи CI.
    """
    text = _script_text()
    assert re.search(r"stat -c '%a %U:%G %s' \"\$TBOT_BACKUP_KEY_FILE\"", text)
    assert "stat -c '%a' \"$DUMPS_DIR\"" in text, "режим каталога дампов тоже проверяется явно"


def test_утилиты_базы_вызываются_внутри_контейнера_а_не_на_хосте() -> None:
    """На хосте `pg_dump` нет (замер 2026-11-30), а в образе базы нет `python3` и нет записи на диск.

    Единственный набор, который работает на обоих берегах: утилиты базы — внутри контейнера,
    шифрование и инструмент каталога — на хосте (файловая система контейнера — только для чтения,
    `ADR-029` п. 1). Проверка вытаскивает все места, где скрипт заходит в контейнер, и сверяет
    список инструментов: `exec -T postgres gpg` или `exec -T postgres python3` падает здесь, до
    прогона на стенде.
    """
    text = _script_text()
    used = set(re.findall(r"exec -T postgres\s+([a-z0-9_]+)", text))
    assert used, "скрипт ни разу не заходит в контейнер базы"
    assert (
        used <= CONTAINER_TOOLS
    ), f"в образе базы нет этих инструментов: {sorted(used - CONTAINER_TOOLS)}"


def test_инструмент_каталога_вызывается_для_имён_запросов_манифеста_и_ретенции() -> None:
    """Единый источник имён и политики: склеить суффикс в скрипте — значит разойтись с политикой.

    Имя, которое выдаёт инструмент, и имя, которое удаляет ретенция, обязаны совпадать; иначе копия
    лежит на разделе, а политика её не видит.
    """
    text = _script_text()
    for tool_call in ("--tool name", "--tool queries", "--tool meta", "--tool retention"):
        assert tool_call in text, f"скрипт не вызывает «{tool_call}»"
    assert "--apply" in text, "ретенция применяется, а не только печатается"
    assert "sha256sum -c" in text, "чек-сумма проверяется совместимым инструментом"


def test_наблюдение_за_потолком_есть_в_прогоне_и_не_имеет_права_остановить_дамп() -> None:
    """Порог носителя присутствует в прогоне и остаётся замечанием, а не отказом.

    Две половины проверки соответствуют двум способам соврать. Первая: «порога нигде нет» —
    оператор смотрит на `df` свободного места раздела и делает вывод о потолке носителя,
    хотя носитель уже раздут (`ADR-002` п. 4, `ADR-084`). Вторая: «порог останавливает дамп» — при
    `ARCHIVE_CRITICAL` копия не снимается, и копий становится меньше, а потом ноль. `ADR-034`
    разделяет роли: потолок исполняет ретенция своим `CAP_EXCEEDED` (код 3 и алерт), наблюдение
    отвечает кодом только там, где его спрашивают отдельно, — `--tool observe`.
    """
    code = _script_code()
    assert "--tool observe" in code, "прогон не мерит потолок носителя (`ADR-034`)"
    call = next(line for line in code.splitlines() if "--tool observe" in line)
    assert "carrier_rc=$?" in call, (
        "код наблюдения обязан перехватываться присваиванием: под `set -Eeuo pipefail` ненулевой "
        "вердикт наблюдения оборвал бы предпосылки дампа на середине проверки"
    )
    start = code.index("--tool observe")
    end = code.index('note "готово')
    assert start < end, "наблюдение печатается в предпосылках, до вердикта о готовности"
    assert "fail_line" not in code[start:end], (
        "наблюдение не имеет права добавлять отказ в предпосылки дампа: переполненный носитель "
        "не лечится отсутствием копий"
    )
    assert "носитель: $carrier_verdict" in code, (
        "вердикт наблюдения обязан попадать в вывод прогона: строка `df` отвечает за раздел, "
        "а за потолок носителя отвечает именно она"
    )
    assert "код наблюдения $carrier_rc" in code, (
        "код наблюдения печатается: `ARCHIVE_PARTIAL` и `ARCHIVE_CRITICAL` различимы в журнале "
        "прогона, а не только по тексту"
    )


_THRESHOLD_MARKER = "порог роста носителя"


def test_job_compose_smoke_проходит_по_всем_четырём_ярусам_порога() -> None:
    """CI мерит порог на массах, которые сам же предсказывает, и проверяет коды, а не только токены.

    Без этого шага арифметика порога была бы доказана только юнит-тестами на своей загрузки-заглушке:
    «порог живёт в инструменте, а в прогоне его никто не спрашивает» — ровно тот defect, из-за
    которого `df` о свободном месте раздела читается как ответ про потолок носителя.
    Отрицательные половины обязательны (`ADR-029` п. 34, урок прогона `46622066288`): шаг, который
    не проверяет отказ, неотличим от `echo ok`.
    """
    steps = [step for step in _ci_smoke_steps() if _THRESHOLD_MARKER in str(step.get("name", ""))]
    assert len(steps) == 1, "шаг порога роста носителя в job`е compose-smoke обязан быть ровно один"
    script = _without_comments(str(steps[0]["run"]))
    for token in ("ARCHIVE_OK", "ARCHIVE_WARN", "ARCHIVE_CRITICAL", "ARCHIVE_PARTIAL"):
        assert token in script, f"в шаге нет пробы яруса {token}"
    assert "--cap-bytes" in script, "шаг обязан менять потолок, иначе ярусов не увидеть"
    assert (
        "CAP_BYTES_DEFAULT" in script
    ), "шаг обязан читать потолок по умолчанию из инструмента: литерал потолка в шаге разъедется с кодом (`ADR-084`)"
    for ceiling_literal in ("21474836480", "107374182400"):
        assert (
            ceiling_literal not in script
        ), f"в шаге появился литерал потолка {ceiling_literal}: число живёт в инструменте, а не в workflow"
    assert '"$rc" -eq 3' in script, (
        "критический и частичный ярусы проверяются кодом 3, а не только машинным токеном: "
        "иначе зелёный шаг не отвечает за замкнутый набор кодов (`ADR-029` п. 8)"
    )
    assert "no-such-dir" in script, "в шаге нет пробы несуществующего корня носителя"
    assert (
        '"$absent_rc" -eq 2' in script
    ), "несуществующий корень обязан давать `EXIT_USAGE`, а не пустой зелёный ответ"
    assert "snapshot_before" in script, "шаг обязан снять снимок носителя до проб"
    assert (
        "snapshot_after" in script
    ), "снимок после проб доказывает, что наблюдение ничего не удалило"
    assert "--no-observe" in script, "шаг обязан пробить уборку WAL и без наблюдения"
    assert "wal_with" in script, "код уборки WAL с наблюдением не сравнивается"
    assert "wal_without" in script, "код уборки WAL без наблюдения не сравнивается"


def test_job_compose_smoke_печатает_вердикт_носителя_в_предпосылках_дампа() -> None:
    """Preflight дампа обязан напечатать вердикт наблюдения — и не отменить дамп из-за него.

    Каталог шага содержит только `dumps`, поэтому ожидаемый вердикт — `ARCHIVE_PARTIAL` с кодом 3
    у самого наблюдения: неполное измерение не зеленеет, но предпосылки дампа от этого не падают
    (шаг зелёный ⇒ `backup.sh --check` вернул 0).
    """
    steps = [step for step in _ci_smoke_steps() if "бэкап: дамп" in str(step.get("name", ""))]
    assert len(steps) == 1, "шаг репетиции дампа обязан быть один"
    script = _without_comments(str(steps[0]["run"]))
    assert (
        "check_out=$(bash deploy/backup/backup.sh --check --allow-non-root)" in script
    ), "вывод предпосылок не разбирается: вердикт наблюдения мог перестать печататься незаметно"
    assert (
        "носитель: вердикт ARCHIVE_PARTIAL" in script
    ), "в предпосылках нет пробы вердикта наблюдения за носителем (`ADR-034`)"


def test_потолок_носителя_у_инструмента_и_у_ежедневной_задачи_один_и_тот_же() -> None:
    """Потолок носителя — одно число: 100 ГиБ (`ADR-002` п. 3 в редакции `ADR-084`;
    в ссылках кода и ранбуков это место называют «п. 4»). Называют его две программы,
    и разойтись им нельзя.

    Ретенция вырезает по своему потолку, ежедневная `integrity-check` предупреждает по своему.
    Если числа разъедутся, алерт придёт либо после `CAP_EXCEEDED` (то есть после того, как файлы
    уже удалили), либо раньше времени и обессмыслит себе доверие. Общего импорта здесь нет не из
    лени: приложение не импортирует `scripts/` (границы импортов держит
    `tests/contract/test_web_security_contract.py`), поэтому связка чисел проверяется текстом и
    значением в этом контракте.
    """
    from apps.jobs import integrity

    assert (
        integrity.WAL_CEILING_BYTES == module.CAP_BYTES_DEFAULT
    ), "потолок носителя разошёлся: ретенция считает по одному числу, ежедневная задача — по другому"
    assert (
        integrity.WAL_CEILING_BYTES == 100 * 1024**3
    ), "`ADR-002` п. 3 в редакции `ADR-084`: потолок — 100 ГиБ"


def test_имена_каталогов_носителя_приходят_из_одного_источника() -> None:
    """Три каталога носителя называются одинаково в хозяйских скриптах и в инструменте.

    Разъезд имени выглядит как `ARCHIVE_PARTIAL` на живой машине там, где каталог есть, или как
    «измерили половину носителя»: имена задаёт хозяйский порядок (`ADR-002` п. 1, каталоги заведены
    на площадке — `docs/HANDOFF.md §1.77`), а инструмент обязан мерить ровно то, что заведено.
    """
    backup_sh = _script_text()
    base_sh = (BACKUP_DIR / "base-backup.sh").read_text(encoding="utf-8")
    assert len(module.CARRIER_DIRS) == 3, "наблюдение мерит не три каталога носителя"
    assert (
        f'DUMPS_DIR="$TBOT_BACKUP_DIR/{module.CARRIER_DUMPS}"' in backup_sh
    ), "каталог дампов называется иначе, чем ждёт наблюдение"
    assert (
        f'BASES_DIR="$TBOT_BACKUP_DIR/{module.CARRIER_BASES}"' in base_sh
    ), "каталог копий-основ называется иначе, чем ждёт наблюдение"
    assert (
        f"TBOT_WAL_ARCHIVE_DIR:=$TBOT_BACKUP_DIR/{module.CARRIER_WAL}" in base_sh
    ), "архив WAL называется иначе, чем ждёт наблюдение"


def test_пороги_наблюдения_замкнуты_и_считаны_от_потолка_ретентции() -> None:
    """Ярусов четыре, доли заданы решением заказчика, потолок — тот же, что у ретенции.

    Порог, посчитанный от другого потолка, — это «ретенция вырезает по одному числу, наблюдение
    предупреждает по другому»: расхождение видно только по тому, что алерт пришёл после того, как
    файлы уже удалили. Числа долей — ask от 2026-12-01 (`ADR-034`), потолок — `ADR-002` п. 3
    в редакции `ADR-084` (100 ГиБ, ask от 2026-12-08): доли не менялись, изменилось только
    то, от чего их берут, и проверка обязана пересчитываться вместе с числом.
    """
    assert module.OBSERVE_WARN_FRACTION == 0.60
    assert module.OBSERVE_CRITICAL_FRACTION == 0.80
    assert module.OBSERVE_WARN_FRACTION < module.OBSERVE_CRITICAL_FRACTION < 1
    assert module.CAP_BYTES_DEFAULT == 100 * 1024**3, "потолок носителя — 100 ГиБ (`ADR-084`)"
    # Причина отказа ретенции называется числом из переданного потолка, а не литералом:
    # иначе пересъём числа оставил бы в журнале старую границу, а файлы резал бы по новой —
    # оператор видел бы в логе величину, которой никто не проверяет.
    tool_text = TOOL.read_text(encoding="utf-8")
    assert (
        "потолок {cap_bytes // 1024**3} ГиБ" in tool_text
    ), "причина отказа ретенции больше не берёт число из переданного потолка"
    assert (
        "потолок 20 ГиБ" not in tool_text
    ), "в тексте инструмента осталась прежняя граница: пересъём ведёт за собой текст"
    tokens = (
        module.ARCHIVE_OK,
        module.ARCHIVE_WARN,
        module.ARCHIVE_CRITICAL,
        module.ARCHIVE_PARTIAL,
    )
    assert len(set(tokens)) == 4, "ярусы наблюдения не замкнуты"
    text = TOOL.read_text(encoding="utf-8")
    for token in tokens:
        assert f'Final = "{token}"' in text, f"вердикт {token} определён в тесте, а не в модуле"
    # Ветка `observe` обязана возвращать ровно пару кодов: набор замкнут (`ADR-029` п. 8 —
    # {0, 2, 3, 4}, `1` занят `scripts/audit_verify.py`), и «свой, пятый» код наблюдения сломал бы
    # разбор прогона у оркестратора.
    start = text.index('if args.tool == "observe":')
    end = text.index("# --tool retention", start)
    branch = text[start:end]
    assert (
        "EXIT_ALERT if observation.alert else EXIT_OK" in branch
    ), "вердикты наблюдения обязаны раскладываться ровно в два кода — 0 и 3"
    assert "EXIT_UNEXPECTED" not in branch, "у наблюдения не появляется пятого кода возврата"
    assert "EXIT_USAGE" in branch, "отказ по аргументам наблюдения остаётся `EXIT_USAGE`"


# ─── реестр контрольных значений ↔ схема ──────────────────────────────────────────────────────


def test_реестр_накрывает_все_таблицы_схемы_и_оба_яруса() -> None:
    """Новая таблица без контрольного значения — это «дамп восстановился, таблицы нет».

    Реестр и ORM обязаны сходиться: сверка идёт по метаданным `Base`, а не по переписанному вручную
    списку, иначе список устареет ровно в тот момент, когда станет важным.
    """
    # Модели импортируются ради побочного эффекта: без них таблицы на Base не зарегистрированы,
    # а «список таблиц, переписанный в тесте» — это то, что устаревает молча.
    importlib.import_module("packages.storage.models")
    tables = sorted(Base.metadata.tables)
    assert len(tables) >= 10, "модели не зарегистрированы: импорт models не принёс таблиц"
    queries = module.load_registry(REGISTRY)
    sql = " ".join(query.sql for query in queries).lower()
    uncovered = [table for table in tables if table not in sql]
    assert not uncovered, f"в реестре нет контрольных значений для таблиц: {uncovered}"
    assert "audit_log" in tables, "журнал audit_log не в метаданных: по ним сверяется реестр"
    assert "web_audit_outbox" in tables, "журнал web_audit_outbox не в метаданных"

    tiers = {query.tier for query in queries}
    assert tiers == set(module.TIERS), "ярусная модель реестра замкнулась на одном ярусе"
    hard = {query.name for query in queries if query.is_hard}
    for guard in ("alembic_head", "chain_guard_indexes", "outbox_checks", "schema_baseline"):
        assert guard in hard, f"страховка структуры {guard} не в жёстком ярусе"


def test_имена_контрольных_значений_уникальны_а_запросы_одним_оператором() -> None:
    """Пачка исполняется одним `psql -c`: оператор внутри запроса — это второй результат и
    рассинхрон имён со значениями, то есть манифест с чужими числами."""
    queries = module.load_registry(REGISTRY)
    names = [query.name for query in queries]
    assert len(names) == len(set(names))
    for query in queries:
        assert re.fullmatch(r"[a-z][a-z0-9_]{2,40}", query.name), query.name
        assert module.stray_operator(query.sql) is None, f"{query.name}: в запросе два оператора"


def test_реестр_контрольных_значений_не_читает_колонок_с_материалом_секретов() -> None:
    """Ни одно контрольное значение не читает колонок, где лежит материал секретов (§8.4).

    Манифест копии — производный артефакт: он лежит на том же носителе рядом с самой копией и
    расшифровывается тем же ключом (`ADR-029` п. 15). Отпечаток структуры нужен, чтобы сверить
    «дамп восстановился целым», а не чтобы стать второй копией секретных колонок: попади
    `password_hash`, `token_hash`, `code_hash`, `secret_enc`, `dedup_key`, `token_cipher` или
    `mask` в манифест — и для проверки кандидата пароля, кода или токена больше не нужен ни KEK,
    ни сам дамп, потому что сравнение идёт по готовой строке.

    `credentials.token_cipher` и `credentials.mask` внесены в запрет именно срезом `T-108` R1
    (`ADR-051` п. 7, основание `ADR-043` п. 8): маска — шесть знаков начала значения (§4.2), и в
    паре с отпечатком это уже не «диагностика», а половина значения. Замок перечня держится этой
    пробой, а не комментарием в файле реестра: комментарий устаревает молча.
    """
    queries = module.load_registry(REGISTRY)
    assert queries, "реестр контрольных значений не разбирается"

    offenders: list[str] = []
    for query in queries:
        lowered = query.sql.lower()
        for column in SECRET_MATERIAL_COLUMNS:
            if re.search(rf"(?<![a-z0-9_]){column}(?![a-z0-9_])", lowered):
                offenders.append(f"{query.name}: читает {column}")
    assert not offenders, (
        "контрольное значение читает колонку с материалом секретов (§8.4, ADR-029 п. 15, "
        f"ADR-043 п. 8, ADR-051 п. 7): {'; '.join(offenders)}"
    )

    # Запрет обязан быть назван в шапке реестра: без неё читатель принимает отпечаток за
    # «обычную статистику» и вернёт колонку при первом же удобном случае.
    header = REGISTRY.read_text(encoding="utf-8")
    for column in SECRET_MATERIAL_COLUMNS:
        assert column in header, f"шапка реестра не называет исключение {column}"
    assert (
        len(SECRET_MATERIAL_COLUMNS) >= 7
    ), "перечень запрещённых колонок сокращён: ослабление правила — отдельное решение заказчика"


# ─── coupling с составом и правами ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "path", [COMPOSE_BASE, COMPOSE_OVERRIDE, COMPOSE_PROD], ids=lambda path: path.name
)
def test_ключ_дампов_не_выходит_за_границы_базы(path: Path) -> None:
    """Ключ шифрования копий не разъезжается по контейнерам (`ADR-029` п. 10 и п. 19).

    Граница менялась осознанно и с решением заказчика (ask `33b4a4bb-db43-4e15-9423-ab254ac853f9`,
    вариант `same_key_postgres`, срез `R2a`): WAL-архив шифруется внутри контейнера базы (иначе
    открытый сегмент лёг бы на раздел раньше, чем дошёл до архива, — ТЗ §14.10 «шифруются до
    записи»), а значит единственный процесс, который получает `backup_key`, — `postgres`.
    Проверка смотрит и на `volumes`, и на `secrets`: файл-секрет монтируется так же, как
    хостовый том, и права хоста изнутри контейнера видны настоящие (`ADR-005`).

    В боевом составе имя появилось срезом `R2c` (`ADR-029` пп. 11, 19 и 35): вместе с ним на
    площадке заводятся каталог `/var/backups/tbot/wal` (`0770 root:gid 999`), ключ формой
    `640 root:gid 999` и ретенция WAL. Поэтому проверка здесь не «имени нет вовсе», а «имя есть
    только у базы и нигде больше» — и для стенда, и для площадки.
    """
    data = load_compose_yaml(path)
    services: dict[str, Any] = data.get("services", {})
    assert services, f"{path.name}: нет служб"
    seen: list[str] = []
    for name, spec in services.items():
        volumes = spec.get("volumes") or []
        text = " ".join(
            item if isinstance(item, str) else str(item.get("source", "")) for item in volumes
        )
        assert (
            "backup_key" not in text
        ), f"{path.name}: служба {name} получила файл ключа шифрования томом"
        secrets = spec.get("secrets") or []
        names = [item if isinstance(item, str) else str(item.get("source", "")) for item in secrets]
        if "backup_key" in names:
            assert name == "postgres", f"{path.name}: ключ дампов у службы {name}, а не у базы"
            seen.append(name)
    if path is COMPOSE_PROD:
        # Для площадки отсутствие имени — тоже отказ: без ключа `archive_command` падает на
        # шифровании, а Postgres поднимает это как предупреждение в журнале, не как ошибку деплоя.
        assert seen == ["postgres"], f"{path.name}: база не получает ключ шифрования копий"
        declared = (data.get("secrets") or {}).get("backup_key")
        assert declared == {
            "file": "/etc/tbot/secrets/backup_key"
        }, "путь ключа обязан совпадать с каталогом секретов площадки (TZ §14.3)"
    elif path is COMPOSE_BASE:
        # Базовый файл — общая поверхность двух контуров: активация не принадлежит ему (`ADR-029`
        # п. 20), иначе один объявленный секрет включил бы шифрование архива везде сразу.
        assert seen == [], f"{path.name}: общий состав объявил ключ шифрования копий"
        assert "backup_key" not in (
            data.get("secrets") or {}
        ), f"{path.name}: имя появилось в секции секретов общего файла"
    else:
        assert seen == ["postgres"], f"{path.name}: стенд не получает ключ шифрования копий"


@pytest.mark.skipif(GIT is None, reason="git недоступен")
def test_каталог_дампов_вне_репозитория_и_его_файлы_не_попадают_в_git() -> None:
    """Репозиторий публичный (`ADR-019`): шифртекст копии, чек-сумма и манифест не коммитятся.

    `*.dump` в `.gitignore` троицу не накрывает: суффиксы `.dump.gpg`, `.dump.sha256` и `.dump.meta`
    с ним не совпадают. Проверка идёт `git check-ignore` — тем же правилом, которым пользуется git,
    а не поиском подстроки в файле правил.
    """
    sample = [
        "tbot-20261130T030000Z-daily.dump.gpg",
        "tbot-20261130T030000Z-daily.dump.sha256",
        "tbot-20261130T030000Z-daily.dump.meta",
    ]
    assert GIT is not None
    for name in sample:
        completed = run_text(
            [GIT, "check-ignore", "-q", name],
            capture_output=True,
            check=False,
            cwd=str(ROOT),
        )
        assert (
            completed.returncode == 0
        ), f"git не считает {name} игнорируемым: файл копии попадёт в публичный репозиторий"


# ─── регистрация команды и коды возврата ──────────────────────────────────────────────────────


def test_команды_дампа_и_проверки_восстановления_открыты_и_не_имитируют_успех() -> None:
    """`make backup` и `make restore-verify` открыты срезом `R2c` — и обязаны честно отказать здесь.

    Граница двигается решением заказчика, а не молча: до `R2c` обе команды были gated-заглушками,
    потому что нечего было исполнять (нет каталога-носителя, нет ключа, нет архивации — `ADR-029`
    пп. 9, 16). Срез `R2c` заводит всё три на площадке (ask `88a962db-…`), и заглушка стала бы
    враньём в обратную сторону.

    Второй половиной проверки стоит «отказ вместо успеха»: обёртка передаёт аргументы скрипту и его
    код возврата наружу. На машине без предпосылок площадки (нет root, нет каталога, нет ключа, нет
    Docker) честный ответ — ненулевой код и перечень причин, а не ноль. Именно этот класс дефекта
    дороже всего: «`make backup` зелёный» без копии на носителе читается как «резерв есть».
    """
    completed = run_text(
        [sys.executable, str(DEV_CLI), "backup", "--check"],
        capture_output=True,
        check=False,
    )
    printed = completed.stdout + completed.stderr
    if completed.returncode == 127 or "bash не найден" in printed:
        pytest.skip("bash недоступен: запускать скрипт нечем")
    assert (
        completed.returncode != 0
    ), f"команда завершилась успехом без предпосылок площадки: {printed}"
    assert "не готово" in printed, printed
    assert "backup_key" in printed, "отказ не называет недостающий ключ шифрования"
    # Коды возврата скрипта замкнуты и различимы (`ADR-029`): обёртка не имеет права их сглаживать.
    assert completed.returncode in {2, 3, 4}, f"неожиданный код {completed.returncode}: {printed}"
    assert "deploy/backup/backup.sh" in printed.replace("\\", "/"), (
        "обёртка не называет, какой скрипт она исполняет: код возврата принадлежит скрипту, и "
        "различать «3 — вердикт политики» и «4 — сбой инструмента» должен тот, кто зовёт команду"
    )


def test_коды_возврата_инструмента_замкнуты_и_описаны_в_шапке_скрипта() -> None:
    """Коды `0/2/3/4` — часть контракта: `1` занят `audit_verify` («находки»), и различать их должен
    cron. Замкнутость набора проверяется здесь, перечень в шапке скрипта — тоже."""
    codes = {module.EXIT_OK, module.EXIT_USAGE, module.EXIT_ALERT, module.EXIT_UNEXPECTED}
    assert codes == {0, 2, 3, 4}, "набор кодов возврата инструмента расширился молча"
    header = _script_text()
    for marker in ("0 —", "2 —", "3 —", "4 —"):
        assert marker in header, f"в шапке скрипта не описан код {marker}"


# ─── пробы в CI ───────────────────────────────────────────────────────────────────────────────


def test_job_compose_smoke_репетирует_дамп_на_настоящей_базе_стенда() -> None:
    """Дамп среза `R1` обязан сниматься с настоящей базы, а не «по правилам на бумаге».

    Стенд в job'е `compose-smoke` — единственное место, где есть и схема, и контейнер базы, и Linux
    с правами POSIX. Без этого шага `pg_dump` из образа, права каталога и формат манифеста остаются
    непроверенными до площадки.
    """
    texts = _ci_run_texts()
    positive = [text for text in texts if "deploy/backup/backup.sh" in text and "--kind" in text]
    assert positive, "в job`е compose-smoke нет репетиции дампа"
    step = positive[0]
    for needed in (
        "--check",
        "--kind pre-deploy",
        "sha256sum -c",
        "list-packets",
        "--tool queries",
        "--decrypt",
        "cipher 9",
    ):
        assert needed in step, f"в репетиции дампа пропала проверка {needed}"
    assert 'chmod 700 "$TBOT_BACKUP_DIR/dumps"' in step, (
        "каталог в репетиции готовится так, как его заводит площадка (700), а не так, как его "
        "оставил umask раннера: первая репетиция упала на каталоге 755, и это правильный отказ "
        "скрипта, а не его дефект"
    )
    assert "continue-on-error" not in step, "репетиция не имеет права быть справочной"


def test_job_compose_smoke_репетирует_и_отказ_предпосылок() -> None:
    """Отрицательная проба дороже положительной: неверные права каталога и ключа должны отказывать.

    Без неё проверка прав вырождается в «корень сам разберётся»: скрипт принял бы каталог 777,
    и на площадке шифртексты легли бы в общедоступный каталог без единого красного шага.
    """
    texts = _ci_run_texts()
    negative = [
        text
        for text in texts
        if "deploy/backup/backup.sh" in text and "chmod 777" in text and "chmod 644" in text
    ]
    assert negative, "в CI нет пробы «неверные права — отказ»"
    assert (
        "if bash deploy/backup/backup.sh" in negative[0]
    ), "отказ обязан проверяться, а не печататься"
    baseline = [line for line in negative[0].splitlines() if line.strip() == _CHECK_CALL]
    assert baseline, (
        "в отрицательной пробе нет базового успешного вызова: без неё отказ умел бы означать "
        "«сломано всё окружение шага», а не «сработала проверка прав»"
    )


def test_каждый_шифрующий_вызов_gpg_получает_ключ_и_не_может_спросить_фразу() -> None:
    """gpg без ключа не отвечает ошибкой, а встаёт в ожидание парольной фразы: под cron или
    systemd-таймером скрипт висит, а не падает, а блокировка flock держится до убийства процесса.
    Замерено локально на gpg 2.4.9 2026-11-30: вызов без ключа не завершился за 120 с.
    Поэтому каждый вызов, который шифрует или расшифровывает, обязан идти и с loopback, и с файлом
    фразы; `--version` и разбор пакетов вне скрипта под правило не попадают.
    """
    crypto = [
        chunk
        for chunk in _joined_lines(_script_code())
        if re.search(r"\bgpg\b", chunk) and ("--symmetric" in chunk or "--decrypt" in chunk)
    ]
    assert len(crypto) >= 3, (
        "шифрующих вызовов стало меньше трёх: шифрование при записи и два прохода круговой "
        "проверки (байты и sha256) — все они обязательны"
    )
    for chunk in crypto:
        assert (
            "--pinentry-mode loopback" in chunk
        ), f"вызов без loopback может спросить фразу: {chunk}"
        assert "--passphrase-file" in chunk, f"вызов без файла фразы останется без ключа: {chunk}"


def test_репетиция_дампа_в_ci_не_ловит_ложный_отказ_из_за_конвейеров() -> None:
    """Две ловушки измерены на первой красной репетиции и на локальном gpg 2.4.

    `gpg … | grep -q` под `set -o pipefail` даёт ложный отказ: `grep -q` закрывает канал после
    первого совпадения, gpg получает SIGPIPE, и конвейер считается упавшим. А `gpg --list-packets`
    без предъявленного ключа сам отвечает кодом ошибки — без `|| true` шаг обрывается раньше,
    чем напечатано внятное сообщение. То и другое выглядит как «бэкап сломан», хотя сломан шаг CI.
    """
    steps = [
        _without_comments(text)
        for text in _ci_run_texts()
        if "deploy/backup/backup.sh" in text and "--kind" in text
    ]
    assert steps, "шаг репетиции дампа пропал из job`а compose-smoke"
    step = steps[0]
    assert not re.search(r"gpg[^\n]*\|\s*grep", step), "gpg нельзя гнать в grep под pipefail"
    assert "--list-packets" in step
    assert "|| true)" in step, "разбор пакетов обязан не обрывать шаг кодом gpg"
    assert 'case "$packets"' in step, "содержимое разбирается средствами оболочки, а не pipe"
    listing = re.search(r"packets=\$\(gpg(.*?)--list-packets", step, re.S)
    assert listing, "разбор пакетов обязан идти до проверки их структуры"
    flags = listing.group(1)
    assert "--pinentry-mode loopback" in flags, (
        "gpg без предъявленного ключа не отвечает ошибкой, а встаёт в ожидание парольной фразы: "
        "шаг не падает, а висит до тайм-аута job`а. Замерено локально на gpg 2.4.9 2026-11-30: "
        "тот же вызов --list-packets без ключа не завершился за 120 с, с ключом — отвечает кодом "
        "нуля и полным разбором (в нём и есть `cipher 9`)"
    )
    assert "--passphrase-file" in flags, "разбор пакетов обязан получать тот же ключ, что и копия"


def test_репетиция_дампа_в_ci_не_выдаётся_за_боевой_прогон() -> None:
    """Флаг `--allow-non-root` существует только для раннера: он снимает проверку root, а не право
    писать в каталог площадки.

    Боевой прогон обязан запускаться от root (иначе проверка владельца файла ключа теряет смысл),
    поэтому в CI-шагах флаг должен быть, а в документации скрипта — оставаться пометка, что на
    площадке он не применяется.
    """
    for text in _ci_run_texts():
        # Шаг именно исполняет скрипт, а не упоминает его в комментарии: иначе шаг WAL-архивации,
        # где `backup.sh` помянут для объяснения ярусов, требовал бы у себя `--allow-non-root`.
        if "bash deploy/backup/backup.sh" in text:
            assert (
                "--allow-non-root" in text
            ), "репетиция на раннере обязана снимать только root-проверку"
    header = _script_text()
    assert "На площадке они не применяются" in header


# ─── сводка состава копий: сколько копий какого класса и до какого момента WAL (`ADR-035`) ────


_COPIES_MARKER = "состав копий: счёт по классам"


def test_вердикты_состава_копий_замкнуты_и_раскладываются_в_набор_кодов() -> None:
    """Четыре вердикта состава, и у каждого — свой код из замкнутого набора.

    «Копий сколько контракт требует», «неполный набор», «класса нет вовсе» и «носитель не собран»
    — четыре разных утверждения, и разложить их надо так же, как ярусы наблюдения (`ADR-034`):
    `COPIES_OK` и `COPIES_INCOMPLETE` стоят прогону код 0, `COPIES_MISSING` и `COPIES_UNMEASURED`
    — код 3. Пятый код сломал бы разбор прогона у оркестратора (`ADR-029` п. 8: `{0, 2, 3, 4}`,
    `1` занят `scripts/audit_verify.py`), а «INCOMPLETE тоже 3» запретил бы неполный набор там,
    где расписание ручное (`ADR-003`).
    """
    tokens = (
        module.COPIES_OK,
        module.COPIES_INCOMPLETE,
        module.COPIES_MISSING,
        module.COPIES_UNMEASURED,
    )
    assert len(set(tokens)) == 4, "вердикты состава копий не замкнуты"
    assert set(module.COPIES_VERDICTS) == set(tokens), "кортеж вердиктов разошёлся с константами"
    text = TOOL.read_text(encoding="utf-8")
    for token in tokens:
        assert f'Final = "{token}"' in text, f"вердикт {token} определён в тесте, а не в модуле"

    start = text.index('if args.tool == "copies":')
    end = text.index("# --tool retention", start)
    branch = text[start:end]
    assert (
        "EXIT_ALERT if census.alert else EXIT_OK" in branch
    ), "вердикты состава обязаны раскладываться ровно в два кода — 0 и 3"
    assert "EXIT_UNEXPECTED" not in branch, "у сводки состава не появляется пятого кода возврата"
    assert "--carrier-dir" in branch, (
        "сводка обязана требовать корень носителя: спросить про половину носителя — значит"
        "докладывать о ней как о целом (`ADR-034`, `ADR-035`)"
    )


def test_глубина_состава_копий_приходит_из_реестра_ретенции_а_не_из_сводки() -> None:
    """Сводить счёт по классам обязано по тем же числам, по которым ретенция решает, что удалять.

    Числа 3+2+3 даёт контракт (`TZ` §14.10, `ADR-002` п. 3), глубину копий-основ — решение среза
    (`ADR-029` п. 26). Своя константа в сводке — это «ретенция оставила два файла, а доклад
    требует три»: расхождение видно только по тому, что зелёная строка врёт о наборе.
    """
    assert module.KEEP_BY_KIND == {"daily": 3, "weekly": 2, "pre-deploy": 3}, (
        "контрактная глубина дампов (`TZ` §14.10, `ADR-002` п. 3) изменена: сводка начнёт мерить "
        "по новому числу, а приёмка — по старому"
    )
    assert module.BASE_KEEP_DEFAULT == 2, "глубина копий-основ (`ADR-029` п. 26) изменена"

    text = TOOL.read_text(encoding="utf-8")
    start = text.index("def copy_census(")
    end = text.index("def print_census(", start)
    census = text[start:end]
    assert "KEEP_BY_KIND[" in census, "сводка считает счёт не по реестру глубины"
    assert "BASE_KEEP_DEFAULT" in census, "сводка не знает глубину копий-основ"
    assert "wal_boundary(" in census, (
        "сводка пересчитывает нижнюю границу архива WAL сама: граница доклада и граница уборки "
        "разойдутся (`ADR-029` п. 28)"
    )
    for literal in ("quota=3", "quota=2", "keep=2", "keep=3"):
        assert literal not in census, f"в своде появилась собственная глубина: {literal}"


def test_сводка_состава_копий_не_имеет_права_удалять() -> None:
    """Доклад о копиях не имеет права становиться правилом удаления — ни одним способом.

    Право удалять дают ретенции (`plan_retention`/`apply_plan` для дампов, `plan_base_retention`
    для копий-основ) и уборка WAL (`ADR-029` п. 23). Сводка обязана остаться читаемой: та же
    граница, что `ADR-034` провёл для наблюдения за потолком («мониторинг, а не правило
    удаления»), иначе появляется второй, невидимый источник удалений, который к тому же запускается
    из гейта перед деплоем.
    """
    text = TOOL.read_text(encoding="utf-8")
    census_start = text.index("def copy_census(")
    census_end = text.index("def print_census(", census_start)
    source = text[census_start:census_end]
    assert "def copy_census(" in source, "сводка не собрана отдельной функцией"
    for forbidden in ("unlink(", "rmtree(", "apply_plan", "apply_base_plan"):
        assert forbidden not in source, f"сводка состава получила право удалять: {forbidden}"
    ci_text = CI_FILE.read_text(encoding="utf-8")
    step_start = ci_text.index(_COPIES_MARKER)
    step_body = ci_text[step_start : ci_text.index("      - name:", step_start)]
    assert "find . -type f" in step_body, "шаг не снимает слепок содержимого носителя до проб"
    assert (
        "изменила содержимое носителя" in step_body
    ), "шаг не сравнивает слепки: сводка могла бы начать удалять тихо"


def test_job_compose_smoke_мерит_состав_копий_на_четырёх_вердиктах_и_сверяет_границу() -> None:
    """CI обязан спросить сводку на всех четырёх вердиктах и сравнить её границу с уборкой WAL.

    Проба на своей загрузки-заглушке знает грамматику, удобную пробе; на CI носитель строится
    именами и манифестами самого инструмента, поэтому проверка держит и ярусы, и числа: счёт по
    классам обязан совпасть с реестром ретенции, а граница — с границей, по которой `wal_catalog`
    собирает план удаления. Отрицательные половины без этого неотличимы от `echo ok`
    (урок прогона `46622066288`).
    """
    steps = [step for step in _ci_smoke_steps() if _COPIES_MARKER in str(step.get("name", ""))]
    assert len(steps) == 1, "шаг сводки состава копий в job`е compose-smoke обязан быть ровно один"
    script = str(steps[0]["run"])
    for token in ("COPIES_OK", "COPIES_INCOMPLETE", "COPIES_MISSING", "COPIES_UNMEASURED"):
        assert token in script, f"в шаге нет пробы вердикта {token}"
    assert '"$rc" -eq 3' in script, "вердикты отказа проверяются кодом 3 (`ADR-029` п. 8)"
    assert '"$rc" -eq 0' in script, "неполный набор обязан оставаться кодом 0 (`ADR-003`)"
    assert 'cp -a "$carrier" "$carrier.damage"' in script, (
        "негативные половины правят сам репетиционный носитель: позитивная половина "
        "перестала бы что-либо значить"
    )
    assert 'probe "$carrier.damage"' in script, "негативные половины мерят испорченный носитель"
    assert 'probe "$carrier"' in script, "позитивная половина мерит контрактный набор"
    assert re.search(
        r"carrier=/tmp/[a-z-]+", script
    ), "носитель пробы обязан быть репетиционным каталогом, а не путём площадки"
    assert (
        "/var/backups/tbot" not in script
    ), "проба состава копий не имеет права трогать носитель площадки (`ADR-029` п. 23)"
    assert (
        "bc.KEEP_BY_KIND" in script
    ), "глубина дампов в репетиционном носителе переписана в workflow"
    assert "bc.BASE_KEEP_DEFAULT" in script, "число копий-основ переписано в workflow"
    assert "bc.BASE_META_KEYS" in script, "манифест копии-основы собран не набором поля инструмента"
    assert (
        '$1 == "граница" {print $2; exit}' in script
    ), "граница уборки WAL не вынимается из вывода `wal_catalog`: сравнение границ пропало"
    assert "wal_boundary" in script, "в шаге нет уборки WAL, чью границу сравнивать"
    assert "$boundary" in script, "граница сводки не сравнивается с границей уборки WAL"
    assert "no-such-dir" in script, "в шаге нет пробы несуществующего корня носителя"
    assert (
        '"$absent_rc" -eq 2' in script
    ), "несуществующий корень обязан давать `EXIT_USAGE`, а не пустой зелёный ответ"
    assert "snapshot_before" in script, "слепок носителя до проб не снят"
    assert "snapshot_after" in script, "слепок носителя после проб не сравнён"


def test_сводка_состава_копий_оформлена_adr_и_показана_в_ранбуке() -> None:
    """Решение «кто докладывает состав» обязано быть оформлено и доступно оператору.

    Остаток приёмки `T-702` формулировал пробел буквально: количество и состав копий обязан
    докладывать вход, который видит носитель. Выбор входа (хозяйский гейт, а не процесс `jobs` и
    не таблица) — решение заказчика; без ADR и раздела ранбука оно остаётся устной договорённостью,
    а следующая сессия вернётся к таблице и к слоту Alembic `0008`.
    """
    adr = ROOT / "docs" / "adr" / "ADR-035-copy-composition-at-the-host-gate.md"
    assert adr.is_file(), "выбор входа, докладывающего состав копий, не оформлено ADR"
    text = adr.read_text(encoding="utf-8")
    for marker in ("COPIES_OK", "COPIES_INCOMPLETE", "COPIES_MISSING", "COPIES_UNMEASURED"):
        assert marker in text, f"в ADR нет вердикта {marker}"
    for marker in ("ADR-029", "ADR-033", "ADR-034", "ADR-003", "ADR-005", "14.10"):
        assert marker in text, f"в ADR нет ссылки на {marker}: границы решения не описаны"
    assert "jobs" in text, "в ADR не разобрано, почему состав докладывает не процесс `jobs`"

    runbook = (ROOT / "docs" / "runbook" / "backup-carrier-capacity.md").read_text(encoding="utf-8")
    assert "--tool copies" in runbook, "ранбук не называет команду сводки состава"
    assert "backup_copies" in runbook, "ранбук не называет строку хозяйского гейта"
    assert "глубина отката" in runbook, "ранбук не объясняет, зачем нужен возраст копии-основы"
    assert "не удаляет" in runbook, "ранбук не говорит, что сводка ничего не удаляет"


# ─── пересъём потолка носителя: `ADR-084` (ответ заказчика `cap_100gib`) ────────────────────────

ADR_084: Final = ROOT / "docs" / "adr" / "ADR-084-backup-carrier-capacity-100gib.md"
ADR_002: Final = ROOT / "docs" / "adr" / "ADR-002-local-backups-fast-rollback.md"
ADR_034: Final = ROOT / "docs" / "adr" / "ADR-034-carrier-growth-threshold-and-archiver-alert.md"
ADR_083: Final = ROOT / "docs" / "adr" / "ADR-083-new-prod-host-and-bot-trading-domain.md"
RUNBOOK_CAPACITY: Final = ROOT / "docs" / "runbook" / "backup-carrier-capacity.md"

#: Минимальное число упоминаний отметки в оформлении. Найдено матрицей чувствительности этого
#: среза: подмена, снявшая ответ заказчика из одного места, оставила гейт зелёным, потому что то же
#: число названо в перечне вариантов и в поправке. Отметка в одном месте — строка, а не правило.
CAP_MIN_MENTIONS: Final[tuple[tuple[str, int], ...]] = (
    ("cap_100gib", 2),
    ("42dc6fe5-dedb-438c-bddb-638eed378b68", 2),
    ("100 ГиБ", 2),
    ("60 ГиБ", 2),
    ("80 ГиБ", 2),
    ("OBSERVE_WARN_FRACTION", 2),
    ("CAP_BYTES_DEFAULT", 2),
)

#: Отметки оформления пересъёма. Пропажа любой из них красит CI: число без адреса решения — это
#: выбор агента, а адрес решения без числа — оформление, по которому нельзя проверить код.
CAP_MARKERS: Final[tuple[str, ...]] = (
    "100 ГиБ",
    "20 ГиБ",
    "cap_100gib",
    "42dc6fe5-dedb-438c-bddb-638eed378b68",
    "CAP_BYTES_DEFAULT",
    "WAL_CEILING_BYTES",
    "OBSERVE_WARN_FRACTION",
    "OBSERVE_CRITICAL_FRACTION",
    "282a1fdc-1284-4ef7-8b65-e3f2bbaae998",
    "492",
    "467",
    "3840",
    "§14.10",
)


def test_оформление_пересъёма_потолка_называет_решение_числа_и_поправки() -> None:
    """Число 100 ГиБ обязано быть приписано решению, а прежние числа — названы историей.

    Без этой проверки пересъём выглядел бы правкой одной константы: будущее чтение кода не
    отличило бы «заказчик переснял потолок» от «агент поправил число, потому что CI покраснел».
    Поэтому сверяются четыре вещи: адрес решения и его ответ, оба имени констант-держателей,
    поправки в двух оформлениях-владельцах (`ADR-002` и `ADR-034`) и новые числа в ранбуке
    оператора — тот, кто будет разбирать `ARCHIVE_WARN`, читает ранбук, а не код.
    """
    assert ADR_084.is_file(), f"нет оформления пересъёма: {ADR_084.relative_to(ROOT)}"
    adr = ADR_084.read_text(encoding="utf-8")
    for marker in CAP_MARKERS:
        assert marker in adr, f"`ADR-084` больше не называет отметку {marker!r}"
    for marker, minimum in CAP_MIN_MENTIONS:
        n = adr.count(marker)
        assert n >= minimum, (
            f"`ADR-084` называет отметку {marker!r} {n} раз, а нужно не реже {minimum}: "
            "отметка в одном месте — это строка, а не правило, и её снятие не красит гейт"
        )

    for path, heading in (
        (ADR_002, "Поправка 1 (2026-12-08)"),
        (ADR_034, "Поправка 1 (2026-12-08)"),
    ):
        text = path.read_text(encoding="utf-8")
        assert heading in text, f"из {path.name} исчезла поправка, переснимающая потолок"
        assert "ADR-084" in text, f"{path.name}: поправка больше не называет оформление среза"
        assert "100 ГиБ" in text, f"{path.name}: поправка больше не называет новое число"
    assert "Пересъём исполнен срезом `ADR-084`" in ADR_083.read_text(
        encoding="utf-8"
    ), "п. 8 `ADR-083` снова выглядит как несделанная работа"

    runbook = RUNBOOK_CAPACITY.read_text(encoding="utf-8")
    for row in ("< 60 ГиБ", "60–80 ГиБ", "> 80 ГиБ", "100 ГиБ", "492", "467"):
        assert row in runbook, f"ранбук оператора больше не называет {row!r}"
    for stale in ("< 12 ГиБ", "12–16 ГиБ", "> 16 ГиБ"):
        assert stale not in runbook, f"в ранбуке осталась прежняя граница коридора {stale!r}"
