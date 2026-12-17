"""Контракт отношения `strategy_events`, его прав, контрольных значений и носителя строк ленты.

Срез `R6b` задачи `T-402` (`ADR-095`). Проверяется оффлайн — без PostgreSQL и без процессов:
`alembic --sql` печатает ровно тот DDL, который уйдёт на площадку, а поведение границ (`seq = 0`,
отпечаток не по грамматике, `42501`, `23505`) измеряет живой шаг job'а `миграции`
(`tests/integration/test_strategy_events_db.py`). Разделение то же, что у `ADR-051` и `ADR-028`:
структуру держит этот файл, исполнение — job `миграции`.

Что держат проверки этого среза:

* **форму отношения сверяет скетч ТЗ, а не память автора**: `docs/tz/04-data-model.md` §4.7
  называет пять полей, модель даёт семь, и разницу составляют ровно два отступления с основанием
  на каждое. Лишняя колонка без записи красит проверку, запись без колонки — тоже (`ADR-095` §3);
* **число отпечатка одной величины**: `ck_strategy_events_record_digest_format` собран из
  `packages.strategy_engine.params.DIGEST_HEX_CHARS` — того же числа, из которого собран грамм
  отпечатка в документе ленты. Литерала `{64}` в модели и в ревизии быть не может;
* **охраны ряда названы именами и текстами**: четыре `CHECK` и два индекса — по имени и по
  выражению, иначе ослабление границы (`seq >= 1` → `seq >= 0`) остаётся зелёным;
* **семь слов отказа носителя строк замкнуты, достижимы и не заняты другими слоями**;
* **писатель строк не заводит второго носителя ленты**: у модуля нет `pathlib` и ни одной функции
  файлового носителя — два положения одного правила не сверяются молча, и это названо;
* **права**: имя в `APPEND_ONLY_TABLES`, выдача в п. 2.1 и отзыв в п. 4.2 `roles.sql`, каждое
  оператором ровно один раз;
* **реестр копий**: четыре имени, две жёсткие охраны структуры и два счётчика, и **запрет**
  жёсткого отпечатка по ленте — иначе норма красится при каждом переходе экземпляра;
* **оформление обязано называть прочтения и числа**: таблица границ читается из констант носителя.

Чего этот файл сознательно **не** проверяет (названо в `ADR-095` §6 и §10): протокол «хвост под
замком → вставка» для ленты (его заводит срез подъёма контура `engine`), поднят ли писатель ленты
в бою, страницы консоли, метрики, перенос данных между файловым носителем и базой.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Final, cast

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import CheckConstraint, Table, create_engine
from sqlalchemy.schema import CreateTable

from packages.storage import strategy_event_store as tape_store
from packages.storage.base import APPEND_ONLY_TABLES
from packages.storage.models import StrategyEventRecord
from packages.strategy_engine import params as params_layer

ROOT = Path(__file__).resolve().parents[2]

#: Диалект для снятия текста DDL и типов: `create_engine` ленив, базы этот вызов не трогает.
_OFFLINE_DSN: Final = "postgresql+psycopg://tbot:ci-only@127.0.0.1:5432/tbot"
_DIALECT: Final = create_engine(_OFFLINE_DSN).dialect

STORE: Final = ROOT / "packages" / "storage" / "strategy_event_store.py"
MODELS: Final = ROOT / "packages" / "storage" / "models.py"
LIFECYCLE: Final = ROOT / "packages" / "strategy_engine" / "lifecycle.py"
REVISIONS: Final = ROOT / "migrations" / "versions"
ROLES_SQL: Final = ROOT / "deploy" / "postgres" / "roles.sql"
CONTROL_TOML: Final = ROOT / "deploy" / "backup" / "control_queries.toml"
CI_YML: Final = ROOT / ".github" / "workflows" / "ci.yml"
TZ_MODEL: Final = ROOT / "docs" / "tz" / "04-data-model.md"
ADR_095: Final = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-095-strategy-event-tape-postgres-carrier-and-tape-row-carrier-gate.md"
)
LIVE_TEST: Final = ROOT / "tests" / "integration" / "test_strategy_events_db.py"
UNIT_TEST: Final = ROOT / "tests" / "unit" / "test_strategy_tape_store.py"
LIVE_ROLES: Final = ROOT / "tests" / "integration" / "test_postgres_roles.py"

_FAKE_DB_URL: Final = "postgresql+psycopg://tbot:ci-only@127.0.0.1:5432/tbot"
REVISION_0012: Final = "0012_strategy_events_tape_rows.py"

# ─── границы этого среза: держатель — константа слоя или контракта ─────────────────────────

MIN_TAPE_SKETCH_FIELDS: Final[int] = 5
MIN_TAPE_MODEL_COLUMNS: Final[int] = 7
MIN_TAPE_CHECK_CONSTRAINTS: Final[int] = 3
MIN_TAPE_INDEX_NAMES: Final[int] = 2
MIN_TAPE_GUARD_INDEX_COLS: Final[int] = 2
MIN_TAPE_ROLE_STATEMENTS: Final[int] = 2
MIN_TAPE_CONTROL_QUERIES: Final[int] = 4
MIN_TAPE_MARKS: Final[int] = 34
MIN_TAPE_DOUBLE_MARKS: Final[int] = 8
MIN_TAPE_ADR_REFUSAL_WORDS: Final[int] = 7
MIN_TAPE_UNIT_PROBES: Final[int] = 26
MIN_TAPE_LIVE_PROBES: Final[int] = 16
MIN_TAPE_SLICE_TEST_NAMES: Final[int] = 12
MIN_ADR_095_FLOOR_ROWS: Final[int] = 16

FLOOR_FORMS_095: Final[tuple[str, ...]] = (
    "MIN_TAPE_ROW_REFUSALS",
    "MIN_TAPE_ROW_COLUMNS",
    "MIN_TAPE_SKETCH_FIELDS",
    "MIN_TAPE_MODEL_COLUMNS",
    "MIN_TAPE_CHECK_CONSTRAINTS",
    "MIN_TAPE_INDEX_NAMES",
    "MIN_TAPE_ROLE_STATEMENTS",
    "MIN_TAPE_CONTROL_QUERIES",
    "MIN_TAPE_MARKS",
    "MIN_TAPE_DOUBLE_MARKS",
    "MIN_TAPE_ADR_REFUSAL_WORDS",
    "MIN_TAPE_UNIT_PROBES",
    "MIN_TAPE_LIVE_PROBES",
    "MIN_TAPE_SLICE_TEST_NAMES",
    "MIN_ADR_095_FLOOR_ROWS",
    "MIN_TAPE_GUARD_INDEX_COLS",
)
ADR_095_FLOOR_SECTION: Final = "### 13.1 Таблица границ"

# ─── форма отношения: скетч §4.7 и закрытый перечень отступлений ──────────────────────────

SKETCH_LINE_START: Final = "strategy_events("

#: Отступления от скетча: имя колонки → основание. Перечень закрыт в обе стороны (`ADR-095` §3).
TAPE_SKETCH_DEVIATIONS: Final[dict[str, str]] = {
    "seq": "TZ §4.7 (REQ-strategy-engine-01) и docs/tz/05-strategies.md п. 10 «без пропусков»",
    "record_digest": "ADR-091 п. 2: свод сверяет отпечаток записи, читатель обязан сверять то же число",
}
MIN_TAPE_DEVIATION_BASES: Final[int] = 2

#: Типы колонок, названных скетчем, в написании модели. `bigserial` скетча — identity-колонка:
#: `base.py` переводит `Identity ALWAYS` в `GENERATED BY DEFAULT`, и это названо там же.
SKETCH_TYPE_BY_MODEL: Final[dict[str, str]] = {
    "id": "BIGINT",
    "kind": "TEXT",
    "payload": "JSONB",
}

#: Колонки, у которых скетч §4.7 типа не называет, — тип отношением **назван** и сверяется
#: отдельным перечнем: без него подмена `TEXT` на `UUID` (идентификатор экземпляра — не UUID)
#: осталась бы правкой, о которой молчат и ТЗ, и проверка.
SKETCH_UNTYPED_MODEL_TYPES: Final[dict[str, str]] = {
    "strategy_id": "TEXT",
    "ts": "TIMESTAMP WITH TIME ZONE",
}
MIN_TAPE_UNTYPED_SKETCH_TYPES: Final[int] = 2

# ─── охраны отношения: имена и тексты ─────────────────────────────────────────────────────

TAPE_CHECK_SQL: Final[dict[str, str]] = {
    "ck_strategy_events_seq_positive": "seq >= 1",
    "ck_strategy_events_kind_not_blank": "kind <> ''",
    "ck_strategy_events_record_digest_format": (
        f"record_digest ~ '^[0-9a-f]{{{params_layer.DIGEST_HEX_CHARS}}}$'"
    ),
}
TAPE_INDEXES: Final[dict[str, tuple[bool, tuple[str, ...]]]] = {
    "ix_strategy_events_instance_seq": (True, ("strategy_id", "seq")),
    "ix_strategy_events_ts": (False, ("ts",)),
}

#: АСТ-запрет: второй грамматики отпечатка в модели и в ревизии быть не может.
FORBIDDEN_DIGEST_LITERAL: Final = "[0-9a-f]{64}"

# ─── отказы носителя строк: закрытый перечень этого среза ─────────────────────────────────

TAPE_ROW_REFUSALS_EXPECTED: Final[tuple[str, ...]] = (
    "TAPE_ROW_PAYLOAD_UNDECODABLE",
    "TAPE_ROW_UID_DIVERGED",
    "TAPE_ROW_COLUMN_DIVERGED",
    "TAPE_ROW_DIGEST_DIVERGED",
    "TAPE_ROW_PUBLISHED",
    "TAPE_ROW_CONSTRAINT_UNRECOGNIZED",
    "TAPE_ROW_COUNT_DIVERGED",
)

#: Что писатель строк не имеет права делать: второй носитель ленты, его функции, свой ввод.
STORE_FORBIDDEN_NEEDLES: Final[tuple[str, ...]] = (
    "pathlib",
    "append_event(",
    "read_events(",
    "newest_event(",
    "write_record",
    "open(",
    "json.dumps",
    "[0-9a-f]{64}",
)

#: Имена, которые имеют право звучать ровно один раз — в строке определения константы.
#: Второй копии этих чисел носитель строк заводить не вправе: разбор отказа обязан читать
#: константу, а не литерал, иначе отношение и разбор разойдутся молча.
STORE_SINGLETON_LITERALS: Final[dict[str, int]] = {
    '"23505"': 1,
    '"ix_strategy_events_instance_seq"': 1,
}

#: Разрешённые импорты носителя строк: второй источник правил не заводится.
STORE_ALLOWED_IMPORT_ROOTS: Final[frozenset[str]] = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "sqlalchemy",
        "sqlalchemy.exc",
        "sqlalchemy.orm",
        "types",
        "typing",
        "packages.storage.models",
        "packages.strategy_engine.lifecycle",
        "packages.strategy_engine.params",
    }
)

# ─── оформление: marks, двойные упоминания, названия проверок среза ───────────────────────

ADR_095_MARKS: Final[tuple[str, ...]] = (
    "ADR-095",
    "ADR-091",
    "ADR-094",
    "ADR-051",
    "ADR-022",
    "ADR-025",
    "ADR-028",
    "ADR-029",
    "ADR-035",
    "ADR-040",
    "ADR-033",
    "ADR-019",
    "ADR-004",
    "ADR-077",
    "ADR-080",
    "ADR-088",
    "ADR-092",
    "REQ-strategy-engine-01",
    "strategy-event/1",
    "strategy_events",
    "ix_strategy_events_instance_seq",
    "ix_strategy_events_ts",
    "ck_strategy_events_seq_positive",
    "ck_strategy_events_record_digest_format",
    "ck_strategy_events_kind_not_blank",
    "record_digest",
    "DIGEST_HEX_CHARS",
    "TAPE_GUARD_INDEX",
    "TAPE_ROW_COLUMNS",
    "TAPE_ROW_REFUSALS",
    "TAPE_ROW_PUBLISHED",
    "roles.sql",
    "миграции → `roles.sql` ролью-владельцем → приложение",
    "take_0011",
    "6a1fb57e-cdd0-43ae-a3dd-987ab7be8bd5",
    "0009",
    "0010",
    "0011",
    "0012",
    "T-204",
    "T-206",
    "T-402",
    "R6b",
    "23505",
    "42501",
    "23514",
)
ADR_095_DOUBLE_MARKS: Final[tuple[str, ...]] = (
    "strategy_events",
    "ix_strategy_events_instance_seq",
    "record_digest",
    "DIGEST_HEX_CHARS",
    "0012",
    "ADR-091",
    "strategy-event/1",
    "TAPE_ROW_PUBLISHED",
)
MIN_TAPE_DOUBLE_MARK_COUNT: Final[int] = 8

#: Проверки этого среза обязаны называться этими именами: переименование в не-проверку
#: снимает контроль, не меняя носителя (приём `SLICE_TEST_NAMES_089`).
SLICE_TEST_NAMES_095: Final[tuple[str, ...]] = (
    "test_три_колонки_строки_ленты_сверяются_с_документом",
    "test_чтение_строки_называет_свои_четыре_отказа",
    "test_расхождение_каждой_колонки_называется_одним_словом",
    "test_порядок_решений_отказа_зафиксирован_разбором",
    "test_отпечаток_строки_пересчитывается_а_не_принимается",
    "test_публикация_возвращает_номер_выданный_базой",
    "test_повтор_номера_отказывается_словом_публикации",
    "test_чужое_нарушение_называет_имя_ограничения",
    "test_пустой_ответ_возвращаемого_номера_отказывается",
    "test_число_записей_сверяется_двумя_счётами",
    "test_идентификатор_проверяется_до_обращения_в_базу",
    "test_номера_и_охрана_живут_одной_константой_носителя",
)

# ─── контрольные значения копий ──────────────────────────────────────────────────────────

TAPE_CONTROL_QUERIES: Final[dict[str, str]] = {
    "strategy_events_guard_indexes": "hard",
    "strategy_events_checks": "hard",
    "strategy_events_count": "advisory",
    "strategy_events_head_digest": "advisory",
}
#: Жёсткие охраны обязаны называть объекты, а не «индексы вообще».
TAPE_HARD_GUARD_MARKS: Final[tuple[str, ...]] = (
    "ix_strategy_events_instance_seq",
    "ix_strategy_events_ts",
    "ck_strategy_events_seq_positive",
    "ck_strategy_events_record_digest_format",
)

# ─── живой шаг job'а `миграции` ──────────────────────────────────────────────────────────

LIVE_STEP_MARKS: Final[tuple[str, ...]] = (
    "tests/integration/test_strategy_events_db.py",
    "TZ §4.7, ADR-095, T-402 R6b",
)

# ─── прогон оффлайн-SQL ревизии: тот же DDL, что уйдёт на площадку ────────────────────────


def _offline_sql(*args: str) -> str:
    with tempfile.TemporaryDirectory() as secrets:
        completed = subprocess.run(
            [sys.executable, "-m", "alembic", *args, "--sql"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            env={
                **os.environ,
                "TBOT_DB_URL": _FAKE_DB_URL,
                "TBOT_SECRETS_DIR": secrets,
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
            },
        )
    if completed.returncode != 0:
        tail = (completed.stderr or "").strip().splitlines()[-8:]
        raise AssertionError(
            f"alembic {' '.join(args)} --sql завершился кодом {completed.returncode}: {'; '.join(tail)}"
        )
    return completed.stdout


@pytest.fixture(scope="module")
def upgrade_0012_sql() -> str:
    return _offline_sql("upgrade", "0008:0012")


@pytest.fixture(scope="module")
def downgrade_0012_sql() -> str:
    return _offline_sql("downgrade", "0012:0008")


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _sketch_fields() -> list[str]:
    """Поля скетча §4.7: одна строка `strategy_events(...)` из `docs/tz/04-data-model.md`."""
    line = next(
        (
            raw.strip()
            for raw in _text(TZ_MODEL).splitlines()
            if raw.strip().startswith(SKETCH_LINE_START)
        ),
        None,
    )
    assert line is not None, (
        f"в {TZ_MODEL.relative_to(ROOT)} нет строки скетча `{SKETCH_LINE_START}…`: "
        "сравнение формы отношения со скетчем ТЗ перестало измеряться"
    )
    inside = line[len(SKETCH_LINE_START) : line.rindex(")")]
    fields: list[str] = []
    for chunk in inside.split(","):
        name = chunk.strip().split("(")[0].strip().split()[0]
        if name:
            fields.append(name)
    return fields


def _tape_table() -> Table:
    """`__table__` на классе mypy видит как `FromClause`: cast фиксирует, что это `Table`."""
    return cast("Table", StrategyEventRecord.__table__)


def _model_columns() -> dict[str, str]:
    return {c.name: str(c.type.compile(_DIALECT)).upper() for c in _tape_table().columns}


def _model_checks() -> dict[str, str]:
    out: dict[str, str] = {}
    for constraint in _tape_table().constraints:
        if isinstance(constraint, CheckConstraint):
            name, sqltext = constraint.name, constraint.sqltext
            if isinstance(name, str):
                out[name] = str(sqltext)
    return out


def _model_indexes() -> dict[str, tuple[bool, tuple[str, ...]]]:
    out: dict[str, tuple[bool, tuple[str, ...]]] = {}
    for index in _tape_table().indexes:
        name = index.name
        if isinstance(name, str):
            out[name] = (bool(index.unique), tuple(c.name for c in index.columns))
    return out


def _imports_of(path: Path) -> list[str]:
    roots: list[str] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            roots.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.append(node.module)
    return roots


# ─── форма отношения ─────────────────────────────────────────────────────────────────────


def test_форма_ленты_сверяется_со_скетчем_а_отступления_названы_основанием() -> None:
    """Скетч §4.7 называет пять полей; модель даёт семь; разницу держит закрытый перечень.

    Сверка идёт **в обе стороны**: колонка, которой нет в скетче и нет в перечне отступлений,
    красит проверку (второй носитель формы — память автора), а запись перечня без колонки тоже
    красит: перечень обязан описывать состояние схемы, а не подстраиваться под него.
    """
    sketch = _sketch_fields()
    assert len(sketch) >= MIN_TAPE_SKETCH_FIELDS, (
        f"скетч §4.7 называет {len(sketch)} полей, а граница {MIN_TAPE_SKETCH_FIELDS}: "
        "сравнение формы с ТЗ усохло, и «лишняя колонка» перестала чем-либо измеряться"
    )
    columns = _model_columns()
    assert (
        len(columns) >= MIN_TAPE_MODEL_COLUMNS
    ), f"в отношении {len(columns)} колонок, а граница {MIN_TAPE_MODEL_COLUMNS}"
    missing = sorted(set(sketch) - set(columns))
    assert not missing, f"скетч §4.7 называет колонки, которых нет в отношении: {missing}"

    deviations = sorted(set(columns) - set(sketch))
    assert deviations == sorted(TAPE_SKETCH_DEVIATIONS), (
        f"отличия модели от скетча — {deviations}, а закрытый перечень называет "
        f"{sorted(TAPE_SKETCH_DEVIATIONS)}: каждое отступление обязано быть обосновано "
        "(`ADR-095` §3), а вторая колонка без основания — это второй носитель правила"
    )
    assert (
        len(TAPE_SKETCH_DEVIATIONS) >= MIN_TAPE_DEVIATION_BASES
    ), "перечень отступлений усох: основание обязано быть у каждого отличия"
    for name, basis in TAPE_SKETCH_DEVIATIONS.items():
        assert basis.strip(), f"отступление `{name}` объявлено без основания"
        assert "§4.7" in basis or "ADR-091" in basis, (
            f"основание отступления `{name}` не ссылается на строку ТЗ или на оформление слоя: "
            f"{basis!r}"
        )

    # Типы названных скетчем колонок: `bigserial` → identity, `timestamptz` → `TIMESTAMP WITH
    # TIME ZONE`, и обратно. Подмена типа на `text`/`float` красит проверку, а не прозу.
    wrong = [
        f"{name}: модель даёт {columns.get(name)!r}, ожидание — {expected!r}"
        for name, expected in SKETCH_TYPE_BY_MODEL.items()
        if columns.get(name) != expected
    ]
    assert not wrong, "типы колонок скетча разошлись с отношением: " + "; ".join(wrong)

    # Колонки без типа в скетче: тип назван отношением, и назвать его обязан проверкой.
    untyped = sorted(set(sketch) - set(SKETCH_TYPE_BY_MODEL))
    assert untyped == sorted(SKETCH_UNTYPED_MODEL_TYPES), (
        f"скетч не типизировал {untyped}, а перечень называет "
        f"{sorted(SKETCH_UNTYPED_MODEL_TYPES)}: «типа нет» — не основание менять его наугад"
    )
    assert len(SKETCH_UNTYPED_MODEL_TYPES) >= MIN_TAPE_UNTYPED_SKETCH_TYPES
    wrong_types = [
        f"{name}: модель даёт {columns.get(name)!r}, ожидание — {expected!r}"
        for name, expected in SKETCH_UNTYPED_MODEL_TYPES.items()
        if columns.get(name) != expected
    ]
    assert not wrong_types, (
        "тип колонки, которой скетч не типизировал, разъехался с названным: "
        + "; ".join(wrong_types)
    )

    # `payload` и `id` обязаны оставаться тем, что называет скетч: ряд ленты — документ,
    # номер строки выдаёт база.
    assert "payload" in sketch
    assert "id" in sketch
    table_text = str(CreateTable(_tape_table()).compile(dialect=_DIALECT))
    assert "payload JSONB NOT NULL" in table_text, (
        "колонка `payload` перестала быть обязательным документом `jsonb`: строка без документа "
        "не читается сводом, а пустой ряд выглядит публикацией: " + repr(table_text)
    )


def test_число_отпечатка_ленты_читается_одной_величиной_грама_параметров() -> None:
    """`ck_…_record_digest_format` собран из `DIGEST_HEX_CHARS`, второго литерала нет.

    Тот же приём, что `ADR-067` делает с суффиксами ссылки и `ADR-073` — с числом цифр номера:
    второй источник правила красит голову, а не живёт рядом. Поднятие `DIGEST_HEX_CHARS`
    обязано переснять оформление (`ADR-095` §4), и это измеряется здесь, а не словами.
    """
    checks = _model_checks()
    expected = TAPE_CHECK_SQL["ck_strategy_events_record_digest_format"]
    assert checks.get("ck_strategy_events_record_digest_format") == expected, (
        "граница формы отпечатка разошлась с ожиданием, собранным из "
        f"`DIGEST_HEX_CHARS` = {params_layer.DIGEST_HEX_CHARS}"
    )
    declared: dict[str, int] = {}
    for path in (MODELS, REVISIONS / REVISION_0012):
        source = _text(path)
        found = {int(value) for value in re.findall(r"\[0-9a-f\]\{(\d+)\}", source)}
        assert found, (
            f"{path.relative_to(ROOT)} перестал называть границу формы отпечатка: сверять "
            "два держателя больше нечем"
        )
        assert found == {params_layer.DIGEST_HEX_CHARS}, (
            f"{path.relative_to(ROOT)} называет {sorted(found)} цифр, а грамматику документа "
            f"задаёт `DIGEST_HEX_CHARS` = {params_layer.DIGEST_HEX_CHARS}: держатели разъехались"
        )
        declared[path.name] = source.count(FORBIDDEN_DIGEST_LITERAL)
    assert declared[REVISION_0012] == 1, (
        f"ревизия называет границу {declared[REVISION_0012]} раза: DDL отношения обязан держать "
        "её ровно один раз, иначе в ревизии появляется второй текст ограничения"
    )
    assert declared[MODELS.name] >= 1, (
        f"модель называет границу {declared[MODELS.name]} раз: форма отпечатка обязана быть "
        "объявлена в `__table_args__`"
    )
    assert "[0-9a-f]{" not in _text(STORE), (
        "носитель строк завёл собственную грамматику отпечатка: второй список правил разошёлся "
        "бы с проверкой схемы и с граммом документа"
    )
    assert params_layer.DIGEST_HEX_CHARS == 64, (
        "величина отпечатка сменилась, а оформление и проверка формы колонки обязаны быть "
        "пересняты вместе (`ADR-095` §4)"
    )


def test_охраны_ленты_названы_именами_и_выражениями() -> None:
    """Три `CHECK` и два индекса: имя и текст держат правило, а не проза.

    Ослабление границы (`seq >= 1` → `seq >= 0`, снятие `unique=True`, потеря индекса по `ts`)
    остаётся зелёным, если сверять только имена: здесь сравнивается и выражение.
    """
    checks = _model_checks()
    assert (
        len(checks) >= MIN_TAPE_CHECK_CONSTRAINTS
    ), f"у отношения {len(checks)} ограничений `CHECK`, а граница {MIN_TAPE_CHECK_CONSTRAINTS}"
    wrong = [
        f"{name}: {checks.get(name)!r}, ожидание {expected!r}"
        for name, expected in TAPE_CHECK_SQL.items()
        if checks.get(name) != expected
    ]
    assert not wrong, "выражения охраны ряда разошлись с ожиданием: " + "; ".join(wrong)

    indexes = _model_indexes()
    assert len(indexes) >= MIN_TAPE_INDEX_NAMES, (
        f"у отношения {len(indexes)} индексов, а граница {MIN_TAPE_INDEX_NAMES}: "
        "уникальная охрана номера или индекс разбора потеряны"
    )
    assert set(indexes) == set(
        TAPE_INDEXES
    ), f"набор индексов ленты — {sorted(indexes)}, ожидание {sorted(TAPE_INDEXES)}"
    guard = indexes.get(tape_store.TAPE_GUARD_INDEX)
    assert guard is not None, (
        f"носитель строк называет охраной `{tape_store.TAPE_GUARD_INDEX}`, а в отношении "
        "такого индекса нет: отказ `23505` относился бы к объекту, которого схема не создаёт"
    )
    unique, columns = guard
    assert unique, "индекс охраны номера перестал быть уникальным: дубликат строки больше не отказ"
    assert (
        len(columns) >= MIN_TAPE_GUARD_INDEX_COLS
    ), f"охрана номера накрывает {len(columns)} колонок, а граница {MIN_TAPE_GUARD_INDEX_COLS}"
    assert (
        columns == TAPE_INDEXES[tape_store.TAPE_GUARD_INDEX][1]
    ), f"охрана номера покрывает {columns}, а правило свода — пару `strategy_id` + `seq`"
    assert tape_store.TAPE_ROW_COLUMNS == (
        "seq",
        "kind",
        "ts",
    ), "колонки, сверяемые с документом, переснимались без пересъёмки проверок расхождения"
    assert len(tape_store.TAPE_ROW_COLUMNS) >= tape_store.MIN_TAPE_ROW_COLUMNS


def test_ревизия_ленты_создаёт_охраны_и_индексы_а_обратный_шаг_их_снимает(
    upgrade_0012_sql: str, downgrade_0012_sql: str
) -> None:
    """Оффлайн-DDL: `CREATE TABLE`, оба `CHECK`, уникальный индекс, комментарии, `DROP` обратно.

    Это тот текст, который уйдёт на площадку (`ADR-022`, приёмка `T-009`). Живое поведение
    границ измеряет шаг job'а `миграции`: оффлайн-SQL не проверяет, что PostgreSQL примет DDL.
    """
    assert "CREATE TABLE strategy_events" in upgrade_0012_sql
    for name in TAPE_CHECK_SQL:
        assert (
            f"CONSTRAINT {name}" in upgrade_0012_sql
        ), f"ревизия не создаёт ограничение `{name}`: граница ряда осталась бы только в модели"
    assert (
        "CREATE UNIQUE INDEX ix_strategy_events_instance_seq ON strategy_events (strategy_id, seq)"
        in upgrade_0012_sql
    ), (
        "уникальной охраны пары `strategy_id` + `seq` в DDL нет — машинный ответ «запись уже "
        "опубликована» пропал, а находка `R2` (`ADR-091` п. 5) снова держится словом писателя"
    )
    assert "CREATE INDEX ix_strategy_events_ts ON strategy_events (ts)" in upgrade_0012_sql
    assert "COMMENT ON TABLE strategy_events" in upgrade_0012_sql
    assert "COMMENT ON COLUMN strategy_events.record_digest" in upgrade_0012_sql
    assert "DROP TABLE strategy_events" in downgrade_0012_sql
    assert "DROP INDEX ix_strategy_events_instance_seq" in downgrade_0012_sql
    assert "DROP INDEX ix_strategy_events_ts" in downgrade_0012_sql

    source = _text(REVISIONS / REVISION_0012)
    assert 'op.create_table(\n        "strategy_events"' in source, (
        "ревизия создаёт отношение не оператором `create_table`: классификация операций окна "
        "(`scripts/update_window.py`, `ADR-040`) перестала бы узнавать расширяющую ступень"
    )
    assert 'Index("ix_strategy_events_instance_seq"' not in source, (
        "ревизия вывела список индексов своим литералом: второй носитель состава отношений "
        "разошёлся бы с моделью тихо (список читается из `__table__.indexes`)"
    )
    for forbidden in ("op.drop_column(", "op.drop_table(", "op.alter_column("):
        assert forbidden not in source.split("def upgrade")[1].split("def downgrade")[0], (
            f"в `upgrade()` появилась операция `{forbidden}`: перечень расширяющих операций "
            "`ADR-040` её не назовёт, и окно обновления откажет неверно"
        )

    # Комментарий модели и комментарий ревизии обязаны называть охрану номера одним рядом:
    # иначе «зачем в отношении отпечаток» различается в двух местах, и читатель выбирает наугад.
    model_doc = StrategyEventRecord.__doc__ or ""
    revision_doc = ast.get_docstring(ast.parse(source)) or ""
    for marker in ("ix_strategy_events_instance_seq", "ADR-091"):
        assert marker in model_doc, (
            f"комментарий модели перестал называть `{marker}`: основание охраны номера осталось "
            "только в ревизии"
        )
        assert marker in revision_doc, (
            f"комментарий ревизии перестал называть `{marker}`: основание охраны номера осталось "
            "только в модели"
        )


def test_цепочка_ревизий_остаётся_одной_линией_а_брони_слотов_не_снимаются() -> None:
    """Голова читается одной цепочкой, рядом нет `0009`/`0010`, `0011` занят только снимком истории.

    Отдельно от гейта голов в `tests/contract/test_identity_schema.py` здесь держится **смысл**
    выбора слота: разрешение заказчика `take_0011` оставило `0011` за `T-204`/`T-206`, а брони
    `0009`/`0010` (`ADR-051`) не сняты. `0011` занимает `T-206` срез `R1` (`ADR-099` п. 2) — то
    есть тот самый случай, для которого слот и открывался; постороннее отношение под этим номером
    красит проверку по своему содержимому. Головой история стала `0016` — ряды подтверждения
    оператора, закрывающие предупреждения (`T-506` срез `R5`, `ADR-114` п. 2), а до него — `0015`
    (ряд каталога инструментов и история карточки, `ADR-107` п. 2).
    """
    script = ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini")))
    heads = script.get_heads()
    assert heads == ["0016"], f"голова истории должна быть одна: {heads}"
    names = sorted(path.name for path in REVISIONS.glob("*.py"))
    assert not any(name.startswith(("0009", "0010")) for name in names), (
        f"забронированный слот занят ({names}): `0009`/`0010` закреплены `ADR-051` за "
        "`credential_accounts` и `token_expiry_reminders`, эти отношения срезы не заводят"
    )
    slot_0011 = [name for name in names if name.startswith("0011")]
    assert len(slot_0011) == 1, f"слот `0011` должен быть один, получено: {slot_0011}"
    source_0011 = (REVISIONS / slot_0011[0]).read_text(encoding="utf-8")
    assert 'op.create_table(\n        "history_jobs"' in source_0011, (
        f"{slot_0011[0]}: слот `0011` занят не снимком истории (`T-206`, `ADR-099` п. 2) — "
        "разрешение заказчика `take_0011` открыло этот номер для `T-204`/`T-206`, а не для "
        "посторонних отношений"
    )


# ─── отказы носителя строк ───────────────────────────────────────────────────────────────


def test_отказы_носителя_строк_замкнуты_достижимы_и_не_заняты_другими_слоями() -> None:
    """Семь слов: перечень закрыт, каждое звучит в носителе, ни одно не занято другим слоем.

    Снятое слово (`TAPE_ROW_PUBLISHED`) превращает отказ базы в молчание или в чужой отказ,
    поэтому держится и перечнем, и числом вхождений в текст носителя, и живой/оффлайн пробами.
    """
    refusals = tape_store.TAPE_ROW_REFUSALS
    assert (
        len(refusals) >= tape_store.MIN_TAPE_ROW_REFUSALS
    ), f"перечень отказов усох до {len(refusals)}"
    assert set(refusals) == set(TAPE_ROW_REFUSALS_EXPECTED), (
        f"состав отказов ленты — {sorted(refusals)}, ожидание "
        f"{sorted(TAPE_ROW_REFUSALS_EXPECTED)}: новое слово обязано быть обосновано и "
        "описано в `ADR-095` §6, снятое — объяснено там же"
    )
    source = _text(STORE)
    thin = [word for word in refusals if source.count(word) < 1]
    assert not thin, f"слово отказа перестало звучать в носителе: {thin}"

    # Слова этого слоя не должны уже означать что-то в слое ленты и в журнале: иначе одно
    # написание читается двумя правилами (приём `ADR-071` про второй словарь о том же свойстве).
    other = _text(LIFECYCLE) + _text(ROOT / "packages" / "storage" / "audit_store.py")
    stolen = [word for word in refusals if word in other]
    assert not stolen, f"слова отказа ленты уже заняты другим слоем: {stolen}"

    assert tape_store.SQLSTATE_UNIQUE_VIOLATION == "23505", (
        "код «нарушение уникальности» переснят: под ним обязан быть ровно тот код состояния, "
        "который даёт охрана номера `(strategy_id, seq)`"
    )
    # Константа обязана звучать ровно один раз — в строке определения. Ветвь разбора обязана
    # читать константу: иначе отношение и разбор разойдутся молча.
    for needle in ('"23505"', f'"{tape_store.TAPE_GUARD_INDEX}"'):
        assert source.count(needle) == 1, (
            f"литерал {needle} встречается {source.count(needle)} раз (ожидание 1 — строка "
            "определения): второй носитель имени или кода разошёлся бы со схемой тихо"
        )
    assert (
        "IntegrityError" in source
    ), "писатель перестал ловить отказ целостности: `23505` из охраны номера до читателя не дошёл"
    assert "diag" in source, (
        "разбор отказа перестал смотреть диагностику драйвера: код состояния и имя ограничения "
        "остались бы одним словом"
    )
    assert "constraint_name" in source, (
        "разбор отказа перестал читать имя ограничения: «повтор номера» и «чужое нарушение» "
        "стали бы одним словом"
    )


def test_носитель_строк_не_читает_второго_положения_ленты_и_имеет_закрытые_импорты() -> None:
    """Ни `pathlib`, ни функций файлового носителя в писателе строк нет.

    Два положения одного правила (`strategy-event/1`) живут независимо: сверки «файл ↔ база»
    этот срез не изобретает (`ADR-095` §6 и §10). Если бы носитель строк звал `read_events`,
    «прочитали из базы» неотлично от «прочитали из файла и сказали, что из базы».
    """
    source = _text(STORE)
    offenders = [needle for needle in STORE_FORBIDDEN_NEEDLES if needle in source]
    assert not offenders, f"в носителе строк появились запрещённые элементы: {offenders}"

    roots = set(_imports_of(STORE))
    unknown = sorted(roots - set(STORE_ALLOWED_IMPORT_ROOTS))
    assert not unknown, (
        f"носитель строк тянет импорт вне закрытого перечня: {unknown} — второй источник правил "
        "(грамматики, числа, чужого слоя) заводится именно так"
    )
    unused = sorted(set(STORE_ALLOWED_IMPORT_ROOTS) - roots)
    assert not unused, (
        f"перечень разрешённых импортов больше не используется: {unused} — его надо переснять "
        "вместе с кодом, а не копить как оправдание"
    )
    assert roots, "у носителя строк вообще нет импортов: разбор документа был бы своим кодом"
    for needle, times in STORE_SINGLETON_LITERALS.items():
        assert source.count(needle) == times, (
            f"литерал {needle} встречается {source.count(needle)} раз (ожидание {times}): "
            "разбор отказа читает константу, а не второе написание того же числа"
        )

    # Обратное направление: слой ленты не знает о базе — иначе у свода появился бы второй источник
    # состояния, а `ADR-091` п. 2 называет ленту единственным носителем.
    assert "strategy_event_store" not in _text(
        LIFECYCLE
    ), "слой ленты начал знать о носителе строк: свод получил бы второй носитель состояния"


# ─── права ───────────────────────────────────────────────────────────────────────────────


def test_права_ленты_названы_реестром_и_двумя_операторами_по_одному_раза() -> None:
    """`APPEND_ONLY_TABLES`, выдача в п. 2.1 и отзыв в п. 4.2: каждый оператор ровно один раз.

    Обязательный шаг после ревизии с новой журнальной таблицей (`AGENTS.md`, `ADR-022` п. 3,
    признак — `op.create_table`) держится тремя местами. Дубль оператора красит проверку так же,
    как снятый: «два отзыва» — это потерянный отзыв, потому что второй относится не к тому разделу.
    """
    assert "strategy_events" in APPEND_ONLY_TABLES, (
        "отношение ленты выпало из реестра append-only: `ADR-051` п. 4 делает реестр единственным "
        "местом, где перечислены такие таблицы"
    )
    sql = _text(ROLES_SQL)
    grant = "GRANT SELECT, INSERT ON TABLE strategy_events TO tbot_app;"
    revoke = (
        "REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE strategy_events "
        "FROM tbot_app;"
    )
    assert sql.count(grant) == 1, (
        f"выдача прав на ленту встречается {sql.count(grant)} раз (ожидание 1): приложение "
        "не сможет опубликовать строку либо получит права вне раздела прав журнала"
    )
    assert sql.count(revoke) == 1, (
        f"отзыв прав на ленту встречается {sql.count(revoke)} раз (ожидание 1): правка рядов "
        "ленты осталась бы разрешена роли приложения, а два отзыва означают, что один "
        "относится не к тому разделу"
    )
    assert (
        sql.count(grant) + sql.count(revoke) >= MIN_TAPE_ROLE_STATEMENTS
    ), f"двух операторов прав стало меньше {MIN_TAPE_ROLE_STATEMENTS}"
    assert "strategy_events_id_seq" not in sql, (
        "роли приложения выдано право на последовательность ленты: номер записи обязана выдавать "
        "база через `INSERT` на таблицу (`ADR-051` п. 3 про `credentials` — тот же порядок)"
    )
    live_named = [path.name for path in (LIVE_ROLES, LIVE_TEST) if "strategy_events" in _text(path)]
    assert live_named, (
        "живая половина перестала измерять права ленты (файлы: "
        f"{sorted(p.name for p in (LIVE_ROLES, LIVE_TEST))}): `42501` на `UPDATE`/`DELETE`/`TRUNCATE` "
        "остался бы обещанием"
    )


def test_реестр_копий_называет_четыре_имени_а_жёсткого_отпечатка_ленты_нет() -> None:
    """Состав копий доказывает структуру ленты, но не её содержимое.

    Жёсткий отпечаток рядов красил бы `COPY_UNUSABLE` на каждой копии, снятой после перехода
    экземпляра, то есть превращал бы норму в ложную аварию (`ADR-035`: жёсткие страховки держат
    структуру и управляемые значения, счётчики строк — `advisory`).
    """
    text = _text(CONTROL_TOML)
    present = [name for name in TAPE_CONTROL_QUERIES if f'[[query]]\nname = "{name}"' in text]
    assert len(present) >= MIN_TAPE_CONTROL_QUERIES, (
        f"в реестре контрольных значений найдено {len(present)} имён ленты из "
        f"{MIN_TAPE_CONTROL_QUERIES}: {present}. Таблицы схемы покрывает проверка "
        "`tests/contract/test_backup_artifacts.py` — без этих имён копия полной базы доказывала "
        "бы структуру без ленты"
    )
    for name, severity in TAPE_CONTROL_QUERIES.items():
        block = text.split(f'name = "{name}"', 1)[1].split("[[query]]", 1)[0]
        assert f'tier = "{severity}"' in block, (
            f"ярус `{name}` — не {severity}: жёсткий счётчик строк ленты красил бы "
            "восстановленную копию при каждом переходе экземпляра"
        )
    guard = text.split('name = "strategy_events_guard_indexes"', 1)[1].split("[[query]]", 1)[0]
    checks = text.split('name = "strategy_events_checks"', 1)[1].split("[[query]]", 1)[0]
    for marker in TAPE_HARD_GUARD_MARKS[:2]:
        assert marker in guard, f"жёсткая охрана индексов перестала называть `{marker}`"
    for marker in TAPE_HARD_GUARD_MARKS[2:]:
        assert marker in checks, f"жёсткая охрана границ ряда перестала называть `{marker}`"

    hard_reading = [
        block
        for block in text.split("[[query]]")
        if 'tier = "hard"' in block and "from strategy_events" in block.lower()
    ]
    assert not hard_reading, (
        "в реестре появился жёсткий запрос, читающий строки ленты: содержимое растёт при каждом "
        "переходе экземпляра, и жёсткий отпечаток рядов означал бы ложную аварию на копии "
        "(`ADR-095` §8)"
    )


# ─── живая и оффлайн половины среза ──────────────────────────────────────────────────────


def test_живая_половина_получает_шаг_а_оффлайн_не_ходит_в_базу() -> None:
    """Шаг job'а `миграции` есть, а оффлайн-файлы не требуют `TBOT_DB_URL`.

    Названная цена разделения половин: если живые проверки не поставить в job, «охрана держит»
    остаётся текстом модели, а если оффлайн-проверки начнут требовать базу — они перестанут
    исполняться на dev-машине и тихо перестанут что-либо проверять.
    """
    ci = _text(CI_YML)
    missing = [mark for mark in LIVE_STEP_MARKS if mark not in ci]
    assert not missing, f"job `миграции` потерял шаг живой половины: {missing}"

    unit = _text(UNIT_TEST)
    assert "TBOT_DB_URL" not in unit, (
        "оффлайн-проверки носителя строк начали требовать живую базу: на dev-машине её нет, "
        "и половина перестала бы исполняться"
    )
    live_probes = len(re.findall(r"^def test_", _text(LIVE_TEST), re.MULTILINE))
    unit_probes = len(re.findall(r"^def test_", unit, re.MULTILINE))
    assert live_probes >= MIN_TAPE_LIVE_PROBES, (
        f"живых проверок {live_probes}, а граница {MIN_TAPE_LIVE_PROBES}: живой остаток "
        "не должен уползать молча"
    )
    assert (
        unit_probes >= MIN_TAPE_UNIT_PROBES
    ), f"оффлайн проверок {unit_probes}, а граница {MIN_TAPE_UNIT_PROBES}"
    named = [name for name in SLICE_TEST_NAMES_095 if f"def {name}" not in unit]
    assert not named, f"проверки среза переименованы или сняты: {named}"
    assert len(SLICE_TEST_NAMES_095) >= MIN_TAPE_SLICE_TEST_NAMES


# ─── оформление ──────────────────────────────────────────────────────────────────────────


def test_оформление_ADR_095_называет_прочтения_и_основания() -> None:
    """Оформление обязано называть слот, охраны, основания отступлений и слова отказа.

    Одиночное упоминание ядра стирается вместе с абзацем, поэтому ядро требует **не реже двух**
    упоминаний (приём `ADR-091` и `ADR-094`).
    """
    assert ADR_095.is_file(), "оформления среза нет"
    text = _text(ADR_095)
    absent = [mark for mark in ADR_095_MARKS if mark not in text]
    assert not absent, f"`ADR-095` не называет: {absent}"
    assert (
        len(ADR_095_MARKS) >= MIN_TAPE_MARKS
    ), f"перечень обязательных отметок усох до {len(ADR_095_MARKS)}"
    thin = [mark for mark in ADR_095_DOUBLE_MARKS if text.count(mark) < 2]
    assert not thin, f"ядро оформления упоминается один раз: {thin}"
    assert len(ADR_095_DOUBLE_MARKS) >= MIN_TAPE_DOUBLE_MARK_COUNT

    missing_words = [word for word in TAPE_ROW_REFUSALS_EXPECTED if word not in text]
    assert not missing_words, (
        f"оформление перестало называть слова отказа: {missing_words} — читатель базы не найдёт, "
        "какой отказ за что отвечает"
    )
    assert len(TAPE_ROW_REFUSALS_EXPECTED) >= MIN_TAPE_ADR_REFUSAL_WORDS
    assert "TAPE_ROW_REFUSALS" in text


def test_границы_оформления_ADR_095_читаются_из_носителя() -> None:
    """Таблица границ обязана называть те же числа, что держат слой и проверки.

    Оформление без машинной сверки чисел — это проза: снятый пол или опущенная строка таблицы
    оставили бы CI зелёным при усохшем правиле (`ADR-094` п. 7, тот же приём).
    """
    text = _text(ADR_095)
    section = text.split(ADR_095_FLOOR_SECTION, 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", section, re.MULTILINE)
    assert rows, f"в оформлении нет таблицы границ раздела {ADR_095_FLOOR_SECTION!r}"
    declared = {name: int(value) for name, value in rows}
    assert (
        len(rows) >= MIN_ADR_095_FLOOR_ROWS
    ), f"строк таблицы границ {len(rows)}, а граница {MIN_ADR_095_FLOOR_ROWS}"
    missing = sorted(set(FLOOR_FORMS_095) - set(declared))
    assert not missing, f"граница не названа в таблице оформления: {missing}"
    extra = sorted(set(declared) - set(FLOOR_FORMS_095))
    assert not extra, f"таблица называет границу вне закрытого перечня проверки: {extra}"
    wrong = []
    for name in FLOOR_FORMS_095:
        holder = getattr(tape_store, name, None)
        if holder is None:
            holder = globals().get(name)
        if holder != declared[name]:
            wrong.append(f"{name}: оформление пишет {declared[name]}, носитель — {holder!r}")
    assert not wrong, "число оформления разъехалось с числом носителя: " + "; ".join(wrong)
