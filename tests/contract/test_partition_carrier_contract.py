"""Контракт переносчика партиций `candles`: слова, числа, перечни, охраны, каталожные запросы и
DDL названы закрытыми реестрами (`ADR-098`).

Приём — `ADR-088`…`ADR-097`: значение держит одна константа носителя, а гейт держит её
**значением**. Матрица подмен текста переносчика (`ADR-098` п. 14) красит CI, если подменённое
слово, число, член перечня, знак охраны, арифметика месяца, текст каталожного запроса или текст
DDL перестаёт называться реестром. Реестры замкнуты в обе стороны.
"""

from __future__ import annotations

import ast
import inspect
import re
from datetime import UTC, datetime
from typing import Final

from packages.storage import partitions as carrier

CARRIER_SOURCE: Final = inspect.getsource(carrier)
CARRIER_TREE: Final = ast.parse(CARRIER_SOURCE)

# --- закрытые реестры значений ---------------------------------------------------------------

PARTITION_WORD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "PARTITION_MOMENT_NOT_AWARE",
        "PARTITION_MOMENT_BEFORE_FLOOR",
        "PARTITION_WINDOW_REVERSED",
        "PARTITION_WINDOW_TOO_WIDE",
        "PARTITION_PERIOD_FORM",
        "PARTITION_IDENTIFIER_FORM",
        "PARTITION_PARENT_NOT_PARTITIONED",
        "PARTITION_PRIVILEGE_DENIED",
        "PARTITION_DDL_UNRECOGNIZED",
        "PARTITION_ATTACH_UNVERIFIED",
        "PARTITION_DETACH_UNKNOWN_PERIOD",
        "PARTITION_DETACH_NOT_EMPTY",
        "PARTITION_DETACH_UNVERIFIED",
        "PARTITION_DROP_NOT_DETACHED",
        "PARTITION_DROP_UNVERIFIED",
    }
)
PARTITION_WORD_VALUES: Final[dict[str, str]] = {
    "SQLSTATE_INSUFFICIENT_PRIVILEGE": "42501",
    "CANDLE_RELATION": "candles",
    "PARTITION_PREFIX": "candles_",
    "PARTITION_CREATED": "PARTITION_CREATED",
    "PARTITION_EXISTS": "PARTITION_EXISTS",
    "PARTITION_DETACHED": "PARTITION_DETACHED",
    "PARTITION_DROPPED": "PARTITION_DROPPED",
}


#: Пол момента и два числа окна — значения измеряются числами, а не ссылкой на константу.
PARTITION_NUMBER_VALUES: Final[dict[str, object]] = {
    "DEFAULT_LOOKAHEAD_MONTHS": 3,
    "MAX_PARTITION_MONTHS_PER_CALL": 480,
}
PARTITION_MOMENT_FLOOR_ISO: Final = "1990-01-01T00:00:00+00:00"

PARTITION_REGISTRY_MEMBERS: Final[dict[str, tuple[str, ...]]] = {
    "PARTITION_REFUSALS": (
        "PARTITION_MOMENT_NOT_AWARE",
        "PARTITION_MOMENT_BEFORE_FLOOR",
        "PARTITION_WINDOW_REVERSED",
        "PARTITION_WINDOW_TOO_WIDE",
        "PARTITION_PERIOD_FORM",
        "PARTITION_IDENTIFIER_FORM",
        "PARTITION_PARENT_NOT_PARTITIONED",
        "PARTITION_PRIVILEGE_DENIED",
        "PARTITION_DDL_UNRECOGNIZED",
        "PARTITION_ATTACH_UNVERIFIED",
        "PARTITION_DETACH_UNKNOWN_PERIOD",
        "PARTITION_DETACH_NOT_EMPTY",
        "PARTITION_DETACH_UNVERIFIED",
        "PARTITION_DROP_NOT_DETACHED",
        "PARTITION_DROP_UNVERIFIED",
    ),
    "PARTITION_VERDICTS": (
        "PARTITION_CREATED",
        "PARTITION_EXISTS",
        "PARTITION_DETACHED",
        "PARTITION_DROPPED",
    ),
}

#: Четыре вердикта читаются позициями одного перечня: второй список вердиктов красен.
PARTITION_VERDICT_INDEX_MARKS: Final[tuple[str, ...]] = (
    "PARTITION_CREATED: Final = PARTITION_VERDICTS[0]",
    "PARTITION_EXISTS: Final = PARTITION_VERDICTS[1]",
    "PARTITION_DETACHED: Final = PARTITION_VERDICTS[2]",
    "PARTITION_DROPPED: Final = PARTITION_VERDICTS[3]",
)

#: Какое слово производится каким числом мест (`X` — снятое место, `SREF` — подмена слова).
#: Считаются все сборки `PartitionError(...)`, включая возврат отказа разбором DDL.
PARTITION_RAISE_COUNTS: Final[dict[str, int]] = {
    "PARTITION_PERIOD_FORM": 5,
    "PARTITION_IDENTIFIER_FORM": 2,
    "PARTITION_WINDOW_REVERSED": 2,
    "PARTITION_MOMENT_NOT_AWARE": 2,
    "PARTITION_MOMENT_BEFORE_FLOOR": 1,
    "PARTITION_PARENT_NOT_PARTITIONED": 3,
    "PARTITION_WINDOW_TOO_WIDE": 1,
    "PARTITION_PRIVILEGE_DENIED": 1,
    "PARTITION_DDL_UNRECOGNIZED": 1,
    "PARTITION_DETACH_NOT_EMPTY": 2,
    "PARTITION_DETACH_UNKNOWN_PERIOD": 2,
    "PARTITION_DETACH_UNVERIFIED": 1,
    "PARTITION_DROP_NOT_DETACHED": 1,
    "PARTITION_DROP_UNVERIFIED": 1,
    "PARTITION_ATTACH_UNVERIFIED": 2,
}
PARTITION_GUARD_ERROR_MARKS: Final[tuple[str, ...]] = (
    "raise ValueError(f'причина отказа вне закрытого перечня: {reason!r}')",
    "raise ValueError(f'вердикт создания партиции вне перечня: {self.verdict!r}')",
    "raise _ddl_refusal(CANDLE_RELATION, name, info.start, info.end, error) from error",
    "raise _ddl_refusal(CANDLE_RELATION, name, start, end, error) from error",
    "raise _ddl_refusal(parent, name, start, end, error) from error",
)

#: Знаки ветвей — полный текст условия. Снятие половины правила, `or` вместо `and`, `is None`
#: вместо `is not None` меняют текст и красят ряд.
PARTITION_GUARD_MARKS: Final[frozenset[str]] = frozenset(
    {
        "not isinstance(period, str) or not _PERIOD_RE.fullmatch(period)",
        "not 1 <= month <= 12",
        "not _IDENTIFIER_RE.fullmatch(name)",
        "not isinstance(name, str) or not _IDENTIFIER_RE.fullmatch(name)",
        "until <= since",
        "not isinstance(value, datetime)",
        "value.tzinfo is None or value.utcoffset() is None",
        "value < MIN_PARTITION_MOMENT",
        "row is None",
        "match is None",
        "start.tzinfo is None",
        "end.tzinfo is None",
        "kind != 'p'",
        "isinstance(look_ahead_months, bool) or not isinstance(look_ahead_months, int)",
        "look_ahead_months < 0",
        "len(periods) > MAX_PARTITION_MONTHS_PER_CALL",
        "pending",
        "sqlstate == SQLSTATE_INSUFFICIENT_PRIVILEGE",
        "value is None",
        "info is None",
        "rows",
        "name in _children_by_name(session, CANDLE_RELATION)",
        "session.execute(text(_TABLE_SQL), {'name': name}).first() is None",
        "session.execute(text(_TABLE_SQL), {'name': name}).first() is not None",
        "reason not in PARTITION_REFUSALS",
        "self.verdict not in (PARTITION_CREATED, PARTITION_EXISTS)",
        "not name.startswith(PARTITION_PREFIX) or not is_child",
        "bounds is None",
        "bounds[0].year != year or bounds[0].month != month",
        "info is not None and info.start == start and (info.end == end)",
        "info.start != start or info.end != end",
    }
)
PARTITION_GUARD_MARK_MIN: Final = 30
#: Дубли знаков — `kind != 'p'`, `name in _children_by_name(...)` и пара `first() is [not] None`
# stand at several places; the registry pins each text at its measured count.
PARTITION_GUARD_MARK_COUNTS: Final[dict[str, int]] = {
    "kind != 'p'": 2,
    "name in _children_by_name(session, CANDLE_RELATION)": 2,
    "session.execute(text(_TABLE_SQL), {'name': name}).first() is None": 1,
    "session.execute(text(_TABLE_SQL), {'name': name}).first() is not None": 1,
    "not isinstance(value, datetime)": 1,
    "value < MIN_PARTITION_MOMENT": 1,
}

#: Каталог читается одним перечнем признаков: `relkind`/`relpartbound`/`inhrelid` — то, чем
#: партиция отличается от обычной таблицы и от чужого ребёнка.
PARTITION_CATALOG_MARKS: Final[dict[str, tuple[str, ...]]] = {
    "_PARENT_SQL": ("pg_class", "pg_namespace", "nspname", "relkind"),
    "_CHILDREN_SQL": ("pg_class", "pg_namespace", "nspname", "pg_get_expr", "relpartbound"),
    "_TABLE_SQL": ("pg_class", "pg_namespace", "nspname", "relname"),
}

#: Тексты DDL и грамматики: `create table … partition of … for values from … to …` — один способ
#: создать партицию, `detach partition` и `drop table` — два разных снятия (`ADR-098` п. 6).
PARTITION_SOURCE_MARKS: Final[dict[str, int]] = {
    'create table if not exists "public"."{name}" partition of "{parent}" ': 1,
    "for values from ('{start.isoformat()}') to ('{end.isoformat()}')": 1,
    'alter table "{CANDLE_RELATION}" detach partition "public"."{name}"': 1,
    'drop table "public"."{name}"': 1,
    "text(": 7,
    "text(_PARENT_SQL)": 1,
    "text(_CHILDREN_SQL)": 1,
    "text(_TABLE_SQL)": 2,
    "text(statement)": 1,
    # Разбор отказа DDL: код состояния и сообщение читаются одним способом (`ADR-098` п. 7).
    'str(getattr(error.orig, "sqlstate", "") or "")': 1,
    'str(getattr(diag, "message_default", "") or "")': 1,
    'getattr(diag, "message_default", "") or ""': 1,
    # Слово «неизвестен» — единственный ответ, когда база не назвала код состояния: подмена
    # связки оставила бы причину без кода и без замены (ряд `B124`).
    "sqlstate or 'неизвестен'": 1,
    # Текст причины обязан называть окно месяца двумя границами: снятый вызов оставил бы
    # отказ словами «месяц» без границ (ряды `X143`).
    'f"число рядов месяца {start.isoformat()}…{end.isoformat()} не прочитано: снятие "': 1,
    'f"DDL партиции `{name}` месяца окна {start.isoformat()}…{end.isoformat()} отклонён "': 1,
}

#: Ключи привязки каталожных запросов — по месту вызова: снятый ключ (`parent_oid`,
#: `name_pattern`, `name`) означал бы запрос без фильтра, а не отказ.
PARTITION_BIND_KEYS: Final[dict[tuple[str, ...], int]] = {
    ("parent",): 1,
    ("parent_oid", "name_pattern"): 1,
    ("name",): 2,
}

#: Арифметика месяца: граница года, шаг месяца, курсор перечня.
PARTITION_EXPRESSION_MARKS: Final[dict[str, int]] = {
    # Запрос числа рядов месяца: полуюинтервал `[начало, конец)` — те же границы, что у партиции.
    "CandleRecord.ts >= start": 1,
    "CandleRecord.ts < end": 1,
    # Границы партиции из каталога приходят без пояса: слой обязан подставить UTC, иначе сравнение
    # с моментом ряда сорвётся на типе, а не на правиле.
    "start.replace(tzinfo=UTC)": 1,
    "end.replace(tzinfo=UTC)": 1,
    "datetime(1990, 1, 1, tzinfo=UTC)": 1,
    "datetime(year, month, 1, tzinfo=UTC)": 1,
    "datetime(year + 1, 1, 1, tzinfo=UTC)": 1,
    "datetime(year, month + 1, 1, tzinfo=UTC)": 1,
    "datetime(since.year, since.month, 1, tzinfo=UTC)": 1,
    "datetime(until.year, until.month, 1, tzinfo=UTC)": 1,
    "list(periods_between(since, until))": 1,
    "month_bounds(periods[-1])": 1,
    "month_bounds(f'{cursor.year:04d}{cursor.month:02d}')": 1,
    # Шаг месяца: курсор обязан прыгать на **правую** границу месяца и останавливаться на её
    # границе. Снятая половина или незакрытый знак превращают вывод месяцев в бесконечный
    # цикл или в лишний месяц — ряд `ADR-098` п. 15 (`X`/`N` у строк 276…279).
    "month_bounds(period)[1]": 1,
    "cursor < last": 1,
}

PARTITION_GRAMMARS: Final[dict[str, str]] = {
    "_PERIOD_RE": "[0-9]{6}",
    "_IDENTIFIER_RE": "[a-z_][a-z0-9_]{0,62}",
    "_BOUND_RE": "FOR VALUES FROM \\('(?P<start>[^']+)'\\) TO \\('(?P<end>[^']+)'\\)",
}

#: Тексты каталожных запросов — тоже строковые константы переносчика: закрытость перечня
#: сравнивается с ними, а их признаки сверяются отдельно.
PARTITION_SQL_CONSTANTS: Final[frozenset[str]] = frozenset(
    {"_PARENT_SQL", "_CHILDREN_SQL", "_TABLE_SQL"}
)
#: Вердикты читаются позициями перечня (`PARTITION_VERDICTS[i]`), а не отдельными литералами.
PARTITION_VERDICTS_DERIVED: Final[frozenset[str]] = frozenset(
    {"PARTITION_CREATED", "PARTITION_EXISTS", "PARTITION_DETACHED", "PARTITION_DROPPED"}
)

PARTITION_ATTRIBUTE_KEYS: Final[frozenset[str]] = frozenset({"diag", "sqlstate", "message_default"})


# --- разбор переносчика ------------------------------------------------------------------------


def _module_assign_names(tree: ast.Module, kind: str) -> dict[str, ast.expr]:
    found: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                found[node.target.id] = node.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    found[target.id] = node.value
    return {name: value for name, value in found.items() if _matches(name, value, kind)}


def _matches(name: str, value: ast.expr, kind: str) -> bool:
    if not name.isupper():
        return False
    if kind == "str":
        return isinstance(value, ast.Constant) and isinstance(value.value, str)
    if kind == "int":
        return (
            isinstance(value, ast.Constant)
            and isinstance(value.value, int)
            and not isinstance(value.value, bool)
        )
    if isinstance(value, (ast.Tuple | ast.List | ast.Set)):
        return True
    return isinstance(value, ast.Call) and ast.unparse(value.func) in {"tuple", "list", "sorted"}


def _raise_word_counts(tree: ast.Module) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "PartitionError" and node.args:
            word = ast.unparse(node.args[0])
            if word.startswith("PARTITION_"):
                counts[word] = counts.get(word, 0) + 1
    return counts


def _unparsed_conditions(tree: ast.Module) -> list[str]:
    return [ast.unparse(node.test) for node in ast.walk(tree) if isinstance(node, ast.If)]


def _unparsed_nodes(tree: ast.Module) -> list[str]:
    return [ast.unparse(node) for node in ast.walk(tree) if not isinstance(node, ast.Module)]


# --- пробы ------------------------------------------------------------------------------------


def test_слова_переносчика_названы_значениями() -> None:
    for name in PARTITION_WORD_NAMES:
        assert getattr(carrier, name) == name, f"{name}: значение обязано равняться имени"
    for name, value in PARTITION_WORD_VALUES.items():
        assert getattr(carrier, name) == value, f"{name}: значение обязано быть {value!r}"
    measured = set(_module_assign_names(CARRIER_TREE, "str"))
    declared = (
        PARTITION_WORD_NAMES
        | PARTITION_SQL_CONSTANTS
        | {"CANDLE_RELATION", "SQLSTATE_INSUFFICIENT_PRIVILEGE"}
    )
    assert measured == declared, (
        f"строковые константы переносчика разошлись с реестром: в переносчике "
        f"{sorted(measured - declared)}, в реестре {sorted(declared - measured)}"
    )
    derived = PARTITION_VERDICTS_DERIVED
    for name in derived:
        assert getattr(carrier, name) in tuple(
            carrier.PARTITION_VERDICTS
        ), f"{name} обязан читаться позицией перечня вердиктов"


def test_пол_момента_и_числа_окна_называются_значениями() -> None:
    assert (
        carrier.MIN_PARTITION_MOMENT.isoformat() == PARTITION_MOMENT_FLOOR_ISO
    ), "пол момента назван датой: сдвинутый пол поднял бы партиции над историческим рядом"
    for name, value in PARTITION_NUMBER_VALUES.items():
        assert getattr(carrier, name) == value, f"{name} обязан быть {value}, а не иным числом"
    measured = {
        name: node.value
        for name, node in _module_assign_names(CARRIER_TREE, "int").items()
        if isinstance(node, ast.Constant) and isinstance(node.value, int)
    }
    assert (
        measured == PARTITION_NUMBER_VALUES
    ), f"числовые константы переносчика разошлись с реестром: {measured!r}"


def test_перечни_переносчика_сверяются_составами_поэлементно() -> None:
    for name, members in PARTITION_REGISTRY_MEMBERS.items():
        assert (
            tuple(getattr(carrier, name)) == members
        ), f"{name}: состав разошёлся с реестром — перечень укорочен или переставлен"
    measured = set(_module_assign_names(CARRIER_TREE, "tuple"))
    assert measured == set(PARTITION_REGISTRY_MEMBERS), (
        "перечни переносчика разошлись с реестром: "
        f"{sorted(measured ^ set(PARTITION_REGISTRY_MEMBERS))}"
    )
    texts = [ast.unparse(node) for node in CARRIER_TREE.body]
    for mark in PARTITION_VERDICT_INDEX_MARKS:
        assert texts.count(mark) == 1, f"вердикт не назван позицией перечня: {mark!r}"


def test_места_отказа_названы_словом_и_числом() -> None:
    counts = _raise_word_counts(CARRIER_TREE)
    for word, expected in PARTITION_RAISE_COUNTS.items():
        assert counts.get(word, 0) == expected, (
            f"{word}: число мест отказа {counts.get(word, 0)}, ожидание {expected} — снятое или"
            " добавленное место красит CI"
        )
    unparsed = [ast.unparse(node) for node in ast.walk(CARRIER_TREE) if isinstance(node, ast.Raise)]
    for mark in PARTITION_GUARD_ERROR_MARKS:
        occurrences = sum(1 for text in unparsed if text == mark)
        assert occurrences == 1, f"охрана закрытого перечня {mark!r} встречается {occurrences} раз"


def test_каждое_слово_отказа_выставляется_ветвью() -> None:
    raised = set(_raise_word_counts(CARRIER_TREE))
    declared = set(carrier.PARTITION_REFUSALS)
    missing = sorted(declared - raised)
    assert not missing, f"слова отказа не выставляются ни одной ветвью: {missing}"
    foreign = sorted(raised - declared)
    assert not foreign, f"вне закрытого перечня поднимаются слова: {foreign}"


def test_знаки_ветвей_сверяются_перечнем_и_полом() -> None:
    marks = _unparsed_conditions(CARRIER_TREE)
    for mark in PARTITION_GUARD_MARKS:
        assert mark in marks, f"ветвь с условием {mark!r} исчезла из переносчика"
    foreign = sorted(set(marks) - PARTITION_GUARD_MARKS)
    assert not foreign, f"в переносчике появились ветви вне перечня знаков охраны: {foreign}"
    assert len(marks) >= PARTITION_GUARD_MARK_MIN, (
        f"ветвей {len(marks)}, пол {PARTITION_GUARD_MARK_MIN}: снятая ветвь красна даже когда"
        " поведение не меняется"
    )
    for mark, expected in PARTITION_GUARD_MARK_COUNTS.items():
        assert (
            marks.count(mark) == expected
        ), f"знак {mark!r} встречается {marks.count(mark)} раз(а), ожидание {expected}"


def test_каталожные_запросы_читаются_одним_перечнем_признаков() -> None:
    for name, marks in PARTITION_CATALOG_MARKS.items():
        sql: str = getattr(carrier, name)
        for mark in marks:
            assert mark in sql, f"{name} больше не читает {mark!r} — каталог распознаётся иначе"
    for name in PARTITION_CATALOG_MARKS:
        assert f"text({name})" in CARRIER_SOURCE, (
            f"каталожный запрос {name} больше не исполняется через `text()` — его место заняла "
            "собранная на месте строка"
        )


def test_тексты_и_грамматики_ddl_названы() -> None:
    for mark, expected in PARTITION_SOURCE_MARKS.items():
        occurrences = CARRIER_SOURCE.count(mark)
        assert occurrences == expected, (
            f"текст {mark!r} встречается {occurrences} раз(а), ожидание {expected}: DDL создания,"
            " отцепления и снятия — разные операции (`ADR-098` п. 6)"
        )
    for name, pattern in PARTITION_GRAMMARS.items():
        assert (
            getattr(carrier, name).pattern == pattern
        ), f"грамматика {name} расходится с реестром: {getattr(carrier, name).pattern!r}"


def test_арифметика_месяца_названа_текстом() -> None:
    texts = _unparsed_nodes(CARRIER_TREE)
    for mark, expected in PARTITION_EXPRESSION_MARKS.items():
        occurrences = sum(1 for text in texts if text == mark)
        assert occurrences == expected, (
            f"арифметика {mark!r} встречается {occurrences} раз(а), ожидание {expected}: граница"
            " года и шаг месяца не имеют права менять форму молча"
        )


def test_ключи_привязки_каталожных_запросов_названы_по_месту_вызова() -> None:
    sites: dict[tuple[str, ...], int] = {}
    for node in ast.walk(CARRIER_TREE):
        if (
            isinstance(node, ast.Call)
            and ast.unparse(node.func) == "session.execute"
            and len(node.args) > 1
            and isinstance(node.args[1], ast.Dict)
        ):
            keys = tuple(key.value for key in node.args[1].keys if isinstance(key, ast.Constant))
            sites[keys] = sites.get(keys, 0) + 1
    assert sites == PARTITION_BIND_KEYS, (
        f"ключи привязки разошлись с реестром: в переносчике {sites!r}, в реестре"
        f" {PARTITION_BIND_KEYS!r} — запрос без ключа привязки считал бы весь каталог"
    )


def test_ключи_разбора_отказа_базы_названы() -> None:
    keys: set[str] = set()
    for node in ast.walk(CARRIER_TREE):
        if (
            isinstance(node, ast.Call)
            and ast.unparse(node.func) == "getattr"
            and len(node.args) > 1
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            keys.add(node.args[1].value)
    assert keys == set(
        PARTITION_ATTRIBUTE_KEYS
    ), f"ключи `getattr` разошлись с реестром: {sorted(keys ^ PARTITION_ATTRIBUTE_KEYS)}"


# --- арифметика месяца измеряется на границах ---------------------------------------------------


def test_граница_года_и_шаг_месяца_измеряются_на_границе() -> None:
    assert carrier.month_bounds("202612") == (
        datetime(2026, 12, 1, tzinfo=UTC),
        datetime(2027, 1, 1, tzinfo=UTC),
    ), "переход через год: граница месяца обязана быть первым числом следующего года"
    assert carrier.month_bounds("202601") == (
        datetime(2026, 1, 1, tzinfo=UTC),
        datetime(2026, 2, 1, tzinfo=UTC),
    )
    assert carrier.period_of(datetime(2026, 12, 31, 23, 59, tzinfo=UTC)) == "202612"
    assert list(
        carrier.periods_between(datetime(2025, 11, 1, tzinfo=UTC), datetime(2026, 2, 1, tzinfo=UTC))
    ) == [
        "202511",
        "202512",
        "202601",
        "202602",
    ], (
        "перечень месяцев обязан переходить через год без пропуска и без повтора: месяц верхней"
        " границы окна входит в перечень (`ADR-098` п. 4)"
    )


def test_потолок_месяцев_за_один_вызов_измеряется_на_границе() -> None:
    limit = carrier.MAX_PARTITION_MONTHS_PER_CALL
    since = datetime(2000, 1, 1, tzinfo=UTC)

    def _month_after(months: int) -> datetime:
        index = since.year * 12 + since.month - 1 + months
        return datetime(index // 12, index % 12 + 1, 1, tzinfo=UTC)

    assert len(carrier.periods_between(since, _month_after(limit - 2))) == limit - 1
    assert len(carrier.periods_between(since, _month_after(limit - 1))) == limit
    assert len(carrier.periods_between(since, _month_after(limit))) == limit + 1, (
        "перечень месяцев обязан расти на границе: само сравнение с потолком заперто знаком"
        " ветви `len(periods) > MAX_PARTITION_MONTHS_PER_CALL` и числом реестра"
    )


def test_переносчик_не_содержит_запрещённых_приёмов() -> None:
    for token in ("alembic", "subprocess", "sessionmaker", "create_engine", "GRANT"):
        assert not re.search(
            rf"\b{re.escape(token)}\b", CARRIER_SOURCE
        ), f"переносчик содержит запрещённый приём {token!r} (`ADR-098` п. 5)"
    assert not re.search(
        r"\binformation_schema\.table_privileges\b", CARRIER_SOURCE
    ), "права читаются отношением каталога, а не `information_schema.table_privileges`"
    assert not re.search(
        r"delete\s+from", CARRIER_SOURCE, re.IGNORECASE
    ), "переносчик не имеет права стирать ряды: снятие месяца — `DETACH` и `DROP` (`ADR-098` п. 6)"
