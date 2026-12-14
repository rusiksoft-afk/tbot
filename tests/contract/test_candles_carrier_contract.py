"""Контракт носителя строк свечей: слова, числа, перечни, охраны, места отказа и знаки
запросов названы закрытыми реестрами (`ADR-098`).

Приём — `ADR-088`…`ADR-097`: значение держит одна константа носителя, а гейт держит её
**значением**, а не ссылкой на носитель. Матрица подмен текста носителя (`ADR-098` п. 14)
красит CI, если подменённое слово, число, член перечня, знак охраны, место отказа или знак
запроса перестаёт называться реестром. Реестры замкнуты в обе стороны: выпавший элемент красен,
лишний — тоже.
"""

from __future__ import annotations

import ast
import inspect
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Final

import pytest

from packages.storage import candles as carrier
from packages.storage.partitions import MIN_PARTITION_MOMENT

CARRIER_SOURCE: Final = inspect.getsource(carrier)
CARRIER_TREE: Final = ast.parse(CARRIER_SOURCE)

# --- закрытые реестры значений ---------------------------------------------------------------

#: Каждое слово носителя называется ЗНАЧЕНИЕМ; грамматика имени — имя константы, кроме двух
#: исключений (код состояния базы и фраза сервера). Подмена значения красна, а не «уточнена».
CARRIER_WORD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "CANDLE_UID_BLANK",
        "CANDLE_INTERVAL_BLANK",
        "CANDLE_SOURCE_BLANK",
        "CANDLE_NAME_TOO_LONG",
        "CANDLE_MOMENT_NOT_AWARE",
        "CANDLE_MOMENT_BEFORE_FLOOR",
        "CANDLE_PRICE_NOT_DECIMAL",
        "CANDLE_PRICE_NOT_FINITE",
        "CANDLE_PRICE_SCALE_EXCEEDS_COLUMN",
        "CANDLE_PRICE_DIGITS_EXCEED_COLUMN",
        "CANDLE_PRICE_NEGATIVE",
        "CANDLE_RANGE_REVERSED",
        "CANDLE_VOLUME_NOT_INTEGER",
        "CANDLE_VOLUME_NEGATIVE",
        "CANDLE_VOLUME_OUT_OF_BIGINT",
        "CANDLE_FLAG_NOT_BOOLEAN",
        "CANDLE_WRITTEN",
        "CANDLE_REPLACED",
        "CANDLE_KEPT",
        "CANDLE_WRITTEN_NEW_ROW",
        "CANDLE_REPLACED_BY_SOURCE",
        "CANDLE_KEPT_EQUAL_REDELIVERY",
        "CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED",
        "CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN",
        "CANDLE_WRITE_NO_PARTITION",
        "CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED",
        "CANDLE_WRITE_ROW_VANISHED",
        "CANDLE_WRITE_COUNT_DIVERGED",
        "CANDLE_WINDOW_REVERSED",
        "CANDLE_READ_COUNT_UNMEASURED",
    }
)
CARRIER_WORD_EXCEPTIONS: Final[dict[str, str]] = {
    "SQLSTATE_CHECK_VIOLATION": "23514",
    "NO_PARTITION_PHRASE": "no partition of relation",
}

#: Числа колонки `numeric(20,8)`, потолок `bigint`, граница длины имени — измеряются числами.
CARRIER_NUMBER_VALUES: Final[dict[str, int]] = {
    "PRICE_PRECISION_DIGITS": 20,
    "PRICE_SCALE_DIGITS": 8,
    "NAME_MAX_CHARS": 200,
    "BIGINT_MAX": 9_223_372_036_854_775_807,
}

#: Состав перечней — поэлементно: укороченный или переставленный перечень красен (семейство `T`).
CARRIER_REGISTRY_MEMBERS: Final[dict[str, tuple[str, ...]]] = {
    "CANDLE_KEY_COLUMNS": ("uid", "interval", "ts"),
    "CANDLE_PAYLOAD_COLUMNS": (
        "open",
        "high",
        "low",
        "close",
        "volume",
        "is_complete",
        "source",
    ),
    "CANDLE_ROW_REFUSALS": (
        "CANDLE_UID_BLANK",
        "CANDLE_INTERVAL_BLANK",
        "CANDLE_SOURCE_BLANK",
        "CANDLE_NAME_TOO_LONG",
        "CANDLE_MOMENT_NOT_AWARE",
        "CANDLE_MOMENT_BEFORE_FLOOR",
        "CANDLE_PRICE_NOT_DECIMAL",
        "CANDLE_PRICE_NOT_FINITE",
        "CANDLE_PRICE_SCALE_EXCEEDS_COLUMN",
        "CANDLE_PRICE_DIGITS_EXCEED_COLUMN",
        "CANDLE_PRICE_NEGATIVE",
        "CANDLE_RANGE_REVERSED",
        "CANDLE_VOLUME_NOT_INTEGER",
        "CANDLE_VOLUME_NEGATIVE",
        "CANDLE_VOLUME_OUT_OF_BIGINT",
        "CANDLE_FLAG_NOT_BOOLEAN",
    ),
    "CANDLE_WRITE_VERDICTS": ("CANDLE_WRITTEN", "CANDLE_REPLACED", "CANDLE_KEPT"),
    "CANDLE_WRITE_REASONS": (
        "CANDLE_WRITTEN_NEW_ROW",
        "CANDLE_REPLACED_BY_SOURCE",
        "CANDLE_KEPT_EQUAL_REDELIVERY",
        "CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED",
        "CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN",
    ),
    "CANDLE_WRITE_REFUSALS": (
        "CANDLE_WRITE_NO_PARTITION",
        "CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED",
        "CANDLE_WRITE_ROW_VANISHED",
        "CANDLE_WRITE_COUNT_DIVERGED",
    ),
    "CANDLE_READ_REFUSALS": ("CANDLE_WINDOW_REVERSED", "CANDLE_READ_COUNT_UNMEASURED"),
    "CANDLE_ROW_FIELDS": (
        "uid",
        "interval",
        "ts",
        "open",
        "high",
        "low",
        "close",
        "volume",
        "is_complete",
        "source",
    ),
}

#: Какое слово поднимается каким числом мест: снятое место отказа (`X`) и подмена слова на месте
#: (`SREF`) красны, а не молчат. Числа — замер головы среза.
CARRIER_RAISE_COUNTS: Final[dict[str, int]] = {
    "CANDLE_UID_BLANK": 1,
    "CANDLE_INTERVAL_BLANK": 1,
    "CANDLE_SOURCE_BLANK": 1,
    "CANDLE_NAME_TOO_LONG": 1,
    "CANDLE_MOMENT_NOT_AWARE": 2,
    "CANDLE_MOMENT_BEFORE_FLOOR": 1,
    "CANDLE_PRICE_NOT_DECIMAL": 1,
    "CANDLE_PRICE_NOT_FINITE": 1,
    "CANDLE_PRICE_SCALE_EXCEEDS_COLUMN": 1,
    "CANDLE_PRICE_DIGITS_EXCEED_COLUMN": 1,
    "CANDLE_PRICE_NEGATIVE": 1,
    "CANDLE_RANGE_REVERSED": 1,
    "CANDLE_VOLUME_NOT_INTEGER": 1,
    "CANDLE_VOLUME_NEGATIVE": 1,
    "CANDLE_VOLUME_OUT_OF_BIGINT": 1,
    "CANDLE_FLAG_NOT_BOOLEAN": 1,
    "CANDLE_WINDOW_REVERSED": 2,
    "CANDLE_WRITE_ROW_VANISHED": 1,
    "CANDLE_WRITE_COUNT_DIVERGED": 2,
}
CARRIER_GUARD_ERROR_MARKS: Final[tuple[str, ...]] = (
    "raise ValueError(f'причина отказа вне закрытого перечня: {reason!r}')",
    "raise ValueError(f'вердикт записи вне закрытого перечня: {self.verdict!r}')",
    "raise ValueError(f'причина записи вне закрытого перечня: {self.reason!r}')",
    "raise _write_refusal(row, stored_before, error) from error",
)

#: Знаки ветвей: снятая или ослабленная охрана меняет текст условия — и ряд красен.
CARRIER_GUARD_MARKS: Final[frozenset[str]] = frozenset(
    {
        "not isinstance(value, str) or not value.strip()",
        "len(value) > NAME_MAX_CHARS",
        "not isinstance(value, datetime)",
        "value.tzinfo is None or value.utcoffset() is None",
        "value < MIN_PARTITION_MOMENT",
        "isinstance(value, bool) or not isinstance(value, Decimal)",
        "not value.is_finite()",
        "value < 0",
        "isinstance(exponent, int) and -exponent > PRICE_SCALE_DIGITS",
        "digits > PRICE_PRECISION_DIGITS - PRICE_SCALE_DIGITS",
        "isinstance(value, bool) or not isinstance(value, int)",
        "value > BIGINT_MAX",
        "len(returned) > 1",
        "not returned",
        "stored_before is None",
        "stored_after == stored_before",
        "delivered == stored",
        "delivered.is_complete is False",
        "sqlstate == SQLSTATE_CHECK_VIOLATION and NO_PARTITION_PHRASE in message",
        "until_moment <= since_moment",
        "value is None",
        "reason not in CANDLE_ROW_REFUSALS + CANDLE_WRITE_REFUSALS + CANDLE_READ_REFUSALS",
        "self.source is not None",
        "self.low > self.high",
        "self.volume is not None",
        "not isinstance(self.is_complete, bool)",
        "column == 'uid'",
        "column == 'interval'",
        "self.verdict not in CANDLE_WRITE_VERDICTS",
        "self.reason not in CANDLE_WRITE_REASONS",
        "stored_after is None",
    }
)
CARRIER_GUARD_MARK_MIN: Final = 31

#: Ключи разбора отказа базы — второй словарь секретов и чужие имена attrs красны.
CARRIER_ATTRIBUTE_KEYS: Final[frozenset[str]] = frozenset(
    {"diag", "sqlstate", "constraint_name", "message_default", "args"}
)

#: Предикат окна: `>=` у нижней границы и `<` у верхней — полуюинтервал `TZ` §4.4. Знак считается
#: точным текстом узла сравнения (`_key_conditions` и `_window_conditions` дают пару одинаковых
#: сравнений ключа — это измеренное число).
CARRIER_QUERY_MARKS: Final[dict[str, int]] = {
    "CandleRecord.uid == uid": 2,
    "CandleRecord.interval == interval": 2,
    "CandleRecord.ts >= since": 1,
    "CandleRecord.ts < until": 1,
}

#: Тексты, которые сверяются по исходнику (вызовы-обёртки дают неузнаваемый текст узла).
CARRIER_SOURCE_MARKS: Final[dict[str, int]] = {
    "order_by(CandleRecord.ts)": 1,
    "index_elements=list(CANDLE_KEY_COLUMNS)": 1,
    # Разбор отказа базы: код, имя ограничения и сообщение читаются одним способом. Подмена
    # связки `or` на `and` оставила бы отказ без слова причины (`ADR-098` п. 7).
    'str(getattr(error.orig, "sqlstate", "") or "")': 1,
    'str(getattr(diag, "constraint_name", "") or "")': 1,
    'getattr(diag, "message_default", "") or getattr(error.orig, "args", "")': 1,
    # Второй счёт строки: оператор возвращает ряд, а читатель окна превращает строку отношения
    # в ряд слоя. Снятый вызов оставил бы читателю объекты отношения.
    "tuple(_row_from_record(item) for item in records)": 1,
    "select(func.count())": 1,
    ".select_from(CandleRecord)": 1,
    "scalar_one_or_none()": 2,
    "return int(value)": 1,
}

#: Выражения одного оператора `INSERT … ON CONFLICT … DO UPDATE SET … WHERE` называются полным
#: текстом узла: снятая половина правила `WHERE`, чужая половина, другой перечень колонок тела,
#: другое сравнение или `returned[-1]` меняют текст — и ряд красен (`ADR-098` п. 5, п. 7).
CARRIER_EXPRESSION_MARKS: Final[dict[str, int]] = {
    "inserted.on_conflict_do_update(index_elements=list(CANDLE_KEY_COLUMNS), set_={name: "
    "getattr(excluded, name) for name in CANDLE_PAYLOAD_COLUMNS}, where=and_(CandleRecord."
    "is_complete.isnot(True), Tuple(*[getattr(CandleRecord, name) for name in "
    "CANDLE_PAYLOAD_COLUMNS]).is_distinct_from(Tuple(*[getattr(excluded, name) for name in "
    "CANDLE_PAYLOAD_COLUMNS]))))": 1,
    "and_(CandleRecord.is_complete.isnot(True), Tuple(*[getattr(CandleRecord, name) for name "
    "in CANDLE_PAYLOAD_COLUMNS]).is_distinct_from(Tuple(*[getattr(excluded, name) for name in "
    "CANDLE_PAYLOAD_COLUMNS])))": 1,
    "CandleRecord.is_complete.isnot(True)": 1,
    "Tuple(*[getattr(CandleRecord, name) for name in CANDLE_PAYLOAD_COLUMNS])": 1,
    "Tuple(*[getattr(excluded, name) for name in CANDLE_PAYLOAD_COLUMNS])": 1,
    "{name: getattr(excluded, name) for name in CANDLE_PAYLOAD_COLUMNS}": 1,
    "returned[0]": 1,
    "len(returned) > 1": 1,
    "row.as_values()": 1,
}

CARRIER_FORBIDDEN_TOKENS: Final[tuple[str, ...]] = (
    "alembic",
    "subprocess",
    "sessionmaker",
    "create_engine",
    "information_schema.table_privileges",
    "GRANT",
)


# --- разбор носителя -------------------------------------------------------------------------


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
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and node.exc.args:
            word = ast.unparse(node.exc.args[0])
            counts[word] = counts.get(word, 0) + 1
    return counts


def _return_word_counts(tree: ast.Module) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in ast.walk(tree):
        names: list[ast.Name] = []
        if isinstance(node, ast.Return) and node.value is not None:
            names = [sub for sub in ast.walk(node.value) if isinstance(sub, ast.Name)]
        elif isinstance(node, ast.keyword) and node.arg == "reason" and node.value is not None:
            names = [node.value] if isinstance(node.value, ast.Name) else []
        for sub in names:
            if sub.id.startswith("CANDLE_"):
                counts[sub.id] = counts.get(sub.id, 0) + 1
    return counts


def _unparsed_conditions(tree: ast.Module) -> list[str]:
    return [ast.unparse(node.test) for node in ast.walk(tree) if isinstance(node, ast.If)]


def _unparsed_nodes(tree: ast.Module) -> list[str]:
    """Текст каждого узла отдельно: знак считается точным совпадением, а не вхождением, иначе
    любой родительский узел посчитался бы отдельным знаком."""
    return [ast.unparse(node) for node in ast.walk(tree) if not isinstance(node, ast.Module)]


# --- пробы -----------------------------------------------------------------------------------


def test_слова_носителя_названы_значениями() -> None:
    for name in CARRIER_WORD_NAMES:
        assert getattr(carrier, name) == name, f"{name}: значение обязано равняться имени"
    for name, value in CARRIER_WORD_EXCEPTIONS.items():
        assert getattr(carrier, name) == value, f"{name}: значение обязано быть {value!r}"
    measured = set(_module_assign_names(CARRIER_TREE, "str"))
    declared = CARRIER_WORD_NAMES | set(CARRIER_WORD_EXCEPTIONS)
    assert measured == set(declared), (
        f"строковые константы носителя разошлись с реестром: в носителе "
        f"{sorted(measured - declared)}, в реестре {sorted(declared - measured)}"
    )


def test_числа_колонки_и_потолки_называются_значениями() -> None:
    for name, value in CARRIER_NUMBER_VALUES.items():
        assert getattr(carrier, name) == value, f"{name} обязан быть {value}, а не иным числом"
    measured = {
        name: node.value
        for name, node in _module_assign_names(CARRIER_TREE, "int").items()
        if isinstance(node, ast.Constant) and isinstance(node.value, int)
    }
    assert (
        measured == CARRIER_NUMBER_VALUES
    ), f"числовые константы носителя разошлись с реестром: в носителе {measured!r}"


def test_перечни_носителя_сверяются_составами_поэлементно() -> None:
    for name, members in CARRIER_REGISTRY_MEMBERS.items():
        value = tuple(getattr(carrier, name))
        assert value == members, (
            f"{name}: состав {value!r} расходится с реестром {members!r} — перечень укорочен"
            " или переставлен"
        )
    measured = set(_module_assign_names(CARRIER_TREE, "tuple"))
    assert measured == set(CARRIER_REGISTRY_MEMBERS), (
        "перечни носителя разошлись с реестром: в носителе "
        f"{sorted(measured - set(CARRIER_REGISTRY_MEMBERS))}, в реестре "
        f"{sorted(set(CARRIER_REGISTRY_MEMBERS) - measured)}"
    )


def test_места_отказа_названы_словом_и_числом() -> None:
    counts = _raise_word_counts(CARRIER_TREE)
    for word, expected in CARRIER_RAISE_COUNTS.items():
        assert counts.get(word, 0) == expected, (
            f"{word}: число мест отказа {counts.get(word, 0)}, ожидание {expected} — снятое или"
            " добавленное место красит CI"
        )
    unparsed = [ast.unparse(node) for node in ast.walk(CARRIER_TREE) if isinstance(node, ast.Raise)]
    for mark in CARRIER_GUARD_ERROR_MARKS:
        occurrences = sum(1 for text in unparsed if text == mark)
        assert occurrences == 1, (
            f"охрана закрытого перечня {mark!r} встречается {occurrences} раз(а): снятая охрана"
            " красна, а не молчит"
        )


def test_каждое_слово_отказа_выставляется_ветвью() -> None:
    raised = set(_raise_word_counts(CARRIER_TREE))
    returned = set(_return_word_counts(CARRIER_TREE))
    declared = set(
        carrier.CANDLE_ROW_REFUSALS
        + carrier.CANDLE_WRITE_REFUSALS
        + carrier.CANDLE_READ_REFUSALS
        + carrier.CANDLE_WRITE_REASONS
    )
    missing = sorted(declared - (raised | returned))
    assert not missing, f"слова отказа не выставляются ни одной ветвью: {missing}"
    upper = {name for name in raised | returned if name.startswith("CANDLE_")}
    foreign = sorted(
        upper - declared - set(carrier.CANDLE_WRITE_VERDICTS) - set(CARRIER_REGISTRY_MEMBERS)
    )
    assert not foreign, f"вне закрытых перечней используются слова: {foreign}"


def test_знаки_ветвей_сверяются_перечнем_и_полом() -> None:
    marks = _unparsed_conditions(CARRIER_TREE)
    for mark in CARRIER_GUARD_MARKS:
        assert mark in marks, f"ветвь с условием {mark!r} исчезла из носителя"
    foreign = sorted(set(marks) - CARRIER_GUARD_MARKS)
    assert not foreign, f"в носителе появились ветви вне перечня знаков охраны: {foreign}"
    assert len(marks) >= CARRIER_GUARD_MARK_MIN, (
        f"ветвей {len(marks)}, пол {CARRIER_GUARD_MARK_MIN}: снятая ветвь красна даже когда"
        " поведение не меняется"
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
    keys.discard("name")
    assert keys == set(CARRIER_ATTRIBUTE_KEYS), (
        f"ключи `getattr` разошлись с реестром: в носителе {sorted(keys - CARRIER_ATTRIBUTE_KEYS)},"
        f" в реестре {sorted(CARRIER_ATTRIBUTE_KEYS - keys)}"
    )


def test_предикат_окна_и_ключ_конфликта_названы_текстом() -> None:
    texts = _unparsed_nodes(CARRIER_TREE)
    for mark, expected in CARRIER_QUERY_MARKS.items():
        occurrences = sum(1 for text in texts if text == mark)
        assert occurrences == expected, (
            f"знак {mark!r} встречается {occurrences} раз(а), ожидание {expected}: сравнение окна"
            " обязано быть `>=` у нижней границы и `<` у верхней (`TZ` §4.4)"
        )
    for mark, expected in CARRIER_SOURCE_MARKS.items():
        occurrences = CARRIER_SOURCE.count(mark)
        assert occurrences == expected, (
            f"знак {mark!r} встречается {occurrences} раз(а), ожидание {expected}: сортировка"
            " ряда и ключ конфликта обязаны называться текстом"
        )


def test_оператор_записи_и_его_правило_названы_полным_текстом() -> None:
    texts = _unparsed_nodes(CARRIER_TREE)
    for mark, expected in CARRIER_EXPRESSION_MARKS.items():
        occurrences = sum(1 for text in texts if text == mark)
        assert occurrences == expected, (
            f"выражение {mark[:80]!r} встречается {occurrences} раз(а), ожидание {expected}:"
            " половина правила `WHERE`, перечень колонок тела или итог `RETURNING` не имеют права"
            " менять форму молча (`ADR-098` п. 5, п. 7)"
        )


# --- границы измеряются на самой границе ------------------------------------------------------


def _row(
    *,
    uid: str = "TBNK",
    interval: str = "1h",
    ts: datetime = datetime(2026, 1, 1, tzinfo=UTC),
    open_price: Decimal = Decimal("1"),
    high: Decimal = Decimal("2"),
    low: Decimal = Decimal("1"),
    close: Decimal = Decimal("2"),
    volume: int = 10,
    is_complete: bool = True,
) -> carrier.CandleRow:
    return carrier.CandleRow(
        uid=uid,
        interval=interval,
        ts=ts,
        open=open_price,
        high=high,
        low=low,
        close=close,
        volume=volume,
        is_complete=is_complete,
    )


def test_граница_длины_имени_измеряется_на_самой_границе() -> None:
    limit = carrier.NAME_MAX_CHARS
    row = _row(uid="а" * limit)
    assert len(row.uid) == limit
    with pytest.raises(carrier.CandleRowError) as поймано:
        _row(uid="а" * (limit + 1))
    assert поймано.value.reason == carrier.CANDLE_NAME_TOO_LONG


def test_границы_разрядов_цены_измеряются_на_границе_колонки() -> None:
    scale = carrier.PRICE_SCALE_DIGITS
    whole = carrier.PRICE_PRECISION_DIGITS - carrier.PRICE_SCALE_DIGITS
    assert _row(close=Decimal("9" * whole + ".1" + "0" * (scale - 1)))
    with pytest.raises(carrier.CandleRowError) as поймано:
        _row(close=Decimal("9" * (whole + 1) + ".1" + "0" * (scale - 1)))
    assert поймано.value.reason == carrier.CANDLE_PRICE_DIGITS_EXCEED_COLUMN
    assert _row(close=Decimal("1." + "1" * scale))
    with pytest.raises(carrier.CandleRowError) as поймано:
        _row(close=Decimal("1." + "1" * (scale + 1)))
    assert поймано.value.reason == carrier.CANDLE_PRICE_SCALE_EXCEEDS_COLUMN


def test_потолок_объёма_и_пол_момента_измеряются_на_границе() -> None:
    assert _row(volume=carrier.BIGINT_MAX)
    with pytest.raises(carrier.CandleRowError) as поймано:
        _row(volume=carrier.BIGINT_MAX + 1)
    assert поймано.value.reason == carrier.CANDLE_VOLUME_OUT_OF_BIGINT
    assert _row(ts=MIN_PARTITION_MOMENT)
    with pytest.raises(carrier.CandleRowError) as поймано:
        _row(ts=MIN_PARTITION_MOMENT - timedelta(seconds=1))
    assert поймано.value.reason == carrier.CANDLE_MOMENT_BEFORE_FLOOR


def test_носитель_не_содержит_запрещённых_приёмов() -> None:
    for token in CARRIER_FORBIDDEN_TOKENS:
        assert not re.search(
            rf"\b{re.escape(token)}\b", CARRIER_SOURCE
        ), f"носитель строк свечей содержит запрещённый приём {token!r} (`ADR-098` п. 5)"
    assert not re.search(
        r"\bDELETE\b", CARRIER_SOURCE
    ), "носитель не имеет права на `DELETE`: ретенция — снятие партиции (`ADR-098` п. 6)"
