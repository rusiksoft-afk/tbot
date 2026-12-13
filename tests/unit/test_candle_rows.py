"""Ряд рыночных данных (`packages/storage/candles.py::CandleRow`) — оффлайн-половина границ.

Срез `R1` задачи `T-204` (`ADR-098` п. 4 и п. 5). Проверки исполняются без PostgreSQL: база на
dev-машине нет, живая половина — `tests/integration/test_candles_db.py` в job`е `миграции`.

Здесь измеряются ровно те границы, которые слой держит **сам**, а база не держит или держит
иначе:

- `numeric(20,8)`: восемь знаков после запятой — законно, девять — отказ. База на девять знаков
  **округлила бы** цену молча (`ADR-098` п. 4), поэтому граница обязана быть измерена на самой
  границе, а не описана;
- целая часть цены: двенадцать знаков законны, тринадцать — отказ (то же следствие
  `numeric(20,8)`);
- `volume`: потолок `bigint` законен, на единицу выше — отказ; база ответила бы `22003` без
  имени правила;
- `NaN` и бесконечности: `numeric` их хранит, а `CHECK low <= high` на `NaN` не срабатывает —
  отказ держит только слой;
- момент ряда: с поясом и не раньше `MIN_PARTITION_MOMENT` (пол измерен на самой границе —
  31.12.1989 отказывает, 01.01.1990 проходит); наивный момент база приняла бы, выставив пояс
  соединения, и один и тот же ряд лёг бы в разные партиции;
- `float` в ценах и `bool` в объёме/признаке закрытости: `REQ-storage-02` и §4.4, отказ словом;
- имена ряда (`uid`, `interval`, `source`): пустое — отказ (то же, что CHECK схемы, но раньше и
  словом), граница длины `NAME_MAX_CHARS` измерена на границе (200 проходит, 201 — отказ).

Ряд неизменяем после проверки (`@dataclass(frozen=True)`): отдельная проверка на
`FrozenInstanceError` — правка поля после проверки сделала бы «хранимое значение ≠ переданное»
неотличимой от расхождения с базой.

Чего здесь сознательно нет: обращения к базе, текста SQL, перечней `interval`/`source` (их
держит слой источника, `ADR-098` п. 9) и проверок вердиктов записи (это
`tests/unit/test_candles_store.py`).
"""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Final, cast

import pytest

from packages.storage import candles as carrier
from packages.storage.candles import CandleRow, CandleRowError
from packages.storage.partitions import MIN_PARTITION_MOMENT

MOMENT: Final = datetime(2026, 12, 14, 0, 0, tzinfo=UTC)

#: Исходник носителя: проверка держится деревом модуля, а не порядком вызовов в тесте.
CARRIER_SOURCE: Final = Path(carrier.__file__).read_text(encoding="utf-8")


def row_of(**changes: object) -> CandleRow:
    """Законный ряд и точечная правка одной клетки — приём `row_of` из срезов ленты."""
    base = CandleRow(
        uid="TCSG",
        interval="1d",
        ts=MOMENT,
        open=Decimal("10.00000001"),
        high=Decimal("11.5"),
        low=Decimal("9.25000000"),
        close=Decimal("10.75"),
        volume=1_000,
        is_complete=True,
        source="history_loader",
    )
    return replace(base, **cast("Any", changes)) if changes else base


def refusal_of(**changes: object) -> str:
    """Слово отказа правки: правка обязана отказать и назвать слово из закрытого перечня."""
    with pytest.raises(CandleRowError) as caught:
        row_of(**changes)
    return caught.value.reason


# --- законные значения и границы правил -----------------------------------------------------


def test_законный_ряд_проходит_проверку_и_не_меняется() -> None:
    row = row_of()
    assert row.uid == "TCSG"
    assert row.interval == "1d"
    assert row.as_values().keys() == frozenset(
        carrier.CANDLE_KEY_COLUMNS + carrier.CANDLE_PAYLOAD_COLUMNS
    )
    assert "id" not in row.as_values(), (
        "носитель подаёт в отношение колонку `id`: у ряда рыночных данных её нет, порядок "
        "задаёт ключ (uid, interval, ts)"
    )


def test_граница_знаков_после_запятой_измеряется_на_самой_границе() -> None:
    """Восемь знаков после запятой законны, девять — отказ: база округлила бы цену молча."""
    assert carrier.PRICE_SCALE_DIGITS == 8
    assert row_of(close=Decimal("10.12345678")).close == Decimal("10.12345678")
    assert refusal_of(close=Decimal("10.123456789")) == carrier.CANDLE_PRICE_SCALE_EXCEEDS_COLUMN
    # Нули справа длину экспоненты не портят: значение не меняется, и отказ был бы шумом.
    assert row_of(close=Decimal("10.10000000")).close == Decimal("10.1")


def test_граница_целой_части_цены_измеряется_на_самой_границе() -> None:
    """Двенадцать знаков целой части законны, тринадцать — отказ (`numeric(20,8)`)."""
    assert carrier.PRICE_PRECISION_DIGITS - carrier.PRICE_SCALE_DIGITS == 12
    assert row_of(high=Decimal("123456789012.12345678")).high == Decimal("123456789012.12345678")
    assert refusal_of(high=Decimal("1234567890123.12345678")) == (
        carrier.CANDLE_PRICE_DIGITS_EXCEED_COLUMN
    )


def test_потолок_объёма_измеряется_на_самом_потолке() -> None:
    assert row_of(volume=carrier.BIGINT_MAX).volume == carrier.BIGINT_MAX
    assert refusal_of(volume=carrier.BIGINT_MAX + 1) == carrier.CANDLE_VOLUME_OUT_OF_BIGINT
    assert row_of(volume=0).volume == 0, "нулевой объём законен: «торгов не было» — значение"
    assert refusal_of(volume=-1) == carrier.CANDLE_VOLUME_NEGATIVE
    assert refusal_of(volume=True) == carrier.CANDLE_VOLUME_NOT_INTEGER
    assert refusal_of(volume=1_000.5) == carrier.CANDLE_VOLUME_NOT_INTEGER


def test_пустой_объём_остаётся_пустым_а_не_нулём() -> None:
    """`volume` пустой остаётся пустым (§4.4: у части инструментов объёма нет)."""
    assert row_of(volume=None).volume is None
    assert row_of(volume=None).as_values()["volume"] is None


def test_перевёрнутый_диапазон_цен_отказывается_на_границе_равенства() -> None:
    assert (
        row_of(low=Decimal("5"), high=Decimal("5")).low
        == row_of(low=Decimal("5"), high=Decimal("5")).high
    )
    assert refusal_of(low=Decimal("5.01"), high=Decimal("5")) == carrier.CANDLE_RANGE_REVERSED


def test_нулевая_цена_законна_а_отрицательная_нет() -> None:
    assert row_of(open=Decimal("0")).open == Decimal("0")
    assert refusal_of(open=Decimal("-0.01")) == carrier.CANDLE_PRICE_NEGATIVE


def test_вещественный_тип_в_цене_отказывается() -> None:
    """`REQ-storage-02`: `float` — не «другой тип», а уже округлённое значение."""
    assert refusal_of(close=10.75) == carrier.CANDLE_PRICE_NOT_DECIMAL
    assert refusal_of(close=True) == carrier.CANDLE_PRICE_NOT_DECIMAL


@pytest.mark.parametrize("плохое", [Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity")])
def test_неконечное_значение_цены_отказывается_словом(плохое: Decimal) -> None:
    """`numeric` хранит `NaN`, а `CHECK low <= high` на нём не срабатывает — отказ держит слой."""
    assert refusal_of(close=плохое) == carrier.CANDLE_PRICE_NOT_FINITE
    assert refusal_of(high=плохое) == carrier.CANDLE_PRICE_NOT_FINITE


def test_признак_закрытости_обязан_быть_булевым() -> None:
    assert refusal_of(is_complete=1) == carrier.CANDLE_FLAG_NOT_BOOLEAN
    assert refusal_of(is_complete="true") == carrier.CANDLE_FLAG_NOT_BOOLEAN
    assert (
        row_of(is_complete=False).is_complete is False
    ), "незакрытая свеча — законное значение: её принимает писатель потоковых рядов"


def test_момент_ряда_обязан_быть_с_поясом() -> None:
    naive = datetime.fromisoformat("2026-12-14T00:00:00")
    assert refusal_of(ts=naive) == carrier.CANDLE_MOMENT_NOT_AWARE
    assert refusal_of(ts="2026-12-14T00:00:00+00:00") == carrier.CANDLE_MOMENT_NOT_AWARE
    assert row_of(ts=datetime(2026, 12, 14, 3, 0, tzinfo=UTC)).ts.hour == 3


def test_пол_момента_измеряется_на_самом_поле() -> None:
    """31.12.1989 отказывает, 01.01.1990 проходит: пол общий с носителями партиций."""
    assert refusal_of(ts=datetime(1989, 12, 31, 23, 59, tzinfo=UTC)) == (
        carrier.CANDLE_MOMENT_BEFORE_FLOOR
    )
    assert row_of(ts=MIN_PARTITION_MOMENT).ts == MIN_PARTITION_MOMENT
    импортируемые = {
        alias.name
        for node in ast.parse(CARRIER_SOURCE).body
        if isinstance(node, ast.ImportFrom) and node.module == "packages.storage.partitions"
        for alias in node.names
    }
    assert (
        "MIN_PARTITION_MOMENT" in импортируемые
    ), "носитель строк ввёл собственный пол момента: одно число у двух держателей (`ADR-098`)"


def test_момент_ошибки_разрядности_называется_полом() -> None:
    """1 700 000 000 микросекунд, прочитанных как секунды, — ряд 1970-го года."""
    assert refusal_of(ts=datetime(1970, 1, 20, tzinfo=UTC)) == carrier.CANDLE_MOMENT_BEFORE_FLOOR


@pytest.mark.parametrize(
    ("клетка", "слово"),
    [
        ("uid", "CANDLE_UID_BLANK"),
        ("interval", "CANDLE_INTERVAL_BLANK"),
        ("source", "CANDLE_SOURCE_BLANK"),
    ],
)
def test_пустое_имя_ряда_отказывается_своим_словом(клетка: str, слово: str) -> None:
    """Ключевые имена не принимают пустоту и не-строку; `source` принимает пустоту, но не пробелы."""
    пустые = ("", "   ", None, 7) if клетка != "source" else ("", "   ", 7)
    for пустое in пустые:
        assert refusal_of(**{клетка: пустое}) == getattr(carrier, слово)


def test_source_пустым_остаётся_но_не_пустой_строкой() -> None:
    assert row_of(source=None).source is None
    assert refusal_of(source=" ") == carrier.CANDLE_SOURCE_BLANK


def test_граница_длины_имени_измеряется_на_границе() -> None:
    assert row_of(uid="a" * carrier.NAME_MAX_CHARS).uid == "a" * carrier.NAME_MAX_CHARS
    assert refusal_of(uid="a" * (carrier.NAME_MAX_CHARS + 1)) == carrier.CANDLE_NAME_TOO_LONG
    assert refusal_of(interval="1" * (carrier.NAME_MAX_CHARS + 1)) == carrier.CANDLE_NAME_TOO_LONG


def test_ряд_неизменяем_после_проверки() -> None:
    """Правка готового ряда отказывает: проверка и запись идут одним рядом.

    Правка идёт `setattr` по ссылке типа `object`, а имя поля держится переменной:
    подавление типов не заводится (`scripts/count_suppressions.py`), проверке неизменяемости
    это не мешает.
    """
    поле = "high"
    ряд: object = row_of()
    with pytest.raises(FrozenInstanceError):
        setattr(ряд, поле, Decimal("1"))


def test_равные_ряды_совпадают_а_разные_нет() -> None:
    """Сверка «строка не менялась» держится равенством ряда, а не сравнением полей на месте."""
    assert row_of() == row_of()
    assert row_of(close=Decimal("10.76")) != row_of()
    assert row_of(is_complete=False) != row_of()
    assert row_of(volume=None) != row_of(
        volume=0
    ), "пустой объём неотличим от нуля: подмена «значения нет» нулём прячет находку источника"
    assert len({row_of(), row_of()}) == 1, "ряд используется как ключ сравнения — hash обязан быть"


def test_repr_называет_ключ_и_закрытие_но_не_весь_набор_цен() -> None:
    текст = repr(row_of())
    assert "TCSG" in текст
    assert "1d" in текст
    assert "close=" in текст
    assert (
        "open=" not in текст
    ), "`repr` ряда выкладывает весь набор цен в публичный артефакт прогонов (`ADR-019`)"


# --- закрытость перечней причин -------------------------------------------------------------


def test_перечни_причин_не_пересекаются_и_каждое_слово_уникально() -> None:
    наборы = {
        "ряд": carrier.CANDLE_ROW_REFUSALS,
        "запись": carrier.CANDLE_WRITE_REFUSALS,
        "чтение": carrier.CANDLE_READ_REFUSALS,
    }
    for имя, набор in наборы.items():
        assert len(set(набор)) == len(набор), f"{имя}: слово отказа в перечне встречается дважды"
    плоский = (
        carrier.CANDLE_ROW_REFUSALS + carrier.CANDLE_WRITE_REFUSALS + carrier.CANDLE_READ_REFUSALS
    )
    assert len(set(плоский)) == len(
        плоский
    ), "одно слово отказа в двух наборах: причина перестаёт отвечать на вопрос «где отказать»"


def test_отказ_с_неизвестным_словом_не_собирается() -> None:
    """Ветвь «причина вне перечня» достижима: иначе закрытость держится только текстом."""
    with pytest.raises(ValueError, match="причина отказа вне закрытого перечня"):
        CandleRowError("CANDLE_NEW_REASON_ON_PLACE", "проверка закрытости перечня")


def test_ни_одна_константа_причины_не_остаётся_невостребованной() -> None:
    """Каждое слово перечня обязано выставляться хотя бы одной ветвью носителя.

    Разбор — по дереву (`X: Final = "СЛОВО"` и вызов `CandleRowError(СЛОВО, …)`). Приём
    `HELPER_OUTCOMES` (`ADR-085` п. 12): слово, которое не выставляет ни одна ветвь, — мёртвая
    запись в перечне, а снятая ветвь отказа иначе остаётся зелёной.
    """
    tree = ast.parse(CARRIER_SOURCE)
    слова = set(
        carrier.CANDLE_ROW_REFUSALS + carrier.CANDLE_WRITE_REFUSALS + carrier.CANDLE_READ_REFUSALS
    )
    константы: set[str] = set()
    for node in ast.walk(tree):
        target: ast.expr | None
        value: ast.expr | None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign):
            target, value = (node.targets[0] if node.targets else None), node.value
        else:
            continue
        if (
            isinstance(target, ast.Name)
            and isinstance(value, ast.Constant)
            and value.value in слова
        ):
            константы.add(target.id)
    assert len(константы) == len(слова), (
        f"{len(слова) - len(константы)} слов отказа собраны литералом, а не константой: перечень "
        "и текст отказа расходятся молча"
    )

    поднимаемые: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and getattr(node.func, "id", "") == "CandleRowError"
            and node.args
            and isinstance(node.args[0], ast.Name)
        ):
            поднимаемые.add(node.args[0].id)
    мёртвые = sorted(константы - поднимаемые)
    assert not мёртвые, f"это слово не выставляет ни одна ветвь отказа: {мёртвые}"


def test_конечность_проверяется_до_сравнения_цен() -> None:
    """Порядок ветвей: `NaN` обязан называться неконечным, а не «перевёрнутым диапазоном».

    Иначе читатель искал бы сломанный ряд с `low > high`, а не сломанное значение цены: при
    `low = NaN` сравнение `low > high` не истинно, и без проверки конечности ряд с `NaN`
    прошёл бы как «ограничение диапазона не сработало».
    """
    assert refusal_of(low=Decimal("NaN"), high=Decimal("5")) == carrier.CANDLE_PRICE_NOT_FINITE
    assert refusal_of(low=Decimal("4"), high=Decimal("NaN")) == carrier.CANDLE_PRICE_NOT_FINITE
