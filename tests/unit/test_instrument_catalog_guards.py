"""Два класса отказа и проверки значений (`packages/instrument_catalog/guards.py`).

Срез `R1` задачи `T-203` (`ADR-100` п. 4). Модуль держит единственное место, где слой говорит
«ряд источника испорчен» (`CatalogDataError`) и «вызов слою собран неверно» (`CatalogSetupError`).
Здесь измеряется ровно то, что держит этот модуль, — и в первую очередь **тотальность двух
перечней слов**: каждое объявленное слово обязано выставляться хотя бы одним вызовом, а любой
выставленный слойю отказ обязан быть в перечне. Без этого закрытость перечня — только комментарий.

Проверки:

- **таблица проб покрывает оба перечня целиком** (`CATALOG_ROW_REFUSALS` + `CATALOG_ARG_REFUSALS`):
  снятое слово красит голову, потому что проба на него перестаёт находить вызов;
- **у каждого отказа ровно свой класс**: в тексте отказа ряда нет ни одного слова вызова, и
  наоборот. Иначе дыра в коде слоя читается заказчику как «брокер не прислал данных»;
- **день ряда и день аргумента называются разными словами** (`CATALOG_ROW_DAY_NOT_DATE` против
  `CATALOG_ARG_DAY_NOT_DATE`) — тот же дефект, разный владелец;
- **пол длины `TEXT_MAX_CHARS` измеряется на границе**: 256 знаков проходят, 257 — отказ, и в
  тексте отказа названо само число (приём `ADR-099` п. 6 для `NAME_MAX_CHARS`);
- **флаг, счёт и цена не проходят приведением**: `1`/`"true"` не становятся флагом, `True` не
  становится лотностью, `float` не становится ценой, и в тексте отказа назван фактический тип;
- **`None` отличается от нуля и от пустой строки** — законное «значения нет» проверяется в
  `test_instrument_card.py` вердиктами, а здесь — тем, что `None` не проходит как значение
  обязательной клетки.

Чего здесь сознательно нет: вердиктов задачи («допущен», «устарело») — их держат модули
`card.py`, `admission.py`, `trading_status.py`, `schedule.py`, и их проверки в соответствующих
файлах; обращений к базе и к порту каталога (порта в срезе нет — `ADR-054`).
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Final, cast

import pytest

from packages.instrument_catalog import guards as g
from packages.instrument_catalog.admission import AdmissionCriterion
from packages.instrument_catalog.card import InstrumentCard, refresh_decision
from packages.instrument_catalog.schedule import (
    TradingScheduleRow,
    schedule_freshness,
    trading_day_verdict,
)
from packages.instrument_catalog.trading_status import TradingStatusRow

MOMENT: Final = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
DAY: Final = date(2026, 12, 14)
NAIVE: Final = MOMENT.replace(tzinfo=None)
HOUR: Final = timedelta(hours=1)


def card_row(**changes: object) -> InstrumentCard:
    """Законная карточка и точечная правка одной клетки — приём `row_of` из срезов ленты."""
    base: dict[str, object] = {
        "uid": "9f0f8ac1-0000-4000-8000-000000000001",
        "ticker": "LKOH",
        "class_code": "EQGD",
        "instrument_type": "акция",
        "exchange": "MOEX",
        "real_exchange": "TQBR",
    }
    base.update(changes)
    return InstrumentCard(**cast("Any", base))


def status_row(**changes: object) -> TradingStatusRow:
    base: dict[str, object] = {
        "uid": "9f0f8ac1-0000-4000-8000-000000000001",
        "ts": MOMENT,
        "status": "NORMAL_TRADING",
        "limit_available": True,
        "market_available": True,
    }
    base.update(changes)
    return TradingStatusRow(**cast("Any", base))


def schedule_row(**changes: object) -> TradingScheduleRow:
    """Ряд полного торгового дня: `09:00`–`23:50`, основная сессия `10:00`–`18:50`."""
    base: dict[str, object] = {
        "exchange": "MOEX",
        "day": DAY,
        "is_trading_day": True,
        "start_ts": MOMENT.replace(hour=9),
        "end_ts": MOMENT.replace(hour=23, minute=50),
        "start_main": MOMENT.replace(hour=10),
        "end_main": MOMENT.replace(hour=18, minute=50),
    }
    base.update(changes)
    return TradingScheduleRow(**cast("Any", base))


def _raise(callable_: Callable[[], object]) -> str:
    """Вызывает отказ и возвращает его текст."""
    with pytest.raises(g.CatalogError) as caught:
        callable_()
    return str(caught.value)


def _flag_row(value: object) -> object:
    return g.require_flag(value, where="x")


def _flag_arg(value: object) -> object:
    return g.require_argument_flag(value, where="x")


def _count_probe(value: object) -> object:
    return g.require_positive_count(cast("int", value), where="x")


def _amount_probe(value: object) -> object:
    return g.require_positive_amount(cast("Decimal", value), where="x")


def _moment_probe(value: object) -> object:
    return g.require_moment(cast("datetime", value), where="x", word=g.CATALOG_ROW_MOMENT_NOT_AWARE)


def _pair_probe(halves: tuple[datetime | None, datetime | None]) -> object:
    return g.require_pair(halves[0], halves[1], where="x")


def _raise_object(probe: Callable[[object], object], value: object) -> str:
    with pytest.raises(g.CatalogError) as caught:
        probe(value)
    return str(caught.value)


def _raise_pair(
    probe: Callable[[tuple[datetime | None, datetime | None]], object],
    halves: tuple[datetime | None, datetime | None],
) -> str:
    with pytest.raises(g.CatalogError) as caught:
        probe(halves)
    return str(caught.value)


#: (слово, ожидаемый класс, вызов, который обязан это слово выставить)
PROBES: Final[tuple[tuple[str, type[g.CatalogError], Callable[[], object]], ...]] = (
    # --- слова ряда источника -------------------------------------------------------------
    (
        g.CATALOG_ROW_TEXT_BLANK,
        g.CatalogDataError,
        lambda: g.require_text("  ", where="x", word=g.CATALOG_ROW_TEXT_BLANK),
    ),
    (
        g.CATALOG_ROW_MOMENT_NOT_AWARE,
        g.CatalogDataError,
        lambda: g.require_moment(NAIVE, where="x", word=g.CATALOG_ROW_MOMENT_NOT_AWARE),
    ),
    (
        g.CATALOG_ROW_MOMENT_REVERSED,
        g.CatalogDataError,
        lambda: g.require_pair(MOMENT, MOMENT - HOUR, where="x"),
    ),
    (
        g.CATALOG_ROW_WINDOW_HALF_PAIR,
        g.CatalogDataError,
        lambda: g.require_pair(MOMENT, None, where="x"),
    ),
    (
        g.CATALOG_ROW_COUNT_NOT_POSITIVE,
        g.CatalogDataError,
        lambda: g.require_positive_count(0, where="x"),
    ),
    (
        g.CATALOG_ROW_AMOUNT_NOT_POSITIVE,
        g.CatalogDataError,
        lambda: g.require_positive_amount(Decimal("0"), where="x"),
    ),
    (g.CATALOG_ROW_FLAG_NOT_BOOL, g.CatalogDataError, lambda: g.require_flag(1, where="x")),
    (
        g.CATALOG_ROW_VALUE_UNKNOWN,
        g.CatalogDataError,
        lambda: g.require_known(
            "ЧУЖОЕ", allowed=("A",), where="x", word=g.CATALOG_ROW_VALUE_UNKNOWN
        ),
    ),
    (g.CATALOG_ROW_KEY_MISMATCH, g.CatalogDataError, lambda: card_row().require_uid("другой-uid")),
    (g.CATALOG_ROW_DAY_NOT_DATE, g.CatalogDataError, lambda: g.require_row_day(MOMENT, where="x")),
    (
        g.CATALOG_SCHEDULE_WINDOW_MISSING,
        g.CatalogDataError,
        lambda: schedule_row(start_ts=None, end_ts=None),
    ),
    (
        g.CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY,
        g.CatalogDataError,
        lambda: schedule_row(is_trading_day=False),
    ),
    (
        g.CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION,
        g.CatalogDataError,
        lambda: schedule_row(start_main=MOMENT.replace(hour=8)),
    ),
    (
        g.CATALOG_SCHEDULE_SESSIONS_OVERLAP,
        g.CatalogDataError,
        lambda: schedule_row(
            start_evening=MOMENT.replace(hour=18), end_evening=MOMENT.replace(hour=22)
        ),
    ),
    # --- слова вызова ---------------------------------------------------------------------
    (
        g.CATALOG_ARG_DAY_OUT_OF_RANGE,
        g.CatalogSetupError,
        lambda: trading_day_verdict(
            (),
            exchange="MOEX",
            day=date(2026, 1, 5),
            first_day=date(2026, 1, 6),
            last_day=date(2026, 1, 10),
        ),
    ),
    (
        g.CATALOG_ARG_DAY_RANGE_REVERSED,
        g.CatalogSetupError,
        lambda: trading_day_verdict(
            (),
            exchange="MOEX",
            day=date(2026, 1, 7),
            first_day=date(2026, 1, 10),
            last_day=date(2026, 1, 6),
        ),
    ),
    (g.CATALOG_ARG_DAY_NOT_DATE, g.CatalogSetupError, lambda: g.require_day(MOMENT, where="x")),
    (
        g.CATALOG_ARG_MOMENT_REVERSED,
        g.CatalogSetupError,
        lambda: schedule_freshness(fetched_at=MOMENT, now=MOMENT - HOUR),
    ),
    (
        g.CATALOG_ARG_ORDER_KIND_UNKNOWN,
        g.CatalogSetupError,
        lambda: status_row().flag_for_kind("STOP_LIMIT"),
    ),
    (
        g.CATALOG_ARG_DIMENSION_UNKNOWN,
        g.CatalogSetupError,
        lambda: AdmissionCriterion(dimension="чужой признак", values=("x",)),
    ),
    (
        g.CATALOG_ARG_SIGNAL_UNKNOWN,
        g.CatalogSetupError,
        lambda: refresh_decision(card_row(), now=MOMENT, signals=("чужой род события",)),
    ),
    (g.CATALOG_ARG_FIELD_UNKNOWN, g.CatalogSetupError, lambda: card_row().field_value("чужое")),
    (
        g.CATALOG_ARG_MOMENT_NOT_AWARE,
        g.CatalogSetupError,
        lambda: g.require_argument_moment(NAIVE, where="x"),
    ),
    (g.CATALOG_ARG_TEXT_BLANK, g.CatalogSetupError, lambda: g.require_argument_text("", where="x")),
    (
        g.CATALOG_ARG_VALUES_EMPTY,
        g.CatalogSetupError,
        lambda: AdmissionCriterion(dimension="тип инструмента", values=()),
    ),
    (
        g.CATALOG_ARG_FLAG_NOT_BOOL,
        g.CatalogSetupError,
        lambda: g.require_argument_flag("true", where="x"),
    ),
)


def test_каждое_слово_отказа_выставлено_хотя_бы_одним_вызовом() -> None:
    seen: set[str] = set()
    for word, klass, call in PROBES:
        text = _raise(call)
        assert word in text, f"{word}: отказ не называет своё слово ({text})"
        with pytest.raises(klass):
            call()
        seen.add(word)
    assert seen == {word for word, _, _ in PROBES}


def test_таблица_проб_покрывает_закрытые_перечни_слов_целиком() -> None:
    words = tuple(word for word, _, _ in PROBES)
    assert len(set(words)) == len(words), "в таблице проб есть дубль слова"
    assert set(words) == set(g.CATALOG_ALL_REFUSALS)
    assert len(g.CATALOG_ALL_REFUSALS) == len(g.CATALOG_ROW_REFUSALS) + len(g.CATALOG_ARG_REFUSALS)


def test_перечни_слов_ряда_и_вызова_не_пересекаются_и_именуют_свой_класс() -> None:
    assert not set(g.CATALOG_ROW_REFUSALS) & set(g.CATALOG_ARG_REFUSALS)
    for word in g.CATALOG_ROW_REFUSALS:
        assert word.startswith("CATALOG_ROW_") or word.startswith("CATALOG_SCHEDULE_"), word
    for word in g.CATALOG_ARG_REFUSALS:
        assert word.startswith("CATALOG_ARG_"), word
    for listing in (g.CATALOG_ROW_REFUSALS, g.CATALOG_ARG_REFUSALS, g.CATALOG_ALL_REFUSALS):
        assert isinstance(listing, tuple)
        assert all(isinstance(word, str) for word in listing)
        assert len(set(listing)) == len(listing)


def test_отказ_ряда_не_содержит_слов_вызова_и_наоборот() -> None:
    row_words = set(g.CATALOG_ROW_REFUSALS)
    arg_words = set(g.CATALOG_ARG_REFUSALS)
    for word, klass, call in PROBES:
        text = _raise(call)
        foreign = arg_words if klass is g.CatalogDataError else row_words
        hits = sorted(foreign & {found for found in g.CATALOG_ALL_REFUSALS if found in text})
        assert hits == [], f"{word}: текст отказа называет чужие слова {hits}"
        expected = row_words if klass is g.CatalogDataError else arg_words
        assert word in expected


def test_классы_отказа_разделены_наследованием_а_не_разными_текстами() -> None:
    assert issubclass(g.CatalogDataError, g.CatalogError)
    assert issubclass(g.CatalogSetupError, g.CatalogError)
    assert not issubclass(g.CatalogDataError, g.CatalogSetupError)
    assert not issubclass(g.CatalogSetupError, g.CatalogDataError)
    assert issubclass(g.CatalogError, ValueError)


def test_два_класса_не_перепутываются_при_одном_и_том_же_дефекте_дня() -> None:
    """Один и тот же дефект — `datetime` вместо `date` — у ряда и у вызова называется разными словами."""
    row_text = _raise(lambda: g.require_row_day(MOMENT, where="расписание day"))
    arg_text = _raise(lambda: g.require_day(MOMENT, where="запрос расписания: day"))
    assert g.CATALOG_ROW_DAY_NOT_DATE in row_text
    assert g.CATALOG_ARG_DAY_NOT_DATE in arg_text
    assert g.CATALOG_ARG_DAY_NOT_DATE not in row_text
    assert g.CATALOG_ROW_DAY_NOT_DATE not in arg_text
    # классы тоже разные: ряд отвечает за данные, вызов — за код слоя
    with pytest.raises(g.CatalogDataError):
        g.require_row_day(MOMENT, where="x")
    with pytest.raises(g.CatalogSetupError):
        g.require_day(MOMENT, where="x")


def test_пол_длины_измеряется_на_самой_границе_и_называет_число() -> None:
    ok = "д" * g.TEXT_MAX_CHARS
    assert g.require_text(ok, where="x", word=g.CATALOG_ROW_TEXT_BLANK) == ok
    assert g.require_argument_text(ok, where="x") == ok
    for call, word in (
        (
            lambda: g.require_text(
                "д" * (g.TEXT_MAX_CHARS + 1), where="x", word=g.CATALOG_ROW_TEXT_BLANK
            ),
            g.CATALOG_ROW_TEXT_BLANK,
        ),
        (
            lambda: g.require_argument_text("д" * (g.TEXT_MAX_CHARS + 1), where="x"),
            g.CATALOG_ARG_TEXT_BLANK,
        ),
    ):
        text = _raise(call)
        assert word in text
        assert str(g.TEXT_MAX_CHARS) in text, f"текст отказа не называет границу: {text}"


def test_строка_обрезается_а_не_проходит_с_пробелами_по_краям() -> None:
    assert g.require_text("  LKOH ", where="x", word=g.CATALOG_ROW_TEXT_BLANK) == "LKOH"
    assert g.require_argument_text("  MOEX ", where="x") == "MOEX"


def test_число_не_становится_строкой_а_строка_ряда_называет_тип() -> None:
    text = _raise(lambda: g.require_text(7, where="x", word=g.CATALOG_ROW_TEXT_BLANK))
    assert g.CATALOG_ROW_TEXT_BLANK in text
    assert "int" in text


def test_флаг_ряда_и_флаг_аргумента_не_проходят_приведением() -> None:
    bad_flags: tuple[object, ...] = (1, 0, "true", "", [], None)
    for value in bad_flags:
        row_text = _raise_object(_flag_row, value)
        arg_text = _raise_object(_flag_arg, value)
        assert g.CATALOG_ROW_FLAG_NOT_BOOL in row_text
        assert g.CATALOG_ARG_FLAG_NOT_BOOL in arg_text
        assert type(value).__name__ in row_text, f"{value}: текст не называет тип ({row_text})"
    assert g.require_flag(False, where="x") is False
    assert g.require_argument_flag(True, where="x") is True


def test_лотность_границы_и_ложное_целое() -> None:
    assert g.require_positive_count(1, where="x") == 1
    assert g.require_positive_count(10**12, where="x") == 10**12
    zero_counts: tuple[object, ...] = (0, -1)
    for value in zero_counts:
        text = _raise_object(_count_probe, value)
        assert g.CATALOG_ROW_COUNT_NOT_POSITIVE in text
        assert str(value) in text
    bad_counts: tuple[object, ...] = (True, False, 1.0, Decimal("1"), "1", None)
    for value in bad_counts:
        text = _raise_object(_count_probe, value)
        assert g.CATALOG_ROW_COUNT_NOT_POSITIVE in text
        assert type(value).__name__ in text, f"{value}: текст не называет тип ({text})"


def test_цена_и_шаг_только_положительный_decimal_a_float_назван_типом() -> None:
    assert g.require_positive_amount(Decimal("0.00000001"), where="x") == Decimal("0.00000001")
    assert g.require_optional_amount(None, where="x") is None
    zero_amounts: tuple[object, ...] = (Decimal("0"), Decimal("-0.01"))
    for value in zero_amounts:
        text = _raise_object(_amount_probe, value)
        assert g.CATALOG_ROW_AMOUNT_NOT_POSITIVE in text
    bad_amounts: tuple[object, ...] = (1.0, 1, "1", True)
    for value in bad_amounts:
        text = _raise_object(_amount_probe, value)
        assert g.CATALOG_ROW_AMOUNT_NOT_POSITIVE in text
        assert type(value).__name__ in text, f"{value}: текст не называет тип ({text})"


def test_окно_ряда_либо_обе_половины_либо_ничего() -> None:
    assert g.require_pair(None, None, where="x") is None
    pair = g.require_pair(MOMENT, MOMENT + HOUR, where="x")
    assert pair is not None
    assert pair[0] == MOMENT
    assert pair[1] == MOMENT + HOUR
    # равные границы — законное окно нулевой длины: перевёрнутым оно не считается
    assert g.require_pair(MOMENT, MOMENT, where="x") is not None
    half_pairs: tuple[tuple[datetime | None, datetime | None], ...] = (
        (MOMENT, None),
        (None, MOMENT),
    )
    for halves in half_pairs:
        text = _raise_pair(_pair_probe, halves)
        assert g.CATALOG_ROW_WINDOW_HALF_PAIR in text
    text = _raise(lambda: g.require_pair(MOMENT, MOMENT - timedelta(microseconds=1), where="x"))
    assert g.CATALOG_ROW_MOMENT_REVERSED in text


def test_наивный_момент_отказывается_а_смещение_законно() -> None:
    naive_moments: tuple[object, ...] = (
        NAIVE,
        datetime(2026, 12, 14, 12, 0, tzinfo=timezone(timedelta(0))).replace(tzinfo=None),
    )
    for value in naive_moments:
        text = _raise_object(_moment_probe, value)
        assert g.CATALOG_ROW_MOMENT_NOT_AWARE in text
    wrong_types: tuple[object, ...] = (DAY, "2026-12-14", None)
    for value in wrong_types:
        text = _raise_object(_moment_probe, value)
        assert g.CATALOG_ROW_MOMENT_NOT_AWARE in text
        assert type(value).__name__ in text
    eastern = datetime(2026, 12, 14, 12, 0, tzinfo=timezone(timedelta(hours=5)))
    assert g.require_moment(eastern, where="x", word=g.CATALOG_ROW_MOMENT_NOT_AWARE) == eastern
    assert g.require_optional_moment(None, where="x") is None


def test_известное_значение_из_закрытого_домена_а_чужое_названо_значение() -> None:
    assert (
        g.require_known("A", allowed=("A", "B"), where="x", word=g.CATALOG_ROW_VALUE_UNKNOWN) == "A"
    )
    text = _raise(
        lambda: g.require_known(
            "C ", allowed=("A", "B"), where="x", word=g.CATALOG_ROW_VALUE_UNKNOWN
        )
    )
    assert g.CATALOG_ROW_VALUE_UNKNOWN in text
    assert "(C)" in text
    text = _raise(
        lambda: g.require_known(None, allowed=("A",), where="x", word=g.CATALOG_ROW_VALUE_UNKNOWN)
    )
    assert g.CATALOG_ROW_TEXT_BLANK in text


def test_utc_day_считает_день_в_одном_поясе_а_не_по_наивному_полю() -> None:
    local_late = datetime(2026, 12, 14, 23, 30, tzinfo=timezone(timedelta(hours=5)))
    local_early = datetime(2026, 12, 15, 2, 0, tzinfo=timezone(timedelta(hours=5)))
    assert g.utc_day(local_late) == date(2026, 12, 14)
    assert g.utc_day(local_early) == date(2026, 12, 14)
    assert g.utc_day(MOMENT) == DAY


def test_числа_секунд_в_часе_в_пакете_не_стало_ни_на_один_больше() -> None:
    """`SECONDS_PER_HOUR` срез снял: сравнение возраста ведётся `timedelta`, и переводить часы
    в секунды слою не для чего. Второй независимый счёт — счёт литералов секунд в исходниках."""
    problem: list[str] = []
    for path in sorted(Path(g.__file__).parent.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and node.value in (3600, 86400):
                problem.append(f"{path.name}:{node.lineno}")
    assert problem == [], f"в пакете появились вторые литералы секунд: {problem}"
