"""Расписание биржи: торговый день, окна сессий, возраст календаря
(`packages/instrument_catalog/schedule.py`).

Срез `R1` задачи `T-203` (`ADR-100` п. 8). Основание приёмки — `docs/tz/12 §12.5` («календарь
торгов берётся из `TradingSchedules`, не хардкод; обновление раз в сутки и при ошибке «нет
торгов»») и `docs/tz/02 §2.6` («локальные «вечные» расписания запрещены»). Форма ряда —
`docs/tz/04 §4.3` (`trading_schedules(...)`), включая `UNIQUE(exchange, day)`.

Что измеряется:

- **рядa нет — это не «нет торгов»**: `CATALOG_SCHEDULE_DAY_NOT_NAMED` отделён от
  `CATALOG_NON_TRADING_DAY` и от отказа `CATALOG_ARG_DAY_OUT_OF_RANGE` (день вне названного
  набором диапазона — ошибка вызова, «спрашивают за пределами принесённого портом»);
- **шесть слов формы ряда** (`SCHEDULE_ROW_SHAPE_REFUSALS`) выставлены поведением: половина
  пары, перевёрнутое окно, торговый день без полному окна, окно при неторговом дне, сессия вне
  границ дня, пересечение основной и вечерней сессий — сводный перечень замкнут проверкой «все
  шесть слов подняты, чужих нет»;
- **границы окон полуоткрыты** `[start, end)`: ровно в `end_ts` торги ряда уже не открыты,
  а момент чужого UTC-дня — отказ, а не «окно закрыто»;
- **потолок суток точный**: 24 ч — свежо, 24 ч + 1 мкс — устарело; `refresh_after` обязан быть
  тем же числом, что и потолок;
- **сигнал события опережает срок** и не зависит от возраста, дубли сигналов сворачиваются,
  неизвестный род сигнала — отказ вызова, а не «сигнала не было»;
- **`UNIQUE(exchange, day)` держится вторым счётом**: набор рядов сверяется числом пар, и дубль
  — отказ ряда, а не «последний ряд важнее».

Чего здесь сознательно нет: «ближайшего разрешённого окна обслуживания» (`§12.5` п. 3 требует
его для UI и относит к разделу консоли), носителя `trading_schedules` (слот Alembic `0014` —
следующий срез), окон через полночь UTC (ряд обязывает оба момента окна лежать в названном дне),
клиента `TradingSchedules`, метрологии, журнала, своего времени и какой-либо календарной
арифметики.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final, cast

import pytest

from packages.instrument_catalog import schedule as layer
from packages.instrument_catalog.guards import (
    CATALOG_ARG_DAY_NOT_DATE,
    CATALOG_ARG_DAY_OUT_OF_RANGE,
    CATALOG_ARG_DAY_RANGE_REVERSED,
    CATALOG_ARG_MOMENT_REVERSED,
    CATALOG_ARG_SIGNAL_UNKNOWN,
    CATALOG_ARG_TEXT_BLANK,
    CATALOG_ROW_DAY_NOT_DATE,
    CATALOG_ROW_FLAG_NOT_BOOL,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_MOMENT_NOT_AWARE,
    CATALOG_ROW_MOMENT_REVERSED,
    CATALOG_ROW_TEXT_BLANK,
    CATALOG_ROW_VALUE_UNKNOWN,
    CATALOG_ROW_WINDOW_HALF_PAIR,
    CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION,
    CatalogDataError,
    CatalogSetupError,
)
from packages.instrument_catalog.schedule import (
    ScheduleFreshness,
    ScheduleRefreshDecision,
    TradingDayVerdict,
    TradingScheduleRow,
    WindowVerdict,
    schedule_freshness,
    schedule_refresh_decision,
    trading_day_verdict,
    window_verdict,
)

DAY: Final = date(2026, 12, 14)
NEXT: Final = date(2026, 12, 15)
PREV: Final = date(2026, 12, 13)
FETCHED: Final = datetime(2026, 12, 14, 6, 0, tzinfo=UTC)
NOW: Final = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def day_moment(hour: int, minute: int = 0) -> datetime:
    return datetime(DAY.year, DAY.month, DAY.day, hour, minute, tzinfo=UTC)


def schedule_row(**changes: object) -> TradingScheduleRow:
    values: dict[str, object] = {
        "exchange": "MOEX",
        "day": DAY,
        "is_trading_day": True,
        "start_ts": day_moment(9),
        "end_ts": day_moment(23),
        "start_main": day_moment(10),
        "end_main": day_moment(17),
        "start_evening": day_moment(19),
        "end_evening": day_moment(23),
    }
    values.update(changes)
    return TradingScheduleRow(**cast("Any", values))


def non_trading_row(day: date = PREV, exchange: str = "MOEX") -> TradingScheduleRow:
    """Неторговый день: окон нет вовсе (`§4.3` держит окна nullable)."""
    return TradingScheduleRow(exchange=exchange, day=day, is_trading_day=False)


ALL_ROWS: Final = (schedule_row(), non_trading_row(PREV))
RANGE: Final = {"first_day": PREV, "last_day": NEXT}


# --- зеркало §4.3 -----------------------------------------------------------------------------


def test_колонки_4_3_переведены_полностью_а_непереведённые_названы_причинами() -> None:
    assert len(layer.SCHEDULE_TZ43_COLUMNS) == 11
    assert len(set(layer.SCHEDULE_TZ43_COLUMNS)) == 11
    assert set(layer.SCHEDULE_TZ43_TO_FIELD) == set(layer.SCHEDULE_TZ43_COLUMNS) - {
        "id",
        "detail",
    }
    # второго словаря написаний нет: колонка называется своим полем
    assert all(column == field for column, field in layer.SCHEDULE_TZ43_TO_FIELD.items())
    assert set(layer.SCHEDULE_TZ43_COLUMNS_UNMODELED) == {"id", "detail"}
    assert set(layer.SCHEDULE_TZ43_COLUMNS_UNMODELED.values()) == set(
        layer.SCHEDULE_UNMODELED_REASONS
    )
    assert len(layer.SCHEDULE_UNMODELED_REASONS) == 2
    for reason in layer.SCHEDULE_UNMODELED_REASONS:
        counted = [v for v in layer.SCHEDULE_TZ43_COLUMNS_UNMODELED.values() if v == reason]
        assert len(counted) == 1, reason
    row_fields = {field.name for field in dataclasses.fields(TradingScheduleRow)}
    assert row_fields == set(layer.SCHEDULE_TZ43_TO_FIELD.values())


def test_пар_окон_три_а_порядок_перебора_от_частного_к_общему() -> None:
    assert len(layer.SCHEDULE_WINDOW_PAIRS) == 3
    assert all(
        len(pair) == 2 and len(set(pair)) == 2 for pair in layer.SCHEDULE_WINDOW_PAIRS.values()
    )
    pair_columns = {c for pair in layer.SCHEDULE_WINDOW_PAIRS.values() for c in pair}
    assert pair_columns <= set(layer.SCHEDULE_TZ43_TO_FIELD.values())
    assert set(layer.SCHEDULE_WINDOW_ORDER) == set(layer.SCHEDULE_WINDOW_PAIRS)
    assert len(layer.SCHEDULE_WINDOW_ORDER) == 3
    assert layer.SCHEDULE_WINDOW_ORDER[:2] == ("основная сессия", "вечерняя сессия")
    assert layer.SCHEDULE_WINDOW_ORDER[-1] == "полная сессия"
    assert set(layer.SCHEDULE_WINDOW_LABELS) == set(layer.SCHEDULE_WINDOW_PAIRS) | {
        layer.SCHEDULE_WINDOW_NONE
    }
    assert layer.SCHEDULE_WINDOW_NONE not in layer.SCHEDULE_WINDOW_PAIRS


def test_окна_ряда_лежат_в_названном_дне_и_окно_через_полночь_названо_границей() -> None:
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(
            start_ts=day_moment(23),
            end_ts=datetime(DAY.year, DAY.month, DAY.day + 1, 4, tzinfo=UTC),
        )
    text = str(caught.value)
    assert CATALOG_ROW_KEY_MISMATCH in text
    assert "через полночь" in text
    assert str(DAY) in text
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(
            start_main=day_moment(23, 30),
            end_main=datetime(NEXT.year, NEXT.month, NEXT.day, 0, 30, tzinfo=UTC),
        )
    text = str(caught.value)
    assert CATALOG_ROW_KEY_MISMATCH in text
    assert "основная сессия" in text
    assert str(DAY) in text
    # сессия вне границ дня — другое слово, и его не следует путать с чужим днём
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(start_main=day_moment(8, 59))
    assert CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(start_ts=day_moment(9), end_ts=None, start_main=None, end_main=None)
    assert CATALOG_ROW_WINDOW_HALF_PAIR in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(start_ts=day_moment(9, 5), end_ts=day_moment(9))
    assert CATALOG_ROW_MOMENT_REVERSED in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(start_ts=day_moment(9).replace(tzinfo=None))
    assert CATALOG_ROW_MOMENT_NOT_AWARE in str(caught.value)


def test_шесть_слов_формы_ряда_выставлены_поведением_и_перечень_замкнут() -> None:
    """Каждое слово `SCHEDULE_ROW_SHAPE_REFUSALS` обязано подниматься своей ветвью ряда.

    Перечень закрытый: если ветвь формы исчезнет, а слово останется объявленным, проверка
    покраснеет, и наоборот — ряд не начнёт называть слово извне перечня.
    """
    probes: tuple[tuple[str, Callable[[], object]], ...] = (
        ("половина пары окна", lambda: schedule_row(start_ts=day_moment(9), end_ts=None)),
        ("перевёрнутое окно", lambda: schedule_row(start_ts=day_moment(20), end_ts=day_moment(9))),
        ("торговый день без полного окна", lambda: schedule_row(start_ts=None, end_ts=None)),
        (
            "окно при неторговом дне",
            lambda: schedule_row(is_trading_day=False, start_ts=None, end_ts=None),
        ),
        (
            "сессия вне границ дня",
            lambda: schedule_row(start_main=day_moment(8), end_main=day_moment(17)),
        ),
        (
            "пересечение основной и вечерней сессий",
            lambda: schedule_row(start_evening=day_moment(16), end_evening=day_moment(23)),
        ),
    )
    words: set[str] = set()
    for title, build in probes:
        with pytest.raises(CatalogDataError) as caught:
            build()
        text = str(caught.value)
        named = [word for word in layer.SCHEDULE_ROW_SHAPE_REFUSALS if word in text]
        assert len(named) == 1, f"{title}: отказ называет {named} ({text})"
        words.add(named[0])
    assert words == set(layer.SCHEDULE_ROW_SHAPE_REFUSALS)
    assert len(layer.SCHEDULE_ROW_SHAPE_REFUSALS) == 6


def test_ряд_не_принимает_неторговый_день_с_половиной_окна_и_чужую_дату() -> None:
    row = non_trading_row(DAY)
    assert row.is_trading_day is False
    assert row.window_at(day_moment(12)) == layer.SCHEDULE_WINDOW_NONE
    # datetime в колонке дня — испорченный ряд, а не отказ вызова
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(day=datetime(2026, 12, 14, 0, 0, tzinfo=UTC))
    assert CATALOG_ROW_DAY_NOT_DATE in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(exchange=" ")
    assert CATALOG_ROW_TEXT_BLANK in str(caught.value)


# --- торговый день ----------------------------------------------------------------------------


def test_рядa_нет_это_не_нет_торгов_и_не_отказ_диапазона() -> None:
    trading = trading_day_verdict(ALL_ROWS, exchange="MOEX", day=DAY, **RANGE)
    assert trading.verdict == layer.CATALOG_TRADING_DAY
    quiet = trading_day_verdict(ALL_ROWS, exchange="MOEX", day=PREV, **RANGE)
    assert quiet.verdict == layer.CATALOG_NON_TRADING_DAY
    missing = trading_day_verdict(ALL_ROWS, exchange="MOEX", day=NEXT, **RANGE)
    assert missing.verdict == layer.CATALOG_SCHEDULE_DAY_NOT_NAMED
    assert missing.day == NEXT
    assert missing.exchange == "MOEX"
    assert len({trading.verdict, quiet.verdict, missing.verdict}) == 3
    assert set(layer.CATALOG_TRADING_DAY_VERDICTS) == {
        trading.verdict,
        quiet.verdict,
        missing.verdict,
    }


def test_за_пределами_принесённого_набора_спрашивать_нельзя() -> None:
    with pytest.raises(CatalogSetupError) as caught:
        trading_day_verdict(ALL_ROWS, exchange="MOEX", day=date(2026, 1, 5), **RANGE)
    assert CATALOG_ARG_DAY_OUT_OF_RANGE in str(caught.value)
    with pytest.raises(CatalogSetupError) as caught:
        trading_day_verdict(ALL_ROWS, exchange="MOEX", day=DAY, first_day=NEXT, last_day=PREV)
    assert CATALOG_ARG_DAY_RANGE_REVERSED in str(caught.value)
    bad_days: tuple[object, ...] = ("2026-12-14", None, 7)
    for bad_day in bad_days:
        with pytest.raises(CatalogSetupError) as caught_day:
            trading_day_verdict(ALL_ROWS, exchange="MOEX", day=cast("date", bad_day), **RANGE)
        assert CATALOG_ARG_DAY_NOT_DATE in str(caught_day.value), f"{bad_day!r}"
    with pytest.raises(CatalogSetupError) as caught:
        trading_day_verdict(ALL_ROWS, exchange=" ", day=DAY, **RANGE)
    assert CATALOG_ARG_TEXT_BLANK in str(caught.value)


def test_дубль_пары_биржа_и_день_это_отказ_ряда_а_не_последний_ряд() -> None:
    doubled = (schedule_row(), non_trading_row(DAY))
    assert doubled[0].day == doubled[1].day
    assert doubled[0].exchange == doubled[1].exchange
    with pytest.raises(CatalogDataError) as caught:
        trading_day_verdict(doubled, exchange="MOEX", day=DAY, **RANGE)
    text = str(caught.value)
    assert CATALOG_ROW_KEY_MISMATCH in text
    assert "UNIQUE(exchange, day)" in text
    assert "рядов 2" in text
    assert "пар 1" in text
    # другая биржа того же дня пары не образует
    other = (schedule_row(), schedule_row(exchange="SPBX"))
    assert trading_day_verdict(other, exchange="SPBX", day=DAY, **RANGE).verdict == (
        layer.CATALOG_TRADING_DAY
    )
    assert trading_day_verdict(other, exchange="MOEX", day=DAY, **RANGE).verdict == (
        layer.CATALOG_TRADING_DAY
    )


def test_вердикт_о_дне_не_несёт_чужих_слов_и_неверную_дату() -> None:
    with pytest.raises(CatalogSetupError):
        TradingDayVerdict(verdict="рабочий", exchange="MOEX", day=DAY)
    with pytest.raises(CatalogDataError):
        TradingDayVerdict(verdict=layer.CATALOG_TRADING_DAY, exchange=" ", day=DAY)
    with pytest.raises(CatalogDataError):
        TradingDayVerdict(
            verdict=layer.CATALOG_TRADING_DAY, exchange="MOEX", day=cast("date", "2026-12-14")
        )


# --- окна сессий ------------------------------------------------------------------------------


def test_границы_окон_полуоткрыты_а_метка_окна_называется() -> None:
    row = schedule_row()
    cases = (
        (day_moment(9), "полная сессия", layer.CATALOG_SCHEDULE_WINDOW_OPEN),
        (day_moment(10), "основная сессия", layer.CATALOG_SCHEDULE_WINDOW_OPEN),
        # 17:00 — граница основной сессии: она уже закрыта, но полный день ещё открыт
        (day_moment(17), "полная сессия", layer.CATALOG_SCHEDULE_WINDOW_OPEN),
        (day_moment(19), "вечерняя сессия", layer.CATALOG_SCHEDULE_WINDOW_OPEN),
        (day_moment(22, 59), "вечерняя сессия", layer.CATALOG_SCHEDULE_WINDOW_OPEN),
        (day_moment(23), layer.SCHEDULE_WINDOW_NONE, layer.CATALOG_SCHEDULE_WINDOW_CLOSED),
        (day_moment(8, 59), layer.SCHEDULE_WINDOW_NONE, layer.CATALOG_SCHEDULE_WINDOW_CLOSED),
    )
    for moment, window, verdict in cases:
        answer = window_verdict(row, moment=moment)
        assert answer.window == window, f"{moment}: {answer.window}"
        assert answer.verdict == verdict, f"{moment}: {answer.verdict}"
    assert window_verdict(row, moment=day_moment(23)).verdict == (
        layer.CATALOG_SCHEDULE_WINDOW_CLOSED
    )
    assert set(layer.CATALOG_WINDOW_VERDICTS) == {
        layer.CATALOG_SCHEDULE_WINDOW_OPEN,
        layer.CATALOG_SCHEDULE_WINDOW_CLOSED,
    }


def test_неторговый_день_отвечает_закрытым_окном_без_метки() -> None:
    answer = window_verdict(non_trading_row(DAY), moment=day_moment(12))
    assert answer.verdict == layer.CATALOG_SCHEDULE_WINDOW_CLOSED
    assert answer.window == layer.SCHEDULE_WINDOW_NONE


def test_момент_чужого_дня_и_наивный_момент_отказывают() -> None:
    row = schedule_row()
    with pytest.raises(CatalogDataError) as caught:
        window_verdict(row, moment=datetime(NEXT.year, NEXT.month, NEXT.day, 12, tzinfo=UTC))
    text = str(caught.value)
    assert CATALOG_ROW_KEY_MISMATCH in text
    assert "не в названном дне" in text
    with pytest.raises(CatalogSetupError):
        window_verdict(row, moment=NOW.replace(tzinfo=None))


def test_каркас_вердикта_об_окне_не_позволяет_разойтись_вердикту_и_метке() -> None:
    with pytest.raises(CatalogDataError) as caught:
        WindowVerdict(
            verdict=layer.CATALOG_SCHEDULE_WINDOW_OPEN,
            window=layer.SCHEDULE_WINDOW_NONE,
            exchange="MOEX",
            day=DAY,
        )
    assert "вердикт и метка окна" in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        WindowVerdict(
            verdict=layer.CATALOG_SCHEDULE_WINDOW_CLOSED,
            window="основная сессия",
            exchange="MOEX",
            day=DAY,
        )
    assert "вердикт и метка окна" in str(caught.value)
    with pytest.raises(CatalogSetupError):
        WindowVerdict(
            verdict=layer.CATALOG_SCHEDULE_WINDOW_OPEN, window="ночная", exchange="MOEX", day=DAY
        )
    with pytest.raises(CatalogSetupError):
        WindowVerdict(verdict="открыто", window="полная сессия", exchange="MOEX", day=DAY)


# --- возраст и сигнал обновления --------------------------------------------------------------


def test_сутки_ровно_и_сутки_с_шагом_в_микросекунду() -> None:
    limit = timedelta(hours=layer.CATALOG_SCHEDULE_MAX_AGE_HOURS)
    fresh = schedule_freshness(fetched_at=FETCHED, now=FETCHED + limit)
    assert fresh.verdict == layer.CATALOG_SCHEDULE_FRESH
    assert fresh.age == limit
    stale = schedule_freshness(fetched_at=FETCHED, now=FETCHED + limit + timedelta(microseconds=1))
    assert stale.verdict == layer.CATALOG_SCHEDULE_STALE_24H
    with pytest.raises(CatalogSetupError) as caught:
        schedule_freshness(fetched_at=NOW, now=FETCHED)
    assert CATALOG_ARG_MOMENT_REVERSED in str(caught.value)
    for naive in (FETCHED.replace(tzinfo=None), None):
        with pytest.raises(CatalogSetupError):
            schedule_freshness(fetched_at=cast("datetime", naive), now=NOW)
        with pytest.raises(CatalogSetupError):
            schedule_freshness(fetched_at=FETCHED, now=cast("datetime", naive))


def test_каркас_возраста_не_позволяет_свести_потолок_или_разойтись_со_словом() -> None:
    limit = timedelta(hours=24)
    with pytest.raises(CatalogDataError) as caught:
        ScheduleFreshness(
            verdict=layer.CATALOG_SCHEDULE_FRESH, age=timedelta(0), max_age=timedelta(0)
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        ScheduleFreshness(
            verdict=layer.CATALOG_SCHEDULE_STALE_24H, age=timedelta(hours=1), max_age=limit
        )
    assert "вердикт и возраст" in str(caught.value)
    with pytest.raises(CatalogSetupError):
        ScheduleFreshness(verdict="жив", age=timedelta(0), max_age=limit)


def test_срок_обновления_тот_же_что_потолок_и_граница_жёсткая() -> None:
    limit = timedelta(hours=24)
    due = schedule_refresh_decision(fetched_at=FETCHED, now=FETCHED + limit)
    assert due.verdict == layer.CATALOG_SCHEDULE_REFRESH_DUE
    assert due.refresh_after == limit
    assert due.age == limit
    early = schedule_refresh_decision(
        fetched_at=FETCHED, now=FETCHED + limit - timedelta(microseconds=1)
    )
    assert early.verdict == layer.CATALOG_SCHEDULE_REFRESH_NOT_DUE
    assert early.age == limit - timedelta(microseconds=1)
    assert set(layer.CATALOG_SCHEDULE_REFRESH_VERDICTS) == {
        due.verdict,
        early.verdict,
        schedule_refresh_decision(
            fetched_at=FETCHED, now=FETCHED, signals=(layer.CATALOG_EVENT_TRADING_MISSING,)
        ).verdict,
    }


def test_сигнал_обновления_опережает_срок_и_не_зависит_от_возраста() -> None:
    signal = (layer.CATALOG_EVENT_TRADING_MISSING,)
    fresh_event = schedule_refresh_decision(
        fetched_at=FETCHED, now=FETCHED + timedelta(minutes=1), signals=signal
    )
    assert fresh_event.verdict == layer.CATALOG_SCHEDULE_REFRESH_BY_EVENT
    assert fresh_event.signals == signal
    assert fresh_event.age is None
    stale_event = schedule_refresh_decision(
        fetched_at=FETCHED, now=FETCHED + timedelta(days=5), signals=signal + signal
    )
    assert stale_event.verdict == layer.CATALOG_SCHEDULE_REFRESH_BY_EVENT
    assert stale_event.signals == signal
    assert set(layer.CATALOG_SCHEDULE_SIGNALS) == {signal[0]}
    with pytest.raises(CatalogSetupError) as caught:
        schedule_refresh_decision(fetched_at=FETCHED, now=NOW, signals=("TRADING_MISSING",))
    assert CATALOG_ARG_SIGNAL_UNKNOWN in str(caught.value)


def test_каркас_решения_об_обновлении_связывает_вердикт_и_сигналы() -> None:
    limit = timedelta(hours=24)
    with pytest.raises(CatalogDataError) as caught:
        ScheduleRefreshDecision(
            verdict=layer.CATALOG_SCHEDULE_REFRESH_BY_EVENT,
            signals=(),
            age=None,
            refresh_after=limit,
        )
    assert "вердикт и сигналы" in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        ScheduleRefreshDecision(
            verdict=layer.CATALOG_SCHEDULE_REFRESH_DUE,
            signals=(layer.CATALOG_EVENT_TRADING_MISSING,),
            age=limit,
            refresh_after=limit,
        )
    assert "вердикт и сигналы" in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        ScheduleRefreshDecision(
            verdict=layer.CATALOG_SCHEDULE_REFRESH_NOT_DUE,
            signals=(),
            age=timedelta(0),
            refresh_after=timedelta(hours=6),
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogSetupError):
        ScheduleRefreshDecision(
            verdict=layer.CATALOG_SCHEDULE_REFRESH_DUE,
            signals=("ЧУЖОЙ СИГНАЛ",),
            age=limit,
            refresh_after=limit,
        )
    with pytest.raises(CatalogSetupError):
        ScheduleRefreshDecision(verdict="пора", signals=(), age=limit, refresh_after=limit)


# --- границы на самом совпадении и снятые ветви отказа (матрица подмен `ADR-100` п. 13) -----


def test_сессия_ровно_на_границах_полного_окна_и_вечерняя_ровно_после_основной_законны() -> None:
    """Подмены `K112`/`K113` (`<` -> `<=`, `>` -> `>=`) и `K116` (`<` -> `<=`) двигают охрану
    «сессия вне полного окна» и «сессии пересеклись» на самое совпадение границ. Окна
    полуоткрыты (`ADR-100` п. 7), поэтому касание — законный ряд: основная сессия начинается
    ровно с началом полного окна, вечерняя — ровно там, где закрылась основная."""
    row = schedule_row(
        start_main=day_moment(9), end_main=day_moment(17), start_evening=day_moment(17)
    )
    assert row.window_at(day_moment(9)) == "основная сессия"
    assert row.window_at(day_moment(16, 59)) == "основная сессия"
    assert row.window_at(day_moment(17)) == "вечерняя сессия"
    assert row.window_at(day_moment(22, 59)) == "вечерняя сессия"
    assert row.window_at(day_moment(23)) == layer.SCHEDULE_WINDOW_NONE


def test_диапазон_дней_из_одного_дня_законен() -> None:
    """Граница «диапазон перевёрнут» — строгая (подмена `K135`: `>` -> `>=`): набор из одного
    дня — законный ответ порта, а перевёрнутый — отдельное слово отказа."""
    answer = trading_day_verdict(ALL_ROWS, exchange="MOEX", day=DAY, first_day=DAY, last_day=DAY)
    assert answer.verdict == layer.CATALOG_TRADING_DAY
    with pytest.raises(CatalogSetupError) as caught:
        trading_day_verdict(ALL_ROWS, exchange="MOEX", day=DAY, first_day=NEXT, last_day=DAY)
    assert CATALOG_ARG_DAY_RANGE_REVERSED in str(caught.value)


def test_начало_окна_другого_дня_отказывается_тем_же_словом_что_и_конец() -> None:
    """Второй счёт дня ряда: подмена `N017` (`0` -> `1`) снимала проверку начала окна, и ряд
    с началом чужого дня проходил. Оба момента окна обязаны лежать в названном дне (`§4.3`)."""
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(start_ts=datetime(PREV.year, PREV.month, PREV.day, 9, tzinfo=UTC))
    assert CATALOG_ROW_KEY_MISMATCH in str(caught.value)
    assert str(DAY) in str(caught.value)  # назван день ряда, а не момент окна


def test_небулев_признак_торговости_отказывается_и_не_нормализуется_молча() -> None:
    """Снятая подменой `X031` запись результата охраны обратно в поле оставляет ряду
    строку вместо флага: `is_trading_day` — булев столбец `§4.3`."""
    with pytest.raises(CatalogDataError) as caught:
        schedule_row(is_trading_day="истина")
    assert CATALOG_ROW_FLAG_NOT_BOOL in str(caught.value)
