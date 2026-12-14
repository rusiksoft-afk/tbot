"""Расписание торгов биржи: торговый день, окна сессий, возраст календаря
(`docs/tz/12 §12.5`, `docs/tz/04 §4.3`, `ADR-100`, `T-203` `R1`).

Модуль отвечает на два вопроса раздела «Часовые пояса, календарь, торговые окна»: «Календарь
торгов берётся из `TradingSchedules` (не хардкод), обновление раз в сутки (и при ошибке «нет
торгов»)» и «`ensure_partitions` и `daily_digest` привязаны к календарю, а не к «20:00 каждый
день»». Из этого правила следует самая жёсткая половина слоя: **локальных «вечных» расписаний
нет** (`docs/tz/02 §2.6`, строка таблицы «Переход на летнее/зимнее время, смена расписания»:
«расписание только из API (`TradingSchedules`), локальные «вечные» расписания запрещены»).
Поэтому в пакете нет `calendar`, `zoneinfo`, `weekday()`/`isocalendar()`, `date.fromordinal` и
никакой календарной арифметики: ответ о торговом дне даёт только ряд `trading_schedules`,
принесённый портом. Проверка держится гейтом этого среза.

Второе следствие того же правила: **ряда нет — это не «нет торгов»**. Если расписания названного
дня в наборе нет, вердикт — `CATALOG_SCHEDULE_DAY_NOT_NAMED`, а не `CATALOG_NON_TRADING_DAY`:
перевёрнутый случай заставил бы планировщик молча пропустить торговый день. Тот же приём, что
у `CATALOG_ARG_DAY_OUT_OF_RANGE` в `guards.py`.

Форма ряда повторяет `docs/tz/04 §4.3` (`trading_schedules(id, exchange text, day date,
is_trading_day bool, start_ts, end_ts, start_main, end_main, start_evening, end_evening,
detail jsonb, UNIQUE(exchange, day))`) — `SCHEDULE_TZ43_COLUMNS` и `SCHEDULE_TZ43_TO_FIELD`.
Две колонки в слой не переведены и названы отдельно (`SCHEDULE_TZ43_COLUMNS_UNMODELED`): `id` —
суррогатный ключ носителя, а не значение календаря; `detail jsonb` — произвольный payload,
разбора которого в ТЗ нет. `UNIQUE(exchange, day)` держит слой вторым счётом: набор рядов
сверяется числом пар «биржа + день», и дубль — отказ ряда, а не «последний ряд важнее».

Границы окон замкнуты четырьмя словами: торговый день без полного окна, окно при неторговом
дне, окно сессии вне полного окна, пересечение основной и вечерней сессий. Первые два —
следствие пары `is_trading_day` и nullable-окон `§4.3`; вторые два — механика: одна секунда не
может принадлежать двум сессиям, а `start_ts`/`end_ts` названы разделом границами дня.

Чего здесь сознательно нет: «ближайшего разрешённого окна обслуживания» (`§12.5` п. 3 требует
его для UI, а для этого нужно носителем стать отношение `trading_schedules` и поиск по
нескольким дням — это следующий срез и `§9.3` п. 18), клиринговых пауз инструментов стратегии
(носителя значения в `§4.3` нет), метода `TradingSchedules` и клиента брокера (`ADR-054`),
носителя отношения (слот Alembic `0014` — следующий срез), журнала, метрологии, базы, сети и
своего времени: `now`, `fetched_at` и `moment` приходят параметрами.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from types import MappingProxyType
from typing import Final

from packages.instrument_catalog.guards import (
    CATALOG_ARG_DAY_OUT_OF_RANGE,
    CATALOG_ARG_DAY_RANGE_REVERSED,
    CATALOG_ARG_MOMENT_REVERSED,
    CATALOG_ARG_SIGNAL_UNKNOWN,
    CATALOG_ARG_TEXT_BLANK,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_MOMENT_REVERSED,
    CATALOG_ROW_TEXT_BLANK,
    CATALOG_ROW_VALUE_UNKNOWN,
    CATALOG_ROW_WINDOW_HALF_PAIR,
    CATALOG_SCHEDULE_SESSIONS_OVERLAP,
    CATALOG_SCHEDULE_WINDOW_MISSING,
    CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY,
    CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION,
    CatalogDataError,
    CatalogSetupError,
    require_argument_moment,
    require_day,
    require_flag,
    require_pair,
    require_row_day,
    require_text,
    utc_day,
)

# --- зеркало §4.3 ----------------------------------------------------------------------------

#: Колонки `trading_schedules(...)` из `docs/tz/04 §4.3` в порядке строки ТЗ.
SCHEDULE_TZ43_COLUMNS: Final[tuple[str, ...]] = (
    "id",
    "exchange",
    "day",
    "is_trading_day",
    "start_ts",
    "end_ts",
    "start_main",
    "end_main",
    "start_evening",
    "end_evening",
    "detail",
)

#: Колонка -> поле слоя. Имена совпадают: второго словаря написаний слой не заводит.
SCHEDULE_TZ43_TO_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {column: column for column in SCHEDULE_TZ43_COLUMNS if column not in ("id", "detail")}
)

CATALOG_COLUMN_CARRIER_KEY: Final = "CATALOG_COLUMN_CARRIER_KEY"
CATALOG_COLUMN_PAYLOAD_UNPARSED: Final = "CATALOG_COLUMN_PAYLOAD_UNPARSED"

#: Причины, по которым колонка `§4.3` не стала полем слоя: закрытый перечень, и каждое слово
#: выставлено ровно одной колонкой. `id` — суррогатный ключ носителя, а не значение календаря;
#: `detail` — payload произвольной формы, разбора которого в ТЗ нет.
SCHEDULE_UNMODELED_REASONS: Final[tuple[str, ...]] = (
    CATALOG_COLUMN_CARRIER_KEY,
    CATALOG_COLUMN_PAYLOAD_UNPARSED,
)

#: Колонка -> причина отсутствия поля слоя.
SCHEDULE_TZ43_COLUMNS_UNMODELED: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "id": CATALOG_COLUMN_CARRIER_KEY,
        "detail": CATALOG_COLUMN_PAYLOAD_UNPARSED,
    }
)

#: Три пары окон ряда. Имена пар переведены из колонок `§4.3` (`start_ts`/`end_ts`,
#: `start_main`/`end_main`, `start_evening`/`end_evening`) — это единственные окна, которые
#: раздел называет.
SCHEDULE_WINDOW_PAIRS: Final[MappingProxyType[str, tuple[str, str]]] = MappingProxyType(
    {
        "полная сессия": ("start_ts", "end_ts"),
        "основная сессия": ("start_main", "end_main"),
        "вечерняя сессия": ("start_evening", "end_evening"),
    }
)

#: Порядок перебора окон при поиске: от частного к общему. Иначе полное окно накрывало бы
#: основную и вечернюю сессии, и метка сессии не выставлялась бы вовсе.
SCHEDULE_WINDOW_ORDER: Final[tuple[str, ...]] = (
    "основная сессия",
    "вечерняя сессия",
    "полная сессия",
)

#: Четвёртая метка: момент не попал ни в одно окно. Она обязана называться словом, иначе
#: «нет окна» выглядела бы пустым значением.
SCHEDULE_WINDOW_NONE: Final = "нет сессии"

SCHEDULE_WINDOW_LABELS: Final[tuple[str, ...]] = (
    "полная сессия",
    "основная сессия",
    "вечерняя сессия",
    SCHEDULE_WINDOW_NONE,
)

#: Потолок возраста календаря: `docs/tz/12 §12.5` — «обновление раз в сутки». Число названо
#: в часах, поэтому переводит его то же `timedelta(hours=…)`, что и остальные возрастные
#: границы пакета.
CATALOG_SCHEDULE_MAX_AGE_HOURS: Final = 24

#: Событие обновления календаря из той же строки `§12.5` («и при ошибке «нет торгов»»). Рода
#: «инструмент не найден/недоступен» (`§3.5`) к расписанию не относятся: они про карточку,
#: и расширять перечень «на всякий случай» слой не вправе.
CATALOG_EVENT_TRADING_MISSING: Final = "CATALOG_EVENT_TRADING_MISSING"

CATALOG_SCHEDULE_SIGNALS: Final[tuple[str, ...]] = (CATALOG_EVENT_TRADING_MISSING,)

# --- вердикты -------------------------------------------------------------------------------

CATALOG_TRADING_DAY: Final = "CATALOG_TRADING_DAY"
CATALOG_NON_TRADING_DAY: Final = "CATALOG_NON_TRADING_DAY"
CATALOG_SCHEDULE_DAY_NOT_NAMED: Final = "CATALOG_SCHEDULE_DAY_NOT_NAMED"
CATALOG_SCHEDULE_WINDOW_OPEN: Final = "CATALOG_SCHEDULE_WINDOW_OPEN"
CATALOG_SCHEDULE_WINDOW_CLOSED: Final = "CATALOG_SCHEDULE_WINDOW_CLOSED"
CATALOG_SCHEDULE_FRESH: Final = "CATALOG_SCHEDULE_FRESH"
CATALOG_SCHEDULE_STALE_24H: Final = "CATALOG_SCHEDULE_STALE_24H"
CATALOG_SCHEDULE_REFRESH_BY_EVENT: Final = "CATALOG_SCHEDULE_REFRESH_BY_EVENT"
CATALOG_SCHEDULE_REFRESH_DUE: Final = "CATALOG_SCHEDULE_REFRESH_DUE"
CATALOG_SCHEDULE_REFRESH_NOT_DUE: Final = "CATALOG_SCHEDULE_REFRESH_NOT_DUE"

CATALOG_TRADING_DAY_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_TRADING_DAY,
    CATALOG_NON_TRADING_DAY,
    CATALOG_SCHEDULE_DAY_NOT_NAMED,
)
CATALOG_WINDOW_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_SCHEDULE_WINDOW_OPEN,
    CATALOG_SCHEDULE_WINDOW_CLOSED,
)
CATALOG_SCHEDULE_FRESHNESS_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_SCHEDULE_FRESH,
    CATALOG_SCHEDULE_STALE_24H,
)
CATALOG_SCHEDULE_REFRESH_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_SCHEDULE_REFRESH_BY_EVENT,
    CATALOG_SCHEDULE_REFRESH_DUE,
    CATALOG_SCHEDULE_REFRESH_NOT_DUE,
)

#: Слова, которыми ряд описывает свою форму. Каждое выставлено ровно одной ветвью
#: `TradingScheduleRow.__post_init__`, и сводный перечень держит гейт.
SCHEDULE_ROW_SHAPE_REFUSALS: Final[tuple[str, ...]] = (
    CATALOG_ROW_WINDOW_HALF_PAIR,
    CATALOG_ROW_MOMENT_REVERSED,
    CATALOG_SCHEDULE_WINDOW_MISSING,
    CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY,
    CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION,
    CATALOG_SCHEDULE_SESSIONS_OVERLAP,
)


@dataclass(frozen=True)
class TradingScheduleRow:
    """Ряд расписания биржи — зеркало `docs/tz/04 §4.3` (`trading_schedules`).

    Форма ряда проверяется при создании: половина пары окна, перевёрнутое окно, окно при
    неторговом дне, сессия вне границ дня и пересечение сессий не доезжают до планировщика.
    """

    exchange: str
    day: date
    is_trading_day: bool
    start_ts: datetime | None = None
    end_ts: datetime | None = None
    start_main: datetime | None = None
    end_main: datetime | None = None
    start_evening: datetime | None = None
    end_evening: datetime | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "exchange",
            require_text(self.exchange, where="расписание exchange", word=CATALOG_ROW_TEXT_BLANK),
        )
        object.__setattr__(self, "day", require_row_day(self.day, where="расписание day"))
        object.__setattr__(
            self,
            "is_trading_day",
            require_flag(self.is_trading_day, where="расписание is_trading_day"),
        )
        windows: dict[str, tuple[datetime, datetime] | None] = {}
        for label, (first, last) in SCHEDULE_WINDOW_PAIRS.items():
            start = getattr(self, first)
            end = getattr(self, last)
            pair = require_pair(start, end, where=f"расписание {label}")
            if pair is not None and (utc_day(pair[0]) != self.day or utc_day(pair[1]) != self.day):
                raise CatalogDataError(
                    f"расписание {label}: {CATALOG_ROW_KEY_MISMATCH} "
                    f"(оба момента окна обязаны быть в названном дне {self.day}; "
                    "окно через полночь UTC этим срезом не поддерживается — `ADR-100` п. 7)"
                )
            windows[label] = pair
        full = windows["полная сессия"]
        if self.is_trading_day and full is None:
            raise CatalogDataError(
                f"расписание {self.exchange} {self.day}: {CATALOG_SCHEDULE_WINDOW_MISSING}"
            )
        if not self.is_trading_day and any(pair is not None for pair in windows.values()):
            raise CatalogDataError(
                f"расписание {self.exchange} {self.day}: "
                f"{CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY}"
            )
        if full is not None:
            for label in ("основная сессия", "вечерняя сессия"):
                pair = windows[label]
                if pair is None:
                    continue
                if pair[0] < full[0] or pair[1] > full[1]:
                    raise CatalogDataError(
                        f"расписание {self.exchange} {self.day} {label}: "
                        f"{CATALOG_SCHEDULE_WINDOW_OUTSIDE_SESSION}"
                    )
            main = windows["основная сессия"]
            evening = windows["вечерняя сессия"]
            if main is not None and evening is not None and evening[0] < main[1]:
                raise CatalogDataError(
                    f"расписание {self.exchange} {self.day}: {CATALOG_SCHEDULE_SESSIONS_OVERLAP}"
                )

    def window_at(self, moment: datetime) -> str:
        """Окно, которому принадлежит момент; `SCHEDULE_WINDOW_NONE` — не принадлежит ни одному.

        Сравнение ведётся только по моментам: календарной арифметики в пакете нет (`docs/tz/02
        §2.6`), поэтому «окно дня» здесь ровно то, что названо колонками ряда. Окно
        полуоткрытое — `[start, end)`, как в `ADR-048` (границы периода) и `ADR-098` (окно
        чтения): ровно в `end_ts` торги этого ряда уже не открыты, и граница держится пробой.
        """
        for label in SCHEDULE_WINDOW_ORDER:
            first, last = SCHEDULE_WINDOW_PAIRS[label]
            start = getattr(self, first)
            end = getattr(self, last)
            if start is None or end is None:
                continue
            if start <= moment < end:
                return label
        return SCHEDULE_WINDOW_NONE


@dataclass(frozen=True)
class TradingDayVerdict:
    """Торговый день или нет; отсутствие ряда названо отдельно от «нет торгов»."""

    verdict: str
    exchange: str
    day: date

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_TRADING_DAY_VERDICTS:
            raise CatalogSetupError(f"TradingDayVerdict: {CATALOG_ROW_VALUE_UNKNOWN}")
        if not self.exchange.strip():
            raise CatalogDataError(f"TradingDayVerdict: {CATALOG_ROW_TEXT_BLANK}")
        object.__setattr__(self, "day", require_row_day(self.day, where="TradingDayVerdict"))


@dataclass(frozen=True)
class WindowVerdict:
    """Принадлежит ли момент окну ряда, и какому именно окну."""

    verdict: str
    window: str
    exchange: str
    day: date

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_WINDOW_VERDICTS:
            raise CatalogSetupError(f"WindowVerdict: {CATALOG_ROW_VALUE_UNKNOWN}")
        if self.window not in SCHEDULE_WINDOW_LABELS:
            raise CatalogSetupError(f"WindowVerdict: {CATALOG_ROW_VALUE_UNKNOWN} (окно)")
        open_state = self.verdict == CATALOG_SCHEDULE_WINDOW_OPEN
        if open_state == (self.window == SCHEDULE_WINDOW_NONE):
            raise CatalogDataError(
                f"WindowVerdict: {CATALOG_ROW_KEY_MISMATCH} (вердикт и метка окна)"
            )


@dataclass(frozen=True)
class ScheduleFreshness:
    """Возраст календаря против потолка в сутки (`§12.5`)."""

    verdict: str
    age: timedelta
    max_age: timedelta

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_SCHEDULE_FRESHNESS_VERDICTS:
            raise CatalogSetupError(f"ScheduleFreshness: {CATALOG_ROW_VALUE_UNKNOWN}")
        if self.max_age != timedelta(hours=CATALOG_SCHEDULE_MAX_AGE_HOURS):
            raise CatalogDataError(f"ScheduleFreshness: {CATALOG_ROW_VALUE_UNKNOWN} (потолок)")
        stale = self.verdict == CATALOG_SCHEDULE_STALE_24H
        if stale != (self.age > self.max_age):
            raise CatalogDataError(
                f"ScheduleFreshness: {CATALOG_ROW_KEY_MISMATCH} (вердикт и возраст)"
            )


@dataclass(frozen=True)
class ScheduleRefreshDecision:
    """Обновлять ли календарь: по событию «нет торгов», по сроку или ещё рано."""

    verdict: str
    signals: tuple[str, ...]
    age: timedelta | None
    refresh_after: timedelta

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_SCHEDULE_REFRESH_VERDICTS:
            raise CatalogSetupError(f"ScheduleRefreshDecision: {CATALOG_ROW_VALUE_UNKNOWN}")
        for signal in self.signals:
            if signal not in CATALOG_SCHEDULE_SIGNALS:
                raise CatalogSetupError(
                    f"ScheduleRefreshDecision: {CATALOG_ROW_VALUE_UNKNOWN} (сигнал {signal})"
                )
        if self.refresh_after != timedelta(hours=CATALOG_SCHEDULE_MAX_AGE_HOURS):
            raise CatalogDataError(f"ScheduleRefreshDecision: {CATALOG_ROW_VALUE_UNKNOWN} (срок)")
        by_event = self.verdict == CATALOG_SCHEDULE_REFRESH_BY_EVENT
        if by_event != bool(self.signals):
            raise CatalogDataError(
                f"ScheduleRefreshDecision: {CATALOG_ROW_KEY_MISMATCH} (вердикт и сигналы)"
            )


# --- проверки -------------------------------------------------------------------------------


def trading_day_verdict(
    rows: tuple[TradingScheduleRow, ...],
    *,
    exchange: str,
    day: date,
    first_day: date,
    last_day: date,
) -> TradingDayVerdict:
    """Торговый ли день назван рядом расписания (`§12.5`: календарь только из API).

    Диапазон `first_day`/`last_day` — границы названного набора рядов: день вне названного
    диапазона — **отказ вызова** `CATALOG_ARG_DAY_OUT_OF_RANGE`, потому что «спрашивают за
    пределами того, что принес порт» неотлично от «ряда нет». День внутри диапазона, но без
    ряда, — вердикт `CATALOG_SCHEDULE_DAY_NOT_NAMED`.
    """
    asked_exchange = _require_exchange(exchange, where="запрос расписания")
    asked_day = require_day(day, where="запрос расписания: day")
    start = require_day(first_day, where="запрос расписания: first_day")
    finish = require_day(last_day, where="запрос расписания: last_day")
    if start > finish:
        raise CatalogSetupError(
            f"запрос расписания: {CATALOG_ARG_DAY_RANGE_REVERSED} ({start} > {finish})"
        )
    if asked_day < start or asked_day > finish:
        raise CatalogSetupError(
            f"запрос расписания: {CATALOG_ARG_DAY_OUT_OF_RANGE} "
            f"({asked_day} вне [{start}, {finish}])"
        )
    keys = {(row.exchange, row.day) for row in rows}
    if len(keys) != len(rows):
        raise CatalogDataError(
            f"расписание: {CATALOG_ROW_KEY_MISMATCH} "
            f"(§4.3 держит UNIQUE(exchange, day), а рядов {len(rows)}, пар {len(keys)})"
        )
    for row in rows:
        if row.exchange == asked_exchange and row.day == asked_day:
            verdict = CATALOG_TRADING_DAY if row.is_trading_day else CATALOG_NON_TRADING_DAY
            return TradingDayVerdict(verdict=verdict, exchange=row.exchange, day=row.day)
    return TradingDayVerdict(
        verdict=CATALOG_SCHEDULE_DAY_NOT_NAMED, exchange=asked_exchange, day=asked_day
    )


def window_verdict(row: TradingScheduleRow, *, moment: datetime) -> WindowVerdict:
    """Открыто ли окно торгов названного ряда в названный момент.

    Момент обязан относиться к тому же UTC-дню, что и день ряда: ряд отвечает за свой день
    (`UNIQUE(exchange, day)`), и чужой момент — отказ ряда, а не «окно закрыто».
    """
    asked = require_argument_moment(moment, where="окно расписания: moment")
    if utc_day(asked) != row.day:
        raise CatalogDataError(
            f"расписание {row.exchange} {row.day}: {CATALOG_ROW_KEY_MISMATCH} "
            f"(момент {utc_day(asked)} не в названном дне)"
        )
    window = row.window_at(asked)
    if not row.is_trading_day:
        if window != SCHEDULE_WINDOW_NONE:
            raise CatalogDataError(
                f"расписание {row.exchange} {row.day}: "
                f"{CATALOG_SCHEDULE_WINDOW_ON_NON_TRADING_DAY}"
            )
        return WindowVerdict(
            verdict=CATALOG_SCHEDULE_WINDOW_CLOSED,
            window=SCHEDULE_WINDOW_NONE,
            exchange=row.exchange,
            day=row.day,
        )
    verdict = (
        CATALOG_SCHEDULE_WINDOW_OPEN
        if window != SCHEDULE_WINDOW_NONE
        else CATALOG_SCHEDULE_WINDOW_CLOSED
    )
    return WindowVerdict(verdict=verdict, window=window, exchange=row.exchange, day=row.day)


def schedule_freshness(*, fetched_at: datetime, now: datetime) -> ScheduleFreshness:
    """Жив ли календарь: `§12.5` даёт сутки, сравнение точное, без округления."""
    fetched = require_argument_moment(fetched_at, where="расписание: fetched_at")
    moment = require_argument_moment(now, where="расписание: now")
    if fetched > moment:
        raise CatalogSetupError(
            f"расписание: {CATALOG_ARG_MOMENT_REVERSED} (замер позже момента запроса)"
        )
    limit = timedelta(hours=CATALOG_SCHEDULE_MAX_AGE_HOURS)
    age = moment - fetched
    verdict = CATALOG_SCHEDULE_STALE_24H if age > limit else CATALOG_SCHEDULE_FRESH
    return ScheduleFreshness(verdict=verdict, age=age, max_age=limit)


def schedule_refresh_decision(
    *, fetched_at: datetime, now: datetime, signals: tuple[str, ...] = ()
) -> ScheduleRefreshDecision:
    """Пора ли обновлять календарь (`§12.5`: раз в сутки и при ошибке «нет торгов»).

    Неизвестный род сигнала — отказ вызова: опечатка в имени события не должна выглядеть
    «сигнала не было» и молча не откладывать обновление.
    """
    freshness = schedule_freshness(fetched_at=fetched_at, now=now)
    limit = timedelta(hours=CATALOG_SCHEDULE_MAX_AGE_HOURS)
    named: list[str] = []
    for signal in signals:
        if signal not in CATALOG_SCHEDULE_SIGNALS:
            raise CatalogSetupError(f"сигнал расписания: {CATALOG_ARG_SIGNAL_UNKNOWN} ({signal})")
        if signal not in named:
            named.append(signal)
    if named:
        return ScheduleRefreshDecision(
            verdict=CATALOG_SCHEDULE_REFRESH_BY_EVENT,
            signals=tuple(named),
            age=None,
            refresh_after=limit,
        )
    verdict = (
        CATALOG_SCHEDULE_REFRESH_DUE if freshness.age >= limit else CATALOG_SCHEDULE_REFRESH_NOT_DUE
    )
    return ScheduleRefreshDecision(
        verdict=verdict, signals=(), age=freshness.age, refresh_after=limit
    )


def _require_exchange(exchange: str, *, where: str) -> str:
    """Биржа запроса обязана быть названа: пустая строка — отказ вызова, а не «рядов нет»."""
    if not isinstance(exchange, str) or not exchange.strip():
        raise CatalogSetupError(f"{where}: {CATALOG_ARG_TEXT_BLANK}")
    return exchange.strip()


__all__ = [
    "CATALOG_COLUMN_CARRIER_KEY",
    "CATALOG_COLUMN_PAYLOAD_UNPARSED",
    "CATALOG_EVENT_TRADING_MISSING",
    "CATALOG_NON_TRADING_DAY",
    "CATALOG_SCHEDULE_DAY_NOT_NAMED",
    "CATALOG_SCHEDULE_FRESH",
    "CATALOG_SCHEDULE_FRESHNESS_VERDICTS",
    "CATALOG_SCHEDULE_MAX_AGE_HOURS",
    "CATALOG_SCHEDULE_REFRESH_BY_EVENT",
    "CATALOG_SCHEDULE_REFRESH_DUE",
    "CATALOG_SCHEDULE_REFRESH_NOT_DUE",
    "CATALOG_SCHEDULE_REFRESH_VERDICTS",
    "CATALOG_SCHEDULE_SIGNALS",
    "CATALOG_SCHEDULE_STALE_24H",
    "CATALOG_SCHEDULE_WINDOW_CLOSED",
    "CATALOG_SCHEDULE_WINDOW_OPEN",
    "CATALOG_TRADING_DAY",
    "CATALOG_TRADING_DAY_VERDICTS",
    "CATALOG_WINDOW_VERDICTS",
    "SCHEDULE_ROW_SHAPE_REFUSALS",
    "SCHEDULE_TZ43_COLUMNS",
    "SCHEDULE_TZ43_COLUMNS_UNMODELED",
    "SCHEDULE_TZ43_TO_FIELD",
    "SCHEDULE_UNMODELED_REASONS",
    "SCHEDULE_WINDOW_LABELS",
    "SCHEDULE_WINDOW_NONE",
    "SCHEDULE_WINDOW_ORDER",
    "SCHEDULE_WINDOW_PAIRS",
    "ScheduleFreshness",
    "ScheduleRefreshDecision",
    "TradingDayVerdict",
    "TradingScheduleRow",
    "WindowVerdict",
    "schedule_freshness",
    "schedule_refresh_decision",
    "trading_day_verdict",
    "window_verdict",
]
