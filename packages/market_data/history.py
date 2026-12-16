"""Range-загрузка истории свечей поверх носителя чекпойнтов и носителя строк свечей.

Слой исполняет `TZ §3.7`: `GetCandlesHistory` возвращает за один ответ **не более** установленного
лимита, поэтому произвольный диапазон `[from_ts, to_ts)` раскладывается в последовательность окон,
каждое окно доставляется портом источника, а шаг чекпойнта охраняет база. Отношение `history_jobs`
и его переходы — `ADR-099`; строки свечей и предикат «закрытую не понижать» — `ADR-098`; окно
партиций наводит переносчик `ADR-108`. Это срез `R2` задачи `T-206` (`ADR-109`).

Границы слоя названы здесь, а не подменяются кодом:

- **Клиента брокера нет** (`ADR-054`), и заглушки слой не заводит: источник окон — обязательный
  порт `CandleWindowSource`, который подаёт вызывающий слой. Порт отвечает на одно окно и ничего
  не знает о чекпойнтах; чекпойнт двигает только носитель базы.
- **Бюджет `§3.2` и ретраи с экспоненциальной задержкой у слоя их нет**: в слое нет ни сна, ни
  источника времени, ни бакетов — у носителя бюджета своя политика (`ADR-055`), а повтор
  прерванного диапазона — повторный вызов загрузчика, продолжаемый с чекпойнта. Числа лимитов
  `§3.7` живут здесь **одним** носителем: ширину окна планируешь по `INTERVAL_BROKER_LIMITS`
  и `INTERVAL_SECONDS`, а не по догадке о скорости источника.
- **Глубина выборки `§3.7` («1min — до 1 дня, 15min — до 3 недель, hour — до 3 месяцев,
  day — до 6 лет, month — до 10 лет») — вне зоны слоя**: это возрастное ограничение источника
  данных, а не планировщика окон; второго перечня глубин здесь нет намеренно. Окно диапазона
  может лежать в далёком прошлом — это решение вызывающего слоя и живого клиента брокера
  (`ADR-054`), а не обещание загрузчика.
- **Правило закрытой свечи держит носитель строк** (`ADR-098`): загрузчик считает исходы доставки
  и не решает, какое написание ряда достовернее.
- **Окно партиций наводит не загрузчик**: ряд в месяц вне наведённого окна останавливает загрузку
  словом носителя `CANDLE_WRITE_NO_PARTITION`; починку партиции загрузчик не подменяет тихой
  потерей ряда.

Роды отказа различаются основанием, как у носителей (`ADR-098`, `ADR-099`): `HistorySetupError`
означает «к загрузчику обратились неверно» и поднимается до всякого обращения к базе; отказ
источника, дефект ответа источника и отказ носителя строк — **названная остановка**: она записывает
строку задания в `failed` со словом причины, откатывает незакрытое окно и возвращается отчётом, а
не исключением: прерванный диапазон обязан продолжаться с чекпойнта, и вызывающий слой обязан
узнать об остановке из отчёта. Остановка **состояния** (нас опередил другой держатель строки)
строку не правит вовсе — состояние изменил не мы.

Выравнивание моментов по сетке интервала слоем **не** проверяется: торговые разрывы законны
(`§3.5`, TradingGate), а ровная сетка — правило датасета бэктеста (`ADR-088`), не носителя
источника. Это названная граница, а не пропуск.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Final, Protocol

from sqlalchemy.orm import Session

from packages.storage.candles import (
    CANDLE_KEPT,
    CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED,
    CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN,
    CANDLE_KEPT_EQUAL_REDELIVERY,
    CANDLE_REPLACED,
    CANDLE_WRITE_REFUSALS,
    CANDLE_WRITTEN,
    CandleRow,
    CandleRowError,
    CandleWriteOutcome,
    upsert_candle,
)
from packages.storage.history_jobs import (
    HISTORY_JOB_ALL_REASONS,
    HISTORY_JOB_ALL_REFUSALS,
    HISTORY_JOB_PROGRESS_KEPT,
    HISTORY_JOB_PROGRESS_KEPT_EQUAL,
    HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
    HISTORY_JOB_PROGRESS_MOVED,
    HISTORY_JOB_PROGRESS_MOVED_FORWARD,
    REASON_MAX_CHARS,
    HistoryJobError,
    HistoryJobKey,
    HistoryJobResult,
    advance_history_job_checkpoint,
    begin_history_job,
    fail_history_job,
    find_history_job,
    finish_history_job,
    open_history_job,
    resume_moment,
)
from packages.storage.models import (
    HISTORY_JOB_FINISHED_STATE,
    HISTORY_JOB_STATES,
)

# --- реестр интервалов и лимитов источника: `TZ §3.7`, один носитель на проект -------------------

#: Ровно 16 токенов интервалов, которые перечисляет ТЗ `§3.7` в параметрах `GetCandlesHistory`,
#: в порядке текста ТЗ. Реестр **один** на весь срез: его читают план окон, разбор ответа и
#: вызывающий слой; оффлайновый гейт сверяет состав и порядок с текстом `§3.7` в обе стороны:
#: пропажа токена из перечня и токен, которого в тексте ТЗ нет, красят CI одинаково. `WEEK` и
#: `MONTH` в тексте `§3.7` есть — поэтому они в перечне; `1SEC`/`15SEC`/`1HOUR`/`1DAY` в тексте
#: ТЗ нет, и выдумывать их слой не вправе.
MARKET_INTERVALS: Final[tuple[str, ...]] = (
    "5SEC",
    "10SEC",
    "30SEC",
    "1MIN",
    "2MIN",
    "3MIN",
    "5MIN",
    "10MIN",
    "15MIN",
    "30MIN",
    "HOUR",
    "2HOUR",
    "4HOUR",
    "DAY",
    "WEEK",
    "MONTH",
)

#: Ровно те три токена поля `source`, что перечисляет `§3.7`, в порядке текста ТЗ.
MARKET_SOURCE_TOKENS: Final[tuple[str, ...]] = (
    "UNSPECIFIED",
    "EXCHANGE",
    "INCLUDE_WEEKEND",
)

#: Токены, которыми диапазон загружают: `UNSPECIFIED` — служебное «источник не указан», и
#: загрузчик обязан отказать на нём, а не решать за оператора. Перечень **выведен** из полного
#: фильтром — второго списка токенов в слое нет.
LOADER_SOURCE_TOKENS: Final[tuple[str, ...]] = tuple(
    item for item in MARKET_SOURCE_TOKENS if item != "UNSPECIFIED"
)

#: Длительность одного ряда интервала в секундах — **одно** число на токен, из него же гейт
#: сверяет текст `§3.7`. У `WEEK` длина ряда постоянна (семь суток), у `MONTH` — нет: он в
#: `INTERVAL_ROW_SECONDS_UNFIXED`, а «месяц ≈ 30 дней» здесь не заведён и не выводится.
INTERVAL_SECONDS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "5SEC": 5,
        "10SEC": 10,
        "30SEC": 30,
        "1MIN": 60,
        "2MIN": 120,
        "3MIN": 180,
        "5MIN": 300,
        "10MIN": 600,
        "15MIN": 900,
        "30MIN": 1800,
        "HOUR": 3600,
        "2HOUR": 7200,
        "4HOUR": 14400,
        "DAY": 86400,
        "WEEK": 604800,
    }
)

#: Токен `§3.7`, у которого **нет** постоянной длины ряда: календарный месяц — не длительность,
#: и секундное окно из числа рядов для него не строится. Это названная граница домена, а не
#: пропуск: выдумывать «среднюю длину месяца» слой не вправе — отказ словом ниже.
INTERVAL_ROW_SECONDS_UNFIXED: Final[tuple[str, ...]] = ("MONTH",)

#: Потолок рядов за один ответ `GetCandlesHistory` — числа `§3.7`, **один** носитель: ширину окна
#: берет план, а разбор ответа отвергает ответ длиннее лимита тем же числом. Числа бюджета `§3.2`
#: (`ADR-055`) здесь не появляются намеренно: лимит ответа и бакет запросов различаются
#: основаниями, и их сравнение — дело вызывающего слоя.
INTERVAL_BROKER_LIMITS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "5SEC": 2500,
        "10SEC": 1250,
        "30SEC": 2500,
        "1MIN": 2400,
        "2MIN": 1200,
        "3MIN": 750,
        "5MIN": 2400,
        "10MIN": 1200,
        "15MIN": 2400,
        "30MIN": 1200,
        "HOUR": 2400,
        "2HOUR": 2400,
        "4HOUR": 700,
        "DAY": 2400,
        "WEEK": 300,
        "MONTH": 120,
    }
)

#: Ещё одна оговорка `§3.7` к тем же токенам: «2500 (5sec, глубина ≤200 минут),
#: 1250 (10sec, ≤200 минут), 2500 (30sec, ≤20 часов)». Для этих трёх токенов потолок **рядов**
#: не связывающий: окно режут секунды глубины, иначе рядовый потолок разрешает окно глубже,
#: чем источник обязывает держать одним запросом. Для остальных токенов глубина одного запроса
#: текстом не ограничена — окно равняется рядовому потолку.
INTERVAL_REQUEST_DEPTH_SECONDS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "5SEC": 200 * 60,
        "10SEC": 200 * 60,
        "30SEC": 20 * 3600,
    }
)

# --- роды отказа ---------------------------------------------------------------------------------


class HistoryDataError(Exception):
    """Дефект данных источника: ответ порта нельзя принять как ряды рыночных данных.

    Сам загрузчик этот класс **не поднимает**: ответ разбирает `inspect_window_answer`, который
    возвращает вердикт и причину. Класс заведён для вызывающего слоя и порта: у них единственный
    смысл «данные негодны», и подменить его сетевой ошибкой нельзя.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in HISTORY_ANSWER_REFUSALS:
            raise ValueError(f"причина отказа вне закрытого перечня ответа: {reason!r}")
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


class HistorySetupError(Exception):
    """Ошибочное обращение к загрузчику — до всякого обращения к базе.

    Причина обязана лежать в закрытом перечне `HISTORY_ARG_REFUSALS`; опечатка в причине
    обязана краснеть, а не выглядеть законным отказом.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in HISTORY_ARG_REFUSALS:
            raise ValueError(f"причина отказа вне закрытого перечня аргумента: {reason!r}")
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


# Слова ошибочного вызова. Каждое обязано выставляться хотя бы одной ветвью (оффлайновый гейт
# сверяет места отказа парой «функция → имя слова»).
LOAD_ARG_SOURCE_NOT_GIVEN: Final = "LOAD_ARG_SOURCE_NOT_GIVEN"
LOAD_ARG_SOURCE_UNKNOWN: Final = "LOAD_ARG_SOURCE_UNKNOWN"
LOAD_ARG_SOURCE_NOT_LOADER: Final = "LOAD_ARG_SOURCE_NOT_LOADER"
LOAD_ARG_INTERVAL_UNKNOWN: Final = "LOAD_ARG_INTERVAL_UNKNOWN"
LOAD_ARG_INTERVAL_UNLOADABLE: Final = "LOAD_ARG_INTERVAL_UNLOADABLE"
LOAD_ARG_PORT_SHAPE: Final = "LOAD_ARG_PORT_SHAPE"
LOAD_ARG_RESUME_OUTSIDE_RANGE: Final = "LOAD_ARG_RESUME_OUTSIDE_RANGE"

HISTORY_ARG_REFUSALS: Final[tuple[str, ...]] = (
    LOAD_ARG_SOURCE_NOT_GIVEN,
    LOAD_ARG_SOURCE_UNKNOWN,
    LOAD_ARG_SOURCE_NOT_LOADER,
    LOAD_ARG_INTERVAL_UNKNOWN,
    LOAD_ARG_INTERVAL_UNLOADABLE,
    LOAD_ARG_PORT_SHAPE,
    LOAD_ARG_RESUME_OUTSIDE_RANGE,
)

# Слова отвергнутого ответа источника — вердикты разбора, а не исключения: остановка обязана
# дойти до строки задания отчётом. Пустого ответа в перечне нет намеренно: TradingGate и пустые
# окна законны (`§3.5`), «рядов нет» неотлично от «окно ошибочно» только потому, что пустота
# здесь — законный ответ, а дефект — только нарушенная форма непустого.
LOAD_ANSWER_ROW_TYPE: Final = "LOAD_ANSWER_ROW_TYPE"
LOAD_ANSWER_UID_MISMATCH: Final = "LOAD_ANSWER_UID_MISMATCH"
LOAD_ANSWER_INTERVAL_MISMATCH: Final = "LOAD_ANSWER_INTERVAL_MISMATCH"
LOAD_ANSWER_TS_OUTSIDE_WINDOW: Final = "LOAD_ANSWER_TS_OUTSIDE_WINDOW"
LOAD_ANSWER_ROWS_NOT_SORTED: Final = "LOAD_ANSWER_ROWS_NOT_SORTED"
LOAD_ANSWER_ROWS_HAVE_DUPLICATES: Final = "LOAD_ANSWER_ROWS_HAVE_DUPLICATES"
LOAD_ANSWER_OVER_INTERVAL_LIMIT: Final = "LOAD_ANSWER_OVER_INTERVAL_LIMIT"

HISTORY_ANSWER_REFUSALS: Final[tuple[str, ...]] = (
    LOAD_ANSWER_ROW_TYPE,
    LOAD_ANSWER_UID_MISMATCH,
    LOAD_ANSWER_INTERVAL_MISMATCH,
    LOAD_ANSWER_TS_OUTSIDE_WINDOW,
    LOAD_ANSWER_ROWS_NOT_SORTED,
    LOAD_ANSWER_ROWS_HAVE_DUPLICATES,
    LOAD_ANSWER_OVER_INTERVAL_LIMIT,
)

# --- порт источника ------------------------------------------------------------------------------


class CandleWindowSource(Protocol):
    """Источник свечей одного окна: «доставь ряды полуоткрытого интервала», без чекпойнтов.

    Порт **обязателен**: без него загрузка не начинается (`LOAD_ARG_PORT_SHAPE`), заглушки в
    слое нет — клиента брокера не существует (`ADR-054`). Порт не вправе решать, что уже
    загружено: он получает окно `(since, until)` и способ загрузки, отвечает рядами не длиннее
    `limit`; повтор той же доставки обязан переживать идемпотентный носитель строк (`ADR-098`).
    """

    def fetch_window(
        self,
        uid: str,
        interval: str,
        source: str,
        since: datetime,
        until: datetime,
        limit: int,
    ) -> tuple[CandleRow, ...]:
        """Вернуть ряды полуоткрытого интервала `[since, until)` не больше `limit` штук."""
        ...


def require_port_shape(source_port: object) -> None:
    """Порт обязан отвечать на `fetch_window` вызываемым методом — до всякого обращения к базе."""
    if not callable(getattr(source_port, "fetch_window", None)):
        raise HistorySetupError(
            LOAD_ARG_PORT_SHAPE,
            "порт источников обязан отвечать на fetch_window(uid, interval, source, since, "
            "until, limit)",
        )


def require_known_interval(interval: object) -> str:
    """Интервал обязан быть токеном `§3.7` — иначе ни лимит, ни длительность окна не вывести."""
    if not isinstance(interval, str) or interval not in MARKET_INTERVALS:
        raise HistorySetupError(
            LOAD_ARG_INTERVAL_UNKNOWN,
            f"интервал {interval!r} вне закрытого перечня §3.7 ({MARKET_INTERVALS})",
        )
    return interval


def load_source_guard(source: object) -> str:
    """Токен `source` обязан быть названным способом загрузки — словом, а не догадкой оператора.

    `None` — «способ не указан» (`LOAD_ARG_SOURCE_NOT_GIVEN`); нестрока и токен вне перечня `§3.7`
    — `LOAD_ARG_SOURCE_UNKNOWN`; `UNSPECIFIED` — `LOAD_ARG_SOURCE_NOT_LOADER`: токен существует
    в тексте ТЗ, но диапазоном управлять не может.
    """
    if source is None:
        raise HistorySetupError(
            LOAD_ARG_SOURCE_NOT_GIVEN,
            "способ загрузки не указан: один из " + ", ".join(LOADER_SOURCE_TOKENS),
        )
    if not isinstance(source, str) or source not in MARKET_SOURCE_TOKENS:
        raise HistorySetupError(
            LOAD_ARG_SOURCE_UNKNOWN,
            f"способ загрузки {source!r} вне перечня токенов §3.7 {MARKET_SOURCE_TOKENS}",
        )
    if source not in LOADER_SOURCE_TOKENS:
        raise HistorySetupError(
            LOAD_ARG_SOURCE_NOT_LOADER,
            f"способ {source!r} не управляет диапазоном загрузки: он означает «источник не указан»",
        )
    return source


# --- план окон ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class WindowPlan:
    """Окно доставки: полуоткрытый интервал `[start, end)` с потолком рядов ответа."""

    start: datetime
    end: datetime
    limit: int

    def __post_init__(self) -> None:
        if self.limit <= 0:
            raise ValueError(f"окно с неположительным потолком рядов {self.limit}")
        if self.end <= self.start:
            raise ValueError(
                f"окно {self.start.isoformat()}..{self.end.isoformat()} пусто или перевёрнуто"
            )


def require_loadable_interval(interval: object) -> int:
    """Токен `§3.7`, у которого есть постоянная длина ряда; возвращает секунды ряда.

    Распознанный токеном `MONTH` остаётся распознанным (`MARKET_INTERVALS` — текст ТЗ целиком),
    но окно по нему не строится: у календарного месяца нет постоянной длины, и приблизительная
    длина была бы выдумкой слоя (`INTERVAL_ROW_SECONDS_UNFIXED`). Проверка вынесена в план и в
    загрузчик **одним** носителем слова, чтобы отказ аргумента случился до всякого обращения
    к базе, а не после перехода в работу.
    """
    token = require_known_interval(interval)
    row_seconds = INTERVAL_SECONDS.get(token)
    if row_seconds is None:
        raise HistorySetupError(
            LOAD_ARG_INTERVAL_UNLOADABLE,
            f"токен {token!r} из {INTERVAL_ROW_SECONDS_UNFIXED}: длина календарного ряда не "
            "постоянна, секундное окно доставки не выводится; загрузка месяцев — отдельное "
            "решение с календарным носителем границ, а не приблизительная длина",
        )
    return row_seconds


def build_window_plan(key: HistoryJobKey, resume_ts: datetime) -> tuple[WindowPlan, ...]:
    """Разложить `[from_ts, to_ts)` на окна доставки, начиная с `resume_ts`.

    Ширина окна — `INTERVAL_BROKER_LIMITS[interval]` рядов по `INTERVAL_SECONDS[interval]`
    секунд, но не глубже `INTERVAL_REQUEST_DEPTH_SECONDS[interval]` там, где `§3.7` наводит
    потолочную глубину одного запроса (`5SEC`/`10SEC`/`30SEC`): для `5SEC` рядовый потолок
    2500 рядов = 208⅓ минут глубины, а текст требует ≤200 минут — связывающей становится
    глубина, и окно режется по ней, а не по ряду. Поэтому план **не зависит** от того, сколько
    рядов источник вернул фактически: TradingGate и пустые окна сдвигают только курсор, и
    прерванный диапазон продолжает загрузку по тому же плану (чекпойнт — момент, а не счётчик
    окон). Последняя часть может быть короче полной ширины — это `min(курсор + шаг, to_ts)`,
    а не особый род окна.

    `MONTH` отказывает словом: у календарного месяца нет постоянной длины ряда, и честное
    секундное окно из числа рядов для него не выводится (`INTERVAL_ROW_SECONDS_UNFIXED`).

    `resume_ts` обязан лежать внутри объявленного диапазона — его носитель проверяет и базой
    (`ck_history_jobs_checkpoint_inside_range`, `ADR-099`); здесь проверка обязана быть словом
    слоя, потому что вызывающий слой передаёт значение аргументом.
    """
    require_known_interval(key.interval)
    row_seconds = require_loadable_interval(key.interval)
    if not key.from_ts <= resume_ts <= key.to_ts:
        raise HistorySetupError(
            LOAD_ARG_RESUME_OUTSIDE_RANGE,
            f"точка продолжения {resume_ts.isoformat()} вне объявленного диапазона "
            f"[{key.from_ts.isoformat()}, {key.to_ts.isoformat()})",
        )
    limit = INTERVAL_BROKER_LIMITS[key.interval]
    width_seconds = row_seconds * limit
    depth_cap = INTERVAL_REQUEST_DEPTH_SECONDS.get(key.interval)
    if depth_cap is not None:
        width_seconds = min(width_seconds, depth_cap)
    step = timedelta(seconds=width_seconds)
    cursor = resume_ts
    windows: list[WindowPlan] = []
    while cursor < key.to_ts:
        edge = min(cursor + step, key.to_ts)
        windows.append(WindowPlan(start=cursor, end=edge, limit=limit))
        cursor = edge
    return tuple(windows)


# --- разбор ответа источника -----------------------------------------------------------------------


@dataclass(frozen=True)
class AnswerVerdict:
    """Вердикт разбора ответа порта: принят или отвергнут словом из закрытого перечня."""

    accepted: bool
    reason: str | None
    detail: str

    def __post_init__(self) -> None:
        if self.accepted:
            if self.reason is not None:
                raise ValueError("принятый вердикт не имеет слова отказа")
            return
        if self.reason is None or self.reason not in HISTORY_ANSWER_REFUSALS:
            raise ValueError(f"слово отказа ответа вне закрытого перечня: {self.reason!r}")
        if not self.detail.strip():
            raise ValueError("отвергнутый вердикт обязан называть причину словами")


def inspect_window_answer(
    key: HistoryJobKey, window: WindowPlan, rows: Sequence[object]
) -> AnswerVerdict:
    """Ответ обязан быть годным **до** записи: тот же инструмент, тот же интервал, внутри окна.

    Сверяются только те границы, которые носителю строк неизвестны: «ряд про тот же `uid`»,
    «ряд того же интервала», «момент лежит внутри запрошенного окна», «ряды идут по времени и
    не повторяются», «ответ не длиннее потолка интервала». Форму ряда (цены, пояс, разряды)
    держит конструктор `CandleRow` и база (`ADR-098`) — второго набора проверок тела здесь нет
    намеренно. Дубликат ключа внутри **одного** ответа был бы записан вторым витком того же
    ряда (`CANDLE_REPLACED` без новой информации) — это «ответ врёт о форме», и он называется
    словом ответа, а не исходом носителя.
    """
    if not rows:
        return AnswerVerdict(True, None, "")
    previous_ts: datetime | None = None
    for index, row in enumerate(rows):
        if not isinstance(row, CandleRow):
            return AnswerVerdict(
                False,
                LOAD_ANSWER_ROW_TYPE,
                f"ряд {index} имеет тип {type(row).__name__}, а не CandleRow",
            )
        if row.uid != key.uid:
            return AnswerVerdict(
                False,
                LOAD_ANSWER_UID_MISMATCH,
                f"ряд {index} называет инструмент {row.uid!r}, запрошен {key.uid!r}",
            )
        if row.interval != key.interval:
            return AnswerVerdict(
                False,
                LOAD_ANSWER_INTERVAL_MISMATCH,
                f"ряд {index} называет интервал {row.interval!r}, запрошен {key.interval!r}",
            )
        if not (window.start <= row.ts < window.end):
            return AnswerVerdict(
                False,
                LOAD_ANSWER_TS_OUTSIDE_WINDOW,
                f"ряд {index} с ts {row.ts.isoformat()} вне окна "
                f"[{window.start.isoformat()}, {window.end.isoformat()})",
            )
        if previous_ts is not None:
            if row.ts < previous_ts:
                return AnswerVerdict(
                    False,
                    LOAD_ANSWER_ROWS_NOT_SORTED,
                    f"ряд {index} с ts {row.ts.isoformat()} идёт раньше предыдущего "
                    f"{previous_ts.isoformat()}",
                )
            if row.ts == previous_ts:
                return AnswerVerdict(
                    False,
                    LOAD_ANSWER_ROWS_HAVE_DUPLICATES,
                    f"ряд {index} повторяет ts {previous_ts.isoformat()} внутри одного ответа",
                )
        previous_ts = row.ts
    if len(rows) > window.limit:
        return AnswerVerdict(
            False,
            LOAD_ANSWER_OVER_INTERVAL_LIMIT,
            f"ответ содержит {len(rows)} рядов, потолок интервала {window.limit}",
        )
    return AnswerVerdict(True, None, "")


# --- отчёт -----------------------------------------------------------------------------------------

# Исходы прогона — **не** состояние строки задания: `state_after` держит состояние отдельно,
# а исход отвечает на вопрос «что сделал загрузчик».
LOAD_COMPLETED: Final = "LOAD_COMPLETED"
LOAD_ALREADY_FINISHED: Final = "LOAD_ALREADY_FINISHED"
LOAD_STOPPED_ANSWER: Final = "LOAD_STOPPED_ANSWER"
LOAD_STOPPED_SOURCE: Final = "LOAD_STOPPED_SOURCE"
LOAD_STOPPED_WRITE: Final = "LOAD_STOPPED_WRITE"
LOAD_STOPPED_STATE: Final = "LOAD_STOPPED_STATE"

LOAD_REPORT_VERDICTS: Final[tuple[str, ...]] = (
    LOAD_COMPLETED,
    LOAD_ALREADY_FINISHED,
    LOAD_STOPPED_ANSWER,
    LOAD_STOPPED_SOURCE,
    LOAD_STOPPED_WRITE,
    LOAD_STOPPED_STATE,
)

LOAD_STOPPED_VERDICTS: Final[tuple[str, ...]] = (
    LOAD_STOPPED_ANSWER,
    LOAD_STOPPED_SOURCE,
    LOAD_STOPPED_WRITE,
    LOAD_STOPPED_STATE,
)

# Слова-причины исхода (закрытый перечень, непересекаемый со словами носителей): у остановки
# **слово отказавшего носителя** живёт в поле `refusal_reason`, а причина исхода отвечает на
# вопрос «какой род остановки».
LOAD_COMPLETED_RANGE_COVERED: Final = "LOAD_COMPLETED_RANGE_COVERED"
LOAD_ALREADY_FINISHED_ROW_TERMINAL: Final = "LOAD_ALREADY_FINISHED_ROW_TERMINAL"
LOAD_STOPPED_ANSWER_REJECTED: Final = "LOAD_STOPPED_ANSWER_REJECTED"
LOAD_STOPPED_SOURCE_PORT_FAILURE: Final = "LOAD_STOPPED_SOURCE_PORT_FAILURE"
LOAD_STOPPED_WRITE_ROW_REJECTED: Final = "LOAD_STOPPED_WRITE_ROW_REJECTED"
LOAD_STOPPED_STATE_CONCURRENT: Final = "LOAD_STOPPED_STATE_CONCURRENT"

HISTORY_LOAD_REASONS: Final[tuple[str, ...]] = (
    LOAD_COMPLETED_RANGE_COVERED,
    LOAD_ALREADY_FINISHED_ROW_TERMINAL,
    LOAD_STOPPED_ANSWER_REJECTED,
    LOAD_STOPPED_SOURCE_PORT_FAILURE,
    LOAD_STOPPED_WRITE_ROW_REJECTED,
    LOAD_STOPPED_STATE_CONCURRENT,
)

LOAD_REPORT_REASON_BY_VERDICT: Final[Mapping[str, str]] = MappingProxyType(
    {
        LOAD_COMPLETED: LOAD_COMPLETED_RANGE_COVERED,
        LOAD_ALREADY_FINISHED: LOAD_ALREADY_FINISHED_ROW_TERMINAL,
        LOAD_STOPPED_ANSWER: LOAD_STOPPED_ANSWER_REJECTED,
        LOAD_STOPPED_SOURCE: LOAD_STOPPED_SOURCE_PORT_FAILURE,
        LOAD_STOPPED_WRITE: LOAD_STOPPED_WRITE_ROW_REJECTED,
        LOAD_STOPPED_STATE: LOAD_STOPPED_STATE_CONCURRENT,
    }
)

# Род остановки: чем именно остановилась загрузка. Слово отказавшего носителя обязано быть
# словом **своего** перечня — чинить надо то, что отказало (порт, данные, запись, состояние),
# а не первое попавшееся. Для рода источника слово — имя класса отказа порта: оно не обязано
# быть нашим словом, но обязано быть непустым (проверка).
LOAD_REFUSAL_SOURCE: Final = "LOAD_REFUSAL_SOURCE"
LOAD_REFUSAL_ANSWER: Final = "LOAD_REFUSAL_ANSWER"
LOAD_REFUSAL_WRITE: Final = "LOAD_REFUSAL_WRITE"
LOAD_REFUSAL_STATE: Final = "LOAD_REFUSAL_STATE"

LOAD_REFUSAL_KINDS: Final[tuple[str, ...]] = (
    LOAD_REFUSAL_SOURCE,
    LOAD_REFUSAL_ANSWER,
    LOAD_REFUSAL_WRITE,
    LOAD_REFUSAL_STATE,
)

#: Какие слова допустимы у рода остановки. Перечни **импортированы** из своих носителей
#: (`ADR-098`, `ADR-099`): переписанные словами копии разошлись бы с носителями молча.
#: Род источника не имеет нашего перечня намеренно: отказ порта — чужой слой, его имя класса
#: читается текстом, а границы задаёт сам порт.
LOAD_REFUSAL_ANSWER_WORDS: Final[tuple[str, ...]] = HISTORY_ANSWER_REFUSALS
LOAD_REFUSAL_WRITE_WORDS: Final[tuple[str, ...]] = CANDLE_WRITE_REFUSALS
LOAD_REFUSAL_STATE_WORDS: Final[tuple[str, ...]] = HISTORY_JOB_ALL_REFUSALS + tuple(
    HISTORY_JOB_ALL_REASONS
)


@dataclass(frozen=True)
class WindowOutcome:
    """Что стало с одним окном: сколько доставлено, как записано, куда сдвинулся чекпойнт."""

    start: datetime
    end: datetime
    delivered: int
    inserted: int
    replaced: int
    kept_equal: int
    kept_closed: int
    checkpoint_verdict: str
    checkpoint_reason: str

    def __post_init__(self) -> None:
        for name in ("delivered", "inserted", "replaced", "kept_equal", "kept_closed"):
            value = getattr(self, name)
            if value < 0:
                raise ValueError(f"отрицательный счётчик окна {name}={value}")
        if self.inserted + self.replaced + self.kept_equal + self.kept_closed != self.delivered:
            raise ValueError(
                f"исходы записи окна ({self.inserted} + {self.replaced} + {self.kept_equal} + "
                f"{self.kept_closed}) не равны доставленному {self.delivered}: окно не может "
                "терять или плодить ряды между портом и носителем"
            )
        pair = (self.checkpoint_verdict, self.checkpoint_reason)
        if pair not in (
            (HISTORY_JOB_PROGRESS_MOVED, HISTORY_JOB_PROGRESS_MOVED_FORWARD),
            (HISTORY_JOB_PROGRESS_KEPT, HISTORY_JOB_PROGRESS_KEPT_EQUAL),
        ):
            raise ValueError(
                f"пара чекпойнта {pair} вне законных пар окна: остановка чекпойнта "
                f"({HISTORY_JOB_PROGRESS_KEPT}, {HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD}) "
                "в окно не попадает — она останавливает прогон"
            )


@dataclass(frozen=True)
class LoadReport:
    """Итог прогона диапазона: исход, счётчики окон, состояние строки, род и слово остановки.

    Счётчики **пересчитываются** окнами (приём `ADR-088`: сводка не хранится полями-обещаниями):
    «доставлено», «записано», «удержано» читаются из окон, и расхождение между ними видно как
    расхождение счётов, а не как доверие полям.
    """

    key: HistoryJobKey
    verdict: str
    reason: str
    state_after: str
    windows: tuple[WindowOutcome, ...] = ()
    refusal_kind: str | None = None
    refusal_reason: str | None = None
    failure_detail: str = ""

    def __post_init__(self) -> None:
        if self.verdict not in LOAD_REPORT_VERDICTS:
            raise ValueError(f"исход прогона вне закрытого перечня: {self.verdict!r}")
        if self.reason != LOAD_REPORT_REASON_BY_VERDICT[self.verdict]:
            raise ValueError(
                f"причина {self.reason!r} не пара исходу {self.verdict!r}: законна "
                f"{LOAD_REPORT_REASON_BY_VERDICT[self.verdict]!r}"
            )
        if self.state_after not in HISTORY_JOB_STATES:
            raise ValueError(f"состояние строки вне закрытого домена: {self.state_after!r}")
        if self.verdict in (LOAD_COMPLETED, LOAD_ALREADY_FINISHED):
            if self.refusal_kind is not None or self.refusal_reason is not None:
                raise ValueError("прошедший прогон не имеет рода остановки")
            if self.verdict == LOAD_COMPLETED and self.state_after != HISTORY_JOB_FINISHED_STATE:
                raise ValueError(
                    "прогон назван завершённым при состоянии "
                    f"{self.state_after!r}: «готово» обязано быть доказанным позицией "
                    "чекпойнта и состоянием носителя (ADR-099 п. 5)"
                )
            return
        if self.refusal_kind not in LOAD_REFUSAL_KINDS:
            raise ValueError(f"остановка без закрытого рода: {self.refusal_kind!r}")
        if not self.failure_detail.strip():
            raise ValueError("остановка обязана называть подробности текстом")
        if self.refusal_reason is None:
            raise ValueError("остановка обязана называть слово отказавшего носителя")
        allowed = {
            LOAD_REFUSAL_ANSWER: LOAD_REFUSAL_ANSWER_WORDS,
            LOAD_REFUSAL_WRITE: LOAD_REFUSAL_WRITE_WORDS,
            LOAD_REFUSAL_STATE: LOAD_REFUSAL_STATE_WORDS,
        }.get(self.refusal_kind)
        if allowed is not None and self.refusal_reason not in allowed:
            raise ValueError(
                f"слово {self.refusal_reason!r} не принадлежит перечню рода "
                f"{self.refusal_kind!r}: остановка обязана называть слово **своего** носителя"
            )
        if self.refusal_kind == LOAD_REFUSAL_SOURCE and not self.refusal_reason.strip():
            raise ValueError("род источника обязан называть класс отказа порта непустым именем")

    @property
    def delivered_rows(self) -> int:
        return sum(window.delivered for window in self.windows)

    @property
    def written_rows(self) -> int:
        return sum(window.inserted + window.replaced for window in self.windows)

    @property
    def kept_rows(self) -> int:
        return sum(window.kept_equal + window.kept_closed for window in self.windows)

    @property
    def windows_loaded(self) -> int:
        return len(self.windows)

    @property
    def kept_closed_rows(self) -> int:
        return sum(window.kept_closed for window in self.windows)


# --- загрузчик --------------------------------------------------------------------------------------


def _fail_row(session: Session, key: HistoryJobKey, detail: str) -> HistoryJobResult:
    """Перевести строку в `failed`, назвав причину; длинный текст обрезается **до** перехода.

    Границу длины держит носитель `history_jobs` (`REASON_MAX_CHARS` — один носитель): обрезка
    после попытки перехода бросила бы `HISTORY_JOB_REASON_TOO_LONG` посреди обработки отказа, и
    остановка сорвалась бы из-за формы текста, а не по своей причине.
    """
    trimmed = detail if len(detail) <= REASON_MAX_CHARS else detail[:REASON_MAX_CHARS]
    return fail_history_job(session, key, trimmed)


def _state_stop(
    session: Session,
    key: HistoryJobKey,
    refusal_reason: str,
    detail: str,
    original: HistoryJobError,
) -> LoadReport:
    """Остановка состояния: строку правит не мы, и править её за другого мы не вправе.

    Слово и состояние читаются перечитыванием после отката; если строка исчезла — наружу идёт
    исходный отказ носителя, а не выдуманный отчёт: «строки нет» неотлично от «мы остановились».
    """
    row = find_history_job(session, key)
    if row is None:
        raise original
    return LoadReport(
        key=key,
        verdict=LOAD_STOPPED_STATE,
        reason=LOAD_STOPPED_STATE_CONCURRENT,
        state_after=row.state,
        refusal_kind=LOAD_REFUSAL_STATE,
        refusal_reason=refusal_reason,
        failure_detail=detail,
    )


def load_history_range(
    session: Session,
    key: HistoryJobKey,
    source_port: CandleWindowSource,
    source: str,
) -> LoadReport:
    """Прогнать диапазон `[from_ts, to_ts)` окнами, ведя чекпойнт и состояние носителем базы.

    Порядок один на весь срез:

    1. Все проверки аргументов — **до** базы: порт, токен способа, токен интервала. Ключ
       диапазона проверил свой конструктор (`ADR-099`).
    2. `open_history_job` идемпотентно объявляет диапазон; завершённая строка останавливает
       прогон **до** первой доставки (`LOAD_ALREADY_FINISHED`): повторная доставка переписывала
       бы уже отданные ряды, а терминальность держит носитель.
    3. `begin_history_job` берёт диапазон в работу, и состояние **коммитится до цикла**:
       иначе откат окна стёр бы и объявление, и переход, а «остановлено с причиной» стало бы
       «строки нет».
    4. Окно: порт → разбор ответа → запись носителем свечей → шаг чекпойнта → один `commit`.
       Один `commit` на окно — атомарность окна: либо ряды окна и сдвинутый чекпойнт, либо ни
       того, ни другого. Инвариант «закоммиченные ряды покрыты закоммиченным чекпойнтом»
       соблюдается на каждой границе окна.
    5. `finish_history_job` требует чекпойнт ровно на конце диапазона (`ADR-099` п. 5,
       `ck_history_jobs_finished_has_progress`) — «готово» при обрезанном диапазоне невозможно.

    Отказ источника, дефект ответа, отказ носителя строк и опережающий переход состояния
    различаются родом (`LOAD_REFUSAL_*`) и словом своего носителя; первые три пишут строку в
    `failed` со словом причины (`REQ-market-data-02`), четвертый — нет: состояние менял не мы.
    """
    require_port_shape(source_port)
    source_token = load_source_guard(source)
    require_loadable_interval(key.interval)

    open_result = open_history_job(session, key)
    if open_result.row.state == HISTORY_JOB_FINISHED_STATE:
        session.commit()
        return LoadReport(
            key=key,
            verdict=LOAD_ALREADY_FINISHED,
            reason=LOAD_ALREADY_FINISHED_ROW_TERMINAL,
            state_after=HISTORY_JOB_FINISHED_STATE,
        )

    try:
        begin_result = begin_history_job(session, key)
    except HistoryJobError as error:
        session.rollback()
        return _state_stop(session, key, error.reason, f"переход в работу отказал: {error}", error)
    resume_ts = resume_moment(begin_result.row)
    plan = build_window_plan(key, resume_ts)
    session.commit()

    outcomes: list[WindowOutcome] = []
    for window in plan:
        try:
            rows = source_port.fetch_window(
                key.uid, key.interval, source_token, window.start, window.end, window.limit
            )
        except Exception as error:
            session.rollback()
            detail = (
                f"источник остановился на окне {window.start.isoformat()}.."
                f"{window.end.isoformat()}: {type(error).__name__}: {error}"
            )
            result = _fail_row(session, key, detail)
            session.commit()
            return LoadReport(
                key=key,
                verdict=LOAD_STOPPED_SOURCE,
                reason=LOAD_STOPPED_SOURCE_PORT_FAILURE,
                state_after=result.row.state,
                refusal_kind=LOAD_REFUSAL_SOURCE,
                refusal_reason=type(error).__name__,
                failure_detail=detail,
            )

        verdict = inspect_window_answer(key, window, rows)
        if not verdict.accepted:
            session.rollback()
            detail = (
                f"ответ источника отвергнут на окне {window.start.isoformat()}.."
                f"{window.end.isoformat()}: {verdict.reason}: {verdict.detail}"
            )
            result = _fail_row(session, key, detail)
            session.commit()
            return LoadReport(
                key=key,
                verdict=LOAD_STOPPED_ANSWER,
                reason=LOAD_STOPPED_ANSWER_REJECTED,
                state_after=result.row.state,
                refusal_kind=LOAD_REFUSAL_ANSWER,
                refusal_reason=str(verdict.reason),
                failure_detail=detail,
            )

        inserted = replaced = kept_equal = kept_closed = 0
        try:
            for row in rows:
                outcome: CandleWriteOutcome = upsert_candle(session, row)
                if outcome.verdict == CANDLE_WRITTEN:
                    inserted += 1
                elif outcome.verdict == CANDLE_REPLACED:
                    replaced += 1
                elif outcome.verdict == CANDLE_KEPT:
                    if outcome.reason == CANDLE_KEPT_EQUAL_REDELIVERY:
                        kept_equal += 1
                    elif outcome.reason in (
                        CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED,
                        CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN,
                    ):
                        kept_closed += 1
                    else:
                        raise AssertionError(f"неизвестная причина удержания {outcome.reason!r}")
                else:
                    raise AssertionError(f"неизвестный исход записи {outcome.verdict!r}")
            advanced = advance_history_job_checkpoint(session, key, window.end)
        except CandleRowError as error:
            session.rollback()
            detail = (
                f"носитель свечей отказал на окне {window.start.isoformat()}.."
                f"{window.end.isoformat()}: {error}"
            )
            result = _fail_row(session, key, detail)
            session.commit()
            return LoadReport(
                key=key,
                verdict=LOAD_STOPPED_WRITE,
                reason=LOAD_STOPPED_WRITE_ROW_REJECTED,
                state_after=result.row.state,
                refusal_kind=LOAD_REFUSAL_WRITE,
                refusal_reason=error.reason,
                failure_detail=detail,
            )
        except HistoryJobError as error:
            session.rollback()
            return _state_stop(
                session,
                key,
                error.reason,
                f"шаг чекпойнта отказал на окне {window.start.isoformat()}.."
                f"{window.end.isoformat()}: {error}",
                error,
            )

        if (
            advanced.verdict == HISTORY_JOB_PROGRESS_KEPT
            and advanced.reason == HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD
        ):
            # Нас опередили: чекпойнт уже впереди края окна. Ряды окна откатываются —
            # invariant «ряды покрыты чекпойнтом» соблюдается на границе каждого окна,
            # и половинчатое окно не переживает прогон.
            session.rollback()
            return LoadReport(
                key=key,
                verdict=LOAD_STOPPED_STATE,
                reason=LOAD_STOPPED_STATE_CONCURRENT,
                state_after=advanced.row.state,
                refusal_kind=LOAD_REFUSAL_STATE,
                refusal_reason=HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
                failure_detail=(
                    f"шаг чекпойнта не пропущен на окне {window.start.isoformat()}.."
                    f"{window.end.isoformat()}: хранимый чекпойнт "
                    f"{advanced.row.checkpoint_ts.isoformat() if advanced.row.checkpoint_ts else 'пуст'}"
                    " уже впереди — диапазон правит другой держатель"
                ),
            )

        outcomes.append(
            WindowOutcome(
                start=window.start,
                end=window.end,
                delivered=len(rows),
                inserted=inserted,
                replaced=replaced,
                kept_equal=kept_equal,
                kept_closed=kept_closed,
                checkpoint_verdict=advanced.verdict,
                checkpoint_reason=advanced.reason,
            )
        )
        session.commit()

    try:
        final = finish_history_job(session, key)
    except HistoryJobError as error:
        session.rollback()
        return _state_stop(session, key, error.reason, f"переход в готово отказал: {error}", error)
    session.commit()
    return LoadReport(
        key=key,
        verdict=LOAD_COMPLETED,
        reason=LOAD_COMPLETED_RANGE_COVERED,
        state_after=final.row.state,
        windows=tuple(outcomes),
    )


#: Открытая поверхность пакета — одна точка (`ADR-100` приём закрытого реестра имён):
#: оффлайновый гейт сверяет её состав с атрибутами модуля, и молча выпавшее имя краснеет.
__all__: Final[tuple[str, ...]] = (
    "HISTORY_ANSWER_REFUSALS",
    "HISTORY_ARG_REFUSALS",
    "HISTORY_LOAD_REASONS",
    "INTERVAL_BROKER_LIMITS",
    "INTERVAL_REQUEST_DEPTH_SECONDS",
    "INTERVAL_ROW_SECONDS_UNFIXED",
    "INTERVAL_SECONDS",
    "LOADER_SOURCE_TOKENS",
    "LOAD_ALREADY_FINISHED",
    "LOAD_ALREADY_FINISHED_ROW_TERMINAL",
    "LOAD_ANSWER_INTERVAL_MISMATCH",
    "LOAD_ANSWER_OVER_INTERVAL_LIMIT",
    "LOAD_ANSWER_ROWS_HAVE_DUPLICATES",
    "LOAD_ANSWER_ROWS_NOT_SORTED",
    "LOAD_ANSWER_ROW_TYPE",
    "LOAD_ANSWER_TS_OUTSIDE_WINDOW",
    "LOAD_ANSWER_UID_MISMATCH",
    "LOAD_ARG_INTERVAL_UNKNOWN",
    "LOAD_ARG_INTERVAL_UNLOADABLE",
    "LOAD_ARG_PORT_SHAPE",
    "LOAD_ARG_RESUME_OUTSIDE_RANGE",
    "LOAD_ARG_SOURCE_NOT_GIVEN",
    "LOAD_ARG_SOURCE_NOT_LOADER",
    "LOAD_ARG_SOURCE_UNKNOWN",
    "LOAD_COMPLETED",
    "LOAD_COMPLETED_RANGE_COVERED",
    "LOAD_REFUSAL_ANSWER",
    "LOAD_REFUSAL_ANSWER_WORDS",
    "LOAD_REFUSAL_KINDS",
    "LOAD_REFUSAL_SOURCE",
    "LOAD_REFUSAL_STATE",
    "LOAD_REFUSAL_STATE_WORDS",
    "LOAD_REFUSAL_WRITE",
    "LOAD_REFUSAL_WRITE_WORDS",
    "LOAD_REPORT_REASON_BY_VERDICT",
    "LOAD_REPORT_VERDICTS",
    "LOAD_STOPPED_ANSWER",
    "LOAD_STOPPED_ANSWER_REJECTED",
    "LOAD_STOPPED_SOURCE",
    "LOAD_STOPPED_SOURCE_PORT_FAILURE",
    "LOAD_STOPPED_STATE",
    "LOAD_STOPPED_STATE_CONCURRENT",
    "LOAD_STOPPED_VERDICTS",
    "LOAD_STOPPED_WRITE",
    "LOAD_STOPPED_WRITE_ROW_REJECTED",
    "MARKET_INTERVALS",
    "MARKET_SOURCE_TOKENS",
    "AnswerVerdict",
    "CandleWindowSource",
    "HistoryDataError",
    "HistorySetupError",
    "LoadReport",
    "WindowOutcome",
    "WindowPlan",
    "build_window_plan",
    "inspect_window_answer",
    "load_history_range",
    "load_source_guard",
    "require_known_interval",
    "require_loadable_interval",
    "require_port_shape",
)
