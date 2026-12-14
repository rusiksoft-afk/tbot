"""Торговый статус и доступность типа заявки (`docs/tz/03 §3.4`, `ADR-100`, `T-203` `R1`).

Модуль отвечает на вопрос `REQ-risk-gate-01`: «Перед любой заявкой проверяется актуальный статус
торгов и соответствующий флаг доступности типа заявки; для статусов аукциона/паузы/недоступности
заявка отклоняется с кодом `TRADING_STATUS_FORBIDDEN`. Кэш статуса должен быть не старше 30 с
(или из стрима `Info`)». Код отказа берётся **текстом ТЗ** — `TRADING_STATUS_FORBIDDEN`, а не
придумывается слоем.

Носитель значения описан в `docs/tz/04 §4.3` (`instrument_trading_status(uid, ts, status,
limit_available, market_available, PRIMARY KEY(uid, ts))`): форма `TradingStatusRow` повторяет
его колонки. Флаги при этом называются по-разному в двух разделах: `§3.4` называет поля объекта
статуса `limit_order_available_flag` и `market_order_available_flag`, а `§4.3` — колонки
`limit_available` и `market_available`. Соответствие записано одним закрытым отображением
`STATUS_API_FLAG_TO_FIELD` и сверяется с обоими разделами: второго словаря имён в слое нет, и
молча «свести» написания нельзя.

Классы статусов замкнуты на прозу `§3.4` («для статусов аукциона/паузы/недоступности»), а состав
каждого класса выводится **из написания имени статуса** (`STATUS_CLASS_MARKERS`), а не из
домысла автора: токен, в имени которого стоит `AUCTION`, — аукцион; `BREAK` — пауза;
`NOT_AVAILABLE` — недоступность. Два токена сессий (`SESSION_CLOSE`, `SESSION_ASSIGNED`)
отнесены к недоступности **явным перечнем** с основанием на каждое, потому что механики маркёра
у них нет. Всё остальное — класс «иной»: `§3.4` решает его не классом статуса, а флагом доступности
типа заявки, и ровно так это и исполнено.

Домен статуса закрыт четырнадцатью токенами, которые перечисляет `§3.4`. Две группы там названы
без имён — «дилерские варианты» (перечень `STATUS_TZ_UNNAMED_GROUPS`): ТЗ их не перечисляет,
и слой не вправе их изобретать. Значение вне перечня — отказ **ряда** (`CATALOG_ROW_VALUE_UNKNOWN`
через `require_known`), а не «заячка запрещена»: «брокер прислал то, чего слой не знает», и
«торги запрещены» — разные находки, и одна не должна притворяться другой.

Чего здесь сознательно нет: клиента брокера и метода `GetTradingStatus` (`ADR-054`: клиента нет,
значение приносит порт), носителя `instrument_trading_status` (следующий срез в слоте Alembic
`0014`), истории статусов и «стрима `Info`» как отдельного источника (стрим даёт тот же признак
возраста — момент наблюдения; права не считать возраст `§3.4` не даёт, и это названо в `ADR-100`
п. 7), журнала `§8.7`, метрологии, базы, сети и своего времени: `now` приходит параметром.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Final

from packages.instrument_catalog.guards import (
    CATALOG_ARG_ORDER_KIND_UNKNOWN,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_MOMENT_NOT_AWARE,
    CATALOG_ROW_TEXT_BLANK,
    CATALOG_ROW_VALUE_UNKNOWN,
    CatalogDataError,
    CatalogSetupError,
    require_argument_moment,
    require_flag,
    require_known,
    require_moment,
    require_text,
)

# --- домены ----------------------------------------------------------------------------------

#: Четырнадцать токенов `SecurityTradingStatus`, которые называет `docs/tz/03 §3.4`. Порядок —
#: порядок раздела; `SESSION_ASSIGNED/CLOSE/OPEN` разобраны тремя токенами, потому что слэш в
#: написании ТЗ разделяет имена, а не образует одно имя.
STATUS_TOKENS: Final[tuple[str, ...]] = (
    "NOT_AVAILABLE_FOR_TRADING",
    "OPENING_PERIOD",
    "CLOSING_PERIOD",
    "BREAK_IN_TRADING",
    "NORMAL_TRADING",
    "CLOSING_AUCTION",
    "DARK_POOL_AUCTION",
    "DISCRETE_AUCTION",
    "OPENING_AUCTION_PERIOD",
    "TRADING_AT_CLOSING_AUCTION_PRICE",
    "SESSION_ASSIGNED",
    "SESSION_CLOSE",
    "SESSION_OPEN",
    "STABILIZATION_AUCTION",
)

#: Классы статусов, названные прозой `§3.4`, плюс «иной» — всё, что `§3.4` классом не назвал.
STATUS_CLASS_AUCTION: Final = "аукцион"
STATUS_CLASS_PAUSE: Final = "пауза"
STATUS_CLASS_UNAVAILABLE: Final = "недоступность"
STATUS_CLASS_OTHER: Final = "иной"

STATUS_CLASS_NAMES: Final[tuple[str, ...]] = (
    STATUS_CLASS_AUCTION,
    STATUS_CLASS_PAUSE,
    STATUS_CLASS_UNAVAILABLE,
    STATUS_CLASS_OTHER,
)

#: Классы, при которых заявка запрещена, — ровно три из `§3.4` («аукциона/паузы/недоступности»).
STATUS_FORBIDDEN_CLASSES: Final[tuple[str, ...]] = (
    STATUS_CLASS_AUCTION,
    STATUS_CLASS_PAUSE,
    STATUS_CLASS_UNAVAILABLE,
)

#: Маркёр имени статуса -> класс. Механика вместо домысла: состав класса «аукцион» не
#: переписывается вторым перечнем, а выводится из написания токена.
STATUS_CLASS_MARKERS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "AUCTION": STATUS_CLASS_AUCTION,
        "BREAK": STATUS_CLASS_PAUSE,
        "NOT_AVAILABLE": STATUS_CLASS_UNAVAILABLE,
    }
)

#: Токены, отнесённые к недоступности явно, без маркёра: сессия закрыта или только назначена —
#: торгов нет, хотя имя токена об этом не говорит механикой. Основание — `§3.4` относит к
#: запрещённым «недоступность», а `§4.5`/`§12.5` называют торговые и клиринговые паузы.
STATUS_UNAVAILABLE_TOKENS: Final[tuple[str, ...]] = ("SESSION_CLOSE", "SESSION_ASSIGNED")

#: Группы статусов, которые `§3.4` называет, но имён не приводит: изобретать токены слой не
#: вправе, а промолчать — значит выдать неполный домен за полный.
STATUS_TZ_UNNAMED_GROUPS: Final[tuple[str, ...]] = ("дилерские варианты",)

#: Три `order_type` из `docs/tz/03 §3.3`.
ORDER_KIND_TOKENS: Final[tuple[str, ...]] = ("LIMIT", "MARKET", "BESTPRICE")

#: Род заявки -> поле флага доступности (`§3.4`). У `BESTPRICE` флага в `§3.4` нет: раздел
#: называет ровно два флага, поэтому третий род заявки не имеет измеримого признака — это
#: отдельное слово отказа, а не «флаг выключен» и не «разрешено».
ORDER_KIND_TO_FLAG_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "LIMIT": "limit_available",
        "MARKET": "market_available",
    }
)

#: Роды заявки, у которых `§3.4` флага доступности не держит: дыра названа перечнем, а не
#: промолчана. Отсутствие признака решает вердикт `CATALOG_ORDER_FLAG_NOT_NAMED` — он
#: отличается и от «флаг выключен», и от «разрешено».
ORDER_KIND_WITHOUT_FLAG_FIELD: Final[tuple[str, ...]] = ("BESTPRICE",)

#: Написание флага в `§3.4` -> колонка `§4.3`. Одно отображение на два разных написания.
STATUS_API_FLAG_TO_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "limit_order_available_flag": "limit_available",
        "market_order_available_flag": "market_available",
    }
)

#: Потолок возраста статуса: `§3.4` — «кэш статуса должен быть не старше 30 с». Число названо
#: в секундах тем же разделом, поэтому второго перевода «часы в секунды» в пакете нет.
CATALOG_STATUS_MAX_AGE_SECONDS: Final = 30

# --- вердикты -------------------------------------------------------------------------------

TRADING_STATUS_FORBIDDEN: Final = "TRADING_STATUS_FORBIDDEN"
TRADING_STATUS_ALLOWED: Final = "TRADING_STATUS_ALLOWED"
CATALOG_ORDER_TYPE_UNAVAILABLE: Final = "CATALOG_ORDER_TYPE_UNAVAILABLE"
CATALOG_ORDER_FLAG_NOT_NAMED: Final = "CATALOG_ORDER_FLAG_NOT_NAMED"
CATALOG_STATUS_STALE_30S: Final = "CATALOG_STATUS_STALE_30S"
CATALOG_STATUS_FRESH: Final = "CATALOG_STATUS_FRESH"

CATALOG_AVAILABILITY_VERDICTS: Final[tuple[str, ...]] = (
    TRADING_STATUS_ALLOWED,
    TRADING_STATUS_FORBIDDEN,
    CATALOG_ORDER_TYPE_UNAVAILABLE,
    CATALOG_ORDER_FLAG_NOT_NAMED,
    CATALOG_STATUS_STALE_30S,
)
CATALOG_STATUS_FRESHNESS_VERDICTS: Final[tuple[str, ...]] = (
    CATALOG_STATUS_FRESH,
    CATALOG_STATUS_STALE_30S,
)

#: Порядок шагов проверки: возраст -> класс статуса -> флаг рода заявки. Основание —
#: `REQ-risk-gate-01`: проверяется **актуальный** статус, поэтому просроченное значение не даёт
#: права ни запрещать, ни разрешать.
AVAILABILITY_STEP_ORDER: Final[tuple[str, ...]] = (
    CATALOG_STATUS_STALE_30S,
    TRADING_STATUS_FORBIDDEN,
    CATALOG_ORDER_FLAG_NOT_NAMED,
    CATALOG_ORDER_TYPE_UNAVAILABLE,
)


@dataclass(frozen=True)
class TradingStatusRow:
    """Ряд торгового статуса инструмента — зеркало `docs/tz/04 §4.3` (`instrument_trading_status`).

    Колонки отношения (`uid`, `ts`, `status`, `limit_available`, `market_available`) названы
    полем в поле; `ts` — обязательный осознанный момент (`§4.3` держит его частью первичного
    ключа, `docs/tz/02 §2.7` — всё время в UTC).
    """

    uid: str
    ts: datetime
    status: str
    limit_available: bool
    market_available: bool

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "uid", require_text(self.uid, where="статус uid", word=CATALOG_ROW_TEXT_BLANK)
        )
        object.__setattr__(
            self,
            "ts",
            require_moment(self.ts, where="статус ts", word=CATALOG_ROW_MOMENT_NOT_AWARE),
        )
        object.__setattr__(
            self,
            "status",
            require_known(
                self.status,
                allowed=STATUS_TOKENS,
                where="статус",
                word=CATALOG_ROW_VALUE_UNKNOWN,
            ),
        )
        object.__setattr__(
            self,
            "limit_available",
            require_flag(self.limit_available, where="статус limit_available"),
        )
        object.__setattr__(
            self,
            "market_available",
            require_flag(self.market_available, where="статус market_available"),
        )

    def status_class(self) -> str:
        """Класс статуса: маркёр написания, затем явный перечень, иначе «иной»."""
        for marker, klass in STATUS_CLASS_MARKERS.items():
            if marker in self.status:
                return klass
        if self.status in STATUS_UNAVAILABLE_TOKENS:
            return STATUS_CLASS_UNAVAILABLE
        return STATUS_CLASS_OTHER

    def flag_for_kind(self, order_kind: str) -> bool | None:
        """Флаг доступности рода заявки.

        `None` — у рода флага нет: `§3.4` называет ровно два флага доступности, а `§3.3` — три
        `order_type`. Род без измеримого признака отличается и от «флаг выключен», и от
        «разрешено»: это отдельный вердикт `CATALOG_ORDER_FLAG_NOT_NAMED`. Род вне перечня
        `§3.3` — отказ вызова: опечатка в имени не должна выглядеть «флага нет».
        """
        if order_kind not in ORDER_KIND_TOKENS:
            raise CatalogSetupError(f"род заявки: {CATALOG_ARG_ORDER_KIND_UNKNOWN} ({order_kind})")
        field = ORDER_KIND_TO_FLAG_FIELD.get(order_kind)
        if field is None:
            return None
        value: bool = getattr(self, field)
        return value


@dataclass(frozen=True)
class StatusFreshness:
    """Возраст статуса против потолка в 30 с (`§3.4`)."""

    verdict: str
    age: timedelta
    max_age: timedelta

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_STATUS_FRESHNESS_VERDICTS:
            raise CatalogSetupError(f"StatusFreshness: {CATALOG_ROW_VALUE_UNKNOWN}")
        if self.max_age != timedelta(seconds=CATALOG_STATUS_MAX_AGE_SECONDS):
            raise CatalogDataError(f"StatusFreshness: {CATALOG_ROW_VALUE_UNKNOWN} (потолок)")
        stale = self.verdict == CATALOG_STATUS_STALE_30S
        if stale != (self.age > self.max_age):
            raise CatalogDataError(
                f"StatusFreshness: {CATALOG_ROW_KEY_MISMATCH} (вердикт и возраст)"
            )


@dataclass(frozen=True)
class AvailabilityVerdict:
    """Итог проверки перед заявкой: вердикт, класс статуса и возраст значения."""

    verdict: str
    status_class: str
    age: timedelta
    order_kind: str

    def __post_init__(self) -> None:
        if self.verdict not in CATALOG_AVAILABILITY_VERDICTS:
            raise CatalogSetupError(f"AvailabilityVerdict: {CATALOG_ROW_VALUE_UNKNOWN}")
        if self.status_class not in STATUS_CLASS_NAMES:
            raise CatalogSetupError(f"AvailabilityVerdict: {CATALOG_ROW_VALUE_UNKNOWN} (класс)")
        if self.order_kind not in ORDER_KIND_TOKENS:
            raise CatalogSetupError(f"AvailabilityVerdict: {CATALOG_ARG_ORDER_KIND_UNKNOWN}")
        if self.age > timedelta(seconds=CATALOG_STATUS_MAX_AGE_SECONDS) and (
            self.verdict != CATALOG_STATUS_STALE_30S
        ):
            raise CatalogDataError(
                f"AvailabilityVerdict: {CATALOG_ROW_KEY_MISMATCH} (просроченное значение разрешено)"
            )
        if self.verdict == TRADING_STATUS_ALLOWED and self.status_class in STATUS_FORBIDDEN_CLASSES:
            raise CatalogDataError(
                f"AvailabilityVerdict: {CATALOG_ROW_KEY_MISMATCH} (запрещённый класс разрешён)"
            )


def status_freshness(row: TradingStatusRow, *, now: datetime) -> StatusFreshness:
    """Жив ли статус: `§3.4` даёт потолок 30 с, сравнение — точное, без округления."""
    moment = require_argument_moment(now, where="возраст статуса: now")
    limit = timedelta(seconds=CATALOG_STATUS_MAX_AGE_SECONDS)
    if row.ts > moment:
        raise CatalogDataError(
            f"статус ts: {CATALOG_ROW_VALUE_UNKNOWN} (момент наблюдения в будущем)"
        )
    age = moment - row.ts
    verdict = CATALOG_STATUS_STALE_30S if age > limit else CATALOG_STATUS_FRESH
    return StatusFreshness(verdict=verdict, age=age, max_age=limit)


def order_availability(
    row: TradingStatusRow, *, order_kind: str, now: datetime
) -> AvailabilityVerdict:
    """Разрешена ли заявка рода `order_kind` при этом статусе (`REQ-risk-gate-01`).

    `AC-risk-gate-01` проверяется двумя исходами ряда: `BREAK_IN_TRADING` -> отказ;
    `NORMAL_TRADING` + `limit_available = false` -> лимитная заявка отклонена, рыночная
    разрешена. Третий исход — просроченное значение: возраст проверяется раньше класса статуса,
    потому что `§3.4` требует **актуальный** статус. Род заявки вне перечня `§3.3` — отказ
    вызова, и он происходит до всякого вердикта: ошибка слоя не должна выглядеть «торги
    запрещены».
    """
    kind = _require_order_kind(order_kind)
    fresh = status_freshness(row, now=now)
    klass = row.status_class()
    if fresh.verdict == CATALOG_STATUS_STALE_30S:
        return AvailabilityVerdict(
            verdict=CATALOG_STATUS_STALE_30S,
            status_class=klass,
            age=fresh.age,
            order_kind=kind,
        )
    if klass in STATUS_FORBIDDEN_CLASSES:
        return AvailabilityVerdict(
            verdict=TRADING_STATUS_FORBIDDEN,
            status_class=klass,
            age=fresh.age,
            order_kind=kind,
        )
    flag = row.flag_for_kind(kind)
    if flag is None:
        return AvailabilityVerdict(
            verdict=CATALOG_ORDER_FLAG_NOT_NAMED,
            status_class=klass,
            age=fresh.age,
            order_kind=kind,
        )
    verdict = TRADING_STATUS_ALLOWED if flag else CATALOG_ORDER_TYPE_UNAVAILABLE
    return AvailabilityVerdict(verdict=verdict, status_class=klass, age=fresh.age, order_kind=kind)


def _require_order_kind(order_kind: str) -> str:
    """Род заявки из перечня `§3.3`: чужое имя — отказ вызова до всякого вердикта."""
    if order_kind not in ORDER_KIND_TOKENS:
        raise CatalogSetupError(f"род заявки: {CATALOG_ARG_ORDER_KIND_UNKNOWN} ({order_kind})")
    return order_kind


__all__ = [
    "AVAILABILITY_STEP_ORDER",
    "CATALOG_AVAILABILITY_VERDICTS",
    "CATALOG_ORDER_FLAG_NOT_NAMED",
    "CATALOG_ORDER_TYPE_UNAVAILABLE",
    "CATALOG_STATUS_FRESH",
    "CATALOG_STATUS_FRESHNESS_VERDICTS",
    "CATALOG_STATUS_MAX_AGE_SECONDS",
    "CATALOG_STATUS_STALE_30S",
    "ORDER_KIND_TOKENS",
    "ORDER_KIND_TO_FLAG_FIELD",
    "ORDER_KIND_WITHOUT_FLAG_FIELD",
    "STATUS_API_FLAG_TO_FIELD",
    "STATUS_CLASS_AUCTION",
    "STATUS_CLASS_MARKERS",
    "STATUS_CLASS_NAMES",
    "STATUS_CLASS_OTHER",
    "STATUS_CLASS_PAUSE",
    "STATUS_CLASS_UNAVAILABLE",
    "STATUS_FORBIDDEN_CLASSES",
    "STATUS_TOKENS",
    "STATUS_TZ_UNNAMED_GROUPS",
    "STATUS_UNAVAILABLE_TOKENS",
    "TRADING_STATUS_ALLOWED",
    "TRADING_STATUS_FORBIDDEN",
    "AvailabilityVerdict",
    "StatusFreshness",
    "TradingStatusRow",
    "order_availability",
    "status_freshness",
]
