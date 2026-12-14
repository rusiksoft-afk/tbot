"""`instrument-catalog` (`CAPABILITY_MAP` №9): карточка инструмента, допуск, торговые статусы
и расписание — оффлайн-слой без клиента брокера (задача `T-203` `R1`, `ADR-100`).

Пакет отвечает на четыре вопроса, которые ТЗ разводит по четырём разделам, и держит их одним
словарём отказа и одними границами возраста:

1. **Карточка инструмента** (`card.py`, `docs/tz/03 §3.5`, `docs/tz/04 §4.3`): полна ли карточка
   данных для расчёта заявки (`REQ-instrument-catalog-01`: «с известными лотностью, шагом цены и
   валютой; инструмент без этих данных — отказ»), живы ли её метаданные
   (`REQ-instrument-catalog-02`: «старше 24 ч без повторного подтверждения» — не используются)
   и пора ли её обновлять (раз в 6 ч и по событию).
2. **Допуск к стратегии** (`admission.py`, `docs/tz/01 §1.4`, `REQ-risk-gate-01`): whitelist
   администратора ровно четырьмя признаками, которыми их назвал ТЗ; признаки смежных правил
   `R10`/`R11` называют правило и модуль, который их измеряет, а не выдаются за признак допуска.
3. **Торговый статус и доступность рода заявки** (`trading_status.py`, `docs/tz/03 §3.4`): код
   отказа `TRADING_STATUS_FORBIDDEN` берётся текстом ТЗ; возраст значения — 30 с.
4. **Расписание биржи** (`schedule.py`, `docs/tz/12 §12.5`, `docs/tz/04 §4.3`
   `trading_schedules`): торговый день, окна сессий, возраст календаря в сутки. Локальные «вечные»
   расписания запрещены `docs/tz/02 §2.6`, поэтому календарной арифметики в пакете нет вовсе —
   и это держит гейт среза.

Что закреплено пакетом (и красит CI при ослаблении):

- **Два класса отказа, а не один** (`guards.py`): `CatalogDataError` — ряд источника испорчен,
  `CatalogSetupError` — вызов слою неверен. Ошибка слоя не имеет права выглядеть как «брокер не
  прислал данных»: закрытые перечни слов `CATALOG_ROW_REFUSALS` и `CATALOG_ARG_REFUSALS`
  разделяют эти два случая, и слово обязано называть свой класс.
- **Возраст сравнивается `timedelta`, а не секундами**: границы «ровно 24 ч», «ровно 30 с» и
  «ровно сутки» обязаны быть свежими, а «+1 мкс» — просроченными (пробы на самой границе).
- **Закрытые домены**: статусы торгов — четырнадцатью токенами `§3.4` (группа «дилерские
  варианты» названа как названная без имён, а не изобретена), роды заявок — тремя `order_type`
  `§3.3`, признаки whitelist — четырьмя токенами `§1.4`, группы полей карточки и окна
  расписания —
  зеркалами `§4.3`.
- **Своего времени нет** (момент приходит параметром — приём `ADR-056` п. 3), и времени
  календарного тоже: `calendar`, `zoneinfo`, `weekday()`, `isocalendar()`, `date.fromordinal`
  и календарная арифметика в пакете запрещены.

Чего здесь сознательно нет (границы, а не недоделка):

- **Клиента брокера и методов `GetInstrumentBy`/`GetTradingStatus`/`TradingSchedules`** —
  `ADR-054`: клиента нет до решения заказчика о новой зависимости и новом исходящем адресе.
  Значение приносит порт, определённый следующим срезом; заглушки ответов брокера в пакете нет,
  и выдумать формат ответа «по образцу» слой не вправе.
- **Носителя значения**: `instruments`, `instrument_snapshots`, `trading_schedules`,
  `instrument_trading_status`, `watchlist` из `docs/tz/04 §4.3` — отношения не заведены, слот
  Alembic `0014` этим срезом не занимался. Формы рядов пакета — зеркала колонок `§4.3`, и
  расхождения с ТЗ названы в `ADR-100` (у `instruments` нет колонки `liquidation`, у
  `trading_schedules` нет колонки возраста ряда).
- **Истории изменений карточки** (`REQ-instrument-catalog-03`, `instrument_snapshots`) —
  относится к носителю, а не к слою.
- **Порога ликвидности и спреда** (`REQ-risk-gate-01`): у слоя нет измеримой ликвидности —
  `§3.5` называет `liquidation` для ETF/БПИФ, а `§4.3` держит её колонкой, и это класс рынка,
  а не мера доступности стакана. Позиция заказчику — `ADR-100` п. 8, относится к `T-110`.
- **«Ближайшего разрешённого окна обслуживания»** (`docs/tz/12 §12.5` п. 3) и клиринговых пауз
  инструментов стратегии: нужно чтение нескольких дней расписания и носитель — следующий срез.
- **Журнала `§8.7`, метрологии, базы, сети, очередей и своего кэша.**
- **Снятия допуска и отзыва разрешения**: `admit_instrument` отвечает на «допущен ли сейчас», а
  список разрешений администратора подаёт вызывающий слой; кто и когда его меняет — `T-110`.
"""

from packages.instrument_catalog.admission import (
    ADMISSION_NEIGHBOUR_RULE_DIMENSIONS,
    ADMISSION_PAYLOAD_FIELDS,
    ADMISSION_REFUSALS,
    ADMISSION_STEP_ORDER,
    ADMISSION_VERDICT_PAYLOAD,
    CATALOG_ADMITTED,
    CATALOG_CARD_DELETED,
    CATALOG_DIMENSION_DECIDED_BY_SCHEDULE,
    CATALOG_DIMENSION_DECIDED_BY_TRADING_STATUS,
    CATALOG_UNTRADABLE,
    CATALOG_WHITELIST_DIMENSION_MISSING,
    CATALOG_WHITELIST_EMPTY,
    CATALOG_WRONG_INSTRUMENT_TYPE,
    CATALOG_WRONG_TRADING_SECTION,
    INSTRUMENT_NOT_ALLOWED,
    WHITELIST_DIMENSION_FIELDS,
    WHITELIST_DIMENSION_REFUSALS,
    WHITELIST_DIMENSIONS,
    WHITELIST_FLAG_DIMENSIONS,
    WHITELIST_VALUE_DIMENSIONS,
    AdmissionCriterion,
    AdmissionResult,
    admit_instrument,
)
from packages.instrument_catalog.card import (
    CARD_ADMISSION_FIELDS,
    CARD_COMPUTATION_FIELDS,
    CARD_FIELD_GROUPS,
    CARD_FIELD_KINDS,
    CARD_FIELD_ROLES,
    CARD_FIELDS,
    CARD_KIND_NAMES,
    CARD_LEGACY_FIELDS,
    CARD_NULLABLE_FIELDS,
    CARD_ROLE_NAMES,
    CARD_TZ35_TO_FIELD,
    CARD_TZ35_TOKENS,
    CARD_TZ35_TOKENS_UNMODELED,
    CARD_TZ43_COLUMNS,
    CARD_TZ43_COLUMNS_UNMODELED,
    CARD_TZ43_TO_FIELD,
    CATALOG_CARD_FIELDS_COMPLETE,
    CATALOG_CARD_FIELDS_MISSING,
    CATALOG_CARD_GAP_VERDICTS,
    CATALOG_EVENT_INSTRUMENT_NOT_FOUND,
    CATALOG_EVENT_INSTRUMENT_UNAVAILABLE,
    CATALOG_FIELD_GROUP_ADMISSION,
    CATALOG_FIELD_GROUP_COMPUTATION,
    CATALOG_FRESHNESS_VERDICTS,
    CATALOG_METADATA_CONFIRMATION_UNMEASURED,
    CATALOG_METADATA_FRESH,
    CATALOG_METADATA_MAX_AGE_HOURS,
    CATALOG_METADATA_STALE_24H,
    CATALOG_REFRESH_BY_EVENT,
    CATALOG_REFRESH_DUE,
    CATALOG_REFRESH_HOURS,
    CATALOG_REFRESH_NOT_DUE,
    CATALOG_REFRESH_SIGNALS,
    CATALOG_REFRESH_VERDICTS,
    CardGap,
    InstrumentCard,
    MetadataFreshness,
    RefreshDecision,
    card_metadata_gap,
    metadata_freshness,
    refresh_decision,
)
from packages.instrument_catalog.guards import (
    CATALOG_ALL_REFUSALS,
    CATALOG_ARG_DAY_NOT_DATE,
    CATALOG_ARG_REFUSALS,
    CATALOG_ROW_REFUSALS,
    TEXT_MAX_CHARS,
    CatalogDataError,
    CatalogError,
    CatalogSetupError,
    utc_day,
)
from packages.instrument_catalog.schedule import (
    CATALOG_COLUMN_CARRIER_KEY,
    CATALOG_COLUMN_PAYLOAD_UNPARSED,
    CATALOG_EVENT_TRADING_MISSING,
    CATALOG_NON_TRADING_DAY,
    CATALOG_SCHEDULE_DAY_NOT_NAMED,
    CATALOG_SCHEDULE_FRESH,
    CATALOG_SCHEDULE_FRESHNESS_VERDICTS,
    CATALOG_SCHEDULE_MAX_AGE_HOURS,
    CATALOG_SCHEDULE_REFRESH_BY_EVENT,
    CATALOG_SCHEDULE_REFRESH_DUE,
    CATALOG_SCHEDULE_REFRESH_NOT_DUE,
    CATALOG_SCHEDULE_REFRESH_VERDICTS,
    CATALOG_SCHEDULE_SIGNALS,
    CATALOG_SCHEDULE_STALE_24H,
    CATALOG_SCHEDULE_WINDOW_CLOSED,
    CATALOG_SCHEDULE_WINDOW_OPEN,
    CATALOG_TRADING_DAY,
    CATALOG_TRADING_DAY_VERDICTS,
    CATALOG_WINDOW_VERDICTS,
    SCHEDULE_ROW_SHAPE_REFUSALS,
    SCHEDULE_TZ43_COLUMNS,
    SCHEDULE_TZ43_COLUMNS_UNMODELED,
    SCHEDULE_TZ43_TO_FIELD,
    SCHEDULE_UNMODELED_REASONS,
    SCHEDULE_WINDOW_LABELS,
    SCHEDULE_WINDOW_NONE,
    SCHEDULE_WINDOW_ORDER,
    SCHEDULE_WINDOW_PAIRS,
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
from packages.instrument_catalog.trading_status import (
    AVAILABILITY_STEP_ORDER,
    CATALOG_AVAILABILITY_VERDICTS,
    CATALOG_ORDER_FLAG_NOT_NAMED,
    CATALOG_ORDER_TYPE_UNAVAILABLE,
    CATALOG_STATUS_FRESH,
    CATALOG_STATUS_FRESHNESS_VERDICTS,
    CATALOG_STATUS_MAX_AGE_SECONDS,
    CATALOG_STATUS_STALE_30S,
    ORDER_KIND_TO_FLAG_FIELD,
    ORDER_KIND_TOKENS,
    ORDER_KIND_WITHOUT_FLAG_FIELD,
    STATUS_API_FLAG_TO_FIELD,
    STATUS_CLASS_AUCTION,
    STATUS_CLASS_MARKERS,
    STATUS_CLASS_NAMES,
    STATUS_CLASS_OTHER,
    STATUS_CLASS_PAUSE,
    STATUS_CLASS_UNAVAILABLE,
    STATUS_FORBIDDEN_CLASSES,
    STATUS_TOKENS,
    STATUS_TZ_UNNAMED_GROUPS,
    STATUS_UNAVAILABLE_TOKENS,
    TRADING_STATUS_ALLOWED,
    TRADING_STATUS_FORBIDDEN,
    AvailabilityVerdict,
    StatusFreshness,
    TradingStatusRow,
    order_availability,
    status_freshness,
)

__all__ = [
    "ADMISSION_NEIGHBOUR_RULE_DIMENSIONS",
    "ADMISSION_PAYLOAD_FIELDS",
    "ADMISSION_REFUSALS",
    "ADMISSION_STEP_ORDER",
    "ADMISSION_VERDICT_PAYLOAD",
    "AVAILABILITY_STEP_ORDER",
    "CARD_ADMISSION_FIELDS",
    "CARD_COMPUTATION_FIELDS",
    "CARD_FIELDS",
    "CARD_FIELD_GROUPS",
    "CARD_FIELD_KINDS",
    "CARD_FIELD_ROLES",
    "CARD_KIND_NAMES",
    "CARD_LEGACY_FIELDS",
    "CARD_NULLABLE_FIELDS",
    "CARD_ROLE_NAMES",
    "CARD_TZ35_TOKENS",
    "CARD_TZ35_TOKENS_UNMODELED",
    "CARD_TZ35_TO_FIELD",
    "CARD_TZ43_COLUMNS",
    "CARD_TZ43_COLUMNS_UNMODELED",
    "CARD_TZ43_TO_FIELD",
    "CATALOG_ADMITTED",
    "CATALOG_ALL_REFUSALS",
    "CATALOG_ARG_DAY_NOT_DATE",
    "CATALOG_ARG_REFUSALS",
    "CATALOG_AVAILABILITY_VERDICTS",
    "CATALOG_CARD_DELETED",
    "CATALOG_CARD_FIELDS_COMPLETE",
    "CATALOG_CARD_FIELDS_MISSING",
    "CATALOG_CARD_GAP_VERDICTS",
    "CATALOG_COLUMN_CARRIER_KEY",
    "CATALOG_COLUMN_PAYLOAD_UNPARSED",
    "CATALOG_DIMENSION_DECIDED_BY_SCHEDULE",
    "CATALOG_DIMENSION_DECIDED_BY_TRADING_STATUS",
    "CATALOG_EVENT_INSTRUMENT_NOT_FOUND",
    "CATALOG_EVENT_INSTRUMENT_UNAVAILABLE",
    "CATALOG_EVENT_TRADING_MISSING",
    "CATALOG_FIELD_GROUP_ADMISSION",
    "CATALOG_FIELD_GROUP_COMPUTATION",
    "CATALOG_FRESHNESS_VERDICTS",
    "CATALOG_METADATA_CONFIRMATION_UNMEASURED",
    "CATALOG_METADATA_FRESH",
    "CATALOG_METADATA_MAX_AGE_HOURS",
    "CATALOG_METADATA_STALE_24H",
    "CATALOG_NON_TRADING_DAY",
    "CATALOG_ORDER_FLAG_NOT_NAMED",
    "CATALOG_ORDER_TYPE_UNAVAILABLE",
    "CATALOG_REFRESH_BY_EVENT",
    "CATALOG_REFRESH_DUE",
    "CATALOG_REFRESH_HOURS",
    "CATALOG_REFRESH_NOT_DUE",
    "CATALOG_REFRESH_SIGNALS",
    "CATALOG_REFRESH_VERDICTS",
    "CATALOG_ROW_REFUSALS",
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
    "CATALOG_STATUS_FRESH",
    "CATALOG_STATUS_FRESHNESS_VERDICTS",
    "CATALOG_STATUS_MAX_AGE_SECONDS",
    "CATALOG_STATUS_STALE_30S",
    "CATALOG_TRADING_DAY",
    "CATALOG_TRADING_DAY_VERDICTS",
    "CATALOG_UNTRADABLE",
    "CATALOG_WHITELIST_DIMENSION_MISSING",
    "CATALOG_WHITELIST_EMPTY",
    "CATALOG_WINDOW_VERDICTS",
    "CATALOG_WRONG_INSTRUMENT_TYPE",
    "CATALOG_WRONG_TRADING_SECTION",
    "INSTRUMENT_NOT_ALLOWED",
    "ORDER_KIND_TOKENS",
    "ORDER_KIND_TO_FLAG_FIELD",
    "ORDER_KIND_WITHOUT_FLAG_FIELD",
    "SCHEDULE_ROW_SHAPE_REFUSALS",
    "SCHEDULE_TZ43_COLUMNS",
    "SCHEDULE_TZ43_COLUMNS_UNMODELED",
    "SCHEDULE_TZ43_TO_FIELD",
    "SCHEDULE_UNMODELED_REASONS",
    "SCHEDULE_WINDOW_LABELS",
    "SCHEDULE_WINDOW_NONE",
    "SCHEDULE_WINDOW_ORDER",
    "SCHEDULE_WINDOW_PAIRS",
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
    "TEXT_MAX_CHARS",
    "TRADING_STATUS_ALLOWED",
    "TRADING_STATUS_FORBIDDEN",
    "WHITELIST_DIMENSIONS",
    "WHITELIST_DIMENSION_FIELDS",
    "WHITELIST_DIMENSION_REFUSALS",
    "WHITELIST_FLAG_DIMENSIONS",
    "WHITELIST_VALUE_DIMENSIONS",
    "AdmissionCriterion",
    "AdmissionResult",
    "AvailabilityVerdict",
    "CardGap",
    "CatalogDataError",
    "CatalogError",
    "CatalogSetupError",
    "InstrumentCard",
    "MetadataFreshness",
    "RefreshDecision",
    "ScheduleFreshness",
    "ScheduleRefreshDecision",
    "StatusFreshness",
    "TradingDayVerdict",
    "TradingScheduleRow",
    "TradingStatusRow",
    "WindowVerdict",
    "admit_instrument",
    "card_metadata_gap",
    "metadata_freshness",
    "order_availability",
    "refresh_decision",
    "schedule_freshness",
    "schedule_refresh_decision",
    "status_freshness",
    "trading_day_verdict",
    "utc_day",
    "window_verdict",
]
