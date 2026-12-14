"""Рамка проверок `R01…R35`: порядок, применение к намерению, решения.

Срез `R1` задачи `T-303`. Оформление —
`docs/adr/ADR-101-risk-gate-check-frame-code-registry-and-offline-risk-snapshot-gate.md`.

Здесь один носитель трёх вещей, которые иначе разъехались бы по разным местам:

1. **Порядок проверок.** `docs/tz/06 §6.2`: «проверки выполняются в порядке A→E, первое
   неудовлетворённое условие даёт `Denied(code)`». Порядок даёт `codes.codes_in_order()`, а не
   список в вызывающем слое.
2. **Что читает каждое правило.** Закрытый реестр `CHECK_SPECS`: метрики (`model.RISK_METRICS`) и
   ключи лимитов (`limits.RISK_LIMIT_SPECS`). Гейт сверяет оба реестра **в обе стороны**: метрика
   без читателя и читатель без метрики красят CI одинаково.
3. **Чем заканчивается проверка.** Четыре вердикта (`model.RULE_VERDICTS`): `passed`, `failed`,
   `not_applicable`, `unmeasured`. Пятого нет: «значение не подано» не превращается в прошедшую
   проверку и не становится исключением.

Консервативность (`docs/tz/06 §6.7`): правило, которое **не смогло измерить** значение, блокирует
заявку своим кодом и называет, какого значения не хватило. Молчать о неизмеренном — значит выдать
«мы не проверяли» за «мы проверили и разрешили».

Чисел правил здесь нет: пороги — реестр `limits.py` (значения `§6.5` и три числа правил `§6.1`),
а возраст статуса, карточки и расписания — константы `packages.instrument_catalog` (`ADR-100`).
Числовые литералы этого файла — только `0` и `1`: держит AST-проба гейта.

Что срез **не** делает (остаток `R2`, названный разделом 9 оформления): не заводит носителя
значения (отношения `intents`, `risk_limits`, `risk_events`, `kill_switch_state` из
`docs/tz/04 §4.6`/`§4.8` — слот Alembic `0014` не занимался), не пишет журнал `§8.7`, не читает
базу и брокера, не поднимает `tgbot` и не считает RTO. Значения метрик подаёт вызывающий слой.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from packages.common.config import Contour
from packages.instrument_catalog import admission, schedule, trading_status
from packages.instrument_catalog import card as catalog_card
from packages.instrument_catalog.guards import CatalogDataError
from packages.risk_gate import codes, limits
from packages.risk_gate.model import (
    MARGIN_ENABLED_EVENT,
    METRIC_NOT_REACHED,
    METRIC_UNMEASURED,
    ORDER_TYPES,
    ORDER_TYPES_MARKET_LIKE,
    PERCENT_BASE,
    RISK_ARG_INTENT_SHAPE,
    RISK_ARG_TEXT_BLANK,
    RISK_ARG_VALUES_EMPTY,
    RISK_CODE_NOT_IN_REGISTRY,
    RISK_METRIC_NAME_UNKNOWN,
    RISK_RELAX_BASE_MISSING,
    RISK_RELAX_NOT_DISABLING,
    RISK_RELAX_NOT_HEURISTIC,
    RISK_RELAX_NOT_LESS_STRICT,
    RISK_RELAX_PAIR_UNKNOWN,
    RISK_RELAX_RECORD_MISSING,
    RISK_RELAX_TOTP_MISSING,
    RISK_RELAX_VALUE_NOT_DECIMAL,
    RISK_ROW_DOMAIN_VALUE,
    RISK_ROW_EVENT_CODE_UNKNOWN,
    RISK_ROW_LIMIT_KEY_UNKNOWN,
    RULE_FAILED,
    RULE_NOT_APPLICABLE,
    RULE_PASSED,
    RULE_UNMEASURED,
    SECONDS_PER_DAY,
    SECONDS_PER_HOUR,
    SECONDS_PER_MINUTE,
    SIDES,
    STRATEGY_STATES_ORDER_ALLOWED,
    AppliedRelaxation,
    Approved,
    Decision,
    Denied,
    KillSwitchRow,
    MetricReading,
    RiskEventRow,
    RiskSetupError,
    RiskSnapshot,
    RuleVerdict,
    require_argument_moment,
)
from packages.strategy_engine.contract import (
    PRICE_TYPES,
    TIME_IN_FORCE_VALUES,
    Intent,
)

# --- границы и домены -------------------------------------------------------------------------

#: Способ применения правила (`§6.2`: «первое неудовлетворённое условие даёт отказ» — но
#: правило, которому намерение не адресовано, не имеет права отказывать).
APPLICABILITY_ALWAYS: Final = "всегда"
APPLICABILITY_ORDER_KIND_MARKET: Final = "только заявка без цены"
APPLICABILITY_ORDER_KIND_WITH_PRICE: Final = "только заявка с ценой"
APPLICABILITY_SIDE_BUY: Final = "только покупка"
APPLICABILITY_SIDE_SELL_UNCOVERED: Final = "только продажа без маржи"
APPLICABILITY_MARGIN_ONLY: Final = "только маржинальная сделка"

#: Закрытый перечень способов применения. «Никогда» в перечне нет: правило, которое никогда не
#: применяется, не должно быть в перечне `R01…R35` (§6.4 называет перечень публичным протоколом).
APPLICABILITY_VALUES: Final[tuple[str, ...]] = (
    APPLICABILITY_ALWAYS,
    APPLICABILITY_ORDER_KIND_MARKET,
    APPLICABILITY_ORDER_KIND_WITH_PRICE,
    APPLICABILITY_SIDE_BUY,
    APPLICABILITY_SIDE_SELL_UNCOVERED,
    APPLICABILITY_MARGIN_ONLY,
)

#: Написание рода заявки эскизом `§2.3` и написание флага доступности `§3.4` — одно отображение
#: на два написания, второго слоя перевода в репозитории нет.
RISK_ORDER_TYPE_TO_CATALOG: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "limit": "LIMIT",
        "market": "MARKET",
        "bestprice": "BESTPRICE",
    }
)

#: Правила, которые не снимаются ничем: предпосылки контура и состояние инфраструктуры
#: (`codes.ALWAYS_CHECKED_RULE_CODES`). Снять их вызовом нельзя — отдельного перечня
#: «пропустить правила» в слое нет.
UNSKIPPABLE_RULE_CODES: Final[tuple[str, ...]] = codes.ALWAYS_CHECKED_RULE_CODES

#: Имя записи подтверждения флага маржи — текстом `docs/tz/06 §6.6` п. 4
#: (`risk_events: margin_enabled`). Это **не** код отказа: у записи о циеремонии своего кода
#: `RNN` нет, и подставлять его слой не вправе. Одно имя на событие: второго перечня
#: оснований нет, а булево значение без записи циеремонию не доказывает.
MARGIN_CONFIRMATION_EVENT_CODE: Final = MARGIN_ENABLED_EVENT
MARGIN_CONFIRMATION_BASIS: Final = (
    "docs/tz/06 §6.6: подтверждения флага без записи risk_events слой не принимает"
)

#: Пара полей ряда расписания, от границ которых отсчитывается защитный интервал: полная сессия
#: (`docs/tz/04 §4.3`). Метки окон и их пары даёт каталог (`SCHEDULE_WINDOW_PAIRS`), здесь
#: названо только то, что выбрано для `R11`: окно **активной** сессии, а не полное окно дня.
RISK_SESSION_WINDOW_PAIRS: Final[MappingProxyType[str, tuple[str, str]]] = (
    schedule.SCHEDULE_WINDOW_PAIRS
)

#: Единицы перевода моментов в минуты и часы: `60` и `3600` живут в `model`, а не в правиле.
GUARD_FIELD_PAIR_SIZE: Final = 2

#: Пара полей полного окна дня (`start_ts`/`end_ts` — `docs/tz/04 §4.3`). Ею слой отличает
#: «полное окно дня» от названной сессии: метку окна держит каталог, а слой сверяет только
#: состав полей из его же реестра — подписи меток в слое не копируются.
RISK_SCHEDULE_DAY_PAIR: Final[tuple[str, str]] = ("start_ts", "end_ts")

# --- контуры ----------------------------------------------------------------------------------

#: Написания контуров — из `packages.common.config.Contour` (`docs/tz/02 §2.4`): второго
#: перечня контуров в слое нет, и `R01` сверяет именно эти значения.
CONTOUR_TOKENS: Final[tuple[str, ...]] = tuple(member.value for member in Contour)

# --- проволочная форма намерения --------------------------------------------------------------

#: Роды значений `payload jsonb` (`docs/tz/04 §4.6`): то, чем поле лежит в проволоке, а не то,
#: каким его уже собрала модель.
PAYLOAD_KIND_DECIMAL: Final = "decimal"
PAYLOAD_KIND_COUNT: Final = "count"
PAYLOAD_KIND_FLAG: Final = "flag"
PAYLOAD_KIND_HANDLE: Final = "handle"
PAYLOAD_KIND_MOMENT: Final = "moment"
PAYLOAD_KINDS: Final[tuple[str, ...]] = (
    PAYLOAD_KIND_DECIMAL,
    PAYLOAD_KIND_COUNT,
    PAYLOAD_KIND_FLAG,
    PAYLOAD_KIND_HANDLE,
    PAYLOAD_KIND_MOMENT,
)

#: Проволочная форма намерения (`§2.3` + `§4.6`): поле → род значения в проволоке. Ровно те
#: поля, которые обязан нести `payload jsonb`; `intent_id`/`strategy_id` заполняет сторона
#: записи (`model.RISK_RECORD_ASSIGNED_FIELDS`), поэтому схема их не требует.
RISK_INTENT_PAYLOAD_FIELDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "instrument_uid": PAYLOAD_KIND_HANDLE,
        "side": PAYLOAD_KIND_HANDLE,
        "quantity_lots": PAYLOAD_KIND_COUNT,
        "order_type": PAYLOAD_KIND_HANDLE,
        "price_type": PAYLOAD_KIND_HANDLE,
        "time_in_force": PAYLOAD_KIND_HANDLE,
        "reason": PAYLOAD_KIND_HANDLE,
        "allow_margin": PAYLOAD_KIND_FLAG,
        "max_slippage_bps": PAYLOAD_KIND_COUNT,
        "limit_price": PAYLOAD_KIND_DECIMAL,
        "expires_at": PAYLOAD_KIND_MOMENT,
    }
)

#: Поля проволочной формы, которых может не быть (заявка без цены и без срока).
RISK_INTENT_PAYLOAD_OPTIONAL: Final[tuple[str, ...]] = ("limit_price", "expires_at")

#: Домены полей проволочной формы — те же перечни, что у собранного намерения и у `§3.3`:
#: второго домена «значений из json» слой не заводил.
RISK_INTENT_PAYLOAD_DOMAINS: Final[MappingProxyType[str, tuple[str, ...]]] = MappingProxyType(
    {
        "side": SIDES,
        "order_type": ORDER_TYPES,
        "price_type": PRICE_TYPES,
        "time_in_force": TIME_IN_FORCE_VALUES,
    }
)

# --- понижение строгости ----------------------------------------------------------------------

#: Правила, которые эксперт вправе понизить (`§6.2` REQ-risk-gate-02 и `§6.5`): ровно тройка
#: `codes.HEURISTIC_RULE_CODES`, и пара «правило → ключ лимита» у каждой своя.
RELAXATION_PAIRS: Final[MappingProxyType[str, tuple[str, ...]]] = MappingProxyType(
    {
        "R12": (limits.PRICE_BAND_INSURANCE_KEY,),
        "R13": ("max_spread_bps",),
        "R24": ("max_slippage_bps",),
    }
)

RELAXABLE_RULE_CODES: Final[tuple[str, ...]] = codes.HEURISTIC_RULE_CODES


@dataclass(frozen=True, slots=True)
class RelaxationRecord:
    """Понижение строгости правила, которое обязан назвать эксперт (`§6.4`, `§6.5`).

    `§6.2` (`REQ-risk-gate-02`): понижаются только явно помеченные эвристическими
    (R12, R13, R24), только понижением строгости и с записью в `risk_events`; `§6.5`:
    выше верхней границы — только `expert` с двойным TOTP и записью в `risk_events`. — предпосылки держатся отдельно: «TOTP два раза»
    и «запись есть» отказывают разными словами, иначе отказ не сказал бы, чего не хватило.

    Значение обязано быть **больше** текущего: понизить строгость потолка — значит поднять
    потолок. Ноль правило не снимает (`RISK_RELAX_NOT_DISABLING`): снимануть охрану вызовом
    нельзя ни одним способом.
    """

    code: str
    limit_key: str
    value: Decimal
    totp_confirmed_twice: bool
    record: RiskEventRow | None
    basis: str

    def __post_init__(self) -> None:
        try:
            rule = codes.rule_by_code(self.code)
        except RiskSetupError as error:
            raise RiskSetupError(f"{RISK_CODE_NOT_IN_REGISTRY}: {error}") from error
        if self.code not in RELAXABLE_RULE_CODES:
            raise RiskSetupError(
                f"{RISK_RELAX_NOT_HEURISTIC}: {self.code} — {codes.CORE_RULES_BASIS}"
            )
        if self.limit_key not in RELAXATION_PAIRS[self.code]:
            raise RiskSetupError(
                f"{RISK_RELAX_PAIR_UNKNOWN}: {self.code} понижается ключом "
                f"{RELAXATION_PAIRS[self.code]}, а не {self.limit_key}"
            )
        if self.record is not None and self.record.code != rule.code:
            raise RiskSetupError(
                f"{RISK_ROW_EVENT_CODE_UNKNOWN}: запись называет {self.record.code}, а "
                f"понижается {rule.code}"
            )
        if not isinstance(self.value, Decimal):
            raise RiskSetupError(
                f"{RISK_RELAX_VALUE_NOT_DECIMAL}: {self.code} {self.limit_key} "
                f"({type(self.value).__name__})"
            )
        if self.value <= 0:
            raise RiskSetupError(
                f"{RISK_RELAX_NOT_DISABLING}: {self.code} {self.limit_key} = {self.value} "
                "(ноль снимает правило, а понижать строгость — значит двигать границу)"
            )
        if not self.totp_confirmed_twice:
            raise RiskSetupError(
                f"{RISK_RELAX_TOTP_MISSING}: {self.code} {self.limit_key} "
                "(docs/tz/06 §6.5: двойное TOTP-подтверждение)"
            )
        if self.record is None or not self.basis.strip():
            raise RiskSetupError(
                f"{RISK_RELAX_RECORD_MISSING}: {self.code} {self.limit_key} "
                "(docs/tz/06 §6.4: обязательная запись в risk_events и основание)"
            )

    def applied(self, before: Decimal) -> AppliedRelaxation:
        """Строка применённого понижения: что было и что стало."""
        return AppliedRelaxation(
            code=self.code, limit_key=self.limit_key, before=before, after=self.value
        )


# --- вид лимитов ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LimitView:
    """Значения лимитов одного решения с применёнными понижениями строгости.

    Одно место, где «ряд `risk_limits`», «значение по умолчанию `§6.5`» и «понижение эксперта»
    собираются в одно число. Правило не вправе читать ни один из трёх источников по отдельности:
    иначе не проверить, какое число участвовало в сравнении.
    """

    values: Mapping[str, Decimal]
    notes: tuple[limits.LimitNote, ...] = ()
    relaxations: tuple[AppliedRelaxation, ...] = ()

    def has(self, key: str) -> bool:
        """Есть ли у ключа значение (отсутствие — не ноль)."""
        return key in self.values

    def of(self, key: str) -> Decimal:
        """Значение ключа или отказ с named-словом: подставить ноль — значит соврать."""
        try:
            return self.values[key]
        except KeyError as error:
            raise RiskSetupError(
                f"{RISK_RELAX_BASE_MISSING}: лимит {key} не имеет значения (ни ряда, ни значения "
                "по умолчанию в docs/tz/06 §6.5)"
            ) from error

    def relaxed_keys(self) -> tuple[str, ...]:
        """Ключи, к которым применено понижение (снимок обязан их показывать)."""
        return tuple(item.limit_key for item in self.relaxations)

    def refused_notes(self) -> tuple[limits.LimitNote, ...]:
        """Ряды, которые разрешение не приняло: их обязано назвать правило `R30`."""
        return self.notes


# --- результат правила -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RuleOutcome:
    """Вердикт одного правила: исход, слово причины и прочитанные значения."""

    verdict: str
    reason: str
    readings: tuple[MetricReading, ...] = ()

    def __post_init__(self) -> None:
        if self.verdict not in {RULE_PASSED, RULE_FAILED, RULE_NOT_APPLICABLE, RULE_UNMEASURED}:
            raise RiskSetupError(f"{RISK_ARG_VALUES_EMPTY}: вердикт {self.verdict}")
        if not self.reason.strip():
            raise RiskSetupError(f"{RISK_ARG_TEXT_BLANK}: {self.verdict} без слова причины")


# --- контекст решения -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DecisionContext:
    """Всё, что чтение одного решения может назвать; значения подаёт вызывающий слой.

    Поля разделены по группам `§6.1`, и это порядок проверок, а не украшение: правило группы `A`
    не читает значение группы `E`, если реестр `CHECK_SPECS` его не назвал.

    `intent_payload` — разбор колонки `payload jsonb` (`§4.6`): `R28` сверяет **проволочную**
    форму, а не уже собранный объект. Дефект схемы (`float` вместо `Decimal`, отсутствующее
    обязательное поле) обязан быть виден до очереди заявок, а не после того, как намерение уже
    собрали и оно прошло `__post_init__`.
    """

    # A. контекст и режим (R01…R04)
    contour: str
    credential_contour: str
    boot_complete: bool
    kill_switch: KillSwitchRow | None
    strategy_state: str
    params_hash_declared: str
    params_hash_current: str
    # B. инструмент и биржа (R05…R14)
    market_data_age_ms: int | None
    market_stream_gap_detected: bool
    reconcile_passed: bool
    position_mismatch_count: int
    instrument_quarantined: bool
    admission_verdict: str
    instrument_card: catalog_card.InstrumentCard | None
    trading_status_row: trading_status.TradingStatusRow | None
    schedule_row: schedule.TradingScheduleRow | None
    now: datetime
    # C. объём и покрытие (R15…R21)
    last_price: Decimal | None
    price_band_low: Decimal | None
    price_band_high: Decimal | None
    spread_bps: Decimal | None
    requested_shares: int | None
    buy_max_lots: int | None
    buy_max_market_lots: int | None
    position_lots: Decimal | None
    creates_uncovered_position: bool
    margin_flag_confirmed: bool
    margin_confirmation: RiskEventRow | None
    funds_sufficiency_level: Decimal | None
    missing_funds_amount: Decimal
    equity: Decimal | None
    position_market_value: Decimal | None
    total_exposure_value: Decimal | None
    active_orders_for_instrument: int
    # D. убыток и темп (R22…R27)
    day_pnl: Decimal
    day_start_equity: Decimal | None
    daily_block_engaged: bool
    strategy_drawdown_pct: Decimal | None
    expected_slippage_bps: Decimal | None
    strategy_orders_last_minute: int
    api_budget_allows: bool
    # E. целостность и безопасность (R28…R35)
    duplicate_intent_in_window: bool
    unknown_inflight_order: bool
    intent_payload: Mapping[str, object] | None
    token_valid: bool
    token_expires_at: datetime | None
    clock_skew_seconds: Decimal
    db_healthy: bool
    db_read_only: bool
    db_disk_free_share_pct: Decimal | None
    manual_hold_engaged: bool
    # намерение (`§2.3`) и разрешение значений (`§6.5`)
    intent: Intent
    resolved: limits.EffectiveLimits
    relaxations: tuple[RelaxationRecord, ...] = ()

    def __post_init__(self) -> None:
        require_argument_moment(self.now, where="решение: now")
        if self.token_expires_at is not None:
            require_argument_moment(self.token_expires_at, where="решение: token_expires_at")
        if self.contour not in CONTOUR_TOKENS:
            raise RiskSetupError(
                f"{RISK_ROW_DOMAIN_VALUE}: контур {self.contour!r} вне перечня §2.4"
            )
        if not isinstance(self.intent, Intent):
            raise RiskSetupError(f"{RISK_ARG_INTENT_SHAPE}: намерение {type(self.intent).__name__}")
        if not isinstance(self.resolved, limits.EffectiveLimits):
            raise RiskSetupError(f"{RISK_ARG_VALUES_EMPTY}: лимиты не разрешены (`resolve_limits`)")
        for row in self.relaxations:
            if not isinstance(row, RelaxationRecord):
                raise RiskSetupError(f"{RISK_ARG_VALUES_EMPTY}: понижение не той формы")


# --- реестр правил ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RuleCheck:
    """Объявление проверки: код, группа, способ применения, что читает, чем понижается."""

    code: str
    group: str
    applicability: str
    metrics: tuple[str, ...]
    limit_keys: tuple[str, ...] = ()
    relaxation_keys: tuple[str, ...] = ()
    note: str = ""

    def __post_init__(self) -> None:
        rule = codes.rule_by_code(self.code)
        if rule.group != self.group:
            raise RiskSetupError(
                f"{RISK_CODE_NOT_IN_REGISTRY}: {self.code} группа {self.group}, а реестр кодов "
                f"говорит {rule.group}"
            )
        if self.applicability not in APPLICABILITY_VALUES:
            raise RiskSetupError(f"{RISK_ARG_VALUES_EMPTY}: применение {self.applicability}")
        for name in self.metrics:
            if name not in _metric_names():
                raise RiskSetupError(f"{RISK_METRIC_NAME_UNKNOWN}: {self.code} читает {name}")
        for key in self.limit_keys:
            if key not in limits.RISK_LIMIT_SPECS:
                raise RiskSetupError(f"{RISK_ROW_LIMIT_KEY_UNKNOWN}: {self.code} читает {key}")
        if self.code not in codes.HEURISTIC_RULE_CODES and self.relaxation_keys:
            raise RiskSetupError(
                f"{RISK_RELAX_NOT_HEURISTIC}: {self.code} понижается ключом "
                f"{self.relaxation_keys}, а {codes.CORE_RULES_BASIS}"
            )
        if not self.note.strip():
            raise RiskSetupError(f"{RISK_ARG_TEXT_BLANK}: {self.code} без описания")


def _metric_names() -> tuple[str, ...]:
    from packages.risk_gate import model as risk_model

    return tuple(risk_model.RISK_METRICS)


def _check(
    code: str,
    applicability: str,
    metric_names: tuple[str, ...],
    limit_keys: tuple[str, ...] = (),
    note: str = "",
) -> RuleCheck:
    return RuleCheck(
        code=code,
        group=codes.rule_group(code),
        applicability=applicability,
        metrics=metric_names,
        limit_keys=limit_keys,
        relaxation_keys=RELAXATION_PAIRS.get(code, ()),
        note=note or codes.rule_title(code),
    )


#: Все 35 правил: порядок `A…E`, применение и читаемые значения. Гейт закрывает их числом
#: (`codes.RULE_COUNT`) и составом; метрики и ключи лимитов сверяются с обоими реестрами.
CHECK_SPECS: Final[MappingProxyType[str, RuleCheck]] = MappingProxyType(
    {
        spec.code: spec
        for spec in (
            _check("R01", APPLICABILITY_ALWAYS, ("contour_strategy", "contour_credential")),
            _check("R02", APPLICABILITY_ALWAYS, ("boot_complete",)),
            _check("R03", APPLICABILITY_ALWAYS, ("kill_switch_engaged", "kill_switch_reason")),
            _check("R04", APPLICABILITY_ALWAYS, ("strategy_state",)),
            _check(
                "R05",
                APPLICABILITY_ALWAYS,
                ("market_data_age_ms", "market_stream_gap_detected"),
                ("max_price_age_ms",),
            ),
            _check("R06", APPLICABILITY_ALWAYS, ("reconcile_passed", "position_mismatch_count")),
            _check("R07", APPLICABILITY_ALWAYS, ("instrument_quarantined",)),
            _check("R08", APPLICABILITY_ALWAYS, ("catalog_admission_verdict",)),
            _check(
                "R09",
                APPLICABILITY_ALWAYS,
                ("metadata_missing_fields", "metadata_age_hours", "instrument_lot"),
            ),
            _check("R10", APPLICABILITY_ALWAYS, ("trading_status_token", "availability_verdict")),
            _check("R11", APPLICABILITY_ALWAYS, ("session_verdict",), ("session_guard_min",)),
            _check(
                "R12",
                APPLICABILITY_ALWAYS,
                ("last_price", "price_band_low", "price_band_high"),
                (limits.PRICE_BAND_INSURANCE_KEY,),
            ),
            _check("R13", APPLICABILITY_ALWAYS, ("spread_bps",), ("max_spread_bps",)),
            _check("R14", APPLICABILITY_ORDER_KIND_WITH_PRICE, ("min_price_increment",)),
            _check(
                "R15",
                APPLICABILITY_ALWAYS,
                ("instrument_lot", "quantity_lots_declared", "requested_shares"),
            ),
            _check(
                "R16",
                APPLICABILITY_SIDE_BUY,
                ("buy_max_lots", "buy_max_market_lots", "quantity_lots_declared"),
            ),
            _check("R17", APPLICABILITY_SIDE_SELL_UNCOVERED, ("position_lots",)),
            _check(
                "R18",
                APPLICABILITY_ALWAYS,
                (
                    "creates_uncovered_position",
                    "margin_flag_confirmed",
                    "margin_confirmation_recorded",
                ),
            ),
            _check(
                "R19",
                APPLICABILITY_MARGIN_ONLY,
                ("funds_sufficiency_level", "missing_funds_amount"),
                ("margin_safety_min",),
            ),
            _check(
                "R20",
                APPLICABILITY_ALWAYS,
                ("equity", "position_market_value", "total_exposure_value"),
                ("max_position_pct", "max_total_exposure_pct"),
            ),
            _check(
                "R21",
                APPLICABILITY_ALWAYS,
                ("active_orders_for_instrument",),
                ("max_active_orders_per_instrument",),
            ),
            _check(
                "R22",
                APPLICABILITY_ALWAYS,
                ("day_pnl", "day_start_equity", "daily_block_engaged"),
                ("daily_loss_limit_pct",),
            ),
            _check(
                "R23",
                APPLICABILITY_ALWAYS,
                ("strategy_drawdown_pct",),
                ("grid.max_drawdown_pct",),
            ),
            _check(
                "R24",
                APPLICABILITY_ORDER_KIND_MARKET,
                ("expected_slippage_bps",),
                ("max_slippage_bps",),
            ),
            _check(
                "R25",
                APPLICABILITY_ALWAYS,
                ("strategy_orders_last_minute", "api_budget_allows"),
                ("max_orders_per_min_per_strategy",),
            ),
            _check(
                "R26", APPLICABILITY_ALWAYS, ("duplicate_intent_in_window",), ("dedup_window_s",)
            ),
            _check("R27", APPLICABILITY_ALWAYS, ("unknown_inflight_order",)),
            _check("R28", APPLICABILITY_ALWAYS, ("intent_schema_valid",)),
            _check("R29", APPLICABILITY_ALWAYS, ("params_hash_declared", "params_hash_current")),
            _check("R30", APPLICABILITY_ALWAYS, ("limit_rows_refused",)),
            _check("R31", APPLICABILITY_ALWAYS, ("token_valid", "token_expires_at")),
            _check("R32", APPLICABILITY_ALWAYS, ("clock_skew_seconds",)),
            _check("R33", APPLICABILITY_ALWAYS, ("db_healthy", "db_read_only")),
            _check("R34", APPLICABILITY_ALWAYS, ("db_disk_free_share_pct",)),
            _check("R35", APPLICABILITY_ALWAYS, ("manual_hold_engaged",)),
        )
    }
)

#: Порядок исполнения — порядок перечня кодов (`§6.2`: `A→E`). Второй очереди в слое нет.
CHECK_ORDER: Final[tuple[str, ...]] = codes.codes_in_order()


# --- ряды снимка ------------------------------------------------------------------------------


def _unit(name: str) -> str:
    from packages.risk_gate import model as risk_model

    spec = risk_model.RISK_METRICS.get(name)
    if spec is None:
        raise RiskSetupError(f"{RISK_METRIC_NAME_UNKNOWN}: {name}")
    return spec.unit


def _reading(name: str, value: object) -> MetricReading:
    """Ряд значения: род и единицу берёт реестр, а не вызывающее правило."""
    if value is None:
        return _unmeasured(name, f"значение {name} не подано вызывающим слоем")
    return MetricReading(name=name, value=value, unit=_unit(name))


def _unmeasured(name: str, reason: str) -> MetricReading:
    """Ряд неизмеренного значения: пустое значение названо словом, а не нулём."""
    return MetricReading(name=name, value=None, unit=METRIC_UNMEASURED, reason=reason)


def _not_reached(name: str, code: str, stopped_at: str) -> MetricReading:
    """Ряд значения, которое не читалось: обход оборвался раньше (`§6.2`).

    Причина называет **оба** кода: какое правило не дошло до этой метрики и на каком отказе
    остановился обход. Иначе снимок говорил бы «не проверяли», но не отвечал бы, почему —
    а спор `§6.2` «почему не торговали» закрывается записью, а не пересчётом задним числом.
    """
    return MetricReading(
        name=name,
        value=None,
        unit=METRIC_NOT_REACHED,
        reason=(
            f"правило {code} не исполнялось: обход оборвался на {stopped_at} "
            "(значение не мерилось, а не «мерилось и прошло»)"
        ),
    )


def _declared_lots(intent: Intent) -> Decimal:
    """Объявленный объём как `Decimal`: метрика signed, а лоты целые (`§2.3`)."""
    return Decimal(intent.quantity_lots)


def _declared_slippage(intent: Intent) -> Decimal:
    """Потолок проскальзывания, объявленный стратегией (`§2.3`)."""
    return Decimal(intent.max_slippage_bps)


# --- правила ----------------------------------------------------------------------------------

RuleFunction = Callable[[DecisionContext, LimitView], RuleOutcome]


def rule_R01(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R01`: контур стратегии и контур токена/счёта обязаны совпадать (`§6.1` п. 1)."""
    readings = (
        _reading("contour_strategy", context.contour),
        _reading("contour_credential", context.credential_contour),
    )
    if context.credential_contour not in CONTOUR_TOKENS:
        return RuleOutcome(
            RULE_FAILED,
            f"R01 контур токена {context.credential_contour!r} вне перечня §2.4 — сравнивать "
            "не с чем",
            readings,
        )
    if context.contour == context.credential_contour:
        return RuleOutcome(
            RULE_PASSED, f"контур {context.contour} назван и стратегией, и токеном", readings
        )
    return RuleOutcome(
        RULE_FAILED,
        f"R01 контур стратегии {context.contour} не совпадает с контуром токена "
        f"{context.credential_contour}",
        readings,
    )


def rule_R02(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R02`: последовательность загрузки контура завершена (`docs/tz/02 §2.5`)."""
    readings = (_reading("boot_complete", context.boot_complete),)
    if context.boot_complete:
        return RuleOutcome(RULE_PASSED, "последовательность загрузки завершена", readings)
    return RuleOutcome(
        RULE_FAILED,
        "R02 загрузка контура не завершена — заявки шлёт не готовый контур (§2.5, ADR-030)",
        readings,
    )


def rule_R03(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R03`: рубильник выключен; строка `kill_switch_state` обязана быть названа."""
    if context.kill_switch is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R03 состояния рубильника нет: отсутствие строки не читается как «не включён» (§6.7)",
            (
                _unmeasured("kill_switch_engaged", "строка kill_switch_state не подана"),
                _unmeasured("kill_switch_reason", "строка kill_switch_state не подана"),
            ),
        )
    row = context.kill_switch
    if row.engaged:
        return RuleOutcome(
            RULE_FAILED,
            f"R03 рубильник включён: {row.reason} (кто включил: {row.engaged_by})",
            (
                _reading("kill_switch_engaged", True),
                _reading("kill_switch_reason", row.reason),
            ),
        )
    return RuleOutcome(RULE_PASSED, "рубильник выключен", (_reading("kill_switch_engaged", False),))


def rule_R04(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R04`: состояние экземпляра стратегии разрешает заявки (`armed`/`running`, `§4.7`)."""
    readings = (_reading("strategy_state", context.strategy_state),)
    if context.strategy_state in STRATEGY_STATES_ORDER_ALLOWED:
        return RuleOutcome(
            RULE_PASSED, f"состояние {context.strategy_state} разрешает заявки", readings
        )
    return RuleOutcome(
        RULE_FAILED,
        f"R04 состояние {context.strategy_state} заявок не разрешает (§4.7; неизвестное "
        "состояние тоже — ADR-070 запрещает мутации до сверки)",
        readings,
    )


def rule_R05(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R05`: рыночные данные не старше предела, разрыва потока нет."""
    key = "max_price_age_ms"
    readings = (
        _reading("market_data_age_ms", context.market_data_age_ms),
        _reading("market_stream_gap_detected", context.market_stream_gap_detected),
    )
    if context.market_data_age_ms is None or not view.has(key):
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R05 возраста данных или предела {key} нет — сравнивать не с чем (§6.7)",
            readings,
        )
    age = Decimal(context.market_data_age_ms)
    ceiling = view.of(key)
    if context.market_stream_gap_detected:
        return RuleOutcome(
            RULE_FAILED,
            "R05 в потоке рыночных данных разрыв — цена не подтверждена (§6.1)",
            readings,
        )
    if age > ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R05 рыночные данные старше {ceiling} мс: возраст {age} мс",
            readings,
        )
    return RuleOutcome(RULE_PASSED, f"данные возрастом {age} мс свежее предела {ceiling}", readings)


def rule_R06(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R06`: последняя сверка позиций пройдена, расхождений по инструменту нет."""
    readings = (
        _reading("reconcile_passed", context.reconcile_passed),
        _reading("position_mismatch_count", context.position_mismatch_count),
    )
    if not context.reconcile_passed:
        return RuleOutcome(RULE_FAILED, "R06 последняя сверка позиций не пройдена", readings)
    if context.position_mismatch_count:
        return RuleOutcome(
            RULE_FAILED,
            f"R06 расхождений позиций {context.position_mismatch_count}: торговать по ним "
            "нельзя, пока не разобрались (§6.7)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "сверка позиций чиста", readings)


def rule_R07(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R07`: инструмент не в изоляции (`ADR-071` поднимает её без участия гейта)."""
    readings = (_reading("instrument_quarantined", context.instrument_quarantined),)
    if context.instrument_quarantined:
        return RuleOutcome(
            RULE_FAILED,
            "R07 инструмент в изоляции из-за неизвестной заявки или расхождения (ADR-071)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "инструмент не в изоляции", readings)


def rule_R08(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R08`: инструмент допущен списком администратора — вердикт каталога (`ADR-100`).

    Код `R08` и слово находки каталога `INSTRUMENT_NOT_ALLOWED` — одно и то же событие: `§1.4`
    и `§6.1` назвали его одним именем, и второго имени слой не заводил.
    """
    verdict = context.admission_verdict
    if verdict == admission.CATALOG_ADMITTED:
        return RuleOutcome(
            RULE_PASSED,
            "каталог допустил инструмент по списку администратора",
            (_reading("catalog_admission_verdict", verdict),),
        )
    if verdict in admission.ADMISSION_REFUSALS:
        return RuleOutcome(
            RULE_FAILED,
            f"R08 допуск каталога отказал: {verdict} (признаки — §1.4, ADR-100)",
            (_reading("catalog_admission_verdict", verdict),),
        )
    return RuleOutcome(
        RULE_UNMEASURED,
        f"R08 вердикт допуска {verdict!r} вне перечня каталога — допуск не измерен",
        (_unmeasured("catalog_admission_verdict", f"вердикт {verdict!r} вне перечня ADR-100"),),
    )


def rule_R09(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R09`: карточка полна расчётных полей и подтверждена не старше предела каталога."""
    card = context.instrument_card
    if card is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R09 карточки инструмента нет: полноту полей и возраст проверять не на чём",
            (
                _unmeasured("metadata_missing_fields", "карточка не подана"),
                _unmeasured("metadata_age_hours", "карточка не подана"),
                _unmeasured("instrument_lot", "карточка не подана"),
            ),
        )
    gap = catalog_card.card_metadata_gap(card, group=catalog_card.CATALOG_FIELD_GROUP_COMPUTATION)
    freshness = catalog_card.metadata_freshness(card, now=context.now)
    age_hours = None
    if freshness.age is not None:
        age_hours = Decimal(_whole_seconds(freshness.age)) / Decimal(SECONDS_PER_HOUR)
    readings = (
        MetricReading(
            name="metadata_missing_fields",
            value=gap.missing_fields,
            unit=_unit("metadata_missing_fields"),
        ),
        _reading("metadata_age_hours", age_hours),
        _reading("instrument_lot", card.lot),
    )
    if gap.verdict == catalog_card.CATALOG_CARD_FIELDS_MISSING:
        return RuleOutcome(
            RULE_FAILED,
            f"R09 карточке не хватает полей {', '.join(gap.missing_fields)} (§6.1 п. 9, "
            "REQ-instrument-catalog-01)",
            readings,
        )
    if card.lot is None:
        return RuleOutcome(
            RULE_FAILED, "R09 лотности в карточке нет — объём заявки перевести нельзя", readings
        )
    if freshness.verdict == catalog_card.CATALOG_METADATA_STALE_24H:
        return RuleOutcome(
            RULE_FAILED,
            f"R09 расчётные метаданные старше {catalog_card.CATALOG_METADATA_MAX_AGE_HOURS} ч "
            "(ADR-100 берёт потолок из REQ-instrument-catalog-02)",
            readings,
        )
    if freshness.verdict == catalog_card.CATALOG_METADATA_CONFIRMATION_UNMEASURED:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R09 момента подтверждения метаданных нет: «не измерено» не бывает «свежо» (§12.5)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "карточка полна и подтверждена своевременно", readings)


def rule_R10(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R10`: род заявки разрешён текущим статусом торгов — вердикт каталога (`ADR-100`)."""
    row = context.trading_status_row
    if row is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R10 ряда торгового статуса нет: статус не измерен, а не «разрешено» (§3.4)",
            (
                _unmeasured("trading_status_token", "ряд instrument_trading_status не подан"),
                _unmeasured("availability_verdict", "ряд instrument_trading_status не подан"),
            ),
        )
    kind = RISK_ORDER_TYPE_TO_CATALOG.get(context.intent.order_type)
    if kind is None:
        return RuleOutcome(
            RULE_FAILED,
            f"R10 род заявки {context.intent.order_type!r} вне перечня §3.3 — доступность "
            "не определена",
            (
                _reading("trading_status_token", row.status),
                _unmeasured("availability_verdict", "род заявки вне перечня §3.3"),
            ),
        )
    verdict = trading_status.order_availability(row, order_kind=kind, now=context.now)
    readings = (
        _reading("trading_status_token", row.status),
        _reading("availability_verdict", verdict.verdict),
    )
    if verdict.verdict == trading_status.TRADING_STATUS_ALLOWED:
        return RuleOutcome(RULE_PASSED, f"статус {row.status} разрешает заявку {kind}", readings)
    return RuleOutcome(
        RULE_FAILED,
        f"R10 статус {row.status} (класс {verdict.status_class}) заявку {kind} не разрешает: "
        f"{verdict.verdict}",
        readings,
    )


def rule_R11(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R11`: момент внутри окна торгов и вне защитного интервала (`session_guard_min`).

    Окно даёт каталог (`schedule.window_verdict`, `ADR-100`): слой не пересобирает грамматику
    окон, а спрашивает её. Защитный интервал отсчитывается от границ **активной** сессии, метку
    которой вернул каталог, а пару её полей называет реестр каталога
    (`SCHEDULE_WINDOW_PAIRS`) — второй грамматики окон в слой не заводилось. Это названное
    чтение `§6.1` п. 11 (`ADR-101` п. 6).
    """
    row = context.schedule_row
    if row is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R11 ряда расписания нет: торговое окно не измерено",
            (_unmeasured("session_verdict", "ряд trading_schedules не подан"),),
        )
    try:
        verdict = schedule.window_verdict(row, moment=context.now)
    except CatalogDataError as error:
        reason = f"ряд расписания отвечает за другой день: {error}"
        return RuleOutcome(
            RULE_UNMEASURED,
            "R11 расписание не отвечает за этот момент (ряд держит свой день)",
            (_unmeasured("session_verdict", reason),),
        )
    readings = (_reading("session_verdict", verdict.verdict),)
    if verdict.verdict == schedule.CATALOG_SCHEDULE_WINDOW_CLOSED:
        return RuleOutcome(
            RULE_FAILED,
            f"R11 момент вне окна торгов ({verdict.window}) — {verdict.exchange} {verdict.day}",
            readings,
        )
    if _window_is_day_span(verdict.window):
        named = _named_session_bounds(row)
        if named:
            return RuleOutcome(
                RULE_FAILED,
                f"R11 момент {verdict.exchange} {verdict.day}: сессию ряда не накрывает "
                f"(полное окно дня {named}) — клиринг или пауза между сессиями (§6.1 п. 11)",
                readings,
            )
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R11 {verdict.exchange} {verdict.day}: ряд называет только полное окно дня, "
            "сессии в нём нет — вне сессии считать нечем (§6.7)",
            readings,
        )
    key = "session_guard_min"
    if not view.has(key):
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R11 окна открыты, но значения {key} нет: §6.1 называет защитный интервал, а §6.5 "
            "значения ему не даёт",
            readings,
        )
    guard = view.of(key)
    minutes = _minutes_to_guard(row, verdict.window, context.now)
    if minutes is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R11 границ окна {verdict.window!r} в ряду нет — отсчитать защитный интервал "
            "не от чего",
            readings,
        )
    if minutes < guard:
        return RuleOutcome(
            RULE_FAILED,
            f"R11 до границы сессии {minutes} мин, а защитный интервал {guard} мин (§6.1 п. 11)",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"сессия {verdict.window} открыта, запас {minutes} мин не меньше {guard}",
        readings,
    )


def _window_is_day_span(window: str) -> bool:
    """Относится ли метка окна к полному дню, а не к названной сессии.

    Признак — **пара полей** метки из реестра каталога (`SCHEDULE_WINDOW_PAIRS`), а не копия
    её подписи: каталог называет окно «полная сессия» словами, и повторять это слово в слое
    значило бы завести второй источник метки (`ADR-100` держит метки у себя).
    """
    return RISK_SESSION_WINDOW_PAIRS.get(window) == RISK_SCHEDULE_DAY_PAIR


def _named_session_bounds(row: schedule.TradingScheduleRow) -> str:
    """Какие именованные сессии у ряда есть (пары полей даёт реестр каталога).

    Ответ печатается словами «основная сессия есть/нет» — сам момент в тексте не называется,
    чтобы дата не уезжала в тесты и в журнал.
    """
    parts: list[str] = []
    for label, pair in RISK_SESSION_WINDOW_PAIRS.items():
        if pair == RISK_SCHEDULE_DAY_PAIR or len(pair) != GUARD_FIELD_PAIR_SIZE:
            continue
        present = all(getattr(row, field) is not None for field in pair)
        parts.append(f"{label} {'есть' if present else 'нет'}")
    return ", ".join(parts)


def _minutes_to_guard(
    row: schedule.TradingScheduleRow, window: str, moment: datetime
) -> Decimal | None:
    """Минуты от момента до ближайшей границы активной сессии (пару полей даёт каталог).

    Дистанция считается целыми разрядами `timedelta` (`days`, `seconds`), а не
    `total_seconds()`: `float` в слой не заходит даже через стандартную библиотеку (`ADR-056`
    п. 5). Доли минуты отбрасываются вниз — это консервативно: заявка у самой границы
    отказывает, а не проезжает.
    """
    pair = RISK_SESSION_WINDOW_PAIRS.get(window)
    if pair is None or len(pair) != GUARD_FIELD_PAIR_SIZE:
        return None
    bounds = [getattr(row, field) for field in pair]
    if any(bound is None for bound in bounds):
        return None
    distances = [_whole_seconds(abs(bound - moment)) for bound in bounds]
    return Decimal(min(distances) // SECONDS_PER_MINUTE)


def _whole_seconds(span: timedelta) -> int:
    """Целые секунды интервала без `float`: `days` и `seconds` — целые разряды `timedelta`."""
    return span.days * SECONDS_PER_DAY + span.seconds


def rule_R12(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R12`: цена в допустимом коридоре: границы биржи/конфига, страховка — `±20 %`.

    Ссылка цены: заявка `limit` отвечает своей ценой, заявка без цены — последней ценой
    (`§5.1`: рыночная идёт с `max_slippage_bps`, а не с ценой). Коридор: пара
    `price_band_low`/`price_band_high` из данных биржи; если её нет — страховка `±20 %` от
    последней цены (`§6.1` п. 12), число держит `limits.RULE_TZ_NUMBERS`.
    """
    readings = (
        _reading("last_price", context.last_price),
        _reading("price_band_low", context.price_band_low),
        _reading("price_band_high", context.price_band_high),
    )
    reference = (
        context.intent.limit_price
        if context.intent.order_type == "limit" and context.intent.limit_price is not None
        else context.last_price
    )
    if reference is None or context.last_price is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R12 ни цены заявки, ни последней цены нет: коридор проверить нечем",
            readings,
        )
    if context.price_band_low is not None and context.price_band_high is not None:
        low, high = context.price_band_low, context.price_band_high
        source = "границы биржи/конфига"
    else:
        key = limits.PRICE_BAND_INSURANCE_KEY
        if not view.has(key):
            return RuleOutcome(
                RULE_UNMEASURED,
                f"R12 границ биржи нет, а значения {key} (страховка §6.1 п. 12) нет — коридор "
                "не измерен",
                readings,
            )
        percent = view.of(key)
        low = context.last_price * (Decimal(1) - percent / PERCENT_BASE)
        high = context.last_price * (Decimal(1) + percent / PERCENT_BASE)
        source = f"страховка ±{percent} % от последней цены"
    if reference < low or reference > high:
        return RuleOutcome(
            RULE_FAILED, f"R12 цена {reference} вне коридора {low}…{high} ({source})", readings
        )
    return RuleOutcome(
        RULE_PASSED, f"цена {reference} внутри коридора {low}…{high} ({source})", readings
    )


def rule_R13(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R13`: спред не хуже предела ликвидности (`max_spread_bps`)."""
    key = "max_spread_bps"
    readings = (_reading("spread_bps", context.spread_bps),)
    if context.spread_bps is None or not view.has(key):
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R13 спреда или предела {key} нет: §6.5 значения не даёт, нужен ряд risk_limits "
            "(§6.7: отсутствие ликвидности = отказ)",
            readings,
        )
    ceiling = view.of(key)
    if context.spread_bps > ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R13 спред {context.spread_bps} бп хуже предела {ceiling} бп",
            readings,
        )
    return RuleOutcome(RULE_PASSED, f"спред {context.spread_bps} бп в пределах {ceiling}", readings)


def rule_R14(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R14`: цена кратна шагу (`min_price_increment` карточки).

    Шаг читается **только** карточкой инструмента (`§6.1` п. 14 называет источник): второго
    поля решения под то же число в `DecisionContext` нет намеренно — два носителя одного
    значения разошлись бы, и snapshot отвечал бы не на тот вопрос, который решило правило.
    """
    if context.intent.order_type != "limit" or context.intent.limit_price is None:
        return RuleOutcome(
            RULE_NOT_APPLICABLE,
            "R14 у заявки этого рода цены нет — кратность шагу не к чему применять",
            (_unmeasured("min_price_increment", "заявка без цены"),),
        )
    tick = None if context.instrument_card is None else context.instrument_card.min_price_increment
    readings = (_reading("min_price_increment", tick),)
    if tick is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R14 шага цены в карточке нет — нормализацию проверить нельзя",
            readings,
        )
    remainder = context.intent.limit_price % tick
    if remainder != 0:
        return RuleOutcome(
            RULE_FAILED,
            f"R14 цена {context.intent.limit_price} не кратна шагу {tick} "
            "(остаток по модулю nonzero)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, f"цена кратна шагу {tick}", readings)


def rule_R15(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R15`: количество больше нуля и кратно лотности (`§6.1` п. 15).

     `Intent.quantity_lots` (`§2.3`) уже считает лотами, поэтому кратность лотности к нему
    применяется через штуки: `requested_shares` — количество в штуках, если вызывающий слой
     задаёт его явно (`payload` `§4.6` несёт и штуки, и лоты). Без него проверятся только
     положительность лотов, и это названная граница правила, а не пропуск.
    """
    lot = None if context.instrument_card is None else context.instrument_card.lot
    lots = _declared_lots(context.intent)
    shares = context.requested_shares
    # счёт в штуках реестр метрик держит.decimal-разрядом: целое от вызывающего слоя
    # переводится тем же `Decimal`, что и лоты, иначе снимок печатал бы два рода чисел
    shares_value = None if shares is None else Decimal(shares)
    readings = (
        _reading("instrument_lot", lot),
        _reading("quantity_lots_declared", lots),
        _unmeasured("requested_shares", "вызывающий слой не объявлял количество в штуках")
        if shares_value is None
        else _reading("requested_shares", shares_value),
    )
    if lots <= 0 or (shares is not None and shares <= 0):
        return RuleOutcome(
            RULE_FAILED,
            f"R15 количество неположительное: лотов {lots}, штук {shares} (§6.1 п. 15: «или ≤0»)",
            readings,
        )
    if shares is None:
        return RuleOutcome(
            RULE_PASSED,
            f"{lots} лотов больше нуля; кратность лотности {lot} к штукам не применялась — "
            "количество в штуках не объявлено (§6.1 п. 15, названная граница)",
            readings,
        )
    if lot is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R15 лотности инструмента нет — кратность штук проверить нельзя",
            readings,
        )
    share_lot = Decimal(shares) / lot
    if share_lot != share_lot.to_integral_value():
        return RuleOutcome(
            RULE_FAILED,
            f"R15 {shares_value} штук не кратно лотности {lot} (§6.1 п. 15)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, f"{shares} штук кратно лотности {lot}, лотов {lots}", readings)


def rule_R16(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R16`: покупка не больше доступных средств (для рыночной — отдельное число)."""
    if context.intent.side != "buy":  # покупка расходует средства (§6.1 п. 16)
        return RuleOutcome(
            RULE_NOT_APPLICABLE,
            "R16 продажа не расходует средства — доступные лоты к ней не относятся",
            (
                _unmeasured("buy_max_lots", "заявка не покупка"),
                _unmeasured("buy_max_market_lots", "заявка не покупка"),
                _reading("quantity_lots_declared", _declared_lots(context.intent)),
            ),
        )
    priceless = context.intent.order_type in ORDER_TYPES_MARKET_LIKE
    key = "buy_max_market_lots" if priceless else "buy_max_lots"
    available = context.buy_max_market_lots if priceless else context.buy_max_lots
    readings = (
        _reading("buy_max_lots", context.buy_max_lots),
        _reading("buy_max_market_lots", context.buy_max_market_lots),
        _reading("quantity_lots_declared", _declared_lots(context.intent)),
    )
    if available is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R16 значения {key} нет (§6.1 п. 16 называет его отдельным для рыночных заявок)",
            readings,
        )
    declared = _declared_lots(context.intent)
    if declared > Decimal(available):
        return RuleOutcome(
            RULE_FAILED,
            f"R16 покупка {declared} лотов больше доступных {available} ({key})",
            readings,
        )
    return RuleOutcome(RULE_PASSED, f"доступно {available} лотов на покупку {declared}", readings)


def rule_R17(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R17`: продажа не больше позиции, если маржинальная торговля не согласована."""
    if context.intent.side != "sell" or context.intent.allow_margin:
        return RuleOutcome(
            RULE_NOT_APPLICABLE,
            "R17 не встречная продажа без маржи — непокрытую позицию не проверять",
            (_unmeasured("position_lots", "заявка не продажа без маржи"),),
        )
    readings = (_reading("position_lots", context.position_lots),)
    if context.position_lots is None:
        return RuleOutcome(
            RULE_UNMEASURED, "R17 позиции нет — продавать «в надежде» нельзя (§6.7)", readings
        )
    declared = _declared_lots(context.intent)
    if declared > context.position_lots:
        return RuleOutcome(
            RULE_FAILED,
            f"R17 продажа {declared} лотов больше позиции {context.position_lots} при "
            "allow_margin=false",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"продажи {declared} лотов хватает позиции {context.position_lots}",
        readings,
    )


def rule_R18(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R18`: непокрытая позиция требует согласованного флага (`§6.6`, `AC-risk-gate-04`)."""
    readings = (
        _reading("creates_uncovered_position", context.creates_uncovered_position),
        _reading("margin_flag_confirmed", context.margin_flag_confirmed),
        _reading("margin_confirmation_recorded", context.margin_confirmation is not None),
    )
    if context.intent.allow_margin and context.margin_flag_confirmed:
        if context.margin_confirmation is None:
            return RuleOutcome(
                RULE_UNMEASURED,
                "R18 флаг маржи подтверждён, а записи risk_events нет: §6.6 требует "
                f"циеремонию (UI + TOTP + warning + запись), а не булево значение; "
                f"{MARGIN_CONFIRMATION_BASIS}",
                readings,
            )
        if context.margin_confirmation.code != MARGIN_CONFIRMATION_EVENT_CODE:
            return RuleOutcome(
                RULE_FAILED,
                f"R18 запись маржи названа {context.margin_confirmation.code!r}, а "
                f"подтверждение флага ведётся записью {MARGIN_CONFIRMATION_EVENT_CODE!r} "
                "(§6.6 п. 4: одно имя на событие, второго перечня оснований нет)",
                readings,
            )
    if context.intent.allow_margin and not context.margin_flag_confirmed:
        return RuleOutcome(
            RULE_FAILED,
            "R18 флаг маржинальной торговли не подтверждён (AC-risk-gate-04: «без "
            "подтверждённого флага → R18»; §6.6: UI + TOTP + warning + запись)",
            readings,
        )
    if context.creates_uncovered_position and not context.intent.allow_margin:
        return RuleOutcome(
            RULE_FAILED,
            "R18 сделка создаёт непокрытую позицию, а allow_margin=false (§6.1 п. 18)",
            readings,
        )
    if not context.creates_uncovered_position:
        return RuleOutcome(
            RULE_PASSED, "сделка не создаёт непокрытую позицию — флаг не требуется", readings
        )
    return RuleOutcome(
        RULE_PASSED, "непокрытая позиция согласована флагом и записью risk_events", readings
    )


def rule_R19(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R19`: маржинальная сделка не приближает счёт к опасным порогам."""
    if not context.intent.allow_margin:
        return RuleOutcome(
            RULE_NOT_APPLICABLE,
            "R19 сделка без маржи — порог достаточности к ней не относится (§6.6 п. 5)",
            (
                _unmeasured("funds_sufficiency_level", "сделка без маржи"),
                _reading("missing_funds_amount", context.missing_funds_amount),
            ),
        )
    key = "margin_safety_min"
    readings = (
        _reading("funds_sufficiency_level", context.funds_sufficiency_level),
        _reading("missing_funds_amount", context.missing_funds_amount),
    )
    if context.funds_sufficiency_level is None or not view.has(key):
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R19 уровня достаточности или порога {key} нет — опасную сделку не измерить (§6.7)",
            readings,
        )
    floor = view.of(key)
    if context.missing_funds_amount > 0:
        return RuleOutcome(
            RULE_FAILED,
            f"R19 не хватает средств {context.missing_funds_amount} (§6.1 п. 19: «>0»)",
            readings,
        )
    if context.funds_sufficiency_level < floor:
        return RuleOutcome(
            RULE_FAILED,
            f"R19 уровень достаточности {context.funds_sufficiency_level} ниже порога {floor}",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED, f"достаточность {context.funds_sufficiency_level} не ниже {floor}", readings
    )


def rule_R20(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R20`: позиция и суммарный риск не больше долей капитала."""
    position_key, total_key = "max_position_pct", "max_total_exposure_pct"
    readings = (
        _reading("equity", context.equity),
        _reading("position_market_value", context.position_market_value),
        _reading("total_exposure_value", context.total_exposure_value),
    )
    if (
        context.equity is None
        or context.position_market_value is None
        or context.total_exposure_value is None
        or not view.has(position_key)
        or not view.has(total_key)
    ):
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R20 эквити, объёмов позиции/суммарного риска или порогов {position_key}/"
            f"{total_key} не хватает",
            readings,
        )
    position_ceiling = context.equity * view.of(position_key) / PERCENT_BASE
    total_ceiling = context.equity * view.of(total_key) / PERCENT_BASE
    if context.position_market_value > position_ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R20 позиция {context.position_market_value} больше {view.of(position_key)} % "
            f"эквити ({position_ceiling})",
            readings,
        )
    if context.total_exposure_value > total_ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R20 суммарный риск {context.total_exposure_value} больше "
            f"{view.of(total_key)} % эквити ({total_ceiling})",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"позиция не больше {position_ceiling} и суммарный риск не больше {total_ceiling}",
        readings,
    )


def rule_R21(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R21`: активных заявок по инструменту не больше предела."""
    key = "max_active_orders_per_instrument"
    readings = (_reading("active_orders_for_instrument", context.active_orders_for_instrument),)
    if not view.has(key):
        return RuleOutcome(RULE_UNMEASURED, f"R21 предела {key} нет — сравнение не с чем", readings)
    ceiling = view.of(key)
    if Decimal(context.active_orders_for_instrument) >= ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R21 активных заявок {context.active_orders_for_instrument} при пределе {ceiling}: "
            "новое размещение не оставляет места на отзыв (§6.1 п. 21)",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"активных заявок {context.active_orders_for_instrument} при пределе {ceiling}",
        readings,
    )


def rule_R22(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R22`: дневной убыток не достиг лимита; блок — до следующего дня или ручной разблокировки."""
    key = "daily_loss_limit_pct"
    readings = (
        _reading("day_pnl", context.day_pnl),
        _reading("day_start_equity", context.day_start_equity),
        _reading("daily_block_engaged", context.daily_block_engaged),
    )
    if context.daily_block_engaged:
        return RuleOutcome(
            RULE_FAILED,
            "R22 дневной блок включён: новые сигналы запрещены до следующего торгового дня "
            "или ручной разблокировки с TOTP (§6.1 п. 22)",
            readings,
        )
    if context.day_start_equity is None or context.day_start_equity == 0 or not view.has(key):
        return RuleOutcome(
            RULE_UNMEASURED,
            f"R22 стартовой дневной эквити (или ненулевого её значения) либо предела {key} нет "
            "— долю убытка не посчитать",
            readings,
        )
    if context.day_pnl >= 0:
        return RuleOutcome(RULE_PASSED, "дневного убытка нет", readings)
    share = abs(context.day_pnl) / context.day_start_equity * PERCENT_BASE
    ceiling = view.of(key)
    if share >= ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R22 дневной убыток {share} % стартовой эквити достиг предела {ceiling} % "
            "(дальше — блок до следующего торгового дня)",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED, f"дневной убыток {share} % меньше предела {ceiling} %", readings
    )


def rule_R23(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R23`: просадка стратегии к вложенному капиталу не достигла предела.

    Названное расхождение (`ADR-101` раздел 8): `§6.1` называет предел словом
    `max_drawdown_pct`, а `§6.5` держит только `grid.max_drawdown_pct` (строку сетки). Ключа без
    префикса в таблице нет — срез читает строку сетки и называет это, а не выдаёт одно число за
    «общий предел для любого стиля торговли».
    """
    key = "grid.max_drawdown_pct"
    readings = (_reading("strategy_drawdown_pct", context.strategy_drawdown_pct),)
    if context.strategy_drawdown_pct is None or not view.has(key):
        return RuleOutcome(
            RULE_UNMEASURED, f"R23 просадки стратегии или предела {key} нет", readings
        )
    ceiling = view.of(key)
    if context.strategy_drawdown_pct >= ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R23 просадка {context.strategy_drawdown_pct} % достигла предела {ceiling} % "
            f"(§6.1 п. 23; предел читается строкой {key}, общего ключа §6.5 не держит)",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"просадка {context.strategy_drawdown_pct} % ниже предела {ceiling}",
        readings,
    )


def rule_R24(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R24`: ожидаемое проскальзывание не больше предела заявки без цены.

    Потолок — **меньшее** из двух названных чисел: объявленного стратегией
    `Intent.max_slippage_bps` (`§2.3`) и настройки лимита (`§6.1` п. 24). Строгий источник
    выигрывает: «стратегия объявила больше» не даёт права проскользнуть сильнее, чем позволила
    конфигурация, и наоборот.
    """
    if context.intent.order_type == "limit":
        return RuleOutcome(
            RULE_NOT_APPLICABLE,
            "R24 у заявки `limit` проскальзывание не проверяется (§5.1: рынок идёт с "
            "max_slippage_bps)",
            (_unmeasured("expected_slippage_bps", "заявка лимитная"),),
        )
    key = "max_slippage_bps"
    readings: tuple[MetricReading, ...] = (
        _reading("expected_slippage_bps", context.expected_slippage_bps),
    )
    if context.expected_slippage_bps is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R24 ожидаемого проскальзывания по стакану нет — считать отказ (§6.7)",
            readings,
        )
    declared = _declared_slippage(context.intent)
    row_value = view.of(key) if view.has(key) else None
    candidates = [declared] if row_value is None else [declared, row_value]
    strictest = min(candidates)
    readings = (
        *readings,
        _reading("max_slippage_bps_declared", declared),
        _unmeasured("max_slippage_bps_row", f"ряда {key} нет")
        if row_value is None
        else _reading("max_slippage_bps_row", row_value),
    )
    if context.expected_slippage_bps > strictest:
        return RuleOutcome(
            RULE_FAILED,
            f"R24 ожидаемое проскальзывание {context.expected_slippage_bps} бп больше строгого "
            f"предела {strictest} бп (объявлено стратегией {declared}, рядом {row_value})",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"проскальзывание {context.expected_slippage_bps} бп не больше {strictest} "
        f"(объявлено {declared}, ряд {row_value})",
        readings,
    )


def rule_R25(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R25`: темп заявок стратегии и бюджет API не превышены (`§3.2`, `ADR-055`)."""
    key = "max_orders_per_min_per_strategy"
    readings = (
        _reading("strategy_orders_last_minute", context.strategy_orders_last_minute),
        _reading("api_budget_allows", context.api_budget_allows),
    )
    if not view.has(key):
        return RuleOutcome(
            RULE_UNMEASURED, f"R25 предела {key} нет — темп не с чем сравнить", readings
        )
    ceiling = view.of(key)
    if Decimal(context.strategy_orders_last_minute) >= ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R25 заявок за минуту {context.strategy_orders_last_minute} при пределе {ceiling} "
            "(защита от цикла самоподдержки, §6.1 п. 25)",
            readings,
        )
    if not context.api_budget_allows:
        return RuleOutcome(
            RULE_FAILED,
            "R25 бюджет обращений к брокеру исчерпан (ADR-055: бакет не даёт права слать)",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"темп {context.strategy_orders_last_minute} при пределе {ceiling}, бюджет позволяет",
        readings,
    )


def rule_R26(context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R26`: повторяющегося намерения в окне дедупликации нет (`ADR-069`)."""
    key = "dedup_window_s"
    readings = (_reading("duplicate_intent_in_window", context.duplicate_intent_in_window),)
    if not context.duplicate_intent_in_window:
        return RuleOutcome(RULE_PASSED, "повтора намерения в окне нет", readings)
    window = view.of(key) if view.has(key) else None
    detail = f" окна {window} с" if window is not None else f" (значения {key} нет)"
    return RuleOutcome(
        RULE_FAILED,
        f"R26 то же намерение (инструмент/сторона/объём/цена) уже есть в{detail}: повторять "
        "мутацию нельзя, сначала сверка (ADR-069)",
        readings,
    )


def rule_R27(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R27`: по инструменту нет заявки в состоянии неизвестности (`§6.7`)."""
    readings = (_reading("unknown_inflight_order", context.unknown_inflight_order),)
    if context.unknown_inflight_order:
        return RuleOutcome(
            RULE_FAILED,
            "R27 по инструменту есть заявка в состоянии неизвестности: не торгуем, пока не "
            "разобрались (§6.7, ADR-069)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "заявок в неизвестности по инструменту нет", readings)


def rule_R28(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R28`: намерение проходит схему и типы, включая `Decimal` (`§4.6` payload).

    Сверяется **проволочная** форма: уже собранный `Intent` прошёл бы свою схему молча, а дефект
    носителя (`float` вместо числа, отсутствующее обязательное поле) обязан быть виден до очереди
    заявок. Дополнительно проверяются домены полей самого намерения — тем же перечням, что у
    `packages.strategy_engine.contract`.
    """
    if context.intent_payload is None:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R28 разбора payload намерения нет: проволочную форму проверить нечем",
            (_unmeasured("intent_schema_valid", "payload jsonb не подан"),),
        )
    problems = intent_schema_problems(context.intent_payload)
    problems = problems + intent_domain_problems(context.intent)
    if problems:
        return RuleOutcome(
            RULE_FAILED,
            "R28 намерение не проходит схему §2.3/§4.6: " + "; ".join(problems),
            (_reading("intent_schema_valid", False),),
        )
    return RuleOutcome(
        RULE_PASSED,
        "намерение проходит схему §2.3 (проволочная форма собрана)",
        (_reading("intent_schema_valid", True),),
    )


def intent_schema_problems(payload: Mapping[str, object]) -> tuple[str, ...]:
    """Что не так с проволочной формой намерения: пустой кортеж — форма годна.

    `Decimal` в проволоке — строка или уже `Decimal`; `float` отказывает прямо (`ADR-056` п. 5:
    `float` в деньгах не живёт), потому что иначе `payload` с `"price": 12.34` доехал бы до
    расчёта риска двоичным числом.
    """
    problems: list[str] = []
    for name, kind in RISK_INTENT_PAYLOAD_FIELDS.items():
        if name not in payload:
            if name not in RISK_INTENT_PAYLOAD_OPTIONAL:
                problems.append(f"нет поля {name}")
            continue
        value = payload[name]
        if value is None:
            if name not in RISK_INTENT_PAYLOAD_OPTIONAL:
                problems.append(f"{name} не может быть пустым")
            continue
        if kind == PAYLOAD_KIND_DECIMAL and not _looks_decimal(value):
            problems.append(
                f"{name} обязано быть Decimal или строкой числа, а не {type(value).__name__}"
            )
        elif kind == PAYLOAD_KIND_COUNT and (isinstance(value, bool) or not isinstance(value, int)):
            problems.append(f"{name} обязано быть целым, а не {type(value).__name__}")
        elif kind == PAYLOAD_KIND_FLAG and not isinstance(value, bool):
            problems.append(f"{name} обязано быть флагом, а не {type(value).__name__}")
        elif kind == PAYLOAD_KIND_HANDLE and (not isinstance(value, str) or not value.strip()):
            problems.append(f"{name} обязано быть непустой строкой")
        elif kind == PAYLOAD_KIND_MOMENT and not _looks_moment(value):
            problems.append(f"{name} обязано быть моментом с поясом или ISO-строкой")
    for name in payload:
        if name not in RISK_INTENT_PAYLOAD_FIELDS:
            problems.append(f"поле {name} вне схемы §2.3")
    for name, domain in RISK_INTENT_PAYLOAD_DOMAINS.items():
        value = payload.get(name)
        if isinstance(value, str) and value not in domain:
            problems.append(f"{name}={value!r} вне перечня")
    return tuple(problems)


def _looks_decimal(value: object) -> bool:
    """`Decimal`, целое или строка числа: `float` — отказ, а не «то же самое»."""
    if isinstance(value, float):
        return False
    if isinstance(value, Decimal) or (isinstance(value, int) and not isinstance(value, bool)):
        return True
    if isinstance(value, str):
        try:
            Decimal(value)
        except Exception:
            return False
        return True
    return False


def _looks_moment(value: object) -> bool:
    """Момент с поясом или ISO-строка с ним: наивное время в системе не живёт (`§2.7`)."""
    if isinstance(value, datetime):
        return value.tzinfo is not None and value.tzinfo.utcoffset(value) is not None
    if isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value)
        except ValueError:
            return False
        return moment.tzinfo is not None and moment.tzinfo.utcoffset(moment) is not None
    return False


def intent_domain_problems(intent: Intent) -> tuple[str, ...]:
    """Домены полей собранного намерения — теми же перечнями, что у его схемы."""
    problems: list[str] = []
    for name, domain in RISK_INTENT_PAYLOAD_DOMAINS.items():
        value = getattr(intent, name)
        if value not in domain:
            problems.append(f"намерение {name}={value!r} вне перечня")
    if intent.limit_price is not None and intent.order_type != "limit":
        problems.append(f"намерение {intent.order_type} несёт цену {intent.limit_price}")
    if intent.order_type == "limit" and intent.limit_price is None:
        problems.append("намерение limit не несёт цены")
    return tuple(problems)


def rule_R29(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R29`: отпечаток параметров стратегии совпадает с записанным (REQ-strategy-engine-01)."""
    readings = (
        _reading("params_hash_declared", context.params_hash_declared or None),
        _reading("params_hash_current", context.params_hash_current or None),
    )
    if not context.params_hash_declared or not context.params_hash_current:
        return RuleOutcome(
            RULE_UNMEASURED,
            "R29 одного из отпечатков параметров нет: «менялись ли они» не измерить",
            readings,
        )
    if context.params_hash_declared != context.params_hash_current:
        return RuleOutcome(
            RULE_FAILED,
            f"R29 отпечаток параметров {context.params_hash_declared} не совпадает с текущим "
            f"{context.params_hash_current}: параметры менялись мимо интерфейса "
            "(REQ-strategy-engine-01)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "отпечаток параметров совпадает", readings)


def rule_R30(_context: DecisionContext, view: LimitView) -> RuleOutcome:
    """`R30`: значения лимитов в разрешённых диапазонах (REQ-config-01, `ADR-072`)."""
    notes = view.refused_notes()
    readings = (_reading("limit_rows_refused", len(notes)),)
    if notes:
        listed = limits.notes_refusal_detail(notes)
        return RuleOutcome(
            RULE_FAILED,
            f"R30 лимиты отказали: {listed} (REQ-config-01; ADR-072: ключ обязан быть в "
            "реестре, а значение — в коридоре оператора)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, f"лимитов отказало {len(notes)}: разрешение чисто", readings)


def rule_R31(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R31`: токен брокера действителен и не истёк (`ADR-043`)."""
    readings = (
        _reading("token_valid", context.token_valid),
        _reading("token_expires_at", context.token_expires_at),
    )
    if not context.token_valid:
        return RuleOutcome(
            RULE_FAILED,
            "R31 токен брокера недействителен (ADR-043: состояние expiring/invalid)",
            readings,
        )
    if context.token_expires_at is not None and context.token_expires_at <= context.now:
        return RuleOutcome(
            RULE_FAILED,
            f"R31 срок токена {context.token_expires_at} истёк к моменту решения " f"{context.now}",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "токен действующий", readings)


def rule_R32(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R32`: расхождение часов в пределах предела (`§6.1` п. 32: «> 2 с»)."""
    ceiling = limits.RULE_TZ_NUMBERS["R32"]
    skew = abs(context.clock_skew_seconds)
    readings = (_reading("clock_skew_seconds", skew),)
    if skew > ceiling:
        return RuleOutcome(
            RULE_FAILED,
            f"R32 расхождение часов {skew} с больше предела {ceiling} с (критично и для TOTP)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, f"расхождение часов {skew} с в норме", readings)


def rule_R33(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R33`: база доступна и не в режиме только для чтения — мутации возможны."""
    readings = (
        _reading("db_healthy", context.db_healthy),
        _reading("db_read_only", context.db_read_only),
    )
    if not context.db_healthy:
        return RuleOutcome(RULE_FAILED, "R33 база недоступна: запись решения невозможна", readings)
    if context.db_read_only:
        return RuleOutcome(
            RULE_FAILED,
            "R33 база в режиме только для чтения: мутации запрещены (§6.1 п. 33)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "база доступна на запись", readings)


def rule_R34(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R34`: свободного места на диске базы не ниже предела (`§6.1` п. 34: «< 10 %»)."""
    floor = limits.RULE_TZ_NUMBERS["R34"]
    readings = (_reading("db_disk_free_share_pct", context.db_disk_free_share_pct),)
    if context.db_disk_free_share_pct is None:
        return RuleOutcome(
            RULE_UNMEASURED, "R34 доли свободного места нет — запас не измерить", readings
        )
    if context.db_disk_free_share_pct < floor:
        return RuleOutcome(
            RULE_FAILED,
            f"R34 свободного места {context.db_disk_free_share_pct} % ниже порога {floor} % "
            "(дальше только чтение, §6.1 п. 34)",
            readings,
        )
    return RuleOutcome(
        RULE_PASSED,
        f"свободного места {context.db_disk_free_share_pct} % не ниже {floor}",
        readings,
    )


def rule_R35(context: DecisionContext, _view: LimitView) -> RuleOutcome:
    """`R35`: ручного «стоп торговли по счёту» от оператора нет."""
    readings = (_reading("manual_hold_engaged", context.manual_hold_engaged),)
    if context.manual_hold_engaged:
        return RuleOutcome(
            RULE_FAILED,
            "R35 оператор поставил ручной стоп торговли по счёту (§6.1 п. 35)",
            readings,
        )
    return RuleOutcome(RULE_PASSED, "ручного стопа нет", readings)


#: Правило по коду: одна точка вызова. Реестр закрывается числом и составом гейтом.
RULE_FUNCS: Final[MappingProxyType[str, RuleFunction]] = MappingProxyType(
    {
        "R01": rule_R01,
        "R02": rule_R02,
        "R03": rule_R03,
        "R04": rule_R04,
        "R05": rule_R05,
        "R06": rule_R06,
        "R07": rule_R07,
        "R08": rule_R08,
        "R09": rule_R09,
        "R10": rule_R10,
        "R11": rule_R11,
        "R12": rule_R12,
        "R13": rule_R13,
        "R14": rule_R14,
        "R15": rule_R15,
        "R16": rule_R16,
        "R17": rule_R17,
        "R18": rule_R18,
        "R19": rule_R19,
        "R20": rule_R20,
        "R21": rule_R21,
        "R22": rule_R22,
        "R23": rule_R23,
        "R24": rule_R24,
        "R25": rule_R25,
        "R26": rule_R26,
        "R27": rule_R27,
        "R28": rule_R28,
        "R29": rule_R29,
        "R30": rule_R30,
        "R31": rule_R31,
        "R32": rule_R32,
        "R33": rule_R33,
        "R34": rule_R34,
        "R35": rule_R35,
    }
)

# --- решение ----------------------------------------------------------------------------------


def build_limit_view(
    resolved: limits.EffectiveLimits, relaxations: tuple[RelaxationRecord, ...]
) -> LimitView:
    """Собрать значения лимитов одного решения с понижениями строгости.

    Понижение принимает **тот же** ключ, который правило читает (`RELAXATION_PAIRS`), и обязано
    двигать границу в строгую сторону: иначе запись эксперта превращается в выключенное правило.
    """
    values: dict[str, Decimal] = dict(resolved.values)
    applied: list[AppliedRelaxation] = []
    for record in relaxations:
        base = values.get(record.limit_key)
        if base is None:
            raise RiskSetupError(
                f"{RISK_RELAX_BASE_MISSING}: {record.code} понижает {record.limit_key}, а значения "
                "нет (ни ряда, ни значения по умолчанию)"
            )
        if record.value <= base:
            raise RiskSetupError(
                f"{RISK_RELAX_NOT_LESS_STRICT}: {record.code} {record.limit_key} = "
                f"{record.value} не строже текущего {base}"
            )
        values[record.limit_key] = record.value
        applied.append(record.applied(base))
    return LimitView(
        values=MappingProxyType(values),
        notes=resolved.notes,
        relaxations=tuple(applied),
    )


def decide(context: DecisionContext) -> Decision:
    """Одно решение риск-гейта: `Approved` или `Denied` с кодом из перечня `R01…R35`.

    Порядок — `CHECK_ORDER` (`A→E`, `§6.2`): первое неудовлетворённое **или неизмеренное**
    условие обрывает обход. Снимок несёт прочитанные значения, участвовавшие лимиты (включая
    применённые понижения) и исходы проверок; правила, до которых не дошло, помечены рядом
    `RISK_METRIC_NOT_REACHED`, чтобы «мы не проверяли» не выглядело как «мы проверили и прошло».
    """
    view = build_limit_view(context.resolved, context.relaxations)
    readings: dict[str, MetricReading] = {}
    verdicts: list[RuleVerdict] = []
    stopped_at = -1
    for index, code in enumerate(CHECK_ORDER):
        outcome = RULE_FUNCS[code](context, view)
        verdicts.append(
            RuleVerdict(
                code=code,
                verdict=outcome.verdict,
                reason=outcome.reason,
                metrics=tuple(reading.name for reading in outcome.readings),
            )
        )
        for reading in outcome.readings:
            readings[reading.name] = reading
        if outcome.verdict in {RULE_FAILED, RULE_UNMEASURED}:
            stopped_at = index
            break
    if stopped_at >= 0:
        stopped_code = CHECK_ORDER[stopped_at]
        for code in CHECK_ORDER[stopped_at + 1 :]:
            for name in CHECK_SPECS[code].metrics:
                if name not in readings:
                    readings[name] = _not_reached(name, code, stopped_code)
    snapshot = RiskSnapshot(
        readings=MappingProxyType(readings),
        limits=view.values,
        rule_verdicts=tuple(verdicts),
        relaxations=view.relaxations,
    )
    last = verdicts[-1]
    if last.verdict in {RULE_FAILED, RULE_UNMEASURED}:
        return Denied(code=last.code, reason=last.reason, risk_snapshot=snapshot)
    return Approved(risk_snapshot=snapshot)


__all__ = [
    "APPLICABILITY_ALWAYS",
    "APPLICABILITY_MARGIN_ONLY",
    "APPLICABILITY_ORDER_KIND_MARKET",
    "APPLICABILITY_ORDER_KIND_WITH_PRICE",
    "APPLICABILITY_SIDE_BUY",
    "APPLICABILITY_SIDE_SELL_UNCOVERED",
    "APPLICABILITY_VALUES",
    "CHECK_ORDER",
    "CHECK_SPECS",
    "CONTOUR_TOKENS",
    "GUARD_FIELD_PAIR_SIZE",
    "MARGIN_CONFIRMATION_BASIS",
    "MARGIN_CONFIRMATION_EVENT_CODE",
    "MARGIN_ENABLED_EVENT",
    "METRIC_NOT_REACHED",
    "METRIC_UNMEASURED",
    "ORDER_TYPES",
    "ORDER_TYPES_MARKET_LIKE",
    "PAYLOAD_KINDS",
    "PAYLOAD_KIND_COUNT",
    "PAYLOAD_KIND_DECIMAL",
    "PAYLOAD_KIND_FLAG",
    "PAYLOAD_KIND_HANDLE",
    "PAYLOAD_KIND_MOMENT",
    "PERCENT_BASE",
    "RELAXABLE_RULE_CODES",
    "RELAXATION_PAIRS",
    "RISK_ARG_INTENT_SHAPE",
    "RISK_ARG_TEXT_BLANK",
    "RISK_ARG_VALUES_EMPTY",
    "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_INTENT_PAYLOAD_DOMAINS",
    "RISK_INTENT_PAYLOAD_FIELDS",
    "RISK_INTENT_PAYLOAD_OPTIONAL",
    "RISK_METRIC_NAME_UNKNOWN",
    "RISK_ORDER_TYPE_TO_CATALOG",
    "RISK_RELAX_BASE_MISSING",
    "RISK_RELAX_NOT_DISABLING",
    "RISK_RELAX_NOT_HEURISTIC",
    "RISK_RELAX_NOT_LESS_STRICT",
    "RISK_RELAX_PAIR_UNKNOWN",
    "RISK_RELAX_RECORD_MISSING",
    "RISK_RELAX_TOTP_MISSING",
    "RISK_RELAX_VALUE_NOT_DECIMAL",
    "RISK_ROW_DOMAIN_VALUE",
    "RISK_ROW_EVENT_CODE_UNKNOWN",
    "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_SCHEDULE_DAY_PAIR",
    "RISK_SESSION_WINDOW_PAIRS",
    "RULE_FAILED",
    "RULE_FUNCS",
    "RULE_NOT_APPLICABLE",
    "RULE_PASSED",
    "RULE_UNMEASURED",
    "SECONDS_PER_DAY",
    "SECONDS_PER_HOUR",
    "SECONDS_PER_MINUTE",
    "SIDES",
    "STRATEGY_STATES_ORDER_ALLOWED",
    "UNSKIPPABLE_RULE_CODES",
    "AppliedRelaxation",
    "Approved",
    "Decision",
    "DecisionContext",
    "Denied",
    "KillSwitchRow",
    "LimitView",
    "MetricReading",
    "RelaxationRecord",
    "RiskEventRow",
    "RiskSetupError",
    "RiskSnapshot",
    "RuleCheck",
    "RuleFunction",
    "RuleOutcome",
    "RuleVerdict",
    "build_limit_view",
    "codes",
    "decide",
    "intent_domain_problems",
    "intent_schema_problems",
    "limits",
    "require_argument_moment",
    "rule_R01",
    "rule_R02",
    "rule_R03",
    "rule_R04",
    "rule_R05",
    "rule_R06",
    "rule_R07",
    "rule_R08",
    "rule_R09",
    "rule_R10",
    "rule_R11",
    "rule_R12",
    "rule_R13",
    "rule_R14",
    "rule_R15",
    "rule_R16",
    "rule_R17",
    "rule_R18",
    "rule_R19",
    "rule_R20",
    "rule_R21",
    "rule_R22",
    "rule_R23",
    "rule_R24",
    "rule_R25",
    "rule_R26",
    "rule_R27",
    "rule_R28",
    "rule_R29",
    "rule_R30",
    "rule_R31",
    "rule_R32",
    "rule_R33",
    "rule_R34",
    "rule_R35",
]
