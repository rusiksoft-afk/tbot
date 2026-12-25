"""Параметры сеточной стратегии (`TZ` §5.1) — закрытый реестр слоя без носителя значения.

Срез `T-404` `R1`, оформление — `ADR-139`. Модуль отвечает на три вопроса и ни на какой другой:

1. **какие имена параметров называет таблица `§5.1`** — закрытый реестр `GRID_PARAM_SPECS`
   (25 имён из 24 строк: строка `pause_rsi_low/high` даёт два имени, приём `ADR-087`, где два
   таймфрейма §5.2 были названы словами, а не выдуманы);
2. **какие значения законны** — границы клетки «Диапазон», домен клетки «Допустимые значения»,
   значение по умолчанию клетки «Default», и отдельно **жёсткие системные потолки**, которые
   конфиг поднять не вправе (`§5.1` инвариант 1); те же самые числа вторым текстом называет
   таблица лимитов `§6.5` (`grid.levels_max`, `grid.volume_mult_max`) — второй счёт держит
   `GRID_RISK_LIMIT_PAIRS`, а не догадка автора среза;
3. **чего реестр не знает** — `§5.1` называет имена, своей строки параметра не имеющие
   (`GRID_UNROWED_NAMES`: `max_slippage_bps` из клетки `exit_order_type`, `capital_allocated`
   и `capital_safety_factor` из инварианта 2, `cancel_before_clearing` и `one_cycle_only` из
   таблицы поведения), а `commission_bps` отправляет за значением «из конфига». Слой не
   подставляет ни того, ни другого: первые докладываются `undeclared_facts`, второе требует
   значения от вызывающего слоя.

Чего здесь сознательно **нет**:

- **носителя значения.** `§4.7` держит `strategies.params jsonb`, а форма записи конфигурации
  `strategy-params/1` (`ADR-087`) покрывает род `ta`; род `grid` в `UNSUPPORTED_KINDS` того
  слоя назван задачей `T-404`, и этот срез запись **не снимает**: реестр имён §5.1 — другой
  набор, и подставлять его под схему `ta` слой не вправе (носитель — следующий срез,
  `ADR-139` раздел 8);
- **правил риск-гейта.** `max_spread_bps` и `session_guard_min` — параметры *стратегии*
  («входить ли»), а ряды `risk_limits` §4.8 — правила гейта («разрешено ли»): два разных
  носителя и два разных ответа, связка — `ADR-139` п. 7;
- базы, метрологии, журнала, сети, клиента брокера (`ADR-054`), источника времени и источника
  рыночных данных.

Два класса отказа различаются основанием (приём `ADR-100` п. 2): `GridParamsDataError` —
**конфигурация** испорчена (имя вне таблицы, значение вне диапазона, флаг не флаг, `float` в
процентах), `GridParamsSetupError` — **вызов слою** неверен (не отображение, контур не
`Contour`, запрос значения параметра другого рода).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from types import MappingProxyType
from typing import Final, NoReturn

from packages.common.config import Contour

# --- роды значений и источники значений ------------------------------------------------------

#: Закрытый перечень родов значения параметра. У каждого рода обязана быть ветка проверки в
#: `_check_value`; род без ветки и ветка без рода красят гейт.
GRID_VALUE_KINDS: Final[tuple[str, ...]] = ("count", "amount", "flag", "domain")

#: Значение задал оператор в конфигурации стратегии.
SOURCE_DECLARED: Final = "declared"
#: Значение взято из клетки «Default» таблицы `§5.1`.
SOURCE_TZ_DEFAULT: Final = "tz_default"
#: В клетке «Default» — **выражение** (`2×base_step_pct`), а не число.
SOURCE_DERIVED_DEFAULT: Final = "derived_default"
#: Значение обязан подать вызывающий слой («из конфига»): у слоя числа нет и права его
#: выдумывать нет — тот же приём, что `commission_flat_bps` у `ADR-059` п. 5.
SOURCE_OPERATOR_CONFIG: Final = "operator_config"

#: Закрытый перечень источников значения: откуда взялось то, что лежит в `GridParams.values`.
GRID_VALUE_SOURCES: Final[tuple[str, ...]] = (
    SOURCE_DECLARED,
    SOURCE_TZ_DEFAULT,
    SOURCE_DERIVED_DEFAULT,
    SOURCE_OPERATOR_CONFIG,
)

#: Коэффициент выражения `2×base_step_pct` из клетки «Default» строки `recenter_trigger_pct`.
#: Число называет ТЗ; второй его копии в слое нет, а состав строки читает гейт.
GRID_RECENTER_COEFFICIENT: Final = 2

#: Процент понятен как «на сотую долю базы»: `1.0` означает «один процент». Одна точка пересчёта.
PERCENT_BASIS: Final = Decimal(100)

#: `capital_safety_factor` (`TZ` §5.1, инвариант 2): «по умолчанию `0.9`». Число называет ТЗ —
#: второй копии этого числа в слое нет, её держит гейт вторым счётом по тексту.
GRID_CAPITAL_SAFETY_FACTOR: Final = Decimal("0.9")

# --- слова отказов ---------------------------------------------------------------------------

#: Конфигурация пришла не отображением.
GRID_ARG_DECLARED_NOT_MAPPING: Final = "GRID_ARG_DECLARED_NOT_MAPPING"
#: Род контура — не `Contour` из `packages/common/config.py`: второго перечня контуров нет.
GRID_ARG_CONTOUR_UNKNOWN: Final = "GRID_ARG_CONTOUR_UNKNOWN"
#: Имя параметра не названо таблицей `§5.1` (`REQ-strategy-engine-03`: неизвестный параметр —
#: отказ, а не молчаливое игнорирование).
GRID_PARAM_UNKNOWN: Final = "GRID_PARAM_UNKNOWN"
#: Ожидалось целое, а пришло дробное, булево или не число.
GRID_VALUE_NOT_COUNT: Final = "GRID_VALUE_NOT_COUNT"
#: `float` в конфигурации запрещён (`TZ` §15): деньги и проценты — только точное число.
GRID_VALUE_AS_FLOAT: Final = "GRID_VALUE_AS_FLOAT"
#: Ожидалось число, а пришло не число (текст, список, пустота).
GRID_VALUE_NOT_AMOUNT: Final = "GRID_VALUE_NOT_AMOUNT"
#: Флаг обязан быть `True`/`False`: `1` или `"true"` флагом не становятся.
GRID_VALUE_NOT_FLAG: Final = "GRID_VALUE_NOT_FLAG"
#: Значение домена пришло не текстом.
GRID_VALUE_NOT_TEXT: Final = "GRID_VALUE_NOT_TEXT"
#: Текст есть, но его нет в клетке «Допустимые значения» строки `§5.1`.
GRID_DOMAIN_VALUE_UNKNOWN: Final = "GRID_DOMAIN_VALUE_UNKNOWN"
#: Значение ниже границы клетки «Диапазон».
GRID_PARAM_BELOW_FLOOR: Final = "GRID_PARAM_BELOW_FLOOR"
#: Значение выше границы клетки «Диапазон».
GRID_PARAM_ABOVE_CEILING: Final = "GRID_PARAM_ABOVE_CEILING"
#: Значение выше **жёсткого системного потолка** той же строки. Отдельное слово, а не то же,
#: что «выше диапазона»: границы одной клетки означают разные вещи, и попытка поднять
#: системный потолок обязана называться иначе, чем опечатка в конфиге (`REQ-risk-gate-04`).
GRID_HARD_CAP_EXCEEDED: Final = "GRID_HARD_CAP_EXCEEDED"
#: Границы RSI перевёрнуты: `pause_rsi_low >= pause_rsi_high`. Строка §5.1 держит «0…100 с
#: проверкой порядка» — проверка обязана быть, а не подразумеваться.
GRID_RSI_ORDER_REVERSED: Final = "GRID_RSI_ORDER_REVERSED"
#: Значения нет и по умолчанию его нет: строка `commission_bps` отправляет за значением «из
#: конфига», а §11.2 прямо говорит, что тариф задаёт оператор.
GRID_PARAM_VALUE_REQUIRED: Final = "GRID_PARAM_VALUE_REQUIRED"
#: `stop_mode = off` вне контура `paper` (§5.1: «off только в paper»).
GRID_STOP_MODE_OFF_NOT_PAPER: Final = "GRID_STOP_MODE_OFF_NOT_PAPER"
#: Запрошено имя, которого реестр не содержит.
GRID_ARG_VALUE_NAME_UNKNOWN: Final = "GRID_ARG_VALUE_NAME_UNKNOWN"
#: Запрошено значение параметра другого рода: просить флаг как число — ошибка вызова.
GRID_ARG_VALUE_KIND_MISMATCH: Final = "GRID_ARG_VALUE_KIND_MISMATCH"
#: Род значения без ветки проверки — защитная веткаdispatch, на нынешнем дереве не достижима.
GRID_VALUE_KIND_UNCHECKED: Final = "GRID_VALUE_KIND_UNCHECKED"
#: Источник значения без ветки подстановки — защитная ветка, не достижима.
GRID_VALUE_SOURCE_UNCHECKED: Final = "GRID_VALUE_SOURCE_UNCHECKED"

#: Слова отказа конфигурации (дефект данных).
GRID_PARAM_REFUSALS: Final[tuple[str, ...]] = (
    GRID_PARAM_UNKNOWN,
    GRID_VALUE_NOT_COUNT,
    GRID_VALUE_AS_FLOAT,
    GRID_VALUE_NOT_AMOUNT,
    GRID_VALUE_NOT_FLAG,
    GRID_VALUE_NOT_TEXT,
    GRID_DOMAIN_VALUE_UNKNOWN,
    GRID_PARAM_BELOW_FLOOR,
    GRID_PARAM_ABOVE_CEILING,
    GRID_HARD_CAP_EXCEEDED,
    GRID_RSI_ORDER_REVERSED,
    GRID_PARAM_VALUE_REQUIRED,
    GRID_STOP_MODE_OFF_NOT_PAPER,
)

#: Слова отказа вызова (ошибочное обращение к слою).
GRID_SETUP_REFUSALS: Final[tuple[str, ...]] = (
    GRID_ARG_DECLARED_NOT_MAPPING,
    GRID_ARG_CONTOUR_UNKNOWN,
    GRID_ARG_VALUE_NAME_UNKNOWN,
    GRID_ARG_VALUE_KIND_MISMATCH,
    GRID_VALUE_KIND_UNCHECKED,
    GRID_VALUE_SOURCE_UNCHECKED,
)

# --- названные расхождения и границы ---------------------------------------------------------

#: Имена, которые текст `§5.1` **называет** (клетка таблицы, инвариант, таблица поведения),
#: но своей строки параметра они не имеют. Слой обязан назвать отсутствие строки, а не
#: придумать значение. Гейт сверяет состав перечня с текстом `§5.1` в обе стороны: имя обязано
#: встречаться в тексте и обязано **не** встречаться среди 24 клеток таблицы. Основания:
#: `max_slippage_bps` — клетка `exit_order_type` («market — с `max_slippage_bps`»), и `ADR-101`
#: уже назвал отсутствие этого ключа в таблице `§6.5` системой без значения; `capital_allocated`
#: и `capital_safety_factor` — инвариант 2 и колонка `strategies` (`§4.7`) плюс ключ `§6.5`;
#: `cancel_before_clearing` и `one_cycle_only` — таблица «Поведение в специфических
#: ситуациях».
GRID_UNROWED_NAMES: Final[tuple[str, ...]] = (
    "max_slippage_bps",
    "capital_allocated",
    "capital_safety_factor",
    "cancel_before_clearing",
    "one_cycle_only",
)

#: Отметка в `undeclared_facts`: параметру нужен факт, строки которого в таблице нет.
GRID_FACT_ROW_UNDECLARED: Final = "GRID_FACT_ROW_UNDECLARED"

#: §6.6: `allow_margin = true` требует двойного TOTP-подтверждения и записи в `risk_events`.
#: Слой отмечает требование, церемонию не проводит и о допуске не решает.
GRID_MARGIN_CEREMONY_MARKER: Final = "GRID_MARGIN_CEREMONY_MARKER"

#: Потолки и дефолты `§5.1`, которые **вторым независимым текстом** называет таблица `§6.5`
#: («Лимиты по умолчанию (консервативный профиль)»). Смысл пары: одно и то же число живёт в
#: таблице параметров стратегии и в таблице лимитов риск-гейта, и гейт сверяет реестр слоя с
#: разбором обеих таблиц — расхождение называется словом, а не прячется одним перечнем.
#: Третьим счётом служит `GRID_HARD_CAPS`/`GRID_PARAM_SPECS` того же модуля.
GRID_RISK_LIMIT_PAIRS: Final[tuple[tuple[str, str, str, str, str], ...]] = (
    # параметр §5.1, ключ §6.5, default, floor, ceiling — написания чисел из текста
    ("levels", "grid.levels_max", "6", "1", "6"),
    ("volume_mult", "grid.volume_mult_max", "1.2", "1.0", "1.3"),
    ("max_drawdown_pct", "grid.max_drawdown_pct", "4.0", "1", "15"),
    ("max_orders_per_min", "max_orders_per_min_per_strategy", "12", "1", "30"),
)

#: Названное расхождение имён: `§5.1` зовёт параметр `min_price_age_ms`, а `§6.1` (`R05`) и
#: таблица `§6.5` — `max_price_age_ms`. Числа (3000 / 500…60000) в обоих текстах совпадают,
#: поэтому слой держит написание `§5.1` (это его таблица), а второе имя перечисляет здесь;
#: правку текста ТЗ делает только заказчик — позиция `docs/HANDOFF.md` §4.
GRID_TZ65_NAME_ALIASES: Final[tuple[tuple[str, str, str, str, str], ...]] = (
    ("min_price_age_ms", "max_price_age_ms", "3000", "500", "60000"),
)

#: Правила `§6.1`, которым принадлежат проверки тех же признаков. Слой сетки эти правила не
#: исполняет и не дублирует: реестр нужен, чтобы связка была названа, а снятие признака из
#: `entry-gates` не выглядело «починкой». Код сверяется с `packages/risk_gate/codes.py`
#: (`rule_by_code`) и с текстом `§6.1` — `ADR-101`.
GRID_RISK_CODE_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("min_price_age_ms", "R05"),
    ("session_guard_min", "R11"),
    ("max_spread_bps", "R13"),
    ("allow_margin", "R17"),
    ("allow_margin", "R18"),
    ("max_drawdown_pct", "R23"),
    ("max_slippage_bps", "R24"),
    ("max_orders_per_min", "R25"),
)

#: Границы, которые этот срез **не** моделирует, с основанием на каждую. Пары держит гейт и
#: пробы: снять пару незаметно нельзя, а молча перевести границу в «сделано» — тем более.
GRID_UNMODELED_BOUNDARIES: Final[tuple[tuple[str, ...], ...]] = (
    (
        "carrier-rows",
        "носитель строк параметров и уровней",
        "значение слоя не пишет: `strategies.params jsonb` и `grid_levels` (`§4.7`) относятся к "
        "носителям, а род `grid` в `UNSUPPORTED_KINDS` формы `strategy-params/1` назван задачею "
        "`T-404` (`ADR-087`); `grid_levels` держит `state` с `CHECK` по пяти значениям, "
        "`order_id uuid null` и `UNIQUE(strategy_id, level_no)`, и ни ревизии, ни слота `0019` "
        "этот срез не заводил (`ADR-139` п. 3)",
    ),
    (
        "params-immutable",
        "неизменность параметров работающей стратегии",
        "`REQ-strategy-engine-01` требует отказа правки `params` у работающей стратегии и новой "
        "версии `params_hash` с записью в `strategy_events`; у слоя нет ни носителя, ни состояний "
        "экземпляра, поэтому отсечь правку он не может, а форму `params_hash` ведёт `ADR-087`",
    ),
    (
        "invariant-6",
        "одна сетка на инструмент",
        "инвариант 6 требует ответа «сколько активных экземпляров по этому uid» и отказа `409` "
        "с указанием конфликтующей: этот факт относится к носителю экземпляров (`ADR-091`, "
        "`ADR-095`), а не к параметрам",
    ),
    (
        "invariant-9",
        "состояние исполнения `unknown`",
        "инвариант 9 («таблица не перестраивается, пока есть заявки в состоянии `unknown`») требует "
        "журнала заявок (`ADR-095`) и половины `tgbot` (`T-714`): ни того, ни другого у слоя нет, "
        "и выдуманного состояния он не заводил",
    ),
    (
        "invariant-10",
        "события сетки в `strategy_events`",
        "носитель ленты и писатель строк существуют (`ADR-094`, `ADR-095`), но слов "
        "`gap_skipped`, `cycle_closed` и `pause_by_volatility`, которые называет таблица поведения "
        "`§5.1`, ни реестр `§8.7` (43 имени), ни закрытый перечень родов ленты не содержат: новое "
        "имя журнала требует ответа заказчика",
    ),
    (
        "unrowed-names",
        "имена `§5.1` без своей строки параметра",
        "список `GRID_UNROWED_NAMES` закрыт: слой перечисляет имена, которые текст `§5.1` "
        "называет (клетки таблицы, инварианты, таблица поведения), но строки в таблице параметров "
        "они не имеют, и значения слой не придумывает",
    ),
    (
        "capital-5pct",
        "`capital_allocated ≤ 5%` и `capital_safety_factor`",
        "инвариант 2 называет `capital_allocated ≤ 5%` от капитала пользователя и "
        "`capital_safety_factor` (по умолчанию 0.9); первая половина — колонка `strategies` "
        "(`§4.7`) и лимит `capital_max_pct_per_strategy` (`§6.5`), то есть решение вызывающего "
        "слоя и риск-гейта (`ADR-101`, `ADR-105`), а слоя — только потолок суммы в деньгах",
    ),
    (
        "pause-facts",
        "факты паузы входа: RSI, движение за 5 минут, сессия, вердикт гейта",
        "слой отвечает на паузу по **поданным** ему значениям (`entry_paused_by_rsi`, "
        "`entry_paused_by_move` в `levels.py`), но источника ряда цены за 5 минут, календаря "
        "сессий и вердикта гейта у него нет (`OQ-7`, `ADR-100`, `ADR-101`)",
    ),
    (
        "tz65-name-divergence",
        "`min_price_age_ms` против `max_price_age_ms`",
        "`§5.1` называет параметр `min_price_age_ms`, а `§6.1` (`R05 STALE_DATA`) и таблица `§6.5` "
        "— `max_price_age_ms` при тех же числах (3000, 500…60000): слой держит написание своей "
        "таблицы и перечисляет второе имя `GRID_TZ65_NAME_ALIASES`, а правку текста ТЗ делает "
        "только заказчик",
    ),
)

# --- реестр параметров -----------------------------------------------------------------------


@dataclass(frozen=True)
class GridParamSpec:
    """Строка таблицы `§5.1` в машинном виде: границы, домен, дефолт, системный потолок."""

    name: str
    #: Написание клетки «Параметр». У двух имён из одной строки оно общее и с машинным именем
    #: не совпадает — гейт сверяет именно его.
    tz_cell: str
    kind: str
    floor: Decimal | int | None
    ceiling: Decimal | int | None
    #: Жёсткий системный потолок, названный той же строкой; `None` — строка его не называет.
    hard_cap: Decimal | int | None
    #: Значение по умолчанию клетки «Default»; `None` — числа в клетке нет (выражение или «из
    #: конфига»), и тогда ответ даёт `default_source`.
    default: object
    default_source: str
    #: Токены клетки «Допустимые значения» для рода `domain`; для остальных родов — пусто.
    domain: tuple[str, ...] = ()


def _d(text: str) -> Decimal:
    """Точное число из текста: литералов `float` в реестре нет (`TZ` §15)."""
    return Decimal(text)


def _tz_row_names() -> tuple[str, ...]:
    """Имена параметров в том порядке, в котором их перечисляет текст `§5.1`.

    Реестр держит написания клеток, а не догадку автора среза: гейт сверяет этот перечень с
    разбором таблицы документа, а `_specs()` краснеет на имени, которого в перечне нет. Строка
    `pause_rsi_low/high` даёт здесь два имени.
    """
    return (
        "direction",
        "base_step_pct",
        "step_growth",
        "levels",
        "volume_mult",
        "order_lots_min",
        "slice_max_lots",
        "take_profit_pct",
        "take_profit_mode",
        "recenter_mode",
        "recenter_trigger_pct",
        "recenter_allow_if_filled",
        "max_drawdown_pct",
        "stop_mode",
        "pause_rsi_low",
        "pause_rsi_high",
        "pause_move_pct_5m",
        "max_spread_bps",
        "min_price_age_ms",
        "session_guard_min",
        "allow_margin",
        "entry_order_type",
        "exit_order_type",
        "commission_bps",
        "max_orders_per_min",
    )


#: Машинные имена параметров `§5.1` в порядке строк таблицы.
GRID_TZ_ROW_NAMES: Final[tuple[str, ...]] = _tz_row_names()


def _tz_cell_names() -> tuple[str, ...]:
    """Написания клеток «Параметр»: 24 строки таблицы, одна из них даёт два имени."""
    cells: list[str] = []
    for name in _tz_row_names():
        cell = "pause_rsi_low/high" if name.startswith("pause_rsi_") else name
        if cell not in cells:
            cells.append(cell)
    return tuple(cells)


#: Написания клеток «Параметр» таблицы `§5.1` в порядке строк.
GRID_TZ_CELL_NAMES: Final[tuple[str, ...]] = _tz_cell_names()

_GRID_ROW_NAME_SET: Final[frozenset[str]] = frozenset(GRID_TZ_ROW_NAMES)
_GRID_CELL_NAME_SET: Final[frozenset[str]] = frozenset(GRID_TZ_CELL_NAMES)

_SPECS: Final[tuple[GridParamSpec, ...]] = (
    # --- род `domain`: написание токенов читается из клетки «Допустимые значения» ----------
    GridParamSpec(
        name="direction",
        tz_cell="direction",
        kind="domain",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default="long",
        default_source=SOURCE_TZ_DEFAULT,
        domain=("long", "short"),
    ),
    GridParamSpec(
        name="take_profit_mode",
        tz_cell="take_profit_mode",
        kind="domain",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default="avg_plus",
        default_source=SOURCE_TZ_DEFAULT,
        domain=("avg_plus", "target_price"),
    ),
    GridParamSpec(
        name="recenter_mode",
        tz_cell="recenter_mode",
        kind="domain",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default="on_price_move",
        default_source=SOURCE_TZ_DEFAULT,
        domain=("off", "on_price_move", "always"),
    ),
    GridParamSpec(
        name="stop_mode",
        tz_cell="stop_mode",
        kind="domain",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default="stop_order",
        default_source=SOURCE_TZ_DEFAULT,
        domain=("stop_order", "market_order", "off"),
    ),
    GridParamSpec(
        name="entry_order_type",
        tz_cell="entry_order_type",
        kind="domain",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default="limit",
        default_source=SOURCE_TZ_DEFAULT,
        domain=("limit", "bestprice"),
    ),
    GridParamSpec(
        name="exit_order_type",
        tz_cell="exit_order_type",
        kind="domain",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default="limit",
        default_source=SOURCE_TZ_DEFAULT,
        domain=("limit", "market"),
    ),
    # --- род `count`: целые ---------------------------------------------------------------
    GridParamSpec(
        name="levels",
        tz_cell="levels",
        kind="count",
        floor=1,
        ceiling=6,
        hard_cap=6,
        default=4,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="order_lots_min",
        tz_cell="order_lots_min",
        kind="count",
        floor=1,
        ceiling=50,
        hard_cap=None,
        default=1,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="slice_max_lots",
        tz_cell="slice_max_lots",
        kind="count",
        floor=0,
        ceiling=100,
        hard_cap=None,
        default=0,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="max_orders_per_min",
        tz_cell="max_orders_per_min",
        kind="count",
        floor=1,
        ceiling=30,
        hard_cap=None,
        default=12,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="session_guard_min",
        tz_cell="session_guard_min",
        kind="count",
        floor=0,
        ceiling=120,
        hard_cap=None,
        default=15,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="pause_rsi_low",
        tz_cell="pause_rsi_low/high",
        kind="count",
        floor=0,
        ceiling=100,
        hard_cap=None,
        default=25,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="pause_rsi_high",
        tz_cell="pause_rsi_low/high",
        kind="count",
        floor=0,
        ceiling=100,
        hard_cap=None,
        default=75,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="max_spread_bps",
        tz_cell="max_spread_bps",
        kind="count",
        floor=1,
        ceiling=500,
        hard_cap=None,
        default=30,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="min_price_age_ms",
        tz_cell="min_price_age_ms",
        kind="count",
        floor=500,
        ceiling=60000,
        hard_cap=None,
        default=3000,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="commission_bps",
        tz_cell="commission_bps",
        kind="count",
        floor=0,
        ceiling=1000,
        hard_cap=None,
        default=None,
        default_source=SOURCE_OPERATOR_CONFIG,
    ),
    # --- род `amount`: точные числа ------------------------------------------------------
    GridParamSpec(
        name="base_step_pct",
        tz_cell="base_step_pct",
        kind="amount",
        floor=_d("0.2"),
        ceiling=_d("10"),
        hard_cap=None,
        default=_d("1.0"),
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="step_growth",
        tz_cell="step_growth",
        kind="amount",
        floor=_d("1.0"),
        ceiling=_d("2.0"),
        hard_cap=None,
        default=_d("1.0"),
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="volume_mult",
        tz_cell="volume_mult",
        kind="amount",
        floor=_d("1.0"),
        ceiling=_d("1.3"),
        hard_cap=_d("1.3"),
        default=_d("1.2"),
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="take_profit_pct",
        tz_cell="take_profit_pct",
        kind="amount",
        floor=_d("0.3"),
        ceiling=_d("10"),
        hard_cap=None,
        default=_d("1.2"),
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="recenter_trigger_pct",
        tz_cell="recenter_trigger_pct",
        kind="amount",
        floor=_d("0.2"),
        ceiling=_d("10"),
        hard_cap=None,
        default=None,
        default_source=SOURCE_DERIVED_DEFAULT,
    ),
    GridParamSpec(
        name="max_drawdown_pct",
        tz_cell="max_drawdown_pct",
        kind="amount",
        floor=_d("1"),
        ceiling=_d("15"),
        hard_cap=None,
        default=_d("4.0"),
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="pause_move_pct_5m",
        tz_cell="pause_move_pct_5m",
        kind="amount",
        floor=_d("0.5"),
        ceiling=_d("15"),
        hard_cap=None,
        default=_d("3.0"),
        default_source=SOURCE_TZ_DEFAULT,
    ),
    # --- род `flag` ----------------------------------------------------------------------
    GridParamSpec(
        name="recenter_allow_if_filled",
        tz_cell="recenter_allow_if_filled",
        kind="flag",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default=False,
        default_source=SOURCE_TZ_DEFAULT,
    ),
    GridParamSpec(
        name="allow_margin",
        tz_cell="allow_margin",
        kind="flag",
        floor=None,
        ceiling=None,
        hard_cap=None,
        default=False,
        default_source=SOURCE_TZ_DEFAULT,
    ),
)


def _build_specs() -> MappingProxyType[str, GridParamSpec]:
    registry: dict[str, GridParamSpec] = {}
    for spec in _SPECS:
        if spec.name in registry:
            raise ValueError(f"реестр содержит дубль имени `{spec.name}`")
        if spec.name not in _GRID_ROW_NAME_SET:
            raise ValueError(f"параметр `{spec.name}` не назван таблицей `§5.1`")
        if spec.tz_cell not in _GRID_CELL_NAME_SET:
            raise ValueError(f"параметр `{spec.name}`: клетка `{spec.tz_cell}` не по таблице")
        if spec.kind not in GRID_VALUE_KINDS:
            raise ValueError(f"параметр `{spec.name}`: род `{spec.kind}` вне перечня")
        if spec.default_source not in GRID_VALUE_SOURCES:
            raise ValueError(
                f"параметр `{spec.name}`: источник `{spec.default_source}` вне перечня"
            )
        registry[spec.name] = spec
    if len(registry) != len(GRID_TZ_ROW_NAMES):
        raise ValueError("реестр параметров и перечень имён `§5.1` разошлись по числу")
    return MappingProxyType(registry)


#: Закрытый реестр параметров сетки (`TZ` §5.1).
GRID_PARAM_SPECS: Final[MappingProxyType[str, GridParamSpec]] = _build_specs()


def _hard_caps() -> MappingProxyType[str, Decimal | int]:
    caps: dict[str, Decimal | int] = {}
    for name, spec in GRID_PARAM_SPECS.items():
        cap = spec.hard_cap
        if isinstance(cap, int | Decimal):
            caps[name] = cap
    return MappingProxyType(caps)


#: Жёсткие системные потолки `§5.1` — ровно те строки, чья клетка «Диапазон» содержит слова
#: «жёсткий потолок». Поднять их конфигурацией нельзя (`REQ-risk-gate-04`).
GRID_HARD_CAPS: Final[MappingProxyType[str, Decimal | int]] = _hard_caps()


# --- проверки значений -----------------------------------------------------------------------


class GridParamsError(Exception):
    """Базовый класс отказа слоя параметров сетки (приём `ADR-100` п. 2)."""


class GridParamsDataError(GridParamsError):
    """Конфигурация **данных** испорчена: имя, значение, домен, порядок пары."""


class GridParamsSetupError(GridParamsError):
    """Слой вызван неверно: не отображение, не тот контур, запрос значения другого рода."""


def _refuse(word: str, detail: str) -> GridParamsDataError:
    return GridParamsDataError(f"{word}: {detail}")


def _as_count(value: object, *, where: str) -> int:
    if isinstance(value, bool):
        raise _refuse(GRID_VALUE_NOT_COUNT, f"{where}: `bool` целым не является ({value!r})")
    if isinstance(value, float):
        raise _refuse(GRID_VALUE_AS_FLOAT, f"{where}: `float` запрещён (`TZ` §15): {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        raise _refuse(GRID_VALUE_NOT_COUNT, f"{where}: ожидается целое, получено {value}")
    raise _refuse(
        GRID_VALUE_NOT_COUNT, f"{where}: ожидается целое, получено {type(value).__name__}"
    )


def _as_amount(value: object, *, where: str) -> Decimal:
    if isinstance(value, bool):
        raise _refuse(GRID_VALUE_NOT_AMOUNT, f"{where}: `bool` числом не является ({value!r})")
    if isinstance(value, float):
        raise _refuse(GRID_VALUE_AS_FLOAT, f"{where}: `float` запрещён (`TZ` §15): {value!r}")
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise _refuse(GRID_VALUE_NOT_AMOUNT, f"{where}: число обязано быть конечным")
        return value
    raise _refuse(
        GRID_VALUE_NOT_AMOUNT, f"{where}: ожидается число, получено {type(value).__name__}"
    )


def _as_flag(value: object, *, where: str) -> bool:
    if not isinstance(value, bool):
        raise _refuse(GRID_VALUE_NOT_FLAG, f"{where}: ожидается `true`/`false`, получено {value!r}")
    return value


def _as_domain(value: object, spec: GridParamSpec) -> str:
    where = f"параметр `{spec.name}`"
    if not isinstance(value, str):
        raise _refuse(GRID_VALUE_NOT_TEXT, f"{where}: ожидается текст, {type(value).__name__}")
    if value not in spec.domain:
        raise _refuse(
            GRID_DOMAIN_VALUE_UNKNOWN,
            f"{where}: ожидает одно из {list(spec.domain)}, получено {value!r} (`TZ` §5.1)",
        )
    return value


def _check_bounds(spec: GridParamSpec, value: Decimal | int) -> None:
    """Границы клетки «Диапазон» и отдельное слово для жёсткого системного потолка."""
    where = f"параметр `{spec.name}`"
    floor = spec.floor
    ceiling = spec.ceiling
    cap = spec.hard_cap
    if isinstance(floor, int | Decimal) and floor > value:
        raise _refuse(
            GRID_PARAM_BELOW_FLOOR,
            f"{where}: значение {value} обязано быть не меньше {floor} (`TZ` §5.1)",
        )
    if isinstance(cap, int | Decimal) and value > cap:
        raise _refuse(
            GRID_HARD_CAP_EXCEEDED,
            f"{where}: значение {value} выше жёсткого системного потолка {cap}: конфигурация "
            f"пользователя поднять его не вправе (`REQ-risk-gate-04`)",
        )
    if isinstance(ceiling, int | Decimal) and value > ceiling:
        raise _refuse(
            GRID_PARAM_ABOVE_CEILING,
            f"{where}: значение {value} выше названной границы {ceiling} (`TZ` §5.1)",
        )


def _check_value(spec: GridParamSpec, value: object) -> object:
    """Проверить значение по роду параметра и вернуть приведённое значение."""
    where = f"параметр `{spec.name}`"
    if spec.kind == "count":
        number = _as_count(value, where=where)
        _check_bounds(spec, number)
        return number
    if spec.kind == "amount":
        amount = _as_amount(value, where=where)
        _check_bounds(spec, amount)
        return amount
    if spec.kind == "flag":
        return _as_flag(value, where=where)
    if spec.kind == "domain":
        return _as_domain(value, spec)
    raise GridParamsSetupError(f"{GRID_VALUE_KIND_UNCHECKED}: род `{spec.kind}` без ветки проверки")


# --- разбор конфигурации ---------------------------------------------------------------------


@dataclass(frozen=True)
class GridParams:
    """Разобранная конфигурация сетки: значения, источники и названные отсутствия.

    Значения приведены к родам реестра (`int`, `Decimal`, `bool`, `str`) и лежат за
    `MappingProxyType`: конфигурация прогона не должна меняться посреди шага.
    """

    values: Mapping[str, object]
    sources: Mapping[str, str]
    contour: str
    #: `allow_margin = true` требует двойного TOTP-подтверждения и записи `risk_events` (§6.6):
    #: слой отмечает требование, церемонию не проводит и о допуске не решает.
    ceremony_required: bool
    #: Пары «имя → отметка»: параметру нужен факт, строки которого в таблице нет.
    undeclared_facts: tuple[tuple[str, str], ...]

    def _value_of(self, name: str, kind: str) -> object:
        spec = GRID_PARAM_SPECS.get(name)
        if spec is None:
            raise GridParamsSetupError(
                f"{GRID_ARG_VALUE_NAME_UNKNOWN}: параметра `{name}` реестр `§5.1` не содержит"
            )
        if spec.kind != kind:
            raise GridParamsSetupError(
                f"{GRID_ARG_VALUE_KIND_MISMATCH}: параметр `{name}` имеет род `{spec.kind}`, "
                f"а запрошен `{kind}`"
            )
        return self.values[name]

    def count(self, name: str) -> int:
        """Целое значение параметра рода `count`."""
        value = self._value_of(name, "count")
        return value if isinstance(value, int) else _kind_fallback(name, "count", value)

    def amount(self, name: str) -> Decimal:
        """Точное число параметра рода `amount`."""
        value = self._value_of(name, "amount")
        return value if isinstance(value, Decimal) else _kind_fallback(name, "amount", value)

    def flag(self, name: str) -> bool:
        """Логическое значение параметра рода `flag`."""
        value = self._value_of(name, "flag")
        return value if isinstance(value, bool) else _kind_fallback(name, "flag", value)

    def token(self, name: str) -> str:
        """Токен параметра рода `domain`."""
        value = self._value_of(name, "domain")
        return value if isinstance(value, str) else _kind_fallback(name, "domain", value)

    def side_is_short(self) -> bool:
        """Сторона сетки: `short` — уровни вверх; иных значений домен `direction` не содержит."""
        return self.token("direction") == "short"


def _kind_fallback(name: str, kind: str, value: object) -> NoReturn:
    """Защитная ветка: реестр обещает род, а хранимое значение ему не соответствует.

    На нынешнем дереве не достижима — `_check_value` приводит значение к роду до записи;
    названа `ADR-139` п. 6 как defensive-ветка, а не как поведение.
    """
    raise GridParamsSetupError(
        f"{GRID_ARG_VALUE_KIND_MISMATCH}: `{name}` рода `{kind}` хранит {type(value).__name__}"
    )


def _default_value(spec: GridParamSpec, values: Mapping[str, object]) -> object:
    if spec.default_source == SOURCE_TZ_DEFAULT:
        if spec.default is None:
            raise GridParamsSetupError(
                f"{GRID_VALUE_SOURCE_UNCHECKED}: источник `{spec.default_source}` у строки "
                f"`{spec.name}` без числа — так быть не должно"
            )
        return spec.default
    if spec.default_source == SOURCE_DERIVED_DEFAULT:
        base = values["base_step_pct"]
        if not isinstance(base, Decimal):
            raise GridParamsSetupError(
                f"{GRID_ARG_VALUE_KIND_MISMATCH}: выражение `2×base_step_pct` ждёт точное число, "
                f"а `base_step_pct` хранит {type(base).__name__}"
            )
        return base * Decimal(GRID_RECENTER_COEFFICIENT)
    raise GridParamsSetupError(
        f"{GRID_VALUE_SOURCE_UNCHECKED}: источник `{spec.default_source}` значением не подан"
    )


def parse_grid_params(
    declared: Mapping[str, object],
    *,
    contour: Contour,
    commission_bps: object = None,
) -> GridParams:
    """Собрать конфигурацию сетки: проверить объявленное, подставить дефолты, назвать границы.

    `commission_bps` — тариф, за которым §5.1 отправляет «из конфига»: его подаёт вызывающий
    слой (операторская конфигурация), а не этот модуль. Отсутствующее значение — отказ словом,
    а не ноль: «комиссии считаются, а не забываются» (`ADR-059` п. 5).
    """
    if not isinstance(declared, Mapping):
        raise GridParamsSetupError(
            f"{GRID_ARG_DECLARED_NOT_MAPPING}: ожидается отображение, получено "
            f"{type(declared).__name__}"
        )
    if not isinstance(contour, Contour):
        raise GridParamsSetupError(
            f"{GRID_ARG_CONTOUR_UNKNOWN}: ожидается `Contour` из `packages/common/config.py`, "
            f"получено {type(contour).__name__}"
        )
    unknown = sorted(name for name in declared if name not in GRID_PARAM_SPECS)
    if unknown:
        raise _refuse(
            GRID_PARAM_UNKNOWN,
            f"неизвестные параметры {unknown}: закрытый реестр `§5.1` их не содержит, а молча "
            f"игнорировать параметр `REQ-strategy-engine-03` запрещает",
        )

    values: dict[str, object] = {}
    sources: dict[str, str] = {}
    for name, spec in GRID_PARAM_SPECS.items():
        if name in declared:
            value: object = _check_value(spec, declared[name])
            source = SOURCE_DECLARED
        elif name == "commission_bps":
            if commission_bps is None:
                raise _refuse(
                    GRID_PARAM_VALUE_REQUIRED,
                    "параметр `commission_bps`: строка `§5.1` называет значение «из конфига», "
                    "а тариф задаёт оператор (`TZ` §11.2): подставлять ноль слой не вправе",
                )
            value = _check_value(spec, commission_bps)
            source = SOURCE_OPERATOR_CONFIG
        else:
            value = _default_value(spec, values)
            source = spec.default_source
        values[name] = value
        sources[name] = source

    low = values["pause_rsi_low"]
    high = values["pause_rsi_high"]
    if isinstance(low, int) and isinstance(high, int) and low >= high:
        raise _refuse(
            GRID_RSI_ORDER_REVERSED,
            f"`pause_rsi_low` ({low}) обязан быть меньше `pause_rsi_high` ({high}) — `§5.1` "
            f"держит «0…100 с проверкой порядка»",
        )

    trigger_spec = GRID_PARAM_SPECS["recenter_trigger_pct"]
    derived_trigger = values["recenter_trigger_pct"]
    if (
        sources["recenter_trigger_pct"] == SOURCE_DERIVED_DEFAULT
        and isinstance(derived_trigger, Decimal)
        and trigger_spec.ceiling is not None
        and derived_trigger > trigger_spec.ceiling
    ):
        raise _refuse(
            GRID_PARAM_ABOVE_CEILING,
            f"производное значение `recenter_trigger_pct` "
            f"({GRID_RECENTER_COEFFICIENT}×`base_step_pct` = "
            f"{derived_trigger}) выше потолка строки {trigger_spec.ceiling}: "
            f"клетка `§5.1` ограничивает порог 0.2…10 и для производного значения — "
            f"вывод из «2×`base_step_pct`» не вправе его обходить",
        )
    if values["stop_mode"] == "off" and contour is not Contour.PAPER:
        raise _refuse(
            GRID_STOP_MODE_OFF_NOT_PAPER,
            f"`stop_mode = off` разрешён только в контуре `paper`, запрошен `{contour.value}` "
            f"(`TZ` §5.1)",
        )

    facts: list[tuple[str, str]] = []
    if values["exit_order_type"] == "market":
        facts.append(("max_slippage_bps", GRID_FACT_ROW_UNDECLARED))

    return GridParams(
        values=MappingProxyType(values),
        sources=MappingProxyType(sources),
        contour=contour.value,
        ceremony_required=values["allow_margin"] is True,
        undeclared_facts=tuple(facts),
    )


__all__ = [
    "GRID_ARG_CONTOUR_UNKNOWN",
    "GRID_ARG_DECLARED_NOT_MAPPING",
    "GRID_ARG_VALUE_KIND_MISMATCH",
    "GRID_ARG_VALUE_NAME_UNKNOWN",
    "GRID_CAPITAL_SAFETY_FACTOR",
    "GRID_DOMAIN_VALUE_UNKNOWN",
    "GRID_FACT_ROW_UNDECLARED",
    "GRID_HARD_CAPS",
    "GRID_HARD_CAP_EXCEEDED",
    "GRID_MARGIN_CEREMONY_MARKER",
    "GRID_PARAM_ABOVE_CEILING",
    "GRID_PARAM_BELOW_FLOOR",
    "GRID_PARAM_REFUSALS",
    "GRID_PARAM_SPECS",
    "GRID_PARAM_UNKNOWN",
    "GRID_PARAM_VALUE_REQUIRED",
    "GRID_RECENTER_COEFFICIENT",
    "GRID_RISK_CODE_PAIRS",
    "GRID_RISK_LIMIT_PAIRS",
    "GRID_RSI_ORDER_REVERSED",
    "GRID_SETUP_REFUSALS",
    "GRID_STOP_MODE_OFF_NOT_PAPER",
    "GRID_TZ65_NAME_ALIASES",
    "GRID_TZ_CELL_NAMES",
    "GRID_TZ_ROW_NAMES",
    "GRID_UNMODELED_BOUNDARIES",
    "GRID_UNROWED_NAMES",
    "GRID_VALUE_AS_FLOAT",
    "GRID_VALUE_KINDS",
    "GRID_VALUE_KIND_UNCHECKED",
    "GRID_VALUE_NOT_AMOUNT",
    "GRID_VALUE_NOT_COUNT",
    "GRID_VALUE_NOT_FLAG",
    "GRID_VALUE_NOT_TEXT",
    "GRID_VALUE_SOURCES",
    "GRID_VALUE_SOURCE_UNCHECKED",
    "PERCENT_BASIS",
    "SOURCE_DECLARED",
    "SOURCE_DERIVED_DEFAULT",
    "SOURCE_OPERATOR_CONFIG",
    "SOURCE_TZ_DEFAULT",
    "GridParamSpec",
    "GridParams",
    "GridParamsDataError",
    "GridParamsError",
    "GridParamsSetupError",
    "parse_grid_params",
]
