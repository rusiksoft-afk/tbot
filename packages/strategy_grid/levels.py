"""Таблица уровней сетки (`TZ` §5.1, `§4.7 grid_levels`) — геометрия, деньги и порез уровней.

Срез `T-404` `R1`, оформление — `ADR-139`. Модуль строит **кандидата** таблицы уровней и
отвечает на пять вопросов, которые `§5.1` ставит как инварианты приёмки:

- **инвариант 1** — уровней не больше жёсткого системного потолка 6, множитель объёма не больше
  1.3 (`GRID_MAX_LEVEL_COUNT`, `GRID_MAX_VOLUME_MULTIPLIER` — держатся и на уровне параметров
  `params.py`, и здесь, потому что таблица строится без разбора значений), а сами уровни
  пронумерованы `1…N` без пропусков и их число равно объявлённому `levels`;
- **инвариант 2** — сумма стоимости уровней не больше `капитал × capital_safety_factor`
  (`0.9` называет ТЗ, `GRID_CAPITAL_SAFETY_FACTOR`), иначе сетка отвергается целиком — а не
  «урезается до потолка»: отказ целиком отличается от тихого усечения;
- **инвариант 3** — каждый уровень кратен размеру лота (лот из карточки `ADR-100`/`ADR-107`), а
  если уровня не хватает на один лот, уровень не выставляется, а сетка обязана называть причину
  «капитал меньше одного лота» (`GRID_LEVEL_ONE_LOT_UNAFFORDABLE` +
  `GRID_REASON_CAPITAL_BELOW_ONE_LOT`) — здесь она называется до выставления, а пометку `error`
  носителю экземпляра ставит вызывающий слой;
- **сверка темпа** — число заявок, которое сетка выставляет разом (с учётом пореза уровней на
  слайсы), обязано умещаться в `max_orders_per_min`: это клетка параметров `§5.1`, а не её
  инвариант; вторая половина лимитов — потолок одной заявки у метода из
  `TinkoffInvestSettingsRuleType` — названная граница: клиента брокера нет (`ADR-054`);
- **инвариант 4** — цены нормализованы к шагу цены (`min_price_increment` из карточки
  `ADR-100`/`ADR-107`): покупка — вниз, продажа — вверх, то есть **от** уровня выгод, а не к
  нему;
- **инвариант 5** — цены уровней строго монотонны; если шаг после нормализации обнуляется,
  уровни сливаются, и это называется отдельно от «значения вне диапазона».

Чего здесь сознательно **нет**: носителя строк `grid_levels` (`§4.7` — `state` с `CHECK`
по пяти значениям, `order_id uuid null`, `UNIQUE(strategy_id, level_no)`; отношения и
ревизии этот срез не заводил — `ADR-139` п. 3), машины состояний уровней (`§5.1` п. 10
требует переходов без пропусков), носителя конфигурации (раздел 8 `ADR-139`), состояния
исполнения `unknown` (`§5.1` п. 9, `ADR-095`/`T-714`), слов ленты `strategy_events`
(`§5.1` п. 10, `ADR-094`: новых имён журнала срез не заводил),
другой формы сетки (`§5.1` определяет только геометрию `base_step_pct`/`step_growth`), момента
«когда пересобирать» (`recenter_mode` решает цикл движка, `T-403`), цены входа и средней цены
позиции как носителя (обе приходят аргументом), клиента брокера, рынка и времени.

Модуль **не** подаёт заявок и не знает, что такое заявка: он печатает числа, которые обязан
проверить вызывающий слой перед выставлением: лимит метода держит ответ
`GetTinkoffInvestSettings` (`§3.10`), а уровни режутся на слайсы именно потому, что у метода
есть потолок на одну заявку (`§5.1`, `max_orders_per_min`).
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_CEILING, ROUND_FLOOR, Context, Decimal
from typing import Final

from packages.instrument_catalog.card import InstrumentCard
from packages.strategy_grid.params import (
    GRID_CAPITAL_SAFETY_FACTOR,
    GRID_PARAM_SPECS,
    PERCENT_BASIS,
    GridParams,
    GridParamsDataError,
    GridParamsSetupError,
)

#: Токены стороны сетки — **извлечены** из домена параметра `direction`, а не переписаны
#: вторым перечнем: второй словарь тех же токенов разошёлся бы с таблицей `§5.1`.
GRID_SIDES: Final[tuple[str, ...]] = GRID_PARAM_SPECS["direction"].domain

#: Режимы take profit — тоже извлечены из домена параметра.
GRID_TAKE_PROFIT_MODES: Final[tuple[str, ...]] = GRID_PARAM_SPECS["take_profit_mode"].domain

#: Разметка направления нормализации цены: покупка прижимается вниз, продажа — вверх.
GRID_NORMALIZATION_DIRECTIONS: Final[tuple[str, ...]] = ("down", "up")

#: Точность геометрии: та же, что у индикаторного слоя (`ADR-056`), и только арифметика шага.
#: Денег: стоимость уровня считается точным умножением нормализованной цены без контекста.
GRID_GEOMETRY_PRECISION: Final = 28

#: Шаг сетки, пересчитанный от `base_step_pct`: уровень `i` стоит на
#: `base_step_pct × step_growth^(i-1)` процентов от базы.
GRID_STEP_BASE_INDEX: Final = 1

#: Потолок уровня по слайсам: `slice_max_lots = 0` означает «не резать» (клетка §5.1).
GRID_SLICE_NO_SPLIT: Final = 0

# --- слова отказов ---------------------------------------------------------------------------

#: Передан не `GridParams`: таблицу строит слой, который уже разобрал конфигурацию.
GRID_LEVEL_ARG_NOT_PARAMS: Final = "GRID_LEVEL_ARG_NOT_PARAMS"
#: Передана не `InstrumentCard` из `packages/instrument_catalog` (`ADR-100`).
GRID_LEVEL_ARG_NOT_CARD: Final = "GRID_LEVEL_ARG_NOT_CARD"
#: У карточки нет `lot` или `min_price_increment` — `§6.1` п. 9 `R09` («инструмент без этих
#: данных — отказ»), второй список расчётных полей не заводился: его держит
#: `CARD_COMPUTATION_FIELDS`.
GRID_LEVEL_CARD_FIELD_MISSING: Final = "GRID_LEVEL_CARD_FIELD_MISSING"
#: Поле карточки есть, но значение не годится для геометрии (не положительное).
GRID_LEVEL_CARD_FIELD_INVALID: Final = "GRID_LEVEL_CARD_FIELD_INVALID"
#: Цена базы — не точное число.
GRID_LEVEL_PRICE_NOT_AMOUNT: Final = "GRID_LEVEL_PRICE_NOT_AMOUNT"
#: Цена базы — `float`: деньги и проценты в проекте только точные числа (`TZ` §15).
GRID_LEVEL_PRICE_AS_FLOAT: Final = "GRID_LEVEL_PRICE_AS_FLOAT"
#: Цена базы не положительная: шаг от нуля или от отрицательной цены не существует.
GRID_LEVEL_PRICE_NOT_POSITIVE: Final = "GRID_LEVEL_PRICE_NOT_POSITIVE"
#: Капитал — не точное число.
GRID_LEVEL_CAPITAL_NOT_AMOUNT: Final = "GRID_LEVEL_CAPITAL_NOT_AMOUNT"
#: Капитал — `float`.
GRID_LEVEL_CAPITAL_AS_FLOAT: Final = "GRID_LEVEL_CAPITAL_AS_FLOAT"
#: Капитал не положительный: при нулевом капитале сетка обязана отказаться, а не напечатать
#: пустую таблицу — пустой ответ неотличим от «сетки нет».
GRID_LEVEL_CAPITAL_NOT_POSITIVE: Final = "GRID_LEVEL_CAPITAL_NOT_POSITIVE"
#: Понизитель капитала — не точное число.
GRID_LEVEL_FACTOR_NOT_AMOUNT: Final = "GRID_LEVEL_FACTOR_NOT_AMOUNT"
#: Понизитель капитала вне интервала `(0, 1]`: больше единицы — значит «разрешить потратить
#: больше капитала», а слой не имеет права расширять бюджет.
GRID_LEVEL_FACTOR_NOT_ALLOWED: Final = "GRID_LEVEL_FACTOR_NOT_ALLOWED"
#: Первый шаг сетки после нормализации к шагу цены стал нулём: уровни невозможно построить,
#: и это называется до того, как построена половина таблицы.
GRID_LEVEL_STEP_BELOW_TICK: Final = "GRID_LEVEL_STEP_BELOW_TICK"
#: Цены двух соседних уровней после нормализации совпали: инвариант 5 (`§5.1`) требует строгой
#: монотонности, а не «нестрогого убывания».
GRID_LEVELS_COLLAPSED: Final = "GRID_LEVELS_COLLAPSED"
#: Стоимость таблицы превышает `капитал × capital_safety_factor`: инвариант 2 (`§5.1`) —
#: сетка отвергается целиком.
GRID_LEVEL_CAP_EXCEEDED: Final = "GRID_LEVEL_CAP_EXCEEDED"
#: Один лот уровня не влезает в долю бюджета уровня: `§5.1` называет причину отказа словами
#: «капитал меньше одного лота» — текст причины держится одной константой и сверяется гейтом.
GRID_LEVEL_ONE_LOT_UNAFFORDABLE: Final = "GRID_LEVEL_ONE_LOT_UNAFFORDABLE"

#: Дословная причина отказа из клетки примечаний §5.1.
GRID_REASON_CAPITAL_BELOW_ONE_LOT: Final = "капитал меньше одного лота"

#: Заявок в таблице больше, чем `max_orders_per_min`: клетка параметров `§5.1`, а не её
#: инвариант (инвариант 3 — кратность лоту и «капитал меньше одного лота»).
GRID_LEVEL_ORDER_COUNT_EXCEEDED: Final = "GRID_LEVEL_ORDER_COUNT_EXCEEDED"
#: Уровень порезан на слайсы, и сумма слайсов не равна лотам уровня — защитная ветка.
GRID_LEVEL_SLICE_SUM_DIVERGED: Final = "GRID_LEVEL_SLICE_SUM_DIVERGED"
#: Слайс больше `slice_max_lots` — защитная ветка: порезка обязана быть законной.
#: Уровней в таблице не столько, сколько объявлено параметром `levels`: инвариант 1 (`§5.1`
#: требует нумерации `1…N` без пропусков). Ветка защитная — слияние уровней уже отказывает словом `GRID_LEVELS_COLLAPSED`.
GRID_LEVEL_COUNT_DIVERGED: Final = "GRID_LEVEL_COUNT_DIVERGED"
#: Итоговая стоимость не равна сумме стоимостей уровней — второй независимый счёт.
GRID_LEVEL_MONEY_DIVERGED: Final = "GRID_LEVEL_MONEY_DIVERGED"
#: Сторона вне домена `direction` — защитная ветка: домен проверяет `parse_grid_params`.
GRID_LEVEL_SIDE_UNKNOWN: Final = "GRID_LEVEL_SIDE_UNKNOWN"
#: Режим take profit вне домена — защитная ветка того же рода.
GRID_LEVEL_TAKE_PROFIT_MODE_UNKNOWN: Final = "GRID_LEVEL_TAKE_PROFIT_MODE_UNKNOWN"
#: `take_profit_mode = avg_plus` требует среднюю цену позиции: без неё цена цели не существует,
#: и подставлять вместо неё цену входа слой не вправе.
GRID_LEVEL_AVERAGE_PRICE_REQUIRED: Final = "GRID_LEVEL_AVERAGE_PRICE_REQUIRED"
#: Цена, от которой считают цель, не положительна.
GRID_LEVEL_TARGET_PRICE_NOT_POSITIVE: Final = "GRID_LEVEL_TARGET_PRICE_NOT_POSITIVE"
#: Значение RSI не подано: пауза входа решается по **поданному** факту, а «факта нет» и
#: «паузы нет» — разные ответы, и второй вместо первого означал бы вход вслепую.
GRID_LEVEL_RSI_NOT_SUPPLIED: Final = "GRID_LEVEL_RSI_NOT_SUPPLIED"
#: Значение RSI не является точным числом.
GRID_LEVEL_RSI_NOT_AMOUNT: Final = "GRID_LEVEL_RSI_NOT_AMOUNT"
#: Значение RSI вне домена `0…100` клетки `pause_rsi_low/high` (`§5.1`): домен факта извлекается
#: из границ той же строки реестра, второго перечня чисел у слоя нет.
GRID_LEVEL_RSI_OUT_OF_DOMAIN: Final = "GRID_LEVEL_RSI_OUT_OF_DOMAIN"
#: Ряд цены за 5 минут не подан: `pause_move_pct_5m` без него не измеряется (`§5.1`).
GRID_LEVEL_MOVE_FACT_REQUIRED: Final = "GRID_LEVEL_MOVE_FACT_REQUIRED"
#: База сравнения движения не положительна: процент от нуля или от отрицательной цены не
#: существует, и подменять её ценой входа слой не вправе.
GRID_LEVEL_MOVE_BASE_NOT_POSITIVE: Final = "GRID_LEVEL_MOVE_BASE_NOT_POSITIVE"
#: Строка реестра `§5.1` не задала числовую границу домена RSI. На нынешнем дереве ветвь не
#: достижима (`floor = 0`, `ceiling = 100` у `pause_rsi_low`/`pause_rsi_high`) и названа
#: `ADR-139` п. 6 как страховка против «молча сравнить с ничем».
GRID_LEVEL_RSI_DOMAIN_UNDECLARED: Final = "GRID_LEVEL_RSI_DOMAIN_UNDECLARED"

#: Слова отказа построения таблицы (дефект данных) — состав держит гейт.
GRID_LEVEL_REFUSALS: Final[tuple[str, ...]] = (
    GRID_LEVEL_CARD_FIELD_MISSING,
    GRID_LEVEL_CARD_FIELD_INVALID,
    GRID_LEVEL_PRICE_NOT_AMOUNT,
    GRID_LEVEL_PRICE_AS_FLOAT,
    GRID_LEVEL_PRICE_NOT_POSITIVE,
    GRID_LEVEL_CAPITAL_NOT_AMOUNT,
    GRID_LEVEL_CAPITAL_AS_FLOAT,
    GRID_LEVEL_CAPITAL_NOT_POSITIVE,
    GRID_LEVEL_FACTOR_NOT_AMOUNT,
    GRID_LEVEL_FACTOR_NOT_ALLOWED,
    GRID_LEVEL_STEP_BELOW_TICK,
    GRID_LEVELS_COLLAPSED,
    GRID_LEVEL_CAP_EXCEEDED,
    GRID_LEVEL_ONE_LOT_UNAFFORDABLE,
    GRID_LEVEL_ORDER_COUNT_EXCEEDED,
    GRID_LEVEL_SLICE_SUM_DIVERGED,
    GRID_LEVEL_COUNT_DIVERGED,
    GRID_LEVEL_MONEY_DIVERGED,
    GRID_LEVEL_SIDE_UNKNOWN,
    GRID_LEVEL_TAKE_PROFIT_MODE_UNKNOWN,
    GRID_LEVEL_AVERAGE_PRICE_REQUIRED,
    GRID_LEVEL_TARGET_PRICE_NOT_POSITIVE,
    GRID_LEVEL_RSI_NOT_SUPPLIED,
    GRID_LEVEL_RSI_NOT_AMOUNT,
    GRID_LEVEL_RSI_OUT_OF_DOMAIN,
    GRID_LEVEL_MOVE_FACT_REQUIRED,
    GRID_LEVEL_MOVE_BASE_NOT_POSITIVE,
    GRID_LEVEL_RSI_DOMAIN_UNDECLARED,
)

#: Слова отказа вызова (ошибочное обращение к слою).
GRID_LEVEL_SETUP_REFUSALS: Final[tuple[str, ...]] = (
    GRID_LEVEL_ARG_NOT_PARAMS,
    GRID_LEVEL_ARG_NOT_CARD,
)

# --- названные границы ----------------------------------------------------------------------

#: Что этот срез **не** моделирует, с основанием на каждую пару. Границы держит гейт и пробы:
#: молча перевести границу в «сделано» нельзя, а снятие пары красит CI.
GRID_LEVEL_BOUNDARIES: Final[tuple[tuple[str, ...], ...]] = (
    (
        "invariant-3-methods",
        "лимиты метода",
        "вторая половина инварианта 3 («сетка обязана умещаться в лимиты метода») читается из "
        "ответа `GetTinkoffInvestSettings` (`§3.10`): у слоя нет клиента брокера (`ADR-054`) и "
        "второго способа узнать лимит метода нет",
    ),
    (
        "template-geometry-only",
        "другая форма сетки",
        "`§5.1` определяет геометрию шаблона одной грамматикой: `base_step_pct` и `step_growth` "
        "(уровень `i` — `base_step_pct × step_growth^(i-1)`). Явного перечня цен и лотов текст "
        "не описывает, и второй формы таблицы слой не изобретает",
    ),
    (
        "recenter-cycle",
        "пересборка сетки",
        "`recenter_mode`, `recenter_trigger_pct` и `recenter_allow_if_filled` решают цикл движка "
        "(абзац «Цена ушла, таблица не начиналась»: `superseded` + новые `planned`, при "
        "`recenter_allow_if_filled=false` и наличии исполненных уровней перестройка запрещена): "
        "слой строит таблицу и отвечает на «влезает ли», а «когда пересобирать» — `T-403`",
    ),
    (
        "entry-gates",
        "спред, возраст цены, торговая сессия",
        "`max_spread_bps`, `min_price_age_ms` и `session_guard_min` (§5.1) охраняют вход, но "
        "вердикт по ним выносит риск-гейт: `R13 SPREAD_TOO_WIDE`, `R05 STALE_DATA` и "
        "`R11 OUTSIDE_SESSION` (§6.1, `ADR-101`); у слоя сетки нет ни стакана, ни календаря "
        "сессий, и второго вердикта по тому же признаку заводиться не должно",
    ),
    (
        "invariant-7-orders",
        "`intent_id`, `client_key` и `grid_levels.order_id`",
        "инвариант 7 требует, чтобы заявки несли `intent_id` и `client_key`, чтобы "
        "`grid_levels.order_id` ссылался на существующую заявку и чтобы «сирот» не было: у слоя "
        "нет ни носителя уровней, ни носителя заявок, а форму `intent_id` ведёт движок "
        "(`ADR-057`); связка — `ADR-139` п. 7",
    ),
    (
        "invariant-8-coverage",
        "покрытие продажи при `allow_margin=false`",
        "инвариант 8 обязывает проверять покрытие по `GetMaxLots.sell_max_lots`, а продажу сверх "
        "покрытия отклонять гейтом (`R17`/`R18`): ни ответа брокера (`ADR-054`), ни решения о "
        "марже (`ADR-101` `§6.6`) у слоя нет — он только строит уровни выбранной стороны",
    ),
    (
        "invariant-10-states",
        "переходы `grid_levels.state`",
        "`§4.7` держит `state` с `CHECK` по `planned`, `placed`, `filled`, `cancelled`, "
        "`superseded`, а пункт 10 `§5.1` требует переходов без пропусков и чтобы каждое событие "
        "попало в `strategy_events`: машина состояний, носитель строк и слова ленты — следующий "
        "срез (`ADR-139` п. 3); новых имён журнала срез не заводил (`ADR-094`)",
    ),
    (
        "restart-reconcile",
        "рестарт ядра при активных уровнях",
        "строка «Рестарт ядра при активных уровнях» требует посчитать таблицу по фактическим "
        "заявкам брокера после `reconcile()` и не создавать новых до конца сверки: журнала заявок "
        "(`ADR-095`) и процедуры boot-секвенции (`§2.5`) у слоя нет",
    ),
    (
        "session-clearing",
        "остановка торгов и клиринг",
        "строка «Остановка торгов/аукцион» запрещает новые заявки (`R10 TRADING_STATUS_FORBIDDEN` "
        "— `ADR-101`) и снимает активные до клиринга при `cancel_before_clearing=true` "
        "(по умолчанию true за 5 мин до окончания основной сессии): календаря сессий нет (`OQ-7`, "
        "`ADR-100`), а снятие заявок — `T-403`; `cancel_before_clearing` своей строки параметра "
        "не имеет (`GRID_UNROWED_NAMES`)",
    ),
    (
        "reject-retry",
        "отказ брокера по заявке (`REJECTED`)",
        "строка «Отказ брокера по заявке» разрешает один повтор с исправленной ценой и требует "
        "остановки стратегии с алертом дальше: род отказа классифицирует `ADR-054`, заявку "
        "выставляет и повторяет цикл `T-403`, а алёрт ждёт `tgbot` (`T-714`)",
    ),
    (
        "drawdown-block",
        "`max_drawdown_pct` и `blocked_by_risk`",
        "строка «Сработавший `max_drawdown_pct`» требует состояния `blocked_by_risk`, снятия всех "
        "заявок, выхода по `stop_mode` и ручной разблокировки TOTP: состояние ведёт жизненный "
        "цикл экземпляра (`ADR-091`, `packages/strategy_engine/lifecycle.py`), правило `R23` и "
        "церемонию TOTP — риск-гейт (`ADR-101`), а страница — `ADR-130`; у слоя только число "
        "параметра",
    ),
    (
        "gap-skipped",
        "гэп цены через несколько уровней",
        "строка «Гэп цены через несколько уровней» называет `gap_skipped` фактом журнала и "
        "разрешает считать уровни внутри гэпа исполнимыми по рыночной цене только при "
        "`recenter_mode=always`: слова ленты в перечнях нет (`ADR-094`), а перенос уровней — цикл "
        "`T-403`",
    ),
    (
        "volatility-pause",
        "событие `pause_by_volatility`",
        "строка «Выход за RSI/импульс» требует не создавать новые таблицы, сохранить существующие "
        "уровни и записать `pause_by_volatility`: слой умеет ответить «пауза» по поданным фактам "
        "(`entry_paused_by_rsi`, `entry_paused_by_move`), но слова ленты и хранения уровней у него "
        "нет",
    ),
)

# --- structures ------------------------------------------------------------------------------


@dataclass(frozen=True)
class GridLevel:
    """Один уровень сетки: номер, сторона, цена, лоты и порезка на слайсы."""

    level_no: int
    side: str
    price: Decimal
    lots: int
    slices: tuple[int, ...]
    money: Decimal


@dataclass(frozen=True)
class GridTable:
    """Кандидат таблицы уровней с уже посчитанными деньгами и числом заявок."""

    direction: str
    anchor_price: Decimal
    tick: Decimal
    lot_size: int
    levels: tuple[GridLevel, ...]
    money_total: Decimal
    cap: Decimal
    order_count: int

    @property
    def level_count(self) -> int:
        """Число уровней: второй счёт против параметра `levels` (инвариант 1)."""
        return len(self.levels)


# --- проверка аргументов ---------------------------------------------------------------------


def _refuse(word: str, detail: str) -> GridParamsDataError:
    return GridParamsDataError(f"{word}: {detail}")


def _require_params(params: object) -> GridParams:
    if not isinstance(params, GridParams):
        raise GridParamsSetupError(
            f"{GRID_LEVEL_ARG_NOT_PARAMS}: ожидается `GridParams` из `parse_grid_params`, "
            f"получено {type(params).__name__}"
        )
    return params


def _require_card(card: object) -> InstrumentCard:
    if not isinstance(card, InstrumentCard):
        raise GridParamsSetupError(
            f"{GRID_LEVEL_ARG_NOT_CARD}: ожидается `InstrumentCard` из "
            f"`packages.instrument_catalog`, получено {type(card).__name__}"
        )
    return card


def _require_amount(value: object, *, where: str, amount_word: str, float_word: str) -> Decimal:
    if isinstance(value, float):
        raise _refuse(float_word, f"{where}: `float` запрещён (`TZ` §15): {value!r}")
    if isinstance(value, bool) or not isinstance(value, int | Decimal):
        raise _refuse(amount_word, f"{where}: ожидается точное число, {type(value).__name__}")
    number = Decimal(value) if isinstance(value, int) else value
    if not number.is_finite():
        raise _refuse(amount_word, f"{where}: число обязано быть конечным")
    return number


def _card_geometry(card: InstrumentCard) -> tuple[int, Decimal]:
    """Лотность и шаг цены из карточки: `R09` (§6.1 п. 9) называет отсутствие отказом."""
    lot = card.lot
    if lot is None:
        raise _refuse(
            GRID_LEVEL_CARD_FIELD_MISSING,
            "карточка без `lot`: `§6.1` п. 9 называет инструментом без данных отказ "
            "(`CARD_COMPUTATION_FIELDS`)",
        )
    if isinstance(lot, bool) or not isinstance(lot, int):
        raise _refuse(
            GRID_LEVEL_CARD_FIELD_INVALID,
            f"карточка с `lot` = {lot!r}: лотность обязана быть целым числом, "
            f"получено {type(lot).__name__}",
        )
    if lot <= 0:
        raise _refuse(
            GRID_LEVEL_CARD_FIELD_INVALID, f"карточка с `lot` = {lot}: лотность обязана быть > 0"
        )
    declared_tick = card.min_price_increment
    if declared_tick is None:
        raise _refuse(
            GRID_LEVEL_CARD_FIELD_MISSING,
            "карточка без `min_price_increment`: без шага цены нет нормализации (инвариант 4)",
        )
    tick: object = declared_tick
    if isinstance(tick, float | bool) or not isinstance(tick, int | Decimal):
        raise _refuse(
            GRID_LEVEL_CARD_FIELD_INVALID,
            f"карточка с `min_price_increment` = {tick!r}: шаг цены обязан быть точным числом, "
            f"получено {type(tick).__name__} (`TZ` §15)",
        )
    tick = Decimal(tick) if isinstance(tick, int) else tick
    if not tick.is_finite() or tick <= 0:
        raise _refuse(
            GRID_LEVEL_CARD_FIELD_INVALID,
            f"карточка с `min_price_increment` = {tick}: шаг цены обязан быть > 0",
        )
    return lot, tick


def _normalize(price: Decimal, tick: Decimal, *, direction: str) -> Decimal:
    """Нормализовать цену к шагу цены: покупка — вниз, продажа — вверх."""
    if direction == "down":
        return price.quantize(tick, rounding=ROUND_FLOOR)
    if direction == "up":
        return price.quantize(tick, rounding=ROUND_CEILING)
    raise _refuse(
        GRID_LEVEL_SIDE_UNKNOWN,
        f"направление нормализации `{direction}` вне перечня "
        f"{list(GRID_NORMALIZATION_DIRECTIONS)}",
    )


# --- порезка уровня на слайсы ---------------------------------------------------------------


def split_level_slices(lots: int, slice_max_lots: int) -> tuple[int, ...]:
    """Порезать лоты уровня на слайсы: `slice_max_lots = 0` — не резать (§5.1).

    Слайсы держат потолок метода на одну заявку (`min` не даёт слайсу перерасти потолок),
    поэтому их сумма обязана равняться лотам уровня — иначе «сетка выставила 12 лотов»
    превращается в «выставила 10 и молча потеряла 2». Второй счёт суммы держит слово
    `GRID_LEVEL_SLICE_SUM_DIVERGED` и отдельная проба (`ADR-139` п. 7).
    """
    if lots <= 0:
        return ()
    if slice_max_lots == GRID_SLICE_NO_SPLIT:
        return (lots,)
    slices: list[int] = []
    remaining = lots
    while remaining > 0:
        piece = min(remaining, slice_max_lots)
        slices.append(piece)
        remaining -= piece
    if sum(slices) != lots:
        raise _refuse(
            GRID_LEVEL_SLICE_SUM_DIVERGED,
            f"слайсы {slices} в сумме {sum(slices)}, а лотов уровня {lots}",
        )
    return tuple(slices)


# --- построение таблицы ---------------------------------------------------------------------


def _level_offsets(
    params: GridParams, *, anchor_price: Decimal, tick: Decimal, context: Context
) -> list[Decimal]:
    """Отступы уровней в процентах, пересчитанные в цены (инвариант 4).

    Шаг i-го уровня — `base_step_pct × step_growth^(i−1)`, применённый к **цене предыдущего
    уровня** (первым предыдущим считается база). `§5.1` определяет отступ «от предыдущего» и
    называет `step_growth` множителем расстояния между уровнями, поэтому при заводском
    `step_growth = 1.0` расстояния остаются равными, а цены — строго монотонными. Иная читка —
    считать все отступы от базы — при тех же заводских значениях приводит к совпадению уровней и
    отказу инварианта 5; она названа в `ADR-139` как отвергнутая, а не как невозможная.
    """
    base_step = params.amount("base_step_pct")
    growth = params.amount("step_growth")
    level_count = params.count("levels")
    prices: list[Decimal] = []
    previous = anchor_price
    for index in range(GRID_STEP_BASE_INDEX, level_count + GRID_STEP_BASE_INDEX):
        percent = context.multiply(base_step, context.power(growth, index - GRID_STEP_BASE_INDEX))
        offset = context.multiply(previous, context.divide(percent, PERCENT_BASIS))
        raw = (
            context.subtract(previous, offset)
            if not params.side_is_short()
            else context.add(previous, offset)
        )
        prices.append(raw)
        previous = raw
    if not prices:
        raise _refuse(GRID_LEVEL_COUNT_DIVERGED, "параметр `levels` не дал ни одного уровня")
    first_step = abs(prices[0] - anchor_price)
    if first_step < tick:
        raise _refuse(
            GRID_LEVEL_STEP_BELOW_TICK,
            f"первый шаг {first_step} меньше шага цены {tick}: после нормализации уровни "
            f"слились бы, а инвариант 5 (`§5.1`) требует строгой монотонности",
        )
    return prices


def _level_lots(params: GridParams, index: int) -> int:
    """Лоты уровня: `order_lots_min × volume_mult^(i-1)`, округление **вниз** (§5.1).

    Вниз — потому что вверх означал бы заявку больше разрешённой: потолок `volume_mult` 1.3
    назван в таблице как жёсткий системный, а `ADR-065` п. 4 запрещает конфигурации расширять
    его молча.
    """
    context = Context(prec=GRID_GEOMETRY_PRECISION)
    growth = params.amount("volume_mult")
    base_lots = params.count("order_lots_min")
    scaled = context.multiply(Decimal(base_lots), context.power(growth, index))
    return int(scaled.to_integral_value(rounding=ROUND_FLOOR))


def build_grid_table(
    params: GridParams,
    *,
    card: InstrumentCard,
    anchor_price: object,
    capital_allocated: object,
    capital_safety_factor: object | None = None,
) -> GridTable:
    """Построить таблицу уровней и проверить инварианты 1, 2, 4, 5 и первую половину 3.

    Отказ — целиком: «сетка отвергается, а не урезается до потолка» (инвариант 2). Возврат —
    кандидат с посчитанными деньгами, порезкой уровней на слайсы и числом заявок.
    """
    checked_params = _require_params(params)
    checked_card = _require_card(card)
    lot_size, tick = _card_geometry(checked_card)

    if isinstance(anchor_price, float):
        raise _refuse(GRID_LEVEL_PRICE_AS_FLOAT, f"цена базы `float`: {anchor_price!r}")
    price = _require_amount(
        anchor_price,
        where="цена базы",
        amount_word=GRID_LEVEL_PRICE_NOT_AMOUNT,
        float_word=GRID_LEVEL_PRICE_AS_FLOAT,
    )
    if price <= 0:
        raise _refuse(GRID_LEVEL_PRICE_NOT_POSITIVE, f"цена базы {price} обязана быть больше нуля")

    if isinstance(capital_allocated, float):
        raise _refuse(GRID_LEVEL_CAPITAL_AS_FLOAT, f"капитал `float`: {capital_allocated!r}")
    capital = _require_amount(
        capital_allocated,
        where="капитал",
        amount_word=GRID_LEVEL_CAPITAL_NOT_AMOUNT,
        float_word=GRID_LEVEL_CAPITAL_AS_FLOAT,
    )
    if capital <= 0:
        raise _refuse(
            GRID_LEVEL_CAPITAL_NOT_POSITIVE,
            f"капитал {capital} обязан быть больше нуля: пустая таблица неотличима от «сетки "
            f"нет», а инвариант 2 (`§5.1`) говорит про бюджет, а не про ноль",
        )

    factor = GRID_CAPITAL_SAFETY_FACTOR if capital_safety_factor is None else capital_safety_factor
    if isinstance(factor, float):
        raise _refuse(GRID_LEVEL_FACTOR_NOT_AMOUNT, f"понизитель капитала `float`: {factor!r}")
    safety = _require_amount(
        factor,
        where="capital_safety_factor",
        amount_word=GRID_LEVEL_FACTOR_NOT_AMOUNT,
        float_word=GRID_LEVEL_FACTOR_NOT_AMOUNT,
    )
    if safety <= 0 or safety > 1:
        raise _refuse(
            GRID_LEVEL_FACTOR_NOT_ALLOWED,
            f"capital_safety_factor {safety} обязан лежать в `(0, 1]`: больше единицы — значит "
            f"разрешить потратить больше капитала, а инвариант 2 (`§5.1`) этого не позволяет",
        )

    side = checked_params.token("direction")
    if side not in GRID_SIDES:
        raise _refuse(
            GRID_LEVEL_SIDE_UNKNOWN,
            f"сторона {side!r} вне домена `direction` {list(GRID_SIDES)} (`TZ` §5.1)",
        )
    level_count = checked_params.count("levels")
    context = Context(prec=GRID_GEOMETRY_PRECISION)
    raw_prices = _level_offsets(checked_params, anchor_price=price, tick=tick, context=context)
    direction = "up" if checked_params.side_is_short() else "down"
    prices = [_normalize(raw, tick, direction=direction) for raw in raw_prices]

    previous: Decimal | None = None
    for level_no, current in enumerate(prices, start=GRID_STEP_BASE_INDEX):
        if previous is None:
            previous = current
            continue
        if current == previous:
            raise _refuse(
                GRID_LEVELS_COLLAPSED,
                f"уровень {level_no} после нормализации к шагу {tick} совпал с уровнем "
                f"{level_no - 1} ({current}): инвариант 5 (`§5.1`) требует строгой монотонности",
            )
        growing = current > previous
        if (side == "short") != growing:
            raise _refuse(
                GRID_LEVELS_COLLAPSED,
                f"уровень {level_no} ({current}) нарушает монотонность стороны `{side}`: "
                f"`long` — цены убывают, `short` — возрастают (инвариант 5)",
            )
        previous = current

    cap = capital * safety
    per_level_budget = context.divide(cap, Decimal(level_count))
    slice_max = checked_params.count("slice_max_lots")
    rows: list[GridLevel] = []
    money_total = Decimal(0)
    order_count = 0
    for index, level_no in enumerate(
        range(GRID_STEP_BASE_INDEX, level_count + GRID_STEP_BASE_INDEX)
    ):
        lots = _level_lots(checked_params, index)
        price_for_level = prices[index]
        if lots < 1 or price_for_level * Decimal(lot_size) > per_level_budget:
            raise _refuse(
                GRID_LEVEL_ONE_LOT_UNAFFORDABLE,
                f"уровень {level_no}: {GRID_REASON_CAPITAL_BELOW_ONE_LOT} — один лот по цене "
                f"{price_for_level} × {lot_size} стоит больше доли бюджета уровня "
                f"{per_level_budget} (`TZ` §5.1)",
            )
        slices = split_level_slices(lots, slice_max)
        money = price_for_level * Decimal(lot_size * lots)
        rows.append(
            GridLevel(
                level_no=level_no,
                side=side,
                price=price_for_level,
                lots=lots,
                slices=slices,
                money=money,
            )
        )
        money_total += money
        order_count += len(slices)

    if len(rows) != level_count:
        raise _refuse(
            GRID_LEVEL_COUNT_DIVERGED,
            f"уровней построено {len(rows)}, а параметр `levels` объявляет {level_count} "
            f"(инвариант 1)",
        )
    if money_total != sum(row.money for row in rows):
        raise _refuse(
            GRID_LEVEL_MONEY_DIVERGED,
            f"итог {money_total} не равен сумме уровней {sum(row.money for row in rows)}: "
            f"второй независимый счёт стоимости таблицы",
        )
    if money_total > cap:
        raise _refuse(
            GRID_LEVEL_CAP_EXCEEDED,
            f"стоимость таблицы {money_total} больше бюджета {cap} "
            f"(капитал {capital} × capital_safety_factor {safety}): инвариант 2 (`§5.1`) — "
            f"сетка отвергается целиком, а не урезается до потолка",
        )
    order_limit = checked_params.count("max_orders_per_min")
    if order_count > order_limit:
        raise _refuse(
            GRID_LEVEL_ORDER_COUNT_EXCEEDED,
            f"заявок в таблице {order_count}, а `max_orders_per_min` разрешает {order_limit}: это "
            f"клетка параметров `§5.1`, а не её инвариант; лимиты метода — названная "
            f"граница `ADR-139` "
            f"(`GRID_LEVEL_BOUNDARIES`)",
        )

    return GridTable(
        direction=side,
        anchor_price=price,
        tick=tick,
        lot_size=lot_size,
        levels=tuple(rows),
        money_total=money_total,
        cap=cap,
        order_count=order_count,
    )


# --- пауза входа по поданным фактам ---------------------------------------------------------


#: Домен факта RSI — **извлечён** из границ строки `pause_rsi_low` реестра §5.1 («0…100 с
#: проверкой порядка»), а не переписан вторым перечнем чисел.
def _rsi_domain_endpoint(endpoint: object, *, name: str) -> Decimal:
    """Граница домена факта RSI — **из** строки реестра `§5.1`, а не из второго перечня чисел."""
    if isinstance(endpoint, bool) or not isinstance(endpoint, int | Decimal):
        raise _refuse(
            GRID_LEVEL_RSI_DOMAIN_UNDECLARED,
            f"строка `{name}` реестра `§5.1` не задала "
            f"числовую границу домена RSI (получено {type(endpoint).__name__})",
        )
    return Decimal(endpoint) if isinstance(endpoint, int) else endpoint


GRID_RSI_FACT_FLOOR: Final = _rsi_domain_endpoint(
    GRID_PARAM_SPECS["pause_rsi_low"].floor, name="pause_rsi_low"
)
GRID_RSI_FACT_CEILING: Final = _rsi_domain_endpoint(
    GRID_PARAM_SPECS["pause_rsi_high"].ceiling, name="pause_rsi_high"
)


def _require_fact_amount(value: object, *, where: str) -> Decimal:
    """Точное число поданного факта: `float` отказывает до всякого сравнения."""
    return _require_amount(
        value,
        where=where,
        amount_word=GRID_LEVEL_RSI_NOT_AMOUNT,
        float_word=GRID_LEVEL_RSI_NOT_AMOUNT,
    )


def entry_paused_by_rsi(params: GridParams, *, rsi: object) -> bool:
    """Пауза новых таблиц при выходе RSI **за** коридор `pause_rsi_low`/`pause_rsi_high` (§5.1).

    Клетка §5.1 называет защиту от импульса: пауза наступает, когда RSI ниже нижней границы или
    выше верхней, а внутри коридора — нет. Порядок `low < high` проверяет `parse_grid_params`
    словом `GRID_RSI_ORDER_REVERSED`, поэтому здесь он предполагается разобранным.
    """
    checked_params = _require_params(params)
    if rsi is None:
        raise _refuse(
            GRID_LEVEL_RSI_NOT_SUPPLIED,
            "значение RSI не подано: «факта нет» отличается от «паузы нет», и подставлять "
            "середину коридора слой не вправе",
        )
    value = _require_fact_amount(rsi, where="значение RSI")
    if not (GRID_RSI_FACT_FLOOR <= value <= GRID_RSI_FACT_CEILING):
        raise _refuse(
            GRID_LEVEL_RSI_OUT_OF_DOMAIN,
            f"RSI {value} вне домена `{GRID_RSI_FACT_FLOOR}…{GRID_RSI_FACT_CEILING}` клетки "
            f"`pause_rsi_low/high` (`TZ` §5.1)",
        )
    # Род значений пары `pause_rsi_low/high` в реестре — `count` (клетка §5.1 «0…100 с проверкой
    # порядка», заводские 25/75), поэтому значения читаются счётчиком, а факт RSI остаётся числом.
    return value < checked_params.count("pause_rsi_low") or value > checked_params.count(
        "pause_rsi_high"
    )


def entry_paused_by_move(
    params: GridParams, *, price_now: object, price_5m_ago: object = None
) -> bool:
    """Пауза при движении цены **больше** порога `pause_move_pct_5m` за 5 минут (§5.1).

    Процент считается от ряда 5 минут назад: `§5.1` связывает порог с «движением цены», и база
    сравнения одна — прежний ряд, а не средняя и не текущая цена (иначе порог 3 % зависел бы от
    того, что с чем сравнивать). Сравнение строгое: ровно на пороге паузы нет.
    """
    checked_params = _require_params(params)
    if price_5m_ago is None:
        raise _refuse(
            GRID_LEVEL_MOVE_FACT_REQUIRED,
            "ряд цены за 5 минут не подан: `pause_move_pct_5m` без него не измеряется, а «ряда "
            "нет» обязан называться, а не читаться как «движения не было»",
        )
    base = _require_fact_amount(price_5m_ago, where="ряд цены за 5 минут")
    current = _require_fact_amount(price_now, where="текущий ряд цены")
    if base <= 0:
        raise _refuse(
            GRID_LEVEL_MOVE_BASE_NOT_POSITIVE,
            f"ряд цены за 5 минут {base} обязан быть больше нуля: процент от него не существует",
        )
    context = Context(prec=GRID_GEOMETRY_PRECISION)
    move_pct = context.divide(
        context.multiply(context.subtract(current, base), PERCENT_BASIS), base
    )
    return abs(move_pct) > checked_params.amount("pause_move_pct_5m")


# --- цена тейк-профита ----------------------------------------------------------------------


def take_profit_price(
    params: GridParams,
    *,
    entry_price: object,
    average_price: object | None = None,
) -> Decimal:
    """Цена цели по режиму `take_profit_mode` (§5.1: `avg_plus` | `target_price`).

    `avg_plus` — прибавить `take_profit_pct` к **средней** цене позиции: без аргумента цена цели
    не существует, и подставить вместо неё цену входа слой не вправе. `target_price` — цель от
    цены входа уровня. Чтение двух названий записано `ADR-139` п. 5 как интерпретация: `§5.1`
    не раскрывает, к какой базе прикладывается процент у каждого режима.
    """
    checked_params = _require_params(params)
    mode = checked_params.token("take_profit_mode")
    if mode not in GRID_TAKE_PROFIT_MODES:
        raise _refuse(
            GRID_LEVEL_TAKE_PROFIT_MODE_UNKNOWN,
            f"режим {mode!r} вне домена {list(GRID_TAKE_PROFIT_MODES)} (`TZ` §5.1)",
        )
    if mode == "avg_plus":
        if average_price is None:
            raise _refuse(
                GRID_LEVEL_AVERAGE_PRICE_REQUIRED,
                "`take_profit_mode = avg_plus` требует среднюю цену позиции: без неё «средняя "
                "+ процент» не вычисляется, а цена входа вместо средней — домысел",
            )
        base = _require_amount(
            average_price,
            where="средняя цена позиции",
            amount_word=GRID_LEVEL_PRICE_NOT_AMOUNT,
            float_word=GRID_LEVEL_PRICE_AS_FLOAT,
        )
    else:
        base = _require_amount(
            entry_price,
            where="цена входа уровня",
            amount_word=GRID_LEVEL_PRICE_NOT_AMOUNT,
            float_word=GRID_LEVEL_PRICE_AS_FLOAT,
        )
    if base <= 0:
        raise _refuse(
            GRID_LEVEL_TARGET_PRICE_NOT_POSITIVE, f"база цели {base} обязана быть больше нуля"
        )
    percent = checked_params.amount("take_profit_pct")
    context = Context(prec=GRID_GEOMETRY_PRECISION)
    shift = context.divide(context.multiply(base, percent), PERCENT_BASIS)
    return (
        context.subtract(base, shift)
        if checked_params.side_is_short()
        else context.add(base, shift)
    )


#: Границы модуля — только для доклада гейту и оформления; второй перечень границ не заводился.
GRID_LEVEL_BOUNDARY_WORDS: Final[tuple[str, ...]] = tuple(row[0] for row in GRID_LEVEL_BOUNDARIES)


# `GRID_CAPITAL_SAFETY_FACTOR` в `__all__` нет: единственного владельца числа называет
# `params.py` (`ADR-139` п. 4), и второго публичного пути к нему слой не заводил.
__all__ = [
    "GRID_GEOMETRY_PRECISION",
    "GRID_LEVELS_COLLAPSED",
    "GRID_LEVEL_ARG_NOT_CARD",
    "GRID_LEVEL_ARG_NOT_PARAMS",
    "GRID_LEVEL_AVERAGE_PRICE_REQUIRED",
    "GRID_LEVEL_BOUNDARIES",
    "GRID_LEVEL_BOUNDARY_WORDS",
    "GRID_LEVEL_CAPITAL_AS_FLOAT",
    "GRID_LEVEL_CAPITAL_NOT_AMOUNT",
    "GRID_LEVEL_CAPITAL_NOT_POSITIVE",
    "GRID_LEVEL_CAP_EXCEEDED",
    "GRID_LEVEL_CARD_FIELD_INVALID",
    "GRID_LEVEL_CARD_FIELD_MISSING",
    "GRID_LEVEL_COUNT_DIVERGED",
    "GRID_LEVEL_FACTOR_NOT_ALLOWED",
    "GRID_LEVEL_FACTOR_NOT_AMOUNT",
    "GRID_LEVEL_MONEY_DIVERGED",
    "GRID_LEVEL_MOVE_BASE_NOT_POSITIVE",
    "GRID_LEVEL_MOVE_FACT_REQUIRED",
    "GRID_LEVEL_ONE_LOT_UNAFFORDABLE",
    "GRID_LEVEL_ORDER_COUNT_EXCEEDED",
    "GRID_LEVEL_PRICE_AS_FLOAT",
    "GRID_LEVEL_PRICE_NOT_AMOUNT",
    "GRID_LEVEL_PRICE_NOT_POSITIVE",
    "GRID_LEVEL_REFUSALS",
    "GRID_LEVEL_RSI_DOMAIN_UNDECLARED",
    "GRID_LEVEL_RSI_NOT_AMOUNT",
    "GRID_LEVEL_RSI_NOT_SUPPLIED",
    "GRID_LEVEL_RSI_OUT_OF_DOMAIN",
    "GRID_LEVEL_SETUP_REFUSALS",
    "GRID_LEVEL_SIDE_UNKNOWN",
    "GRID_LEVEL_SLICE_SUM_DIVERGED",
    "GRID_LEVEL_STEP_BELOW_TICK",
    "GRID_LEVEL_TAKE_PROFIT_MODE_UNKNOWN",
    "GRID_LEVEL_TARGET_PRICE_NOT_POSITIVE",
    "GRID_NORMALIZATION_DIRECTIONS",
    "GRID_REASON_CAPITAL_BELOW_ONE_LOT",
    "GRID_RSI_FACT_CEILING",
    "GRID_RSI_FACT_FLOOR",
    "GRID_SIDES",
    "GRID_SLICE_NO_SPLIT",
    "GRID_STEP_BASE_INDEX",
    "GRID_TAKE_PROFIT_MODES",
    "GridLevel",
    "GridTable",
    "build_grid_table",
    "entry_paused_by_move",
    "entry_paused_by_rsi",
    "split_level_slices",
    "take_profit_price",
]
