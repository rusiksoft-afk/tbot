"""Модель исполнения бэктеста: таблица `TZ` §11.2 и пессимистичные правила `TZ` §7.8
(`ADR-059`, задача `T-503`, приёмки `test_limit_fill_pessimistic`, `test_gap_worse_price`,
`test_forced_exit`).

Движок был обязан портом `ExecutionPort` с первого среза (`ADR-057` п. 5): без модели прогон
отказывает, а не «исполняет по-своему». Этот модуль — та самая модель, которую срез `T-502` `R1`
намеренно не заводил. Правила живут **только** здесь; движок держит контроль над ответом порта, и
держат это AST-пробы контракта `tests/contract/test_backtest_fill_model_contract.py`: `engine.py`
и `phases.py` не импортируют модель, и ни одного имени или значения правила модели в их определениях
нет.

Что закреплено этим модулем (числа и написания читает контракт; все они стоят в тексте ТЗ):

1. **Условие касания лимита — одно на сторону** (`fill_model.limit_touch`): покупка — `low≤price`,
   продажа — `high≥price` (ячейка `§11.2`; `§7.8` называет то же правило для paper-исполнителя —
   «для покупки — `low ≤ price`, для продажи — `high ≥ price`», и это не две модели: ТЗ требует от
   paper и бэктеста одной и той же пессимистичной оценки). Равенство (`low == price`) — касание:
   уровень достигнут.
2. **Очередь в объёме бара — пессимистичная** (`fill_model.queue_position = pessimistic`): заявка
   исполняется полностью, только если объём бара накрывает её объём, иначе — частично (`§11.2`:
   «исполняется только если объём бара ≥ объёма заявки; иначе — частичное»), а очередь заявок
   пессимистична: очередь — это порядок заявок в запросе движка, и объём бара расходуется по этому порядку.
   Общий бюджет бара — объём свечи (`§7.8`: «не исполняется объём больше доступного по объёму
   свечи»).
3. **Доля на одну заявку** (`fill_model.participation_cap = 0.05`): максимум 5 % объёма бара на
   одну заявку, то есть `floor(volume × cap)` лотов. Число стоит и в таблице `§11.2` (`0.05`), и в
   `§7.8` (`volume × participation_cap`, «по умолчанию 5 %») — контракт сверяет оба места с одним
   числом в коде, второй копии числа в репозитории нет.
4. **Проскальзывание рыночных заявок** (`fill_model.market_slippage_bps = 10`): только у `market`
   (у `limit` цену назначает стратегия, проскальзывать некуда). Рамка заявки —
   `max_slippage_bps` (`§2.3`: «предельное отклонение цены исполнения»): модель не исполняет
   рыночную заявку, если совокупное отклонение против нас (проскальзывание + спред) больше границы,
   названной самой заявкой. Консервативное чтение (спред считается внутри рамки, а не сверх неё)
   названо `ADR-059` п. 4; это не второй риск-гейт (`R24 SLIPPAGE_GUARD` — половина `T-403`), а
   ценовая рамка самой заявки: в `§5.1` `market` существует только вместе с `max_slippage_bps`.
5. **Правило гэпа** (`fill_model.gap_rule = worse_price`): «гэп: исполнение по цене гэпа, а не по
   цене заявки». Если бар **открылся** сквозь уровень лимита (покупка — `open ≤ price`, продажа —
   `open ≥ price`), платится цена открытия, а не цена заявки; если уровень пройден внутри бара —
   платится цена заявки. Рыночная заявка всегда идёт по открытию (`§7.8`: «по цене следующей
   свечи»), поэтому закрытие бара, на котором стратегия принимала решение, ценой исполнения не
   становится. Двусмысленность формулировки названа `ADR-059` п. 4: выбрано буквенное прочтение
   («цена гэпа» = цена открытия), альтернатива («худшая из цен бара») не подставлена молча, а
   вынесена позицией заказчику. Лучшей из двух цен модель не берёт (`§7.8`: «нет исполнения по
   лучшей цене из двух тиков»).
6. **Комиссии считаются, а не забываются** (`commission.model` = `flat_bps` + `min_fee`,
   `commission.per_lot_fee`). Тарифные значения задаёт оператор (`§11.2`: «API брокера комиссий не
   отдаёт»), поэтому у `commission_flat_bps` и `commission_min_fee` значения по умолчанию **нет**:
   прогон с незаданной комиссией отказывает, а не исполняет с нулевой комиссией (`TZ` §11 преамбула:
   игнор комиссий делает результат вредным). Комиссия = `max(price × lots × flat_bps / 10⁴,
   min_fee)` плюс `per_lot_fee` за каждый лот; аддитивное чтение `min_fee` («плюс ещё одна
   минимальная ставка») названо альтернативой и не подставлено (`ADR-059` п. 5). Комиссию считает
   модель, а списывает из кэша движок (`Ledger.apply_commission`) — в движке ставки нет.
7. **Источник спреда** (`spread.from`): ТЗ называет два значения и не выбирает один.
   `constant_bps` требует число оператора (нулевой спред обязан быть назван явно); `orderbook`
   отказывает, потому что носителя стакана в прогоне нет (`orderbook_snapshots` и его загрузка —
   `T-206`, манифест датасета — `T-501`, а `ExecutionRequest` несёт бар и очередь заявок). Тот же
   отказ накрывает заявку `bestprice`: её цена — цена стакана, и подмена её ценой открытия
   выглядела бы честным исполнением. Спред применяется только к рыночным заявкам: у лимитной цену
   назначает стратегия.
8. **Корпоративные действия** (`corporate_actions = adjusted_prices`, опция `raw_prices`): при
   значении по умолчанию модель считает цены датасета уже скорректированными и не пересчитывают их
   — носителя, по которому пересчёт можно проверить в прогоне, нет (граница названа: каталог
   инструментов — `T-205`, история — `T-206`). `raw_prices` отказывает: пересчёт «сырых» цен
   требует событий сплитов и дивидендов, а не ряда свечей.
9. **Дивиденды и налог**: `dividends_reinvest = false` означает «денежных потоков модель не
   добавляет» (брать их неоткуда — событий нет), `true` отказывает. `tax = off`, брокер — налоговый
   агент: отдельная оценка налога вне объёма ТЗ, других значений у `tax` нет.
10. **Принудительный выход при делистинге** (`forced_exit`): `§11.2` относит действие к движку
    («движок обязан закрыть позицию по последней доступной цене с пометкой `forced_exit`»), а дату
    прекращения торгов знает датасет (`T-501`). Поэтому момент границы приходит в запрос
    (`ExecutionRequest.last_trading_bar_ts`), а не в конфигурацию модели, и модель отвечает за
    вердикт `ForcedExit`: объём — по позиции после своих исполнений этого бара, цена — **последняя
    доступная цена** (закрытие последнего бара ряда; движок сверяет её сам и обязан, что модель не
    выбирала цену), комиссия — по тому же тарифу. Чтение `close` в модели — единственное и только
    для этой цены (AST-проба): условий касания и цен обычных исполнений по `close` модель не
    строит (`§11.2` недоступности `close` для решения, `ADR-057` п. 2). Объём выхода границей
    участия не ограничивается: закрытие при делистинге — пометка закрытия позиции, а не торговля, и
    ТЗ требует пометки, а не ликвидности (`ADR-059` п. 6).

Чего здесь сознательно нет (границы, а не недоделка):

- **стакана, очередей по уровням и событий корпоративных действий** — `T-206`, `T-205`, `T-501`
  (ключи реестра `DEFERRED_CARRIERS`): модель отказывает, а не подменяет отсутствующий носитель
  нулём;
- **поведения `time_in_force` и переноса заявок**: ТЗ не описывает их в таблице модели исполнения,
  снятие по `expires_at` делает движок (`ADR-057` п. 8) — названная граница `ADR-059` п. 8;
- **метрик и карточки прогона** (`§11.2` «Метрики», `REQ-backtest-02`, `§11.4`) — `T-504` и `T-506`:
  модель отдаёт исполнения, выходы и комиссии, а отношений «доля издержек в P&L» не считает;
- **нормализации цены к `min_price_increment`** (`T-205`, `ADR-056` п. 3) и **риск-гейта** (`§6`,
  `T-403`): модель решает, *по какой цене* и *каким объёмом* исполнится то, что стратегия уже
  выпустила, а не *можно ли* торговать;
- **своей книги позиции**: объём выхода считается по позиции, которую прислал движок, и движок
  сверяет её же; второй комплект чисел сделал бы итог прогона зависимым от того, где модель
  посчитала позицию (`ADR-059` п. 2);
- **нескольких инструментов в одном прогоне** (`ADR-057` п. 6) и **политики разрывов истории**
  (`market-data`, `T-206`);
- **своего источника времени**: ни часов, ни манифеста у модели нет — границы ряда и даты приходят
  запросом от вызывающего слоя, иначе воспроизводимость `§13.3` п. 8 недостижима.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from packages.backtest.engine import ExecutionRequest, ForcedExit, OrderFill
from packages.backtest.phases import BacktestInputError, BacktestSetupError
from packages.indicators import Candle
from packages.strategy_engine import Intent, PendingOrder

# --- закрытые перечни того, что `TZ` §11.2 и `§7.8` задают словами и числами ----------------

#: Условие исполнения лимитной заявки по стороне: покупка — `low≤price`, продажа — `high≥price`.
#: Написания берутся из ячейки `fill_model.limit_touch` таблицы `§11.2`, `§7.8` повторяет то же
#: правило для paper-исполнителя.
LIMIT_TOUCH_CONDITIONS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "buy": "low≤price",
        "sell": "high≥price",
    }
)

#: Единственное значение очереди, названное ТЗ. Второго значения у `§11.2` нет: расширять перечень
#: вправе только правка ТЗ, а не модель.
QUEUE_POSITION_PESSIMISTIC: Final = "pessimistic"

#: Закрытый перечень значений `fill_model.queue_position`.
QUEUE_POSITIONS: Final[tuple[str, ...]] = (QUEUE_POSITION_PESSIMISTIC,)

#: Максимум доли объёма бара на одну заявку (`fill_model.participation_cap`, default `0.05`).
#: То же число `§7.8` называет словами «по умолчанию 5 %» — второй копии числа в коде нет.
PARTICIPATION_CAP: Final = Decimal("0.05")

#: Проскальзывание рыночных заявок в б.п. (`fill_model.market_slippage_bps`, default `10`).
MARKET_SLIPPAGE_BPS: Final = 10

#: Единственное значение правила гэпа, названное ТЗ (`fill_model.gap_rule`).
GAP_RULE_WORSE_PRICE: Final = "worse_price"

#: Закрытый перечень значений `fill_model.gap_rule`.
GAP_RULES: Final[tuple[str, ...]] = (GAP_RULE_WORSE_PRICE,)

#: Состав тарифа комиссии (`commission.model`): плоская ставка в б.п. плюс минимальная комиссия.
#: Значения задаёт оператор: API брокера комиссий не отдаёт (`§11.2`).
COMMISSION_MODEL_COMPONENTS: Final[tuple[str, ...]] = ("flat_bps", "min_fee")

#: Ставка за лот (`commission.per_lot_fee`, default `0`; веха M4 — фьючерсы).
COMMISSION_PER_LOT_FEE: Final = Decimal("0")

#: Источник спреда: стакан (если доступен) или постоянная величина в б.п. (`spread.from`).
SPREAD_SOURCE_ORDERBOOK: Final = "orderbook"
SPREAD_SOURCE_CONSTANT_BPS: Final = "constant_bps"

#: Закрытый перечень значений `spread.from`: ТЗ называет оба и не выбирает один.
SPREAD_SOURCES: Final[tuple[str, ...]] = (SPREAD_SOURCE_ORDERBOOK, SPREAD_SOURCE_CONSTANT_BPS)

#: Как считаются цены при корпоративных действиях (`corporate_actions`).
CORPORATE_ACTIONS_ADJUSTED_PRICES: Final = "adjusted_prices"
CORPORATE_ACTIONS_RAW_PRICES: Final = "raw_prices"

#: Закрытый перечень значений `corporate_actions`: значение по умолчанию и одна опция ТЗ.
CORPORATE_ACTIONS_MODES: Final[tuple[str, ...]] = (
    CORPORATE_ACTIONS_ADJUSTED_PRICES,
    CORPORATE_ACTIONS_RAW_PRICES,
)

#: Реинвест дивидендов/купона (`dividends_reinvest`, default `false`).
DIVIDENDS_REINVEST_DEFAULT: Final = False

#: Налог (`tax`): единственное значение ТЗ — «выключен», брокер выступает налоговым агентом.
TAX_OFF: Final = "off"

#: Закрытый перечень значений `tax`: других значений `§11.2` не называет.
TAX_MODES: Final[tuple[str, ...]] = (TAX_OFF,)

#: Пометка налоговой оценки, названная `§11.2` в ячейке `tax`.
TAX_AGENT_NOTE: Final = "брокер — налоговый агент"

#: Разрядность базисных пунктов: одно определение на все вычисления модели с б.п. Число **не**
#: читается из ТЗ — это определение единицы «б.п.» (1 б.п. = 10⁻⁴), а не параметр модели.
BASIS_POINTS: Final = Decimal("10000")

#: Чем модель исполняет каждый тип заявки закрытого перечня `§2.3`. Контракт сверяет ключи вместе с
#: `UNSUPPORTED_ORDER_TYPES` с `packages.strategy_engine.ORDER_TYPES` в обе стороны: тип заявки без
#: правила и правило без типа — красные.
ORDER_TYPE_PRICE_RULES: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "limit": "fill_model.limit_touch",
        "market": "fill_model.market_slippage_bps",
    }
)

#: Типы заявок, которые модель исполнить не может: их цена — цена стакана. Отказ, а не тихая
#: подмена ценой открытия: `bestprice` без стакана выглядела бы честным исполнением.
UNSUPPORTED_ORDER_TYPES: Final[tuple[str, ...]] = ("bestprice",)

#: Что ТЗ назвало значением, а носителя в репозитории ещё нет. Причина отказа обязана называть
#: задачу, которая придёт с носителем, — иначе отказ читается как «просто не делаем».
DEFERRED_CARRIERS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        SPREAD_SOURCE_ORDERBOOK: (
            "носителя стакана в прогоне нет: `orderbook_snapshots` и его загрузка — `T-206`, "
            "манифест датасета — `T-501`, а `ExecutionRequest` несёт бар и очередь заявок; тот "
            "же отказ накрывает заявку `bestprice` (`TZ` §11.2, `TZ` §7.8)"
        ),
        CORPORATE_ACTIONS_RAW_PRICES: (
            "событий сплитов, дивидендов и блокировок в репозитории нет: каталог инструментов — "
            "`T-205`, история — `T-206`; пересчёт «сырых» цен требует событий, а не ряда свечей "
            "(`TZ` §11.2)"
        ),
        "dividends_reinvest": (
            "денежный поток дивидендов/купона неоткуда взять: событий сплитов и дивидендов в "
            "репозитории нет (`T-205` каталог инструментов, `T-206` история событий), поэтому "
            "значение `true` отказывает, а `false` означает «модель денежных потоков не "
            "добавляет» (`TZ` §11.2)"
        ),
        "tax": (
            f"отдельная оценка налога вне объёма ТЗ: `tax = {TAX_OFF}`, {TAX_AGENT_NOTE} "
            "(`TZ` §11.2)"
        ),
    }
)

#: Поля конфигурации без значения по умолчанию. ТЗ отдаёт эти значения оператору, поэтому ноль
#: вместо значения был бы «учтённой комиссией с нулевым размером» (`TZ` §11 преамбула). Основание
#: на каждое поле — тот же приём, что `ENGINE_ASSIGNED_INTENT_FIELDS` (`ADR-057` п. 4).
OPERATOR_ONLY_FIELDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "commission_flat_bps": (
            "значения комиссии задаёт оператор: API брокера комиссий не отдаёт (`TZ` §11.2, "
            "`commission.model`); значения по умолчанию в ТЗ нет"
        ),
        "commission_min_fee": (
            "минимальная комиссия — значение оператора (`TZ` §11.2, `commission.model`); значения "
            "по умолчанию в ТЗ нет"
        ),
        "spread_source": (
            "`TZ` §11.2 называет два источника `spread.from` и не выбирает один: выбор делает "
            "оператор"
        ),
        "spread_constant_bps": "числа в ТЗ нет: `constant_bps` — значение оператора (`TZ` §11.2)",
    }
)


# --- конфигурация модели -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FillModelConfig:
    """Набор правил модели: выбор правила — по столбцу Default `TZ` §11.2, значения — от оператора.

    Порядок полей: сначала те, у которых значения по умолчанию нет (форма языка не позволяет
    объявлять поля без значения по умолчанию после полей с ним); закрытый перечень перенесённых в
    голову полей с основанием на каждое — `OPERATOR_ONLY_FIELDS`. Значения по умолчанию у остальных
    полей **не выбраны моделью**: это столбец Default таблицы `§11.2`, и контракт сверяет каждое с
    текстом ячейки.

    Даты прекращения торгов здесь нет намеренно: это факт ряда, а не правило модели, поэтому она
    приходит `ExecutionRequest` от вызывающего слоя (`ADR-059` п. 2, `T-501`).

    Отказ конфигурации (`BacktestSetupError`) отличается от отказа данных (`BacktestInputError`)
    намеренно, как и у движка (`ADR-057`): «значение вне перечня» и «носителя нет в этом прогоне» —
    это прогон, который не состоялся по настройке, а не «рынок такой».
    """

    commission_flat_bps: int
    commission_min_fee: Decimal
    spread_source: str
    spread_constant_bps: int | None

    queue_position: str = QUEUE_POSITION_PESSIMISTIC
    participation_cap: Decimal = PARTICIPATION_CAP
    market_slippage_bps: int = MARKET_SLIPPAGE_BPS
    gap_rule: str = GAP_RULE_WORSE_PRICE
    commission_per_lot_fee: Decimal = COMMISSION_PER_LOT_FEE
    corporate_actions: str = CORPORATE_ACTIONS_ADJUSTED_PRICES
    dividends_reinvest: bool = DIVIDENDS_REINVEST_DEFAULT
    tax: str = TAX_OFF

    def __post_init__(self) -> None:
        self._require_domain("queue_position", self.queue_position, QUEUE_POSITIONS)
        self._require_domain("gap_rule", self.gap_rule, GAP_RULES)
        self._require_domain("spread_source", self.spread_source, SPREAD_SOURCES)
        self._require_domain("corporate_actions", self.corporate_actions, CORPORATE_ACTIONS_MODES)
        self._require_domain("tax", self.tax, TAX_MODES)

        self._require_bps("commission_flat_bps", self.commission_flat_bps)
        self._require_bps("market_slippage_bps", self.market_slippage_bps)
        self._require_money("commission_min_fee", self.commission_min_fee)
        self._require_money("commission_per_lot_fee", self.commission_per_lot_fee)

        if (
            not isinstance(self.participation_cap, Decimal)
            or not self.participation_cap.is_finite()
            or self.participation_cap <= 0
            or self.participation_cap > 1
        ):
            raise BacktestSetupError(
                "модель исполнения: `participation_cap` обязано быть конечным Decimal в диапазоне "
                "0…1 (`TZ` §11.2: максимум доли объёма бара на одну заявку; `§7.8`: "
                f"`volume × participation_cap`), получено {self.participation_cap!r}"
            )

        if self.spread_source == SPREAD_SOURCE_ORDERBOOK:
            raise BacktestSetupError(
                f"модель исполнения: источник спреда {SPREAD_SOURCE_ORDERBOOK!r} в этом прогоне "
                f"неисполним: {DEFERRED_CARRIERS[SPREAD_SOURCE_ORDERBOOK]}"
            )
        if (
            isinstance(self.spread_constant_bps, bool)
            or not isinstance(self.spread_constant_bps, int)
            or self.spread_constant_bps < 0
        ):
            raise BacktestSetupError(
                "модель исполнения: при источнике спреда "
                f"{SPREAD_SOURCE_CONSTANT_BPS!r} нужно целое `spread_constant_bps` ≥ 0 (числа в "
                f"ТЗ нет — значение оператора), получено {self.spread_constant_bps!r}"
            )

        if self.corporate_actions == CORPORATE_ACTIONS_RAW_PRICES:
            raise BacktestSetupError(
                f"модель исполнения: `corporate_actions = {CORPORATE_ACTIONS_RAW_PRICES!r}` "
                f"исполнить нечем: {DEFERRED_CARRIERS[CORPORATE_ACTIONS_RAW_PRICES]}"
            )
        if self.dividends_reinvest:
            raise BacktestSetupError(
                f"модель исполнения: `dividends_reinvest = true` исполнить нечем: "
                f"{DEFERRED_CARRIERS['dividends_reinvest']}"
            )
        if self.tax != TAX_OFF:
            raise BacktestSetupError(
                f"модель исполнения: `tax` вне замкнутого перечня {list(TAX_MODES)}: "
                f"{DEFERRED_CARRIERS['tax']}"
            )

    @staticmethod
    def _require_domain(name: str, value: object, allowed: tuple[str, ...]) -> None:
        if not isinstance(value, str) or value not in allowed:
            raise BacktestSetupError(
                f"модель исполнения: `{name}` вне замкнутого перечня {list(allowed)}, получено "
                f"{value!r}"
            )

    @staticmethod
    def _require_bps(name: str, value: object) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise BacktestSetupError(
                f"модель исполнения: `{name}` обязано быть целым числом б.п. ≥ 0, получено "
                f"{value!r} (TZ §15: float для денег запрещён)"
            )

    @staticmethod
    def _require_money(name: str, value: object) -> None:
        if (
            isinstance(value, bool)
            or not isinstance(value, Decimal)
            or not value.is_finite()
            or value < 0
        ):
            raise BacktestSetupError(
                f"модель исполнения: `{name}` обязано быть неотрицательным конечным Decimal "
                f"(TZ §15: float для денег запрещён; значения задаёт оператор), получено {value!r}"
            )

    @property
    def spread_bps(self) -> int:
        """Спред в б.п., который модель вправе применить: конфигурация обязала его задать.

        Отдельного значения по умолчанию у спреда нет (`§11.2` называет только источник), поэтому
        величина читается из конфигурации, а нулевой спред обязан быть назван оператором явно
        (`spread_constant_bps = 0`), а не получен молча.
        """
        value = self.spread_constant_bps
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise BacktestSetupError(
                "модель исполнения: `spread_constant_bps` при источнике "
                f"{SPREAD_SOURCE_CONSTANT_BPS!r} обязано быть целым ≥ 0, получено {value!r}"
            )
        return value


# --- модель -------------------------------------------------------------------------------


@dataclass(slots=True)
class FillModel:
    """Пессимистичная модель исполнения: реализация порта `ExecutionPort` (`TZ` §11.2, `§7.8`).

    Экземпляр принадлежит **одному** прогону: модель запоминает момент последнего исполненного бара
    и отказывает на баре, идущем не позже него, — иначе отметка закрытия позиции перешла бы во
    второй прогон, и «тот же ряд даёт тот же результат» (`§13.3` п. 8) стало бы неверным
    утверждением.

    Порт модель не расширяет правами на очередь движка: она возвращает вердикты — исполнения и
    закрытие позиции (`ADR-059` п. 2), а снятие по `expires_at`, отзыв и
    частичное снятие остатка по-прежнему делает движок
    (`ADR-057` п. 8).
    """

    config: FillModelConfig
    calls: list[tuple[datetime, tuple[int, ...]]] = field(default_factory=list, init=False)
    _last_bar_ts: datetime | None = field(default=None, init=False)
    _exit_done_at: datetime | None = field(default=None, init=False)

    def execute(self, request: ExecutionRequest) -> tuple[OrderFill | ForcedExit, ...]:
        """Исполнить часть очереди на текущем баре и, если нужно, вердикт о закрытии позиции.

        Порядок внутри бара один: сначала очередь заявок в том порядке, в котором её передал движок
        (он и есть носитель пессимистичной очереди), затем вердикт `ForcedExit`. Общий бюджет бара —
        объём свечи (`§7.8`), на каждую заявку — ещё и граница доли
        (`fill_model.participation_cap`).

        Вердикт о закрытии позиция считает по **своей** позиции из запроса плюс дельта исполнений
        этого бара: второго комплекта чисел модель не ведёт, а движок сверяет объём выхода по своей
        книге (`ADR-059` п. 2, 6).
        """
        bar = request.bar
        self._require_bar_order(bar)
        self.calls.append((bar.ts, tuple(order.sequence for order in request.orders)))

        outcomes: list[OrderFill | ForcedExit] = []
        bar_budget = bar.volume
        per_order_ceiling = int(bar.volume * self.config.participation_cap)
        position_delta = 0
        for order in request.orders:
            fill = self._fill_for(order, bar, min(bar_budget, per_order_ceiling))
            if fill is None:
                continue
            outcomes.append(fill)
            bar_budget -= fill.lots
            position_delta += fill.lots if order.intent.side == "buy" else -fill.lots

        forced = self._forced_exit_for(
            bar,
            position_after_fills=request.position_lots + position_delta,
            boundary=request.last_trading_bar_ts,
        )
        if forced is not None:
            outcomes.append(forced)

        self._last_bar_ts = bar.ts
        return tuple(outcomes)

    # --- исполнения очереди -------------------------------------------------------------

    def _fill_for(self, order: PendingOrder, bar: Candle, ceiling: int) -> OrderFill | None:
        """Одно исполнение по одной заявке или `None`: касания нет, цены нет, объёма нет.

        `None` — это «заявка остаётся в очереди», а не «заявка снята»: снимать очередь вправе
        движок (`ADR-057` п. 8), поэтому отказ модели обязан быть неотклонённым, а не
        уничтожающим намерение стратегии.
        """
        intent = order.intent
        if intent.order_type in UNSUPPORTED_ORDER_TYPES:
            raise BacktestSetupError(
                f"модель исполнения не исполняет заявку {intent.order_type!r} "
                f"(заявка {order.sequence}): {DEFERRED_CARRIERS[SPREAD_SOURCE_ORDERBOOK]}"
            )
        if intent.order_type not in ORDER_TYPE_PRICE_RULES:
            raise BacktestInputError(
                f"модель исполнения: тип заявки {intent.order_type!r} вне замкнутого перечня "
                f"{sorted(ORDER_TYPE_PRICE_RULES)} (`TZ` §2.3)"
            )

        if intent.order_type == "limit":
            price = self._limit_fill_price(bar, intent=intent)
        else:
            price = self._market_fill_price(bar, intent=intent)
        if price is None:
            return None

        lots = min(intent.quantity_lots, ceiling)
        if lots < 1:
            return None
        return OrderFill(
            sequence=order.sequence,
            price=price,
            lots=lots,
            commission=self._commission(price=price, lots=lots),
        )

    def _limit_fill_price(self, bar: Candle, *, intent: Intent) -> Decimal | None:
        """Цена лимитной заявки: касание по условию стороны, цена — по правилу гэпа.

        Условие (`fill_model.limit_touch`) читает `low`/`high`, но не `close`: `close` текущего бара
        недоступен для решения (`ADR-057` п. 2). Цена: если бар **открылся** сквозь уровень
        (покупка — `open ≤ price`, продажа — `open ≥ price`), платится цена открытия, а не цена
        заявки (`fill_model.gap_rule = worse_price`: «гэп: исполнение по цене гэпа, а не по цене
        заявки»); если уровень пройден внутри бара — платится цена заявки. Лучшей из двух цен модель
        не берёт: `§7.8` запрещает исполнение «по лучшей цене из двух тиков», а цена открытия — факт
        бара, а не выбор (`ADR-059` п. 4).
        """
        limit_price = intent.limit_price
        if limit_price is None:
            raise BacktestInputError(
                "модель исполнения: лимитная заявка без цены не существует — страж `Intent` не "
                "допускает такого (`TZ` §2.3: `limit_price` обязана быть у заявки `limit`)"
            )
        if intent.side == "buy":
            if bar.low > limit_price:
                return None
            return bar.open if bar.open <= limit_price else limit_price
        if intent.side == "sell":
            if bar.high < limit_price:
                return None
            return bar.open if bar.open >= limit_price else limit_price
        raise BacktestInputError(
            f"модель исполнения: сторона {intent.side!r} вне перечня "
            f"{sorted(LIMIT_TOUCH_CONDITIONS)} (`TZ` §2.3)"
        )

    def _market_fill_price(self, bar: Candle, *, intent: Intent) -> Decimal | None:
        """Цена рыночной заявки: открытие бара против нас на величину проскальзывания и спреда.

        `§7.8`: «Market-заявка исполняется по цене следующей свечи + проскальзывание + спред из
        стакана (если стакан доступен в этот момент)». Стакана в прогоне нет, поэтому спред —
        постоянная величина оператора (`spread.from = constant_bps`), а `orderbook` отвергается ещё
        на конфигурации. Рамка заявки (`max_slippage_bps`, `§2.3`) обязана накрывать **совокупное**
        отклонение против нас: иначе заявка была бы исполнена по цене хуже той, которую назвала сама
        (`ADR-059` п. 4).
        """
        adverse_bps = self.config.market_slippage_bps + self.config.spread_bps
        if adverse_bps > intent.max_slippage_bps:
            return None
        adjustment = bar.open * Decimal(adverse_bps) / BASIS_POINTS
        if intent.side == "buy":
            return bar.open + adjustment
        if intent.side == "sell":
            return bar.open - adjustment
        raise BacktestInputError(
            f"модель исполнения: сторона {intent.side!r} вне перечня "
            f"{sorted(LIMIT_TOUCH_CONDITIONS)} (`TZ` §2.3)"
        )

    def _commission(self, *, price: Decimal, lots: int) -> Decimal:
        """Комиссия по тарифу оператора: `flat_bps` с суммы сделки, но не меньше `min_fee`.

        Ячейка `commission.model` перечисляет два слагаемых, а `min_fee` называет именно нижнюю
        границу тарифа: комиссия = `max(price × lots × flat_bps / 10⁴, min_fee)`. Аддитивное чтение
        («плюс ещё одна минимальная ставка») названо `ADR-059` п. 5 альтернативой и не подставлено
        молча. `per_lot_fee` добавляется за каждый лот (веха M4 — фьючерсы, default `0`). Арифметика
        — один делитель на базисные пункты, `float` в деньгах запрещён (`TZ` §15).
        """
        base = price * Decimal(lots) * Decimal(self.config.commission_flat_bps) / BASIS_POINTS
        minimum = self.config.commission_min_fee
        fee = base if base >= minimum else minimum
        return fee + self.config.commission_per_lot_fee * Decimal(lots)

    # --- принудительное закрытие позиции -------------------------------------------------

    def _forced_exit_for(
        self, bar: Candle, *, position_after_fills: int, boundary: datetime | None
    ) -> ForcedExit | None:
        """Вердикт о закрытии позиции в момент прекращения торгов, если он наступил.

        `§11.2`: инструмент, вышедший из обращения, обязан оставаться в датасете до даты прекращения
        торгов (защита от «выжившего»), и движок обязан закрыть позицию по последней доступной цене с
        пометкой `forced_exit`. Дату знает датасет (`T-501`), поэтому она приходит запросом; модель
        отвечает за объём (позиция после своих исполнений этого бара) и за комиссию на закрытие.

        Границей участия объём не ограничивается: закрытие при делистинге — пометка закрытия позиции,
        а не торговля (`ADR-059` п. 6). Цену модель не выбирает: она обязана равняться последней
        доступной цене ряда, и движок сверяет её сам.
        """
        if boundary is None or bar.ts != boundary:
            return None
        if position_after_fills == 0:
            return None
        if self._exit_done_at is not None:
            raise BacktestInputError(
                f"модель исполнения уже закрывала позицию на баре "
                f"{self._exit_done_at.isoformat()}: повторный выход на баре "
                f"{bar.ts.isoformat()} напечатал бы вторую сделку без позиции"
            )
        price = self._last_available_price(bar)
        lots = abs(position_after_fills)
        self._exit_done_at = bar.ts
        return ForcedExit(
            price=price,
            lots=lots,
            commission=self._commission(price=price, lots=lots),
        )

    @staticmethod
    def _last_available_price(bar: Candle) -> Decimal:
        """Последняя доступная цена — закрытие последней доступной свечи ряда.

        Единственное чтение `close` во всей модели (`ADR-059` п. 6): на фазе исполнения бар уже
        закрыт, а `§11.2` требует закрыть позицию именно по последней доступной цене. Движок сверяет
        это значение с последним баром ряда, поэтому «последняя доступная» — не выбор модели.
        Условий касания и цен обычных исполнений по `close` модель не строит — держит AST-проба.
        """
        return bar.close

    # --- служебное -----------------------------------------------------------------------

    def _require_bar_order(self, bar: Candle) -> None:
        """Бары обязаны идти строго по возрастанию: экземпляр модели принадлежит одному прогону.

        Иначе отметка закрытия позиции перешла бы в следующий прогон, и молчаливый перенос
        состояния разрушил бы воспроизводимость `§13.3` п. 8 — не громко, а в числах прибыли.
        """
        if self._last_bar_ts is not None and bar.ts <= self._last_bar_ts:
            raise BacktestInputError(
                f"модель исполнения получила бар {bar.ts.isoformat()} не позже предыдущего "
                f"{self._last_bar_ts.isoformat()}: экземпляр `FillModel` принадлежит одному "
                f"прогону (`ADR-059`)"
            )


__all__ = [
    "BASIS_POINTS",
    "COMMISSION_MODEL_COMPONENTS",
    "COMMISSION_PER_LOT_FEE",
    "CORPORATE_ACTIONS_ADJUSTED_PRICES",
    "CORPORATE_ACTIONS_MODES",
    "CORPORATE_ACTIONS_RAW_PRICES",
    "DEFERRED_CARRIERS",
    "DIVIDENDS_REINVEST_DEFAULT",
    "LIMIT_TOUCH_CONDITIONS",
    "MARKET_SLIPPAGE_BPS",
    "OPERATOR_ONLY_FIELDS",
    "ORDER_TYPE_PRICE_RULES",
    "PARTICIPATION_CAP",
    "QUEUE_POSITIONS",
    "QUEUE_POSITION_PESSIMISTIC",
    "SPREAD_SOURCES",
    "SPREAD_SOURCE_CONSTANT_BPS",
    "SPREAD_SOURCE_ORDERBOOK",
    "TAX_AGENT_NOTE",
    "TAX_MODES",
    "TAX_OFF",
    "FillModel",
    "FillModelConfig",
]
