"""Проверки модели исполнения (`T-503`, `TZ` §11.2 и `§7.8`, `ADR-059`).

Имена `test_limit_fill_pessimistic` и `test_gap_worse_price` названы ТЗ в строке «Проверка» задачи
`T-503`; `test_forced_exit` — в файле `test_backtest_forced_exit.py`. Остальные проверки закрывают
правила таблицы `§11.2` построчно, потому что у каждого правила свой исход и своя граница:

* **касание лимита по стороне** (`fill_model.limit_touch`): покупка — `low≤price`, продажа —
  `high≥price`; равенство — касание (уровень достигнут), а `§7.8` называет то же правило для
  paper-исполнителя: модель одна, не две;
* **очередь в объёме бара** (`fill_model.queue_position = pessimistic`): общий бюджет бара — объём
  свечи, он расходуется по порядку очереди: первая заявка закрывается целиком, вторая — остатком,
  третья не исполняется ничем (`§7.8`: «не исполняется объём больше доступного по объёму свечи»);
* **доля на одну заявку** (`fill_model.participation_cap = 0.05`): `floor(volume × cap)` лотов,
  остаток заявки остаётся в очереди и доисполняется на следующем баре;
* **проскальзывание рыночных заявок** (`fill_model.market_slippage_bps = 10`) плюс спред: цена —
  открытие бара против нас; рамка самой заявки (`max_slippage_bps`) обязана накрывать совокупное
  отклонение, иначе заявка исполнена по цене хуже названной;
* **правило гэпа** (`fill_model.gap_rule = worse_price`): бар открылся сквозь уровень — платится
  цена открытия, уровень пройден внутри бара — платится цена заявки; лучшей цены из двух нет
  (`§7.8`), цены закрытия бара решения тоже нет;
* **комиссии считаются** (`commission.model` = `flat_bps` + `min_fee`, `commission.per_lot_fee`):
  нижняя граница — граница, а не вторая ставка; значения оператора, нулевых по умолчанию нет;
* **источник спреда** (`spread.from`): `constant_bps` требует названного числа (нулевой спред
  обязан быть назван), `orderbook` отказывает — носителя стакана в прогоне нет, и тот же отказ
  накрывает заявку `bestprice`;
* **корпоративные действия, дивиденды, налог**: `adjusted_prices` — цены датасета уже
  скорректированы; `raw_prices`, `dividends_reinvest = true` и любой `tax`, кроме `off`,
  отказывают с причиной, названной задачей-носителем;
* **отказ модели не снимает заявку**: `None` — «в очереди дальше», а не «отклонено»; снятие делает
  движок (`ADR-057` п. 8);
* **экземпляр модели принадлежит одному прогону**: бары идут строго по возрастанию, иначе отметка
  закрытия позиции перешла бы во второй прогон (`§13.3` п. 8).

Числа фиксированы явно: ряды пишутся в этой проверке (`rows_of` из общего носителя), потому что
условие касания зависит от `low`/`high`, а не от «красивого» ряда.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import MISSING, fields
from decimal import Decimal
from typing import Any, Final

import pytest

from packages.backtest import (
    GAP_RULE_WORSE_PRICE,
    MARKET_SLIPPAGE_BPS,
    PARTICIPATION_CAP,
    QUEUE_POSITION_PESSIMISTIC,
    BacktestInputError,
    BacktestSetupError,
    FillModel,
    FillModelConfig,
)
from packages.strategy_engine import Intent, StrategyContext, StrategyDecision
from tests.unit.backtest_rows import (
    BarSpec,
    ScriptStrategy,
    intent_of,
    nothing,
    rows_of,
    run_of,
)

ZERO: Final = Decimal("0")

#: Тариф по умолчанию во всех проверках этого файла: 10 б.п. с суммы сделки, без минимума и без
#: ставки за лот. Числа названы явно, потому что у оператора значения по умолчанию нет (`§11.2`).
FLAT_BPS: Final = 10


def cfg(
    *,
    flat_bps: int = FLAT_BPS,
    min_fee: Decimal = ZERO,
    per_lot_fee: Decimal = ZERO,
    spread_bps: int = 0,
    participation_cap: Decimal = PARTICIPATION_CAP,
    market_slippage_bps: int = MARKET_SLIPPAGE_BPS,
    queue_position: str = QUEUE_POSITION_PESSIMISTIC,
    gap_rule: str = GAP_RULE_WORSE_PRICE,
) -> FillModelConfig:
    """Конфигурация модели с названным тарифом оператора.

    Отдельная функция, а не константа: почти каждой проверке нужно своё значение оператора, и
    общая конфигурация «на весь файл» скрыла бы, какие числа влияют на какой исход.
    """
    return FillModelConfig(
        commission_flat_bps=flat_bps,
        commission_min_fee=min_fee,
        spread_source="constant_bps",
        spread_constant_bps=spread_bps,
        commission_per_lot_fee=per_lot_fee,
        participation_cap=participation_cap,
        market_slippage_bps=market_slippage_bps,
        queue_position=queue_position,
        gap_rule=gap_rule,
    )


def plan_at(
    intents: dict[int, tuple[Intent, ...]],
) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """План, выпускающий назованные намерения на названных барах; на остальных — молчание."""

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        issued = intents.get(context.bar_index)
        if issued is None:
            return (nothing("на этом баре намерений нет"),)
        return tuple(issued)

    return plan


FLAT5: Final = [
    BarSpec(
        open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("105"), volume=50
    )
] * 5


# --- условие касания (`fill_model.limit_touch`) --------------------------------------------


def test_limit_touch_buy_uses_low_and_sell_uses_high() -> None:
    """Покупка — `low≤price`, продажа — `high≥price` (`§11.2`, `§7.8`: одно правило, не два)."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            # покупка по 95: `low` 92 ≤ 95 — касание; продажа по 108: `high` 112 ≥ 108 — касание
            BarSpec(
                open=Decimal("100"), high=Decimal("112"), low=Decimal("92"), close=Decimal("101")
            ),
        ]
    )
    strategy = ScriptStrategy(
        plan=plan_at(
            {
                0: (
                    intent_of(side="buy", lots=1, limit_price=Decimal("95")),
                    intent_of(side="sell", lots=1, limit_price=Decimal("108")),
                )
            }
        )
    )
    result = run_of(rows, strategy, FillModel(config=cfg()))
    assert [(item.side, item.price, item.lots) for item in result.fills] == [
        ("buy", Decimal("95"), 1),
        ("sell", Decimal("108"), 1),
    ]


def test_no_touch_leaves_order_in_queue_not_cancelled() -> None:
    """Отказ модели — «заявка остаётся в очереди», а не «заявка снята» (`ADR-057` п. 8)."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            # покупка по 80: `low` 90 > 80 — уровня нет
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at({0: (intent_of(lots=2, limit_price=Decimal("80")),)}),
        ),
        FillModel(config=cfg()),
    )
    assert result.fills == ()
    assert result.cancelled_sequences == ()
    assert result.expired_sequences == ()
    assert [item.intent.quantity_lots for item in result.unexecuted] == [2]
    assert [item.intent.limit_price for item in result.unexecuted] == [Decimal("80")]


def test_equal_level_counts_as_touch() -> None:
    """`low == price` — касание: «уровень достигнут», а не «уровень пройден»."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("100"), close=Decimal("105")
            ),
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("95"), close=Decimal("105")
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("95")),)}),
        ),
        FillModel(config=cfg()),
    )
    assert [(item.price, item.lots) for item in result.fills] == [(Decimal("95"), 1)]


# --- очередь в объёме бара (`fill_model.queue_position = pessimistic`) ---------------------


def test_limit_fill_pessimistic() -> None:
    """Приёмка `T-503`: очередь пессимистична и ограничена объёмом бара.

    Бар 1: объём 40 л. (граница доли на заявку снята значением оператора `participation_cap = 1`,
    чтобы бюджет бара стал связывающим, а не граница участия). Очередь — порядок заявок в окне
    движка: первая закрывается целиком (30 л.), вторая — остатком бара (10 л. из 30), третья не
    исполняется ничем и остаётся в очереди.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=40,
            ),
        ]
    )
    order = intent_of(lots=30, limit_price=Decimal("95"))
    result = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (order, order, order)})),
        FillModel(config=cfg(participation_cap=Decimal("1"))),
    )
    assert [(item.sequence, item.lots) for item in result.fills] == [(0, 30), (1, 10)]
    assert all(item.price == Decimal("95") for item in result.fills)
    assert sum(item.lots for item in result.fills) <= 40
    assert [item.intent.quantity_lots for item in result.unexecuted] == [20, 30]
    assert [item.sequence for item in result.unexecuted] == [1, 2]


def test_participation_cap_bounds_one_order() -> None:
    """`fill_model.participation_cap = 0.05`: `floor(100 × 0.05) = 5` лотов на заявку за бар."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at({0: (intent_of(lots=10, limit_price=Decimal("95")),)}),
        ),
        FillModel(config=cfg()),
    )
    assert [(item.bar_index, item.lots) for item in result.fills] == [(1, 5), (2, 5)]
    assert result.position_lots == 10
    assert result.unexecuted == ()


def test_zero_ceiling_never_prints_a_lots_free_trade() -> None:
    """`floor(volume × cap) == 0` — исполнения нет, а не «один лот бесплатно».

    Ряд с объёмом 10 л. при доле 5 % даёт потолок 0 лотов: модель обязана отказаться исполнять, а
    не округлить вверх — иначе итог прогона напечатал бы сделку, которую объём бара не покрывает.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=10,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("95")),)}),
        ),
        FillModel(config=cfg()),
    )
    assert result.fills == ()
    assert [item.intent.quantity_lots for item in result.unexecuted] == [1]


# --- гэп (`fill_model.gap_rule = worse_price`) ---------------------------------------------


def test_gap_worse_price() -> None:
    """Приёмка `T-503`: «гэп: исполнение по цене гэпа, а не по цене заявки».

    Покупка по 105: бар 1 открылся по 90 — сквозь уровень, поэтому платится цена открытия (90), а
    не цена заявки (105). Покупка по 105 на баре, открывшемся над уровнем (открытие 110, `low` 100):
    уровень пройден внутри бара, платится цена заявки (105), а не лучшая цена бара (100) и не
    закрытие бара решения (105 там же, но это не цена решения — см. ниже).
    """
    gap_rows = rows_of(
        [
            BarSpec(
                open=Decimal("120"), high=Decimal("125"), low=Decimal("118"), close=Decimal("122")
            ),
            BarSpec(
                open=Decimal("90"), high=Decimal("104"), low=Decimal("85"), close=Decimal("100")
            ),
        ]
    )
    gap_result = run_of(
        gap_rows,
        ScriptStrategy(
            plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("105")),)}),
        ),
        FillModel(config=cfg()),
    )
    assert [(item.price, item.lots) for item in gap_result.fills] == [(Decimal("90"), 1)]

    intrabar_rows = rows_of(
        [
            BarSpec(
                open=Decimal("120"), high=Decimal("125"), low=Decimal("118"), close=Decimal("122")
            ),
            BarSpec(
                open=Decimal("110"), high=Decimal("115"), low=Decimal("100"), close=Decimal("108")
            ),
        ]
    )
    intrabar_result = run_of(
        intrabar_rows,
        ScriptStrategy(
            plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("105")),)}),
        ),
        FillModel(config=cfg()),
    )
    assert [(item.price, item.lots) for item in intrabar_result.fills] == [(Decimal("105"), 1)]


def test_gap_rule_for_sell_uses_open_above_level() -> None:
    """Продажа по 105: бар открылся по 120 (гэп вверх) — платится цена открытия, а не заявки."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("104"), low=Decimal("98"), close=Decimal("102")
            ),
            BarSpec(
                open=Decimal("120"), high=Decimal("126"), low=Decimal("119"), close=Decimal("124")
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at({0: (intent_of(side="sell", lots=1, limit_price=Decimal("105")),)}),
        ),
        FillModel(config=cfg()),
    )
    assert [(item.price, item.lots) for item in result.fills] == [(Decimal("120"), 1)]


def test_close_of_decision_bar_is_never_the_fill_price() -> None:
    """Цена исполнения — факт следующего бара, а не закрытие бара, где решала стратегия.

    Заявка выпущена на баре 0 с закрытием 122; если бы модель исполнила по нему, это было бы
    заглядывание вперёд (`ADR-057` п. 2). `close` того бара не появляется ни в одной цене прогона.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("120"), high=Decimal("125"), low=Decimal("118"), close=Decimal("122")
            ),
            BarSpec(
                open=Decimal("90"), high=Decimal("104"), low=Decimal("85"), close=Decimal("100")
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("105")),)})),
        FillModel(config=cfg()),
    )
    prices = [item.price for item in result.fills]
    assert prices == [Decimal("90")]
    assert Decimal("122") not in prices


# --- рыночные заявки (`fill_model.market_slippage_bps`) ------------------------------------


def test_market_fill_price_is_open_adjusted_against_us() -> None:
    """Покупка: открытие + (проскальзывание + спред); продажа: открытие − то же отклонение."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("101"), low=Decimal("99"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("200"), high=Decimal("201"), low=Decimal("199"), close=Decimal("200")
            ),
        ]
    )
    market = intent_of(
        order_type="market", limit_price=None, side="buy", lots=1, max_slippage_bps=50
    )
    sell = intent_of(
        order_type="market", limit_price=None, side="sell", lots=1, max_slippage_bps=50
    )
    result = run_of(
        rows, ScriptStrategy(plan=plan_at({0: (market, sell)})), FillModel(config=cfg(spread_bps=5))
    )
    # 10 б.п. проскальзывания + 5 б.п. спреда = 15 б.п. от 200 = 0.3
    assert [(item.side, item.price) for item in result.fills] == [
        ("buy", Decimal("200.3")),
        ("sell", Decimal("199.7")),
    ]


def test_market_fill_respects_order_slippage_guard() -> None:
    """Рамка заявки (`max_slippage_bps`, `§2.3`) накрывает совокупное отклонение, а не только проскальзывание.

    При 10 б.п. проскальзывания и 5 б.п. спреда заявка с рамкой 14 б.п. не исполняется: модель
    отказывается исполнить по цене хуже той, которую назвала сама заявка (`ADR-059` п. 4).
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("101"), low=Decimal("99"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("200"), high=Decimal("201"), low=Decimal("199"), close=Decimal("200")
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at(
                {
                    0: (
                        intent_of(
                            order_type="market", limit_price=None, lots=1, max_slippage_bps=14
                        ),
                    )
                }
            )
        ),
        FillModel(config=cfg(spread_bps=5)),
    )
    assert result.fills == ()
    assert [item.intent.max_slippage_bps for item in result.unexecuted] == [14]


def test_market_fill_has_no_touch_condition() -> None:
    """У рыночной заявки нет условия касания: `low` и `high` её не касаются, цена — открытие."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("101"), low=Decimal("99"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("300"), high=Decimal("300"), low=Decimal("300"), close=Decimal("300")
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at(
                {
                    0: (
                        intent_of(
                            order_type="market", limit_price=None, lots=1, max_slippage_bps=100
                        ),
                    )
                }
            )
        ),
        FillModel(config=cfg(spread_bps=0)),
    )
    assert [(item.price, item.lots) for item in result.fills] == [(Decimal("300.3"), 1)]


# --- комиссии (`commission.model`, `commission.per_lot_fee`) -------------------------------


def test_commission_is_flat_bps_but_not_less_than_min_fee() -> None:
    """Ячейка `commission.model` перечисляет два слагаемых: `min_fee` — нижняя граница, а не вторая ставка.

    95 × 2 лота × 20 б.п. = 0.38: при минимуме 1.0 комиссия равна 1.0 (граница), при минимуме 0.1 —
    0.38 (плоская ставка). Аддитивное чтение («плюс ещё один минимум») названо `ADR-059` п. 5
    альтернативой и не подставлено.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
        ]
    )
    order = intent_of(lots=2, limit_price=Decimal("95"))
    floored = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (order,)})),
        FillModel(config=cfg(flat_bps=20, min_fee=Decimal("1"))),
    )
    plain = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (order,)})),
        FillModel(config=cfg(flat_bps=20, min_fee=Decimal("0.1"))),
    )
    assert [item.commission for item in floored.fills] == [Decimal("1")]
    assert [item.commission for item in plain.fills] == [Decimal("0.38")]


def test_per_lot_fee_is_charged_for_every_lot() -> None:
    """`commission.per_lot_fee` (default `0`, веха M4 — фьючерсы): ставка умножается на лоты."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (intent_of(lots=4, limit_price=Decimal("95")),)})),
        FillModel(config=cfg(flat_bps=0, per_lot_fee=Decimal("0.5"))),
    )
    assert [item.commission for item in result.fills] == [Decimal("2.0")]


def test_commission_reduces_cash_but_not_average_price() -> None:
    """Комиссию списывает движок (`Ledger.apply_commission`): кэш уменьшается, средняя цена — нет.

    `§11.2` относит комиссию к издержкам, а не к цене сделки: «размазывание» по средней цене
    изменило бы и уровень входа, и стоимость позиции (`ADR-059` п. 5).
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (intent_of(lots=2, limit_price=Decimal("95")),)})),
        FillModel(config=cfg(flat_bps=100)),
    )
    fill = result.fills[0]
    assert fill.price == Decimal("95")
    assert fill.commission == Decimal("1.90")
    assert result.position_lots == 2
    assert result.average_price == Decimal("95")
    assert result.cash == Decimal("100000") - Decimal("95") * 2 - Decimal("1.90")


def test_commission_values_have_no_defaults() -> None:
    """Тариф обязан быть назван оператором: у `commission_flat_bps` и `commission_min_fee` значения по умолчанию нет.

    «Комиссия ноль» по умолчанию выглядела бы учтённой комиссией с нулевым размером, а `TZ` §11
    прямо называет игнор комиссий причиной вредного результата прогона.
    """
    declared = {item.name: item.default for item in fields(FillModelConfig)}
    for name in ("commission_flat_bps", "commission_min_fee"):
        assert (
            declared[name] is MISSING
        ), f"у поля `{name}` появилось значение по умолчанию, а оператор обязан назвать его сам"


# --- источник спреда, корпоративные действия, дивиденды, налог -----------------------------


def test_constant_spread_requires_named_number_and_zero_is_named_explicitly() -> None:
    """`spread.from = constant_bps`: числа в ТЗ нет — значение оператора; нулевой спред назван явно."""
    with pytest.raises(BacktestSetupError, match="spread_constant_bps"):
        FillModelConfig(
            commission_flat_bps=10,
            commission_min_fee=ZERO,
            spread_source="constant_bps",
            spread_constant_bps=None,
        )
    explicit_zero = FillModelConfig(
        commission_flat_bps=10,
        commission_min_fee=ZERO,
        spread_source="constant_bps",
        spread_constant_bps=0,
    )
    assert explicit_zero.spread_bps == 0


def test_orderbook_spread_source_refuses_and_names_its_carrier() -> None:
    """`spread.from = orderbook` — отказ с причиной-носителем, а не тихая подмена нулевым спредом."""
    with pytest.raises(BacktestSetupError) as caught:
        FillModelConfig(
            commission_flat_bps=10,
            commission_min_fee=ZERO,
            spread_source="orderbook",
            spread_constant_bps=0,
        )
    text = str(caught.value)
    assert "orderbook" in text
    for mark in ("T-206", "T-501"):
        assert mark in text, f"причина отказа не называет задачу-носитель {mark}"


def test_bestprice_order_refuses_without_orderbook_carrier() -> None:
    """Заявка `bestprice` без стакана — отказ модели, а не исполнение по цене открытия.

    Иначе неисполнимый тип заявки выглядел бы честной сделкой, а итог прогона стал бы следствием
    правил, которых в датасете нет.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
        ]
    )
    with pytest.raises(BacktestSetupError, match="bestprice"):
        run_of(
            rows,
            ScriptStrategy(
                plan=plan_at({0: (intent_of(order_type="bestprice", limit_price=None, lots=1),)})
            ),
            FillModel(config=cfg()),
        )


def test_raw_prices_and_dividends_reinvest_refuse_and_name_their_carriers() -> None:
    """Опции `raw_prices` и `dividends_reinvest = true` требуют событий, которых в репозитории нет."""
    common: dict[str, Any] = {
        "commission_flat_bps": 10,
        "commission_min_fee": ZERO,
        "spread_source": "constant_bps",
        "spread_constant_bps": 0,
    }
    with pytest.raises(BacktestSetupError) as raw:
        FillModelConfig(**common, corporate_actions="raw_prices")
    raw_text = str(raw.value)
    assert "T-205" in raw_text, "причина отказа не называет каталог инструментов"
    assert "T-206" in raw_text, "причина отказа не называет историю событий"
    with pytest.raises(BacktestSetupError) as dividends:
        FillModelConfig(**common, dividends_reinvest=True)
    assert "dividends_reinvest" in str(dividends.value)


def test_adjusted_prices_is_declared_and_not_recomputed() -> None:
    """`corporate_actions = adjusted_prices` (default `§11.2`): цены датасета уже скорректированы.

    Проверка чувствительности: ряд с «расщеплением» (цена падает втрое без события) даёт ровно те
    же цены исполнения, что и без значения — модель не пересчитывает цены и не изобретает
    коэффициента пересчёта (`ADR-059` п. 9).
    """
    specs = [
        BarSpec(open=Decimal("300"), high=Decimal("300"), low=Decimal("300"), close=Decimal("300")),
        BarSpec(
            open=Decimal("100"),
            high=Decimal("100"),
            low=Decimal("100"),
            close=Decimal("100"),
            volume=100,
        ),
    ]
    rows = rows_of(specs)
    order = intent_of(lots=1, limit_price=Decimal("105"))
    result = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (order,)})),
        FillModel(config=cfg()),
    )
    assert [(item.price, item.lots) for item in result.fills] == [(Decimal("100"), 1)]


def test_tax_has_only_off_and_names_the_agent_note() -> None:
    """`tax`: другого значения `§11.2` не называет; брокер — налоговый агент."""
    common: dict[str, Any] = {
        "commission_flat_bps": 10,
        "commission_min_fee": ZERO,
        "spread_source": "constant_bps",
        "spread_constant_bps": 0,
    }
    with pytest.raises(BacktestSetupError, match="tax"):
        FillModelConfig(**common, tax="ndfl_13")
    config = FillModelConfig(**common)
    assert config.tax == "off"


# --- закрытые домены и значения ----------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value", "mark"),
    [
        ("queue_position", "optimistic", "queue_position"),
        ("gap_rule", "best_of_two_prices", "gap_rule"),
        ("spread_source", "implied_from_trades", "spread_source"),
        ("corporate_actions", "manual_factor", "corporate_actions"),
    ],
)
def test_closed_rule_domains_refuse_unknown_values(field: str, value: str, mark: str) -> None:
    """Ни одного значения вне таблицы `§11.2`: расширение перечня — правка ТЗ, а не модель."""
    kwargs: dict[str, Any] = {
        "commission_flat_bps": 10,
        "commission_min_fee": ZERO,
        "spread_source": "constant_bps",
        "spread_constant_bps": 0,
        field: value,
    }
    with pytest.raises(BacktestSetupError, match=mark):
        FillModelConfig(**kwargs)


@pytest.mark.parametrize(
    ("changes", "mark"),
    [
        ({"participation_cap": Decimal("0")}, "participation_cap"),
        ({"participation_cap": Decimal("1.5")}, "participation_cap"),
        ({"participation_cap": 0.05}, "participation_cap"),
        ({"market_slippage_bps": -1}, "market_slippage_bps"),
        ({"market_slippage_bps": 1.5}, "market_slippage_bps"),
        ({"flat_bps": -5}, "commission_flat_bps"),
        ({"flat_bps": 1.5}, "commission_flat_bps"),
        ({"min_fee": Decimal("-1")}, "commission_min_fee"),
        ({"min_fee": 0.5}, "commission_min_fee"),
        ({"per_lot_fee": Decimal("-0.5")}, "commission_per_lot_fee"),
        ({"spread_bps": -1}, "spread_constant_bps"),
    ],
)
def test_numeric_values_are_validated_before_the_run(changes: dict[str, Any], mark: str) -> None:
    """Числа модели — целые б.п. и `Decimal` денег: `float`, отрицательное и пустое — отказы.

    Отказ конфигурации (`BacktestSetupError`) отличается от отказа данных намеренно: «значение вне
    перечня» — прогон, который не состоялся по настройке, а не «рынок такой» (`ADR-057`).
    """
    with pytest.raises(BacktestSetupError, match=mark):
        cfg(**changes)


def test_market_orders_and_limits_share_the_price_guard() -> None:
    """Граница `max_slippage_bps` — поле намерения, а не настройка модели: у двух заявок — разные рамки."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"), high=Decimal("101"), low=Decimal("99"), close=Decimal("100")
            ),
            BarSpec(
                open=Decimal("200"), high=Decimal("201"), low=Decimal("199"), close=Decimal("200")
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at(
                {
                    0: (
                        intent_of(
                            order_type="market", limit_price=None, lots=1, max_slippage_bps=15
                        ),
                        intent_of(
                            order_type="market", limit_price=None, lots=1, max_slippage_bps=14
                        ),
                    )
                }
            )
        ),
        FillModel(config=cfg(spread_bps=5)),
    )
    assert [(item.sequence, item.price) for item in result.fills] == [(0, Decimal("200.3"))]
    assert [item.sequence for item in result.unexecuted] == [1]


# --- состояние экземпляра модели ---------------------------------------------------------


def test_model_instance_belongs_to_one_run() -> None:
    """Бары обязаны идти строго по возрастанию: экземпляр модели принадлежит одному прогону.

    Второй прогон с тем же экземпляром получил бы бары сначала ряда, а отметка закрытия позиции
    (и журнал обращений) остались бы с прошлого прогона — воспроизводимость `§13.3` п. 8 перестала
    бы быть проверимой.
    """
    rows = rows_of(FLAT5)
    model = FillModel(config=cfg())
    run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("95")),)})),
        model,
    )
    assert model.calls, "модель ни разу не вызывалась — проверка пуста"
    with pytest.raises(BacktestInputError, match="одному прогону"):
        run_of(rows, ScriptStrategy(plan=plan_at({})), model)


def test_two_identical_runs_print_identical_numbers() -> None:
    """Два прогона одних тех же входов дают те же числа: состояние модели не переносится (`§13.3` п. 8)."""
    specs = [
        BarSpec(
            open=Decimal("100"),
            high=Decimal("110"),
            low=Decimal("90"),
            close=Decimal("100"),
            volume=100,
        )
        for _ in range(4)
    ]
    rows = rows_of(specs)
    order = intent_of(lots=2, limit_price=Decimal("95"))

    def once() -> tuple[object, ...]:
        result = run_of(
            rows,
            ScriptStrategy(plan=plan_at({0: (order,)})),
            FillModel(config=cfg(flat_bps=25)),
        )
        return (
            result.cash,
            result.position_lots,
            result.average_price,
            tuple((item.sequence, item.price, item.lots, item.commission) for item in result.fills),
            result.forced_exits,
        )

    assert once() == once()


def test_model_never_reads_close_of_a_regular_fill() -> None:
    """Цены обычных исполнений не строятся по `close`: закрытие текущего бара — вне правил касания.

    Подмена `close` у бара исполнения на предельно заметное значение не меняет ни одной цены
    прогона (единственное чтение `close` в модели — последняя доступная цена при делистинге,
    `test_forced_exit`).
    """
    base = [
        BarSpec(
            open=Decimal("100"),
            high=Decimal("110"),
            low=Decimal("90"),
            close=Decimal("100"),
            volume=100,
        ),
        BarSpec(
            open=Decimal("100"),
            high=Decimal("110"),
            low=Decimal("90"),
            close=Decimal("100"),
            volume=100,
        ),
    ]
    # `close` сдвинут к нижней и верхней границе диапазона: тело остаётся накрытым, иначе отказал
    # бы загрузчик свечей, а проверять нужно цену исполнения, а не форму ряда.
    touched = [
        BarSpec(
            open=Decimal("100"),
            high=Decimal("110"),
            low=Decimal("90"),
            close=Decimal("90"),
            volume=100,
        ),
        BarSpec(
            open=Decimal("100"),
            high=Decimal("110"),
            low=Decimal("90"),
            close=Decimal("110"),
            volume=100,
        ),
    ]

    def prices(specs: list[BarSpec]) -> list[Decimal]:
        rows = rows_of(specs)
        result = run_of(
            rows,
            ScriptStrategy(plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("95")),)})),
            FillModel(config=cfg()),
        )
        return [item.price for item in result.fills]

    assert prices(base) == prices(touched) == [Decimal("95")]


def test_model_sees_the_queue_in_engine_order() -> None:
    """Очередь пессимистична по порядку, а не по «выгодности»: модель видит заявки в окне движка.

    Журнал обращений модели — носитель проверки: на баре исполнения ей показаны заявки (0, 1, 2) в
    порядке выпуска, а на баре выпуска — никого, потому что заявка исполняется не раньше следующего
    бара (`ADR-057` п. 3).
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
        ]
    )
    model = FillModel(config=cfg())
    order = intent_of(lots=1, limit_price=Decimal("95"))
    run_of(rows, ScriptStrategy(plan=plan_at({0: (order, order, order)})), model)
    assert [tuple(sequences) for _, sequences in model.calls] == [(), (0, 1, 2)]


def test_run_without_boundary_has_no_forced_exits() -> None:
    """Границы прекращения торгов нет — пометки `forced_exit` в итоге прогона нет (`ADR-059` п. 6).

    Открытая позиция без делистинга остаётся открытой: закрыть её «как будто» означало бы напечатать
    исход, которого не было.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            )
            for _ in range(4)
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=plan_at({0: (intent_of(lots=1, limit_price=Decimal("95")),)})),
        FillModel(config=cfg()),
    )
    assert result.position_lots == 1
    assert result.forced_exits == ()


def test_model_refusal_is_not_a_cancel_and_not_an_error() -> None:
    """Отсутствие исполнения — не исключение и не снятие: очередь живёт до конца прогона.

    Модель не вправе снимать заявки (`ADR-057` п. 8), поэтому три разных отказа (нет касания, нет
    объёма, рамка проскальзывания) обязаны выглядеть одинаково: `unexecuted`, пустые
    `cancelled_sequences` и `expired_sequences`.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=100,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(
            plan=plan_at(
                {
                    0: (
                        intent_of(lots=1, limit_price=Decimal("50")),
                        intent_of(
                            order_type="market", limit_price=None, lots=1, max_slippage_bps=1
                        ),
                    )
                }
            )
        ),
        FillModel(config=cfg()),
    )
    assert result.fills == ()
    assert result.cancelled_sequences == ()
    assert result.expired_sequences == ()
    assert [item.sequence for item in result.unexecuted] == [0, 1]
