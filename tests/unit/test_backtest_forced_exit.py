"""Проверки принудительного закрытия позиции при делистинге (`T-503`, `TZ` §11.2, `ADR-059` п. 6).

Имя `test_forced_exit` названо ТЗ в строке «Проверка» задачи `T-503`.

`§11.2`: «инструменты, вышедшие из обращения (делистинг/блокировка) обязаны оставаться в датасете
до даты прекращения торгов (защита от «выжившего»): движок обязан закрыть позицию по последней
доступной цене с пометкой `forced_exit`». Отсюда две половины, и проверяются обе:

* **дата прекращения торгов — факт датасета**, а не правило модели: она приходит параметром
  `last_trading_bar_ts` и обязана быть осознанным моментом последней свечи ряда (ряд короче — данные
  обрезаны до прекращения торгов, ряд длиннее — свечи там, где торгов уже не было);
* **закрытие исполняет движок, а модель отвечает вердиктом**: книгу позиции ведёт `Ledger` один,
  поэтому объём и сторону выхода считает движок по своей книге после исполнений этого же бара; цена
  вердикта обязана равняться последней доступной цене ряда — закрытию последней свечи, — и движок
  сверяет её сам;
* **пометка есть в итоге прогона** (`AppliedForcedExit.marker = forced_exit`), и у неё нет номера
  заявки: у выхода нет намерения стратегии, а `sequence = -1` сделал бы его похожим на несуществующее
  решение;
* **контроль движка над вердиктом**: выход без границы, выход вне границы, выход при нулевой позиции,
  объём не по книге, цена не последней доступной, форма комиссии и лоты, два выхода за бар и —
  зеркально — отсутствие выхода на границе при открытой позиции обязаны отказывать. Открытая позиция
  на делистинге — это ровно «выживший» в данных, поэтому молча её оставить нельзя.

Числа фиксированы явно. Ряды строит общий носитель `tests/unit/backtest_rows.py` (`rows_of`,
`run_of`), модель — боевая `FillModel`; заглушки (`ScriptedModel`, `ExitOverwriter`) появляются
только там, где проверяется отказ движка на подставном вердикте.
"""

from __future__ import annotations

from collections.abc import Callable
from decimal import Decimal
from typing import Final

import pytest

from packages.backtest import (
    FORCED_EXIT_MARKER,
    AppliedForcedExit,
    BacktestInputError,
    BacktestSetupError,
    ExecutionRequest,
    FillModel,
    FillModelConfig,
    ForcedExit,
    OrderFill,
)
from packages.strategy_engine import StrategyContext, StrategyDecision
from tests.unit.backtest_rows import (
    BarSpec,
    OpenTouchModel,
    ScriptedModel,
    ScriptStrategy,
    intent_of,
    nothing,
    rows_of,
    run_of,
)

ZERO: Final = Decimal("0")
FLAT_BPS: Final = 10

#: Четыре бара по 100 лотов: лимитная покупка по 95 проходима (`low` 90), потолок доли —
#: `int(100 × 0.05) = 5` лотов на заявку, закрытие 105 — будущая последняя доступная цена.
PLAIN: Final = [
    BarSpec(
        open=Decimal("100"),
        high=Decimal("110"),
        low=Decimal("90"),
        close=Decimal("105"),
        volume=100,
    )
    for _ in range(4)
]


def config(*, flat_bps: int = FLAT_BPS, min_fee: Decimal = ZERO) -> FillModelConfig:
    """Тариф оператора: 10 б.п. с суммы сделки, без минимума. Значений по умолчанию у модели нет."""
    return FillModelConfig(
        commission_flat_bps=flat_bps,
        commission_min_fee=min_fee,
        spread_source="constant_bps",
        spread_constant_bps=0,
    )


def buy_on_first_bar(lots: int = 1) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """План: одна лимитная покупка на баре 0, дальше — названное молчание."""
    order = intent_of(lots=lots, limit_price=Decimal("95"))

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (order,)
        return (nothing("на этом баре намерений нет"),)

    return plan


def no_intents() -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        del context
        return (nothing("намерений нет"),)

    return plan


def exit_at(bar_ts: object, *verdicts: ForcedExit) -> ScriptedModel:
    """Модель-заглушка: выдаёт названные вердикты только на названном баре.

    Это не вариант `FillModel`, а подставный ответ порта: проверки того, что движок обязан отвергнуть
    закрытие, которого просить не могли (`ADR-059` п. 6).
    """

    def script(request: ExecutionRequest) -> tuple[ForcedExit, ...]:
        return verdicts if request.bar.ts == bar_ts else ()

    return ScriptedModel(script=script)


class ExitOverwriter:
    """Боевая модель с подменённым вердиктом о закрытии: контроль движка над формой выхода.

    Исполнения очередь получает от настоящей `FillModel` — иначе проверка отказа на «плохом» выходе
    не показала бы позицию, против которой движок сверяет объём. Сам вердикт подменяется, поэтому
    красной становится ровно та половина контроля, которая названа в проверке.
    """

    def __init__(self, override: Callable[[ExecutionRequest], ForcedExit | None]) -> None:
        self.inner = FillModel(config=config())
        self.override = override
        self.attempted = False

    def execute(self, request: ExecutionRequest) -> tuple[OrderFill | ForcedExit, ...]:
        verdicts: list[OrderFill | ForcedExit] = [
            item for item in self.inner.execute(request) if not isinstance(item, ForcedExit)
        ]
        replacement = self.override(request)
        if replacement is not None:
            self.attempted = True
            verdicts.append(replacement)
        return tuple(verdicts)


# --- приёмка `T-503` ----------------------------------------------------------------------


def test_forced_exit() -> None:
    """Приёмка `T-503`: позиция закрывается по последней доступной цене с пометкой `forced_exit`.

    Лимитная покупка 1 л. по 95 исполняется на баре 1 по цене заявки (открытие 100 выше уровня).
    Граница торгов — последняя свеча ряда (бар 3, закрытие 105). Числа: покупка 95 + комиссия 0.095,
    закрытие 105 + комиссия 0.105 → кэш 100009.8, позиция 0, средняя цена `None`.
    """
    rows = rows_of(PLAIN)
    result = run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar()),
        FillModel(config=config()),
        last_trading_bar_ts=rows[-1].ts,
    )
    assert [(item.bar_index, item.price, item.lots, item.commission) for item in result.fills] == [
        (1, Decimal("95"), 1, Decimal("0.095"))
    ]
    assert len(result.forced_exits) == 1
    exit_row = result.forced_exits[0]
    assert exit_row.marker == FORCED_EXIT_MARKER == "forced_exit"
    assert (exit_row.bar_index, exit_row.bar_ts, exit_row.price, exit_row.lots) == (
        3,
        rows[-1].ts,
        Decimal("105"),
        1,
    )
    assert exit_row.commission == Decimal("0.105")
    assert result.position_lots == 0
    assert result.average_price is None
    assert result.cash == Decimal("100009.8")


def test_forced_exit_closes_a_short_position() -> None:
    """Короткая позиция закрывается покупкой: сторону выхода решает знак позиции движка."""
    rows = rows_of(PLAIN)
    short = intent_of(side="sell", lots=1, limit_price=Decimal("105"))
    result = run_of(
        rows,
        ScriptStrategy(plan=lambda context: ((short,) if context.bar_index == 0 else (nothing(),))),
        FillModel(config=config()),
        last_trading_bar_ts=rows[-1].ts,
    )
    assert [(item.side, item.price) for item in result.fills] == [("sell", Decimal("105"))]
    assert [(item.lots, item.price, item.commission) for item in result.forced_exits] == [
        (1, Decimal("105"), Decimal("0.105"))
    ]
    assert result.position_lots == 0
    # продажа по 105 и выкуп по 105: разница нулевая, остаются только две комиссии
    assert result.cash == Decimal("100000") - Decimal("0.105") - Decimal("0.105")


def test_forced_exit_uses_position_after_this_bar_fills() -> None:
    """Выход закрывает позицию **после** исполнений этого же бара, а не до них.

    Заявка на 5 лотов: бар 1 и бар 2 дают по 2 лота (потолок доли `int(40 × 0.05) = 2`), на границе
    торгов (бар 2) позиция становится 4 л. — ими и закрывается. Остаток заявки (1 л.) остаётся в
    `unexecuted`: после прекращения торгов он не исполнится ни при каких правилах модели, и молча
    снимать его движок не вправе.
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
                volume=40,
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("120"),
                low=Decimal("90"),
                close=Decimal("120"),
                volume=40,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar(lots=5)),
        FillModel(config=config()),
        last_trading_bar_ts=rows[-1].ts,
    )
    assert [(item.bar_index, item.lots) for item in result.fills] == [(1, 2), (2, 2)]
    assert [(item.lots, item.price, item.commission) for item in result.forced_exits] == [
        (4, Decimal("120"), Decimal("0.48"))
    ]
    assert result.position_lots == 0
    assert [item.intent.quantity_lots for item in result.unexecuted] == [1]
    assert result.cash == Decimal("100099.14")


def test_forced_exit_price_follows_the_last_bar_of_the_rows() -> None:
    """«Последняя доступная цена» — данные, а не число модели: у другого ряда другая цена выхода."""
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("105"),
                volume=100,
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("105"),
                volume=100,
            ),
            BarSpec(
                open=Decimal("70"),
                high=Decimal("80"),
                low=Decimal("60"),
                close=Decimal("77"),
                volume=100,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar()),
        FillModel(config=config()),
        last_trading_bar_ts=rows[-1].ts,
    )
    assert [(item.price, item.lots) for item in result.forced_exits] == [(Decimal("77"), 1)]


def test_no_forced_exit_without_boundary() -> None:
    """Границы торгов нет — закрытия нет: открытая позиция остаётся открытой (`ADR-059` п. 6)."""
    rows = rows_of(PLAIN)
    result = run_of(rows, ScriptStrategy(plan=buy_on_first_bar()), FillModel(config=config()))
    assert result.position_lots == 1
    assert result.forced_exits == ()


def test_flat_position_needs_no_exit_on_the_boundary() -> None:
    """На границе торгов позиции нет — выхода требовать не за чем, и прогон зелёный."""
    rows = rows_of(PLAIN)
    result = run_of(
        rows,
        ScriptStrategy(plan=no_intents()),
        FillModel(config=config()),
        last_trading_bar_ts=rows[-1].ts,
    )
    assert result.position_lots == 0
    assert result.forced_exits == ()
    assert result.fills == ()


def test_exit_row_has_no_order_sequence() -> None:
    """У строки выхода нет номера заявки: у закрытия нет намерения стратегии (`ADR-059` п. 6).

    Подстановка `sequence = -1` сделала бы выход похожим на несуществующее решение стратегии, и
    разбор `§11.4` показал бы причину выхода, которой не было.
    """
    names = set(AppliedForcedExit.__dataclass_fields__)
    assert "sequence" not in names
    assert {"bar_index", "bar_ts", "marker", "price", "lots", "commission"} <= names


def test_exit_adds_no_intent_to_the_run() -> None:
    """Выход не появляется среди намерений прогона: стратегия его не выпускала."""
    rows = rows_of(PLAIN)
    result = run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar()),
        FillModel(config=config()),
        last_trading_bar_ts=rows[-1].ts,
    )
    assert len(result.orders) == 1
    assert len(result.forced_exits) == 1
    assert result.orders[0].intent.reason == "проверка порядка фаз"


# --- граница прекращения торгов ----------------------------------------------------------


def test_naive_boundary_refuses() -> None:
    """Наивная дата делистинга — отказ конфигурации (`TZ` §2.7: наивное время в системе не живёт)."""
    rows = rows_of(PLAIN)
    with pytest.raises(BacktestSetupError, match="осознанным"):
        run_of(
            rows,
            ScriptStrategy(plan=no_intents()),
            FillModel(config=config()),
            last_trading_bar_ts=rows[-1].ts.replace(tzinfo=None),
        )


def test_boundary_must_be_the_last_bar_of_the_rows() -> None:
    """Граница внутри ряда — отказ данных: данные либо обрезаны до делистинга, либо ряд обещает
    торговлю там, где её уже не было."""
    rows = rows_of(PLAIN)
    with pytest.raises(BacktestInputError, match="не совпадает с последней свечой"):
        run_of(
            rows,
            ScriptStrategy(plan=no_intents()),
            FillModel(config=config()),
            last_trading_bar_ts=rows[1].ts,
        )


def test_boundary_off_the_bar_grid_refuses() -> None:
    """Граница не из сетки ряда — отказ: момент попал в разрыв между свечами."""
    rows = rows_of(PLAIN)
    with pytest.raises(BacktestInputError, match="не совпадает с последней свечой"):
        run_of(
            rows,
            ScriptStrategy(plan=no_intents()),
            FillModel(config=config()),
            last_trading_bar_ts=rows[-1].ts.replace(second=1),
        )


# --- контроль движка над вердиктом -------------------------------------------------------


def test_exit_without_boundary_refuses() -> None:
    """Выход при незаданной границе — отказ: закрывать нечего, а выход без основания — сделка без намерения."""
    rows = rows_of(PLAIN)
    verdict = ForcedExit(price=Decimal("105"), lots=1, commission=ZERO)
    with pytest.raises(BacktestInputError, match="граница торгов ряду не задана"):
        run_of(rows, ScriptStrategy(plan=no_intents()), exit_at(rows[-1].ts, verdict))


def test_exit_outside_the_boundary_refuses() -> None:
    """Выход на баре вне границы — отказ: закрытие по последней доступной цене возможно только на последней свече."""
    rows = rows_of(PLAIN)
    verdict = ForcedExit(price=Decimal("105"), lots=1, commission=ZERO)
    with pytest.raises(BacktestInputError, match="вне границы торгов"):
        run_of(
            rows,
            ScriptStrategy(plan=no_intents()),
            exit_at(rows[1].ts, verdict),
            last_trading_bar_ts=rows[-1].ts,
        )


def test_exit_with_zero_position_refuses() -> None:
    """Выход при позиции ноль лотов — отказ: ненулевой объём напечатал бы сделку без позиции."""
    rows = rows_of(PLAIN)
    model = ExitOverwriter(
        override=lambda request: (
            ForcedExit(price=request.bar.close, lots=1, commission=ZERO)
            if request.bar.ts == rows[-1].ts
            else None
        )
    )
    with pytest.raises(BacktestInputError, match="при позиции 0 л"):
        run_of(rows, ScriptStrategy(plan=no_intents()), model, last_trading_bar_ts=rows[-1].ts)
    assert model.attempted, "проверка пуста: подмены вердикта на границе не было"


def test_exit_volume_must_equal_the_ledger_position() -> None:
    """Объём выхода обязан равняться позиции книги движка: второй книги позиции у модели нет."""
    rows = rows_of(PLAIN)
    model = ExitOverwriter(
        override=lambda request: (
            ForcedExit(price=request.bar.close, lots=2, commission=ZERO)
            if request.bar.ts == rows[-1].ts
            else None
        )
    )
    with pytest.raises(BacktestInputError, match="не равно позиции"):
        run_of(
            rows,
            ScriptStrategy(plan=buy_on_first_bar()),
            model,
            last_trading_bar_ts=rows[-1].ts,
        )
    assert model.attempted, "проверка пуста: подмены вердикта на границе не было"


def test_exit_price_must_be_the_last_available_price() -> None:
    """Цена выхода обязана быть закрытием последней свечи ряда: модель не выбирает её сама."""
    rows = rows_of(PLAIN)
    model = ExitOverwriter(
        override=lambda request: (
            ForcedExit(price=Decimal("1"), lots=1, commission=ZERO)
            if request.bar.ts == rows[-1].ts
            else None
        )
    )
    with pytest.raises(BacktestInputError, match="не равна последней доступной цене"):
        run_of(
            rows,
            ScriptStrategy(plan=buy_on_first_bar()),
            model,
            last_trading_bar_ts=rows[-1].ts,
        )


def test_second_exit_in_the_same_run_refuses() -> None:
    """Два закрытия на одном баре — отказ: позицию можно закрыть один раз."""
    rows = rows_of(PLAIN)
    first = ForcedExit(price=Decimal("105"), lots=1, commission=ZERO)
    second = ForcedExit(price=Decimal("105"), lots=1, commission=ZERO)
    with pytest.raises(BacktestInputError, match="закрытий позиции"):
        run_of(
            rows,
            ScriptStrategy(plan=no_intents()),
            exit_at(rows[-1].ts, first, second),
            last_trading_bar_ts=rows[-1].ts,
        )


def test_missing_exit_on_the_boundary_refuses() -> None:
    """Открытая позиция на границе торгов — отказ: «выживший» в данных, а не зелёный прогон.

    Модель-заглушка общего носителя (`OpenTouchModel`) исполняет заявку и про делистинг ничего не
    знает: движок обязан отказаться, а не оставить позицию открытой — иначе итог прогона выглядел бы
    так, будто инструмент продолжил торговаться после прекращения торгов.
    """
    rows = rows_of(PLAIN)
    with pytest.raises(BacktestInputError, match="не закрыта"):
        run_of(
            rows,
            ScriptStrategy(plan=buy_on_first_bar()),
            OpenTouchModel(),
            last_trading_bar_ts=rows[-1].ts,
        )


@pytest.mark.parametrize(
    ("price", "lots", "commission", "mark"),
    [
        (Decimal("105"), 0, ZERO, "лоты обязаны быть целыми"),
        (Decimal("105"), -1, ZERO, "лоты обязаны быть целыми"),
        (Decimal("1"), 1, ZERO, "не равна последней доступной цене"),
        (Decimal("105"), 1, Decimal("-1"), "комиссия обязана быть"),
        (Decimal("105"), 1, Decimal("NaN"), "комиссия обязана быть"),
    ],
)
def test_exit_verdict_shape_is_checked(
    price: Decimal, lots: int, commission: Decimal, mark: str
) -> None:
    """Форма вердикта о закрытии под контролем движка: лоты, цена, комиссия (`TZ` §15).

    Позиция при этом настоящая — 1 лот, исполненный боевой моделью: красной обязана быть ровно
    подменённая половина вердикта, а не отсутствие позиции.
    """
    rows = rows_of(PLAIN)
    model = ExitOverwriter(
        override=lambda request: (
            ForcedExit(price=price, lots=lots, commission=commission)
            if request.bar.ts == rows[-1].ts
            else None
        )
    )
    with pytest.raises(BacktestInputError, match=mark):
        run_of(
            rows,
            ScriptStrategy(plan=buy_on_first_bar()),
            model,
            last_trading_bar_ts=rows[-1].ts,
        )


def test_run_still_holds_the_real_fill_of_the_exit_bar() -> None:
    """Чувствительность контрольности: пока вердикт в форме, прогон зелёный и исполнения на месте.

    Тот же `ExitOverwriter` с корректным вердиктом (объём = позиция, цена = закрытие, комиссия по
    тарифу) не меняет чисел прогона: значит, отказы предыдущих проверок дают именно подмена, а не
    сам факт существования второго вердикта.
    """
    rows = rows_of(PLAIN)
    honest = ExitOverwriter(
        override=lambda request: (
            ForcedExit(price=request.bar.close, lots=1, commission=Decimal("0.105"))
            if request.bar.ts == rows[-1].ts
            else None
        )
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar()),
        honest,
        last_trading_bar_ts=rows[-1].ts,
    )
    assert len(result.forced_exits) == 1
    assert result.position_lots == 0
    assert result.cash == Decimal("100009.8")


# --- состояние модели --------------------------------------------------------------------


def test_model_marks_the_exit_and_refuses_a_second_boundary() -> None:
    """Отметка закрытия принадлежит прогону: вторая граница в том же прогоне — отказ модели.

    Внутри `run_bars` этот страж недоступен (движок требует одну границу — последний бар ряда),
    поэтому проверка идёт напрямую по порту: модель не вправе закрыть позицию дважды, даже если
    вызывающий слой принесёт вторую границу.
    """
    rows = rows_of(PLAIN)
    model = FillModel(config=config())
    first = ExecutionRequest(
        bar=rows[0], orders=(), position_lots=1, last_trading_bar_ts=rows[0].ts
    )
    verdicts = model.execute(first)
    assert [item for item in verdicts if isinstance(item, ForcedExit)]
    later = rows[1]
    second = ExecutionRequest(bar=later, orders=(), position_lots=1, last_trading_bar_ts=later.ts)
    with pytest.raises(BacktestInputError, match="уже закрывала позицию"):
        model.execute(second)


def test_model_emits_no_exit_before_the_boundary() -> None:
    """До границы вердикта о закрытии нет ни при какой позиции: пометка привязана к моменту торгов."""
    rows = rows_of(PLAIN)
    model = FillModel(config=config())
    for row in rows[:-1]:
        verdicts = model.execute(
            ExecutionRequest(bar=row, orders=(), position_lots=3, last_trading_bar_ts=rows[-1].ts)
        )
        assert verdicts == ()
    final = model.execute(
        ExecutionRequest(bar=rows[-1], orders=(), position_lots=3, last_trading_bar_ts=rows[-1].ts)
    )
    assert [(item.lots, item.price) for item in final] == [(3, Decimal("105"))]


def test_exit_volume_is_not_limited_by_participation_cap() -> None:
    """Граница доли на заявку закрытие не ограничивает: 40 л. позиции закрываются целиком.

    `§11.2` требует пометки закрытия, а не ликвидности: закрытие при делистинге — пометка закрытия
    позиции, а не торговля (`ADR-059` п. 6). Позиция набрана на баре с объёмом 1000 л. (потолок доли
    `int(1000 × 0.05) = 50` лотов, заявка 40 л. закрывается целиком), а граница торгов — бар с объёмом
    40 л.: потолок доли на том баре был бы 2 лота, и выход обязан выйти за него.
    """
    rows = rows_of(
        [
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=1000,
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("100"),
                volume=1000,
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("110"),
                volume=40,
            ),
        ]
    )
    result = run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar(lots=40)),
        FillModel(config=config()),
        last_trading_bar_ts=rows[-1].ts,
    )
    assert [(item.price, item.lots) for item in result.fills] == [(Decimal("95"), 40)]
    assert [(item.lots, item.price, item.commission) for item in result.forced_exits] == [
        (40, Decimal("110"), Decimal("4.4"))
    ]
    assert result.position_lots == 0
    assert result.unexecuted == ()
    assert result.cash == Decimal("100591.8")
