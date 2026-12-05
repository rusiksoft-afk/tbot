"""Проверки порядка событий внутри бара и судьбы заявок (`T-502` `R1`, `TZ` §11.2, `ADR-057`).

Проверяется то, что разъезжается тихо и что нельзя «починить» комментарием:

* **шесть фаз идут в порядке реестра на каждом баре**, ровно шесть на бар: перестановка, пропуск
  или лишняя фаза красят CI (`§11.2`: «порядок событий внутри бара строго определён и зафиксирован
  в тестах»);
* **кэш и позиция не двигаются раньше шестой фазы**: строка «обновление позиции/кэша» обязана быть
  следствием исполнения, а не декорацией — сравнение `cash_after`/`position_after` по фазам это
  ловит, и ловит в обе стороны (изменение раньше шестой фазы и отсутствие изменения на ней);
* **заявка исполняется не раньше следующего бара** («заявки на след. бар»): момент сделки совпадает
  с `intended_for_bar`, а не с баром решения, и модель впервые видит заявку именно там;
* **отзыв, `expires_at` и неисполненный остаток названы в итоге прогона** (`cancelled_sequences`,
  `expired_sequences`, `unexecuted`): исчезновение заявки молча — это ровно тот вредный прогон, из-за
  которого `TZ` §11 требует разбора;
* **модель исполнения — обязательный порт, и её выход под контролем движка**: без параметра прогон не
  запускается, а лишние лоты, чужая заявка, повторное исполнение и нечисловая цена — отказы;
* **частичное исполнение оставляет остаток**, средняя цена позиции живёт по закрытому правилу
  (растёт взвешенно, при перевороте через ноль становится ценой исполнения, при сокращении не
  меняется);
* **прогон детерминирован**: два прогона одних тех же входов дают побитово тот же след (`§13.3` п. 8).

Ожидаемые числа фиксированы явно (ряды `FLAT` и `rising` из `tests/unit/backtest_rows.py`): без
конкретных денег и лотов проверка порядка превратилась бы в подсчёт строк следа.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Final, cast
from uuid import UUID

import pytest

from packages.backtest import (
    BAR_CLOSE_ASSUMPTION,
    CLOSED_BARS_ONLY,
    EVENT_PHASES,
    BacktestInputError,
    BacktestRun,
    BacktestSetupError,
    ExecutionRequest,
    Ledger,
    OrderFill,
    PhaseRecord,
    run_bars,
)
from packages.indicators import IndicatorInputError
from packages.strategy_engine import (
    CancelRequest,
    Explanation,
    PendingOrder,
    PortfolioSnapshot,
    StrategyContext,
    StrategyContractError,
    StrategyDecision,
    StrategyOutput,
    decision_kind,
)
from tests.unit.backtest_rows import (
    FLAT,
    INTERVAL,
    START_CASH,
    T0,
    UID,
    NoFillModel,
    OpenTouchModel,
    ScriptedModel,
    ScriptStrategy,
    always_nothing_plan,
    intent_of,
    nothing,
    rising,
    rows_of,
    run_of,
    trend_only_plan,
)

ZERO: Final = Decimal("0")


def phases_of(run: BacktestRun, bar_index: int) -> list[PhaseRecord]:
    """След фаз одного бара — в том порядке, в котором его записал движок."""
    return [record for record in run.phase_trace if record.bar_index == bar_index]


def one_limit_then_nothing(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    """Одна лимитная заявка на баре 0, дальше — молчание, названное `Nothing`."""
    if context.bar_index == 0:
        return (intent_of(),)
    return (nothing(),)


# --- порядок фаз -------------------------------------------------------------------------


def test_на_каждом_баре_шесть_фаз_в_порядке_реестра() -> None:
    run = run_of(rows_of(FLAT), ScriptStrategy(plan=trend_only_plan), OpenTouchModel())

    assert run.bars == len(FLAT)
    assert len(run.phase_trace) == len(EVENT_PHASES) * len(FLAT)
    for index in range(run.bars):
        assert [record.phase for record in phases_of(run, index)] == list(EVENT_PHASES)


def test_кэш_и_позиция_не_двигаются_до_шестой_фазы() -> None:
    """Ни одна фаза, кроме «обновление позиции/кэша», не вправе менять деньги.

    Сравнение идёт по `cash_after`/`position_after` внутри бара. Если бы списание происходило в фазе
    «исполнение заявок», а шестая фаза только упоминала бы его, проверка покраснела бы здесь; ровно
    так же краснеет проверка ниже, если деньги не изменились там, где было исполнение.
    """
    run = run_of(rows_of(rising()), ScriptStrategy(plan=trend_only_plan), OpenTouchModel())
    filled_bars = {fill.bar_index for fill in run.fills}

    for index in range(run.bars):
        records = phases_of(run, index)
        if index == 0:
            baseline = (START_CASH, 0)
        else:
            previous = phases_of(run, index - 1)[-1]
            baseline = (previous.cash_after, previous.position_after)
        assert all((r.cash_after, r.position_after) == baseline for r in records[:-1]), index
        changed = (records[-1].cash_after, records[-1].position_after) != baseline
        assert changed is (index in filled_bars), index


def test_сделка_совпадает_по_моменту_с_намеченным_баром() -> None:
    model = OpenTouchModel()
    run = run_of(rows_of(rising()), ScriptStrategy(plan=trend_only_plan), model)

    by_sequence = {order.sequence: order for order in run.orders}
    assert run.fills, "прогон на растущем ряду обязан дать сделки"

    first_seen: dict[int, datetime] = {}
    for when, sequences in model.calls:
        for sequence in sequences:
            first_seen.setdefault(sequence, when)

    for fill in run.fills:
        order = by_sequence[fill.sequence]
        assert fill.bar_ts == order.intended_for_bar
        assert fill.bar_ts > order.placed_at_bar
        assert first_seen[fill.sequence] == order.intended_for_bar
        assert fill.lots == order.intent.quantity_lots


def test_модель_увидела_заявку_только_на_следующем_баре() -> None:
    model = OpenTouchModel()
    run = run_of(rows_of(FLAT), ScriptStrategy(plan=always_nothing_plan), model)

    # бар 0 — очереди ещё нет; бар 1 — заявка в окне модели и исполнение; дальше очередь пуста
    assert [sequences for _, sequences in model.calls] == ([()] + [(0,)] + [()] * (len(FLAT) - 2))
    assert len(model.calls) == len(FLAT), "фаза исполнения записывается на каждом баре, даже пустом"
    order = run.orders[0]
    assert (order.sequence, order.placed_at_bar, order.intended_for_bar) == (
        0,
        T0,
        T0 + INTERVAL,
    )
    fill = run.fills[0]
    assert fill.bar_ts == T0 + INTERVAL
    assert fill.price == Decimal("95"), "лимит по своей цене, но на баре, наступившем позже решения"
    assert run.cash == START_CASH - Decimal("95")
    assert run.position_lots == 1
    assert run.average_price == Decimal("95")


def test_ряд_закрытых_баров_у_стратегии_совпадает_со_следом() -> None:
    strategy = ScriptStrategy(plan=trend_only_plan)
    run = run_of(rows_of(FLAT), strategy, OpenTouchModel())

    assert run.closed_bar_counts == tuple(range(len(FLAT)))
    assert [len(context.market.closed_bars) for context in strategy.sightings] == list(
        run.closed_bar_counts
    )
    assert [entry.closed_bar_count for entry in run.decisions] == list(run.closed_bar_counts)
    for index, context in enumerate(strategy.sightings):
        assert context.bar_index == index
        assert context.now_utc == context.market.current_bar.ts
        assert all(candle.ts < context.now_utc for candle in context.market.closed_bars), index


def test_очередь_в_контексте_показывает_собственные_заявки() -> None:
    """Стратегия обязана видеть свою очередь: без этого отзыв не может быть адресным."""
    strategy = ScriptStrategy(plan=always_nothing_plan)
    run_of(rows_of(FLAT), strategy, NoFillModel())

    assert strategy.sightings[0].pending == ()
    assert [order.sequence for order in strategy.sightings[1].pending] == [0]
    assert strategy.sightings[1].pending[0].intent.quantity_lots == 1


# --- отзыв, срок жизни и остаток ----------------------------------------------------------


def test_отзыв_снимает_заявку_до_фазы_исполнения() -> None:
    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (intent_of(),)
        if context.bar_index == 1:
            return (CancelRequest(sequence=0, reason=Explanation(text="снимаю до исполнения")),)
        return (nothing(),)

    model = OpenTouchModel()
    run = run_of(rows_of(FLAT), ScriptStrategy(plan=plan), model)

    assert run.fills == ()
    assert run.cancelled_sequences == (0,)
    assert run.unexecuted == ()
    assert (run.cash, run.position_lots) == (START_CASH, 0)
    assert [sequences for _, sequences in model.calls] == [()] * len(FLAT)


def test_отзыв_несуществующей_заявки_отказывается() -> None:
    def plan(_context: StrategyContext) -> tuple[StrategyDecision, ...]:
        return (CancelRequest(sequence=7, reason=Explanation(text="такой заявки нет")),)

    with pytest.raises(BacktestInputError, match="её нет в очереди"):
        run_of(rows_of(FLAT), ScriptStrategy(plan=plan), OpenTouchModel())


def test_отзыв_заявки_этого_же_бара_отказывается() -> None:
    """Заявка этого же бара не адресуется отзывом: её нет в очереди, показанной стратегией.

    Номер очереди присваивает движок на фазе «заявки на след. бар», поэтому на баре выпуска
    стратегия не может знать ни одного номера своей заявки — и «снятие сразу после выпуска» обязано
    отказывать, а не тихо отменять намерение, которое ещё не уходило в модель.
    """

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (
                intent_of(),
                CancelRequest(sequence=0, reason=Explanation(text="снятие сразу после выпуска")),
            )
        return (nothing(),)

    with pytest.raises(BacktestInputError, match="её нет в очереди, показанной на баре"):
        run_of(rows_of(FLAT), ScriptStrategy(plan=plan), OpenTouchModel())


def test_отзыв_исполненной_заявки_отказывается() -> None:
    """Исполненная заявка уходит из очереди: отозвать постфактум нельзя, и это отказ."""

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (intent_of(),)
        if context.bar_index == 1:
            return (
                CancelRequest(sequence=0, reason=Explanation(text="попытка отозвать исполненную")),
            )
        return (nothing(),)

    # на баре 1 заявка ещё жива (исполнение — фаза 5), поэтому отзыв её находит: сам факт, что
    # на баре 2 её уже нет, проверяет второй прогон с тем же планом на баре 2
    def plan_late(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (intent_of(),)
        if context.bar_index == 2:
            return (
                CancelRequest(sequence=0, reason=Explanation(text="заявка исполнена на баре 1")),
            )
        return (nothing(),)

    run = run_of(rows_of(FLAT), ScriptStrategy(plan=plan), OpenTouchModel())
    assert run.cancelled_sequences == (0,)
    assert run.fills == ()

    with pytest.raises(BacktestInputError, match="её нет в очереди, показанной на баре"):
        run_of(rows_of(FLAT), ScriptStrategy(plan=plan_late), OpenTouchModel())


def test_истёкшее_expires_at_снимает_заявку_и_названа_в_итоге() -> None:
    deadline = T0 + INTERVAL

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (intent_of(expires_at=deadline),)
        return (nothing(),)

    model = OpenTouchModel()
    run = run_of(rows_of(FLAT), ScriptStrategy(plan=plan), model)

    assert run.expired_sequences == (0,)
    assert run.fills == ()
    assert run.unexecuted == ()
    assert [sequences for _, sequences in model.calls] == [()] * len(FLAT)


def test_неисполненная_заявка_не_исчезает_молча() -> None:
    model = NoFillModel()
    run = run_of(rows_of(FLAT), ScriptStrategy(plan=one_limit_then_nothing), model)

    assert len(run.unexecuted) == 1
    leftover = run.unexecuted[0]
    assert isinstance(leftover, PendingOrder)
    assert leftover.sequence == 0
    assert run.fills == ()
    assert run.cancelled_sequences == ()
    assert run.expired_sequences == ()
    assert [sequences for _, sequences in model.calls] == [()] + [(0,)] * (len(FLAT) - 1)


# --- контроль движка над моделью исполнения -----------------------------------------------


def test_без_модели_исполнения_прогон_не_запускается() -> None:
    parameters = inspect.signature(run_bars).parameters
    for name in ("execution", "strategy", "initial_cash", "interval_length", "strategy_id"):
        assert parameters[name].default is inspect.Parameter.empty, name
    assert parameters["look_ahead_mode"].default == CLOSED_BARS_ONLY

    без_порта: dict[str, Any] = {
        "uid": UID,
        "interval_length": INTERVAL,
        "strategy_id": UUID(int=1),
        "strategy": ScriptStrategy(plan=trend_only_plan),
        "initial_cash": START_CASH,
    }
    # вызов без обязательного порта: аргументы собраны словарём, чтобы проверка оставалась
    # про вызов, а не про то, что тип не даёт написать неверный вызов
    with pytest.raises(TypeError, match="execution"):
        run_bars(rows_of(FLAT), **без_порта)


def test_режим_с_допущением_о_закрытии_запрещён_для_M1() -> None:
    assert BAR_CLOSE_ASSUMPTION not in EVENT_PHASES
    with pytest.raises(BacktestSetupError, match="запрещён"):
        run_of(
            rows_of(FLAT),
            ScriptStrategy(plan=trend_only_plan),
            OpenTouchModel(),
            look_ahead_mode=BAR_CLOSE_ASSUMPTION,
        )


def test_неизвестного_режима_look_ahead_нет() -> None:
    with pytest.raises(BacktestSetupError, match="вне замкнутого перечня"):
        run_of(
            rows_of(FLAT),
            ScriptStrategy(plan=trend_only_plan),
            OpenTouchModel(),
            look_ahead_mode="candles_all",
        )


def script_model(behaviour: str) -> ScriptedModel:
    """Модель, выдающая ровно то, что ей приказано: проверки контроля движка над портом.

    Сценарии закрыты («чужая заявка», «лишние лоты», «повтор», «не Decimal», «не кортеж», «цена
    не положительная», «комиссия не формы», «вердикт вне порта») — у каждого свой отказ движка, и
    ни один из них не обязан быть вариантом модели исполнения: `fill_model` рисует только легальные
    исходы (`ADR-059` п. 7), а движок обязан отвергнуть всё остальное.
    """

    def script(request: ExecutionRequest) -> object:
        if not request.orders:
            return ()
        sequence = request.orders[0].sequence
        if behaviour == "unknown":
            return (OrderFill(sequence=42, price=Decimal("95"), lots=1, commission=ZERO),)
        if behaviour == "too_many_lots":
            return (
                OrderFill(
                    sequence=sequence,
                    price=Decimal("95"),
                    lots=99,
                    commission=ZERO,
                ),
            )
        if behaviour == "twice":
            return (
                OrderFill(
                    sequence=sequence,
                    price=Decimal("95"),
                    lots=1,
                    commission=ZERO,
                ),
                OrderFill(
                    sequence=sequence,
                    price=Decimal("95"),
                    lots=1,
                    commission=ZERO,
                ),
            )
        if behaviour == "float_price":
            return (
                OrderFill(
                    sequence=sequence,
                    price=cast(Decimal, 95.5),
                    lots=1,
                    commission=ZERO,
                ),
            )
        if behaviour == "not_a_tuple":
            return [
                OrderFill(
                    sequence=sequence,
                    price=Decimal("95"),
                    lots=1,
                    commission=ZERO,
                )
            ]
        if behaviour == "zero_price":
            return (
                OrderFill(
                    sequence=sequence,
                    price=Decimal("0"),
                    lots=1,
                    commission=ZERO,
                ),
            )
        if behaviour == "negative_price":
            return (
                OrderFill(
                    sequence=sequence,
                    price=Decimal("-95"),
                    lots=1,
                    commission=ZERO,
                ),
            )
        if behaviour == "float_commission":
            return (
                OrderFill(
                    sequence=sequence,
                    price=Decimal("95"),
                    lots=1,
                    commission=cast(Decimal, 1.5),
                ),
            )
        if behaviour == "negative_commission":
            return (
                OrderFill(
                    sequence=sequence,
                    price=Decimal("95"),
                    lots=1,
                    commission=Decimal("-1"),
                ),
            )
        if behaviour == "nan_commission":
            return (
                OrderFill(
                    sequence=sequence,
                    price=Decimal("95"),
                    lots=1,
                    commission=Decimal("NaN"),
                ),
            )
        if behaviour == "foreign_verdict":
            return (object(),)
        raise AssertionError(f"неизвестный сценарий модели {behaviour!r}")

    return ScriptedModel(script=cast(Callable[[ExecutionRequest], tuple[OrderFill, ...]], script))


@pytest.mark.parametrize(
    ("сценарий", "ожидание"),
    [
        ("unknown", "её не было в окне"),
        ("too_many_lots", "больше запрошенных"),
        ("twice", "встречается дважды"),
        ("float_price", "Decimal"),
        ("not_a_tuple", "кортеж вердиктов"),
        ("zero_price", "положительным"),
        ("negative_price", "положительным"),
        ("float_commission", "комиссия обязана быть"),
        ("negative_commission", "комиссия обязана быть"),
        ("nan_commission", "комиссия обязана быть"),
        ("foreign_verdict", "вне порта"),
    ],
)
def test_кривое_исполнение_модели_отказывается(сценарий: str, ожидание: str) -> None:
    with pytest.raises(BacktestInputError, match=ожидание):
        run_of(
            rows_of(FLAT),
            ScriptStrategy(plan=one_limit_then_nothing),
            script_model(сценарий),
        )


def test_намерение_чужого_инструмента_отказывается() -> None:
    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            foreign = replace(intent_of(), instrument_uid="OTHER-UID")
            return (foreign,)
        return (nothing(),)

    with pytest.raises(BacktestInputError, match="вне инструмента прогона"):
        run_of(rows_of(FLAT), ScriptStrategy(plan=plan), OpenTouchModel())


def test_стратегия_не_заполняет_ключи_стороны_записи() -> None:
    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (replace(intent_of(), intent_id=UUID(int=7)),)
        return (nothing(),)

    with pytest.raises(StrategyContractError, match="заполняет не стратегия"):
        run_of(rows_of(FLAT), ScriptStrategy(plan=plan), OpenTouchModel())


def test_выход_стратегии_вне_типа_отказывается() -> None:
    class BadStrategy:
        def decide(self, context: StrategyContext) -> StrategyOutput:
            # заведомо чужой объект возвращён через `cast`: проверка на отказ вызова, а не на то,
            # что тип позволил бы написать неверный возврат
            return cast(StrategyOutput, [intent_of()])

    with pytest.raises(BacktestInputError, match="StrategyOutput"):
        run_of(rows_of(FLAT), BadStrategy(), OpenTouchModel())


def test_пустой_выход_стратегии_не_существует() -> None:
    with pytest.raises(StrategyContractError, match="молчание обязано быть"):
        StrategyOutput(decisions=(), explanation=Explanation(text="пусто"))


def test_решение_вне_замкнутого_набора_не_собирается() -> None:
    class Alien:
        pass

    with pytest.raises(StrategyContractError, match="вне замкнутого набора"):
        StrategyOutput(
            decisions=cast("tuple[StrategyDecision, ...]", (Alien(),)),
            explanation=Explanation(text="чужой вариант"),
        )


# --- книга позиции ------------------------------------------------------------------------


def test_частичное_исполнение_оставляет_остаток() -> None:
    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (intent_of(lots=3),)
        return (nothing(),)

    run = run_of(rows_of(FLAT), ScriptStrategy(plan=plan), OpenTouchModel(max_lots_per_fill=1))

    assert [(fill.bar_index, fill.lots) for fill in run.fills] == [(1, 1), (2, 1), (3, 1)]
    assert all(fill.sequence == 0 for fill in run.fills)
    assert run.position_lots == 3
    assert run.average_price == Decimal("95")
    assert run.cash == START_CASH - Decimal("285")
    assert run.unexecuted == ()


def test_средняя_цена_растёт_взвешенно_и_не_меняется_при_сокращении() -> None:
    ledger = Ledger(cash=Decimal("0"))
    ledger.apply_fill(side="buy", price=Decimal("100"), lots=1)
    assert ledger.average_price == Decimal("100")
    ledger.apply_fill(side="buy", price=Decimal("200"), lots=1)
    assert ledger.average_price == Decimal("150")
    ledger.apply_fill(side="sell", price=Decimal("300"), lots=1)
    assert ledger.position_lots == 1
    assert ledger.average_price == Decimal("150"), "сокращение позиции не перекраивает среднюю"
    ledger.apply_fill(side="sell", price=Decimal("300"), lots=1)
    assert ledger.position_lots == 0
    assert ledger.average_price is None, "закрытая позиция не держит среднюю цену"


def test_переворот_позиции_через_ноль_берёт_новую_среднюю() -> None:
    ledger = Ledger(cash=Decimal("0"))
    ledger.apply_fill(side="buy", price=Decimal("100"), lots=1)
    ledger.apply_fill(side="sell", price=Decimal("120"), lots=2)
    assert (ledger.position_lots, ledger.average_price) == (-1, Decimal("120"))
    assert ledger.cash == Decimal("140")


def test_книга_отвергает_странные_исполнения() -> None:
    ledger = Ledger(cash=Decimal("0"))
    with pytest.raises(BacktestInputError, match="лоты обязаны быть целыми"):
        ledger.apply_fill(side="buy", price=Decimal("100"), lots=0)
    with pytest.raises(BacktestInputError, match="лоты обязаны быть целыми"):
        ledger.apply_fill(side="buy", price=Decimal("100"), lots=True)
    with pytest.raises(BacktestInputError, match="сторона"):
        ledger.apply_fill(side="short", price=Decimal("100"), lots=1)
    with pytest.raises(BacktestInputError, match="положительным"):
        ledger.apply_fill(side="buy", price=Decimal("0"), lots=1)


@pytest.mark.parametrize("чужие_лоты", [0, -3, 2.0, "2", True])
def test_намерение_с_чужими_лотами_отвергается(чужие_лоты: object) -> None:
    """`§2.3`: «только целые лоты» — ноль, минус, дробь, строка и `bool` вне значения.

    Намерение с нулём лотов выглядело бы как решение стратегии и попало бы в очередь, а потом в
    окно заявок модели: прогон с такой заявкой описывать нечем (`§11.4`).
    """
    with pytest.raises(StrategyContractError, match="quantity_lots"):
        intent_of(lots=cast(int, чужие_лоты))


def test_портфель_с_позицией_без_средней_цены_отказывается() -> None:
    """Средняя цена — не подпись: без неё оценка позиции невозможна.

    Стратегия читает `PortfolioSnapshot.average_price` как факт. Разрешить позицию без средней —
    значит дать прогону напечатать прибыль, которой никто не считал (`§11.4`).
    """
    with pytest.raises(StrategyContractError, match="средняя цена обязана быть известна"):
        PortfolioSnapshot(
            cash=Decimal("1000"),
            position_lots=2,
            average_price=None,
            last_closed_price=Decimal("100"),
        )
    пустой = PortfolioSnapshot(
        cash=Decimal("1000"),
        position_lots=0,
        average_price=None,
        last_closed_price=None,
    )
    assert пустой.position_lots == 0
    assert пустой.average_price is None


def test_начальный_кэш_float_отказывается() -> None:
    with pytest.raises(BacktestSetupError, match="конечным Decimal"):
        run_of(
            rows_of(FLAT),
            ScriptStrategy(plan=trend_only_plan),
            OpenTouchModel(),
            initial_cash=cast(Decimal, 100000.0),
        )


# --- отказы по ряду -----------------------------------------------------------------------


def test_пустой_ряд_отказывается() -> None:
    with pytest.raises(BacktestInputError, match="пустой ряд свечей"):
        run_of(rows_of(()), ScriptStrategy(plan=trend_only_plan), OpenTouchModel())


def test_незакрытая_свеча_в_ряду_отказывается() -> None:
    rows = rows_of(FLAT)
    broken = (replace(rows[0], is_complete=False),) + rows[1:]
    with pytest.raises(BacktestInputError, match="is_complete = false"):
        run_of(broken, ScriptStrategy(plan=trend_only_plan), OpenTouchModel())


def test_смешанные_интервалы_отказываются() -> None:
    rows = rows_of(FLAT)
    broken = (replace(rows[0], interval="5min"),) + rows[1:]
    with pytest.raises(IndicatorInputError, match="смешаны интервалы"):
        run_of(broken, ScriptStrategy(plan=trend_only_plan), OpenTouchModel())


def test_ряд_не_по_возрастанию_отказывается() -> None:
    with pytest.raises(IndicatorInputError, match="не позже предыдущей"):
        run_of(
            tuple(reversed(rows_of(FLAT))), ScriptStrategy(plan=trend_only_plan), OpenTouchModel()
        )


def test_дубликат_свечи_отказывается() -> None:
    rows = rows_of(FLAT)
    doubled = rows[:4] + (rows[3],) + rows[4:]
    with pytest.raises(IndicatorInputError, match="не позже предыдущей"):
        run_of(doubled, ScriptStrategy(plan=trend_only_plan), OpenTouchModel())


def test_пустой_uid_и_нулевой_интервал_отказываются() -> None:
    rows = rows_of(FLAT)
    with pytest.raises(BacktestSetupError, match="положительной"):
        run_of(
            rows,
            ScriptStrategy(plan=trend_only_plan),
            OpenTouchModel(),
            interval_length=timedelta(0),
        )
    with pytest.raises(BacktestSetupError, match="пустой `uid`"):
        run_of(rows, ScriptStrategy(plan=trend_only_plan), OpenTouchModel(), uid="")


def test_свеча_не_Candle_отказывается() -> None:
    rows = rows_of(FLAT)
    чужой_ряд: Any = (*rows[:2], "не свеча")
    with pytest.raises(IndicatorInputError, match="обязан быть Candle"):
        run_of(чужой_ряд, ScriptStrategy(plan=trend_only_plan), OpenTouchModel())


# --- детерминизм и итог -------------------------------------------------------------------


def test_два_прогона_одних_входов_дают_тот_же_результат() -> None:
    rows = rows_of(rising())

    def once() -> BacktestRun:
        return run_of(rows, ScriptStrategy(plan=trend_only_plan), OpenTouchModel())

    first, second = once(), once()
    assert first.phase_trace == second.phase_trace
    assert first.fills == second.fills
    assert first.decisions == second.decisions
    assert first.orders == second.orders
    assert (first.cash, first.position_lots, first.average_price) == (
        second.cash,
        second.position_lots,
        second.average_price,
    )
    assert first.look_ahead_mode == CLOSED_BARS_ONLY
    assert first.uid == UID
    assert first.interval == rows[0].interval


def test_итог_прогона_на_растущем_ряду_фиксирован() -> None:
    """Числа прогона зафиксированы: сигнал с бара 2, сделки с бара 3, хвост остаётся в очереди."""
    run = run_of(rows_of(rising()), ScriptStrategy(plan=trend_only_plan), OpenTouchModel())

    assert [(fill.bar_index, str(fill.price), fill.lots) for fill in run.fills] == [
        (3, "130", 1),
        (4, "140", 1),
        (5, "150", 1),
    ]
    assert run.position_lots == 3
    assert run.average_price == Decimal("140")
    assert run.cash == START_CASH - Decimal("420")
    assert len(run.orders) == 4
    assert [order.placed_at_bar for order in run.orders] == [
        T0 + n * INTERVAL for n in (2, 3, 4, 5)
    ]
    assert [order.intended_for_bar for order in run.orders] == [
        T0 + n * INTERVAL for n in (3, 4, 5, 6)
    ]
    kinds = [[decision_kind(item) for item in entry.decisions] for entry in run.decisions]
    assert kinds == [
        ["Nothing"],
        ["Nothing"],
        ["Intent"],
        ["Intent"],
        ["Intent"],
        ["Intent"],
    ]
