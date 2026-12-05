"""Проверки запрета заглядывания вперёд (`T-502` `R1`, `TZ` §11.2, `§13.3` п. 7, `ADR-057`).

«Отравленный бар» (`§13.3` п. 7): у баров меняются цены на предельно заметные значения, и прогон
обязан ответить, читал их движок или нет. Проверки парные: **чувствительные** (подмена обязана
покраснеть) и **безразличные** (подмена не вправе ничего менять). Без первых вторые были бы зелёными
даже при полностью сломанном правиле.

Что держится:

* **у текущего бара нет полей закрытия конструктивно**: `CurrentBarFacts` — `ts`, `interval`, `open`;
  попытка прочесть `close`/`high`/`low`/`volume` заканчивается `AttributeError`, а не «слоем не
  разрешено» (`§11.2`: «`close` текущего бара недоступен для решения внутри бара»);
* **закрытый ряд не содержит ни бара решения, ни будущих**: счётчик закрытых равен номеру бара, и
  каждый момент закрытой свечи раньше момента решения;
* **правило закрытости — одна точка**: подмена `is_closed` в пространстве имён движка меняет прогон
  (иначе `ADR-056` п. 1 остался бы обещанием);
* **граница закрытого ряда держится не только правилом**: даже при всегда «закрытых» свечах бар
  решения и будущие бары в закрытый ряд не попадают;
* **снимок рынка отвергает набор свечей с заглядыванием**: незакрытая или будущая свеча в `closed_bars` —
  отказ типа, а не рекомендация;
* **решение на границе бара**: `now_utc`, смещённый на целый бар в любую сторону, — отказ контекста;
* **отравленное будущее безразлично решениям и становится фактом, когда бар закрылся**: решения до
  закрытия совпадают, после — меняются;
* **модель исполнения видит полную свечу**: запрет касается момента решения, а не прогона целиком.
"""

from __future__ import annotations

import operator
from dataclasses import fields, replace
from decimal import Decimal
from typing import cast

import pytest

from packages.backtest import BacktestRun, ExecutionRequest, OrderFill
from packages.backtest import engine as engine_module
from packages.indicators import Candle
from packages.strategy_engine import (
    CurrentBarFacts,
    MarketSnapshot,
    PortfolioSnapshot,
    StrategyContext,
    StrategyContractError,
    StrategyDecision,
    StrategyOutput,
)
from tests.unit.backtest_rows import (
    FLAT,
    INTERVAL,
    POISON_CLOSE,
    POISON_HIGH,
    POISON_LOW,
    POISON_VOLUME,
    START_CASH,
    STRATEGY_ID,
    T0,
    UID,
    NoFillModel,
    OpenTouchModel,
    ScriptStrategy,
    intent_of,
    nothing,
    poison,
    rising,
    rows_of,
    run_of,
    trend_only_plan,
)

#: Поля текущего бара, которых у слоя не должно быть вовсе.
FORBIDDEN_CURRENT_BAR_FIELDS = ("close", "high", "low", "volume")


def decisions_of(run: BacktestRun) -> list[tuple[str, ...]]:
    """Варианты решений по барам: «Intent@3», «Nothing@0» и так далее.

    Объекты решений сравнивать наповал нельзя — в них входят свечи разного ряда, и разница в ценах
    затенила бы ровно то, что проверяется: набор и порядок решений.
    """
    return [
        tuple(f"{type(decision).__name__}@{entry.bar_index}" for decision in entry.decisions)
        for entry in run.decisions
    ]


def plan_reads_only_closed(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    """План, читающий только `close` закрытых баров (`trend_only_plan` под говорящим именем)."""
    return trend_only_plan(context)


def one_limit_then_nothing(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    if context.bar_index == 0:
        return (intent_of(),)
    return (nothing(),)


class BarCapturingModel:
    """Модель исполнения, которая запоминает свечу, данную ей движком, и не исполняет ничего."""

    def __init__(self) -> None:
        self.bars: list[Candle] = []

    def execute(self, request: ExecutionRequest) -> tuple[OrderFill, ...]:
        self.bars.append(request.bar)
        return ()


# --- тип текущего бара --------------------------------------------------------------------


def test_у_текущего_бара_только_open_ts_и_interval() -> None:
    assert tuple(field.name for field in fields(CurrentBarFacts)) == ("ts", "interval", "open")
    for name in FORBIDDEN_CURRENT_BAR_FIELDS:
        assert not hasattr(CurrentBarFacts, name), name

    strategy = ScriptStrategy(plan=plan_reads_only_closed)
    run_of(rows_of(FLAT), strategy, OpenTouchModel())
    assert set(strategy.current_bar_fields) == {("ts", "interval", "open")}


def test_попытка_прочесть_close_текущего_бара_падает() -> None:
    class CuriousStrategy:
        def decide(self, context: StrategyContext) -> StrategyOutput:
            # поля `close` в типе нет: чтение идёт через `operator.attrgetter`, иначе проверка
            # зависела бы от того, что тип позволил написать этот атрибут, а не от того, что
            # носителя значения нет вовсе (`§11.2`: «`close` текущего бара недоступен»)
            прочитанное = operator.attrgetter("close")(context.market.current_bar)
            return cast(StrategyOutput, прочитанное)

    with pytest.raises(AttributeError):
        run_of(rows_of(FLAT), CuriousStrategy(), OpenTouchModel())


def test_полная_свеча_доступна_модели_исполнения() -> None:
    """Запрет относится к моменту решения: фаза исполнения идёт после закрытия бара."""
    rows = rows_of(FLAT)
    model = BarCapturingModel()
    strategy = ScriptStrategy(plan=one_limit_then_nothing)
    run_of(rows, strategy, model)

    assert [bar.ts for bar in model.bars] == [row.ts for row in rows]
    assert model.bars[0].close == Decimal("105")
    assert model.bars[0].volume == 50
    assert not hasattr(strategy.sightings[0].market.current_bar, "close")


# --- закрытый ряд -------------------------------------------------------------------------


def test_закрытых_баров_ровно_столько_сколько_номер_бара_под_решением() -> None:
    strategy = ScriptStrategy(plan=plan_reads_only_closed)
    run = run_of(rows_of(FLAT), strategy, OpenTouchModel())

    assert run.closed_bar_counts == tuple(range(len(FLAT)))
    for index, context in enumerate(strategy.sightings):
        closed = context.market.closed_bars
        assert len(closed) == index
        assert context.now_utc == T0 + index * INTERVAL
        if closed:
            assert closed[-1].ts == T0 + (index - 1) * INTERVAL
            assert all(candle.ts < context.now_utc for candle in closed)


def test_правило_закрытости_одна_точка_у_движка(monkeypatch: pytest.MonkeyPatch) -> None:
    """Подмена `is_closed` в пространстве имён движка обязана менять прогон.

    Если бы движок сравнивал `ts + interval` сам, подмена прошла бы незамеченной, и «одна точка
    отбора» (`ADR-056` п. 1) осталась бы строкой в документе. Рядом второй замер: при всегда
    «закрытых» свечах бар решения и будущие бары всё равно обязаны остаться за закрытым рядом —
    границу держит не только правило, но и условие остановки движения по ряду.
    """
    asked: list[Candle] = []

    def always_open(candle: Candle, **_: object) -> bool:
        asked.append(candle)
        return False

    monkeypatch.setattr(engine_module, "is_closed", always_open)
    strategy = ScriptStrategy(plan=plan_reads_only_closed)
    run = run_of(rows_of(FLAT), strategy, NoFillModel())

    assert run.closed_bar_counts == (0,) * len(FLAT)
    assert strategy.sightings[0].market.closed_bars == ()
    assert asked, "движок обязан спрашивать закрытость свечи у пакета индикаторов"

    def always_shut(_candle: Candle, **_: object) -> bool:
        return True

    monkeypatch.setattr(engine_module, "is_closed", always_shut)
    always_closed = ScriptStrategy(plan=plan_reads_only_closed)
    run = run_of(rows_of(FLAT), always_closed, NoFillModel())

    assert run.closed_bar_counts == tuple(range(len(FLAT)))
    for index, context in enumerate(always_closed.sightings):
        assert all(candle.ts < context.now_utc for candle in context.market.closed_bars), index


def test_снимок_рынка_отвергает_открытый_или_будущий_бар_в_закрытом_ряду() -> None:
    rows = rows_of(FLAT)
    current = CurrentBarFacts(ts=rows[2].ts, interval="1m", open=rows[2].open)

    with pytest.raises(StrategyContractError, match="не раньше текущего бара"):
        MarketSnapshot(uid=UID, interval="1m", closed_bars=rows[:3], current_bar=current)

    with pytest.raises(StrategyContractError, match="не раньше текущего бара"):
        MarketSnapshot(uid=UID, interval="1m", closed_bars=rows[3:5], current_bar=current)

    snapshot = MarketSnapshot(uid=UID, interval="1m", closed_bars=rows[:2], current_bar=current)
    assert len(snapshot.closed_bars) == 2


def test_снимок_рынка_отвергает_свечу_чужого_интервала() -> None:
    rows = rows_of(FLAT)
    current = CurrentBarFacts(ts=rows[2].ts, interval="1m", open=rows[2].open)
    foreign = replace(rows[0], interval="5min")

    with pytest.raises(StrategyContractError, match="не относится к интервалу"):
        MarketSnapshot(uid=UID, interval="1m", closed_bars=(foreign,), current_bar=current)

    with pytest.raises(StrategyContractError, match="не равен интервалу снимка"):
        MarketSnapshot(uid=UID, interval="5min", closed_bars=rows[:2], current_bar=current)


def test_контекст_требует_время_ровно_на_границе_бара() -> None:
    rows = rows_of(FLAT)
    current = CurrentBarFacts(ts=rows[1].ts, interval="1m", open=rows[1].open)
    market = MarketSnapshot(uid=UID, interval="1m", closed_bars=rows[:1], current_bar=current)
    portfolio = PortfolioSnapshot(
        cash=START_CASH, position_lots=0, average_price=None, last_closed_price=Decimal("105")
    )

    for shifted in (rows[1].ts + INTERVAL, rows[1].ts - INTERVAL):
        with pytest.raises(StrategyContractError, match="не равен началу текущего бара"):
            StrategyContext(
                now_utc=shifted,
                market=market,
                portfolio=portfolio,
                pending=(),
                bar_index=1,
                strategy_id=STRATEGY_ID,
            )


# --- отравленные бары ---------------------------------------------------------------------


def test_отравленное_будущее_не_меняет_решений() -> None:
    rows = rows_of(rising())
    baseline_strategy = ScriptStrategy(plan=plan_reads_only_closed)
    baseline = run_of(rows, baseline_strategy, OpenTouchModel())

    poisoned_strategy = ScriptStrategy(plan=plan_reads_only_closed)
    poisoned = run_of(poison(rows, from_index=3), poisoned_strategy, OpenTouchModel())

    assert decisions_of(baseline)[:3] == decisions_of(poisoned)[:3]
    assert baseline.closed_bar_counts == poisoned.closed_bar_counts
    assert [
        order.placed_at_bar for order in baseline.orders if order.placed_at_bar < T0 + 3 * INTERVAL
    ] == [
        order.placed_at_bar for order in poisoned.orders if order.placed_at_bar < T0 + 3 * INTERVAL
    ]
    assert baseline.fills[:1] == poisoned.fills[:1]

    # отравленные бары реальны: как только бар закрылся, он меняет и закрытый ряд, и решения
    assert decisions_of(baseline)[3:] != decisions_of(poisoned)[3:]
    assert any(
        candle.close == POISON_CLOSE for candle in poisoned_strategy.sightings[4].market.closed_bars
    )


def test_отравленный_текущий_бар_безразличен_решению_и_становится_фактом_позже() -> None:
    rows = rows_of(rising())
    baseline = run_of(rows, ScriptStrategy(plan=plan_reads_only_closed), OpenTouchModel())

    strategy = ScriptStrategy(plan=plan_reads_only_closed)
    poisoned = run_of(poison(rows, from_index=2), strategy, OpenTouchModel())

    assert decisions_of(baseline)[:3] == decisions_of(poisoned)[:3]
    assert decisions_of(baseline)[3:] != decisions_of(poisoned)[3:]

    sighting = strategy.sightings[2]
    assert sighting.market.current_bar.open == rows[2].open
    assert not hasattr(sighting.market.current_bar, "close")
    assert all(candle.close != POISON_CLOSE for candle in sighting.market.closed_bars)
    assert all(
        candle.close == POISON_CLOSE for candle in strategy.sightings[3].market.closed_bars[2:]
    )


def test_подмена_закрытия_уже_закрытого_бара_меняет_решения() -> None:
    """Контроль чувствительности: проверки выше не зелёные «по умолчанию».

    На том же ряду меняется `close` бара, который на момент решения уже закрыт: сигнал обязан
    пропасть. Осталось бы это безразличным — «отравленный бар» ничего бы не доказывал.
    """
    rows = rows_of(rising())
    baseline = run_of(rows, ScriptStrategy(plan=plan_reads_only_closed), OpenTouchModel())
    edited = rows[:1] + (replace(rows[1], close=Decimal("106")),) + rows[2:]
    changed = run_of(edited, ScriptStrategy(plan=plan_reads_only_closed), OpenTouchModel())

    assert decisions_of(baseline)[2] == ("Intent@2",)
    assert decisions_of(changed)[2] == ("Nothing@2",)
    assert baseline.fills != changed.fills


def test_значения_отравленных_баров_заметны_в_прогоне() -> None:
    rows = poison(rows_of(rising()), from_index=0)
    assert all(candle.high == POISON_HIGH for candle in rows)
    assert all(candle.low == POISON_LOW for candle in rows)
    assert all(candle.volume == POISON_VOLUME for candle in rows)

    model = BarCapturingModel()
    run_of(rows, ScriptStrategy(plan=plan_reads_only_closed), model)
    assert model.bars
    assert model.bars[0].high == POISON_HIGH


def test_оценка_портфеля_считается_по_закрытию_последнего_закрытого_бара() -> None:
    strategy = ScriptStrategy(plan=plan_reads_only_closed)
    run_of(poison(rows_of(FLAT), from_index=1), strategy, NoFillModel())

    assert strategy.sightings[0].portfolio.last_closed_price is None
    # бар 0 не отравлен: оценка — его закрытие, а не `close` текущего (отравленного) бара
    assert strategy.sightings[1].portfolio.last_closed_price == Decimal("105")
    assert strategy.sightings[2].portfolio.last_closed_price == POISON_CLOSE
    assert strategy.sightings[1].portfolio.cash == START_CASH
    assert strategy.sightings[1].portfolio.position_lots == 0
