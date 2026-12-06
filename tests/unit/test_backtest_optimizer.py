"""Проверки оптимизатора параметров и walk-forward (`TZ` §11.3, задача `T-505`, срез `R1`).

Ряд свечей общий с остальными проверками бэктеста (`tests/unit/backtest_rows.py`): «тот же ряд»
обязан читаться из одного носителя, а не из второй копии (тот же приём, что `ADR-056` для
индикаторных проверок). Движок и метрики не подменяются: прогон исполняет `run_bars`, показатели
считает `run_metrics`, и второй расчёт внутри слоя был бы ровно тем дефектом, который запрещает
`ADR-061` п. 2.

Две проверки названы строкой «Проверка» задачи `T-505`:

* `test_walkforward_split_integrity` — окна «обучение → проверка» сдвигом вперёд: их не меньше
  пяти, блоки идут подряд, и ни одна свеча ряда не попадает в обе роли;
* `test_fragile_detection` — правило устойчивости: соседние точки сетки отличаются больше чем на
  30 % → «параметры считаются переобученными», а не «подходящие параметры».

Ряд построен так, чтобы дельты закрытий внутри блоков обучения и блоков проверки были разными и
известными тесту: иначе «оценка по окнам проверки» и «оценка по окнам обучения» сошлись бы одним
числом, и требование `§11.3` «итоговая оценка — по совокупности out-of-sample окон» не читалось бы
из чисел прогона.
"""

from __future__ import annotations

import operator
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from decimal import Decimal
from itertools import pairwise
from types import MappingProxyType
from typing import Any, Final, cast
from uuid import UUID

import pytest

from packages.backtest import optimizer
from packages.backtest.engine import BacktestRun, ExecutionPort, StrategyPort, run_bars
from packages.backtest.fill_model import FillModel, FillModelConfig
from packages.backtest.metrics import METRIC_ABSENT_REASONS, MetricsReport, run_metrics
from packages.backtest.optimizer import (
    AGGREGATION_MEAN_OUT_OF_SAMPLE,
    CONTOUR_DEVELOPMENT,
    CONTOUR_PRODUCTION,
    MAX_GRID_POINTS_DEFAULT,
    MAX_NEIGHBOUR_DIFFERENCE_PERCENT,
    MAX_WORKERS_DEVELOPMENT,
    METHOD_TZ_SPELLINGS,
    MIN_STRESS_PERIODS,
    MIN_WALK_FORWARD_WINDOWS,
    ROLE_IN_SAMPLE,
    ROLE_OUT_OF_SAMPLE,
    ROLE_TZ_SPELLINGS,
    RUN_TIME_LIMIT_MINUTES,
    SCORE_ABSENT_REASONS,
    STABILITY_OVERFIT,
    STABILITY_STABLE,
    STABILITY_STATES,
    STABILITY_UNMEASURED,
    STABILITY_UNMEASURED_REASONS,
    DatasetFacts,
    GridAxis,
    ObjectiveSpec,
    OptimizationBudgetError,
    OptimizationRefusalError,
    OptimizationSetupError,
    SearchBudget,
    SearchReport,
    StabilityOutcome,
    StressPeriod,
    StressPeriodsError,
    WalkForwardSplit,
    WalkForwardSplitError,
    grid_points,
    neighbour_indices,
    random_points,
    require_run_time,
    stability_summary,
    walk_forward_search,
    walk_forward_split,
    window_slice,
)
from packages.indicators import Candle
from packages.strategy_engine.contract import StrategyContext, StrategyDecision
from tests.unit.backtest_rows import (
    STRATEGY_ID,
    UID,
    OpenTouchModel,
    ScriptStrategy,
    intent_of,
    nothing,
    rows_of,
    specs_by_close,
)

STEP: Final = timedelta(days=1)
ROWS_COUNT: Final = 37
TRAIN_BARS: Final = 4
TEST_BARS: Final = 3
BLOCK: Final = TRAIN_BARS + TEST_BARS
INITIAL_CASH: Final = Decimal("100000")
ANNUAL: Final = Decimal(252)
#: Объём бара заведомо больше доли, разрешённой модели на одну заявку: доля объёма бара не должна
#: менять числа поиска.
VOLUME: Final = 1000
#: `high`/`low` раздвинуты сильнее, чем максимальный шаг ряда: условие касания лимита `§11.2`
#: обязано выполняться и в блоках с тройным шагом, и в развёрнутых против тренда половинах
#: проверки, иначе заявка не исполнялась бы, а стратегия уходила бы в короткую продажу.
WICK: Final = Decimal(6)

#: Индексы дельт, попадающих в пару «бар решения → бар исполнения» внутри блоков обучения.
TRAIN_PAIR_INDEXES: Final = tuple(index * BLOCK + 1 for index in range(MIN_WALK_FORWARD_WINDOWS))
#: Те же индексы для половин проверки тех же окон.
TEST_PAIR_INDEXES: Final = tuple(
    index * BLOCK + TRAIN_BARS + 1 for index in range(MIN_WALK_FORWARD_WINDOWS)
)


def _row_of(*, overrides: Mapping[int, Decimal]) -> tuple[Decimal, ...]:
    closes = [Decimal(140)]
    for index in range(1, ROWS_COUNT):
        closes.append(closes[-1] + overrides.get(index, Decimal(1)))
    return tuple(closes)


#: Ряд с одним шагом: все окна дают одно число — он нужен там, где важна форма, а не разнос окон.
PLAIN_CLOSES: Final = _row_of(overrides={})
#: Дельта пары обучения — тройка: оценка по обучению отличается от оценки по проверке втрое, и
#: «оценка не по in-sample» читается числом, а не подписью роли.
REGION_CLOSES: Final = _row_of(overrides=dict.fromkeys(TRAIN_PAIR_INDEXES, Decimal(3)))
#: Три половины проверки развёрнуты против тренда: в этих окнах цикл убыточный, и «метрики нет
#: хотя бы в одном окне» — наблюдаемый факт ряда, а не придуманный случай.
MIXED_CLOSES: Final = _row_of(overrides=dict.fromkeys(TEST_PAIR_INDEXES[2:], Decimal(-5)))


@dataclass(frozen=True, slots=True)
class StrategyConfig:
    """Значение оси сетки от вызывающего слоя: слой его не создаёт, не копирует и не разбирает.

    Носителя конфигурации стратегии (`params`, `T-402`) в пакете нет, и оптимизатор его не
    изобретает (`ADR-061` п. 3).
    """

    lots: int
    trading: bool = True
    close_cycle: bool = True
    horizon: str = "any"


def _lots_of(report: SearchReport) -> int:
    """Объём предложенной точки: форму значений оси задаёт вызывающий слой (`ADR-061` п. 3)."""
    return _config_of(report.proposal.point.params).lots


def _config_of(params: Mapping[str, object]) -> StrategyConfig:
    """Значение оси сетки → план теста: имена осей и форму значений задаёт вызывающий слой.

    Один и тот же оптимизатор принимает и ось объектами слоя, и ось целыми числами: имена осей и
    форма значений — дело вызывающего слоя, оптимизатор их не знает (`ADR-061` п. 3).
    """
    raw = params.get("config")
    if isinstance(raw, StrategyConfig):
        return raw
    for value in params.values():
        if isinstance(value, int) and not isinstance(value, bool):
            return StrategyConfig(value)
    raise AssertionError("тест не умеет собирать план по этим параметрам — значит, ось не та")


def _plan(config: StrategyConfig) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """Один завершённый цикл внутри ряда окна: покупка по открытию бара 0, продажа по бару 1.

    Цена берётся из текущего бара, а не из внешней переменной: один и тот же план прогоняется на
    разных окнах, и «заявка на следующем баре» (`TZ` §11.2) обязана оставаться законной в каждом
    окне. Прибыль цикла равна дельте закрытий пары «бар 0 → бар 1» этого окна — ряд построен так,
    что тест знает её заранее.
    """

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if config.trading and context.bar_index == 0:
            return (
                intent_of(
                    side="buy",
                    lots=config.lots,
                    limit_price=context.market.current_bar.open,
                    reason="открытие цикла",
                ),
            )
        if config.trading and config.close_cycle and context.bar_index == 1:
            return (
                intent_of(
                    side="sell",
                    lots=config.lots,
                    limit_price=context.market.current_bar.open,
                    reason="закрытие цикла",
                ),
            )
        return (nothing("намерений нет"),)

    return plan


class CyclePorts:
    """Порты вызывающего слоя: стратегия под параметры точки, модель исполнения — без параметров.

    Каждый вызов создаёт новый экземпляр: и стратегия, и модель ведения журнал одного прогона
    (`ADR-059` п. 10), а проверка «поиск не переиспользует состояние» читается из счётчика
    созданных экземпляров, а не из докстринга.
    """

    def __init__(self, *, model: str = "stub") -> None:
        self.model = model
        self.params_seen: list[Mapping[str, object]] = []
        self.strategies: list[StrategyPort] = []
        self.executions: list[ExecutionPort] = []

    def strategy_for(self, params: Mapping[str, object]) -> StrategyPort:
        self.params_seen.append(params)
        strategy = ScriptStrategy(plan=_plan(_config_of(params)))
        self.strategies.append(strategy)
        return strategy

    def execution_for(self) -> ExecutionPort:
        model: ExecutionPort
        if self.model == "real":
            model = FillModel(
                config=FillModelConfig(
                    commission_flat_bps=0,
                    commission_min_fee=Decimal(0),
                    spread_source="constant_bps",
                    spread_constant_bps=0,
                )
            )
        else:
            model = OpenTouchModel()
        self.executions.append(model)
        return model

    @property
    def created(self) -> int:
        """Сколько экземпляров стратегии создал слой: ровно по одному на прогон."""
        return len(self.strategies)


def _plan_on_bar(
    order_bar: int, *, lots: int
) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """Одна заявка за бар до конца отрезка: исполнение падает на его последний бар.

    Ровно такая геометрия даёт пару «исполнение открывает позицию + принудительный выход» на
    **одном** баре (`ADR-063` п. 1): строка фазы исполнения на этом баре нулевая, а закрываемая
    позиция порождена исполнениями этого же бара.
    """

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == order_bar:
            return (
                intent_of(
                    side="buy",
                    lots=lots,
                    limit_price=context.market.current_bar.open,
                    reason="заявка за бар до границы прекращения торгов",
                ),
            )
        return (nothing("намерений нет"),)

    return plan


class BoundaryCyclePorts(CyclePorts):
    """Порты той же формы, что у поиска, но цикл открывается и закрывается одной свечой.

    Модель боевая (`model="real"`): принудительный выход — вердикт модели исполнения, и подмена
    модели тестовой оболочкой спрята бы ровно тот след, который читает слой метрик.
    """

    def __init__(self, *, order_bar: int) -> None:
        super().__init__(model="real")
        self.order_bar = order_bar

    def strategy_for(self, params: Mapping[str, object]) -> StrategyPort:
        return ScriptStrategy(plan=_plan_on_bar(self.order_bar, lots=_config_of(params).lots))


class CountingPorts(CyclePorts):
    """Порты, которые нельзя вызвать до проверки бюджета: счётчик читает порядок работы слоя."""

    def __init__(self) -> None:
        super().__init__()
        self.attempts = 0

    def strategy_for(self, params: Mapping[str, object]) -> StrategyPort:
        self.attempts += 1
        return super().strategy_for(params)


def _rows(closes: Sequence[Decimal] = PLAIN_CLOSES) -> tuple[Candle, ...]:
    return rows_of(specs_by_close(closes, volume=VOLUME, delta=WICK), step=STEP)


def _dataset(closes: Sequence[Decimal] = PLAIN_CLOSES, *, boundary: bool = False) -> DatasetFacts:
    rows = _rows(closes)
    return DatasetFacts(
        rows=rows,
        instrument_uid=UID,
        interval_length=STEP,
        initial_cash=INITIAL_CASH,
        annual_observations=ANNUAL,
        strategy_id=STRATEGY_ID,
        last_trading_bar_ts=rows[-1].ts if boundary else None,
    )


def _split(row_count: int = ROWS_COUNT) -> WalkForwardSplit:
    return walk_forward_split(
        row_count,
        windows=MIN_WALK_FORWARD_WINDOWS,
        train_bars=TRAIN_BARS,
        test_bars=TEST_BARS,
    )


def _periods(rows: Sequence[Candle]) -> tuple[StressPeriod, ...]:
    """Три стресс-периода внутри ряда: полуоткрытый интервал `[since, until)` (`ADR-061` п. 8)."""
    return (
        StressPeriod(label="движение", since=rows[1].ts, until=rows[5].ts),
        StressPeriod(label="разворот", since=rows[8].ts, until=rows[12].ts),
        StressPeriod(label="концовка", since=rows[-4].ts, until=rows[-1].ts + STEP),
    )


def _config_axis(*values: StrategyConfig) -> tuple[GridAxis, ...]:
    return (GridAxis(name="config", values=values),)


def _lots_axis(*lots: int) -> tuple[GridAxis, ...]:
    return (GridAxis(name="config", values=tuple(StrategyConfig(lot) for lot in lots)),)


def _search(
    *,
    dataset: DatasetFacts | None = None,
    axes: Sequence[GridAxis] | None = None,
    metric: str = "return_total",
    direction: str = "maximize",
    aggregation: str = AGGREGATION_MEAN_OUT_OF_SAMPLE,
    budget: SearchBudget | None = None,
    method: str = "grid",
    sample_count: int | None = None,
    seed: int | None = None,
    periods: Sequence[StressPeriod] | None = None,
    ports: CyclePorts | None = None,
    split: WalkForwardSplit | None = None,
    search_id: str = "search",
    time_probe: Callable[[], Decimal] | None = None,
) -> SearchReport:
    """Поиск с общими входами: всё, что влияет на числа, названо явно, а не значением по умолчанию."""
    facts = dataset if dataset is not None else _dataset()
    return walk_forward_search(
        ports if ports is not None else CyclePorts(),
        facts,
        search_id=search_id,
        axes=axes if axes is not None else _lots_axis(2, 3),
        split=split if split is not None else _split(len(facts.rows)),
        objective=ObjectiveSpec(metric=metric, direction=direction, aggregation=aggregation),
        budget=budget if budget is not None else SearchBudget(contour=CONTOUR_DEVELOPMENT),
        method=method,
        sample_count=sample_count,
        seed=seed,
        periods=periods if periods is not None else _periods(facts.rows),
        time_probe=time_probe,
    )


# --- разделение ряда ---------------------------------------------------------------------


def test_walkforward_split_integrity() -> None:
    """`§11.3`: окон не меньше пяти, сдвиг вперёд, и ни одна свеча не попадает в обе роли.

    Проверка держит четыре факта одним рядом: блоки идут подряд без разрыва и без перекрытия,
    половина проверки начинается сразу за обучением, множества свечей обучения и проверки не
    пересекаются **ни внутри окна, ни между окнами**, а незакрытый хвост ряда назван числом.
    """
    dataset = _dataset()
    split = _split(len(dataset.rows))

    assert len(split.windows) == MIN_WALK_FORWARD_WINDOWS
    assert split.scheme == "walk_forward_shift_forward"
    assert split.row_count == len(dataset.rows)

    trained: set[datetime] = set()
    tested: set[datetime] = set()
    previous_stop = 0
    for window in split.windows:
        assert window.index == previous_stop // BLOCK
        assert window.train_stop == window.test_start
        assert window.train_start == previous_stop
        assert window.train_stop - window.train_start == TRAIN_BARS
        assert window.test_stop - window.test_start == TEST_BARS
        previous_stop = window.test_stop

        train_rows = window_slice(dataset, window, ROLE_IN_SAMPLE)
        test_rows = window_slice(dataset, window, ROLE_OUT_OF_SAMPLE)
        assert len(train_rows) == TRAIN_BARS
        assert len(test_rows) == TEST_BARS
        assert train_rows[-1].ts < test_rows[0].ts
        trained.update(row.ts for row in train_rows)
        tested.update(row.ts for row in test_rows)

    assert not (trained & tested), "свеча ряда попала и в обучение, и в проверку"
    assert len(trained) == TRAIN_BARS * len(split.windows)
    assert len(tested) == TEST_BARS * len(split.windows)
    covered = BLOCK * len(split.windows)
    assert covered + split.uncovered_trailing_bars == len(dataset.rows)
    assert split.uncovered_trailing_bars == len(dataset.rows) - covered


def test_разделение_требует_пять_окон_и_называет_числа_отказа() -> None:
    """Четыре окна — отказ, а не укороченный набор; короткий ряд — отказ с обоими числами."""
    with pytest.raises(WalkForwardSplitError) as fewer:
        walk_forward_split(40, windows=MIN_WALK_FORWARD_WINDOWS - 1, train_bars=4, test_bars=3)
    assert str(MIN_WALK_FORWARD_WINDOWS) in str(fewer.value)
    assert "4" in str(fewer.value)

    required = MIN_WALK_FORWARD_WINDOWS * BLOCK
    short = required - 1
    with pytest.raises(WalkForwardSplitError) as narrow:
        walk_forward_split(short, windows=MIN_WALK_FORWARD_WINDOWS, train_bars=4, test_bars=3)
    message = str(narrow.value)
    assert str(short) in message, "отказ обязан назвать имеющийся размер ряда"
    assert str(required) in message, "отказ обязан назвать нужный размер ряда"


def test_размеры_окон_вне_формы_отказывают_до_построения_геометрии() -> None:
    """Ноль, отрицательное и `bool` — отказ формы (`OptimizationSetupError`), а не геометрия окон."""
    for train_bars, test_bars in ((0, 3), (4, 0), (4, -1), (-2, 3), (True, 3), (4, True)):
        with pytest.raises(OptimizationSetupError):
            walk_forward_split(60, windows=5, train_bars=train_bars, test_bars=test_bars)
    with pytest.raises(OptimizationSetupError):
        walk_forward_split(60, windows=0, train_bars=4, test_bars=3)
    with pytest.raises(OptimizationSetupError):
        walk_forward_split(-1, windows=5, train_bars=4, test_bars=3)


def test_схема_разделения_одна_и_вторая_схема_не_заводится() -> None:
    """Схема, где обучение следующего окна накрывает проверку прежнего, в слое не появляется."""
    with pytest.raises(WalkForwardSplitError):
        walk_forward_split(60, windows=5, train_bars=4, test_bars=3, scheme="walk_forward_anchored")

    base = _split()
    for scheme in ("rolling", "anchored", "walk-forward", ""):
        with pytest.raises(WalkForwardSplitError):
            replace(base, scheme=scheme)


def test_разделение_отвергает_перекрытие_разрыв_чужой_размер_и_враньё_о_хвосте() -> None:
    """Без этих отсечек «окна сдвигом вперёд» снова стали бы подписью, а не фактом.

    Первая же точка поиска получила бы оценку по ряду, который частично знаком стратегии:
    «out-of-sample» выглядел бы честным, а оценка — завышенной.
    """
    base = _split()

    overlap = tuple(
        replace(window, train_start=window.train_start - 1) if index else window
        for index, window in enumerate(base.windows)
    )
    with pytest.raises(WalkForwardSplitError):
        replace(base, windows=overlap)

    gap = tuple(
        replace(window, train_start=window.train_start + 1) if index else window
        for index, window in enumerate(base.windows)
    )
    with pytest.raises(WalkForwardSplitError):
        replace(base, windows=gap)

    short_test = tuple(
        replace(window, test_stop=window.test_stop - 1) if index else window
        for index, window in enumerate(base.windows)
    )
    with pytest.raises(WalkForwardSplitError):
        replace(base, windows=short_test)

    detached = tuple(
        replace(window, train_start=window.train_stop) if index else window
        for index, window in enumerate(base.windows)
    )
    with pytest.raises(WalkForwardSplitError):
        replace(base, windows=detached)

    with pytest.raises(WalkForwardSplitError):
        replace(base, uncovered_trailing_bars=0)

    beyond = replace(base.windows[-1], test_stop=base.windows[-1].test_stop + 20)
    with pytest.raises(WalkForwardSplitError):
        replace(base, uncovered_trailing_bars=0, windows=(*base.windows[:-1], beyond))


def test_роль_окна_вне_перечня_отказывается_а_не_считается_проверкой() -> None:
    """Половина «обучение → проверка» называется двумя именами; третьего имени у слоя нет."""
    dataset = _dataset()
    for role in ("validation", "test", "train", ""):
        with pytest.raises(OptimizationSetupError):
            window_slice(dataset, _split().windows[0], role)
    assert set(ROLE_TZ_SPELLINGS) == {ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE}
    assert sorted(ROLE_TZ_SPELLINGS.values()) == ["обучение", "проверка"]


# --- точки сетки и случайная выборка ------------------------------------------------------


def test_сетка_это_произведение_осей_а_координаты_держатся_рядом_с_параметрами() -> None:
    """«Сосед» — сосед по индексу оси, поэтому координаты печатаются рядом с параметрами точки."""
    axes = (
        GridAxis(name="lots", values=(2, 3)),
        GridAxis(name="horizon", values=("short", "long")),
    )
    points = grid_points(axes)

    assert len(points) == 4
    assert [point.coordinates for point in points] == [(0, 0), (0, 1), (1, 0), (1, 1)]
    assert points[1].params == {"lots": 2, "horizon": "long"}
    assert points[2].params == {"lots": 3, "horizon": "short"}
    for point in points:
        dynamic: Any = point.params
        assert isinstance(dynamic, MappingProxyType), "параметры точки снова изменяемые"
        target: Any = dynamic
        with pytest.raises(TypeError):
            operator.setitem(target, "lots", 9)


def test_оси_сетки_отвергают_пустоту_повторы_значений_и_повторы_имён() -> None:
    """Сетка посчитала бы одну точку дважды, и «число точек» перестало бы быть числом конфигураций."""
    for name in ("", "   "):
        with pytest.raises(OptimizationSetupError):
            GridAxis(name=name, values=(1,))
    with pytest.raises(OptimizationSetupError):
        GridAxis(name="lots", values=())
    with pytest.raises(OptimizationSetupError) as repeated:
        GridAxis(name="lots", values=(2, 3, 2))
    assert "позиции 2" in str(repeated.value)

    with pytest.raises(OptimizationSetupError):
        grid_points(())
    with pytest.raises(OptimizationSetupError) as names:
        grid_points((GridAxis(name="lots", values=(2,)), GridAxis(name="lots", values=(3,))))
    assert "['lots']" in str(names.value)


def test_соседями_считаются_соседи_по_индексу_оси_а_не_близкие_значения() -> None:
    """Диагональ соседом не считается: шаг задаёт порядок значений оси, а не близость объектов."""
    points = grid_points(
        (
            GridAxis(name="a", values=(1, 10, 100)),
            GridAxis(name="b", values=("x", "y")),
        )
    )
    neighbours = neighbour_indices(points)

    assert set(neighbours[0]) == {1, 2}
    assert set(neighbours[1]) == {0, 3}
    assert set(neighbours[5]) == {3, 4}
    assert all(len(set(adjacent)) == len(adjacent) for adjacent in neighbours.values())
    for index, adjacent in neighbours.items():
        for other in adjacent:
            steps = [
                abs(first - second)
                for first, second in zip(
                    points[index].coordinates,
                    points[other].coordinates,
                    strict=True,
                )
            ]
            assert sum(1 for step in steps if step) == 1, (index, other)

    single = neighbour_indices(grid_points(_config_axis(StrategyConfig(2))))
    assert single[0] == ()
    dynamic: Any = neighbours
    assert isinstance(dynamic, MappingProxyType), "перечень соседства снова изменяемый"


def test_случайная_выборка_воспроизводима_по_семени_без_повторов_и_иначе_отказывается() -> None:
    """Одно семя даёт тот же набор и тот же порядок; выборка без повторов, без семени — отказ."""
    axes = (GridAxis(name="lots", values=tuple(range(2, 12))),)

    first = random_points(axes, count=5, seed=7)
    same = random_points(axes, count=5, seed=7)
    other = random_points(axes, count=5, seed=8)

    assert [point.coordinates for point in first] == [point.coordinates for point in same]
    assert len({point.coordinates for point in first}) == 5
    assert {point.coordinates for point in first} <= {
        point.coordinates for point in grid_points(axes)
    }
    assert [point.coordinates for point in other] != [point.coordinates for point in first]
    # Отпечаток выборки: семя задаёт и набор, и порядок. Числа зафиксированы, потому что
    # «тот же seeds — те же точки» без записанного отпечатка не проверяется: подмена шага
    # генератора осталась бы «просто другим порядком» (`ADR-061` п. 9).
    assert [point.coordinates for point in first] == [(9,), (5,), (8,), (7,), (1,)]
    assert [point.coordinates for point in other] == [(4,), (7,), (5,), (8,), (2,)]

    pairs = (
        GridAxis(name="lots", values=(2, 3, 5)),
        GridAxis(name="mode", values=("a", "b", "c", "d")),
    )
    sampled = random_points(pairs, count=4, seed=11)
    assert [point.coordinates for point in sampled] == [(0, 1), (2, 1), (2, 0), (2, 3)]
    assert [(point.params["lots"], point.params["mode"]) for point in sampled] == [
        (2, "b"),
        (5, "b"),
        (5, "a"),
        (5, "d"),
    ]

    with pytest.raises(OptimizationBudgetError) as bigger:
        random_points(axes, count=len(grid_points(axes)) + 1, seed=1)
    assert "10" in str(bigger.value)

    for seed in (-1, True):
        with pytest.raises(OptimizationSetupError):
            random_points(axes, count=2, seed=seed)
    with pytest.raises(OptimizationSetupError):
        random_points(axes, count=0, seed=1)


def test_метод_и_семя_согласованы_а_третьего_метода_не_появляется() -> None:
    """Сетка не имеет семени, случайный поиск обязан назвать и семя, и размер; третьего метода нет."""
    with pytest.raises(OptimizationSetupError):
        _search(method="random", sample_count=2, seed=None)
    with pytest.raises(OptimizationSetupError):
        _search(method="random", sample_count=None, seed=3)
    with pytest.raises(OptimizationSetupError):
        _search(method="grid", sample_count=1)
    with pytest.raises(OptimizationSetupError):
        _search(method="grid", seed=1)
    for method in ("roulette", "оптимизатор", ""):
        with pytest.raises(OptimizationSetupError):
            _search(method=method)
    assert set(METHOD_TZ_SPELLINGS) == {"grid", "random"}


# --- цель, бюджет и время ---------------------------------------------------------------


def test_целью_не_может_быть_имя_которого_нет_в_отчёте_показателей() -> None:
    """Имя цели обязано входить в закрытый набор `§11.2`; само значение цели слой не выбирает."""
    with pytest.raises(OptimizationSetupError) as unknown:
        ObjectiveSpec(metric="total_return", direction="maximize")
    assert "закрытого набора" in str(unknown.value)

    with pytest.raises(OptimizationSetupError):
        ObjectiveSpec(metric="return_total", direction="better")
    with pytest.raises(OptimizationSetupError):
        ObjectiveSpec(metric="return_total", direction="maximize", aggregation="median")
    with pytest.raises(OptimizationSetupError):
        _search(aggregation="worst_window")
    odd_metric: object = 7
    with pytest.raises(OptimizationSetupError):
        # имя показателя приходит из конфигурации вызывающего слоя: нестроковое значение — брак
        # формы, и проверить это обязан сам слой, а не `getattr` внутри отчёта.
        ObjectiveSpec(metric=cast("str", odd_metric), direction="maximize")


def test_бюджет_читает_числа_ТЗ_как_потолок_который_можно_уменьшить_но_не_отменить() -> None:
    """200 точек и 30 минут — потолок `§11.3`; воркеров решает названный контур."""
    production = SearchBudget(contour=CONTOUR_PRODUCTION)
    assert production.max_grid_points == MAX_GRID_POINTS_DEFAULT
    assert production.time_limit_minutes == Decimal(RUN_TIME_LIMIT_MINUTES)
    assert production.workers_limit == 4
    assert SearchBudget(contour=CONTOUR_DEVELOPMENT).workers_limit == MAX_WORKERS_DEVELOPMENT

    with pytest.raises(OptimizationBudgetError) as grid:
        SearchBudget(contour=CONTOUR_DEVELOPMENT, max_grid_points=MAX_GRID_POINTS_DEFAULT + 1)
    assert str(MAX_GRID_POINTS_DEFAULT) in str(grid.value)

    with pytest.raises(OptimizationBudgetError):
        SearchBudget(contour=CONTOUR_PRODUCTION, time_limit_minutes=Decimal(31))
    with pytest.raises(OptimizationBudgetError) as workers:
        SearchBudget(contour=CONTOUR_DEVELOPMENT, max_workers=MAX_WORKERS_DEVELOPMENT + 1)
    assert CONTOUR_DEVELOPMENT in str(workers.value)

    with pytest.raises(OptimizationSetupError):
        SearchBudget(contour="staging")
    with pytest.raises(OptimizationSetupError):
        SearchBudget(contour=CONTOUR_DEVELOPMENT, max_grid_points=0)
    with pytest.raises(OptimizationSetupError):
        SearchBudget(contour=CONTOUR_DEVELOPMENT, time_limit_minutes=Decimal(0))
    with pytest.raises(OptimizationSetupError):
        SearchBudget(contour=CONTOUR_DEVELOPMENT, time_limit_minutes=Decimal("NaN"))
    with pytest.raises(OptimizationSetupError):
        SearchBudget(contour=CONTOUR_DEVELOPMENT, max_workers=0)


def test_время_прогона_меряет_вызывающий_слой_а_слой_его_не_подставляет() -> None:
    """`require_run_time` отказывает на превышении; у самого слоя часов нет (`§13.3` п. 8)."""
    require_run_time(Decimal(12), limit_minutes=Decimal(RUN_TIME_LIMIT_MINUTES))
    with pytest.raises(OptimizationBudgetError) as late:
        require_run_time(Decimal("30.5"), limit_minutes=Decimal(RUN_TIME_LIMIT_MINUTES))
    assert "30.5" in str(late.value)
    assert str(RUN_TIME_LIMIT_MINUTES) in str(late.value)

    with pytest.raises(OptimizationSetupError):
        require_run_time(Decimal(-1), limit_minutes=Decimal(30))
    with pytest.raises(OptimizationSetupError):
        require_run_time(cast("Decimal", 30), limit_minutes=Decimal(30))
    with pytest.raises(OptimizationSetupError):
        require_run_time(Decimal(1), limit_minutes=Decimal("Infinity"))


def test_факт_времени_печатается_в_отчёте_а_превышение_падает_бюджетом() -> None:
    """Без `time_probe` отчёт говорит «не измерялось»; с фактом превышения поиск падает."""
    quiet = _search(search_id="quiet")
    assert quiet.run_time_measured is False
    assert quiet.time_limit_minutes == Decimal(RUN_TIME_LIMIT_MINUTES)
    assert quiet.workers_used == optimizer.LAYER_CONCURRENCY

    measured = _search(search_id="measured", time_probe=lambda: Decimal(1))
    assert measured.run_time_measured is True

    with pytest.raises(OptimizationBudgetError) as late:
        _search(search_id="late", time_probe=lambda: Decimal(45))
    assert "45" in str(late.value)


# --- поиск ------------------------------------------------------------------------------


def test_оценка_точки_среднее_по_окнам_проверки_а_не_по_обучению() -> None:
    """`§11.3`: итоговая оценка — по совокупности out-of-sample окон; in-sample печатается рядом.

    Ряд построен так, что дельта пары «бар решения → бар исполнения» в блоках обучения равна трём,
    а в блоках проверки — одному: оценка по обучению и оценка по проверке различаются втрое, и
    «оценка не по in-sample» читается числом прогона.
    """
    dataset = _dataset(REGION_CLOSES)
    report = _search(dataset=dataset, axes=_lots_axis(2), search_id="oos")
    outcome = report.outcomes[0]

    checked = [item for item in outcome.windows if item.role == ROLE_OUT_OF_SAMPLE]
    sampled = [item for item in outcome.windows if item.role == ROLE_IN_SAMPLE]
    assert len(checked) == len(sampled) == len(report.split.windows)

    outside = sum((item.objective.value or Decimal(0) for item in checked), Decimal(0))
    inside = sum((item.objective.value or Decimal(0) for item in sampled), Decimal(0))
    window_count = Decimal(len(checked))
    assert outcome.score == outside / window_count
    assert inside / window_count == 3 * outcome.score, "ряд не различает блоки обучения и проверки"

    assert [item.role for item in outcome.windows] == [
        role for _ in report.split.windows for role in (ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE)
    ]
    assert report.objective.aggregation == AGGREGATION_MEAN_OUT_OF_SAMPLE

    third = report.split.windows[2]
    check_rows = window_slice(dataset, third, ROLE_OUT_OF_SAMPLE)
    cycle_delta = check_rows[1].close - check_rows[0].close
    assert cycle_delta == Decimal(1)
    assert checked[2].objective.value == Decimal(2) * cycle_delta / INITIAL_CASH


def test_прогонов_два_на_окно_и_каждый_на_новом_экземпляре_порта() -> None:
    """Повторить бары на одном состоянии — значит исполнить их дважды на одном журнале модели."""
    ports = CyclePorts()
    report = _search(ports=ports, search_id="fresh")

    runs_per_point = 2 * len(report.split.windows)
    assert all(len(item.windows) == runs_per_point for item in report.outcomes)
    assert ports.created == report.points_evaluated * runs_per_point + len(report.stress_periods)
    assert len(ports.executions) == ports.created
    assert len({id(item) for item in ports.strategies}) == ports.created
    assert len({id(item) for item in ports.executions}) == ports.created

    labels = [item.run_uid for outcome in report.outcomes for item in outcome.windows]
    assert len(set(labels)) == len(labels)
    assert all(label.startswith(f"{report.search_id}:") for label in labels)
    assert report.grid_points_total == report.points_evaluated == 2


def test_значения_осей_носятся_вызывающим_слоем_и_слоем_не_разбираются() -> None:
    """Носителя `params` стратегии (`T-402`) в пакете нет: точка приходит объектами слоя."""
    first = StrategyConfig(2, horizon="ближний")
    second = StrategyConfig(3, horizon="дальний")
    report = _search(axes=_config_axis(first, second), search_id="carrier")

    assert [dict(item.point.params) for item in report.outcomes] == [
        {"config": first},
        {"config": second},
    ]
    assert report.outcomes[0].point.params["config"] is first
    assert report.outcomes[1].point.params["config"] is second
    assert report.fixed_axes == ()

    fixed = _search(axes=_config_axis(first), search_id="fixed-axis")
    assert fixed.fixed_axes == ("config",)
    assert fixed.grid_points_total == 1


def test_направление_цели_решает_а_при_равенстве_предлагается_ранняя_точка() -> None:
    """maximize и minimize дают разные предложенные точки; порядок при равенстве детерминирован."""
    high = _search(axes=_lots_axis(2, 5, 3), direction="maximize", search_id="max")
    low = _search(axes=_lots_axis(2, 5, 3), direction="minimize", search_id="min")
    assert _lots_of(high) == 5
    assert _lots_of(low) == 2

    twins = _search(
        axes=_config_axis(StrategyConfig(4, horizon="a"), StrategyConfig(4, horizon="b")),
        search_id="twins",
    )
    assert twins.points_evaluated == 2
    assert twins.proposal.point_index == 0
    assert twins.proposal.score == twins.outcomes[1].score
    assert twins.outcomes[0].stability.state == STABILITY_STABLE


def test_агрегата_нет_если_метрики_нет_хотя_бы_в_одном_окне_проверки() -> None:
    """Отсутствие не подменяется нулём и не усредняется по неполному набору окон (`ADR-060` п. 6)."""
    report = _search(
        axes=_config_axis(StrategyConfig(2), StrategyConfig(2, trading=False)),
        metric="average_profit",
        search_id="absent",
    )
    trading, flat = report.outcomes
    assert trading.score is not None
    assert trading.score_absent_reason is None
    assert trading.window_absent_reasons == ()

    assert flat.score is None
    assert flat.score_absent_reason == "OBJECTIVE_METRIC_ABSENT"
    checked = [item for item in flat.windows if item.role == ROLE_OUT_OF_SAMPLE]
    assert len(flat.window_absent_reasons) == len(checked) == len(report.split.windows)
    assert set(flat.window_absent_reasons) <= set(METRIC_ABSENT_REASONS)
    assert all(item.objective.value is None for item in checked)
    assert report.proposal.point_index == trading.point_index
    assert set(SCORE_ABSENT_REASONS) == {"OBJECTIVE_METRIC_ABSENT"}


def test_частичного_набора_окон_не_бывает_ни_в_агрегате_ни_в_предложении() -> None:
    """Если метрики нет хотя бы в одном окне проверки, агрегата нет; если агрегата нет ни у одной
    точки, поиск падает, а не усредняет по неполному набору окон (`ADR-060` п. 6).

    Ряд развёрнут против тренда в трёх половинах проверки: там цикл убыточный, и метрики
    «средний профит» там нет. Точка с такой метрикой оценки не получает вовсе — и выбор из неё
    сделан не был бы, даже если в других окнах число есть.
    """
    dataset = _dataset(MIXED_CLOSES)
    with pytest.raises(OptimizationRefusalError) as error:
        _search(dataset=dataset, axes=_lots_axis(2, 3), metric="average_profit", search_id="mixed")
    message = str(error.value)
    assert "2" in message
    assert "average_profit" in message

    report = _search(dataset=dataset, axes=_lots_axis(2), search_id="mixed-total")
    scored = report.outcomes[0]
    values = [item.objective.value for item in scored.windows if item.role == ROLE_OUT_OF_SAMPLE]
    assert len(values) == MIN_WALK_FORWARD_WINDOWS
    measured = [item for item in values if item is not None]
    assert len(measured) == MIN_WALK_FORWARD_WINDOWS
    assert sum(1 for item in measured if item < Decimal(0)) == (
        len(TEST_PAIR_INDEXES) - 2
    ), "ряд больше не даёт убыточных окон проверки"
    total = sum(measured, Decimal(0))
    assert scored.score == total / Decimal(len(values))
    assert scored.score < Decimal(0), "убыточные окна обязаны входить в среднее, а не выбрасываться"


def test_ни_одна_точка_не_оценена_это_отказ_а_не_пустой_ответ() -> None:
    """`§11.3` требует падения с объяснением: «оптимизатор ничего не предложил» молча — отказ."""
    with pytest.raises(OptimizationRefusalError) as error:
        _search(
            axes=_config_axis(StrategyConfig(2, trading=False), StrategyConfig(4, trading=False)),
            metric="profit_factor",
            search_id="nothing",
        )
    message = str(error.value)
    assert "2" in message
    assert "profit_factor" in message


def test_метрика_в_отчёте_прогона_должна_быть_одна_и_та_же(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Дубликат записи закрытого набора — отказ: «лучшая точка» по двум числам не выбирается."""

    def doubled(
        run: BacktestRun,
        candles: Sequence[Candle],
        *,
        initial_equity: Decimal,
        annual_observations: Decimal,
    ) -> MetricsReport:
        report = run_metrics(
            run, candles, initial_equity=initial_equity, annual_observations=annual_observations
        )
        target = next(item for item in report.scalars if item.name == "return_total")
        return replace(report, scalars=(*report.scalars, target))

    monkeypatch.setattr(optimizer, "run_metrics", doubled)
    with pytest.raises(OptimizationRefusalError) as error:
        _search(search_id="dup")
    assert "2 раз" in str(error.value)


def test_след_прогона_обязан_покрыть_ровно_окно_ряда(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Отсечка окна проверяема следом: прогон, который видел другие свечи, — отказ.

    Без этой сверки «оценка по окну проверки» означала бы «по тому ряду, который стратегия видела
    на самом деле»: укороченный след или обрезанная строка фазы не изменили бы ни одного числа.
    """

    def make_forged(*, trim_bars: bool) -> Callable[..., BacktestRun]:
        """Подмена движка: возвращает прогон, след которого не равен окну ряда."""

        def forged(
            rows: Sequence[Candle],
            *,
            uid: str,
            interval_length: timedelta,
            strategy_id: UUID,
            strategy: StrategyPort,
            execution: ExecutionPort,
            initial_cash: Decimal,
            last_trading_bar_ts: datetime | None,
        ) -> BacktestRun:
            run = run_bars(
                rows,
                uid=uid,
                interval_length=interval_length,
                strategy_id=strategy_id,
                strategy=strategy,
                execution=execution,
                initial_cash=initial_cash,
                last_trading_bar_ts=last_trading_bar_ts,
            )
            if trim_bars:
                return replace(run, bars=run.bars - 1)
            return replace(run, phase_trace=run.phase_trace[:-1])

        return forged

    for trim_bars in (True, False):
        monkeypatch.setattr(optimizer, "run_bars", make_forged(trim_bars=trim_bars))
        with pytest.raises(OptimizationRefusalError) as error:
            _search(search_id="trace")
        assert "след прогона не равен окну ряда" in str(error.value)


def test_след_каждого_прогона_совпадает_с_окном_ряда_которое_ему_дали() -> None:
    """Положительная половина той же отсечки: ряд окна, след и границы прогона сходятся."""
    dataset = _dataset()
    report = _search(dataset=dataset, search_id="trace-ok")
    by_index = {window.index: window for window in report.split.windows}

    for outcome in report.outcomes:
        for item in outcome.windows:
            rows = window_slice(dataset, by_index[item.window_index], item.role)
            assert item.bars == len(rows)
            assert item.first_bar_ts == rows[0].ts
            assert item.last_bar_ts == rows[-1].ts
            assert item.run_uid.startswith(f"trace-ok:{outcome.point_index}:{item.window_index}:")


def test_окна_одной_роли_не_пересекаются_и_покрывают_ряд_без_пропуска() -> None:
    """Пять окон проверки — пять разных отрезков ряда; суммарная длина равна числу окон.

    Иначе «оценка по совокупности out-of-sample окон» считалась бы по одному и тому же отрезку
    дважды, а «минимум пять окон» осталось бы числом в списке.
    """
    dataset = _dataset()
    report = _search(dataset=dataset, axes=_lots_axis(2), search_id="disjoint")
    for role, size in ((ROLE_OUT_OF_SAMPLE, TEST_BARS), (ROLE_IN_SAMPLE, TRAIN_BARS)):
        spans: list[tuple[datetime, datetime]] = [
            (item.first_bar_ts, item.last_bar_ts)
            for outcome in report.outcomes
            for item in outcome.windows
            if item.role == role
        ]
        assert len(spans) == MIN_WALK_FORWARD_WINDOWS
        ordered = sorted(spans)
        for earlier, later in pairwise(ordered):
            assert earlier[1] < later[0], "окна одной роли перекрываются"
        assert sum(end > start for start, end in ordered) == len(ordered)
        covered = sum(len(window_slice(dataset, window, role)) for window in report.split.windows)
        assert covered == size * MIN_WALK_FORWARD_WINDOWS


# --- правило устойчивости ---------------------------------------------------------------


def test_fragile_detection() -> None:
    """Правило `§11.3`: соседние точки отличаются больше чем на 30 % — «параметры переобучены».

    Проверка держит обе половины одним рядом: сетка `lots = 2, 5` даёт отклонения 150 % и 60 % —
    обе точки считаются переобученными; сетка `lots = 10, 11` даёт 10 % и ≈9 % — обе устойчивы.
    Порог — одно число `MAX_NEIGHBOUR_DIFFERENCE_PERCENT`, и оно же напечатано в вердикте каждой
    точки, а состояние называется словом строки `§11.3`, а не кодом предупреждения `§11.4`.
    """
    limit = Decimal(MAX_NEIGHBOUR_DIFFERENCE_PERCENT)

    steady = _search(axes=_lots_axis(10, 11), search_id="steady")
    assert steady.outcomes[0].stability.state == STABILITY_STABLE
    assert steady.outcomes[0].stability.max_difference_percent == Decimal(10)
    assert steady.outcomes[1].stability.state == STABILITY_STABLE
    steady_diff = steady.outcomes[1].stability.max_difference_percent
    assert steady_diff is not None
    assert Decimal(9) < steady_diff < Decimal(10)
    for outcome in steady.outcomes:
        assert outcome.stability.limit_percent == limit
        assert outcome.stability.reasons == ()
    assert stability_summary(steady)[STABILITY_STABLE] == 2
    assert stability_summary(steady)[STABILITY_OVERFIT] == 0

    sharp = _search(axes=_lots_axis(2, 5), search_id="sharp")
    assert sharp.outcomes[0].stability.max_difference_percent == Decimal(150)
    assert sharp.outcomes[1].stability.max_difference_percent == Decimal(60)
    for outcome in sharp.outcomes:
        assert outcome.stability.state == STABILITY_OVERFIT
        assert outcome.stability.max_difference_percent is not None
        assert outcome.stability.max_difference_percent > limit
    assert stability_summary(sharp)[STABILITY_OVERFIT] == 2
    assert set(stability_summary(sharp)) == set(STABILITY_STATES)

    chain = _search(axes=_lots_axis(10, 11, 20), search_id="chain")
    assert [item.stability.state for item in chain.outcomes] == [
        STABILITY_STABLE,
        STABILITY_OVERFIT,
        STABILITY_OVERFIT,
    ]
    assert chain.outcomes[2].stability.max_difference_percent == Decimal(45)
    chain_diff = chain.outcomes[1].stability.max_difference_percent
    assert chain_diff is not None
    assert Decimal(81) < chain_diff < Decimal(82)
    counts = stability_summary(chain)
    assert counts[STABILITY_STABLE] == 1
    assert counts[STABILITY_OVERFIT] == 2
    assert sum(counts.values()) == chain.points_evaluated


def test_нулевое_базовое_значение_не_называется_ни_отклонением_ни_устойчивостью() -> None:
    """Знаменатель — модуль значения базовой точки: при нуле процента нет, и это названо причиной."""
    report = _search(
        axes=_config_axis(StrategyConfig(2, trading=False), StrategyConfig(7, trading=False)),
        metric="trades_completed",
        search_id="zero-base",
    )
    for outcome in report.outcomes:
        assert outcome.score == Decimal(0)
        assert outcome.stability.state == STABILITY_UNMEASURED
        assert outcome.stability.max_difference_percent is None
        assert outcome.stability.reasons == ("BASE_VALUE_ZERO",)
    assert stability_summary(report)[STABILITY_UNMEASURED] == 2
    assert "BASE_VALUE_ZERO" in STABILITY_UNMEASURED_REASONS


def test_отсутствие_метрики_у_соседней_точки_делает_замер_неизмеренным() -> None:
    """Пара «значение / отсутствие» не даёт отклонения: состояние — «не измерено», а не «разницы нет»."""
    report = _search(
        axes=_config_axis(StrategyConfig(2), StrategyConfig(2, trading=False)),
        metric="average_profit",
        search_id="pair-absent",
    )
    for outcome in report.outcomes:
        assert outcome.stability.state == STABILITY_UNMEASURED
        assert outcome.stability.reasons == ("OBJECTIVE_METRIC_ABSENT",)
        assert outcome.stability.max_difference_percent is None
    assert "OBJECTIVE_METRIC_ABSENT" in STABILITY_UNMEASURED_REASONS


def test_у_случайного_поиска_соседних_точек_нет_и_это_названо_причиной() -> None:
    """Выборка не покрывает сетку: «соседние точки сетки» для неё не определены (`ADR-061` п. 5)."""
    axes = (GridAxis(name="lots", values=tuple(range(2, 10))),)
    report = _search(axes=axes, method="random", sample_count=3, seed=5, search_id="random-verdict")

    assert report.seed == 5
    assert report.points_evaluated == 3
    assert report.grid_points_total == len(grid_points(axes))
    for outcome in report.outcomes:
        assert outcome.score is not None
        assert outcome.stability.state == STABILITY_UNMEASURED
        assert outcome.stability.reasons == ("NEIGHBOURS_NOT_DEFINED_BY_SAMPLE",)
        assert outcome.stability.neighbours == ()


def test_одна_точка_сетки_не_выглядит_устойчивой() -> None:
    """Сете из одной точки не с чем сравнивать: вердикт — «не измерено» с причиной, а не «устойчиво»."""
    report = _search(axes=_lots_axis(4), search_id="single")
    outcome = report.outcomes[0]
    assert outcome.score is not None
    assert outcome.stability.state == STABILITY_UNMEASURED
    assert outcome.stability.reasons == ("SINGLE_POINT_GRID",)
    assert stability_summary(report)[STABILITY_UNMEASURED] == 1


def test_вердикт_устойчивости_не_собирается_из_чего_попало() -> None:
    """Четыре несогласованных вердикта красны: состояние вне перечня, «не измерено» без причины,
    «устойчиво» без измеренного числа, причина вне закрытого перечня."""
    sample = _search(axes=_lots_axis(2), search_id="invariants").outcomes[0]

    def broken(
        *,
        state: str = STABILITY_STABLE,
        max_difference_percent: Decimal | None = Decimal(10),
        reasons: tuple[str, ...] = (),
    ) -> StabilityOutcome:
        return StabilityOutcome(
            state=state,
            limit_percent=Decimal(MAX_NEIGHBOUR_DIFFERENCE_PERCENT),
            max_difference_percent=max_difference_percent,
            neighbours=(1,),
            reasons=reasons,
        )

    with pytest.raises(OptimizationSetupError):
        replace(sample, stability=broken(state="loose"))
    with pytest.raises(OptimizationSetupError):
        replace(
            sample,
            stability=broken(state=STABILITY_UNMEASURED, max_difference_percent=None, reasons=()),
        )
    with pytest.raises(OptimizationSetupError):
        replace(sample, stability=broken(max_difference_percent=None))
    with pytest.raises(OptimizationSetupError):
        replace(sample, stability=broken(reasons=("NOT_MEASURED_SOMETHING",)))


def test_счётчик_состояний_включает_неизмеренное_и_не_выдумывает_девятое() -> None:
    """`stability_summary` печатает все три состояния: частичный замер не выглядит устойчивостью."""
    report = _search(axes=_lots_axis(2, 3), search_id="summary")
    counts = stability_summary(report)
    assert set(counts) == set(STABILITY_STATES)
    assert sum(counts.values()) == report.points_evaluated

    mixed = _search(
        axes=_config_axis(StrategyConfig(2), StrategyConfig(2, trading=False)),
        metric="average_profit",
        search_id="mixed-summary",
    )
    assert stability_summary(mixed)[STABILITY_UNMEASURED] == 2
    dynamic: Any = stability_summary(mixed)
    assert isinstance(dynamic, MappingProxyType), "счётчик состояний снова изменяемый"


# --- стресс-периоды ----------------------------------------------------------------------


def test_стресс_периодов_не_меньше_трёх_а_метки_не_повторяются() -> None:
    """`§11.3` требует отчёт «что бы случилось» для любой предложенной конфигурации: двух периодов
    мало, а одинаковая метка делает отчёт неразличимым."""
    dataset = _dataset()
    rows = dataset.rows
    with pytest.raises(StressPeriodsError) as few:
        _search(dataset=dataset, periods=_periods(rows)[: MIN_STRESS_PERIODS - 1], search_id="few")
    assert str(MIN_STRESS_PERIODS) in str(few.value)

    repeated = (
        StressPeriod(label="a", since=rows[1].ts, until=rows[4].ts),
        StressPeriod(label="a", since=rows[5].ts, until=rows[7].ts),
        StressPeriod(label="b", since=rows[8].ts, until=rows[10].ts),
    )
    with pytest.raises(StressPeriodsError) as twice:
        _search(dataset=dataset, periods=repeated, search_id="repeat")
    assert "['a']" in str(twice.value)


def test_стресс_прогон_берёт_предложенную_конфигурацию_и_полный_отчёт_показателей() -> None:
    """«Что бы случилось»: ряд периода, прогон предложенной точки и весь набор метрик целиком."""
    ports = CyclePorts()
    dataset = _dataset(PLAIN_CLOSES)
    report = _search(ports=ports, dataset=dataset, axes=_lots_axis(2, 6), search_id="stress")
    assert _lots_of(report) == 6
    assert len(report.stress_periods) == MIN_STRESS_PERIODS

    runs_per_point = 2 * len(report.split.windows)
    assert ports.created == report.points_evaluated * runs_per_point + MIN_STRESS_PERIODS
    for item, period in zip(report.stress_periods, _periods(dataset.rows), strict=True):
        assert item.label == period.label
        assert item.since == period.since
        assert item.until == period.until
        assert item.run_uid == f"{report.search_id}:proposal:stress:{period.label}"
        rows = [row for row in dataset.rows if period.since <= row.ts < period.until]
        assert item.bars == len(rows) >= 2
        assert item.objective.name == report.objective.metric
        assert item.objective.value is not None

    # Последние обращения портов — стресс-прогоны, и им достались параметры предложенной точки.
    assert ports.params_seen[-MIN_STRESS_PERIODS:] == [report.proposal.point.params] * 3
    proposal = _config_of(report.proposal.point.params)
    assert proposal.lots == 6, "стресс-прогоны обязаны идти по предложенной точке, а не по худшей"


def test_ряд_стресс_периода_не_может_быть_пустым() -> None:
    """Период вне ряда — отказ: пустой прогон нельзя назвать стресс-проверкой «что бы случилось»."""
    dataset = _dataset()
    rows = dataset.rows
    empty = StressPeriod(label="пусто", since=rows[-1].ts + STEP, until=rows[-1].ts + 5 * STEP)
    with pytest.raises(StressPeriodsError) as error:
        _search(dataset=dataset, periods=(*_periods(rows)[:2], empty), search_id="empty")
    assert "ни одной свечи" in str(error.value)

    with pytest.raises(StressPeriodsError):
        StressPeriod(label="переворот", since=rows[5].ts, until=rows[1].ts)
    with pytest.raises(StressPeriodsError):
        StressPeriod(label="пустой интервал", since=rows[5].ts, until=rows[5].ts)
    with pytest.raises(StressPeriodsError):
        StressPeriod(label="   ", since=rows[1].ts, until=rows[5].ts)


def test_граница_прекращения_торгов_достаётся_только_прогону_который_ей_кончается() -> None:
    """Граница делистинга — факт ряда: движок принимает её ровно на последней свече (`ADR-059` п. 6).

    Передать её всем прогонам — значит попросить движок закрыть позицию там, где торговля ещё
    идёт; промолчать — значит лишить стресс-прогон ответа на вопрос «что случилось в конце
    истории». Поэтому флаг печатается у каждого прогона отдельно.
    """
    closed = _search(
        dataset=_dataset(PLAIN_CLOSES, boundary=True),
        axes=_lots_axis(2),
        ports=CyclePorts(model="real"),
        search_id="boundary-flat",
    )
    assert not any(
        item.boundary_applied for item in closed.proposal.windows
    ), "окно, которое не кончается границей ряда, получило границу прекращения торгов"
    by_label = {item.label: item for item in closed.stress_periods}
    assert by_label["концовка"].boundary_applied is True
    assert by_label["движение"].boundary_applied is False
    assert by_label["разворот"].boundary_applied is False

    held = _search(
        dataset=_dataset(PLAIN_CLOSES, boundary=True),
        axes=(GridAxis(name="config", values=(StrategyConfig(2, close_cycle=False),)),),
        ports=CyclePorts(model="real"),
        search_id="boundary-open",
    )
    last_period = held.stress_periods[-1]
    assert last_period.boundary_applied is True
    assert last_period.objective.value is not None
    closed_cycles = next(
        item for item in last_period.report.scalars if item.name == "trades_completed"
    )
    assert closed_cycles.value == Decimal(
        1
    ), "на границе прекращения торгов позиция обязана закрыться с пометкой `forced_exit`"

    with pytest.raises(OptimizationSetupError):
        replace(
            _dataset(PLAIN_CLOSES, boundary=True),
            last_trading_bar_ts=_rows()[1].ts,
        )


def test_стресс_прогон_на_границе_рядов_закрывает_позицию_своего_бара() -> None:
    """Пара «открытие позиции + принудительный выход» на одном баре поиск не рвёт (`ADR-063` п. 1).

    Граница прекращения торгов лежит на последней свече ряда, а окна поиска до неё не доходят:
    прогон с границей здесь — ровно стресс-период «концовка». Его ряд кончается границей, заявка
    снята за бар до конца отрезка, поэтому исполнение открывает позицию на том же баре, которым
    движок её и закрывает пометкой `forced_exit`. Прежний слой метрик выводил сторону закрытия из
    строки фазы исполнения — то есть из позиции ДО баровых исполнений — и отвергал такой законный
    прогон как «выход при нулевой позиции». Отказов слой поиска не перехватывает, поэтому обрывался
    весь поиск: отчёта не было ни на каком числе точек (замер — `docs/HANDOFF.md §1.130`).
    """
    report = _search(
        dataset=_dataset(PLAIN_CLOSES, boundary=True),
        axes=_lots_axis(2, 3),
        ports=BoundaryCyclePorts(order_bar=2),
        search_id="adr063-stress",
    )

    assert not any(
        item.boundary_applied for item in report.proposal.windows
    ), "окно поиска кончается границей прекращения торгов, хотя ряд длиннее окон поиска"
    tail = report.stress_periods[-1]
    assert tail.boundary_applied is True, "стресс-период «концовка» не получил границу ряда"
    closed = next(item for item in tail.report.scalars if item.name == "trades_completed")
    assert closed.value == Decimal(
        1
    ), "принудительный выход на баре открытия позиции не посчитан завершённой сделкой"
    assert all(
        item.score is not None for item in report.outcomes
    ), "точка сетки осталась без значения цели: поиск потерял точку вместо отказа чужого слоя"


def test_окно_проверки_кончается_границей_рядов_точка_с_выходом_оценена() -> None:
    """Тот же след на **окне** поиска: ряд ровно кратен окнам, граница — на последнем баре.

    Ряд из 37 свечей оставляет границе только стресс-прогон; ряд из `окон × блоков` свечей кончается
    границей вместе с последним окном проверки, и там прежний код обрывал поиск на последнем окне
    второй точки, не дошедши до предложения и стресс-периодов (`ADR-063` п. 1, `ADR-061` §11).
    """
    exact_rows = MIN_WALK_FORWARD_WINDOWS * BLOCK
    report = _search(
        dataset=_dataset(PLAIN_CLOSES[:exact_rows], boundary=True),
        axes=_lots_axis(2, 3),
        ports=BoundaryCyclePorts(order_bar=1),
        search_id="adr063-window",
    )

    flags = [
        (item.window_index, item.role) for item in report.proposal.windows if item.boundary_applied
    ]
    assert flags == [
        (MIN_WALK_FORWARD_WINDOWS - 1, ROLE_OUT_OF_SAMPLE)
    ], f"граница прекращения торгов приложена не там, где ряд кончается: {flags}"
    assert report.grid_points_total == 2, "сетка из двух значений оси — не два прогона поиска"
    assert report.points_evaluated == 2, "поиск оценил не все точки сетки"
    assert all(
        item.score is not None for item in report.outcomes
    ), "окно проверки с принудительным выходом на баре исполнения осталось без значения цели"


# --- форма входа и отказа ----------------------------------------------------------------


def test_порт_стратегии_и_порт_исполнения_проверяются_по_ответу_а_не_по_обещанию() -> None:
    """Объект без `decide` / без `execute` — отказ конфигурации, а не отказ прогона."""

    class NoDecide:
        pass

    class NoExecute:
        pass

    class BadStrategyPorts(CyclePorts):
        def strategy_for(self, params: Mapping[str, object]) -> StrategyPort:
            del params
            return cast("StrategyPort", NoDecide())

    class BadExecutionPorts(CyclePorts):
        def execution_for(self) -> ExecutionPort:
            return cast("ExecutionPort", NoExecute())

    for ports, mark in ((BadStrategyPorts(), "decide"), (BadExecutionPorts(), "execute")):
        with pytest.raises(OptimizationSetupError) as error:
            _search(ports=ports, search_id="bad-ports")
        assert mark in str(error.value)


def test_форма_датасета_проверяется_до_первого_прогона() -> None:
    """Пустой ряд, чужой идентификатор и неупорядоченный ряд отвергаются до обращений к движку."""
    rows = _rows()
    for changes in (
        {"rows": ()},
        {"instrument_uid": "   "},
        {"interval_length": timedelta(0)},
        {"initial_cash": Decimal(0)},
        {"annual_observations": Decimal(-1)},
        {"strategy_id": "не-uuid"},
    ):
        with pytest.raises(OptimizationSetupError):
            replace(_dataset(), **changes)

    for broken in ((rows[1], rows[0], *rows[2:]), (rows[0], rows[0], *rows[2:])):
        with pytest.raises(OptimizationSetupError) as error:
            replace(_dataset(), rows=broken)
        assert "не упорядочен" in str(error.value)


def test_разделение_и_датасет_должны_относиться_к_одному_ряду() -> None:
    """Разделение на другом ряду — отказ до прогонов: иначе окна идут не по тому ряду."""
    with pytest.raises(WalkForwardSplitError):
        _search(dataset=_dataset(), split=_split(ROWS_COUNT + 3), search_id="mismatch")
    with pytest.raises(WalkForwardSplitError):
        _search(dataset=_dataset(), split=_split(ROWS_COUNT - 2), search_id="mismatch-short")
    with pytest.raises(OptimizationSetupError):
        _search(search_id="   ")


def test_отчётом_не_может_быть_несогласованный_набор_точек() -> None:
    """Семь несогласованных отчётов красны: число точек, чужая предложенная точка, семя не к
    методу, усечённый стресс-отчёт, лишние воркеры, лимит времени больше числа ТЗ и пустой набор."""
    report = _search(search_id="report")

    with pytest.raises(OptimizationSetupError):
        replace(report, points_evaluated=report.points_evaluated + 1)
    with pytest.raises(OptimizationSetupError):
        replace(report, proposal=replace(report.proposal, point_index=99))
    with pytest.raises(OptimizationSetupError):
        replace(report, seed=3)
    with pytest.raises(OptimizationSetupError):
        replace(report, method="random")
    with pytest.raises(StressPeriodsError):
        replace(report, stress_periods=report.stress_periods[:1])
    with pytest.raises(OptimizationBudgetError):
        replace(report, workers_used=MAX_WORKERS_DEVELOPMENT + 1)
    with pytest.raises(OptimizationBudgetError):
        replace(report, time_limit_minutes=Decimal(RUN_TIME_LIMIT_MINUTES + 1))
    with pytest.raises(OptimizationRefusalError):
        replace(report, outcomes=())


def test_повторный_поиск_на_том_же_ряду_и_тех_же_портах_даёт_тот_же_результат() -> None:
    """`§13.3` п. 8: детерминизм — свойство слоя, а не удача конкретного запуска."""
    first = _search(search_id="same", axes=_lots_axis(2, 3, 5))
    second = _search(search_id="same", axes=_lots_axis(2, 3, 5))

    assert [item.score for item in first.outcomes] == [item.score for item in second.outcomes]
    assert [item.stability.state for item in first.outcomes] == [
        item.stability.state for item in second.outcomes
    ]
    assert first.proposal.point.params == second.proposal.point.params
    assert [item.run_uid for item in first.stress_periods] == [
        item.run_uid for item in second.stress_periods
    ]
    assert [(item.objective.value, item.bars) for item in first.proposal.windows] == [
        (item.objective.value, item.bars) for item in second.proposal.windows
    ]

    axes = (GridAxis(name="lots", values=(2, 3, 5, 7, 11, 13)),)
    sampled = [
        _search(axes=axes, method="random", sample_count=4, seed=11, search_id="same-seed")
        for _ in range(2)
    ]
    assert [item.point.coordinates for item in sampled[0].outcomes] == [
        item.point.coordinates for item in sampled[1].outcomes
    ]
    assert [item.point.coordinates for item in sampled[0].outcomes] != [
        point.coordinates for point in grid_points(axes)
    ][:4]


def test_числа_и_написания_ТЗ_стоят_в_слое_одним_числом_на_каждое_требование() -> None:
    """5 окон, 30 %, 200 точек, 2/4 воркера, 30 минут, 3 периода — имена читаются из модуля."""
    assert optimizer.MIN_WALK_FORWARD_WINDOWS == 5
    assert optimizer.MAX_NEIGHBOUR_DIFFERENCE_PERCENT == 30
    assert optimizer.MAX_GRID_POINTS_DEFAULT == 200
    assert optimizer.MAX_WORKERS_BY_CONTOUR[CONTOUR_DEVELOPMENT] == 2
    assert optimizer.MAX_WORKERS_BY_CONTOUR[CONTOUR_PRODUCTION] == 4
    assert optimizer.RUN_TIME_LIMIT_MINUTES == 30
    assert optimizer.MIN_STRESS_PERIODS == 3
    assert optimizer.LAYER_CONCURRENCY == 1
    assert sorted(METHOD_TZ_SPELLINGS.values()) == ["сетка", "случайный поиск"]
    assert optimizer.MEMORY_BUDGET_NOTE.count("§11.3") == 1

    dynamic: Any = optimizer.MAX_WORKERS_BY_CONTOUR
    assert isinstance(dynamic, MappingProxyType), "перечень контуров больше не неизменяемый"
    target: Any = dynamic
    with pytest.raises(TypeError):
        operator.setitem(target, "staging", 8)

    outcome = _search(axes=_lots_axis(2), search_id="numbers").outcomes[0]
    assert len(_split().windows) == optimizer.MIN_WALK_FORWARD_WINDOWS
    assert outcome.stability.limit_percent == Decimal(optimizer.MAX_NEIGHBOUR_DIFFERENCE_PERCENT)


def test_потолок_точек_проверяется_до_прогонов_и_не_усекает_сетку() -> None:
    """Бюджет из трёх точек при потолке два — отказ, и ни одна точка не исполнена."""
    ports = CountingPorts()
    with pytest.raises(OptimizationBudgetError) as error:
        _search(
            axes=_lots_axis(2, 3, 4),
            budget=SearchBudget(contour=CONTOUR_DEVELOPMENT, max_grid_points=2),
            ports=ports,
            search_id="budget",
        )
    assert "3" in str(error.value)
    assert "2" in str(error.value)
    assert ports.attempts == 0
    assert ports.created == 0


# --- отдельные отсечки, пойманные матрицей подмен (`ADR-061` п. 2, 4, 7, 8) ----------------


def _neighbours(report: SearchReport, index: int) -> tuple[int, ...]:
    """Соседние точки той же сетки: их номера печатает вердикт самой точки."""
    for outcome in report.outcomes:
        if outcome.point_index == index:
            return outcome.stability.neighbours
    raise AssertionError(f"точки {index} нет в отчёте поиска")


def test_метрики_цели_не_может_быть_в_отчёте_ни_разу(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ни одной записи цели — тоже отказ слоя, а не `IndexError` внутри чужого кода.

    Подмена сняла единственную запись метрики из отчёта: слой обязан отказать своим классом с
    числом «0 раз», иначе «оптимизатор ничего не предложил» выглядел бы падением метрик, а не
    отказом поиска (`ADR-061` п. 2).
    """

    def stripped(
        run: BacktestRun,
        candles: Sequence[Candle],
        *,
        initial_equity: Decimal,
        annual_observations: Decimal,
    ) -> MetricsReport:
        report = run_metrics(
            run, candles, initial_equity=initial_equity, annual_observations=annual_observations
        )
        return replace(
            report,
            scalars=tuple(item for item in report.scalars if item.name != "return_total"),
        )

    monkeypatch.setattr(optimizer, "run_metrics", stripped)
    with pytest.raises(OptimizationRefusalError) as error:
        _search(search_id="absent")
    assert "0 раз" in str(error.value)


def test_число_баров_прогона_и_границы_следа_отсекаются_раздельно(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Две отсечки окна работают независимо: прогон по другому ряду и прогон со сдвинутыми метками.

    Укороченный след ловит проверка числа строк фаз. Здесь же подмены держат «число баров прогона
    равно числу свечей окна» (`short_rows`) и «первая и последняя метка следа равны границам окна»
    (`shifted_ts`): во втором случае все счётчики сходятся, и без проверки границ «оценка по окну
    проверки» осталась бы подписью (`ADR-061` п. 4).
    """

    def make_forged(*, mode: str) -> Callable[..., BacktestRun]:
        def forged(
            rows: Sequence[Candle],
            *,
            uid: str,
            interval_length: timedelta,
            strategy_id: UUID,
            strategy: StrategyPort,
            execution: ExecutionPort,
            initial_cash: Decimal,
            last_trading_bar_ts: datetime | None,
        ) -> BacktestRun:
            seen = rows[:-1] if mode == "short_rows" else rows
            run = run_bars(
                seen,
                uid=uid,
                interval_length=interval_length,
                strategy_id=strategy_id,
                strategy=strategy,
                execution=execution,
                initial_cash=initial_cash,
                last_trading_bar_ts=last_trading_bar_ts,
            )
            if mode == "short_rows":
                return run
            return replace(
                run,
                phase_trace=tuple(
                    replace(record, bar_ts=record.bar_ts + interval_length)
                    for record in run.phase_trace
                ),
            )

        return forged

    expected = {
        "short_rows": "не равен окну ряда",
        "shifted_ts": "границы следа не равны",
    }
    for mode, fragment in expected.items():
        monkeypatch.setattr(optimizer, "run_bars", make_forged(mode=mode))
        with pytest.raises(OptimizationRefusalError) as error:
            _search(search_id=f"geom-{mode}")
        assert fragment in str(error.value)


def test_знаменатель_правила_устойчивости_модуль_базы_а_не_её_знак() -> None:
    """Убыточная базовая точка: сосед «лучше» — это отклонение 33 %, а не «−33 %».

    Ряд MIXED_CLOSES даёт две убыточные точки, и у одной из них соседний результат меньше по
    убытку. Деление на само значение базы (без модуля) дало бы отрицательное «отклонение»,
    которое никогда не больше порога: точка с размахом в треть от базы получила бы вердикт
    «устойчива», а переобученные параметры выглядели бы подходящими (`ADR-061` п. 7).
    """
    dataset = _dataset(MIXED_CLOSES)
    report = _search(dataset=dataset, search_id="negative-base")
    scores: dict[int, Decimal] = {}
    for outcome in report.outcomes:
        if outcome.score is not None:
            scores[outcome.point_index] = outcome.score
    assert scores, "поиск без значений цели не доходит до вердикта устойчивости"
    losing = [index for index, value in scores.items() if value < Decimal(0)]
    assert losing, "ряд обязан давать хотя бы одну убыточную точку цели"

    target = min(
        (
            index
            for index in losing
            if any(
                scores.get(other, Decimal(0)) > scores[index]
                for other in _neighbours(report, index)
            )
        ),
        default=None,
    )
    assert target is not None, "нужна убыточная точка, у которой соседний результат лучше"
    base = scores[target]
    target_outcome = next(outcome for outcome in report.outcomes if outcome.point_index == target)

    better = [
        value
        for other in _neighbours(report, target)
        if (value := scores.get(other)) is not None and value > base
    ]
    expected = max(abs(value - base) / abs(base) * Decimal(100) for value in better)

    assert target_outcome.stability.state == STABILITY_OVERFIT
    assert target_outcome.stability.max_difference_percent == expected
    assert target_outcome.stability.max_difference_percent is not None
    assert target_outcome.stability.max_difference_percent > Decimal(0)
    assert target_outcome.stability.max_difference_percent > Decimal(
        MAX_NEIGHBOUR_DIFFERENCE_PERCENT
    )


def test_отказ_из_за_стресс_периодов_происходит_до_первого_прогона() -> None:
    """Двух стресс-периодов мало: отказ звучит до прогонов, а не после них.

    Без ранней проверки слой исполнил бы всю сетку, а потом отказался отдать отчёт «что бы
    случилось»: бюджет потрачен, доказательства нет (`§11.3`: при превышении — задача падает с
    объяснением) (`ADR-061` п. 8).
    """
    dataset = _dataset()
    ports = CountingPorts()
    with pytest.raises(StressPeriodsError) as error:
        _search(
            dataset=dataset,
            periods=_periods(dataset.rows)[: MIN_STRESS_PERIODS - 1],
            ports=ports,
            search_id="early-refusal",
        )
    assert str(MIN_STRESS_PERIODS) in str(error.value)
    assert ports.attempts == 0
    assert ports.created == 0
