"""Планировщик прогонов поверх манифеста датасета (`T-505` срез `R3`, `ADR-088`, `TZ` §11.3).

Проверки делятся на четыре набора:

- **ряд манифеста разворачивается в моменты и сжимается обратно** — обратимость сверяется целиком,
  а семь причин отказа (`GRID_REFUSAL_REASONS`) достижимы по одной на причину; три из них —
  находки этого среза: число строк, не равное «позиций интервала минус пропущенные бары», границы
  ряда вне сетки интервала и шаг разрыва, не сверенный с моментами пары (до этого слоя все три
  декодировались зелёным);
- **отрезок ряда называется ролью, подписью и разрывами** — два независимых счёта числа свечей,
  разрыв внутри и разрыв на границе, закрытый перечень ролей и разбираемая обратно подпись;
- **план совпадает со слоями, которые его исполнят** — окна плана равны срезам
  `optimizer.window_slice`, точки плана равны `grid_points`/`random_points`, а число прогонов
  считается двумя счётами;
- **бюджет, стресс-периоды и лимит времени названы до прогона** — потолок `§11.3` читается до
  вызова носителя точек, трёх периодов меньше быть не может, а планировщик не объявляет, что лимит
  времени соблюдён: у него нет часов.

Ряд собирается из `tests/unit/backtest_rows.py` — тех же моментов, что у движка, метрик,
оптимизатора и манифеста (`ADR-086`): второго описания свечи в проверках нет намеренно. Ни одного
прогона здесь не исполняется: порта стратегии и порта модели исполнения в этом срезе нет
(`ADR-088` п. 9), и план нельзя выдать за результат.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Final

import pytest

from packages.backtest import optimizer
from packages.backtest.datasets import (
    DatasetFacts,
    DatasetGap,
    DatasetManifest,
    DatasetRange,
    DatasetRow,
    build_manifest,
)
from packages.backtest.optimizer import (
    CONTOUR_DEVELOPMENT,
    MAX_GRID_POINTS_DEFAULT,
    MIN_STRESS_PERIODS,
    MIN_WALK_FORWARD_WINDOWS,
    ROLE_IN_SAMPLE,
    ROLE_OUT_OF_SAMPLE,
    StressPeriodsError,
    WalkForwardSplit,
    WalkForwardSplitError,
)
from packages.backtest.phases import BacktestSetupError
from packages.backtest.run_planner import (
    GRID_REFUSAL_REASONS,
    LABEL_DELIMITERS,
    PLAN_TIME_NOTE,
    SEGMENT_ROLE_STRESS,
    SEGMENT_ROLES,
    SEGMENT_SUMMARY_KEYS,
    DeclaredGrid,
    DeclaredGridError,
    PlanBudgetError,
    PlannedSegment,
    PlanSetupError,
    PlanStressError,
    RunPlan,
    RunPlanError,
    declared_grid,
    plan_runs,
)
from packages.indicators import Candle
from tests.unit.backtest_rows import INTERVAL, INTERVAL_NAME, STRATEGY_ID, T0, UID

#: Позиций интервала в покрытии и бары, которых в покрытии нет: разрывы читает `history_gaps`,
#: а не выводом по длине ряда (`ADR-086` п. 5).
SPAN_POSITIONS: Final = 40
MISSING_POSITIONS: Final = frozenset({7, 20, 21})

INITIAL_CASH: Final = Decimal("100000")
ANNUAL: Final = Decimal(252)

DATASET_UID: Final = "ds-planner-01"
TRAIN_BARS: Final = 4
TEST_BARS: Final = 3
METRIC: Final = "return_total"
AXIS_VALUES: Final = (2, 3, 4)


def _moments(
    positions: int = SPAN_POSITIONS, *, missing: frozenset[int] = MISSING_POSITIONS
) -> list[datetime]:
    return [T0 + position * INTERVAL for position in range(positions) if position not in missing]


def _dataset_rows(
    positions: int = SPAN_POSITIONS, *, missing: frozenset[int] = MISSING_POSITIONS
) -> tuple[DatasetRow, ...]:
    return tuple(
        DatasetRow(
            instrument_uid=UID,
            candle=Candle(
                interval=INTERVAL_NAME,
                ts=moment,
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=Decimal("105"),
                volume=50,
                is_complete=True,
            ),
        )
        for moment in _moments(positions, missing=missing)
    )


def _manifest(
    positions: int = SPAN_POSITIONS, *, missing: frozenset[int] = MISSING_POSITIONS
) -> DatasetManifest:
    return build_manifest(
        dataset_uid=DATASET_UID,
        dataset_name="ряд планировщика",
        created_at=T0,
        extract_version="v1",
        source="mock-exchange",
        rows=_dataset_rows(positions, missing=missing),
        interval_lengths={INTERVAL_NAME: INTERVAL},
    )


def _coverage_of(manifest: DatasetManifest) -> DatasetRange:
    return manifest.facts.ranges[0]


def _gap_of(manifest: DatasetManifest, index: int = 0) -> DatasetGap:
    return manifest.facts.gaps[index]


def _doctored(manifest: DatasetManifest, gaps: tuple[DatasetGap, ...]) -> DatasetManifest:
    """Манифест с подменёнными записями о разрывах: форму он проходит, а ряд — нет.

    Подмена держится в пределах `datasets.py` намеренно: слой сверяет **форму** записей
    (`missing_bars = step_intervals − 1`, сортировку, принадлежность ряду), но не соседство границ
    разрыва с свечами ряда и не то, что разброс моментов пары равен объявленному шагу.
    """
    return replace(
        manifest,
        facts=DatasetFacts(
            ranges=manifest.facts.ranges,
            gaps=gaps,
            rows_sha256=manifest.rows_sha256,
        ),
    )


def _axes(*values: object) -> tuple[optimizer.GridAxis, ...]:
    chosen = values if values else AXIS_VALUES
    return (optimizer.GridAxis(name="lot", values=chosen),)


def _wide_axes() -> tuple[optimizer.GridAxis, ...]:
    return _axes(*range(1, MAX_GRID_POINTS_DEFAULT + 2))


def _objective() -> optimizer.ObjectiveSpec:
    return optimizer.ObjectiveSpec(metric=METRIC, direction="maximize")


def _periods(*, tail: bool = False) -> tuple[optimizer.StressPeriod, ...]:
    """Три периода внутри ряда; `tail=True` — третий выходит за покрытие (срезанный отрезок)."""
    third = (
        optimizer.StressPeriod(
            label="хвостовой", since=T0 + 36 * INTERVAL, until=T0 + 44 * INTERVAL
        )
        if tail
        else optimizer.StressPeriod(
            label="рабочий", since=T0 + 34 * INTERVAL, until=T0 + 38 * INTERVAL
        )
    )
    return (
        optimizer.StressPeriod(label="движение", since=T0 + 2 * INTERVAL, until=T0 + 10 * INTERVAL),
        optimizer.StressPeriod(
            label="разворот", since=T0 + 19 * INTERVAL, until=T0 + 26 * INTERVAL
        ),
        third,
    )


def _plan(
    manifest: DatasetManifest | None = None,
    *,
    plan_id: str = "plan-01",
    method: str = "grid",
    axes: Sequence[optimizer.GridAxis] | None = None,
    budget: optimizer.SearchBudget | None = None,
    periods: Sequence[optimizer.StressPeriod] | None = None,
    windows: int = MIN_WALK_FORWARD_WINDOWS,
    train_bars: int = TRAIN_BARS,
    test_bars: int = TEST_BARS,
    sample_count: int | None = None,
    seed: int | None = None,
) -> RunPlan:
    """План общего входа: всё, что влияет на числа, названо явно, а не значением по умолчанию."""
    return plan_runs(
        manifest if manifest is not None else _manifest(),
        plan_id=plan_id,
        instrument_uid=UID,
        interval=INTERVAL_NAME,
        method=method,
        axes=_axes() if axes is None else axes,
        objective=_objective(),
        budget=(
            budget if budget is not None else optimizer.SearchBudget(contour=CONTOUR_DEVELOPMENT)
        ),
        periods=_periods() if periods is None else periods,
        windows=windows,
        train_bars=train_bars,
        test_bars=test_bars,
        sample_count=sample_count,
        seed=seed,
    )


def _window_segment(plan: RunPlan, role: str, window_index: int) -> PlannedSegment:
    return plan.window_segment(window_index, role)


# --- развёртывание ряда -----------------------------------------------------------------------


def test_grid_разворачивает_покрытие_и_сжимается_обратно_в_тот_же_ряд() -> None:
    """Обратимость ряда: моменты развёрнуты по интервалу, а покрытие читается обратно целиком.

    Держатся четыре факта одним рядом: свечей столько, сколько позиций минус пропущенные; разрывов
    столько, сколько называет `history_gaps`; `declared_range().grid()` совпадает с формой
    объявленного покрытия (`ADR-086` п. 2 — та же грамматика, второй не заводилось); и позиции
    границ разрыва прочитаны в развёрнутом ряду.
    """
    manifest = _manifest()
    grid = declared_grid(manifest, instrument_uid=UID, interval=INTERVAL_NAME)
    coverage = _coverage_of(manifest)

    assert grid.rows == SPAN_POSITIONS - len(MISSING_POSITIONS) == 37
    assert grid.span_positions == SPAN_POSITIONS
    assert grid.holes == len(manifest.facts.gaps) == 2
    assert grid.missing_bars == 3
    assert grid.moments == tuple(_moments())
    assert grid.declared_range() == coverage
    assert grid.declared_range().grid() == coverage.grid()
    assert [left for left, _right, _gap in grid.gap_bars] == [6, 18]
    assert [right for _left, right, _gap in grid.gap_bars] == [7, 19]


def test_grid_плоский_ряд_разворачивается_без_разрывов() -> None:
    """Плоский ряд: ноль разрывов — это измеренный ноль, а не «мы не смотрели» (`ADR-062` п. 3)."""
    manifest = _manifest(missing=frozenset())
    grid = declared_grid(manifest, instrument_uid=UID, interval=INTERVAL_NAME)

    assert grid.rows == SPAN_POSITIONS
    assert grid.holes == 0
    assert grid.missing_bars == 0
    assert grid.gap_bars == ()
    assert grid.gaps == ()
    assert grid.moments[-1] == T0 + (SPAN_POSITIONS - 1) * INTERVAL


def test_grid_число_строк_не_сходится_с_интервалом_покрытия_отказывается() -> None:
    """Находка среза: покрытие может называть число строк, которого интервал и разрывы не дают.

    До этого слоя подменённое число строк проходило `datasets.py` зелёным: форма записи корректна,
    а ряд из неё не разворачивается. Позиций интервала 40, пропущенных 3, значит свечей 37, а
    объявлено 36. Отказ обязан назвать механику, а не «ряд короткий».
    """
    manifest = _manifest()
    coverage = _coverage_of(manifest)
    facts = DatasetFacts(
        ranges=(replace(coverage, rows=coverage.rows - 1),),
        gaps=manifest.facts.gaps,
        rows_sha256=manifest.rows_sha256,
    )

    with pytest.raises(DeclaredGridError) as refusal:
        declared_grid(replace(manifest, facts=facts), instrument_uid=UID, interval=INTERVAL_NAME)
    assert "row_count_diverged_from_grid" in str(refusal.value)
    assert str(coverage.rows - 1) in str(refusal.value)
    assert str(SPAN_POSITIONS - len(MISSING_POSITIONS)) in str(refusal.value)


def test_grid_границы_покрытия_вне_сетки_интервала_отказываются() -> None:
    """Вторая находка среза: границы покрытия могут стоять не на сетке интервала.

    `DatasetRange` держит только порядок и непротиворечивость границ, поэтому разброс в 39 минут
    30 секунд при интервале в минуту форму проходит. Без отказа планировщик разложил бы ряд на
    дробную позицию, и окно ряда читалось бы из ряда, которого у датасета нет.
    """
    manifest = _manifest()
    coverage = _coverage_of(manifest)
    facts = DatasetFacts(
        ranges=(replace(coverage, last_bar_ts=coverage.last_bar_ts + timedelta(seconds=30)),),
        gaps=manifest.facts.gaps,
        rows_sha256=manifest.rows_sha256,
    )

    with pytest.raises(DeclaredGridError) as refusal:
        declared_grid(replace(manifest, facts=facts), instrument_uid=UID, interval=INTERVAL_NAME)
    assert "span_not_multiple_of_interval" in str(refusal.value)


def test_grid_шаг_разрыва_не_сверен_с_моментами_пары_до_этого_среза() -> None:
    """Третья находка: `DatasetGap` сверяет `missing_bars` с `step_intervals`, но не моменты пары.

    Разрыв с моментами через два интервала и объявленным шагом `4` проходит конструктор
    `DatasetGap` и весь слой манифеста — числа записи согласованы между собой (`missing_bars = 3`).
    Планировщик обязан отказаться: между моментами пары один интервал, а шаг обещает четыре.
    """
    manifest = _manifest(missing=frozenset({7}))
    gap = _gap_of(manifest)
    assert gap.before_bar_ts == T0 + 6 * INTERVAL
    assert gap.after_bar_ts == T0 + 8 * INTERVAL

    stretched = replace(gap, after_bar_ts=T0 + 9 * INTERVAL)
    doctored = _doctored(manifest, (stretched,))

    with pytest.raises(DeclaredGridError) as refusal:
        declared_grid(doctored, instrument_uid=UID, interval=INTERVAL_NAME)
    assert "gap_step_diverged_from_moments" in str(refusal.value)


def test_grid_граница_разрыва_не_является_свечей_ряда_отказывается() -> None:
    """Разрыв не может смотреть на бар, которого в покрытии нет: иначе ряд разорван молча."""
    manifest = _manifest()
    gap = _gap_of(manifest)
    hole_position = T0 + 7 * INTERVAL
    assert hole_position not in _moments()
    doctored = _doctored(
        manifest, (replace(gap, after_bar_ts=hole_position), *manifest.facts.gaps[1:])
    )

    with pytest.raises(DeclaredGridError) as refusal:
        declared_grid(doctored, instrument_uid=UID, interval=INTERVAL_NAME)
    assert "gap_endpoint_outside_coverage" in str(refusal.value)


def test_grid_два_разрыва_претендуют_на_одну_свечу_отказывается() -> None:
    """Уникальных пропущенных позиций меньше заявленных: сводка покрытия посчитала бы дыру дважды."""
    manifest = _manifest()
    first = DatasetGap(
        instrument_uid=UID,
        interval=INTERVAL_NAME,
        before_bar_ts=T0 + 5 * INTERVAL,
        after_bar_ts=T0 + 8 * INTERVAL,
        step_intervals=3,
        missing_bars=2,
    )
    doctored = _doctored(manifest, (first, *_manifest().facts.gaps))

    with pytest.raises(DeclaredGridError) as refusal:
        declared_grid(doctored, instrument_uid=UID, interval=INTERVAL_NAME)
    assert "gaps_overlap" in str(refusal.value)


def test_grid_покрытия_для_пары_нет_отказывается_и_называет_объявленные_пары() -> None:
    """Пара «инструмент + интервал» обязана быть в покрытии: иначе план строится по ряду-призраку."""
    manifest = _manifest()
    with pytest.raises(DeclaredGridError) as refusal:
        declared_grid(manifest, instrument_uid="INSTR-OTHER", interval=INTERVAL_NAME)
    assert "coverage_range_absent" in str(refusal.value)
    assert UID in str(refusal.value)

    for odd_uid, odd_interval in (("  ", INTERVAL_NAME), (UID, " ")):
        with pytest.raises(PlanSetupError):
            declared_grid(manifest, instrument_uid=odd_uid, interval=odd_interval)


def test_grid_ряд_значения_держит_внутренние_контроли_соседства() -> None:
    """`gap_after_is_not_next_bar` и прочие контроли значения — следствием построения ряда.

    При ручной сборке `DeclaredGrid` разрыв, чьи границы не являются соседними свечами ряда,
    читается отдельной причиной: между ними осталась необъяснённая дыра. Второй контроль — границы
    названы позициями, на которых стоят другие моменты; третий — моментов меньше, чем позиций.
    """
    manifest = _manifest()
    grid = declared_grid(manifest, instrument_uid=UID, interval=INTERVAL_NAME)
    far = DatasetGap(
        instrument_uid=UID,
        interval=INTERVAL_NAME,
        before_bar_ts=T0 + 6 * INTERVAL,
        after_bar_ts=T0 + 22 * INTERVAL,
        step_intervals=16,
        missing_bars=15,
    )

    with pytest.raises(DeclaredGridError) as refusal:
        replace(grid, gaps=(far,), gap_bars=((6, 19, far),))
    assert "gap_after_is_not_next_bar" in str(refusal.value)

    with pytest.raises(DeclaredGridError):
        replace(grid, gap_bars=((6, 8, _gap_of(manifest)),))
    with pytest.raises(DeclaredGridError):
        replace(grid, gaps=(), gap_bars=())
    with pytest.raises(DeclaredGridError):
        replace(grid, gap_bars=((0, 1, _gap_of(manifest)),))


def test_grid_причины_отказа_замкнуты_и_достижимы_по_одной_на_причину() -> None:
    """Закрытый перечень причин: каждая написана текстом отказа, и достижимых причин нет вне.

    Проверка строит по одному манифесту (или одному значению ряда) на причину, требует, чтобы
    написанное слово прозвучало, и сверяет множество прозвучавших слов с перечнем. Без этого проба
    сводилась бы к «перечень непустой»: вычеркнутая причина не отвергает будущий отказ, а делает
    его неотличимым от прочих (`ADR-065` п. 2 про живой класс ссылок — та же механика).
    """
    manifest = _manifest()
    coverage = _coverage_of(manifest)
    gap = _gap_of(manifest)
    flat = _manifest(missing=frozenset({7}))

    cases: list[tuple[str, Callable[[], object]]] = [
        (
            "coverage_range_absent",
            lambda: declared_grid(manifest, instrument_uid="INSTR-OTHER", interval=INTERVAL_NAME),
        ),
        (
            "span_not_multiple_of_interval",
            lambda: declared_grid(
                replace(
                    manifest,
                    facts=DatasetFacts(
                        ranges=(
                            replace(
                                coverage, last_bar_ts=coverage.last_bar_ts + timedelta(seconds=30)
                            ),
                        ),
                        gaps=manifest.facts.gaps,
                        rows_sha256=manifest.rows_sha256,
                    ),
                ),
                instrument_uid=UID,
                interval=INTERVAL_NAME,
            ),
        ),
        (
            "row_count_diverged_from_grid",
            lambda: declared_grid(
                replace(
                    manifest,
                    facts=DatasetFacts(
                        ranges=(replace(coverage, rows=coverage.rows - 1),),
                        gaps=manifest.facts.gaps,
                        rows_sha256=manifest.rows_sha256,
                    ),
                ),
                instrument_uid=UID,
                interval=INTERVAL_NAME,
            ),
        ),
        (
            "gap_endpoint_outside_coverage",
            lambda: declared_grid(
                _doctored(
                    manifest,
                    (replace(gap, after_bar_ts=T0 + 7 * INTERVAL), *manifest.facts.gaps[1:]),
                ),
                instrument_uid=UID,
                interval=INTERVAL_NAME,
            ),
        ),
        (
            "gap_step_diverged_from_moments",
            lambda: declared_grid(
                _doctored(flat, (replace(_gap_of(flat), after_bar_ts=T0 + 9 * INTERVAL),)),
                instrument_uid=UID,
                interval=INTERVAL_NAME,
            ),
        ),
        (
            "gaps_overlap",
            lambda: declared_grid(
                _doctored(
                    manifest,
                    (
                        DatasetGap(
                            instrument_uid=UID,
                            interval=INTERVAL_NAME,
                            before_bar_ts=T0 + 5 * INTERVAL,
                            after_bar_ts=T0 + 8 * INTERVAL,
                            step_intervals=3,
                            missing_bars=2,
                        ),
                        *manifest.facts.gaps,
                    ),
                ),
                instrument_uid=UID,
                interval=INTERVAL_NAME,
            ),
        ),
        (
            "gap_after_is_not_next_bar",
            lambda: replace(
                declared_grid(manifest, instrument_uid=UID, interval=INTERVAL_NAME),
                gaps=(
                    DatasetGap(
                        instrument_uid=UID,
                        interval=INTERVAL_NAME,
                        before_bar_ts=T0 + 6 * INTERVAL,
                        after_bar_ts=T0 + 22 * INTERVAL,
                        step_intervals=16,
                        missing_bars=15,
                    ),
                ),
                gap_bars=(
                    (
                        6,
                        19,
                        DatasetGap(
                            instrument_uid=UID,
                            interval=INTERVAL_NAME,
                            before_bar_ts=T0 + 6 * INTERVAL,
                            after_bar_ts=T0 + 22 * INTERVAL,
                            step_intervals=16,
                            missing_bars=15,
                        ),
                    ),
                ),
            ),
        ),
    ]

    sounded: set[str] = set()
    for reason, probe in cases:
        with pytest.raises(DeclaredGridError) as refusal:
            probe()
        word = reason
        assert word in str(refusal.value), f"причина {word} не прозвучала в отказе"
        sounded.add(word)

    assert sounded == set(GRID_REFUSAL_REASONS), (
        "множество достижимых причин не совпало с перечнем: "
        f"перечень {sorted(GRID_REFUSAL_REASONS)}, достижимые {sorted(sounded)}"
    )


def test_refuse_grid_не_придумывает_причину_вне_перечня() -> None:
    """Отказ не может сослаться на причину, которой нет в перечне: перечня иначе не существует."""
    from packages.backtest.run_planner import _refuse_grid

    with pytest.raises(PlanSetupError) as refusal:
        _refuse_grid("row_count_maybe_wrong", "подставная причина")
    message = str(refusal.value)
    assert "вне закрытого перечня" in message
    assert all(word in message for word in GRID_REFUSAL_REASONS)


# --- отрезки ряда -----------------------------------------------------------------------------


def test_отрезок_называет_разрыв_внутри_и_разрыв_на_границе() -> None:
    """Пропуски отрезка делятся на два вида, и третий вид означал бы разорванный отрезок.

    Разрыв **внутри** — обе границы у свечей отрезка; разрыв **на границе** — левая граница есть
    последняя свеча отрезка, а правая уже за ним: это переход между двумя прогонами, и без записи
    он выглядел бы непрерывным (`ADR-088` п. 2). Третьей раскладки у отрезка, который накрывает
    обе границы, нет — это противоречит непрерывности позиций, и проба это держит.
    """
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)

    train = grid.segment(14, 18, role=ROLE_IN_SAMPLE, window_index=2, label="in_sample[2]")
    check = grid.segment(18, 21, role=ROLE_OUT_OF_SAMPLE, window_index=2, label="out_of_sample[2]")
    assert train.gaps_inside == ()
    assert train.boundary_gap is None
    assert len(check.gaps_inside) == 1
    assert check.gaps_inside[0].missing_bars == 2
    assert check.rows == 3
    assert check.first_bar_ts == grid.moments[18] == T0 + 19 * INTERVAL
    assert check.last_bar_ts == grid.moments[20] == T0 + 23 * INTERVAL

    previous = grid.segment(4, 7, role=ROLE_OUT_OF_SAMPLE, window_index=0, label="out_of_sample[0]")
    following = grid.segment(7, 11, role=ROLE_IN_SAMPLE, window_index=1, label="in_sample[1]")
    assert previous.gaps_inside == ()
    assert previous.boundary_gap is not None
    assert previous.boundary_gap.before_bar_ts == previous.last_bar_ts
    assert previous.boundary_gap.after_bar_ts == following.first_bar_ts
    assert following.boundary_gap is None

    straddling = grid.segment(
        5, 9, role=ROLE_OUT_OF_SAMPLE, window_index=0, label="out_of_sample[0]"
    )
    assert len(straddling.gaps_inside) == 1
    assert straddling.boundary_gap is None
    assert straddling.rows == 4
    assert straddling.gaps_inside[0].missing_bars == 1


def test_отрезок_считает_свечи_двумя_счётами_и_расхождение_отказывается() -> None:
    """Число свечей по позициям и число свечей по разрывам обязаны сойтись.

    Подмены — по две на каждую половину тождества: `rows` против позиций, и сумма `missing_bars`
    против разницы «позиций интервала минус свечи». Любая из них по отдельности означает, что
    сводка покрытия и число прогонов считаются по числу, которое никто не проверял.
    """
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    honest = grid.segment(18, 21, role=ROLE_OUT_OF_SAMPLE, window_index=2, label="out_of_sample[2]")
    gap = honest.gaps_inside[0]

    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, rows=honest.rows + 1)
    assert "счёт по позициям" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, last_bar_index=honest.last_bar_index + 1)
    assert "счёт по позициям" in str(refusal.value)

    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, gaps_inside=())
    assert "не объясняют отрезок" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, gaps_inside=(replace(gap, missing_bars=1, step_intervals=2),))
    assert "не объясняют отрезок" in str(refusal.value)

    with pytest.raises(PlanSetupError):
        replace(honest, first_bar_ts=honest.first_bar_ts + INTERVAL)
    with pytest.raises(DeclaredGridError) as grid_refusal:
        replace(honest, first_bar_ts=honest.first_bar_ts + timedelta(seconds=30))
    assert "не кратен длительности" in str(grid_refusal.value)
    with pytest.raises(PlanSetupError):
        replace(honest, rows=0)
    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, boundary_gap=gap)
    assert "начинается" in str(refusal.value)


def test_отрезок_называет_каждый_запрет_своим_словом() -> None:
    """Каждый запрет отрезка обязан называться своим словом, а не общим «некорректный отрезок».

    Матрица подмен этого среза показала: без отдельных проб снятие шести контролей (пустой
    отрезок, перевёрнутые позиции, пустой компонент подписи, роль вне перечня при пригодной
    метке, метка с разделителем внутри, разрыв вне границ и наложение разрывов) оставалось
    зелёным — соседний контроль отвечал тем же классом отказа, и проба на класс его не различала.
    """
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    honest = grid.segment(18, 21, role=ROLE_OUT_OF_SAMPLE, window_index=2, label="out_of_sample[2]")

    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, rows=0, first_bar_index=18, last_bar_index=20)
    assert "не содержит ни одной свечи" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, first_bar_index=20, last_bar_index=18, rows=3)
    assert "позже последней" in str(refusal.value)

    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, role="stress_period_off", label="stress_period_off[2]")
    assert "вне закрытого перечня" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, label="out_of_sample 2")
    assert "не построены формой" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, label="out_of_sample[]")
    assert "не называет ни номера окна" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, label="out_of_sample[a[b]")
    assert "содержит разделитель меток" in str(refusal.value)

    wide = grid.segment(1, 24, role=ROLE_OUT_OF_SAMPLE, window_index=2, label="out_of_sample[2]")
    assert len(wide.gaps_inside) == 2
    first_gap, second_gap = wide.gaps_inside
    with pytest.raises(PlanSetupError) as refusal:
        replace(wide, gaps_inside=(second_gap, first_gap))
    assert "перекрываются или идут не по порядку" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(wide, gaps_inside=(replace(first_gap, instrument_uid="INSTR-OTHER"), second_gap))
    assert "а отрезок принадлежит" in str(refusal.value)
    foreign_gap = replace(
        second_gap,
        before_bar_ts=wide.last_bar_ts + INTERVAL,
        after_bar_ts=wide.last_bar_ts + 2 * INTERVAL,
        step_intervals=second_gap.step_intervals,
        missing_bars=second_gap.missing_bars,
    )
    with pytest.raises(PlanSetupError) as refusal:
        replace(wide, gaps_inside=(first_gap, foreign_gap))
    assert "выходит за границы отрезка" in str(refusal.value)


def test_ряд_держит_тождество_позиций_свечей_и_пропусков() -> None:
    """Внутренние контроли `DeclaredGrid` перечитывают развёрнутый ряд заново.

    Без них план описывал бы ряд, у которого позиции не равны свечам плюс пропуски, разрывы
    стоят не на своих свечах или правая граница разрыва отделена от левой необъяснённой дырой.
    Проба подаёт подмену прямо в конструктор: развёртка манифеста таких рядов не строит, а
    конструктор — публичная точка, и он обязан отказать сам.
    """
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    fields = {field.name: getattr(grid, field.name) for field in dataclasses.fields(DeclaredGrid)}

    with pytest.raises(DeclaredGridError) as refusal:
        DeclaredGrid(**{**fields, "span_positions": grid.span_positions + 1})
    assert "позиций интервала" in str(refusal.value)
    with pytest.raises(DeclaredGridError) as refusal:
        DeclaredGrid(**{**fields, "moments": grid.moments[:-1]})
    assert "позиций интервала" in str(refusal.value)
    with pytest.raises(DeclaredGridError) as refusal:
        DeclaredGrid(**{**fields, "moments": tuple(reversed(grid.moments))})
    assert "не по порядку" in str(refusal.value)
    with pytest.raises(DeclaredGridError) as refusal:
        DeclaredGrid(**{**fields, "gap_bars": grid.gap_bars[:1]})
    assert "а позиций у них" in str(refusal.value)
    with pytest.raises(DeclaredGridError) as refusal:
        DeclaredGrid(**{**fields, "moments": ()})
    assert "ряд манифеста пуст" in str(refusal.value)
    stretched = tuple(
        (left, right + 1, gap) if index == 0 else (left, right, gap)
        for index, (left, right, gap) in enumerate(grid.gap_bars)
    )
    with pytest.raises(DeclaredGridError) as refusal:
        DeclaredGrid(**{**fields, "gap_bars": stretched})
    assert "другие моменты" in str(refusal.value)


def test_ряд_отвергает_разрыв_у_которого_между_границами_есть_лишняя_свеча() -> None:
    """Правая граница разрыва обязана быть следующей свечой ряда: иначе между границами дыра.

    Манифест таких рядов не даёт: его разрыв объявлен парой соседних свечей и числом шагов.
    Поэтому проба подаёт значение прямо в конструктор — ряд из трёх соседних свечей с одной
    записью о разрыве между первой и третьей.
    """
    moments = tuple(_moments(3, missing=frozenset()))
    hole = DatasetGap(
        instrument_uid=UID,
        interval=INTERVAL_NAME,
        before_bar_ts=moments[0],
        after_bar_ts=moments[2],
        step_intervals=2,
        missing_bars=1,
    )
    with pytest.raises(DeclaredGridError) as refusal:
        DeclaredGrid(
            instrument_uid=UID,
            interval=INTERVAL_NAME,
            interval_length=INTERVAL,
            span_positions=3,
            moments=moments,
            gaps=(hole,),
            gap_bars=((0, 2, hole),),
        )
    assert "не является следующей свечой" in str(refusal.value)


def test_двойная_приписка_разрыва_отрезается_на_уровне_отрезка() -> None:
    """Два отрезка не могут сослаться на одну запись о разрыве: этому мешает проверка отрезка.

    `inside_segments` обязан считать каждый разрыв ряда ровно один раз. План не даёт собрать
    двойную приписку: разрыв чужого отрезка не проходит проверку самого отрезка (границы обязаны
    лежать внутри его моментов, а сумма пропусков объяснять его свечи). Отрезки окон не
    перекрываются, поэтому путь к двойному счёту закрыт до `RunPlan`. Тот же контроль на уровне
    плана остаётся защитным вторым счётом, и его наличие держит контрактный гейт.
    """
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    host = grid.segment(18, 21, role=ROLE_OUT_OF_SAMPLE, window_index=2, label="out_of_sample[2]")
    neighbour = grid.segment(21, 25, role=ROLE_IN_SAMPLE, window_index=3, label="in_sample[3]")
    boundary = grid.segment(4, 7, role=ROLE_OUT_OF_SAMPLE, window_index=0, label="out_of_sample[0]")
    assert boundary.boundary_gap is not None

    with pytest.raises(PlanSetupError) as refusal:
        replace(neighbour, gaps_inside=(host.gaps_inside[0],))
    assert "не объясняют отрезок" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(neighbour, gaps_inside=(boundary.boundary_gap,))
    assert "не объясняют отрезок" in str(refusal.value)


def test_стресс_период_называется_своим_отказом_и_своим_классом() -> None:
    """Период без свечей — `PlanStressError` со своим словом, а не отказ настройки плана."""
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    outside = optimizer.StressPeriod(
        label="до_начала", since=T0 - 30 * INTERVAL, until=T0 - 10 * INTERVAL
    )
    with pytest.raises(PlanStressError) as refusal:
        grid.period_segment(outside, label=f"{SEGMENT_ROLE_STRESS}[до_начала]")
    assert "не содержит ни одной свечи ряда" in str(refusal.value)


def test_окна_плана_стоят_на_границах_разделения_а_не_на_своих() -> None:
    """Границы отрезка окна сверяются с разделением ряда, а не берутся из самого отрезка.

    Отрезок обязан описывать ровно те позиции, что назвало `walk_forward_split`: иначе план
    пишет «прогнано окно 1», а оптимизатор исполняет другие свечи. Подмена сдвигает оба отрезка
    одного окна на одну свечу — суммарное покрытие при этом прежнее, и больше сверять нечему.
    """
    plan = _plan()
    grid = plan.grid
    shifted_train = grid.segment(8, 12, role=ROLE_IN_SAMPLE, window_index=1, label="in_sample[1]")
    shifted_test = grid.segment(
        12, 15, role=ROLE_OUT_OF_SAMPLE, window_index=1, label="out_of_sample[1]"
    )
    rebuilt = tuple(
        shifted_train
        if segment.label == "in_sample[1]"
        else shifted_test
        if segment.label == "out_of_sample[1]"
        else segment
        for segment in plan.segments
    )
    assert sum(segment.rows for segment in rebuilt) == sum(
        segment.rows for segment in plan.segments
    )
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, segments=rebuilt)
    assert "разделение ряда даёт" in str(refusal.value)


def test_плана_без_точек_без_периодов_и_без_стресс_отрезков_не_бывает() -> None:
    """`RunPlan` — публичный носитель: конструктор обязан отказать и при ручной сборке значения.

    `plan_runs` такой план не построит, но вызывающий слой вправе собрать значение сам, и
    «план с нулём прогонов» обязан быть отказом, а не пустым ответом.
    """
    plan = _plan()
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, points=())
    assert "без точек сетки" in str(refusal.value)
    with pytest.raises(PlanStressError) as stress_refusal:
        replace(plan, periods=plan.periods[:2])
    assert "требует не меньше" in str(stress_refusal.value)
    with pytest.raises(PlanStressError) as stress_refusal:
        replace(plan, stress_segments=plan.stress_segments[:2])
    assert "свой отрезок" in str(stress_refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, periods_outside_coverage=("нет-такого-периода",))
    assert "такого периода в плане нет" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, dataset_rows_sha256="")
    assert "отпечаток канонической формы ряда" in str(refusal.value)
    alien_role = replace(
        plan.stress_segments[0], role=ROLE_IN_SAMPLE, window_index=0, label="in_sample[0]"
    )
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, stress_segments=(alien_role, *plan.stress_segments[1:]))
    assert "встретилась роль" in str(refusal.value)


def test_отрезок_разрыв_принадлежит_ряду_плана_и_не_перекрывается() -> None:
    """Разрыв отрезка обязан принадлежать той же паре и не спорить с соседним разрывом."""
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    honest = grid.segment(18, 21, role=ROLE_OUT_OF_SAMPLE, window_index=2, label="out_of_sample[2]")
    alien = replace(honest.gaps_inside[0], instrument_uid="INSTR-OTHER", interval="5min")

    with pytest.raises(PlanSetupError) as refusal:
        replace(honest, gaps_inside=(alien,))
    assert "принадлежит" in str(refusal.value)

    wide = grid.segment(1, 24, role=ROLE_OUT_OF_SAMPLE, window_index=2, label="out_of_sample[2]")
    assert len(wide.gaps_inside) == 2
    with pytest.raises(PlanSetupError):
        replace(wide, gaps_inside=(wide.gaps_inside[1], wide.gaps_inside[0]))


def test_отрезок_роль_закрыта_а_метка_обязана_читаться_обратно() -> None:
    """Роль — одна из трёх, подпись — роль плюс заключённый компонент без разделителей.

    Метка нужна двум вещам: сводке покрытия (она строится по меткам) и поиску отрезка периода
    (`RunPlan.stress_segment`). Подпись `in_sample[0` или `in_sample[a[b]` разбирается двусмысленно,
    и проверка обязана это увидеть.
    """
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    honest = grid.segment(0, 4, role=ROLE_IN_SAMPLE, window_index=0, label="in_sample[0]")
    assert LABEL_DELIMITERS == ("[", "]")

    for label in ("in_sample 0", "in_sample[0", "in_sample[]", "in_sample[a[b]", "[0]", ""):
        with pytest.raises(PlanSetupError):
            replace(honest, label=label)
    for role in ("train", "test", "window", f"{SEGMENT_ROLE_STRESS}_x"):
        with pytest.raises(PlanSetupError):
            replace(honest, role=role)
    assert set(SEGMENT_ROLES) == {ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE, SEGMENT_ROLE_STRESS}

    with pytest.raises(PlanSetupError):
        replace(honest, window_index=None)
    with pytest.raises(PlanSetupError):
        replace(honest, window_index=True)
    stress = grid.period_segment(_periods()[0], label=f"{SEGMENT_ROLE_STRESS}[движение]")
    assert stress.window_index is None
    with pytest.raises(PlanSetupError):
        replace(stress, window_index=0)


def test_отрезок_стресс_периода_вне_ряда_отказывается_а_срезанный_называется() -> None:
    """Период без свечей — не «пустое предупреждение», а отказ: отчёта о нём быть не может."""
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    outside = optimizer.StressPeriod(
        label="до_начала", since=T0 - 30 * INTERVAL, until=T0 - 10 * INTERVAL
    )
    clipped = optimizer.StressPeriod(
        label="после", since=T0 + 38 * INTERVAL, until=T0 + 60 * INTERVAL
    )

    with pytest.raises(PlanStressError) as refusal:
        grid.period_segment(outside, label=f"{SEGMENT_ROLE_STRESS}[до_начала]")
    assert "не содержит ни одной свечи" in str(refusal.value)

    assert grid.period_clipped(clipped) is True
    assert grid.period_clipped(_periods()[0]) is False
    segment = grid.period_segment(clipped, label=f"{SEGMENT_ROLE_STRESS}[после]")
    assert segment.rows == 2
    assert segment.role == SEGMENT_ROLE_STRESS


def test_отрезок_позиции_вне_ряда_и_перевёрнутый_интервал_отказываются() -> None:
    """Срез рядом с рядом манифеста: позиции обязаны лежать внутри, начало раньше конца."""
    grid = declared_grid(_manifest(), instrument_uid=UID, interval=INTERVAL_NAME)
    with pytest.raises(PlanSetupError):
        grid.segment(0, grid.rows + 1, role=ROLE_IN_SAMPLE, window_index=0, label="in_sample[0]")
    with pytest.raises(PlanSetupError):
        grid.segment(5, 5, role=ROLE_IN_SAMPLE, window_index=0, label="in_sample[0]")
    with pytest.raises(PlanSetupError):
        grid.segment(-1, 4, role=ROLE_IN_SAMPLE, window_index=0, label="in_sample[0]")
    with pytest.raises(PlanSetupError):
        grid.segment(4, 3, role=ROLE_IN_SAMPLE, window_index=0, label="in_sample[0]")


# --- план и его совпадение со слоями ----------------------------------------------------------


def test_план_называет_окна_плана_и_число_прогонов_двумя_счётами() -> None:
    """`§11.3`: пять окон по два прогона на точку плюс прогон стресс-периода на каждый период.

    Первый счёт — `точек × (2 × окон) + отрезков периодов`; второй — набор отрезков: их ровно
    `2 × окон`, и множество пар «окно + роль» совпадает с разделением ряда. Подмена любого из
    четырёх чисел (`runs_planned`, `runs_per_point`, состав отрезков, `uncovered`) красна.
    """
    plan = _plan()
    windows = MIN_WALK_FORWARD_WINDOWS

    assert plan.runs_per_point == 2 * windows == 10
    assert plan.runs_planned == len(plan.points) * 10 + len(plan.stress_segments) == 33
    assert len(plan.segments) == 2 * windows
    assert plan.uncovered_trailing_bars == 37 - windows * (TRAIN_BARS + TEST_BARS) == 2
    assert [(segment.window_index, segment.role) for segment in plan.segments] == [
        (window, role) for window in range(windows) for role in (ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE)
    ]
    assert plan.split.row_count == 37

    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, runs_planned=plan.runs_planned - 1)
    assert "второй счёт" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, runs_per_point=plan.runs_per_point + 1)
    assert "разделение ряда даёт" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, uncovered_trailing_bars=plan.uncovered_trailing_bars + 1)
    assert "незакрытых" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, segments=plan.segments[:-1])
    assert "отрезков окон" in str(refusal.value)


def test_план_окнами_совпадает_со_срезом_оптимизатора() -> None:
    """Отрезки плана и `optimizer.window_slice` — один и тот же набор свечей окна.

    Планировщик называет отрезки позициями развёрнутого ряда, а оптимизатор берёт ряд срезом по
    тем же позициям (`ADR-061` п. 3). Если бы счёт разошёлся, «что будет прогнано» и «что
    исполняется» описывали бы разные наборы баров, и ни одна из сторон не покраснела бы.
    """
    rows = tuple(row.candle for row in _dataset_rows())
    facts = optimizer.DatasetFacts(
        rows=rows,
        instrument_uid=UID,
        interval_length=INTERVAL,
        initial_cash=INITIAL_CASH,
        annual_observations=ANNUAL,
        strategy_id=STRATEGY_ID,
    )
    plan = _plan()

    assert plan.split.row_count == len(rows)
    for window in plan.split.windows:
        for role in (ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE):
            segment = _window_segment(plan, role, window.index)
            sliced = optimizer.window_slice(facts, window, role)
            assert tuple(candle.ts for candle in sliced) == tuple(
                plan.grid.moments[segment.first_bar_index : segment.last_bar_index + 1]
            )
            assert segment.rows == len(sliced)
            declared = segment.declared_range()
            assert declared.first_bar_ts == sliced[0].ts
            assert declared.last_bar_ts == sliced[-1].ts
            assert declared.rows == len(sliced)
            assert segment.grid() == (
                UID,
                int(INTERVAL.total_seconds()),
                sliced[0].ts.isoformat(),
                sliced[-1].ts.isoformat(),
                len(sliced),
            )


def test_план_точками_совпадает_с_носителем_точек_оптимизатора() -> None:
    """Точки плана — `grid_points`/`random_points`, второй грамматики сетки в срезе нет.

    Для случайного метода план обязан сойтись с выборкой того же семени и числа: иначе
    «запланированные точки» и «точки, которые оптимизатор переберёт», разошлись бы молча, а
    воспроизводимость `§13.3` п. 8 перестала бы читаться из плана.
    """
    axes = _axes(1, 2, 3, 4)
    plan = _plan(method="grid", axes=axes)
    assert plan.points == optimizer.grid_points(axes)
    assert plan.budget_use.grid_points_total == 4
    assert plan.budget_use.points_planned == 4
    assert plan.runs_planned == 4 * plan.runs_per_point + len(plan.stress_segments)

    sample = _plan(method="random", axes=axes, sample_count=3, seed=11)
    assert sample.points == optimizer.random_points(axes, count=3, seed=11)
    assert len(sample.points) == 3
    assert sample.seed == 11
    assert sample.budget_use.points_planned == 3 < sample.budget_use.grid_points_total

    other = _plan(method="random", axes=axes, sample_count=3, seed=12)
    assert other.points != sample.points


def test_плана_без_семени_для_выборки_и_сетки_с_семенем_нет() -> None:
    """То же правило, что держит `optimizer.SearchReport`, но до первого прогона."""
    axes = _axes(1, 2, 3)
    with pytest.raises(PlanSetupError) as refusal:
        _plan(method="random", axes=axes, sample_count=2)
    assert "семя" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        _plan(method="random", axes=axes, seed=11)
    assert "число точек выборки" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        _plan(method="grid", seed=7)
    assert "семя" in str(refusal.value)
    with pytest.raises(PlanSetupError) as refusal:
        _plan(method="optuna")
    assert "grid" in str(refusal.value)


def test_бюджет_сетки_читывается_до_прогона_и_усечения_не_бывает() -> None:
    """Потолок `§11.3` — предпосылка плана: `ADR-061` п. 6 запрещает усекать сетку.

    Держатся три факта: планировщик отказывает на сетке из `MAX_GRID_POINTS_DEFAULT + 1` значений,
    отказывает и тогда, когда в выборку берётся меньше (сверка читает **всю** сетку, а не число
    запрошенных точек), и при этом носитель точек такое число принимает — значит отказ действительно
    происходит раньше, чем оптимизатор увидел бы сетку, и не является его отказом.
    """
    assert MAX_GRID_POINTS_DEFAULT == 200
    wide = _wide_axes()
    assert len(optimizer.grid_points(wide)) == MAX_GRID_POINTS_DEFAULT + 1

    with pytest.raises(PlanBudgetError) as refusal:
        _plan(axes=wide)
    assert "вся сетка" in str(refusal.value)
    assert str(MAX_GRID_POINTS_DEFAULT) in str(refusal.value)

    with pytest.raises(PlanBudgetError) as refusal:
        _plan(axes=wide, method="random", sample_count=100, seed=3)
    assert "вся сетка" in str(refusal.value)

    narrowed = _plan(
        axes=_axes(*range(1, MAX_GRID_POINTS_DEFAULT + 1)),
        method="random",
        sample_count=50,
        seed=5,
    )
    assert narrowed.budget_use.grid_points_total == MAX_GRID_POINTS_DEFAULT
    assert narrowed.budget_use.points_planned == 50

    with pytest.raises(PlanBudgetError) as refusal:
        replace(
            narrowed,
            budget=optimizer.SearchBudget(contour=CONTOUR_DEVELOPMENT, max_grid_points=2),
        )
    assert "при потолке" in str(refusal.value)


def test_плана_без_осей_без_точек_и_без_подписи_нет() -> None:
    """Пустой план — это отказ, а не пустой ответ: «предлагать нечего» должно слышаться."""
    with pytest.raises(PlanSetupError) as refusal:
        _plan(axes=())
    assert "без осей" in str(refusal.value)
    with pytest.raises(PlanSetupError):
        _plan(plan_id="")
    with pytest.raises(PlanSetupError):
        _plan(plan_id="plan[01]")
    with pytest.raises(PlanSetupError):
        _plan(plan_id="plan\n01")


def test_ряда_манифеста_не_хватает_на_пять_окон_отказывается_по_числам_ряда() -> None:
    """`§11.3` «минимум 5 окон» читается против длины ряда **из манифеста**, а не против намерения.

    Отказ приносит `optimizer.WalkForwardSplitError` — второй грамматики разделения слоя нет, и
    планировщик не переизобретает её (`ADR-061` п. 4). Число свечей в отказе — из ряда манифеста.
    """
    short_missing = frozenset({7, 13})
    manifest = _manifest(positions=20, missing=short_missing)
    with pytest.raises(WalkForwardSplitError) as refusal:
        _plan(manifest, windows=MIN_WALK_FORWARD_WINDOWS, train_bars=4, test_bars=3)
    message = str(refusal.value)
    assert str(20 - len(short_missing)) in message
    assert str(declared_grid(manifest, instrument_uid=UID, interval=INTERVAL_NAME).rows) in message
    assert str(MIN_WALK_FORWARD_WINDOWS * (4 + 3)) in str(refusal.value)


def test_план_отказывается_если_разделение_ряда_построено_на_чужом_ряду() -> None:
    """Разделение ряда обязано относиться к ряду манифеста: окно из чужого ряда — план ни о чём.

    Подмена держит **ту же** раскладку окон и только большее число свечей ряда: иначе краснел бы
    более ранний контроль набора окон, а не сверка «манифест разворачивается в этот ряд».
    """
    plan = _plan()
    wider = WalkForwardSplit(
        row_count=plan.split.row_count + 5,
        scheme=plan.split.scheme,
        train_bars=plan.split.train_bars,
        test_bars=plan.split.test_bars,
        uncovered_trailing_bars=plan.split.uncovered_trailing_bars + 5,
        windows=plan.split.windows,
    )

    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, split=wider)
    assert "манифест разворачивается" in str(refusal.value)

    with pytest.raises(WalkForwardSplitError):
        replace(plan.split, row_count=plan.split.row_count + 1)


# --- разрывы, стресс-периоды и сводка ---------------------------------------------------------


def test_план_объясняет_каждый_разрыв_ряда() -> None:
    """Перевод остатка `ADR-086` п. 9 на язык прогона: разрыв обязан попасть в отрезок или в хвост.

    Четыре числа сходятся тождеством, и каждая клетка — измеренное число, а не «не смотрели». Мера
    пересчитывается, а не хранится полем: попытка приписать разрыв чужому ряду или снять приписку
    красна, потому что пересчёт читает отрезки заново.
    """
    plan = _plan()
    counts = plan.hole_explanation()

    assert dict(counts) == {
        "row_holes": 2,
        "inside_segments": 1,
        "on_boundaries": 1,
        "uncovered_tail": 0,
    }
    assert counts["row_holes"] == (
        counts["inside_segments"] + counts["on_boundaries"] + counts["uncovered_tail"]
    )
    assert plan.hole_explanation() is not counts
    assert plan.grid.holes == counts["row_holes"]

    alien = DatasetGap(
        instrument_uid=UID,
        interval=INTERVAL_NAME,
        before_bar_ts=T0 + 20 * INTERVAL,
        after_bar_ts=T0 + 23 * INTERVAL,
        step_intervals=3,
        missing_bars=2,
    )
    with pytest.raises(PlanSetupError) as refusal:
        replace(
            plan,
            segments=tuple(
                (
                    replace(segment, gaps_inside=(alien,))
                    if segment.label == "out_of_sample[2]"
                    else segment
                )
                for segment in plan.segments
            ),
        )
    assert "которых в ряду манифеста" in str(refusal.value)

    with pytest.raises(PlanSetupError) as refusal:
        replace(
            plan,
            segments=tuple(
                (
                    replace(segment, gaps_inside=())
                    if segment.label == "out_of_sample[2]"
                    else segment
                )
                for segment in plan.segments
            ),
        )
    assert "не объясняют отрезок" in str(refusal.value)


def test_разрыв_в_незакрытом_хвосте_ряда_называется_хвостом_а_не_проглатывается() -> None:
    """Ряд длиннее пяти окон: хвост не участвует в прогонах, и его пробелы называются числом.

    Разрыв на границе покрытой части и хвоста остаётся разрывом **границы** последнего отрезка
    окон, а разрыв целиком внутри хвоста попадает в `uncovered_tail`: прогон его не исполняет, но
    ряд называет его, и тождество четырёх чисел продолжает держаться.
    """
    missing = frozenset({7, 20, 21, 38, 40})
    manifest = _manifest(positions=42, missing=missing)
    plan = _plan(manifest, windows=MIN_WALK_FORWARD_WINDOWS, train_bars=4, test_bars=3)
    counts = plan.hole_explanation()
    rows = 42 - len(missing)

    assert plan.grid.rows == rows == 37
    assert plan.grid.span_positions == 42
    assert plan.uncovered_trailing_bars == rows - MIN_WALK_FORWARD_WINDOWS * 7 == 2
    assert counts["row_holes"] == 4
    assert counts["uncovered_tail"] == 1
    assert counts["on_boundaries"] == 2
    assert counts["row_holes"] == sum(
        counts[key] for key in ("inside_segments", "on_boundaries", "uncovered_tail")
    )
    last_check = _window_segment(plan, ROLE_OUT_OF_SAMPLE, MIN_WALK_FORWARD_WINDOWS - 1)
    assert last_check.boundary_gap is not None


def test_стресс_периодов_меньше_обязательных_трёх_отказывается() -> None:
    """Три периода — обязательное число ТЗ, и то же число читает оптимизатор.

    Отказ обязан быть у плана, а не только у поиска: план с двумя периодами предложил бы параметры
    без половины доказательства, а `§11.3` делает отчёт «что бы случилось» обязательным для любой
    предложенной конфигурации.
    """
    assert MIN_STRESS_PERIODS == 3
    with pytest.raises(PlanStressError) as refusal:
        _plan(periods=_periods()[: MIN_STRESS_PERIODS - 1])
    assert str(MIN_STRESS_PERIODS) in str(refusal.value)

    with pytest.raises(PlanStressError) as refusal:
        _plan(periods=(*_periods()[:2], _periods()[0]))
    assert "повторяются" in str(refusal.value)

    with pytest.raises(PlanSetupError):
        _plan(
            periods=(
                *_periods()[:2],
                optimizer.StressPeriod(label="a[b", since=T0, until=T0 + INTERVAL),
            )
        )

    late = optimizer.StressPeriod(
        label="поздний", since=T0 + 100 * INTERVAL, until=T0 + 120 * INTERVAL
    )
    with pytest.raises(PlanStressError) as refusal:
        _plan(periods=(*_periods()[:2], late))
    assert "не содержит ни одной свечи" in str(refusal.value)

    with pytest.raises(StressPeriodsError):
        replace(_periods()[0], since=T0 + 10 * INTERVAL, until=T0 + 2 * INTERVAL)


def test_срезанный_стресс_период_называется_в_плане_а_не_подменяется_всем_рядом() -> None:
    """Период, вышедший за покрытие, остаётся периодом: его отрезок — срезанная половина интервала.

    План обязан назвать такие метки списком: иначе «стресс-период учтён» читалось бы как «весь
    период прогнан», и число прогонов выглядело бы честным при укороченной ветке `§11.2`.
    """
    plan = _plan()
    assert plan.periods_outside_coverage == ()

    clipped = _plan(periods=_periods(tail=True))
    assert clipped.periods_outside_coverage == ("хвостовой",)
    assert len(clipped.stress_segments) == len(clipped.periods) == MIN_STRESS_PERIODS
    segment = clipped.stress_segment("хвостовой")
    assert segment.rows == 4
    assert segment.first_bar_ts == T0 + 36 * INTERVAL
    assert clipped.stress_segment("движение").rows == 7
    assert plan.stress_segment("рабочий").rows == 4

    with pytest.raises(PlanSetupError):
        replace(clipped, periods_outside_coverage=("несуществующий",))
    with pytest.raises(PlanStressError) as refusal:
        replace(clipped, stress_segments=clipped.stress_segments[:1])
    assert "свой отрезок" in str(refusal.value)


def test_сводка_покрытия_ролями_полная_и_без_пустых_значений() -> None:
    """Сводка считает три роли одними ключами: ноль — это «таких отрезков нет», а не отсутствие keys."""
    plan = _plan()
    counts = plan.coverage_counts()

    assert set(counts) == set(SEGMENT_ROLES)
    for role in SEGMENT_ROLES:
        assert set(counts[role]) == set(SEGMENT_SUMMARY_KEYS)
    assert dict(counts[ROLE_IN_SAMPLE]) == {
        "segments": 5,
        "bars": 20,
        "holes": 0,
        "missing_bars": 0,
    }
    assert dict(counts[ROLE_OUT_OF_SAMPLE]) == {
        "segments": 5,
        "bars": 15,
        "holes": 1,
        "missing_bars": 2,
    }
    assert dict(counts[SEGMENT_ROLE_STRESS]) == {
        "segments": 3,
        "bars": 16,
        "holes": 2,
        "missing_bars": 3,
    }
    assert counts[SEGMENT_ROLE_STRESS]["bars"] == sum(
        segment.rows for segment in plan.stress_segments
    )
    assert sum(counts[role]["bars"] for role in (ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE)) == 35
    assert counts[ROLE_OUT_OF_SAMPLE]["holes"] == len(_manifest().facts.gaps) - 1


def test_окно_плана_вне_набора_разделения_и_повтор_подписи_отказываются() -> None:
    """Набор отрезков окон обязан сойтись с разделением ряда, а подписи — быть уникальными.

    Две подмены по одной на контроль: набор пар «окно + роль» против разделения ряда и порядок
    отрезков против сортировки. Первая красна и при снятии отрезка, и при замене роли; вторая —
    когда у двух половин одна подпись, и сводка перестала бы отвечать, что именно прогнано.
    """
    plan = _plan()
    swapped = (plan.segments[1], plan.segments[0], *plan.segments[2:])
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, segments=swapped)
    assert "не по порядку" in str(refusal.value)

    shifted = (
        *plan.segments[:-1],
        replace(plan.segments[-1], window_index=7, label="out_of_sample[7]"),
    )
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, segments=shifted)
    assert "не равен набору окон" in str(refusal.value)

    duplicated = (replace(plan.segments[0], label="in_sample[1]"), *plan.segments[1:])
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, segments=duplicated)
    assert "не уникальны" in str(refusal.value)

    doubled_labels = (
        *plan.stress_segments[:-1],
        replace(plan.stress_segments[-1], label=f"{SEGMENT_ROLE_STRESS}[движение]"),
    )
    with pytest.raises(PlanSetupError) as refusal:
        replace(plan, stress_segments=doubled_labels)
    assert "не уникальны" in str(refusal.value)


# --- бюджеты и границы слоя -------------------------------------------------------------------


def test_план_не_обещает_соблюдения_лимита_времени_и_число_воркеров_по_контуру() -> None:
    """`§11.3` ограничивает время прогона, а планировщик его не измеряет: у слоя нет часов.

    Держатся четыре факта: лимит приходит из бюджета значением (не переписан), `workers_planned` —
    единственное число параллельности слоя и не больше разрешённого контуру, строка `time_note` —
    текст ограничителя слоя, а не пересказ, и прямо говорит, что о соблюдении лимита план ничего не
    утверждает. Второй потолок — воркеры: обещать больше разрешённого контуру слой не вправе.
    """
    plan = _plan()
    use = plan.budget_use

    assert use.time_limit_minutes == plan.budget.time_limit_minutes == Decimal(30)
    assert use.max_grid_points == MAX_GRID_POINTS_DEFAULT
    assert use.workers_allowed == plan.budget.workers_limit == 2
    assert use.workers_planned == optimizer.LAYER_CONCURRENCY == 1
    assert use.time_note == PLAN_TIME_NOTE
    assert "ничего не говорит о соблюдении лимита" in use.time_note
    assert use.memory_note == optimizer.MEMORY_BUDGET_NOTE

    production = _plan(budget=optimizer.SearchBudget(contour=optimizer.CONTOUR_PRODUCTION))
    assert production.budget_use.workers_allowed == 4
    assert production.budget_use.workers_planned <= 4

    with pytest.raises(PlanBudgetError) as refusal:
        replace(use, points_planned=use.max_grid_points + 1)
    assert "не усекает сетку" in str(refusal.value)
    with pytest.raises(PlanBudgetError) as refusal:
        replace(use, points_planned=use.grid_points_total + 1)
    assert "чем их есть на осях" in str(refusal.value)
    with pytest.raises(PlanBudgetError) as refusal:
        replace(use, workers_planned=use.workers_allowed + 1)
    assert "разрешено" in str(refusal.value)


def test_план_несёт_отпечаток_ряда_манифеста_а_не_свой() -> None:
    """План отвечает, на каком ряде он построен: грамматику отпечатка держит `ADR-086`.

    Отпечатка самого плана у носителя нет (`ADR-088` п. 8.4), и это названо, а не закрыто
    молчанием: пустой отпечаток ряда означал бы «план ни к какому ряду не относится».
    """
    manifest = _manifest()
    plan = _plan(manifest)

    assert plan.dataset_uid == manifest.dataset_uid
    assert plan.dataset_rows_sha256 == manifest.rows_sha256
    assert len(plan.dataset_rows_sha256) == 64
    assert plan.instrument_uid == UID
    assert plan.interval == INTERVAL_NAME
    assert plan.interval_length == INTERVAL
    with pytest.raises(PlanSetupError):
        replace(plan, dataset_rows_sha256="")
    with pytest.raises(PlanSetupError):
        replace(plan, dataset_uid=" ")


def test_отказы_слоя_общим_предком_не_подменяются() -> None:
    """Четыре отказа планировщика наследуют `phases.BacktestSetupError` — тот же корень, что у оптимизатора.

    Второй корневой отказ в пакете означал бы, что вызывающий слой обязан ловить два несвязанных
    класса, и «плана нет» ловилось бы не везде (`ADR-061` п. 9).
    """
    for klass in (PlanSetupError, PlanBudgetError, PlanStressError, DeclaredGridError):
        assert issubclass(klass, RunPlanError)
        assert issubclass(klass, BacktestSetupError)
    assert not issubclass(PlanStressError, PlanSetupError)
    assert not issubclass(DeclaredGridError, PlanSetupError)
    assert not issubclass(PlanSetupError, DeclaredGridError)
