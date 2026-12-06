"""Вырожденные случаи метрик бэктеста (`T-504` `R1`, `TZ` §11.2, `ADR-060` п. 6).

Имя `test_metrics_degenerate` названо ТЗ в строке «Проверка» задачи `T-504`.

Смысл проверок — чтобы «метрики посчитаны» не означало «метрики подставлены нулями». Для каждого
дегенеративного прогона сверяются **три** множества: что измерено нулём, что отсутствует с
причиной и что измерено числом. Первая половина (`TZ` §11.2: 0 сделок, 1 сделка, все убыточные)
выведена из прогонов, числа которых выписаны руками; вторая половина — отказами: несогласованный
вход обязан дать `BacktestInputError`, а не правдоподобное число из двух прогонов.

Ряды и прогоны даёт общий носитель `tests/unit/backtest_rows.py`. Отдельный раздел — выход на баре
открытия позиции (`ADR-063`): легальный прогон, где позиция открыта и закрыта на одной свече,
считается, а выход, которому нечем закрывать, по-прежнему отказывается.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from decimal import Decimal
from typing import Final, cast

import pytest

from packages.backtest import (
    ORDER_EXECUTION,
    POSITION_AND_CASH_UPDATE,
    AppliedForcedExit,
    BacktestInputError,
    BacktestRun,
    FillModel,
    FillModelConfig,
)
from packages.backtest.metrics import (
    FORMULA_VERSION,
    METRIC_ABSENT_REASONS,
    METRIC_NAMES,
    METRIC_SERIES_NAMES,
    STRESS_SHIFT_BASIS_POINTS,
    MetricsReport,
    MetricValue,
    StressSlice,
    run_metrics,
    stress_slice,
)
from packages.indicators import Candle
from packages.strategy_engine import Intent, StrategyContext, StrategyDecision
from tests.unit.backtest_rows import (
    DAY,
    FLAT,
    START_CASH,
    T0,
    BarSpec,
    OpenTouchModel,
    ScriptStrategy,
    intent_of,
    long_run,
    nothing,
    round_trip_run,
    rows_of,
    run_of,
    specs_by_close,
)

ZERO: Final = Decimal(0)
TOL: Final = Decimal("1e-25")


# --- разбор отчёта ------------------------------------------------------------------------


def scalar(report: MetricsReport, name: str) -> MetricValue:
    found = [item for item in report.scalars if item.name == name]
    assert len(found) == 1, f"метрика {name!r} встречается {len(found)} раз"
    return found[0]


def number(report: MetricsReport, name: str) -> Decimal:
    item = scalar(report, name)
    assert item.value is not None, f"{name}: значения нет, причина {item.absent_reason!r}"
    return item.value


def reason(report: MetricsReport, name: str) -> str:
    item = scalar(report, name)
    assert item.value is None, f"{name}: ожидалось отсутствие, получено {item.value}"
    assert (
        item.absent_reason in METRIC_ABSENT_REASONS
    ), f"причина {item.absent_reason!r} вне реестра"
    return item.absent_reason or ""


def measured(report: MetricsReport) -> set[str]:
    return {item.name for item in report.scalars if item.value is not None}


def missing(report: MetricsReport) -> set[str]:
    return {item.name for item in report.scalars if item.value is None}


def silent_zeros(report: MetricsReport) -> set[str]:
    return {item.name for item in report.scalars if item.value is not None and item.value == 0}


def report_of(
    run: BacktestRun,
    rows: Sequence[Candle],
    *,
    initial_equity: Decimal = START_CASH,
    annual: Decimal = Decimal(1),
) -> MetricsReport:
    return run_metrics(
        run,
        rows,
        initial_equity=initial_equity,
        annual_observations=annual,
    )


def silent_plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    """Стратегия молчит на каждом баре: намерений нет, а `nothing` назван словом."""
    return (nothing(f"на баре {context.bar_index} намерений нет"),)


def no_trade_run(rows: Sequence[Candle]) -> BacktestRun:
    return run_of(
        rows,
        strategy=ScriptStrategy(plan=silent_plan),
        model=OpenTouchModel(commission=ZERO),
        interval_length=DAY,
    )


# --- 1. прогон без заявок ------------------------------------------------------------------


def test_metrics_degenerate_прогон_без_заявок() -> None:
    """Ноль сделок: измеренные нули и отсутствующие метрики разделены списками, а не на глаз.

    Шесть свечей `FLAT`, стратегия молчит (`nothing` назван словом): кэш не двигался, эквити
    равно начальному капиталу на каждой свече. Измерено нулём — ровно то, что правда равно нулю
    (оборот, комиссии, время в позиции, просадка, VaR как квантиль ряда нулей). Остальное
    отсутствует с причиной: ни одна из этих метрик не стала «нулём, потому что так удобнее».
    """
    rows = rows_of(FLAT, step=DAY)
    report = report_of(no_trade_run(rows), rows)

    assert number(report, "trades_completed") == ZERO
    assert number(report, "turnover") == ZERO
    assert number(report, "commissions_total") == ZERO
    assert number(report, "time_in_position_share") == ZERO
    assert number(report, "open_cycle_lots") == ZERO
    assert number(report, "return_total") == ZERO
    assert number(report, "net_result") == ZERO
    assert number(report, "drawdown_max_depth") == ZERO
    assert number(report, "drawdown_max_duration_bars") == ZERO
    assert number(report, "max_consecutive_losses") == ZERO
    assert number(report, "volatility_daily") == ZERO
    assert number(report, "var95_daily") == ZERO
    assert number(report, "cvar95_daily") == ZERO

    assert reason(report, "win_rate") == "NO_TRADES"
    assert reason(report, "average_profit") == "NO_TRADES"
    assert reason(report, "average_loss") == "NO_TRADES"
    assert reason(report, "profit_factor") == "NO_TRADES"
    assert reason(report, "expectancy") == "NO_TRADES"
    assert reason(report, "average_position_days") == "NO_TRADES"
    assert reason(report, "slippage_vs_plan_bps") == "NO_TRADES"
    assert reason(report, "drawdown_max_recovery_days") == "ZERO_DRAWDOWN"
    assert reason(report, "calmar") == "ZERO_DRAWDOWN"
    assert reason(report, "sharpe") == "ZERO_DISPERSION"
    assert reason(report, "sortino") == "ZERO_DOWNSIDE"
    assert reason(report, "cost_share_of_result") == "ZERO_NET_RESULT"
    assert reason(report, "slippage_stress") == "STRESS_VARIANTS_NOT_PROVIDED"

    assert silent_zeros(report) == {
        "return_total",
        "net_result",
        "cagr",
        "drawdown_max_depth",
        "drawdown_max_duration_bars",
        "volatility_daily",
        "var95_daily",
        "cvar95_daily",
        "trades_completed",
        "max_consecutive_losses",
        "turnover",
        "time_in_position_share",
        "commissions_total",
        "open_cycle_lots",
    }
    assert missing(report) == {
        "drawdown_max_recovery_days",
        "sharpe",
        "sortino",
        "calmar",
        "win_rate",
        "average_profit",
        "average_loss",
        "profit_factor",
        "expectancy",
        "average_position_days",
        "slippage_vs_plan_bps",
        "cost_share_of_result",
        "slippage_stress",
    }
    assert len(measured(report)) + len(missing(report)) == len(METRIC_NAMES)


# --- 2. один завершённый цикл --------------------------------------------------------------


def test_metrics_degenerate_один_завершённый_цикл() -> None:
    """Одна сделка: win rate измеренный один, средний убыток и profit factor отсутствуют.

    Ряд `FLAT`, цикл 100 л. по 100 → 110 (см. `test_metrics_reference`): убыточных циклов нет,
    поэтому `average_loss` и `profit_factor` не становятся нулями — знаменателя нет.
    `sortino` отсутствует: downside-отклонения нет, а отношение «доходность / ноль» не определено.
    """
    rows = rows_of(FLAT, step=DAY)
    run = round_trip_run(
        FLAT, lots=100, buy_price=Decimal("100"), sell_price=Decimal("110"), commission=ZERO
    )
    report = report_of(run, rows)

    assert number(report, "trades_completed") == Decimal(1)
    assert number(report, "win_rate") == Decimal(1)
    assert number(report, "average_profit") == Decimal("1000")
    assert number(report, "expectancy") == Decimal("1000")
    assert number(report, "max_consecutive_losses") == ZERO
    assert number(report, "average_position_days") == Decimal("2")
    assert reason(report, "average_loss") == "NO_LOSSES"
    assert reason(report, "profit_factor") == "NO_LOSSES"
    assert reason(report, "sortino") == "ZERO_DOWNSIDE"
    assert reason(report, "drawdown_max_recovery_days") == "ZERO_DRAWDOWN"
    assert reason(report, "calmar") == "ZERO_DRAWDOWN"
    assert number(report, "sharpe") > ZERO
    assert number(report, "var95_daily") == ZERO
    assert number(report, "cvar95_daily") == ZERO


# --- 3. все циклы убыточны -----------------------------------------------------------------


def losing_cycles_plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    """Покупка по 105 на барах 0 и 4, продажа по 95 на барах 2 и 6; остальное — молчание."""
    if context.bar_index in (0, 4):
        return (intent_of(lots=10, limit_price=Decimal("105"), reason="покупка"),)
    if context.bar_index in (2, 6):
        return (intent_of(side="sell", lots=10, limit_price=Decimal("95"), reason="продажа"),)
    return (nothing("намерений нет"),)


def losing_cycles_run(rows: Sequence[Candle]) -> BacktestRun:
    """Два завершённых цикла по 10 лотов: покупка по 105, продажа по 95 (каждый −10 на лот)."""
    return run_of(
        rows,
        strategy=ScriptStrategy(plan=losing_cycles_plan),
        model=OpenTouchModel(commission=ZERO),
        interval_length=DAY,
    )


def test_metrics_degenerate_все_циклы_убыточны() -> None:
    """Все убыточные: средний профит отсутствует, profit factor — измеренный ноль.

    Восемь свечей (закрытие 105, `high` 110, `low` 85): цикл 1 — покупка по 105 (бар 1), продажа
    по 95 (бар 3); цикл 2 — покупка по 105 (бар 5), продажа по 95 (бар 7). Эквити: 100 000,
    100 000, 100 000, 99 900, 99 900, 99 900, 99 900, 99 800 → результат −200, глубина −0.002,
    уровня 100 000 в ряду больше нет.

    Разница двух отсутствий и одного нуля здесь и проверяется: `average_profit` — нет (прибыльных
    циклов нет), `profit_factor` = 0 (сумма прибылей пуста при непустой сумме убытков),
    `win_rate` = 0 (циклы есть, прибыльных нет).
    """
    specs = tuple(
        BarSpec(open=Decimal("100"), high=Decimal("110"), low=Decimal("85"), close=Decimal("105"))
        for _ in range(8)
    )
    rows = rows_of(specs, step=DAY)
    report = report_of(losing_cycles_run(rows), rows)

    assert number(report, "trades_completed") == Decimal(2)
    assert number(report, "win_rate") == ZERO
    assert number(report, "average_loss") == Decimal("-100")
    assert number(report, "expectancy") == Decimal("-100")
    assert number(report, "profit_factor") == ZERO
    assert number(report, "max_consecutive_losses") == Decimal(2)
    assert number(report, "net_result") == Decimal("-200")
    assert number(report, "return_total") == Decimal("-0.002")
    assert number(report, "turnover") == Decimal("4000")
    assert number(report, "time_in_position_share") == Decimal("0.5")
    assert number(report, "average_position_days") == Decimal("2")
    assert reason(report, "average_profit") == "NO_GAINS"
    assert number(report, "drawdown_max_depth") == Decimal("-0.002")
    assert number(report, "drawdown_max_duration_bars") == Decimal(8)
    assert reason(report, "drawdown_max_recovery_days") == "DRAWDOWN_NOT_RECOVERED"
    assert number(report, "calmar") < ZERO
    assert (
        abs(abs(number(report, "calmar")) * Decimal("0.002") - abs(number(report, "cagr"))) <= TOL
    ), "calmar обязан оставаться отношением годовой ставки к глубине"
    assert number(report, "cost_share_of_result") == ZERO
    # обе заявки лимитные и исполнены по своей цене: проскальзывание измерено нулём, а не отсутствует
    assert number(report, "slippage_vs_plan_bps") == ZERO


# --- 4. ряд из одной свечи -----------------------------------------------------------------


def test_metrics_degenerate_ряд_из_одной_свечи() -> None:
    """Одно наблюдение: всё, что требует пары наблюдений, отсутствует с `SINGLE_OBSERVATION`.

    Одна свеча: годовой интервал ряда нулевой, стандартное отклонение с `ddof = 1` неопределимо,
    квантиль ближайшего ранга требует не меньше двух наблюдений. При этом `return_total` и
    `drawdown_max_depth` остаются измеренными нулями: они про одно наблюдение честно.
    """
    rows = rows_of(specs_by_close([Decimal("100")]), step=DAY)
    run = run_of(
        rows,
        strategy=ScriptStrategy(plan=silent_plan),
        model=OpenTouchModel(commission=ZERO),
        interval_length=DAY,
    )
    report = report_of(run, rows)

    assert number(report, "return_total") == ZERO
    assert number(report, "drawdown_max_depth") == ZERO
    for name in ("cagr", "volatility_daily", "var95_daily", "cvar95_daily", "sharpe"):
        assert reason(report, name) == "SINGLE_OBSERVATION", name
    assert reason(report, "sortino") == "ZERO_DOWNSIDE"
    assert reason(report, "calmar") == "ZERO_DRAWDOWN"
    assert reason(report, "drawdown_max_recovery_days") == "ZERO_DRAWDOWN"

    series = {item.name: item for item in report.series}
    assert set(series) == METRIC_SERIES_NAMES
    assert len(series["equity_curve"].points) == 1
    assert len(series["daily_returns"].points) == 1
    assert len(series["monthly_returns"].points) == 1


# --- 5. эквити ушло ниже нуля ---------------------------------------------------------------


def short_run(rows: Sequence[Candle]) -> BacktestRun:
    """Продажа 10 лотов по 100 на баре 0 при капитале 1 000: дальше — названное молчание."""

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (intent_of(side="sell", lots=10, limit_price=Decimal("100"), reason="шорт"),)
        return (nothing("намерений нет"),)

    return run_of(
        rows,
        strategy=ScriptStrategy(plan=plan),
        model=OpenTouchModel(commission=ZERO),
        initial_cash=Decimal("1000"),
        interval_length=DAY,
    )


def test_metrics_degenerate_эквити_ниже_нуля() -> None:
    """Короткая позиция утащила эквити в минус: производные отношения отсутствуют, а не равны −1.

    Пять свечей с закрытием 100, 100, 200, 300, 500; капитал 1 000; продажа 10 лотов по 100
    (исполнение бар 1) → кэш 2 000, позиция −10 лотов. Эквити: 1 000, 1 000, 0, −1 000, −3 000.
    Отрицательное эквити — не «−100 % доходности» и не «−400 % CAGR»: отношение к базе, которая
    перестала быть положительной, не определено, и все метрики-отношения отсутствуют с
    `NONPOSITIVE_EQUITY`. Денежные метрики при этом измерены, потому что они и так числа.
    """
    closes = [Decimal("100"), Decimal("100"), Decimal("200"), Decimal("300"), Decimal("500")]
    specs = tuple(BarSpec(open=c, high=c + 10, low=c - 10, close=c) for c in closes)
    rows = rows_of(specs, step=DAY)
    run = short_run(rows)
    report = report_of(run, rows, initial_equity=Decimal("1000"))

    assert number(report, "net_result") == Decimal("-4000")
    assert number(report, "return_total") == Decimal("-4")
    assert number(report, "drawdown_max_depth") == Decimal("-4")
    assert number(report, "turnover") == Decimal("1000")
    assert number(report, "time_in_position_share") == Decimal("0.8")
    assert number(report, "open_cycle_lots") == Decimal(-10)
    assert reason(report, "drawdown_max_recovery_days") == "DRAWDOWN_NOT_RECOVERED"
    for name in ("cagr", "volatility_daily", "var95_daily", "cvar95_daily", "sharpe", "sortino"):
        assert reason(report, name) == "NONPOSITIVE_EQUITY", name

    series = {item.name: item for item in report.series}
    assert [point.value for point in series["equity_curve"].points] == [
        Decimal("1000"),
        Decimal("1000"),
        Decimal("0"),
        Decimal("-1000"),
        Decimal("-3000"),
    ]
    assert series["daily_returns"].points == ()
    assert series["daily_returns"].absent_reason == "NONPOSITIVE_EQUITY"
    assert [point.value for point in series["monthly_returns"].points] == [Decimal("-4")]


# --- 6. несогласованный вход — отказ, а не число -------------------------------------------


def test_metrics_degenerate_несогласованный_вход_отказывается() -> None:
    """Ни один несогласованный вход не даёт числа: иначе метрики считают смесь двух прогонов.

    Отказы проверяются по смыслу сообщения, а не по факту исключения: «деление на ноль» и
    «ряд относится к другому прогону» — разные границы, и перепутать их значит потом молча
    получить правдоподобное эквити (`ADR-060` п. 4).
    """
    rows = rows_of(FLAT, step=DAY)
    run = round_trip_run(
        FLAT, lots=100, buy_price=Decimal("100"), sell_price=Decimal("110"), commission=ZERO
    )

    with pytest.raises(BacktestInputError, match="начальный капитал прогона обязан быть"):
        run_metrics(run, rows, initial_equity=Decimal(0), annual_observations=Decimal(1))
    with pytest.raises(BacktestInputError, match="обязан быть конечным Decimal"):
        run_metrics(
            run,
            rows,
            initial_equity=cast(Decimal, 1000.0),
            annual_observations=Decimal(1),
        )
    with pytest.raises(BacktestInputError, match="обязан быть конечным Decimal"):
        run_metrics(run, rows, initial_equity=Decimal("NaN"), annual_observations=Decimal(1))
    with pytest.raises(BacktestInputError, match="наблюдений доходности в году"):
        run_metrics(run, rows, initial_equity=START_CASH, annual_observations=Decimal(0))
    with pytest.raises(BacktestInputError, match="ряд свечей пуст"):
        run_metrics(run, [], initial_equity=START_CASH, annual_observations=Decimal(1))
    with pytest.raises(BacktestInputError, match="а ряд из 3 свечей"):
        run_metrics(run, rows[:3], initial_equity=START_CASH, annual_observations=Decimal(1))

    # тот же ряд, но сдвинутый на сутки: след относится к другому ряду
    shifted = rows_of(FLAT, step=DAY, start=T0 + DAY)
    with pytest.raises(BacktestInputError, match="датирована"):
        run_metrics(run, shifted, initial_equity=START_CASH, annual_observations=Decimal(1))

    # след одного прогона и список исполнений другого: денежный поток не сходится с кэшем следа
    emptied = replace(run, fills=())
    with pytest.raises(BacktestInputError, match="денежный поток исполнений"):
        run_metrics(emptied, rows, initial_equity=START_CASH, annual_observations=Decimal(1))


# --- 7. стресс-срез без готовых веток ------------------------------------------------------


def test_metrics_degenerate_стресс_срез_требует_второй_прогон() -> None:
    """Без прогонов `slippage_bps ±5` метрика отсутствует, а ветки сверяются, а не смешиваются.

    `stress_slice` не пересобирает прогон: он берёт два **готовых** отчёта. Поэтому и шаг обязан
    быть назван, и несогласованность веток (другой ряд, другой капитал, другой инструмент) —
    отказ, а не разность чисел из разных прогонов.
    """
    rows = rows_of(FLAT, step=DAY)
    base = report_of(
        round_trip_run(
            FLAT,
            lots=100,
            buy_price=Decimal("100"),
            sell_price=Decimal("110"),
            commission=Decimal("1"),
        ),
        rows,
    )
    branch = report_of(
        round_trip_run(
            FLAT,
            lots=100,
            buy_price=Decimal("100"),
            sell_price=Decimal("110"),
            commission=Decimal("3"),
        ),
        rows,
    )

    assert reason(base, "slippage_stress") == "STRESS_VARIANTS_NOT_PROVIDED"

    with pytest.raises(BacktestInputError, match="шаг стресс-среза обязан быть положительным"):
        stress_slice(base, down=branch, up=branch, shift_bps=Decimal(0))
    with pytest.raises(BacktestInputError, match="число свечей"):
        stress_slice(
            base,
            down=report_of(
                long_run([Decimal("100"), Decimal("100"), Decimal("110")], lots=10),
                rows_of(specs_by_close([Decimal("100"), Decimal("100"), Decimal("110")]), step=DAY),
                initial_equity=Decimal("1000"),
            ),
            up=branch,
            shift_bps=Decimal("5"),
        )
    with pytest.raises(BacktestInputError, match="начальный капитал"):
        stress_slice(
            base,
            down=report_of(
                round_trip_run(
                    FLAT,
                    lots=100,
                    buy_price=Decimal("100"),
                    sell_price=Decimal("110"),
                    commission=Decimal("1"),
                    initial_cash=Decimal("50000"),
                ),
                rows,
                initial_equity=Decimal("50000"),
            ),
            up=branch,
            shift_bps=Decimal("5"),
        )


# --- 8. семейство вырожденных прогонов: проверка, названная ТЗ --------------------------------

# Метрики вырожденного прогона без заявок, измеренные нулём: у них есть значение, и оно правда
# равно нулю (оборот, комиссии, время в позиции, просадка, квантили ряда нулей, CAGR flat-ряда).
MEASURED_ZERO_METRICS: Final = {
    "return_total",
    "net_result",
    "cagr",
    "drawdown_max_depth",
    "drawdown_max_duration_bars",
    "volatility_daily",
    "var95_daily",
    "cvar95_daily",
    "trades_completed",
    "max_consecutive_losses",
    "turnover",
    "time_in_position_share",
    "commissions_total",
    "open_cycle_lots",
}

# Метрики, которые при нуле сделок проще всего «подставить» нулём: значения, которое можно было
# бы вычислить, у них нет, а ноль выглядит правдоподобно. У вырожденного прогона они отсутствуют
# все до одной — с причиной из закрытого реестра.
ZERO_TEMPTING_METRICS: Final = {
    "drawdown_max_recovery_days",
    "sharpe",
    "sortino",
    "calmar",
    "win_rate",
    "average_profit",
    "average_loss",
    "profit_factor",
    "expectancy",
    "average_position_days",
    "slippage_vs_plan_bps",
    "cost_share_of_result",
    "slippage_stress",
}


def test_metrics_degenerate() -> None:
    """Вырожденные прогоны: набор не ужат, у каждой метрики ровно одно из двух, отказ — из реестра.

    Имя проверки названо `TZ` в строке «Проверка» задачи `T-504`. Для каждого вырожденного прогона
    (нет заявок, один завершённый цикл, все циклы убыточны, ряд из одной свечи, эквити ниже нуля):
    замкнутый набор метрик присутствует целиком — сборка не «ужимает» его под ситуацию; у каждой
    метрики ровно одно из двух (число или причина); причина названа только именем из закрытого
    реестра (`ADR-060` п. 6). Карточка прогона (`T-506`) читает эти же отчёты: если бы молча
    пропускались метрики, которых нет, карточка выглядела бы полной при неполном наборе ТЗ.
    """
    rows = rows_of(FLAT, step=DAY)
    one_bar_rows = rows_of(specs_by_close([Decimal("100")]), step=DAY)
    losing_rows = rows_of(
        tuple(
            BarSpec(
                open=Decimal("100"), high=Decimal("110"), low=Decimal("85"), close=Decimal("100")
            )
            for _ in range(8)
        ),
        step=DAY,
    )
    short_close_rows = rows_of(
        specs_by_close(
            [Decimal("100"), Decimal("100"), Decimal("200"), Decimal("300"), Decimal("500")]
        ),
        step=DAY,
    )
    reports = [
        report_of(no_trade_run(rows), rows),
        report_of(
            round_trip_run(
                FLAT, lots=100, buy_price=Decimal("100"), sell_price=Decimal("110"), commission=ZERO
            ),
            rows,
        ),
        report_of(losing_cycles_run(losing_rows), losing_rows),
        report_of(no_trade_run(one_bar_rows), one_bar_rows),
        report_of(short_run(short_close_rows), short_close_rows, initial_equity=Decimal("1000")),
    ]
    for report in reports:
        assert {item.name for item in report.scalars} == METRIC_NAMES
        assert {item.name for item in report.series} == METRIC_SERIES_NAMES
        assert measured(report) | missing(report) == METRIC_NAMES
        assert not (measured(report) & missing(report))
        for item in report.scalars:
            assert (item.value is None) != (item.absent_reason is None), item.name
            if item.absent_reason is not None:
                assert item.absent_reason in METRIC_ABSENT_REASONS, item.name
                assert item.value is None, item.name

    # ноль там, где значения не было: у прогона без заявок нули — только из измеренного набора,
    # а «нулеопасные» метрики отсутствуют с причиной, а не выставлены нулём.
    no_trades = reports[0]
    assert silent_zeros(no_trades) == MEASURED_ZERO_METRICS
    assert missing(no_trades) == ZERO_TEMPTING_METRICS
    assert not (silent_zeros(no_trades) & missing(no_trades))
    for series in no_trades.series:
        # ряд либо непустой, либо отсутствует с причиной: третьего у `MetricSeries` нет
        assert (not series.points) == (series.absent_reason is not None), series.name
        if series.absent_reason is not None:
            assert series.absent_reason in METRIC_ABSENT_REASONS, series.name
        assert series.formula_version == FORMULA_VERSION, series.name


# --- 9. границы отказа: несогласованный вход, след и ветки стресса ---------------------

#: Длинная позиция на трёх суточных свечах: закрытия 100/100/102, десять лотов. Первые два
#: закрытия совпадают — условие `long_run`: покупка по лимиту первого бара исполняется по той же
#: цене, и эквити каждой свечи равно `лоты × close` без поправок.
LONG_CLOSES: Final = (Decimal("100"), Decimal("100"), Decimal("102"))
LONG_LOTS: Final = 10

#: Начальный капитал такого прогона: лоты x закрытие первого бара (`long_run` берёт именно его).
LONG_EQUITY: Final = Decimal("1000")

_ABSENT: Final = "STRESS_METRIC_ABSENT"


def long_case() -> tuple[BacktestRun, tuple[Candle, ...]]:
    """Прогон длинной позиции вместе с его рядом: правки делаются над следом, ряд остаётся.

    Ряд собирается тем же носителем (`specs_by_close` + `rows_of`), что и внутри `long_run`,
    поэтому сверка «след относится к ряду» работает на настоящую пару, а не на подставную.
    """
    return (
        long_run(LONG_CLOSES, lots=LONG_LOTS, step=DAY),
        rows_of(specs_by_close(LONG_CLOSES), step=DAY),
    )


def quiet_run(rows: Sequence[Candle], *, cash: Decimal) -> BacktestRun:
    """Прогон без единого исполнения с заданным капиталом: ветка стресса без сделок."""
    return run_of(
        rows,
        strategy=ScriptStrategy(plan=silent_plan),
        model=OpenTouchModel(commission=ZERO),
        initial_cash=cash,
        interval_length=DAY,
    )


def test_metrics_degenerate_наблюдения_в_году_вне_формы() -> None:
    """`float` вместо `Decimal` и `NaN` вместо числа: отказ, а не правдоподобное число.

    Число наблюдений в году входит в годовой масштаб (`volatility_daily`, `sharpe`, `sortino`), то
    есть в арифметику денег прогона: `float` здесь — прямое нарушение `TZ` §15, а `NaN` дал бы
    «значение есть, но это не число» и отравил бы весь отчёт.
    """
    run, rows = long_case()
    with pytest.raises(BacktestInputError, match="Decimal"):
        report_of(run, rows, initial_equity=LONG_EQUITY, annual=cast(Decimal, 365.0))
    with pytest.raises(BacktestInputError, match="конечн"):
        report_of(run, rows, initial_equity=LONG_EQUITY, annual=Decimal("NaN"))
    with pytest.raises(BacktestInputError, match="положительным"):
        report_of(run, rows, initial_equity=LONG_EQUITY, annual=Decimal(0))


def test_metrics_degenerate_интервал_прогона_не_равен_интервалу_ряда() -> None:
    """Ряд с другим именем интервала: отказ, а не перёсчёт по чужим свечам.

    Правило закрытой свечи (`ADR-056` п. 4) привязано к интервалу: смешать след прогона «1m» с
    рядом «1d» — значит посчитать эквити одного прогона по ценам другого ряда.
    """
    run, rows = long_case()
    foreign = tuple(replace(row, interval="1d") for row in rows)
    with pytest.raises(BacktestInputError, match="не равен интервалу ряда"):
        report_of(run, foreign, initial_equity=LONG_EQUITY)


def test_metrics_degenerate_след_обязан_относиться_к_тому_же_ряду() -> None:
    """Строка следа вне ряда и строка следа с чужой датой: отказ до первого числа.

    `BacktestRun` — неизменяемый набор полей, его можно собрать руками из следа одного прогона и
    цен другого. Оба варианта (`bar_index` вне ряда, дата строки не равна дате свечи там же)
    красятся до того, как посчитана хоть одна метрика.
    """
    run, rows = long_case()
    outside = tuple(
        replace(record, bar_index=99) if record.bar_index == 0 else record
        for record in run.phase_trace
    )
    with pytest.raises(BacktestInputError, match="вне ряда"):
        report_of(replace(run, phase_trace=outside), rows, initial_equity=LONG_EQUITY)
    moved = tuple(
        replace(record, bar_ts=record.bar_ts + DAY) if record.bar_index == 1 else record
        for record in run.phase_trace
    )
    with pytest.raises(BacktestInputError, match="датирована"):
        report_of(replace(run, phase_trace=moved), rows, initial_equity=LONG_EQUITY)


def test_metrics_degenerate_дубликат_или_пропуск_строки_фазы_обновления_состояния() -> None:
    """Две строки итога на одном баре или её отсутствие: метрики не выбирают «одну из двух».

    Ряд эквити строится ровно по фазе «обновление позиции/кэша» (`ADR-057` п. 2). Дубликат делает
    итог свечи двусмысленным, пропуск — делает ряд короче прогона: в обоих случаях «метрики
    посчитаны» было бы неправдой, а не результатом.
    """
    run, rows = long_case()
    updates = [record for record in run.phase_trace if record.phase == POSITION_AND_CASH_UPDATE]
    assert len(updates) == run.bars
    duplicate = (*run.phase_trace, updates[0])
    with pytest.raises(BacktestInputError, match="дважды"):
        report_of(replace(run, phase_trace=duplicate), rows, initial_equity=LONG_EQUITY)
    gap = tuple(
        record
        for record in run.phase_trace
        if not (record.phase == POSITION_AND_CASH_UPDATE and record.bar_index == 1)
    )
    with pytest.raises(BacktestInputError, match="был бы короче прогона"):
        report_of(replace(run, phase_trace=gap), rows, initial_equity=LONG_EQUITY)


def test_metrics_degenerate_итог_прогона_не_совпадает_со_следом() -> None:
    """Кэш итога не равен кэшу последней свечи следа: след и итог взяты из разных прогонов."""
    run, rows = long_case()
    with pytest.raises(BacktestInputError, match="не равны итогу прогона"):
        report_of(replace(run, cash=run.cash + 1), rows, initial_equity=LONG_EQUITY)


def test_metrics_degenerate_сторона_принудительного_выхода_читается_следом() -> None:
    """Выход без строки исполнения, выход при нулевой позиции, выход не по позиции — отказы.

    Сторону принудительного закрытия (`ADR-059` п. 6) метрики выводят из позиции **на момент**
    закрытия: позиция, внесённая в бар (строка следа фазы «исполнение заявок» показывает состояние
    до баровых исполнений), плюс дельта исполнений этого же бара (`ADR-063` п. 2). Имя проверки
    оставлено прежним: отказывает по-прежнему каждая несогласованность, и каждый отказ называет
    свою связку.
    """
    run, rows = long_case()
    exit_row = AppliedForcedExit(
        bar_index=2,
        bar_ts=rows[2].ts,
        marker="forced_exit",
        price=Decimal("102"),
        lots=99,
        commission=ZERO,
    )
    with pytest.raises(BacktestInputError, match="не равен позиции следа"):
        report_of(replace(run, forced_exits=(exit_row,)), rows, initial_equity=LONG_EQUITY)
    other_rows = rows_of(specs_by_close(LONG_CLOSES), step=DAY)
    zero_exit = replace(exit_row, bar_index=1, bar_ts=other_rows[1].ts, lots=1)
    with pytest.raises(BacktestInputError, match="при нулевой позиции"):
        report_of(
            replace(quiet_run(other_rows, cash=LONG_EQUITY), forced_exits=(zero_exit,)),
            other_rows,
            initial_equity=LONG_EQUITY,
        )
    gap = tuple(
        record
        for record in run.phase_trace
        if not (record.phase == ORDER_EXECUTION and record.bar_index == 2)
    )
    with pytest.raises(BacktestInputError, match="в следе нет строки фазы"):
        report_of(
            replace(run, phase_trace=gap, forced_exits=(exit_row,)),
            rows,
            initial_equity=LONG_EQUITY,
        )


def test_metrics_degenerate_у_исполнения_нет_строки_заявки() -> None:
    """Исполнение, у которого нет строки заявки: плана нет, проскальзывание отсутствует.

    `NO_PLAN_PRICES`, а не ноль: сравнить цену исполнения не с чем, и «проскальзывания нет» было
    бы выдумкой. Нуль здесь появился бы, если бы отсутствующий план молча считался равным цене
    исполнения (`ADR-060` п. 5).
    """
    run, rows = long_case()
    orphan = tuple(replace(fill, sequence=fill.sequence + 500) for fill in run.fills)
    report = report_of(replace(run, fills=orphan), rows, initial_equity=LONG_EQUITY)
    assert reason(report, "slippage_vs_plan_bps") == "NO_PLAN_PRICES"


def test_metrics_degenerate_стресс_ряд_отказывается_на_чужой_ветке() -> None:
    """Ветка стресса из другого прогона или другого поколения формул: отказа, подмены нет.

    Предпосылки (`ADR-060` п. 9) — версия формул, инструмент, число свечей, начальный капитал:
    «чувствительность к проскальзыванию», посчитанная по двум разным прогонам, — число без смысла,
    а не метрика.
    """
    base = report_of(*long_case(), initial_equity=LONG_EQUITY)
    shift = STRESS_SHIFT_BASIS_POINTS
    with pytest.raises(BacktestInputError, match="не равна версии базы"):
        stress_slice(
            base,
            down=replace(base, formula_version="backtest.metrics/2"),
            up=base,
            shift_bps=shift,
        )
    with pytest.raises(BacktestInputError, match="не равен инструменту базы"):
        stress_slice(
            base,
            down=replace(base, run_uid="INSTR-ДРУГОЙ"),
            up=base,
            shift_bps=shift,
        )


def test_metrics_degenerate_стресс_ряд_не_подменяет_отсутствие_нулием() -> None:
    """Метрика есть только в одной ветке: разность отсутствует с причиной в обе стороны.

    Проскальзывание измерено у базы с заявками и отсутствует у ветки без сделок — и наоборот.
    Подставить ноль означало бы «на этой ветке проскальзывания не было», чего прогон не говорит.
    """
    run, rows = long_case()
    base = report_of(run, rows, initial_equity=LONG_EQUITY)
    branch = report_of(quiet_run(rows, cash=LONG_EQUITY), rows, initial_equity=LONG_EQUITY)
    shift = STRESS_SHIFT_BASIS_POINTS

    def absent_names(slice_: StressSlice) -> set[str]:
        return {item.name for item in slice_.variants[0].deltas if item.absent_reason == _ABSENT}

    forward = stress_slice(base, down=branch, up=branch, shift_bps=shift)
    backward = stress_slice(branch, down=base, up=base, shift_bps=shift)
    assert "slippage_vs_plan_bps" in absent_names(forward)
    assert "slippage_vs_plan_bps" in absent_names(backward)
    for item in forward.variants[0].deltas:
        if item.name == "slippage_vs_plan_bps":
            assert item.value is None
            assert item.unit == "basis_points"
    assert "trades_completed" not in absent_names(forward)
    assert number(base, "trades_completed") == ZERO
    assert number(branch, "trades_completed") == ZERO


# --- 10. выход на баре открытия позиции (`ADR-063`) ---------------------------------------


def operator_model(*, flat_bps: int = 10) -> FillModel:
    """Боевая модель с тарифом оператора: 10 б.п. с суммы сделки, минимума и спреда нет.

    У `FillModelConfig` значений по умолчанию нет (`ADR-059` п. 5), поэтому и здесь тариф назван
    явно: выход на границе торгов обязан принести свою комиссию, а не «нуль, потому что не
    посчитали».
    """
    return FillModel(
        config=FillModelConfig(
            commission_flat_bps=flat_bps,
            commission_min_fee=ZERO,
            spread_source="constant_bps",
            spread_constant_bps=0,
        )
    )


def schedule_plan(
    schedule: Mapping[int, Sequence[Intent]],
) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """План по таблице «номер бара решения → намерения»; пустой бар — названное молчание."""

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        row = tuple(schedule.get(context.bar_index, ()))
        return row or (nothing("намерений нет"),)

    return plan


def flat_pair(*, close_last: Decimal) -> tuple[BarSpec, ...]:
    """Два суточных бара с одинаковым `high`/`low`/`volume` и разным закрытием второй свечи.

    `high` 110 накрывает лимитную продажу по 105, `low` 90 — лимитную покупку по 95, потолок доли
    объёма бара `int(100 × 0.05) = 5` лотов не мешает сделке в два лота.
    """
    return (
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
            close=close_last,
            volume=100,
        ),
    )


def test_metrics_degenerate_короткая_позиция_на_границе_закрывается_покупкой() -> None:
    """Короткая позиция открылась на границе торгов: выход — покупка, и прогон посчитан.

    Лимитная продажа двух лотов по 105 выпущена на баре 0 и исполнена на баре 1 — им же задана
    граница прекращения торгов. Позиции, внесённой в бар, нет (0 л.), закрываемая позиция родится
    исполнением этого бара (−2 лота), поэтому сторона выхода — покупка, а объём — 2 лота по
    закрытию 98 (`ADR-059` п. 6). Числа: +210 − 0.21 − 196 − 0.196 = 13.594, комиссии 0.406,
    оборот 406, цикл один и он закрыт выходом.

    Подмена стороны на «продажу» краснеет не отдельно взятой проверкой, а сверкой денежного следа:
    поток исполнений перестал бы равняться изменению кэша из следа (`ADR-060` п. 4).
    """
    rows = rows_of(flat_pair(close_last=Decimal("98")), step=DAY)
    run = run_of(
        rows,
        strategy=ScriptStrategy(
            plan=schedule_plan(
                {
                    0: [
                        intent_of(
                            side="sell",
                            lots=2,
                            limit_price=Decimal("105"),
                            reason="короткая на границе",
                        )
                    ]
                }
            )
        ),
        model=operator_model(),
        interval_length=DAY,
        last_trading_bar_ts=rows[-1].ts,
    )
    assert [(item.bar_index, item.lots) for item in run.forced_exits] == [(1, 2)]
    assert run.position_lots == 0

    report = report_of(run, rows)
    assert number(report, "net_result") == Decimal("13.594")
    assert number(report, "commissions_total") == Decimal("0.406")
    assert number(report, "turnover") == Decimal("406")
    assert number(report, "trades_completed") == Decimal(1)
    assert number(report, "average_position_days") == ZERO
    assert number(report, "open_cycle_lots") == ZERO


def test_metrics_degenerate_принудительный_выход_при_нулевой_позиции_отвергается() -> None:
    """Правило `ADR-059` п. 6 не ослаблено: выход, которому нечем закрывать, — отказ.

    Первый случай — прогон без единого исполнения: ни позиции бара, ни его исполнений нет. Второй —
    прогон, где на одном баре исполнились покупка и продажа стратегии: позиция открылась и закрылась
    заявками, дельта бара нулевая, и строка `forced_exit` по-прежнему не на что опирается. Причина
    названа прежней формулировкой (`при нулевой позиции`), а сообщение дополнительно печатает оба
    слагаемых, чтобы «пусто» и «дельта в ноль» различались словами (`ADR-063` п. 3).
    """
    rows = rows_of(FLAT, step=DAY)
    exit_row = AppliedForcedExit(
        bar_index=1,
        bar_ts=rows[1].ts,
        marker="forced_exit",
        price=rows[1].close,
        lots=1,
        commission=ZERO,
    )
    with pytest.raises(BacktestInputError, match="при нулевой позиции"):
        report_of(replace(quiet_run(rows, cash=START_CASH), forced_exits=(exit_row,)), rows)

    pair = rows_of(flat_pair(close_last=Decimal("100")), step=DAY)
    net_zero = run_of(
        pair,
        strategy=ScriptStrategy(
            plan=schedule_plan(
                {
                    0: [
                        intent_of(lots=2, limit_price=Decimal("95"), reason="вход"),
                        intent_of(
                            side="sell", lots=2, limit_price=Decimal("105"), reason="выход заявкой"
                        ),
                    ]
                }
            )
        ),
        model=operator_model(),
        interval_length=DAY,
    )
    assert [(item.bar_index, item.lots) for item in net_zero.fills] == [(1, 2), (1, 2)]
    assert net_zero.position_lots == 0

    exit_on_pair = replace(exit_row, bar_ts=pair[1].ts)
    with pytest.raises(BacktestInputError, match="при нулевой позиции"):
        report_of(replace(net_zero, forced_exits=(exit_on_pair,)), pair)
    with pytest.raises(BacktestInputError, match="ни исполнениями этого бара"):
        report_of(replace(net_zero, forced_exits=(exit_on_pair,)), pair)


def test_metrics_degenerate_выход_не_обнулил_позицию_бара_отказывается() -> None:
    """Строка выхода приписана бару, который её не исполнял: объём совпал, а итог бара — нет.

    Цикл закрыт заявкой стратегии на баре 3, а `forced_exit` приписан бару 1, где тот же объём
    только открыл позицию. Сторона и объём сходится (100 лотов на момент закрытия), поэтому
    отказывает четвёртая сверка — итог бара по строке фазы обновления состояния: выход закрывает
    позицию целиком, и после своего бара она обязана быть нулевой (`ADR-059` п. 6, `ADR-063` п. 2).
    Сверка читает строку **того** бара, где стоит выход, а не последнюю строку ряда: иначе выход,
    приписанный середине ряда, прятался бы за нулём последней свечи.
    """
    rows = rows_of(FLAT, step=DAY)
    run = round_trip_run(
        FLAT, lots=100, buy_price=Decimal("100"), sell_price=Decimal("110"), commission=ZERO
    )
    assert [(item.bar_index, item.lots) for item in run.fills] == [(1, 100), (3, 100)]
    misplaced = AppliedForcedExit(
        bar_index=1,
        bar_ts=rows[1].ts,
        marker="forced_exit",
        price=rows[1].close,
        lots=100,
        commission=ZERO,
    )
    with pytest.raises(BacktestInputError, match="не обнулило позицию следа"):
        report_of(replace(run, forced_exits=(misplaced,)), rows)
