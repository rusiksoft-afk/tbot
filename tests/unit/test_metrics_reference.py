"""Эталонные числа набора метрик бэктеста (`T-504` `R1`, `TZ` §11.2, `ADR-060`).

Имя `test_metrics_reference` названо ТЗ в строке «Проверка» задачи `T-504`.

Как устроены проверки. Числа выписаны **рукой** из ряда свечей, а не сняты с ответа модуля:
иначе «одна формула» превратилась бы в «формула считает то, что посчитала». Там, где деление или
корень не дают конечной десятичной дроби (`1/3`, `√`), сравнение идёт по тождеству без
иррациональной части (`σ² × (n − 1) = Σ(x − x̄)²`, `sharpe × σ = x̄`, `calmar × |глубина| = CAGR`)
или с допуском `1e-25` — следствие 34 разрядов `METRIC_CONTEXT` (тот же приём, что `ADR-056` п. 4).
Точные значения помечены `==` и допуск не имеют.

Что держат проверки:

1. **Ряд эквити берётся из строки следа фазы «обновление позиции/кэша»**, а не из собственной
   книги: `cash_after + position_after × close` свечи ряда (`ADR-060` п. 4). Дерево разбора
   модуля подтверждает: `fills` в построителе состояний не участвует, сравнение фазы ровно одно.
2. **Закрытия читаются тому ряду, на котором исполнялся прогон**: сдвиг закрытия меняет эквити на
   `лоты × Δ`, отравление будущих баров не меняет точек прошлых баров.
3. **Группировки `§11.2`**: база первого месяца — начальный капитал, база следующего — последнее
   эквити предыдущего месяца; дня без свечи в ряду нет, и базой он не становится.
4. **CAGR** на ровно одном и ровно двух годах (365 и 730 суток): `0.21`, `0.1`, `−0.1` руками
   (`DAYS_PER_YEAR` — прочтение, названное `ADR-060` п. 5).
5. **Просадка**: глубина, длительность в свечах (пиком считается и начальный капитал),
   восстановление в сутках и отдельный исход «не восстановилась».
6. **Циклы позиции**: две сделки (плюс и минус), разворот через ноль, незавершённый цикл числом,
   цикл с результатом ровно ноль.
7. **Проскальзывание против плана заявки**: у рыночной заявки план — закрытие последнего закрытого
   бара момента решения, у лимитной — её же цена; у заявки до первого закрытого бара плана нет.
8. **Боевая модель исполнения** (`FillModel`): тариф, доля объёма бара, принудительное закрытие на
   границе торгов, оборот и доля издержек по тому же следу. Отдельно — случай, где позиция открыта и
   закрыта одной свечой (`ADR-063`): выход на баре открытия и переворот через ноль на границе торгов.
9. **Стресс-срез `slippage_bps ±5`** — разности двух готовых прогонов со знаком «база − ветка».
10. **Единица и версия формулы** у каждой метрики и каждого ряда, замкнутость набора, отсутствие
    рядов метрологии в модуле и детерминизм: тот же вход — те же числа.

Ряды и прогоны даёт общий носитель `tests/unit.backtest_rows`; второй копии генераторов здесь нет.
План многоциклных проверок — таблица «номер бара → намерения», намерения собирает `intent_of`.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final

from packages.backtest import (
    POSITION_AND_CASH_UPDATE,
    AppliedForcedExit,
    BacktestRun,
    FillModel,
    FillModelConfig,
)
from packages.backtest.metrics import (
    FORMULA_VERSION,
    METRIC_ABSENT_REASONS,
    METRIC_ADDITIONS,
    METRIC_FORMULAS,
    METRIC_NAMES,
    METRIC_SERIES_FORMULAS,
    METRIC_SERIES_NAMES,
    METRIC_UNITS,
    METRIC_UNITS_BY_NAME,
    STRESS_SHIFT_BASIS_POINTS,
    VAR_CONFIDENCE_PERCENT,
    MetricSeries,
    MetricsReport,
    MetricValue,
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
    poison,
    round_trip_run,
    rows_of,
    run_of,
    specs_by_close,
)

ROOT: Final = Path(__file__).resolve().parents[2]
METRICS_SOURCE: Final = ROOT / "packages" / "backtest" / "metrics.py"

ZERO: Final = Decimal(0)
ONE: Final = Decimal(1)
TOL: Final = Decimal("1e-25")
YEAR: Final = timedelta(days=365)


# --- разбор отчёта ------------------------------------------------------------------------


def metric(report: MetricsReport, name: str) -> MetricValue:
    found = [item for item in report.scalars if item.name == name]
    assert len(found) == 1, f"метрика {name!r} встречается в отчёте {len(found)} раз"
    return found[0]


def number(report: MetricsReport, name: str) -> Decimal:
    item = metric(report, name)
    assert item.value is not None, f"{name}: значения нет, причина {item.absent_reason!r}"
    return item.value


def absent(report: MetricsReport, name: str) -> str:
    item = metric(report, name)
    assert item.value is None, f"{name}: ожидалось отсутствие, получено {item.value}"
    assert item.absent_reason in METRIC_ABSENT_REASONS, f"причина {item.absent_reason!r}"
    return item.absent_reason or ""


def series(report: MetricsReport, name: str) -> MetricSeries:
    found = [item for item in report.series if item.name == name]
    assert len(found) == 1, f"ряд {name!r} встречается в отчёте {len(found)} раз"
    return found[0]


def points(report: MetricsReport, name: str) -> list[Decimal]:
    return [point.value for point in series(report, name).points]


def labels(report: MetricsReport, name: str) -> list[str]:
    return [point.label for point in series(report, name).points]


def near(actual: Decimal, expected: Decimal, *, tol: Decimal = TOL) -> None:
    assert abs(actual - expected) <= tol, f"{actual} ≠ {expected} (допуск {tol})"


def delta_of(deltas: Sequence[MetricValue], name: str) -> Decimal:
    found = [item for item in deltas if item.name == name]
    assert len(found) == 1
    assert found[0].value is not None, f"разность {name} отсутствует"
    return found[0].value or ZERO


def delta_absent(deltas: Sequence[MetricValue], name: str) -> str:
    found = [item for item in deltas if item.name == name]
    assert len(found) == 1
    assert found[0].absent_reason is not None, f"разность {name} обязана отсутствовать"
    return found[0].absent_reason or ""


def schedule_plan(
    schedule: Mapping[int, Sequence[Intent]],
) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """План по таблице «номер бара → намерения»; пустой бар — названное молчание."""

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        row = tuple(schedule.get(context.bar_index, ()))
        return row or (nothing("намерений нет"),)

    return plan


def report_of(
    run: BacktestRun,
    rows: Sequence[Candle],
    *,
    initial_equity: Decimal = START_CASH,
    annual: Decimal = ONE,
) -> MetricsReport:
    return run_metrics(
        run,
        rows,
        initial_equity=initial_equity,
        annual_observations=annual,
    )


def buy_sell_run(
    specs: Sequence[BarSpec],
    schedule: Mapping[int, Sequence[Intent]],
    *,
    step: timedelta = DAY,
    start: datetime = T0,
    initial_cash: Decimal = START_CASH,
    model: OpenTouchModel | None = None,
) -> tuple[BacktestRun, tuple[Candle, ...]]:
    """Прогон по таблице намерений с тестовой моделью исполнения и рядом заданного шага."""
    rows = rows_of(tuple(specs), start=start, step=step)
    run = run_of(
        rows,
        strategy=ScriptStrategy(plan=schedule_plan(schedule)),
        model=model or OpenTouchModel(commission=ZERO),
        initial_cash=initial_cash,
        interval_length=step,
    )
    return run, rows


# --- 1. эталон прогона с одной завершённой сделкой ----------------------------------------


def test_metrics_reference() -> None:
    """Именованная приёмка `T-504`: весь набор чисел одного прогона выписан руками.

    Ряд — `FLAT` (открытие 100, `high` 110, `low` 90, закрытие 105), шесть свечей по сутки.
    Лимитная покупка 100 л. по 100 выпущена на баре 0 и исполнена на баре 1; лимитная продажа по
    110 выпущена на баре 2 и исполнена на баре 3. Комиссия — 1 на исполнение (тариф боевой модели
    проверяется отдельно).

    Кэш: 100 000 − 10 000 − 1 = 89 999, затем + 11 000 − 1 = 100 998.
    Эквити по свечам: 100 000, 89 999 + 100 × 105 = 100 499, 100 499, 100 998, 100 998, 100 998.
    """
    rows = rows_of(FLAT, step=DAY)
    run = round_trip_run(
        FLAT,
        lots=100,
        buy_price=Decimal("100"),
        sell_price=Decimal("110"),
        commission=Decimal("1"),
    )
    report = report_of(run, rows)

    assert report.run_uid == run.uid
    assert report.bars == 6
    assert report.formula_version == FORMULA_VERSION
    assert report.initial_equity == START_CASH

    assert points(report, "equity_curve") == [
        Decimal("100000"),
        Decimal("100499"),
        Decimal("100499"),
        Decimal("100998"),
        Decimal("100998"),
        Decimal("100998"),
    ]
    assert labels(report, "equity_curve") == [row.ts.isoformat() for row in rows]

    assert number(report, "return_total") == Decimal("0.00998")
    assert number(report, "net_result") == Decimal("998")
    assert number(report, "commissions_total") == Decimal("2")
    assert number(report, "turnover") == Decimal("21000")
    near(number(report, "cost_share_of_result"), Decimal(2) / Decimal("998"))

    # цикл позиции: 0 → 100 л. → 0; результат — денежный поток цикла целиком
    assert number(report, "trades_completed") == Decimal(1)
    assert number(report, "win_rate") == ONE
    assert number(report, "average_profit") == Decimal("998")
    assert absent(report, "average_loss") == "NO_LOSSES"
    assert absent(report, "profit_factor") == "NO_LOSSES"
    assert number(report, "expectancy") == Decimal("998")
    assert number(report, "max_consecutive_losses") == ZERO
    assert number(report, "average_position_days") == Decimal("2")
    assert number(report, "open_cycle_lots") == ZERO

    # обе заявки лимитные: план заявки — её же цена, проскальзывание ровно ноль
    assert number(report, "slippage_vs_plan_bps") == ZERO
    near(number(report, "time_in_position_share"), Decimal(2) / Decimal(6))

    # эквити ни разу не падало ниже вложенного капитала
    assert number(report, "drawdown_max_depth") == ZERO
    assert number(report, "drawdown_max_duration_bars") == ZERO
    assert absent(report, "drawdown_max_recovery_days") == "ZERO_DRAWDOWN"
    assert absent(report, "calmar") == "ZERO_DRAWDOWN"
    assert number(report, "cagr") > number(
        report, "return_total"
    ), "годовая ставка за пять суток при росте обязана быть больше итоговой доходности"

    # дневные наблюдения: база первого дня — начальный капитал
    daily = points(report, "daily_returns")
    assert len(daily) == 6
    assert daily[0] == ZERO
    assert daily[1] == Decimal("0.00499")
    assert daily[2] == ZERO
    near(daily[3], Decimal("499") / Decimal("100499"))
    assert daily[4] == ZERO
    assert daily[5] == ZERO

    # VaR95 методом ближайшего ранга: при шести наблюдениях ранг = ceil(6 × 5 %) = 1
    assert number(report, "var95_daily") == ZERO
    assert number(report, "cvar95_daily") == ZERO
    assert absent(report, "sortino") == "ZERO_DOWNSIDE"

    volatility = number(report, "volatility_daily")
    mean = sum(daily, ZERO) / Decimal(len(daily))
    dispersion = sum(((value - mean) ** 2 for value in daily), ZERO)
    near(volatility * volatility * Decimal(len(daily) - 1), dispersion, tol=Decimal("1e-30"))
    near(number(report, "sharpe") * volatility, mean)

    # месяцы: весь прогон в июне — одна точка, база = начальный капитал
    assert labels(report, "monthly_returns") == ["2026-06"]
    assert points(report, "monthly_returns") == [Decimal("0.00998")]


# --- 2. след прогона как единственный носитель денег и позиции ----------------------------


def test_metrics_reference_эквити_берёт_строку_фазы_обновления_позиции_и_кэша() -> None:
    """Эквити = `cash_after + position_after × close` строки своей фазы, а не своя книга.

    Ряд закрытий подобран так, что эквити длинной позиции равно `лоты × close`: начальный капитал
    равен стоимости позиции, кэш после исполнения обнуляется, и сравнение с рядом закрытий ничего
    не прячет.
    """
    closes = [Decimal("100"), Decimal("100"), Decimal("110"), Decimal("105"), Decimal("120")]
    rows = rows_of(specs_by_close(closes), step=DAY)
    run = long_run(closes, lots=1_000)
    report = report_of(run, rows, initial_equity=Decimal("100000"))

    assert points(report, "equity_curve") == [Decimal(1_000) * close for close in closes]

    # та же пара чисел, что стоит в следе: метрики читают её, а не пересобирают из исполнений
    states = [record for record in run.phase_trace if record.phase == POSITION_AND_CASH_UPDATE]
    assert len(states) == run.bars
    for record, expected in zip(states, points(report, "equity_curve"), strict=True):
        row = rows[record.bar_index]
        assert record.cash_after + record.position_after * row.close == expected

    # отравление будущих баров не меняет эквити прошлых: свеча ряда читается по своей позиции
    poisoned = poison(rows, from_index=3)
    shifted = report_of(run, poisoned, initial_equity=Decimal("100000"))
    assert points(shifted, "equity_curve")[:3] == points(report, "equity_curve")[:3]
    assert points(shifted, "equity_curve")[3:] != points(report, "equity_curve")[3:]

    # закрытие меняет эквити ровно на `лоты × Δ`
    moved = tuple(
        replace(row, close=row.close + 1) if index == 4 else row for index, row in enumerate(rows)
    )
    moved_report = report_of(run, moved, initial_equity=Decimal("100000"))
    assert points(moved_report, "equity_curve")[4] == Decimal("121000")


def test_metrics_reference_построитель_состояний_не_ведёт_вторую_книгу() -> None:
    """Дерево разбора: состояние ряда берётся из фазы обновления, `fills` в нём не участвует.

    Проверка читает исходник, а не зовёт частную функцию: «след вместо второй книги» — свойство
    кода, и подавить его нельзя (`ADR-060` п. 4).
    """
    tree = ast.parse(METRICS_SOURCE.read_text(encoding="utf-8"))
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    assert "_bar_states" in functions, "построитель состояний ряда пропал из модуля"
    body = functions["_bar_states"]

    phases = [
        node.comparators[0]
        for node in ast.walk(body)
        if isinstance(node, ast.Compare)
        and isinstance(node.left, ast.Attribute)
        and node.left.attr == "phase"
    ]
    assert len(phases) == 1, f"фильтров фаз больше одного: {phases}"
    chosen = phases[0]
    assert isinstance(chosen, ast.Name)
    assert chosen.id == "POSITION_AND_CASH_UPDATE"

    attributes = {node.attr for node in ast.walk(body) if isinstance(node, ast.Attribute)}
    assert {"cash_after", "position_after"} <= attributes
    forbidden = {"fills", "forced_exits", "orders", "decisions"}
    assert not (forbidden & attributes), "вторая книга появилась в построителе состояний"

    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert "POSITION_AND_CASH_UPDATE" in imported
    assert "ORDER_EXECUTION" in imported, "сторона принудительного закрытия читает фазу исполнения"


# --- 3. группировки «по месяцам» и дневные наблюдения --------------------------------------


def test_metrics_reference_месяцы_и_дни_без_свечей_не_выдумываются() -> None:
    """База первого месяца — начальный капитал, база следующего — прежнее эквити.

    Шаг ряда — двое суток: календарных дней 30 июня и 2 июля в ряду нет, и метрики не вправе
    приписывать им эквити (`ADR-060` п. 7). Эквити: 100 000, 100 000, 110 000, 99 000.
    """
    closes = [Decimal("100"), Decimal("100"), Decimal("110"), Decimal("99")]
    start = datetime(2026, 6, 29, 10, 0, tzinfo=UTC)
    step = timedelta(days=2)
    rows = rows_of(specs_by_close(closes), start=start, step=step)
    run = long_run(closes, lots=1_000, start=start, step=step)
    report = report_of(run, rows, initial_equity=Decimal("100000"))

    assert points(report, "equity_curve") == [
        Decimal("100000"),
        Decimal("100000"),
        Decimal("110000"),
        Decimal("99000"),
    ]
    assert labels(report, "daily_returns") == [
        "2026-06-29",
        "2026-07-01",
        "2026-07-03",
        "2026-07-05",
    ]
    assert points(report, "daily_returns") == [ZERO, ZERO, Decimal("0.1"), Decimal("-0.1")]
    assert labels(report, "monthly_returns") == ["2026-06", "2026-07"]
    assert points(report, "monthly_returns") == [ZERO, Decimal("-0.01")]


# --- 4. CAGR ------------------------------------------------------------------------------


def test_metrics_reference_CAGR_на_ровном_году() -> None:
    """Один календарный год ряда: годовая ставка равна итоговой доходности (показатель = 1).

    Две свечи ровно через 365 суток: покупка 100 л. по 100 при капитале 10 000 → кэш ноль,
    закрытие второй свечи 121 → эквити 12 100, отношение 1.21.
    """
    specs = (
        BarSpec(open=Decimal("100"), high=Decimal("130"), low=Decimal("90"), close=Decimal("100")),
        BarSpec(open=Decimal("100"), high=Decimal("130"), low=Decimal("90"), close=Decimal("121")),
    )
    run, rows = buy_sell_run(
        specs,
        {0: (intent_of(lots=100, limit_price=Decimal("100"), reason="покупка"),)},
        step=YEAR,
        initial_cash=Decimal("10000"),
    )
    report = report_of(run, rows, initial_equity=Decimal("10000"))
    assert report.bars == 2

    assert points(report, "equity_curve") == [Decimal("10000"), Decimal("12100")]
    assert number(report, "return_total") == Decimal("0.21")
    assert number(report, "cagr") == Decimal("0.21")
    assert metric(report, "cagr").unit == "ratio_per_year"


def test_metrics_reference_CAGR_на_двух_годах_корень_из_отношения() -> None:
    """Два года: годовая ставка — корень из отношения эквити (1.21 → 0.1, 0.81 → −0.1).

    Три свечи с шагом 365 суток; покупка 100 л. по 100 на баре 0, закрытия 100, 100 и финальное.
    """
    for final_close, expected in (
        (Decimal("121"), Decimal("0.1")),
        (Decimal("81"), Decimal("-0.1")),
    ):
        specs = (
            BarSpec(
                open=Decimal("100"),
                high=Decimal("130"),
                low=Decimal("90"),
                close=Decimal("100"),
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("130"),
                low=Decimal("90"),
                close=Decimal("100"),
            ),
            BarSpec(
                open=Decimal("100"),
                high=Decimal("130"),
                low=Decimal("70"),
                close=final_close,
            ),
        )
        run, rows = buy_sell_run(
            specs,
            {0: (intent_of(lots=100, limit_price=Decimal("100"), reason="покупка"),)},
            step=YEAR,
            initial_cash=Decimal("10000"),
        )
        report = report_of(run, rows, initial_equity=Decimal("10000"))

        assert number(report, "net_result") == Decimal("100") * final_close - Decimal("10000")
        near(number(report, "cagr"), expected, tol=Decimal("1e-24"))
        depth = abs(number(report, "drawdown_max_depth"))
        if depth:
            near(
                number(report, "calmar") * depth,
                number(report, "cagr"),
                tol=Decimal("1e-24"),
            )


# --- 5. просадка: глубина, длительность, восстановление ------------------------------------


def test_metrics_reference_просадка_от_вложенного_капитала() -> None:
    """Пиком считается и начальный капитал: длительность в свечах, восстановление в сутках.

    Эквити: 100 000, 100 000, 90 000, 80 000, 100 000, 110 000. Дно — бар 3, глубина −0.2;
    пик «до первой свечи» (`peak_index = −1`) → длительность 4 свечи; уровень восстановления
    100 000 достигнут на баре 4 → ровно сутки от дна.
    """
    closes = [
        Decimal("100"),
        Decimal("100"),
        Decimal("90"),
        Decimal("80"),
        Decimal("100"),
        Decimal("110"),
    ]
    rows = rows_of(specs_by_close(closes), step=DAY)
    run = long_run(closes, lots=1_000)
    report = report_of(run, rows, initial_equity=Decimal("100000"))

    assert number(report, "drawdown_max_depth") == Decimal("-0.2")
    assert number(report, "drawdown_max_duration_bars") == Decimal("4")
    assert number(report, "drawdown_max_recovery_days") == ONE
    assert metric(report, "drawdown_max_recovery_days").unit == "days"
    near(number(report, "calmar") * Decimal("0.2"), number(report, "cagr"), tol=Decimal("1e-24"))


def test_metrics_reference_просадка_внутри_ряда_и_без_восстановления() -> None:
    """Пик внутри ряда и просадка, не закрытая к концу ряда: длительность одна, исход назван.

    Эквити: 100 000, 100 000, 120 000, 90 000, 110 000. Пик — бар 2, дно — бар 3: глубина −0.25,
    длительность одна свеча; уровня 120 000 в ряду больше нет → отсутствующее значение с причиной,
    а не «ноль суток».
    """
    closes = [
        Decimal("100"),
        Decimal("100"),
        Decimal("120"),
        Decimal("90"),
        Decimal("110"),
    ]
    rows = rows_of(specs_by_close(closes), step=DAY)
    run = long_run(closes, lots=1_000)
    report = report_of(run, rows, initial_equity=Decimal("100000"))

    assert number(report, "drawdown_max_depth") == Decimal("-0.25")
    assert number(report, "drawdown_max_duration_bars") == Decimal(1)
    assert absent(report, "drawdown_max_recovery_days") == "DRAWDOWN_NOT_RECOVERED"
    # Calmar остаётся отношением годовой ставки к глубине, а знаком следует за доходностью ряда:
    # ряд закончился выше старта, поэтому ставка положительная, несмотря на незакрытую просадку.
    assert number(report, "calmar") > ZERO
    near(number(report, "calmar") * Decimal("0.25"), number(report, "cagr"), tol=Decimal("1e-24"))


# --- 6. циклы позиции ---------------------------------------------------------------------


def test_metrics_reference_две_сделки_выигрыш_и_убыток() -> None:
    """Два завершённых цикла: win rate 1/2, profit factor 2, expectancy 25, серия убытков 1.

    Восемь свечей `FLAT`, 10 лотов, комиссия ноль. Цикл 1: покупка по 100 (исполнение бар 1),
    продажа по 110 (бар 3) → +100. Цикл 2: покупка по 100 (бар 5), продажа по 95 (бар 7) → −50.
    Оборот: 1 000 + 1 100 + 1 000 + 950 = 4 050.
    """
    run, rows = buy_sell_run(
        FLAT + FLAT[:2],
        {
            0: (intent_of(lots=10, limit_price=Decimal("100"), reason="цикл 1 покупка"),),
            2: (
                intent_of(
                    side="sell",
                    lots=10,
                    limit_price=Decimal("110"),
                    reason="цикл 1 продажа",
                ),
            ),
            4: (intent_of(lots=10, limit_price=Decimal("100"), reason="цикл 2 покупка"),),
            6: (
                intent_of(side="sell", lots=10, limit_price=Decimal("95"), reason="цикл 2 продажа"),
            ),
        },
    )
    report = report_of(run, rows)

    assert number(report, "trades_completed") == Decimal(2)
    assert number(report, "win_rate") == Decimal("0.5")
    assert number(report, "average_profit") == Decimal("100")
    assert number(report, "average_loss") == Decimal("-50")
    assert number(report, "profit_factor") == Decimal("2")
    assert number(report, "expectancy") == Decimal("25")
    assert number(report, "max_consecutive_losses") == Decimal(1)
    assert number(report, "average_position_days") == Decimal("2")
    assert number(report, "open_cycle_lots") == ZERO
    assert number(report, "net_result") == Decimal("50")
    assert number(report, "turnover") == Decimal("4050")
    assert number(report, "commissions_total") == ZERO


def test_metrics_reference_разворот_через_ноль_и_незавершённый_цикл() -> None:
    """Переворот позиции закрывает цикл на этом же исполнении, остаток открывает новый.

    10 лотов покупки по 100 (исполнение бар 1), затем продажа 15 лотов по 110 (исполнение бар 3):
    закрытая часть — 10 лотов → результат цикла −1 000 + 1 100 = +100; открытым остаётся короткий
    остаток 5 лотов (`open_cycle_lots = −5`). Кэш: 100 000 − 1 000 + 1 650 = 100 650, и эквити
    финала учитывает открытый остаток: 100 650 − 5 × 105 = 100 125, поэтому результат прогона
    (движение эквити) — 125, а не денежный поток 650: незакрытый цикл ещё не завершён.
    """
    run, rows = buy_sell_run(
        FLAT,
        {
            0: (intent_of(lots=10, limit_price=Decimal("100"), reason="покупка"),),
            2: (
                intent_of(
                    side="sell",
                    lots=15,
                    limit_price=Decimal("110"),
                    reason="разворот через ноль",
                ),
            ),
        },
    )
    report = report_of(run, rows)

    assert number(report, "trades_completed") == Decimal(1)
    assert number(report, "average_profit") == Decimal("100")
    assert number(report, "open_cycle_lots") == Decimal(-5)
    assert number(report, "net_result") == Decimal("125")
    assert points(report, "equity_curve")[-1] == Decimal("100125")
    assert number(report, "turnover") == Decimal("2650")


def test_metrics_reference_докупка_и_частичное_закрытие_остаются_одним_циклом() -> None:
    """Позицию наращивают и закрывают частично: цикл один, «сделки» нет, остаток назван числом.

    Три заявки на одном `FLAT` (закрытие 105): покупка 10 л. по 100 (бар 1), покупка 5 л. по 100
    (бар 3), продажа 5 л. по 100 (бар 5). Позиция: 10 → 15 → 10 л., в ноль не возвращалась, поэтому
    завершённых циклов ноль, а незавершённый цикл назван лотами (10). Кэш при капитале 2 000:
    2 000 → 1 000 → 500 → 1 000; эквити по свечам: 2 000, 2 050, 2 050, 2 075, 2 075, 2 050 —
    просадка `−25/2075` (пик 2 075, низина 2 050) длительностью две свечи, внутри ряда и без
    восстановления. Оборот — все три исполнения: 1 000 + 500 + 500 = 2 000. Время в позиции — пять
    свечей из шести. Годовая ставка на этом ряду положительная, поэтому и Calmar положительный:
    он следует за знаком годовой ставки, а не за фактом восстановления (`ADR-060` п. 5, п. 6).
    """
    run, rows = buy_sell_run(
        FLAT,
        {
            0: (intent_of(lots=10, limit_price=Decimal("100"), reason="первая покупка"),),
            2: (intent_of(lots=5, limit_price=Decimal("100"), reason="докупка"),),
            4: (
                intent_of(
                    side="sell",
                    lots=5,
                    limit_price=Decimal("100"),
                    reason="частичное закрытие",
                ),
            ),
        },
        initial_cash=Decimal("2000"),
    )
    report = report_of(run, rows, initial_equity=Decimal("2000"))

    assert points(report, "equity_curve") == [
        Decimal("2000"),
        Decimal("2050"),
        Decimal("2050"),
        Decimal("2075"),
        Decimal("2075"),
        Decimal("2050"),
    ]
    assert number(report, "trades_completed") == ZERO
    assert number(report, "open_cycle_lots") == Decimal(10)
    assert number(report, "turnover") == Decimal("2000")
    assert number(report, "net_result") == Decimal("50")
    assert number(report, "return_total") == Decimal("50") / Decimal("2000")
    near(number(report, "time_in_position_share"), Decimal(5) / Decimal(6), tol=Decimal("1e-25"))
    assert number(report, "max_consecutive_losses") == ZERO
    assert number(report, "commissions_total") == ZERO
    assert number(report, "cost_share_of_result") == ZERO

    for name in (
        "win_rate",
        "average_profit",
        "average_loss",
        "profit_factor",
        "expectancy",
        "average_position_days",
    ):
        assert absent(report, name) == "NO_TRADES", name

    depth = number(report, "drawdown_max_depth")
    near(depth, Decimal("-25") / Decimal("2075"), tol=Decimal("1e-25"))
    assert number(report, "drawdown_max_duration_bars") == Decimal(2)
    assert absent(report, "drawdown_max_recovery_days") == "DRAWDOWN_NOT_RECOVERED"
    calmar = number(report, "calmar")
    assert calmar > ZERO
    near(calmar * abs(depth), number(report, "cagr"), tol=Decimal("1e-24"))


def test_metrics_reference_цикл_с_нулевым_результатом_остаётся_в_знаменателе() -> None:
    """Цикл с результатом ровно ноль — не прибыль и не убыток, но в win rate он учтён.

    Покупка и продажа по одной цене без комиссии: прибыльных циклов нет → win rate измеренный
    ноль, средний профит и средний убыток отсутствуют, expectancy — измеренный ноль.
    """
    run, rows = buy_sell_run(
        FLAT,
        {
            0: (intent_of(lots=10, limit_price=Decimal("100"), reason="покупка"),),
            2: (intent_of(side="sell", lots=10, limit_price=Decimal("100"), reason="продажа"),),
        },
    )
    report = report_of(run, rows)

    assert number(report, "trades_completed") == Decimal(1)
    assert number(report, "win_rate") == ZERO
    assert number(report, "expectancy") == ZERO
    assert absent(report, "average_profit") == "NO_GAINS"
    assert absent(report, "average_loss") == "NO_LOSSES"
    assert absent(report, "profit_factor") == "NO_LOSSES"
    assert absent(report, "cost_share_of_result") == "ZERO_NET_RESULT"


# --- 7. проскальзывание против плана заявки -----------------------------------------------


def test_metrics_reference_проскальзывание_рыночной_заявки_против_плана() -> None:
    """План рыночной заявки — закрытие последнего закрытого бара момента решения.

    Намерение выпущено на баре 1: закрытых баров там один (бар 0, закрытие 100), исполнение —
    открытие бара 2 по 101 → +1 / 100 × 10⁴ = +100 б.п.; знак «хуже плана» положительный.
    """
    specs = (
        BarSpec(open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")),
        BarSpec(open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("100")),
        BarSpec(open=Decimal("101"), high=Decimal("110"), low=Decimal("90"), close=Decimal("105")),
        BarSpec(open=Decimal("105"), high=Decimal("110"), low=Decimal("90"), close=Decimal("105")),
    )
    run, rows = buy_sell_run(
        specs,
        {1: (intent_of(order_type="market", limit_price=None, lots=10, reason="рынком"),)},
    )
    report = report_of(run, rows)

    assert number(report, "slippage_vs_plan_bps") == Decimal("100")
    assert metric(report, "slippage_vs_plan_bps").unit == "basis_points"
    assert number(report, "turnover") == Decimal("1010")


def test_metrics_reference_плана_первой_заявки_не_подставляется_нулём() -> None:
    """Заявка, выпущенная до первого закрытого бара, плана не имеет: причина, а не ноль.

    На баре 0 закрытых баров нет (`closed_bar_count = 0`), сравчивать не с чем: исполнение есть,
    измеримого проскальзывания нет.
    """
    run, rows = buy_sell_run(
        FLAT,
        {0: (intent_of(order_type="market", limit_price=None, lots=10, reason="рынком"),)},
    )
    report = report_of(run, rows)

    assert absent(report, "slippage_vs_plan_bps") == "NO_PLAN_PRICES"
    assert number(report, "turnover") == Decimal("1000")


# --- 8. боевая модель: тариф, доля объёма, делистинг --------------------------------------


def test_metrics_reference_боевая_модель_комиссия_и_принудительное_закрытие() -> None:
    """`FillModel`: тариф 10 б.п., потолок доли объёма бара и выход на границе торгов.

    Четыре свечи объёмом 100 л.: потолок доли `int(100 × 0.05) = 5` лотов на заявку, поэтому
    позиция — 5 лотов. Покупка по 95 исполняется на баре 1 по цене заявки: комиссия
    475 × 10 б.п. = 0.475. Граница торгов — закрытие последней свечи: выход 5 лотов по 105,
    комиссия 525 × 10 б.п. = 0.525. Кэш: 100 000 − 475.475 + 524.475 = 100 049 → результат 49,
    комиссии 1, оборот 1 000.
    """
    specs = tuple(
        BarSpec(
            open=Decimal("100"),
            high=Decimal("110"),
            low=Decimal("90"),
            close=Decimal("105"),
            volume=100,
        )
        for _ in range(4)
    )
    rows = rows_of(specs, step=DAY)
    run = run_of(
        rows,
        strategy=ScriptStrategy(
            plan=schedule_plan(
                {0: (intent_of(lots=5, limit_price=Decimal("95"), reason="покупка по лимиту"),)}
            )
        ),
        model=FillModel(
            config=FillModelConfig(
                commission_flat_bps=10,
                commission_min_fee=ZERO,
                spread_source="constant_bps",
                spread_constant_bps=0,
            )
        ),
        interval_length=DAY,
        last_trading_bar_ts=rows[-1].ts,
    )
    report = report_of(run, rows)

    assert len(run.forced_exits) == 1
    assert isinstance(run.forced_exits[0], AppliedForcedExit)
    assert number(report, "commissions_total") == Decimal("1")
    assert number(report, "turnover") == Decimal("1000")
    assert number(report, "net_result") == Decimal("49")
    assert number(report, "return_total") == Decimal("0.00049")
    near(number(report, "cost_share_of_result"), Decimal(1) / Decimal("49"))

    # цикл закрыт принудительным выходом: сделка одна, у выхода нет намерения стратегии
    assert number(report, "trades_completed") == Decimal(1)
    assert number(report, "open_cycle_lots") == ZERO
    assert number(report, "average_position_days") == Decimal("2")

    # проскальзывание считается только по заявкам стратегии: у выхода плана нет
    assert number(report, "slippage_vs_plan_bps") == ZERO
    assert points(report, "equity_curve")[-1] == Decimal("100049")
    near(number(report, "time_in_position_share"), Decimal(2) / Decimal(4))


# --- 8b. выход на баре открытия позиции (`ADR-063`) ---------------------------------------


def operator_model(*, flat_bps: int = 10) -> FillModel:
    """Боевая модель с тарифом оператора: 10 б.п. с суммы сделки, минимума и спреда нет.

    Значений по умолчанию у `FillModelConfig` нет (`ADR-059` п. 5), поэтому и здесь тариф назван
    явно: комиссия входа 190 × 10 б.п. = 0.19, выхода 210 × 10 б.п. = 0.21, 525 × 10 б.п. = 0.525
    и 300 × 10 б.п. = 0.30.
    """
    return FillModel(
        config=FillModelConfig(
            commission_flat_bps=flat_bps,
            commission_min_fee=ZERO,
            spread_source="constant_bps",
            spread_constant_bps=0,
        )
    )


def boundary_exit_run(
    specs: Sequence[BarSpec],
    schedule: Mapping[int, Sequence[Intent]],
    *,
    step: timedelta = DAY,
    start: datetime = T0,
) -> tuple[BacktestRun, tuple[Candle, ...]]:
    """Прогон боевой моделью, где граница прекращения торгов — последняя свеча ряда.

    Границу задаёт датасет (`T-501`), а движок требует, чтобы она равнялась `ts` последней свечи
    (`ADR-059` п. 6). Именно поэтому выход может прийти на тот же бар, что и исполнение заявки:
    заявка выпущена на предыдущем баре, исполнена на последнем, и там же закрывается позиция.
    """
    rows = rows_of(tuple(specs), start=start, step=step)
    run = run_of(
        rows,
        strategy=ScriptStrategy(plan=schedule_plan(schedule)),
        model=operator_model(),
        interval_length=step,
        last_trading_bar_ts=rows[-1].ts,
    )
    return run, rows


#: Два бара, где последняя свеча одновременно и бар исполнения: покупка 2 лота по 95 исполняется на
#: баре 1 (касание `low` 90 ≤ 95), закрытие этой же свечи — 105, и им же закрывается позиция.
OPEN_ON_BOUNDARY: Final = (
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
        close=Decimal("105"),
        volume=100,
    ),
)


def test_metrics_reference_выход_на_баре_открытия_позиции_считан_руками() -> None:
    """Позиция открыта и закрыта выходом на одной свече: числа выписаны руками, отказа нет.

    Прежняя правка `metrics` выводила сторону выхода из строки следа фазы исполнения — то есть из
    позиции, **внесённой** в бар, — и на этом прогоне отказывала: «принудительное закрытие на баре 1
    при нулевой позиции». Строка фазы исполнения показывает состояние до баровых исполнений, а
    закрываемую позицию порождает сам бар (`ADR-059` п. 6: объём выхода — позиция после исполнений
    этого бара), поэтому отказ был дефектом слоя метрик, а не легальностью прогона (`ADR-063` п. 1).

    Числа: вход 2 лота по 95 (комиссия 0.19), выход 2 лота по 105 (комиссия 0.21). Кэш — 100 019.60,
    результат 19.60, комиссии 0.40, оборот 400. Цикл завершён выходом: сделка одна, её длительность
    — ноль суток (открытие и закрытие на одной свече), и это измеренный ноль, а не отсутствие.
    Позиции на **конце** обеих свечей нулевые, поэтому и доля времени в позиции — измеренный ноль:
    она считает строку фазы обновления, а не момент внутри бара (`ADR-060` п. 13).
    """
    run, rows = boundary_exit_run(
        OPEN_ON_BOUNDARY,
        {0: [intent_of(lots=2, limit_price=Decimal("95"), reason="вход на границе торгов")]},
    )
    assert [(item.bar_index, item.lots, item.price) for item in run.forced_exits] == [
        (1, 2, Decimal("105"))
    ]
    assert run.position_lots == 0

    report = report_of(run, rows)

    assert number(report, "net_result") == Decimal("19.60")
    assert number(report, "return_total") == Decimal("0.000196")
    assert number(report, "commissions_total") == Decimal("0.40")
    assert number(report, "turnover") == Decimal("400")
    assert number(report, "open_cycle_lots") == ZERO
    assert points(report, "equity_curve") == [Decimal("100000"), Decimal("100019.60")]

    # цикл закрыт выходом, а не заявкой стратегии: сделка всё равно одна и она в плюсе
    assert number(report, "trades_completed") == Decimal(1)
    assert number(report, "win_rate") == ONE
    assert number(report, "expectancy") == Decimal("19.60")
    assert number(report, "average_position_days") == ZERO
    assert absent(report, "average_loss") == "NO_LOSSES"
    assert absent(report, "profit_factor") == "NO_LOSSES"

    # у выхода плана нет: проскальзывание меряет только исполнение заявки (оно ровно по плану)
    assert number(report, "slippage_vs_plan_bps") == ZERO
    assert number(report, "time_in_position_share") == ZERO
    assert absent(report, "drawdown_max_recovery_days") == "ZERO_DRAWDOWN"
    assert absent(report, "calmar") == "ZERO_DRAWDOWN"


def test_metrics_reference_переворот_на_границе_закрыт_выходом_по_новой_позиции() -> None:
    """На границе торгов заявка переворачивает позицию через ноль: выход закрывает **новую**.

    Длинная позиция из двух лотов, а на последнем баре исполняется лимитная продажа пяти лотов:
    позиция становится короткой (−3 л.), и принудительный выход обязан быть **покупкой** трёх лотов
    по закрытию этой же свечи. Прежняя правка выбрала бы сторону по позиции, внесённой в бар
    (+2 лота), и либо отказала бы («объём не равен позиции следа»), либо назвала бы продажу — тогда
    денежный поток исполнений разошёлся бы с кэшем следа (`ADR-060` п. 4). Проверка держит и порядок
    событий внутри бара: выход идёт после баровых исполнений (`ADR-057` п. 2, `ADR-059` п. 6), и без
    него число завершённых циклов стало бы единым вместо двух.

    Числа (ряд из четырёх свечей по сутки, капитал 100 000):
    покупка 2 лота по 95 на баре 1 (комиссия 0.19), продажа 5 лотов по 105 на баре 3 (0.525),
    выход 3 лота по 100 на баре 3 (0.30). Кэш — 100 033.985, результат 33.985, оборот 1015,
    комиссии 1.015. Циклов два: длинный — от бара 1 до бара 3 с результатом 19.285, короткий —
    открыт и закрыт на баре 3 с результатом 14.700; сумма результатов равна результату прогона.
    """
    specs = (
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
            close=Decimal("100"),
            volume=100,
        ),
    )
    run, rows = boundary_exit_run(
        specs,
        {
            0: [intent_of(lots=2, limit_price=Decimal("95"), reason="длинная позиция")],
            2: [
                intent_of(
                    side="sell", lots=5, limit_price=Decimal("105"), reason="переворот на границе"
                )
            ],
        },
    )
    assert [(item.bar_index, item.lots) for item in run.fills] == [(1, 2), (3, 5)]
    assert [(item.bar_index, item.lots) for item in run.forced_exits] == [(3, 3)]
    assert run.position_lots == 0

    report = report_of(run, rows)

    assert number(report, "net_result") == Decimal("33.985")
    assert number(report, "commissions_total") == Decimal("1.015")
    assert number(report, "turnover") == Decimal("1015")
    assert number(report, "open_cycle_lots") == ZERO
    assert points(report, "equity_curve") == [
        Decimal("100000"),
        Decimal("100009.81"),
        Decimal("100019.81"),
        Decimal("100033.985"),
    ]

    # цикла два: разворот через ноль закрывает длинный и открывает короткий, который закрыл выход
    assert number(report, "trades_completed") == Decimal(2)
    assert number(report, "expectancy") == Decimal("16.9925")
    assert number(report, "average_profit") == Decimal("16.9925")
    assert number(report, "average_position_days") == ONE
    assert number(report, "win_rate") == ONE
    assert absent(report, "average_loss") == "NO_LOSSES"

    # обе заявки исполнены по своей цене лимита, у выхода плана нет вовсе
    assert number(report, "slippage_vs_plan_bps") == ZERO
    assert number(report, "time_in_position_share") == Decimal(2) / Decimal(4)


# --- 9. стресс-срез `slippage_bps ±5` -----------------------------------------------------


def test_metrics_reference_стресс_срез_по_двум_готовым_прогонам() -> None:
    """Разности метрик базы и двух веток; знак «база − ветка», второго числа проскальзывания нет.

    Ветки отличаются только комиссией исполнения — так же сдвигается и результат при проскальзывании
    модели: база — по 1 на исполнение (результат 998), нижняя ветка — ноль (1 000), верхняя —
    по 3 (994). Разности итоговой доходности: −0.00002 и +0.00004.
    """

    def build(commission: Decimal) -> MetricsReport:
        run = round_trip_run(
            FLAT,
            lots=100,
            buy_price=Decimal("100"),
            sell_price=Decimal("110"),
            commission=commission,
        )
        return report_of(run, rows_of(FLAT, step=DAY))

    base = build(Decimal("1"))
    down = build(ZERO)
    up = build(Decimal("3"))
    assert metric(base, "slippage_stress").absent_reason == "STRESS_VARIANTS_NOT_PROVIDED"

    slice_ = stress_slice(base, down=down, up=up, shift_bps=STRESS_SHIFT_BASIS_POINTS)
    assert slice_.required_shift_bps == Decimal("5")
    assert slice_.formula_version == FORMULA_VERSION
    assert [variant.shift_bps for variant in slice_.variants] == [Decimal("-5"), Decimal("5")]
    assert [variant.label for variant in slice_.variants] == ["-5 б.п.", "+5 б.п."]

    low, high = slice_.variants
    assert delta_of(low.deltas, "net_result") == Decimal("-2")
    assert delta_of(high.deltas, "net_result") == Decimal("4")
    near(delta_of(low.deltas, "return_total"), Decimal("-0.00002"))
    near(delta_of(high.deltas, "return_total"), Decimal("0.00004"))
    assert delta_absent(low.deltas, "slippage_stress") == "STRESS_METRIC_ABSENT"
    assert len(low.deltas) == len(base.scalars) == len(METRIC_NAMES)
    assert slice_.base is base


# --- 10. VaR95 и CVaR95: метод ближайшего ранга ---------------------------------------


def test_metrics_reference_VaR95_и_CVaR95_точкой_ближайшего_ранга() -> None:
    """Один обвал в ряду: VaR95 — самая нижняя точка, а не соседняя и не среднее двух.

    Девятнадцать суточных свечей: 19 наблюдений дневных доходностей (первая точка мерится от
    начального капитала), из них одна отрицательная — обвал `110 → 90` то есть `−20/110 = −2/11`, две
    нулевые и шестнадцать положительных, все разные. Ранг квантиля — `ceil(19 × (100 − 95) %) = 1`,
    то есть первая точка отсортированного ряда; `floor` дал бы нулевой ранг и последнюю точку ряда
    (самый верхний наблюдение), а ранг 2 — нулевую доходность. CVaR95 — среднее наблюдений, не
    больших VaR95: здесь это одно наблюдение, то есть то же число (`ADR-060` п. 5).
    """
    closes = [
        Decimal("100"),
        Decimal("100"),
        Decimal("101"),
        Decimal("102"),
        Decimal("103"),
        Decimal("104"),
        Decimal("105"),
        Decimal("106"),
        Decimal("107"),
        Decimal("108"),
        Decimal("109"),
        Decimal("110"),
        Decimal("90"),
        Decimal("91"),
        Decimal("92"),
        Decimal("93"),
        Decimal("94"),
        Decimal("95"),
        Decimal("96"),
    ]
    rows = rows_of(specs_by_close(closes), step=DAY)
    run = long_run(closes, lots=10)
    report = report_of(run, rows, initial_equity=Decimal("1000"))

    daily = points(report, "daily_returns")
    assert len(daily) == 19
    assert len([value for value in daily if value < 0]) == 1
    assert len([value for value in daily if value == 0]) == 2

    crash = Decimal("-20") / Decimal("110")
    var95 = number(report, "var95_daily")
    cvar95 = number(report, "cvar95_daily")
    near(var95, crash, tol=Decimal("1e-25"))
    near(cvar95, crash, tol=Decimal("1e-25"))
    assert var95 == min(daily), "VaR95 обязан быть нижней точкой ряда, а не соседней"
    assert var95 < ZERO
    assert max(daily) > ZERO
    assert number(report, "volatility_daily") > ZERO
    assert Decimal("95") == VAR_CONFIDENCE_PERCENT


def test_metrics_reference_VaR95_второй_точкой_на_ряду_из_23_свечей() -> None:
    """23 свечи: ранг квантиля `ceil(23 × 5 %) = 2`, и это **не** минимальная доходность.

    Проверка выше держит случай `n = 19`, где ранг прижимается нижней границей к единице и VaR
    совпадает с самой нижней точкой ряда. Здесь ряд длиннее: правило ближайшего ранга выбирает
    **вторую** точку отсортированного ряда, а `floor` вместо `ceil` вернул бы первую — то есть
    чужое число. Разрыв между двумя нижними точками сделан заметным намеренно: обвал `110 → 100`
    это `−1/11`, просадка `105 → 104` — `−1/105`. Две точки ряда доходностей нулевые (первая
    мерится от начального капитала), девятнадцать — положительные (`ADR-060` п. 5).
    """
    closes = [
        Decimal("100"),
        Decimal("100"),
        Decimal("105"),
        Decimal("104"),
        Decimal("110"),
        Decimal("100"),
        Decimal("106"),
        Decimal("112"),
        Decimal("118"),
        Decimal("124"),
        Decimal("130"),
        Decimal("136"),
        Decimal("142"),
        Decimal("148"),
        Decimal("154"),
        Decimal("160"),
        Decimal("166"),
        Decimal("172"),
        Decimal("178"),
        Decimal("184"),
        Decimal("190"),
        Decimal("196"),
        Decimal("202"),
    ]
    rows = rows_of(specs_by_close(closes), step=DAY)
    run = long_run(closes, lots=10)
    report = report_of(run, rows, initial_equity=Decimal("1000"))

    daily = points(report, "daily_returns")
    assert len(daily) == 23
    assert len([value for value in daily if value < 0]) == 2
    assert len([value for value in daily if value == 0]) == 2

    worst = Decimal("-1") / Decimal("11")
    second = Decimal("-1") / Decimal("105")
    ordered = sorted(daily)
    near(ordered[0], worst, tol=Decimal("1e-25"))
    near(ordered[1], second, tol=Decimal("1e-25"))

    var95 = number(report, "var95_daily")
    cvar95 = number(report, "cvar95_daily")
    assert var95 != ordered[0], "на этом ряду VaR95 — вторая точка, а не минимум"
    near(var95, second, tol=Decimal("1e-25"))
    near(cvar95, (worst + second) / Decimal(2), tol=Decimal("1e-25"))
    assert cvar95 < var95, "ожидание хвоста обязано быть ниже точки хвоста"


# --- 11. единица, версия, замкнутость набора, детерминизм ----------------------------------


def test_metrics_reference_единица_и_версия_формулы_у_каждой_метрики() -> None:
    """Строка `§11.2` «с единицей и версией формулы» исполнена у каждой записи отчёта."""
    rows = rows_of(FLAT, step=DAY)
    run = round_trip_run(
        FLAT, lots=100, buy_price=Decimal("100"), sell_price=Decimal("110"), commission=ZERO
    )
    report = report_of(run, rows)

    assert {item.name for item in report.scalars} == METRIC_NAMES == set(METRIC_FORMULAS)
    assert set(METRIC_SERIES_FORMULAS) == METRIC_SERIES_NAMES
    assert {item.name for item in report.series} == METRIC_SERIES_NAMES
    assert METRIC_ADDITIONS.keys() <= METRIC_NAMES
    assert report.formula_version == FORMULA_VERSION
    assert FORMULA_VERSION.count("/") == 1, "версия формул обязана быть именем с ревизией"

    for item in report.scalars:
        assert item.unit == METRIC_UNITS_BY_NAME[item.name]
        assert item.unit in METRIC_UNITS
        assert item.formula_version == FORMULA_VERSION
        assert item.formula == METRIC_FORMULAS[item.name]
        assert (item.value is None) == (item.absent_reason is not None)

    assert series(report, "equity_curve").unit == "currency"
    assert series(report, "monthly_returns").unit == "ratio"
    assert series(report, "daily_returns").unit == "ratio_per_observation"


def test_metrics_reference_тот_же_вход_даёт_те_же_числа() -> None:
    """Детерминизм `§13.3` п. 8: два прогона на одном ряду и один и тот же отчёт.

    Своего источника времени у модуля нет: моменты приходят из следа и ряда свечей, поэтому
    «сегодня» не влияет ни на одну метрику.
    """
    rows = rows_of(FLAT, step=DAY)
    first = round_trip_run(
        FLAT, lots=100, buy_price=Decimal("100"), sell_price=Decimal("110"), commission=ZERO
    )
    second = round_trip_run(
        FLAT, lots=100, buy_price=Decimal("100"), sell_price=Decimal("110"), commission=ZERO
    )
    assert report_of(first, rows) == report_of(second, rows)


def test_metrics_reference_набор_метрик_не_ряды_метрологии() -> None:
    """Метрики прогона — значения, а не ряды `/metrics`: реестр `ADR-039` срезом не затронут.

    Проверка читает исходник модуля: обращений к метрологии, базе и Alembic в нём нет, поэтому
    расхождение с перечнем `TZ` §12.2 остаётся названной позицией (`ADR-060` п. 8), а не молча
    размытым расширением реестра.
    """
    tree = ast.parse(METRICS_SOURCE.read_text(encoding="utf-8"))
    imports = {
        node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module
    } | {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    forbidden = (
        "packages.storage",
        "packages.common.metrics",
        "sqlalchemy",
        "alembic",
        "prometheus_client",
    )
    offenders = [
        name for name in forbidden if any(m == name or m.startswith(name) for m in imports)
    ]
    assert not offenders, f"носитель метрологии или базы появился в модуле: {offenders}"
    assert "packages.indicators" in imports, "порядок ряда свечей сверяется общим слоем"
