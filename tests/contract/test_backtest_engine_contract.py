"""Контракт событийного движка бэктеста и общего контракта стратегии: написания `TZ` §11.2,
эскиз `§2.3`, `REQ-arch-03`/`AC-arch-03` и границы задачи `T-502` (`ADR-057`, срез `R1`).

Поведение держат `tests/unit/test_backtest_event_order.py` и
`tests/unit/test_backtest_no_lookahead.py`. Здесь проверяется то, что разъезжается тихо:

* **написания фаз из `§11.2`** — стрелки ТЗ и реестр `PHASE_TZ_SPELLINGS` совпадают в обе стороны:
  «добавить свою фазу» и «забыть названную» красят CI одинаково (`§11.2`: «порядок событий внутри
  бара строго определён и зафиксирован в тестах»);
* **режим `bar_close_assumption` назван ТЗ и запрещён для стратегий M1** — движок обязан отказывать,
  а не исполнять «по просьбе»; третьего режима у `§11.2` нет;
* **поля и домены `Intent`** — эскиз `§2.3` и датакласс совпадают в обе стороны, а отступления
  закрыты реестром `ENGINE_ASSIGNED_INTENT_FIELDS` с основанием на каждое;
* **типы входа и выхода из `REQ-arch-03`** — семь имён, ни одного лишнего; `AC-arch-03` — слои не
  импортируют `broker_gateway`, `order_executor`, `storage`; второй копии `Intent` в репозитории нет;
* **правил модели исполнения в движке нет**: имена таблицы «Модель исполнения» `§11.2` читаются
  из текста ТЗ и обязаны стоять в `fill_model.py` (`T-503`, `ADR-059`), но их нет в `engine.py` и
  `phases.py` — движок держит форму вердикта, контроль числа и единственное слово `forced_exit`;
* **датасетов `T-501` и предупреждений `T-506` в пакете нет и они не изображены**: имена
  датасетов и загрузчика `§11.1` и коды предупреждений `§11.4` читаются из текста ТЗ и отсутствуют
  в исходниках пакета; файла `datasets.py` нет, состав файлов пакета закрыт. Метрики `§11.2`
  заведены срезом `T-504` (`metrics.py`, `ADR-060`), оптимизатор и walk-forward `§11.3` — срезом
  `T-505` (`optimizer.py`, `ADR-061`); у обоих носителя хранения нет: имя таблицы из ТЗ в коде не
  заведено, слоты Alembic `0009`/`0010` не занимались. `§11.3` держится закрытыми реестрами слоя и
  читается из текста ТЗ в обе стороны — и написания методов, и числа (окна, порог, потолок точек,
  воркеры по контурам, лимит времени, стресс-периоды); Bayesian и Optuna остаются отказом без ADR;
* **чисел и времени у слоя нет**: `float`-литералов ноль (`§15`), источника времени ноль
  (`§13.3` п. 8), закрытый список имён констант не содержит имён вида «окно/порог/комиссия»;
* **проверка «отравленного бара» (`§13.3` п. 7) не подменена пустой**: в файле проверки есть и
  чувствительная, и безразличная половины;
* **чекбокс `T-502` не снят**, `ADR-057` называет прочтения и границы, подавлений в файлах среза
  ноль (база 14).
"""

from __future__ import annotations

import ast
import inspect
import operator
import re
from dataclasses import fields, is_dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import pytest

import packages.backtest as backtest
import packages.backtest.metrics as metrics
import packages.strategy_engine as strategy_engine
from packages.backtest import (
    BAR_CLOSE_ASSUMPTION,
    CLOSED_BARS_ONLY,
    CLOSED_CANDLE_ONLY_FIELDS,
    DECISION_PHASES,
    EVENT_PHASES,
    LOOKAHEAD_MODES,
    M1_ALLOWED_LOOKAHEAD_MODES,
    ORDER_EXECUTION,
    PHASE_BAR_FIELDS,
    PHASE_TZ_SPELLINGS,
    POSITION_AND_CASH_UPDATE,
    run_bars,
)
from packages.backtest.optimizer import (
    AGGREGATION_MEAN_OUT_OF_SAMPLE,
    CONTOUR_DEVELOPMENT,
    CONTOUR_PRODUCTION,
    LAYER_CONCURRENCY,
    MAX_GRID_POINTS_DEFAULT,
    MAX_NEIGHBOUR_DIFFERENCE_PERCENT,
    MAX_WORKERS_BY_CONTOUR,
    MAX_WORKERS_DEVELOPMENT,
    MAX_WORKERS_PRODUCTION,
    MEMORY_BUDGET_NOTE,
    METHOD_TZ_SPELLINGS,
    MIN_STRESS_PERIODS,
    MIN_WALK_FORWARD_WINDOWS,
    OBJECTIVE_DIRECTIONS,
    ROLE_IN_SAMPLE,
    ROLE_OUT_OF_SAMPLE,
    ROLE_TZ_SPELLINGS,
    RUN_TIME_LIMIT_MINUTES,
    SCORE_ABSENT_REASONS,
    SEARCH_METHODS,
    SPLIT_SCHEME_SHIFT_FORWARD,
    SPLIT_SCHEMES,
    STABILITY_OVERFIT,
    STABILITY_STABLE,
    STABILITY_STATES,
    STABILITY_UNMEASURED,
    STABILITY_UNMEASURED_REASONS,
    WINDOW_AGGREGATIONS,
    WINDOW_ROLES,
)
from packages.indicators import Candle
from packages.strategy_engine import (
    ENGINE_ASSIGNED_INTENT_FIELDS,
    ORDER_TYPES,
    PRICE_TYPES,
    SIDES,
    STRATEGY_INPUT_KINDS,
    STRATEGY_OUTPUT_KINDS,
    TIME_IN_FORCE_VALUES,
    CurrentBarFacts,
    Intent,
)
from tests.paths import ROOT

TZ_BACKTEST: Final = ROOT / "docs" / "tz" / "11-backtest.md"
TZ_ARCHITECTURE: Final = ROOT / "docs" / "tz" / "02-architecture.md"
TZ_TESTING: Final = ROOT / "docs" / "tz" / "13-testing-and-acceptance.md"
ADR_060: Final = ROOT / "docs" / "adr" / "ADR-060-backtest-metric-set-and-absent-reasons.md"
ADR_061: Final = (
    ROOT / "docs" / "adr" / "ADR-061-backtest-optimizer-walk-forward-stability-and-budgets.md"
)
ADR_057: Final = (
    ROOT / "docs" / "adr" / "ADR-057-backtest-event-order-and-single-strategy-contract.md"
)
TODO: Final = ROOT / "tasks" / "todo.md"

BACKTEST_PACKAGE: Final = ROOT / "packages" / "backtest"
STRATEGY_PACKAGE: Final = ROOT / "packages" / "strategy_engine"

#: Состав файлов пакетов закрыт: `datasets.py` появляется своей задачей (`T-501`), а не молча
#: внутри чужого среза. `optimizer.py` заведён срезом `T-505` (`ADR-061`) и держит сетку,
#: walk-forward, вердикт устойчивости, стресс-периоды и бюджеты `§11.3` — но не вторую формулу
#: показателей и не носитель их хранения. `fill_model.py` заведён срезом `T-503`
#: (`ADR-059`) — это единственный файл пакета, которому разрешены правила модели; `metrics.py`
#: заведён срезом `T-504` (`ADR-060`) и держит формулы метрик, но не правила исполнения и не
#: носитель хранения: имени таблицы из ТЗ в пакете нет.
PACKAGE_FILES: Final[dict[Path, set[str]]] = {
    BACKTEST_PACKAGE: {
        "__init__.py",
        "engine.py",
        "fill_model.py",
        "metrics.py",
        "optimizer.py",
        "phases.py",
    },
    STRATEGY_PACKAGE: {"__init__.py", "contract.py"},
}

#: Исходники, которым правила модели запрещены вовсе: движок, слово фаз, метрики, оптимизатор и
#: контракт стратегии. `fill_model.py` из набора исключён намеренно — он и есть место правил
#: (`ADR-059` п. 1). `metrics.py` описывает уже исполненное: проскальзывание он сверяет с
#: планом заявки, а не пересчитывает правило (`ADR-060` п. 9).
RULE_FREE_SOURCES: Final[tuple[Path, ...]] = (
    BACKTEST_PACKAGE / "engine.py",
    BACKTEST_PACKAGE / "metrics.py",
    BACKTEST_PACKAGE / "optimizer.py",
    BACKTEST_PACKAGE / "phases.py",
    STRATEGY_PACKAGE / "__init__.py",
    STRATEGY_PACKAGE / "contract.py",
)

#: Исходники, где написаний и чисел таблицы «Модель исполнения» не должно быть ни в каком виде:
#: движок, слой фаз и оптимизатор. Оптимизатор входит в набор потому, что `§11.3` вправе перебирать
#: только параметры стратегии: тариф, доля объёма бара и проскальзывание — значения оператора
#: (`ADR-059` п. 5), и оптимизировать их слой не может (`ADR-061` п. 7).
MODEL_RULE_FREE_SOURCES: Final[tuple[Path, ...]] = (
    BACKTEST_PACKAGE / "engine.py",
    BACKTEST_PACKAGE / "phases.py",
    BACKTEST_PACKAGE / "optimizer.py",
)

#: Имена и значения правил из таблицы «Модель исполнения» `§11.2`. `fill_model.py` обязан называть
#: их все, `engine.py` и `phases.py` — не называть ни одного (`ADR-059` п. 1). Слова `bestprice`
#: и `FillModel` в списке стоят потому, что порядок цен по типу заявки и имя конфигурации — тоже
#: правило модели: движок не знает ни того, ни другого.
MODEL_RULE_MARKS: Final[tuple[str, ...]] = (
    "bestprice",
    "commission.model",
    "corporate_actions",
    "dividends_reinvest",
    "FillModel",
    "flat_bps",
    "gap_rule",
    "limit_touch",
    "market_slippage_bps",
    "min_fee",
    "orderbook",
    "participation",
    "per_lot_fee",
    "pessimistic",
    "queue_position",
    "spread.from",
    "worse_price",
)

#: Корни импортов, разрешённые пакетам среза: стандартная библиотека этого среза и свои пакеты.
ALLOWED_IMPORT_ROOTS: Final[frozenset[str]] = frozenset(
    {
        "__future__",
        "collections",
        "dataclasses",
        "datetime",
        "decimal",
        "itertools",
        "types",
        "typing",
        "uuid",
    }
)
ALLOWED_PROJECT_ROOTS: Final[dict[Path, frozenset[str]]] = {
    BACKTEST_PACKAGE: frozenset(
        {"packages.backtest", "packages.indicators", "packages.strategy_engine"}
    ),
    STRATEGY_PACKAGE: frozenset({"packages.strategy_engine", "packages.indicators"}),
}

#: Закрытый список имён констант верхнего уровня обоих пакетов. Любая новая константа обязана быть
#: названа здесь; имена вида `DEFAULT_PERIOD`, `PARTICIPATION_CAP`, `COMMISSION_MODEL` в этом списке
#: появиться не могут — это числа отсутствующих половин (`T-503`, `T-502`).
PACKAGE_CONSTANTS: Final[frozenset[str]] = frozenset(
    {
        "BAR_ARRIVAL",
        "BAR_CLOSE_ASSUMPTION",
        "CLOSED_BARS_ONLY",
        "CLOSED_CANDLE_ONLY_FIELDS",
        "DECISION_PHASES",
        "ENGINE_ASSIGNED_INTENT_FIELDS",
        "EVENT_PHASES",
        "INDICATORS_ON_CLOSED_BARS",
        "LOOKAHEAD_MODES",
        "M1_ALLOWED_LOOKAHEAD_MODES",
        "ORDER_EXECUTION",
        "ORDER_TYPES",
        "ORDERS_FOR_NEXT_BAR",
        "PHASE_BAR_FIELDS",
        "PHASE_TZ_SPELLINGS",
        "POSITION_AND_CASH_UPDATE",
        "PRICE_TYPES",
        "SIDES",
        "STRATEGY_INPUT_KINDS",
        "STRATEGY_OUTPUT_KINDS",
        "STRATEGY_SIGNALS",
        "TIME_IN_FORCE_VALUES",
        # --- имена `fill_model.py` и `phases.py` (`T-503`, `ADR-059`). Числа здесь —
        # написания и значения из таблицы `§11.2`; операторские числа (`commission_flat_bps`,
        # `spread_constant_bps`) среди констант появления не имеют: их задаёт только оператор.
        "BASIS_POINTS",
        "COMMISSION_MODEL_COMPONENTS",
        "COMMISSION_PER_LOT_FEE",
        "CORPORATE_ACTIONS_ADJUSTED_PRICES",
        "CORPORATE_ACTIONS_MODES",
        "CORPORATE_ACTIONS_RAW_PRICES",
        "DEFERRED_CARRIERS",
        "DIVIDENDS_REINVEST_DEFAULT",
        "FORCED_EXIT_MARKER",
        "GAP_RULES",
        "GAP_RULE_WORSE_PRICE",
        "LIMIT_TOUCH_CONDITIONS",
        "MARKET_SLIPPAGE_BPS",
        "OPERATOR_ONLY_FIELDS",
        "ORDER_TYPE_PRICE_RULES",
        "PARTICIPATION_CAP",
        "QUEUE_POSITIONS",
        "QUEUE_POSITION_PESSIMISTIC",
        "SPREAD_SOURCE_CONSTANT_BPS",
        "SPREAD_SOURCE_ORDERBOOK",
        "SPREAD_SOURCES",
        "TAX_AGENT_NOTE",
        "TAX_MODES",
        "TAX_OFF",
        "UNSUPPORTED_ORDER_TYPES",
        # --- имена `metrics.py` (`T-504`, `ADR-060`). Чисел оператора здесь нет: шаг
        # стресс-среза и доверительная вероятность — написания строк `§11.2`, а тариф,
        # доля объёма бара и проскальзывание остаются у модели (`ADR-059` п. 5).
        "DAYS_PER_YEAR",
        "FORMULA_VERSION",
        "METRIC_ABSENT_REASONS",
        "METRIC_ADDITIONS",
        "METRIC_CONTEXT",
        "METRIC_FORMULAS",
        "METRIC_NAMES",
        "METRIC_PRECISION",
        "METRIC_SERIES_ADDITIONS",
        "METRIC_SERIES_FORMULAS",
        "METRIC_SERIES_NAMES",
        "METRIC_UNITS",
        "METRIC_UNITS_BY_NAME",
        "SECONDS_PER_DAY",
        "STRESS_SHIFT_BASIS_POINTS",
        "VAR_CONFIDENCE_PERCENT",
        # --- имена `optimizer.py` (`T-505`, `ADR-061`). Числа при них — написания и значения
        # строки `§11.3`; операторских чисел среди них нет: конфигурацию модели исполнения
        # оптимизатор не перебирает и не подставляет (`ADR-059` п. 5).
        "AGGREGATION_MEAN_OUT_OF_SAMPLE",
        "CONTOUR_DEVELOPMENT",
        "CONTOUR_PRODUCTION",
        "LAYER_CONCURRENCY",
        "MAX_GRID_POINTS_DEFAULT",
        "MAX_NEIGHBOUR_DIFFERENCE_PERCENT",
        "MAX_WORKERS_BY_CONTOUR",
        "MAX_WORKERS_DEVELOPMENT",
        "MAX_WORKERS_PRODUCTION",
        "MEMORY_BUDGET_NOTE",
        "METHOD_TZ_SPELLINGS",
        "MIN_STRESS_PERIODS",
        "MIN_WALK_FORWARD_WINDOWS",
        "OBJECTIVE_DIRECTIONS",
        "PERCENT_SCALE",
        "ROLE_IN_SAMPLE",
        "ROLE_OUT_OF_SAMPLE",
        "ROLE_TZ_SPELLINGS",
        "RUN_TIME_LIMIT_MINUTES",
        "SCORE_ABSENT_REASONS",
        "SEARCH_METHODS",
        "SPLIT_SCHEMES",
        "SPLIT_SCHEME_SHIFT_FORWARD",
        "STABILITY_OVERFIT",
        "STABILITY_STABLE",
        "STABILITY_STATES",
        "STABILITY_UNMEASURED",
        "STABILITY_UNMEASURED_REASONS",
        "WINDOW_AGGREGATIONS",
        "WINDOW_ROLES",
        "_LCG_ADDEND",
        "_LCG_MODULUS",
        "_LCG_MULTIPLIER",
    }
)

#: Что слой оптимизатора вправе взять из соседних модулей пакета: точку входа прогона, точку входа
#: метрик и форму отчёта. Всё остальное — внутренние примитивы чужих слоёв, и второй расчёт
#: показателей начинается ровно с того, что в них заглянут (`ADR-061` п. 2). Проверка двусторонняя:
#: лишние имена не дают заглянуть внутрь, пропавшие красят CI как отказ слоя читать готовый отчёт.
OPTIMIZER_ENGINE_IMPORTS: Final[frozenset[str]] = frozenset(
    {"BacktestRun", "ExecutionPort", "StrategyPort", "run_bars"}
)
OPTIMIZER_METRICS_IMPORTS: Final[frozenset[str]] = frozenset(
    {"METRIC_NAMES", "MetricValue", "MetricsReport", "run_metrics"}
)
OPTIMIZER_PHASES_IMPORTS: Final[frozenset[str]] = frozenset({"EVENT_PHASES", "BacktestSetupError"})

#: Имена операций, которых в слое оптимизатора быть не может: они встречаются в формулах
#: показателей (`metrics.py`) или в арифметике модели (`fill_model.py`). Агрегат совокупности окон —
#: сложение и деление на число окон; возведения в степень, корней, логарифмов и квантования в нём
#: нет (`ADR-061` п. 5).
OPTIMIZER_FORBIDDEN_CALLS: Final[frozenset[str]] = frozenset(
    {"Context", "exp", "ln", "log", "log2", "log10", "localcontext", "pow", "quantize", "sqrt"}
)

#: Имена констант `optimizer.py`, которые называет сам `§11.3`. Подстроки `WINDOW`, `PERIOD` и
#: `DEFAULT` запрещены в именах исходников без правил, потому что отсылают к конфигурации стратегии
#: (`T-402`) или к модели исполнения (`T-503`) — но окно walk-forward, стресс-период и «по умолчанию
#: 200» из строки бюджетов относятся к таблице `§11.3`, то есть к самому слою. Основание на каждое
#: имя; перечень красен и когда имя исчезло из слоя, и когда основания для него забыли (`ADR-061`
#: п. 8).
SEARCH_OWN_NUMBER_NAMES: Final[dict[str, str]] = {
    "MIN_WALK_FORWARD_WINDOWS": "`§11.3`: «минимум 5 окон „обучение → проверка“ сдвигом вперёд»",
    "MIN_STRESS_PERIODS": "`§11.3`: «3 исторических стресс-периода»",
    "MAX_GRID_POINTS_DEFAULT": "`§11.3`: «максимум точек сетки на прогон (по умолчанию 200)»",
    "WINDOW_AGGREGATIONS": "агрегат по окнам той же строки `§11.3`",
    "WINDOW_ROLES": "роли окон «обучение → проверка» той же строки `§11.3`",
    "_LCG_MULTIPLIER": "множитель детерминированного генератора случайной выборки (`ADR-061` п. 9)",
    "_LCG_ADDEND": "слагаемое того же генератора",
    "_LCG_MODULUS": "модуль того же генератора",
}

#: Строка перечня «Метрики (обязательный набор)» `§11.2` → идентификаторы метрик модуля. Раздел
#: записан прозой, поэтому соответствие держит этот закрытый реестр контракта: правка ТЗ, пропажа
#: метрики или новый ряд без основания красят проверку (`ADR-060` п. 3).
TZ_METRIC_IDS: Final[dict[str, frozenset[str]]] = {
    "итоговая": frozenset({"return_total"}),
    "CAGR": frozenset({"cagr"}),
    "по месяцам": frozenset({"monthly_returns"}),
    "максимальная просадка (глубина и длительность)": frozenset(
        {"drawdown_max_depth", "drawdown_max_duration_bars"}
    ),
    "макс. просадка в днях восстановления": frozenset({"drawdown_max_recovery_days"}),
    "волатильность дневных доходностей": frozenset({"volatility_daily"}),
    "VaR95 (исторический)": frozenset({"var95_daily"}),
    "Sharpe": frozenset({"sharpe"}),
    "Sortino": frozenset({"sortino"}),
    "Calmar": frozenset({"calmar"}),
    "число сделок": frozenset({"trades_completed"}),
    "win rate": frozenset({"win_rate"}),
    "средний профит/убыток": frozenset({"average_profit", "average_loss"}),
    "profit factor": frozenset({"profit_factor"}),
    "expectancy": frozenset({"expectancy"}),
    "средняя длительность позиции": frozenset({"average_position_days"}),
    "максимальное число последовательных убытков": frozenset({"max_consecutive_losses"}),
    "средний проскальзывание vs план": frozenset({"slippage_vs_plan_bps"}),
    "оборот": frozenset({"turnover"}),
    "доля времени в позиции": frozenset({"time_in_position_share"}),
    "чувствительность к `slippage_bps ±5`": frozenset({"slippage_stress"}),
    "суммарные комиссии": frozenset({"commissions_total"}),
    "доля издержек в P&L-результате": frozenset({"cost_share_of_result"}),
}


#: Единица каждой метрики — литералом контракта. Строка `§11.2` требует отдавать метрику «с
#: единицей и версией формулы», но сами единицы ТЗ не называет: значит выбор единицы держится
#: этим перечнем, а не только согласованностью реестров модуля между собой (`ADR-060` п. 3).
#: Правка единицы («годы» у CAGR стали «долей») красит проверку, а не остаётся зелёной.
EXPECTED_METRIC_UNITS: Final[dict[str, str]] = {
    "return_total": "ratio",
    "net_result": "currency",
    "cagr": "ratio_per_year",
    "drawdown_max_depth": "ratio",
    "drawdown_max_duration_bars": "bars",
    "drawdown_max_recovery_days": "days",
    "volatility_daily": "ratio_per_observation",
    "var95_daily": "ratio_per_observation",
    "cvar95_daily": "ratio_per_observation",
    "sharpe": "ratio",
    "sortino": "ratio",
    "calmar": "ratio_per_year",
    "trades_completed": "count",
    "win_rate": "ratio",
    "average_profit": "currency",
    "average_loss": "currency",
    "profit_factor": "ratio",
    "expectancy": "currency",
    "average_position_days": "days",
    "max_consecutive_losses": "count",
    "slippage_vs_plan_bps": "basis_points",
    "turnover": "currency",
    "time_in_position_share": "ratio",
    "slippage_stress": "ratio",
    "commissions_total": "currency",
    "cost_share_of_result": "ratio",
    "open_cycle_lots": "lots",
}

#: Закрытый перечень единиц набора: девятое имя не заводится молча, а правка подписи одной единицы
#: обязана быть замечена здесь же.
EXPECTED_UNIT_VOCABULARY: Final[frozenset[str]] = frozenset(
    {
        "ratio",
        "ratio_per_year",
        "ratio_per_observation",
        "currency",
        "bars",
        "days",
        "count",
        "basis_points",
        "lots",
    }
)


#: Подстроки, запрещённые в именах констант исходников без правил: окно, порог, комиссия,
#: проскальзывание, доля участия — всё это принадлежит конфигурации стратегии (`T-402`) или модели
#: исполнения (`T-503`). Проба читает `RULE_FREE_SOURCES`: у `fill_model.py` эти имена законны
#: ровно потому, что это его таблица (`ADR-059` п. 1).
FORBIDDEN_CONSTANT_NAME_MARKS: Final[tuple[str, ...]] = (
    "DEFAULT",
    "PERIOD",
    "WINDOW",
    "CAP",
    "FEE",
    "BPS",
    "COMMISSION",
    "SLIPPAGE",
    "TOUCH",
    "PARTICIPATION",
    "GAP",
    "THRESHOLD",
    "TOLERANCE",
    "INCREMENT",
)

#: Порядок полей `Intent`, перенесённых в конец: датакласс не собирает поля без значений по
#: умолчанию после полей с ними. Основание — форма языка, отступление названо `ADR-057`.
INTENT_TAIL_FIELDS: Final[dict[str, str]] = {
    "limit_price": "может быть `None` у `market`/`bestprice` (`§2.3`)",
    "expires_at": "может быть `None` (`§2.3`: время жизни намерения опционально)",
    "intent_id": "заполняет сторона записи намерения (`§7.2` п. 1)",
    "strategy_id": "заполняет планировщик экземпляра (`REQ-arch-05`)",
}

#: Ряды проверок этого среза: файл порядка фаз, файл «отравленного бара» и общий носитель рядов.
SLICE_TEST_FILES: Final[tuple[Path, ...]] = (
    ROOT / "tests" / "unit" / "test_backtest_event_order.py",
    ROOT / "tests" / "unit" / "test_backtest_no_lookahead.py",
    ROOT / "tests" / "unit" / "test_backtest_fill_rules.py",
    ROOT / "tests" / "unit" / "test_backtest_forced_exit.py",
    ROOT / "tests" / "unit" / "test_metrics_reference.py",
    ROOT / "tests" / "unit" / "test_metrics_degenerate.py",
    ROOT / "tests" / "unit" / "test_backtest_optimizer.py",
)
ROWS_SUPPORT: Final = ROOT / "tests" / "unit" / "backtest_rows.py"


# --- разбор текста ТЗ ---------------------------------------------------------------------


def backtest_tz() -> str:
    return TZ_BACKTEST.read_text(encoding="utf-8")


def architecture_tz() -> str:
    return TZ_ARCHITECTURE.read_text(encoding="utf-8")


def tz_section(start: str, end: str) -> str:
    """Кусок текста ТЗ между маркерами — ровно так, как это делает контракт `ADR-056`."""
    text = backtest_tz()
    begin = text.index(start)
    stop = text.index(end, begin)
    return text[begin:stop]


def tz_phase_spellings() -> list[str]:
    """Шесть написаний фаз из строки со стрелками `§11.2`, по порядку ТЗ.

    Чтение — по стрелкам, а не по списку backtick-блоков: вся строка заключена в один блок, и
    нарезка по обратным кавычкам вернула бы один кусок прозы вместо шести фаз.
    """
    block = tz_section("Порядок событий внутри бара", "`close` текущего бара")
    start = block.index("приход бара")
    arrow_line = block[start : block.index("`", start)]
    parts = [item.strip() for item in arrow_line.replace("\n  ", " ").replace("\n", " ").split("→")]
    return [part.strip().strip(".").strip() for part in parts if part.strip()]


def tz_fill_model_names() -> list[str]:
    """Первый столбец таблицы «Модель исполнения» `§11.2` — параметр, который задаёт оператор."""
    block = tz_section("### Модель исполнения", "### Метрики")
    names = re.findall(r"^\| `([^`]+)`", block, flags=re.MULTILINE)
    delisting = re.findall(r"пометкой `([a-z_]+)`", block)
    return names + delisting


def tz_metric_names() -> list[str]:
    """Имена из раздела «Метрики» `§11.2`: backtick-идентификаторы плюс названные слова."""
    block = tz_section("### Метрики", "`REQ-backtest-02`")
    backticked = [
        name for name in re.findall(r"`([^`]+)`", block) if re.fullmatch(r"[a-z_.]{4,}", name)
    ]
    words = [word for word in ("CAGR", "Sharpe", "Sortino", "Calmar", "VaR95") if word in block]
    assert words, "не удалось прочитать перечень метрик `§11.2`"
    return backticked + words


def tz_dataset_names() -> list[str]:
    """Имена датасета, манифеста и разрывов из `§11.1` — половина `T-501` и `T-206`."""
    block = tz_section("## 11.1 Загрузчик истории", "## 11.2 Событийный движок")
    return [
        name
        for name in re.findall(r"`([a-z_.]{4,}(?:\.[a-z_]+)?)`", block)
        if name not in {"interval", "limit", "backoff", "history", "whitelist"}
    ]


def tz_warning_codes() -> list[str]:
    """Коды предупреждений `§11.4` — половина UI (`T-506`)."""
    block = tz_section("## 11.4 Прозрачность результата", "## 11.5")
    return sorted(set(re.findall(r"`([A-Z][A-Z_]{3,})`", block)))


def tz_intent_sketch() -> list[tuple[str, str]]:
    """Эскиз `class Intent` из `§2.3`: пары «имя поля → строка типа» по порядку ТЗ."""
    text = architecture_tz()
    start = text.index("class Intent:")
    block = text[start : text.index("```", start)]
    return re.findall(r"^    ([a-z_]+): ([^\n#]+)", block, flags=re.MULTILINE)


def tz_arch_03_kinds() -> list[str]:
    """Имена входа и выхода из `REQ-arch-03` — по порядку текста ТЗ."""
    text = architecture_tz()
    start = text.index("`REQ-arch-03`")
    block = text[start : text.index("проверяется тестом", start)]
    return list(re.findall(r"`([A-Z][A-Za-z]+)`", block))


def tz_ac_03_forbidden_imports() -> list[str]:
    """Перечень `AC-arch-03`: что слоям `strategy_*` импортировать нельзя."""
    text = architecture_tz()
    start = text.index("`AC-arch-03`")
    block = text[start : text.index("storage`", start) + len("storage`")]
    return re.findall(r"`([a-z_]+)`", block)


# --- исходники пакетов -------------------------------------------------------------------


def package_files(package: Path) -> list[Path]:
    present = {path.name for path in package.glob("*.py")}
    assert (
        present == PACKAGE_FILES[package]
    ), f"{package}: состав файлов пакета разъехался: {sorted(present)}"
    return sorted(path for path in package.glob("*.py"))


def tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def imported_names(path: Path) -> list[str]:
    names: list[str] = []
    for node in ast.walk(tree(path)):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.append(node.module)
    return names


def module_constants(path: Path) -> list[str]:
    """Имена констант верхнего уровня: присваивания и аннотированные, без дундеров."""
    names: list[str] = []
    for node in tree(path).body:
        if isinstance(node, ast.Assign):
            names.extend(target.id for target in node.targets if isinstance(target, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.append(node.target.id)
    return [name for name in names if not name.startswith("__")]


def direct_calls(function: ast.FunctionDef) -> list[ast.Call]:
    """Вызовы самой функции: тело вложенных `def` и `class` не считается.

    Нужно ровно для одного: убедиться, что `run_bars` и `run_metrics` стоят в одном методе слоя, а
    не разбросаны по двум («окно посчитали тут, а метрики — там»).
    """
    calls: list[ast.Call] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            return
        if isinstance(node, ast.Call):
            calls.append(node)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for statement in function.body:
        visit(statement)
    return calls


def slice_sources() -> list[Path]:
    return [*package_files(BACKTEST_PACKAGE), *package_files(STRATEGY_PACKAGE)]


def assert_no_needles(needles: list[str], *, where: str) -> None:
    offenders: list[str] = []
    for path in slice_sources():
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle in text:
                offenders.append(f"{path.relative_to(ROOT)}: {needle}")
    assert not offenders, f"{where}: {', '.join(sorted(set(offenders)))}"


# --- написания и порядок фаз --------------------------------------------------------------


def test_написания_фаз_из_ТЗ_и_реестр_пакета_совпадают_в_обе_стороны() -> None:
    spelled = list(PHASE_TZ_SPELLINGS.values())
    assert spelled == tz_phase_spellings(), "написания фаз разошлись с текстом `§11.2`"
    assert set(spelled) == set(tz_phase_spellings())
    assert len(spelled) == len(set(spelled)) == 6


def test_порядок_фаз_в_реестре_совпадает_со_стрелками_ТЗ() -> None:
    assert tuple(PHASE_TZ_SPELLINGS) == EVENT_PHASES
    assert list(EVENT_PHASES) == list(PHASE_TZ_SPELLINGS.keys())


def test_фаз_которых_в_ТЗ_нет_пакет_не_изобретает() -> None:
    unknown = set(EVENT_PHASES) - set(PHASE_TZ_SPELLINGS)
    assert not unknown, f"лишние фазы: {sorted(unknown)}"
    for name in EVENT_PHASES:
        assert name in PHASE_BAR_FIELDS, name


def test_доступность_полей_текущего_бара_замкнута_и_close_вне_фаз_решения() -> None:
    """Нижняя граница `§11.2`: на фазах решения — только `open`, `close` — вне фаз решения вовсе."""
    assert isinstance(PHASE_BAR_FIELDS, MappingProxyType)
    assert set(PHASE_BAR_FIELDS) == set(EVENT_PHASES)
    for phase in DECISION_PHASES:
        assert PHASE_BAR_FIELDS[phase] == frozenset({"open"}), phase
    assert all("close" not in PHASE_BAR_FIELDS[phase] for phase in DECISION_PHASES)
    assert DECISION_PHASES == ("strategy_signals", "orders_for_next_bar")
    assert set(PHASE_BAR_FIELDS[EVENT_PHASES[-1]]) == {
        "open",
        "high",
        "low",
        "volume",
        "close",
    }
    # `CLOSED_CANDLE_ONLY_FIELDS` — не подпись: это ровно то поле свечи, которое появляется на
    # последней фазе и отсутствует на фазе исполнения, то есть поле, ставшее историей. Если реестр
    # опустеет или разъедется, проверка «отравленного бара» (`§13.3` п. 7) станет пустой, а зелёный
    # CI будет утверждать обратное.
    assert (
        PHASE_BAR_FIELDS[POSITION_AND_CASH_UPDATE] - PHASE_BAR_FIELDS[ORDER_EXECUTION]
        == CLOSED_CANDLE_ONLY_FIELDS
    )
    assert {item.name for item in fields(Candle)} >= CLOSED_CANDLE_ONLY_FIELDS
    declared_current_bar = {item.name for item in fields(CurrentBarFacts)}
    assert not (
        CLOSED_CANDLE_ONLY_FIELDS & declared_current_bar
    ), "поле истории объявлено у текущего бара"


def test_режим_с_допущением_назван_в_ТЗ_и_запрещён_для_стратегий_M1() -> None:
    sentence = tz_section("Заглядывание вперёд запрещено", "- Один код стратегии")
    assert BAR_CLOSE_ASSUMPTION in sentence, "`§11.2` больше не называет этот режим"
    assert "запрещён для стратегий M1" in sentence
    assert set(LOOKAHEAD_MODES) == {CLOSED_BARS_ONLY, BAR_CLOSE_ASSUMPTION}
    assert M1_ALLOWED_LOOKAHEAD_MODES == (CLOSED_BARS_ONLY,)
    assert BAR_CLOSE_ASSUMPTION not in M1_ALLOWED_LOOKAHEAD_MODES


def test_правило_закрытых_баров_из_ТЗ_названо_в_реестре_режимов() -> None:
    assert "ts + interval ≤ t" in backtest_tz()
    assert "ts + interval ≤ t" in LOOKAHEAD_MODES[CLOSED_BARS_ONLY]


# --- эскиз `§2.3` и `REQ-arch-03` ---------------------------------------------------------


def test_поля_намерения_совпадают_с_эскизом_ТЗ_в_обе_стороны() -> None:
    sketch = [name for name, _ in tz_intent_sketch()]
    assert sketch, "не удалось прочитать эскиз `Intent` из `§2.3`"
    code = [field.name for field in fields(Intent)]
    assert set(sketch) == set(code), f"поля разошлись: {set(sketch) ^ set(code)}"
    head = [name for name in sketch if name not in INTENT_TAIL_FIELDS]
    assert head == [name for name in code if name not in INTENT_TAIL_FIELDS]
    assert set(INTENT_TAIL_FIELDS) <= set(code)
    for name, basis in INTENT_TAIL_FIELDS.items():
        assert basis, f"основание переноса поля `{name}` не названо"


def test_ключи_стороны_записи_замкнуты_и_пусты_у_стратегии() -> None:
    assert isinstance(ENGINE_ASSIGNED_INTENT_FIELDS, MappingProxyType)
    assert set(ENGINE_ASSIGNED_INTENT_FIELDS) == {
        "intent_id",
        "strategy_id",
    }
    for name in ENGINE_ASSIGNED_INTENT_FIELDS:
        field = next(item for item in fields(Intent) if item.name == name)
        assert field.default is None, f"`{name}` не обязано быть пустым у стратегии"
        dynamic: Any = ENGINE_ASSIGNED_INTENT_FIELDS
        with pytest.raises(TypeError):
            operator.setitem(dynamic, "новое_поле", "основание")


def test_домены_значений_из_эскиза_ТЗ_совпадают_в_обе_стороны() -> None:
    sketch_types = dict(tz_intent_sketch())
    expected = {
        "side": SIDES,
        "order_type": ORDER_TYPES,
        "price_type": PRICE_TYPES,
        "time_in_force": TIME_IN_FORCE_VALUES,
    }
    for name, registry in expected.items():
        literal = re.search(r"Literal\[([^\]]+)\]", sketch_types[name])
        assert literal is not None, f"`§2.3` больше не описывает `{name}` через Literal"
        values = tuple(value.strip().strip('"') for value in literal.group(1).split(","))
        assert values == tuple(registry), f"домен `{name}` разошёлся с ТЗ"


def test_типы_входа_и_выхода_из_REQ_arch_03_совпадают_в_обе_стороны() -> None:
    kinds = set(tz_arch_03_kinds())
    declared = set(STRATEGY_INPUT_KINDS) | set(STRATEGY_OUTPUT_KINDS) | {"Explanation"}
    assert kinds <= declared, f"ТЗ называет то, чего в реестре нет: {kinds - declared}"
    assert declared <= kinds, f"реестр содержит лишние имена: {declared - kinds}"
    assert STRATEGY_INPUT_KINDS == ("MarketSnapshot", "PortfolioSnapshot", "StrategyContext")
    assert STRATEGY_OUTPUT_KINDS == ("Intent", "CancelRequest", "Nothing")
    for name in STRATEGY_INPUT_KINDS:
        assert is_dataclass(getattr(strategy_engine, name)), name


def test_второй_копии_Intent_в_репозитории_нет() -> None:
    """`§2.3` подписывает эскиз адресом `packages/risk_gate/model.py`; копия одна — здесь.

    Класс ищется по всем исходникам `packages/` и `apps/`: вторая копия `Intent` (в `risk_gate` у
    `T-403` или в `backtest`) означает два разных входа на одном имени — ровно то, что `REQ-arch-03`
    запрещает словом «один код стратегии».
    """
    owners: list[str] = []
    for root in (ROOT / "packages", ROOT / "apps"):
        for path in root.rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            for node in ast.walk(tree(path)):
                if isinstance(node, ast.ClassDef) and node.name == "Intent":
                    owners.append(str(path.relative_to(ROOT)))
    assert owners == [
        str(STRATEGY_PACKAGE.relative_to(ROOT) / "contract.py")
    ], f"`Intent` определён в нескольких местах: {owners}"
    assert not (ROOT / "packages" / "risk_gate").exists()


def test_слои_не_импортируют_запрещённое_AC_arch_03() -> None:
    forbidden = tz_ac_03_forbidden_imports()
    assert {"broker_gateway", "order_executor", "storage"} <= set(
        forbidden
    ), "`AC-arch-03` больше не перечисляет запрещённые импорты"
    offenders: list[str] = []
    for path in slice_sources():
        for name in imported_names(path):
            if any(part in forbidden for part in name.split(".")):
                offenders.append(f"{path.relative_to(ROOT)}: {name}")
    assert not offenders, "запрещённый `AC-arch-03` импорт: " + ", ".join(offenders)


def test_импорты_пакетов_замкнуты_стандартной_библиотекой_и_своими_пакетами() -> None:
    offenders: list[str] = []
    for package, allowed_project in ALLOWED_PROJECT_ROOTS.items():
        for path in package_files(package):
            for name in imported_names(path):
                root = name.split(".")[0]
                if root in ALLOWED_IMPORT_ROOTS:
                    continue
                if any(name == root or name.startswith(f"{root}.") for root in allowed_project):
                    continue
                offenders.append(f"{path.relative_to(ROOT)}: {name}")
    assert not offenders, "импорт вне замкнутого списка: " + ", ".join(offenders)


# --- отсутствующие половины --------------------------------------------------------------


def test_правил_модели_исполнения_в_движке_и_слове_фаз_нет() -> None:
    """Разделение движка и модели: `ADR-057` п. 7, `ADR-059` п. 1.

    Прежняя проба «имён модели нет нигде в пакете» (`ADR-057`) зелёной оставляла ровно тот дефект,
    который она должна была ловить в будущем: правил модели нет вовсе. Теперь она заменена парой
    половинок — имена обязаны быть в `fill_model.py` и отсутствовать в движке и в слое фаз. Слово
    `forced_exit` — единственное исключение: это пометка вывода движка, а не правило (`ADR-059`
    п. 6), и чувствительность исключения держит проба `M` в матрице этого среза.
    """
    names = tz_fill_model_names()
    assert {"fill_model.limit_touch", "fill_model.participation_cap"} <= set(
        names
    ), "не удалось прочитать таблицу модели исполнения `§11.2`"
    model_text = (BACKTEST_PACKAGE / "fill_model.py").read_text(encoding="utf-8")
    missing = [name for name in names if name not in model_text]
    assert not missing, f"`fill_model.py` не называет строк таблицы `§11.2`: {missing}"

    offenders: list[str] = []
    for path in MODEL_RULE_FREE_SOURCES:
        body = path.read_text(encoding="utf-8")
        offenders.extend(
            f"{path.relative_to(ROOT)}: {mark}" for mark in MODEL_RULE_MARKS if mark in body
        )
    assert not offenders, "имя правила модели появилось в слое без правил: " + ", ".join(offenders)

    # чисел модели в слое без правил тоже нет: `Decimal("...")` с цифрами — это ставка, доля или
    # проскальзывание, то есть число, которое обязано прийти от оператора через модель.
    number_offenders: list[str] = []
    for path in MODEL_RULE_FREE_SOURCES:
        for node in ast.walk(tree(path)):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and re.fullmatch(r"\d+(?:\.\d+)?", node.value)
            ):
                number_offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: {node.value}")
    assert not number_offenders, "число модели записано литералом в слое без правил: " + ", ".join(
        number_offenders
    )


def test_носителя_хранения_метрик_в_срезе_нет() -> None:
    """`REQ-backtest-02`: модуль `backtest.metrics` заведён, таблицы-носителя — нет.

    Строка `§11.2` требует сохранять каждую метрику в таблицу-носитель прогона. Срез `T-504` `R1`
    её не исполняет и не изображает: таблиц метрик и прогонов в схеме нет, имя таблицы из ТЗ в
    исходниках пакета не заведено, голова Alembic — `0008`, слоты `0009`/`0010` забронированы
    `ADR-051` и этим срезом не занимались. `MetricValue` — значение, которое сохранит вызывающий
    слой, когда носитель появится (`ADR-060` п. 2).
    """
    names = tz_metric_names()
    assert "backtest_metrics" in names, "не удалось прочитать раздел «Метрики»"
    assert_no_needles(
        ["backtest_metrics"],
        where="носитель хранения метрик заведён раньше времени",
    )
    assert (
        BACKTEST_PACKAGE / "metrics.py"
    ).is_file(), "`T-504` не заводит файл, названный строкой «Файлы» задачи"


def test_набор_метрик_накрывает_раздел_Метрики_в_обе_стороны() -> None:
    """Каждая строка перечня `§11.2` — метрика модуля, и обратно: лишнее обязано быть названо.

    Перечень записан прозой, поэтому соответствие держит закрытый реестр этого контракта
    (`TZ_METRIC_IDS`): пропажа метрики, переименование или новый ряд без основания красят
    проверку. Единица, формула и версия — та строка ТЗ, которая требует хранить метрики «с единицей
    и версией формулы»: у каждого имени обязаны быть все три, причины отсутствия замкнуты, а
    реестры неизменяемы.
    """
    block = " ".join(tz_section("### Метрики", "`REQ-backtest-02`").split())
    declared = set(metrics.METRIC_NAMES) | set(metrics.METRIC_SERIES_NAMES)
    lost = [mark for mark in TZ_METRIC_IDS if mark not in block]
    assert not lost, f"`§11.2` больше не называет: {lost}"
    for mark, ids in TZ_METRIC_IDS.items():
        absent = ids - declared
        assert not absent, f"строка {mark!r} не покрыта метриками модуля: {sorted(absent)}"
    covered: set[str] = set()
    for ids in TZ_METRIC_IDS.values():
        covered |= ids
    additions = declared - covered
    justified = set(metrics.METRIC_ADDITIONS) | set(metrics.METRIC_SERIES_ADDITIONS)
    assert additions == justified, (
        f"набор метрик и перечень «вне строк ТЗ» разошлись: вне строк {sorted(additions)}, "
        f"не названо {sorted(justified - additions)}"
    )
    for name, basis in [
        *metrics.METRIC_ADDITIONS.items(),
        *metrics.METRIC_SERIES_ADDITIONS.items(),
    ]:
        assert basis.strip(), f"позиция {name!r} осталась без основания"

    assert set(metrics.METRIC_FORMULAS) == set(metrics.METRIC_NAMES)
    assert set(metrics.METRIC_SERIES_FORMULAS) == set(metrics.METRIC_SERIES_NAMES)
    assert set(metrics.METRIC_UNITS_BY_NAME) == set(metrics.METRIC_NAMES)
    assert dict(metrics.METRIC_UNITS_BY_NAME) == EXPECTED_METRIC_UNITS, (
        "единицы метрик разъехались с литералом контракта: правка единицы меняет чтение числа "
        "прогона и обязана быть названа (`ADR-060` п. 3)"
    )
    assert set(metrics.METRIC_UNITS) == EXPECTED_UNIT_VOCABULARY
    assert set(metrics.METRIC_UNITS_BY_NAME.values()) == set(metrics.METRIC_UNITS)
    for name, formula in metrics.METRIC_FORMULAS.items():
        assert formula.strip(), f"формула {name!r} пуста"
    for name, formula in metrics.METRIC_SERIES_FORMULAS.items():
        assert formula.strip(), f"формула ряда {name!r} пуста"
    assert (
        metrics.FORMULA_VERSION.count("/") == 1
    ), "версия формул обязана быть именем с ревизией (`ADR-060` п. 1)"
    assert metrics.METRIC_ABSENT_REASONS, "перечень причин отсутствия метрики пуст"
    assert all(
        reason == reason.upper() for reason in metrics.METRIC_ABSENT_REASONS
    ), "причина обязана быть именем из закрытого перечня"
    for registry in (
        metrics.METRIC_FORMULAS,
        metrics.METRIC_SERIES_FORMULAS,
        metrics.METRIC_UNITS_BY_NAME,
        metrics.METRIC_ADDITIONS,
        metrics.METRIC_SERIES_ADDITIONS,
    ):
        assert isinstance(registry, MappingProxyType), "реестр метрик больше не неизменяемый"
        dynamic: Any = registry
        with pytest.raises(TypeError):
            operator.setitem(dynamic, "лишняя_метрика", "X")


def test_проверки_и_файл_задачи_T_504_совпадают_со_строками_перечня() -> None:
    """Строки «Проверка» и «Файлы» задачи `T-504`: обе именованные приёмки объявлены по разу.

    ТЗ называет `test_metrics_reference` и `test_metrics_degenerate`: если одна из них пропадёт
    или будет объявлена в двух файлах, «вырожденные случаи проверены» снова станет словами
    (`ADR-060` п. 6).
    """
    text = TODO.read_text(encoding="utf-8")
    block = text[text.index("- [x] **T-504**") : text.index("- [ ] **T-505**")]
    names = re.findall(r"`(test_[a-z_]+)`", block)
    assert set(names) == {
        "test_metrics_reference",
        "test_metrics_degenerate",
    }, f"`T-504`: перечень проверок задачи изменился: {names}"
    files = re.findall(r"`(packages/[^`]+\.py)`", block)
    assert files == ["packages/backtest/metrics.py"], f"перечень файлов задачи изменился: {files}"
    for name in files:
        assert (ROOT / name).is_file(), f"файл задачи `{name}` не найден"
    defined: dict[str, list[str]] = {name: [] for name in names}
    for path in (ROOT / "tests").rglob("*.py"):
        for node in ast.walk(tree(path)):
            if isinstance(node, ast.FunctionDef) and node.name in defined:
                defined[node.name].append(str(path.relative_to(ROOT)))
    empty = [name for name, owners in defined.items() if not owners]
    assert not empty, f"проверок, названных ТЗ, нет ни в одном файле: {empty}"
    duplicated = {name: owners for name, owners in defined.items() if len(owners) > 1}
    assert not duplicated, f"одна проверка названа дважды в разных файлах: {duplicated}"


def test_ADR_060_называет_прочтения_и_границы_метрического_среза() -> None:
    """Оформление `T-504` `R1` обязано называть и прочтения ТЗ, и незакрытые половины."""
    assert ADR_060.is_file(), "оформления среза метрик нет"
    text = ADR_060.read_text(encoding="utf-8")
    marks = (
        "ADR-060",
        "REQ-backtest-02",
        "backtest_metrics",
        "ADR-039",
        "ADR-051",
        "ADR-056",
        "ADR-057",
        "ADR-059",
        "0008",
        "0009",
        "0010",
        "T-501",
        "T-504",
        "T-505",
        "T-506",
        "slippage_bps ±5",
        "METRIC_ABSENT_REASONS",
        "cash_after",
        "position_after",
        "test_metrics_reference",
        "test_metrics_degenerate",
    )
    missing = [mark for mark in marks if mark not in text]
    assert not missing, f"ADR-060 не называет: {missing}"


def test_имён_датасетов_и_загрузчика_из_ТЗ_в_пакете_нет() -> None:
    """`REQ-backtest-01` (манифест датасета) и загрузчик `§11.1` — половина `T-501` и `T-206`."""
    names = tz_dataset_names()
    assert {"datasets.manifest", "history_gaps"} <= set(
        names
    ), "не удалось прочитать `§11.1` про манифест и разрывы"
    needles = sorted(
        {part for name in names for part in (name, name.split(".")[0]) if len(part) >= 6}
    )
    assert_no_needles(needles, where="датасеты и манифест заведены в пакете раньше `T-501`")
    assert not (BACKTEST_PACKAGE / "datasets.py").exists()


def test_кодов_предупреждений_из_ТЗ_в_пакете_нет() -> None:
    """Предупреждения `§11.4` и `REQ-backtest-03` — половина UI (`T-506`)."""
    codes = tz_warning_codes()
    assert {"FRAGILE", "GAPS_IN_DATA", "FORCED_EXITS", "LOOKAHEAD_DISABLED"} <= set(
        codes
    ), "не удалось прочитать перечень предупреждений `§11.4`"
    assert_no_needles(codes, where="предупреждения `§11.4` заведены в пакете раньше `T-506`")


def test_реестры_оптимизатора_совпадают_с_числами_и_написаниями_ТЗ() -> None:
    """Числа и написания `§11.3` читаются из текста ТЗ, а не пересказаны в слое: в обе стороны.

    Правка таблицы ТЗ — «минимум 5 окон» станет «минимум 8», порог `30%` станет `25%` — обязана
    красить CI: иначе оптимизатор отстаёт от ТЗ ровно тем способом, которым отстаёт текучий код от
    контракта. Проверяются оба направления: строка ТЗ обязана найтись, а константа слоя — ей
    равняться. Кардинальности перечней замкнуты: третий метод, вторая схема разделения, третий
    агрегат и четвёртое состояние устойчивости появиться молча не могут.
    """
    section = tz_section("## 11.3 Оптимизация", "## 11.4")

    pairs = (
        (r"минимум (\d+) окон", MIN_WALK_FORWARD_WINDOWS, "число окон walk-forward"),
        (r"более чем на (\d+)%", MAX_NEIGHBOUR_DIFFERENCE_PERCENT, "порог соседних точек"),
        (r"по умолчанию (\d+)", MAX_GRID_POINTS_DEFAULT, "потолок точек сетки"),
        (
            r"ограничение времени прогона \((\d+) минут\)",
            RUN_TIME_LIMIT_MINUTES,
            "лимит времени прогона",
        ),
        (r"(\d+) исторических стресс-периода", MIN_STRESS_PERIODS, "число стресс-периодов"),
    )
    for pattern, value, label in pairs:
        found = re.findall(pattern, section)
        assert len(found) == 1, f"{label}: строка `§11.3` не прочитана ({pattern})"
        assert int(found[0]) == value, f"{label}: ТЗ называет {found[0]}, слой — {value}"

    workers = re.findall(r"\((\d+) на dev-сервере, (\d+) на проде\)", section)
    assert len(workers) == 1, "строка о воркерах `§11.3` не прочитана"
    assert (int(workers[0][0]), int(workers[0][1])) == (
        MAX_WORKERS_DEVELOPMENT,
        MAX_WORKERS_PRODUCTION,
    ), "числа воркеров разъехались с контурами"
    assert dict(MAX_WORKERS_BY_CONTOUR) == {
        CONTOUR_DEVELOPMENT: MAX_WORKERS_DEVELOPMENT,
        CONTOUR_PRODUCTION: MAX_WORKERS_PRODUCTION,
    }, "контура в перечне воркеров больше двух"

    methods = re.findall(r"^- Методы: ([^\n]+)", section, flags=re.MULTILINE)
    assert len(methods) == 1, "строка «Методы» `§11.3` не прочитана"
    missing = [spelling for spelling in METHOD_TZ_SPELLINGS.values() if spelling not in methods[0]]
    assert not missing, f"написания метода больше нет в ТЗ: {missing}"
    assert set(SEARCH_METHODS) == {"grid", "random"}, f"методов стало больше: {SEARCH_METHODS}"
    assert set(METHOD_TZ_SPELLINGS) == set(SEARCH_METHODS), "написание есть, метода нет"
    assert "Bayesian" in methods[0], "`§11.3` больше не упоминает Bayesian"
    assert "Optuna" in methods[0], "`§11.3` больше не упоминает Optuna"

    assert "сдвигом вперёд" in section, "`§11.3` больше не требует сдвига вперёд"
    assert list(SPLIT_SCHEMES) == [
        SPLIT_SCHEME_SHIFT_FORWARD
    ], "схем разделения ряда стало больше одной без основания"
    assert "обучение → проверка" in section, "`§11.3` больше не называет роли окон"
    assert set(WINDOW_ROLES) == {ROLE_IN_SAMPLE, ROLE_OUT_OF_SAMPLE}, "ролей окна стало больше"
    assert set(ROLE_TZ_SPELLINGS) == set(WINDOW_ROLES), "роль есть, написания ТЗ нет"
    assert {ROLE_TZ_SPELLINGS[ROLE_IN_SAMPLE], ROLE_TZ_SPELLINGS[ROLE_OUT_OF_SAMPLE]} == {
        "обучение",
        "проверка",
    }, "написания роли больше нет в строке ТЗ"
    assert "out-of-sample окон" in section, "`§11.3` больше не оценивает по out-of-sample"
    assert list(WINDOW_AGGREGATIONS) == [
        AGGREGATION_MEAN_OUT_OF_SAMPLE
    ], "агрегатов совокупности окон стало больше одного без решения заказчика"
    assert set(OBJECTIVE_DIRECTIONS) == {
        "maximize",
        "minimize",
    }, "направлений отбора стало больше двух"
    assert "переобученными" in section, "`§11.3` больше не называет переобученность"
    assert set(STABILITY_STATES) == {
        STABILITY_STABLE,
        STABILITY_OVERFIT,
        STABILITY_UNMEASURED,
    }, "состояний устойчивости стало больше трёх"
    assert LAYER_CONCURRENCY == 1, "параллельность появилась в слое раньше решения о контуре"
    assert "памят" in MEMORY_BUDGET_NOTE, "ограничение памяти из `§11.3` в слое не названо"
    assert (
        "не измеряет" in MEMORY_BUDGET_NOTE
    ), "ограничение памяти из `§11.3` не названо честной границей, а не числом"


def test_опциональных_методов_Bayesian_и_Optuna_в_пакете_нет() -> None:
    """`§11.3` относит Bayesian/Optuna к опциональным «с решением через ADR» — ADR этого не выбирал.

    Срез выбирает сетку и случайный поиск: новой зависимости, нового носителя и второго расчёта
    показателей он не заводил. Проверяются написания библиотек (регистр не важен) и названия
    методов, которых в слое нет; `SUSPECT_MISMATCH` — код `T-507`, к оптимизатору он не относится.
    """
    needles = (
        "bayesian",
        "optuna",
        "skopt",
        "hyperopt",
        "scikit",
        "grid_search",
        "random_search",
        "randomized_search",
        "SUSPECT_MISMATCH",
    )
    offenders: list[str] = []
    for path in slice_sources():
        body = path.read_text(encoding="utf-8").lower()
        offenders.extend(
            f"{path.relative_to(ROOT)}: {needle.lower()}"
            for needle in needles
            if needle.lower() in body
        )
    assert not offenders, "метод поиска без ADR или чужое имя в пакетах: " + ", ".join(
        sorted(set(offenders))
    )
    adr = ADR_061.read_text(encoding="utf-8")
    assert "Bayesian" in adr, "ADR-061 не называет, от чего он отказался"
    assert "Optuna" in adr, "ADR-061 не называет Optuna"
    assert "`§11.3`" in adr, "ADR-061 не ссылается на раздел ТЗ"


def test_оптимизатор_не_считает_показателей_второй_раз() -> None:
    """Единственная точка расчёта — `run_bars` и `run_metrics` в одном методе слоя.

    Второй расчёт показателей внутри оптимизатора — это ровно тот дефект, из-за которого «лучшая
    точка» сетки и карточка прогона начали бы расходиться (`ADR-060` п. 2, `ADR-061` п. 2). Поэтому
    проверяется всё сразу: число обращений к точкам входа, то, что оба стоят в одной функции,
    закрытый перечень имён, которые слой вправе взять из соседних модулей (в обе стороны), отсутствие
    счётных библиотек и отсутствие арифметики формул — `sqrt`, `**`, логарифмов и квантования.
    """
    path = BACKTEST_PACKAGE / "optimizer.py"
    module = tree(path)

    entries: list[tuple[str, str]] = []
    for node in ast.walk(module):
        if isinstance(node, ast.FunctionDef):
            for call in direct_calls(node):
                if isinstance(call.func, ast.Name) and call.func.id in {"run_bars", "run_metrics"}:
                    entries.append((call.func.id, node.name))
    assert sorted(name for name, _ in entries) == [
        "run_bars",
        "run_metrics",
    ], f"точка расчёта показателей разъехалась: {entries}"
    assert (
        len({function for _, function in entries}) == 1
    ), f"`run_bars` и `run_metrics` зовут из разных функций: {entries}"

    allowed = {
        "packages.backtest.engine": OPTIMIZER_ENGINE_IMPORTS,
        "packages.backtest.metrics": OPTIMIZER_METRICS_IMPORTS,
        "packages.backtest.phases": OPTIMIZER_PHASES_IMPORTS,
    }
    for node in ast.walk(module):
        if isinstance(node, ast.ImportFrom) and node.module in allowed:
            names = {alias.name for alias in node.names}
            extra = names - allowed[node.module]
            assert not extra, f"{node.module}: слой взял внутренние имена {sorted(extra)}"
    for module_name, expected in allowed.items():
        taken = {
            alias.name
            for node in ast.walk(module)
            if isinstance(node, ast.ImportFrom) and node.module == module_name
            for alias in node.names
        }
        absent = expected - taken
        assert not absent, f"{module_name}: слой больше не читает {sorted(absent)}"

    counted = sorted(
        name
        for name in imported_names(path)
        if name.split(".")[0] in {"math", "statistics", "numpy", "scipy", "random"}
    )
    assert not counted, f"счётная или случайная библиотека в слое оптимизатора: {counted}"

    attributes = {
        node.func.attr
        for node in ast.walk(module)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    hit = attributes & OPTIMIZER_FORBIDDEN_CALLS
    assert not hit, f"в слое появилась формула показателя: {sorted(hit)}"
    assert not any(
        isinstance(node, ast.Pow) for node in ast.walk(module)
    ), "в слое появилось возведение в степень — это формула, а не агрегат по окнам"


def test_вердиктов_оптимизатора_среди_кодов_предупреждений_ТЗ_нет() -> None:
    """Вердикт устойчивости — слово `§11.3`, а не код `§11.4`: коды заводит UI (`T-506`).

    `§11.3` говорит «параметры считаются переобученными» и тут же называет код UI. Слою код не
    нужен: он выдаёт вердикт и причину, а `FRAGILE` поверх него поставит `T-506`. Пересечения
    закрытых наборов красят проверку, и lowercase-написание кода в модуле тоже.
    """
    codes = set(tz_warning_codes())
    assert {"FRAGILE", "GAPS_IN_DATA"} <= codes, "перечень `§11.4` больше не читается"
    overlap = codes & set(STABILITY_STATES)
    assert not overlap, f"вердикт слоя назван кодом предупреждения: {sorted(overlap)}"
    assert set(STABILITY_STATES) == {
        STABILITY_STABLE,
        STABILITY_OVERFIT,
        STABILITY_UNMEASURED,
    }
    body = (BACKTEST_PACKAGE / "optimizer.py").read_text(encoding="utf-8")
    assert "fragile" not in body.lower(), "написание кода `§11.4` вернулось в слой"
    assert set(STABILITY_UNMEASURED_REASONS), "причин неизмеренного вердикта нет вовсе"
    vague = set(STABILITY_UNMEASURED_REASONS) & {"NOT_MEASURED", "NONE", "UNKNOWN"}
    assert not vague, f"причина неизмеренного вердикта размыта: {sorted(vague)}"
    assert set(SCORE_ABSENT_REASONS) == {
        "OBJECTIVE_METRIC_ABSENT"
    }, "отсутствие оценки цели названо не одной причиной"


def test_названных_проверок_карточек_задач_бэктеста_в_репозитории_по_одной() -> None:
    """Строка «Проверка» карточек обязана ссылаться на существующие проверки — по одной.

    Второе определение с тем же именем делает строку приёмки невыполнимой: pytest собирает одну из
    двух, и «проверка есть» перестаёт быть доказательством. Проверка читает карточку задачи, а не
    список имён в контракте, иначе правка карточки осталась бы незамеченной.

    Карточка `T-502` называет `test_event_order` и `test_no_lookahead_poison_bar`, а проверки того
    среза названы иначе: ни одного из этих двух имён в репозитории нет. Правка карточки — правка
    перечня задач, то есть решение заказчика, поэтому расхождение не «чинится» молча: оно держится
    отдельной пробой ниже и названо позицией `docs/HANDOFF.md §4`.
    """
    todo = TODO.read_text(encoding="utf-8")
    named: dict[str, list[str]] = {}
    for number in ("T-503", "T-504", "T-505"):
        begin = todo.index(f"] **{number}**") + 2
        stop = todo.find("- [", begin)
        card = todo[begin : stop if stop != -1 else len(todo)]
        assert card, f"карточка {number} не найдена"
        for name in re.findall(r"`(test_[a-z_0-9]+)`", card):
            named.setdefault(name, []).append(number)
    assert {"test_walkforward_split_integrity", "test_fragile_detection"} <= set(
        named
    ), f"карточка `T-505` больше не называет свои проверки: {sorted(named)}"

    listed_files = {path.resolve() for path in SLICE_TEST_FILES}
    for name in named:
        hits = [
            path
            for path in (ROOT / "tests").rglob("test_*.py")
            if re.search(rf"^def {name}\(", path.read_text(encoding="utf-8"), re.MULTILINE)
        ]
        assert len(hits) == 1, f"{name}: определений {len(hits)}"
        assert hits[0].resolve() in listed_files, (
            f"{name}: файл `{hits[0].relative_to(ROOT)}` не перечислен в `SLICE_TEST_FILES`,"
            " и общий носитель рядов за ним не следится"
        )

    ghost_cards = ("test_event_order", "test_no_lookahead_poison_bar")
    for name in ghost_cards:
        defined = any(
            re.search(rf"^def {name}\(", path.read_text(encoding="utf-8"), re.MULTILINE)
            for path in (ROOT / "tests").rglob("test_*.py")
        )
        assert not defined, (
            f"{name}: расхождение карточки `T-502` закрыто, а проба и позиция "
            "`docs/HANDOFF.md §4` про него остались — обновить их вместе"
        )


def test_импортов_базы_Alembic_и_метрологии_в_пакетах_нет() -> None:
    """Голова Alembic `0008`, слоты `0009`/`0010` забронированы `ADR-051`; реестры `ADR-039` закрыты."""
    assert_no_needles(
        [
            "alembic",
            "sqlalchemy",
            "sessionmaker",
            "create_engine",
            "op.create_table",
            "backtest_runs",
            "strategy_events",
            "tbot_",
            "prometheus_client",
            "metric_catalog",
            "packages.common",
            "packages.storage",
        ],
        where="в пакетах среза появилась база, метрология или журнал",
    )
    catalog = (ROOT / "packages" / "common" / "metric_catalog.py").read_text(encoding="utf-8")
    assert "backtest" not in catalog.lower(), "ряд бэктеста заведён в реестр без основания"


def test_имён_интервалов_из_ТЗ_пакет_не_перечисляет() -> None:
    """Имена интервалов (`§3.7`) принадлежат `market-data`: длительность приходит параметром."""
    intervals = {"1MIN", "5MIN", "15MIN", "HOUR", "DAY", "WEEK", "MONTH"}
    offenders: list[str] = []
    for path in slice_sources():
        for node in ast.walk(tree(path)):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value in intervals
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: {node.value}")
    assert not offenders, "имена интервалов продублированы в слое: " + ", ".join(offenders)


def test_источника_времени_у_слоя_нет() -> None:
    """Своих часов ни у движка, ни у контракта нет: `now_utc` приходит параметром (`ADR-056` п. 1)."""
    assert_no_needles(
        [
            "datetime.now",
            "utcnow",
            "fromtimestamp",
            "time.time",
            "monotonic",
            "perf_counter",
            "zoneinfo",
            "date.today",
        ],
        where="у слоя появился собственный источник времени",
    )


def test_float_литералов_в_пакетах_нет() -> None:
    """`§15`: `float` для денег запрещён. Числа прогона — только `Decimal`."""
    offenders: list[str] = []
    for path in slice_sources():
        for node in ast.walk(tree(path)):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert not offenders, "float-литералы в пакетах среза: " + ", ".join(offenders)


def test_чисел_по_умолчанию_и_чужих_констант_у_пакетов_нет() -> None:
    """Перечень констант замкнут у обоих пакетов; имена правил — только в `fill_model.py`.

    Первая половина (перечень замкнут и полон) читает все исходники пакетов. Вторая половина —
    «имя константы отсылает к чужой половине» — читает только `RULE_FREE_SOURCES`: у модели
    исполнения `PARTICIPATION_CAP`, `MARKET_SLIPPAGE_BPS` и `COMMISSION_PER_LOT_FEE` законны ровно
    потому, что это её таблица (`ADR-059` п. 1).
    """
    constants = sorted({name for path in slice_sources() for name in module_constants(path)})
    unknown = set(constants) - PACKAGE_CONSTANTS
    assert not unknown, f"новые константы не названы контрактом: {unknown}"
    missing = PACKAGE_CONSTANTS - set(constants)
    assert not missing, f"константы исчезли из пакетов: {missing}"
    rule_free_constants = [name for path in RULE_FREE_SOURCES for name in module_constants(path)]
    offenders = [
        name
        for name in rule_free_constants
        if any(mark in name for mark in FORBIDDEN_CONSTANT_NAME_MARKS)
        and name not in SEARCH_OWN_NUMBER_NAMES
    ]
    assert not offenders, f"имя константы отсылает к чужой половине: {offenders}"
    stale = sorted(name for name in SEARCH_OWN_NUMBER_NAMES if name not in set(rule_free_constants))
    assert not stale, f"основание названо для имени, которого в слоях нет: {stale}"


def test_значений_по_умолчанию_у_прогона_почти_нет() -> None:
    """Два значения по умолчанию — разрешённый режим и «границы торгов нет».

    `last_trading_bar_ts = None` — не подставленное число: даты делистинга у датасета нет, пока её
    не принёс источник (`T-501`), а `None` честнее любого значения («ряда, после которого торговать
    нельзя, в этом наборе нет») (`ADR-059` п. 6). Четыре входа, влияющих на деньги и порядок
    (`candles`, `strategy`, `execution`, `interval_length`, `initial_cash`), остаются
    обязательными:
    подставить модель или стратегию по умолчанию движок не вправе — иначе прогон «с моделью по
    умолчанию» выглядел бы исполненным, хотя оператор тарифа не назван.
    """
    parameters = inspect.signature(run_bars).parameters
    defaulted = {
        name
        for name, parameter in parameters.items()
        if parameter.default is not inspect.Parameter.empty
    }
    assert defaulted == {
        "look_ahead_mode",
        "last_trading_bar_ts",
    }, f"у прогона появились значения по умолчанию: {defaulted}"
    assert parameters["look_ahead_mode"].default == CLOSED_BARS_ONLY
    assert parameters["last_trading_bar_ts"].default is None
    mandatory = {"candles", "strategy", "execution", "interval_length", "initial_cash"}
    unpinned = sorted(
        name for name in mandatory if parameters[name].default is not inspect.Parameter.empty
    )
    assert not unpinned, f"обязательный вход прогона получил значение по умолчанию: {unpinned}"


def test_реестры_пакетов_неизменяемы_и_полны() -> None:
    for registry in (PHASE_TZ_SPELLINGS, PHASE_BAR_FIELDS, LOOKAHEAD_MODES):
        assert isinstance(registry, MappingProxyType), "реестр больше не `MappingProxyType`"
        dynamic: Any = registry
        with pytest.raises(TypeError):
            operator.setitem(dynamic, "новые_значения", "X")
    for name in backtest.__all__:
        assert hasattr(backtest, name), f"в `__all__` `backtest` нет {name}"
    for name in strategy_engine.__all__:
        assert hasattr(strategy_engine, name), f"в `__all__` `strategy_engine` нет {name}"


# --- проверки и оформление ---------------------------------------------------------------


def test_проверка_отравленного_бара_не_подменена_пустой() -> None:
    """`§13.3` п. 7 требует теста «отравленный бар в будущем»: в проверке обязаны быть обе половины.

    Безразличная половина («будущее не меняет решений») без чувствительной («подмена закрытого бара
    меняет решения») зелёная всегда, то есть ровно при том самом дефекте, который проверяется.
    """
    testing_tz = TZ_TESTING.read_text(encoding="utf-8")
    assert "«отравленным» баром" in testing_tz, "`§13.3` п. 7 больше не называет отравленный бар"

    text = SLICE_TEST_FILES[1].read_text(encoding="utf-8")
    names = re.findall(r"^def (test_[^\(]+)", text, flags=re.MULTILINE)
    indifferent = [name for name in names if "отравлен" in name]
    sensitive = [name for name in names if "подмена" in name or "чувствительн" in name]
    assert len(indifferent) >= 2, f"безразличных проверок не хватает: {indifferent}"
    assert sensitive, f"нет чувствительной проверки: {names}"


def test_общий_носитель_рядов_один_и_файлы_проверок_на_него_ссылаются() -> None:
    """Вторая копия ряда свечей сделала бы «тот же ряд» непроверяемым утверждением (`ADR-056` приём)."""
    assert ROWS_SUPPORT.exists()
    for path in SLICE_TEST_FILES:
        text = path.read_text(encoding="utf-8")
        assert "tests.unit.backtest_rows" in text, f"{path.name}: не импортирует общий носитель"
    support = tree(ROWS_SUPPORT)
    defined = {
        node.name for node in support.body if isinstance(node, ast.FunctionDef | ast.ClassDef)
    }
    for name in ("rows_of", "poison", "run_of", "ScriptStrategy", "OpenTouchModel"):
        assert name in defined, f"общий носитель не задаёт {name}"
    duplicated = [
        path.name
        for path in SLICE_TEST_FILES
        if "def rows_of" in path.read_text(encoding="utf-8")
        or "class OpenTouchModel" in path.read_text(encoding="utf-8")
    ]
    assert not duplicated, f"генераторы рядов разъехались: {duplicated}"


def test_чекбоксов_задач_бэктеста_без_основания_не_снимают() -> None:
    """`T-503` и `T-504` закрыты с названной границей; остальные половины обязаны быть неснятыми.

    Снятый чекбокс обязан сопровождаться строкой о незакрытом: без него закрытая задача читается
    как «исполнена вся таблица модели» (`ADR-059` п. 3) или как «метрики сохранены в носителе»
    (`ADR-060` п. 2).
    """
    text = TODO.read_text(encoding="utf-8")
    for number in ("T-501", "T-502", "T-505", "T-506"):
        assert f"- [ ] **{number}**" in text, f"{number}: чекбокс снят или перечень задачи изменён"
    for number in ("T-503", "T-504"):
        assert f"- [x] **{number}**" in text, f"{number}: срез не закрыт в перечне задач"

    tail = text[text.index("- [x] **T-503**") : text.index("- [x] **T-504**")]
    missing = [
        mark
        for mark in ("orderbook", "raw_prices", "dividends_reinvest", "ADR-059")
        if mark not in tail
    ]
    assert not missing, f"снятый чекбокс `T-503` не называет границы: {missing}"

    tail = text[text.index("- [x] **T-504**") : text.index("- [ ] **T-505**")]
    missing = [
        mark
        for mark in ("REQ-backtest-02", "ADR-060", "0009", "ADR-039", "§11.2")
        if mark not in tail
    ]
    assert not missing, f"снятый чекбокс `T-504` не называет границы: {missing}"


def test_ADR_057_называет_прочтения_и_границы_этого_среЗА() -> None:
    assert ADR_057.exists(), "оформление среза не найдено"
    text = ADR_057.read_text(encoding="utf-8")
    marks = (
        "ADR-057",
        "REQ-arch-03",
        "AC-arch-03",
        "ENGINE_ASSIGNED_INTENT_FIELDS",
        "packages/strategy_engine/contract.py",
        "bar_close_assumption",
        "T-503",
        "T-504",
        "T-505",
        "T-506",
        "T-501",
        "T-402",
        "T-403",
        "0008",
        "0009",
        "ADR-056",
        "ADR-051",
    )
    missing = [mark for mark in marks if mark not in text]
    assert not missing, f"ADR-057 не называет: {missing}"


def test_ADR_061_называет_прочтения_и_границы_этого_среЗА() -> None:
    assert ADR_061.exists(), "оформление среза `T-505 R1` не найдено"
    text = ADR_061.read_text(encoding="utf-8")
    marks = (
        "ADR-061",
        "packages/backtest/optimizer.py",
        "test_walkforward_split_integrity",
        "test_fragile_detection",
        "MIN_WALK_FORWARD_WINDOWS",
        "MAX_NEIGHBOUR_DIFFERENCE_PERCENT",
        "MIN_STRESS_PERIODS",
        "MAX_GRID_POINTS_DEFAULT",
        "RUN_TIME_LIMIT_MINUTES",
        "MAX_WORKERS_BY_CONTOUR",
        "mean_out_of_sample",
        "overfit",
        "FRAGILE",
        "instrument_uid",
        "Bayesian",
        "Optuna",
        "ADR-060",
        "ADR-059",
        "ADR-057",
        "ADR-051",
        "T-501",
        "T-502",
        "T-506",
        "T-402",
        "0009",
    )
    missing = [mark for mark in marks if mark not in text]
    assert not missing, f"ADR-061 не называет: {missing}"


def test_в_файлах_среза_нет_подавлений_проверок() -> None:
    """Базовый уровень подавлений — 14 (`AGENTS.md`); файлы этого среза обязаны дать ноль."""
    needles = ("no" + "qa", "nose" + "c", "type:" + " ignore", "pragma: no" + " cover")
    paths = [*slice_sources(), ROWS_SUPPORT, *SLICE_TEST_FILES]
    offenders: list[str] = []
    for path in paths:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if any(needle in line for needle in needles):
                offenders.append(f"{path.relative_to(ROOT)}:{line_no}")
    assert not offenders, "подавления в файлах среза: " + "; ".join(offenders)
