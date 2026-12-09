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
* **датасетов `T-501` в пакете нет и они не изображены**: имена датасетов и загрузчика `§11.1`
  читаются из текста ТЗ и отсутствуют в исходниках пакета; файла `datasets.py` нет, состав файлов
  пакета закрыт. Метрики `§11.2` заведены срезом `T-504` (`metrics.py`, `ADR-060`), оптимизатор и
  walk-forward `§11.3` — срезом `T-505` (`optimizer.py`, `ADR-061`), а коды предупреждений `§11.4` —
  оффлайн-половиной `T-506` (`warnings.py`, `ADR-062`): четыре написания читаются из `§11.4` в обе
  стороны и обязаны стоять **только** в этом файле, а в движке, слое фаз, модели, метриках и
  оптимизаторе их быть не может (`ADR-061` п. 7: вердикты оптимизатора с кодами не пересекаются).
  У метрик и у предупреждений носителя хранения нет: имени таблицы из ТЗ в коде не заведено, слоты
  Alembic `0009`/`0010` не занимались, страницы `apps/web/routes/backtests.py` и проверки
  `test_start_blocked_on_warnings` в репозитории нет — это половина `T-506`, ждущая решения
  заказчика о носителе значения (`docs/HANDOFF.md §4`). `§11.3` держится закрытыми реестрами слоя и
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
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import pytest

import packages.backtest as backtest
import packages.backtest.datasets as datasets
import packages.backtest.metrics as metrics
import packages.backtest.warnings as warnings_layer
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
from packages.backtest.fill_model import FillModelConfig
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
from packages.backtest.warnings import (
    PRODUCTION_USE_BLOCKED,
    PRODUCTION_USE_BOUNDARY,
    PRODUCTION_USE_CLEAN,
    PRODUCTION_USE_UNMEASURED,
    PRODUCTION_USE_VERDICTS,
    WARNING_CLEAR,
    WARNING_CODES,
    WARNING_DISCLAIMER,
    WARNING_FORCED_EXITS,
    WARNING_FRAGILE,
    WARNING_GAPS_IN_DATA,
    WARNING_LOOKAHEAD_DISABLED,
    WARNING_MEASURED_UNITS,
    WARNING_RAISED,
    WARNING_REASON_MODE_NOT_REPORTED,
    WARNING_REASON_NO_TRACES,
    WARNING_REASON_POINT_NOT_REPORTED,
    WARNING_REASON_SESSION_CARRIER_ABSENT,
    WARNING_TZ_BASES,
    WARNING_UNMEASURABLE_CODES,
    WARNING_UNMEASURED,
    WARNING_UNMEASURED_REASONS,
    WARNING_VERDICTS,
    RowGeometry,
    WarningItem,
    WarningReport,
    WarningSetupError,
    production_use_verdict,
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
ADR_062: Final = (
    ROOT / "docs" / "adr" / "ADR-062-backtest-warning-codes-offline-and-production-gate.md"
)
ADR_063: Final = (
    ROOT / "docs" / "adr" / "ADR-063-backtest-metrics-forced-exit-side-and-bar-outcome.md"
)
ADR_059: Final = ROOT / "docs" / "adr" / "ADR-059-backtest-fill-model-pessimistic-rules.md"
ADR_080: Final = ROOT / "docs" / "adr" / "ADR-080-backtest-run-record-file-carrier.md"
ADR_086: Final = (
    ROOT / "docs" / "adr" / "ADR-086-backtest-dataset-manifest-checksum-and-gaps-gate.md"
)
#: Ядро оформления среза обязано называться не реже этого числа раз: одиночное упоминание
#: стирается вместе с абзацем, и оформление перестаёт отвечать за прочтение, оставаясь зелёным
#: (тот же приём, что `MIN_MARKER_MENTIONS` гейта ссылок на строки).
ADR_086_MARKER_MENTIONS: Final = 2
#: Оформления бэктест-срезов, которые ссылаются на проверки как на существующие артефакты.
#: Список растёт вместе с каждым новым оформлением бэктест-среза — той же чертой, что и пробы
#: `test_ADR_0NN_называет_прочтения_и_границы_этого_среЗА`.
SLICE_ADR_TEXTS: Final = (
    ADR_057,
    ADR_059,
    ADR_060,
    ADR_061,
    ADR_062,
    ADR_063,
    ADR_080,
    ADR_086,
)
#: Путь к проверке, названный текстом оформления (тот же приём реальности ссылок, что
#: `tests/contract/test_runbook_procedures.py` для текстов оператора).
TEST_PATH_IN_ADR: Final = re.compile(r"tests/[A-Za-z0-9_./\-]*\.py")
TODO: Final = ROOT / "tasks" / "todo.md"

BACKTEST_PACKAGE: Final = ROOT / "packages" / "backtest"
STRATEGY_PACKAGE: Final = ROOT / "packages" / "strategy_engine"

#: Состав файлов пакетов закрыт: `datasets.py` заведён срезом `R1` задачи `T-501` (`ADR-086`) —
#: манифест датасета, сумма строк и записями о разрывах; у него нет загрузчика истории (`T-206`)
#: и нет бинарного архива ряда. `optimizer.py` заведён срезом `T-505` (`ADR-061`) и держит сетку,
#: walk-forward, вердикт устойчивости, стресс-периоды и бюджеты `§11.3` — но не вторую формулу
#: показателей и не носитель их хранения. `fill_model.py` заведён срезом `T-503`
#: (`ADR-059`) — это единственный файл пакета, которому разрешены правила модели; `metrics.py`
#: заведён срезом `T-504` (`ADR-060`) и держит формулы метрик, но не правила исполнения и не
#: носитель хранения: имени таблицы из ТЗ в пакете нет. `warnings.py` заведён оффлайн-половиной
#: `T-506` (`ADR-062`) и держит коды `§11.4` и гейт `REQ-backtest-03`, но не страницы, не хранение
#: и не вторую формулу показателей. `run_catalog.py` заведён срезом `R2a` задачи `T-506`
#: (`ADR-080`) и есть **носитель** значения прогона: он пишет и читает запись прогона в файловый
#: каталог (решение заказчика — не таблица), но не считает метрик, не переводит предупреждения в
#: «закрытые», не имеет состояния «подтверждено оператором» и не знает про страницы консоли.
#: «закрытые», а не «замкнутые»: имена читаются `dataclasses.fields` (`ADR-080` п. 5).
#
#: `datasets.py` заведён срезом `R1` задачи `T-501` (`ADR-086`) и держит манифест датасета
#: (`§11.1`: `datasets.manifest`): покрытие рядом, контрольную сумму данных по канонической
#: сортировке, записями о разрывах (`history_gaps`) и файловый носитель манифеста. У него нет
#: загрузчика истории (`T-206`), бинарного архива ряда (новая зависимость — решение заказчика),
#: таблицы схемы (голова `0008`, слоты `0009`/`0010` забронированы `ADR-051`) и классификации
#: разрывов — носителя торговых сессий нет (`T-205`).
PACKAGE_FILES: Final[dict[Path, set[str]]] = {
    BACKTEST_PACKAGE: {
        "__init__.py",
        "datasets.py",
        "engine.py",
        "fill_model.py",
        "metrics.py",
        "optimizer.py",
        "phases.py",
        "run_catalog.py",
        "warnings.py",
    },
    #: `params.py` заведён срезом `R1` задачи `T-402` (`ADR-087`) и держит закрытый реестр
    #: параметров `§5.2`, разбор конфигурации с отказом на неизвестное имя и отпечаток версии
    #: `params`, а также файловый носитель этой версии. У него нет словаря правил входа `§5.2`
    #: (это `T-405` и новая версия схемы), таблиц `strategy_instances`/`strategy_events` (слоты
    #: Alembic `0009`/`0010` забронированы `ADR-051`), контуров `sandbox`/`paper`/`production`
    #: и жизненного цикла экземпляра с отказом `409` на правку в `running`.
    STRATEGY_PACKAGE: {"__init__.py", "contract.py", "params.py"},
}

#: Исходники, которым правила модели запрещены вовсе: движок, слово фаз, метрики, оптимизатор,
#: слой предупреждений и контракт стратегии. `fill_model.py` из набора исключён намеренно — он и
#: есть место правил (`ADR-059` п. 1). `metrics.py` описывает уже исполненное: проскальзывание он
#: сверяет с планом заявки, а не пересчитывает правило (`ADR-060` п. 9). `warnings.py` считает
#: предупреждения по готовому следу и по готовому вердикту: своей арифметики исполнения у него нет
#: (`ADR-062` п. 6). `run_catalog.py` входит: он переносит значения модели исполнения как набор
#: полей, а не как правила, — второй копии таблицы `§11.2` в носителе нет (`ADR-080` п. 5).
#: `datasets.py` входит: он измеряет поданный ряд и переносит его отпечаток, правил модели
#: исполнения у него нет (`ADR-086` п. 6). `params.py` входит: он разбирает значения `§5.2` и
#: проверяет их по границам той же строки ТЗ, а правил модели не называет; тариф, доля объёма
#: бара и проскальзывание в закрытом реестре параметров отсутствуют физически: реестр сверяется с
#: абзацем параметров `§5.2` в обе стороны (`ADR-087` п. 3), и потому `params.py` в `MODEL_RULE_FREE_SOURCES` **не**
#: входит: ему законно называть числа `§5.2` (`Decimal("0.5")` — объявленное значение ТЗ).
RULE_FREE_SOURCES: Final[tuple[Path, ...]] = (
    BACKTEST_PACKAGE / "datasets.py",
    BACKTEST_PACKAGE / "engine.py",
    BACKTEST_PACKAGE / "metrics.py",
    BACKTEST_PACKAGE / "optimizer.py",
    BACKTEST_PACKAGE / "phases.py",
    BACKTEST_PACKAGE / "run_catalog.py",
    BACKTEST_PACKAGE / "warnings.py",
    STRATEGY_PACKAGE / "__init__.py",
    STRATEGY_PACKAGE / "contract.py",
    STRATEGY_PACKAGE / "params.py",
)

#: Исходники, где написаний и чисел таблицы «Модель исполнения» не должно быть ни в каком виде:
#: движок, слой фаз, оптимизатор и слой предупреждений. Оптимизатор входит в набор потому, что
#: `§11.3` вправе перебирать только параметры стратегии: тариф, доля объёма бара и
#: проскальзывание — значения оператора (`ADR-059` п. 5), и оптимизировать их слой не может
#: (`ADR-061` п. 7). Слой предупреждений входит потому, что `FORCED_EXITS` считает по пометке
#: движка, а не по правилу модели (`ADR-062` п. 4). `run_catalog.py` в набор **не** входит
#: намеренно: носителю законно называть сам тип модели, потому что он хранит её значения; вместо
#: этого контроля у него стоит проба
#: `test_ADR_080_значения_модели_исполнения_переносятся_без_правил` — имён полей модели в его
#: исходнике нет, а имена читаются `dataclasses.fields` (`ADR-080` п. 5). `datasets.py` в набор
#: **входит**: написаний таблицы `§11.2` у него нет ни в каком виде — он измеряет геометрию ряда,
#: а не правила её получения (`ADR-086` п. 6).
MODEL_RULE_FREE_SOURCES: Final[tuple[Path, ...]] = (
    BACKTEST_PACKAGE / "datasets.py",
    BACKTEST_PACKAGE / "engine.py",
    BACKTEST_PACKAGE / "phases.py",
    BACKTEST_PACKAGE / "optimizer.py",
    BACKTEST_PACKAGE / "warnings.py",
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
#: Файловой половиной пакета остаются ровно **два** модуля: носитель записи прогона
#: (`run_catalog.py`, `ADR-080`) и носитель манифеста датасета (`datasets.py`, `ADR-086`). Оба —
#: закрытые формы с отпечатками и атомарной публикацией; общего кода у них нет, а перечни ключей
#: разведены намеренно: запись прогона и манифест датасета описывают разные наборы полей.
#: Корни `hashlib`, `json` и `pathlib` **не** добавлены в `ALLOWED_IMPORT_ROOTS`: остальным файлам
#: среза файловая система и хэширование по-прежнему запрещены, а границы поблажки держит проба
#: `test_файловой_половиной_пакета_остаются_два_носителя` (прежняя проба называла один файл —
#: поправка 1 к `ADR-080`).
CARRIER_SOURCE: Final = BACKTEST_PACKAGE / "run_catalog.py"
DATASET_CARRIER_SOURCE: Final = BACKTEST_PACKAGE / "datasets.py"
#: Оба носителя имеют право на `hashlib`, `json` и `pathlib`; перечень закрыт, и новый файл с
#: поблажкой обязан быть назван здесь же.
CARRIER_SOURCES: Final[tuple[Path, ...]] = (CARRIER_SOURCE, DATASET_CARRIER_SOURCE)
#: Файловый носитель версии `params` срез `R1` задачи `T-402` заводит в **другом** пакете
#: (`ADR-087`). Прежняя закрытая пара `CARRIER_SOURCES` при этом не расширяется: поблажка
#: читается по пакетам, и проба обязана назвать оба перечня — молча «забыть» новый файл так же
#: опасно, как и молча завести четвёртый носитель в `backtest`.
STRATEGY_CARRIER_SOURCE: Final[Path] = STRATEGY_PACKAGE / "params.py"
STRATEGY_CARRIER_SOURCES: Final[tuple[Path, ...]] = (STRATEGY_CARRIER_SOURCE,)
ALL_CARRIER_SOURCES: Final[tuple[Path, ...]] = CARRIER_SOURCES + STRATEGY_CARRIER_SOURCES
CARRIER_ONLY_ROOTS: Final[frozenset[str]] = frozenset({"hashlib", "json", "pathlib"})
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
        # --- имена `run_catalog.py` (срез `R2a` задачи `T-506`, `ADR-080`). Чисел модели,
        # стратегии и метрик здесь нет: носитель держит форму записи, грамматику имени прогона,
        # закрытые наборы ключей и длину отпечатка.
        "CARRIER_SCHEMA",
        "RECORD_FILE_NAME",
        "PART_FILE_NAME",
        "RUN_UID_MIN_CHARS",
        "RUN_UID_MAX_CHARS",
        "RUN_UID_ALPHABET",
        "RUN_UID_EDGE_ALPHABET",
        "PARAM_NAME_MAX_CHARS",
        "PARAM_TEXT_MAX_CHARS",
        "FORBIDDEN_PARAM_NAME_MARKS",
        "PARAM_VALUE_KINDS",
        "REPRO_MATCH",
        "REPRO_DIVERGED",
        "REPRO_NOT_COMPARABLE",
        "REPRO_VERDICTS",
        "RECORD_KEYS",
        "IDENTITY_KEYS",
        "INPUT_KEYS",
        "DATASET_KEYS",
        "OUTCOME_KEYS",
        "DIGEST_KEYS",
        "METRICS_KEYS",
        "SCALAR_KEYS",
        "SERIES_KEYS",
        "POINT_KEYS",
        "WARNINGS_KEYS",
        "GEOMETRY_KEYS",
        "WARNING_ITEM_KEYS",
        "FIELD_KEYS",
        "DIGEST_HEX_CHARS",
        "NO_DECLARED_CHECKSUM",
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
        # --- имена `warnings.py` (`T-506` `R1`, `ADR-062`). Чисел оператора здесь нет: гейт
        # `REQ-backtest-03` не задаёт порога, а `FRAGILE` переводит вердикт оптимизатора, а не
        # считает отклонение заново (`ADR-061` п. 7).
        "PRODUCTION_USE_BLOCKED",
        "PRODUCTION_USE_BOUNDARY",
        "PRODUCTION_USE_CLEAN",
        "PRODUCTION_USE_UNMEASURED",
        "PRODUCTION_USE_VERDICTS",
        "WARNING_CLEAR",
        "WARNING_CODES",
        "WARNING_DISCLAIMER",
        "WARNING_FORCED_EXITS",
        "WARNING_FRAGILE",
        "WARNING_GAPS_IN_DATA",
        "WARNING_LOOKAHEAD_DISABLED",
        "WARNING_MEASURED_UNITS",
        "WARNING_RAISED",
        "WARNING_REASON_MODE_NOT_REPORTED",
        "WARNING_REASON_NO_TRACES",
        "WARNING_REASON_POINT_NOT_REPORTED",
        "WARNING_REASON_SESSION_CARRIER_ABSENT",
        "WARNING_TZ_BASES",
        "WARNING_UNMEASURABLE_CODES",
        "WARNING_UNMEASURED",
        "WARNING_UNMEASURED_REASONS",
        "WARNING_VERDICTS",
        "_LCG_ADDEND",
        "_LCG_MODULUS",
        "_LCG_MULTIPLIER",
        # --- имена `datasets.py` (срез `R1` задачи `T-501`, `ADR-086`). Чисел здесь только
        # грамматики идентификатора, потолки длины описательных строк и граница «ряд из трёх
        # свечей уже позволяет увидеть ровную кратность шагов»: сумм бюджета, окон стратегии,
        # порога предупреждения или шага цены тут быть не может (`ADR-086` п. 10).
        "CANDLE_FIELD_NAMES",
        "CHECKSUM_ALGORITHM",
        "CHECKSUM_CANONICAL_FORM",
        "DATASET_EXTRACT_VERSION_MAX_CHARS",
        "DATASET_HALF_NAMES",
        "DATASET_NAME_MAX_CHARS",
        "DATASET_REFERENCE_AMBIGUOUS",
        "DATASET_REFERENCE_COVERED",
        "DATASET_REFERENCE_DIVERGED",
        "DATASET_REFERENCE_UNCOVERED",
        "DATASET_REFERENCE_UNDECLARED",
        "DATASET_REFERENCE_VERDICTS",
        "DATASET_ROWS_DIVERGED",
        "DATASET_ROWS_MATCH",
        "DATASET_ROWS_VERDICTS",
        "DATASET_SCHEMA",
        "DATASET_SOURCE_MAX_CHARS",
        "DATASET_UID_ALPHABET",
        "DATASET_UID_EDGE_ALPHABET",
        "DATASET_UID_MAX_CHARS",
        "DATASET_UID_MIN_CHARS",
        "LEGAL_STEP_INTERVALS",
        "MANIFEST_CHECKSUM_KEYS",
        "MANIFEST_COVERAGE_KEYS",
        "MANIFEST_DESCRIPTOR_KEYS",
        "MANIFEST_DIGEST_KEYS",
        "MANIFEST_FILE_NAME",
        "MANIFEST_GAPS_KEY",
        "MANIFEST_GAP_KEYS",
        "MANIFEST_KEYS",
        "MANIFEST_PART_FILE_NAME",
        "MANIFEST_COMPLETENESS_KEYS",
        "MANIFEST_TOTALS_KEYS",
        "MIN_UNIFORM_GRID_ROWS",
        # --- имена `strategy_engine/params.py` (`T-402` `R1`, `ADR-087`). Реестр параметров
        # читается из строки `§5.2` в обе стороны, поэтому его границы — написания ТЗ, а не выбор
        # автора: `TIMEFRAME_SCOPE_*` и `RISK_PCT_*` сверяются с текстом `TZ`, окна индикаторов —
        # с `packages.indicators.WINDOW_PARAMS` (`ADR-056` п. 4), а значений модели исполнения
        # среди этих имён нет ни в каком виде.
        "BAR_COUNT_MIN",
        "CANONICAL_FORBIDDEN_MARKS",
        "CANONICAL_FORM",
        "CLOSED_CANDLE_ONLY",
        "CONFIG_FILE_PREFIX",
        "CONFIG_FILE_SUFFIX",
        "CONFIG_IDENTITY_KEYS",
        "CONFIG_KEYS",
        "CONFIG_PARAMS_KEYS",
        "CONFIG_PART_SUFFIX",
        "CONFIG_SCHEMA",
        "DECLARED_ENTRY_KEYS",
        "EXECUTION_TIMEFRAME_PARAM",
        "FORBIDDEN_UID_MARKS",
        "INDICATOR_PARAM_NAMES",
        "MACD_ORDER_BASIS",
        "MACD_PART_NAMES",
        "MAX_OPEN_POSITIONS_DECLARED",
        "MULTIPLIER_MIN",
        "PARAMS_SCHEMA",
        "PARAM_KINDS",
        "PARAM_KIND_BARS",
        "PARAM_KIND_BAR_SET",
        "PARAM_KIND_COUNT",
        "PARAM_KIND_DOMAIN",
        "PARAM_KIND_FLAG",
        "PARAM_KIND_MULTIPLIER",
        "PARAM_KIND_PERCENT",
        "PARAM_KIND_TIMEFRAME",
        "PARAM_SPECS",
        "PERCENT_MIN_EXCLUSIVE",
        "RISK_PCT_CEILING",
        "RISK_PCT_DECLARED",
        "SIGNAL_TIMEFRAME_PARAM",
        "STOP_EXECUTION_MODES",
        "STRATEGY_KINDS",
        "STRATEGY_MODES",
        "STRATEGY_UID_ALPHABET",
        "STRATEGY_UID_EDGE_ALPHABET",
        "STRATEGY_UID_MAX_CHARS",
        "STRATEGY_UID_MIN_CHARS",
        "TIMEFRAME_TOKEN_MAX_CHARS",
        "TIMEFRAME_TOKEN_MIN_CHARS",
        "TIMEFRAME_TZ_NAMES",
        "TZ_DECLARED_PARAMS",
        "UNSUPPORTED_KINDS",
        "VALUE_KINDS",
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

#: Имена констант `warnings.py`, которым подстрока `GAP` разрешена. Подстрока `GAP` входит в запрет
#: имён констант, потому что отсылает к правилу модели `gap_rule` из таблицы `§11.2` — их держит
#: `fill_model.py`, а остальным исходникам правила запрещены (`ADR-059` п. 1). А
#: `WARNING_GAPS_IN_DATA` — это написание кода предупреждения из строки `§11.4`: состояние ряда,
#: а не правило исполнения.
#: Имя константы `datasets.py`, которому подстрока `GAP` разрешена. Тот же приём, что у
#: `WARNING_CODE_NAME_BASIS`: запрет держит отсылку к правилу модели `gap_rule` из таблицы `§11.2`
#: (`fill_model.py`, `ADR-059` п. 1), а `MANIFEST_GAP_KEYS` — это перечень ключей записи о разрыве
#: из строки `§11.1` («разрывы >1 свечи → запись в `history_gaps`»), то есть машинное имя строки
#: ТЗ, а не правило исполнения.
DATASET_REGISTRY_NAME_BASIS: Final[dict[str, str]] = {
    "MANIFEST_GAP_KEYS": (
        "перечень ключей записи `history_gaps` из `§11.1` — состояние ряда, а не `gap_rule`"
    ),
    "MANIFEST_GAPS_KEY": (
        "машинное имя раздела `history_gaps` из `§11.1` — состояние ряда, а не `gap_rule`"
    ),
}


WARNING_CODE_NAME_BASIS: Final[dict[str, str]] = {
    "WARNING_GAPS_IN_DATA": (
        "написание кода `GAPS_IN_DATA` из `§11.4` — состояние ряда, а не `gap_rule`"
    ),
}

#: Строка гейта `§11.4`: постоянная плашка карточки прогона. Контракт берёт её текстом из ТЗ и
#: требует посимвольного совпадения со словарём слоя: пересказ «своими словами» — уже другой текст,
#: а карточка обязана показывать то, что названо в требовании.
WARNING_DISCLAIMER_TZ: Final = (
    "результат проверки на истории не гарантирует результат в реальной торговле"
)

#: Порядок кодов `§11.4` — тот же, что в строках таблицы предупреждений; карточка печатает коды им
#: же, а не сортировкой (`ADR-062` п. 2). `SUSPECT_MISMATCH` — из `§11.5`: сравнения эталонного
#: прогона с обычным оффлайн-половина `T-506` не касаются, и своего кода слой не изобретает.
WARNING_TZ_ORDER_EXPECTED: Final[tuple[str, ...]] = (
    "FRAGILE",
    "GAPS_IN_DATA",
    "FORCED_EXITS",
    "LOOKAHEAD_DISABLED",
)

#: Исходы предупреждения — чем закрытый словарь отличается от булева флага. `unmeasured` обязан
#: отличаться и от «не сработало», и от «сработало» (`ADR-062` п. 3; приём `EXPECTED_ABSENT_REASONS`).
WARNING_VERDICTS_EXPECTED: Final[dict[str, str]] = {
    "raised": "условие сработало — карточка обязана показать код и причину",
    "clear": "условие проверено и не сработало — нужно измеренное число",
    "unmeasured": "условие не измеримо — обязана быть названа причина",
}

#: Что мерит каждый код `§11.4`. У `LOOKAHEAD_DISABLED` числа нет: это событие отказа в режиме, а
#: не величина; у `GAPS_IN_DATA` в этом срезе измерена геометрия ряда, но не сам вердикт.
WARNING_UNITS_EXPECTED: Final[dict[str, str | None]] = {
    "FRAGILE": "percent",
    "GAPS_IN_DATA": "missing_bars",
    "FORCED_EXITS": "count",
    "LOOKAHEAD_DISABLED": None,
}

#: Вердикты гейта `REQ-backtest-03` (`ADR-062` п. 5): «поднятых нет» не равно «можно в бой», пока
#: хоть одно условие не измерено.
PRODUCTION_USE_EXPECTED: Final[dict[str, str]] = {
    "blocked_by_warnings": "хоть одно условие поднято — запуск блокируется",
    "warnings_unmeasured": "поднятых нет, но хоть одно условие не измерено — допуск не назван",
    "no_warnings_raised": "все четыре условия сведены нулём или явным «не применимо»",
}

#: Причины, которые слой вправе называть сам. Отказ от правдоподобных названий: у кодов `§11.4`
#: единиц в ТЗ нет, и единицу каждого измеренного числа слой называет сам — без второго словаря
#: написания разъехались бы со слоем.
WARNING_REASONS_EXPECTED: Final[frozenset[str]] = frozenset(
    {
        "RUN_TRACES_NOT_PROVIDED",
        "REQUESTED_LOOKAHEAD_MODE_NOT_REPORTED",
        "PARAMETER_POINT_NOT_REPORTED",
        "TRADING_SESSION_CARRIER_ABSENT",
    }
)

#: Коды, которые в этом срезе невозможно измерить. Список здесь и словарь слоя обязаны разойтись
#: одновременно, когда придёт носитель торговых сессий (`T-205`): пропажа записи с одной стороны
#: красна (`ADR-062` п. 4).
WARNING_UNMEASURABLE_EXPECTED: Final[tuple[str, ...]] = ("GAPS_IN_DATA",)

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
#: Две точки чтения следа, из которых собирается позиция **на момент** принудительного закрытия
#: (`ADR-063` п. 2): строка фазы исполнения называет начало бара, дельта — исполнения этого бара.
#: Одно слагаемое означает чтение позиции «до» баровых заполнений и отвергает легальный прогон с
#: границей торгов на баре открытия позиции (`ADR-059` п. 6, `ADR-061` §11).
FORCED_EXIT_READERS: Final = ("_carried_position", "_bar_fill_delta")

#: Два текста оснований отказов слоя метрик, которые срез сохранить обязан: выход при нулевой
#: позиции (`ADR-059` п. 6) и выход, не обнуливший позицию своего бара (`ADR-063` п. 3 п. 4).
FORCED_EXIT_REFUSALS: Final = ("при нулевой позиции", "не обнулило позицию следа")

#: Имена фаз, которыми слой метрик читает след (`ADR-057` п. 2): они обязаны приходить из
#: `phases.py`, а не печататься написаниями в исходнике.
PHASE_NAMES_USED: Final = ("ORDER_EXECUTION", "POSITION_AND_CASH_UPDATE")

SLICE_TEST_FILES: Final[tuple[Path, ...]] = (
    ROOT / "tests" / "unit" / "test_backtest_event_order.py",
    ROOT / "tests" / "unit" / "test_backtest_no_lookahead.py",
    ROOT / "tests" / "unit" / "test_backtest_fill_rules.py",
    ROOT / "tests" / "unit" / "test_backtest_forced_exit.py",
    ROOT / "tests" / "unit" / "test_metrics_reference.py",
    ROOT / "tests" / "unit" / "test_metrics_degenerate.py",
    ROOT / "tests" / "unit" / "test_backtest_optimizer.py",
    ROOT / "tests" / "unit" / "test_backtest_warnings.py",
    ROOT / "tests" / "unit" / "test_backtest_run_catalog.py",
    ROOT / "tests" / "unit" / "test_backtest_dataset_manifest.py",
)
ROWS_SUPPORT: Final = ROOT / "tests" / "unit" / "backtest_rows.py"

#: Проверки конфигурации стратегии (`T-402` `R1`, `ADR-087`): другой ряд проверок — они не читают
#: ряд свечей, поэтому общий носитель рядов (`ROWS_SUPPORT`) от них не требуется и в общий список
#: `SLICE_TEST_FILES` они не вписаны: та проба требует от каждого своего файла импортировать
#: `tests.unit.backtest_rows`, и конфигурация под это требование не подпадает. Закрытость их
#: носителя и отсутствие подавлений держит `tests/contract/test_strategy_params_contract.py`.
STRATEGY_CHECK_FILES: Final = (
    ROOT / "tests" / "unit" / "test_strategy_params.py",
    ROOT / "tests" / "contract" / "test_strategy_params_contract.py",
)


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


def tz_warning_code_order() -> list[str]:
    """Коды `§11.4` в порядке появления текста раздела — карточка печатает их тем же порядком."""
    seen: list[str] = []
    for code in re.findall(
        r"`([A-Z][A-Z_]{3,})`", tz_section("## 11.4 Прозрачность результата", "## 11.5")
    ):
        if code not in seen:
            seen.append(code)
    return seen


def tz_paper_section() -> str:
    """Текст `§11.5` до конца файла: сравнение paper с прогоном — половина `T-507`."""
    text = backtest_tz()
    begin = text.index("## 11.5 Проверка")
    return text[begin:]


def body_of(path: Path) -> str:
    """Текст исходника целиком — одна точка чтения, чтобы пробы не разносили способ чтения."""
    return path.read_text(encoding="utf-8")


def hits_outside_docstrings(path: Path, needles: tuple[str, ...]) -> list[str]:
    """Попадания подстрок вне документаций и комментариев.

    Назвать границу словами можно и нужно; завести носитель хранения, журнал или вставку — нельзя.
    Без этого разделения «позиция §4» и «половина сделана» выглядели бы одинаково зелёными.
    """
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text)
    stripped = text
    nodes: list[object] = [tree, *getattr(tree, "body", [])]
    for node in nodes:
        block = getattr(node, "body", None)
        if not block:
            continue
        first = block[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            stripped = stripped.replace(first.value.value, "")
    stripped = "\n".join(line.split("#", 1)[0] for line in stripped.splitlines())
    return [needle for needle in needles if needle in stripped]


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
            extra = CARRIER_ONLY_ROOTS if path in ALL_CARRIER_SOURCES else frozenset()
            for name in imported_names(path):
                root = name.split(".")[0]
                if root in ALLOWED_IMPORT_ROOTS or root in extra:
                    continue
                if any(name == root or name.startswith(f"{root}.") for root in allowed_project):
                    continue
                offenders.append(f"{path.relative_to(ROOT)}: {name}")
    assert not offenders, "импорт вне замкнутого списка: " + ", ".join(offenders)


# --- файловый носитель значения прогона (`T-506` срез `R2a`, `ADR-080`) -------------------


def test_файловой_половиной_пакета_остаются_два_носителя() -> None:
    """Файловая система и хэширование разрешены ровно двум модулям пакета — носителям.

    Носители — единственные слои среза, которые имеют право читать и писать на диске: у движка,
    модели, метрик, оптимизатора, предупреждений и индикаторного слоя своих источника времени и
    своих файлов нет (`ADR-057`, `ADR-060`, `ADR-061`, `ADR-062`, `ADR-056`). Поблажка в перечне
    импортов без этой пробы разъехалась бы тихо: довольно одного `import json` в чужом файле,
    чтобы «носителя нет» перестало быть правдой.

    Прежняя проба называлась «остаётся один файл» и вела счёт на один носитель — записей прогона
    (`ADR-080`). Срез `R1` задачи `T-501` завёл второй носитель — манифест датасета (`ADR-086`),
    поэтому проба переименована и ведёт счёт по закрытой паре `CARRIER_SOURCES`; требование не
    ослаблено: список закрыт, а новый файл с поблажкой обязан появиться в нём же, где и пара.

    Срез `R1` задачи `T-402` добавил **третий** файл с поблажкой — в другом пакете: это
    `params.py` (`ADR-087`). Проба ведёт счёт по `ALL_CARRIER_SOURCES`, то есть по обоим
    перечням; четвёртого файла с `hashlib`/`json`/`pathlib` в срезе по-прежнему нет, и у
    носителя параметров те же три корня без расширения (`re`, `os`, `tempfile` ему не
    потребовались: грамматика имени строится методами строки, а атомарная публикация —
    `Path.replace`).
    """
    for carrier in ALL_CARRIER_SOURCES:
        assert (
            carrier.exists()
        ), f"носитель {carrier.name} пропал из пакета, а контракт о нём говорит"
        assert carrier in RULE_FREE_SOURCES, (
            "носитель выпал из слоя без правил: правила модели исполнения перестали быть запрещены "
            "в слое, который хранит их значения"
        )
    for checks in (
        ROOT / "tests" / "unit" / "test_backtest_run_catalog.py",
        ROOT / "tests" / "unit" / "test_backtest_dataset_manifest.py",
    ):
        assert (
            checks in SLICE_TEST_FILES
        ), f"проверки {checks.name} выпали из ряда проверок среза и общего носителя рядов"
    for checks in STRATEGY_CHECK_FILES:
        assert (
            checks.exists()
        ), f"проверки конфигурации носителя `{checks.name}` пропали, а контракт о носителе говорит"
    offenders: list[str] = []
    for path in slice_sources():
        if path in ALL_CARRIER_SOURCES:
            continue
        offenders.extend(
            f"{path.relative_to(ROOT)}: {name}"
            for name in imported_names(path)
            if name.split(".")[0] in CARRIER_ONLY_ROOTS
        )
    assert not offenders, "файловая половина пакета перестала быть одной: " + ", ".join(offenders)


def test_ADR_080_носителем_значения_остаётся_файл_а_не_таблица() -> None:
    """Носитель значения — файловый каталог, а не таблица: слоты Alembic не заняты.

    Основание — **ответ заказчика** (пакет позиций `docs/HANDOFF.md §4`, ask
    `1f659ffe-0968-44bd-8193-b119a51c03b3`): файловый каталог на диске. Строка `§11.2` требует
    таблицу-носитель прогона (`backtest_metrics`), и это расхождение формы остаётся позицией
    (`ADR-039`, `ADR-060` п. 12): агент ТЗ не правил и таблицу не заводил. Проба держит ровно то,
    что разъезжается тихо: имя таблицы из ТЗ в исходниках, ревизии `0009`/`0010` и половина
    «подтверждено оператором»/«предупреждение закрыто».
    """
    needles = [
        "backtest_metrics",
        "backtest_runs",
        "strategy_events",
        "CREATE TABLE",
        "op.create_table",
        "sessionmaker",
        "create_engine",
        "alembic",
        "confirmed_by_operator",
        "warning_closed",
    ]
    for path in CARRIER_SOURCES:
        text = path.read_text(encoding="utf-8")
        offenders = [needle for needle in needles if needle in text]
        assert (
            not offenders
        ), f"{path.relative_to(ROOT)} называет таблицу или состояние, которых нет: {offenders}"
    reserved = sorted((ROOT / "migrations" / "versions").glob("000[9]*.py")) + sorted(
        (ROOT / "migrations" / "versions").glob("0010*.py")
    )
    assert not reserved, f"слоты Alembic 0009/0010 заняты: {[path.name for path in reserved]}"
    pages = sorted((ROOT / "apps" / "web" / "routes").glob("backtests*.py"))
    assert not pages, (
        "страницы консоли появились, а карточка `T-506`, `ADR-080` и пункт очереди "
        "`docs/HANDOFF.md §2` про них молчат — обновлять вместе"
    )


def test_ADR_080_значения_модели_исполнения_переносятся_без_правил() -> None:
    """Носитель хранит значения модели исполнения, не заводя второй копии её таблицы.

    Опасность здесь обратная обычной: носитель обязан перенести тариф, спред и шаг цены, и у него
    есть соблазн выписать поля модели руками. Второй перечень расходится с `fill_model.py` молча
    — ровно так же, как разошёлся бы второй словарь подписей состояний (`ADR-046`). Поэтому имена
    полей читаются `dataclasses.fields`, а литералов имён полей в исходнике носителя нет.
    """
    model_fields = [field.name for field in fields(FillModelConfig)]
    assert model_fields, "не удалось прочитать поля модели исполнения"
    literals = [
        node.value
        for node in ast.walk(tree(CARRIER_SOURCE))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    leaked = sorted({name for name in model_fields if any(name == literal for literal in literals)})
    assert not leaked, f"имя поля модели записано литералом в носителе: {leaked}"

    functions = {
        node.name: node for node in tree(CARRIER_SOURCE).body if isinstance(node, ast.FunctionDef)
    }
    for name in ("_encode_fill_model", "_read_fill_model"):
        calls = [
            f"{node.func.attr if isinstance(node.func, ast.Attribute) else ast.unparse(node.func)}"
            for node in ast.walk(functions[name])
            if isinstance(node, ast.Call)
        ]
        assert (
            "fields" in calls
        ), f"{name} больше не читает поля модели через `fields`: второй перечень полей в носителе"


def test_ADR_080_носитель_не_перечисляет_чужие_закрытые_словари() -> None:
    """Метрики, коды предупреждений и исходят держатся одним слоем каждый.

    Носитель обязан переносить наборы `§11.2` и `§11.4`, а не переписывать их: написания метрик и
    кодов предупреждений живут в `metrics.py` и в `warnings.py` — пробы того же файла контракта
    `test_коды_предупреждений_из_ТЗ_живут_в_одном_слое_пакета` и
    `test_носителя_хранения_метрик_в_срезе_нет` держат это для всего среза, и второй список в
    носителе разошёлся бы с ними в тот же день, когда кто-то добавит метрику.
    """
    imports = set(imported_names(CARRIER_SOURCE))
    assert "packages.backtest.metrics" in imports
    assert "packages.backtest.warnings" in imports
    assert "packages.backtest.fill_model" in imports
    body = CARRIER_SOURCE.read_text(encoding="utf-8")
    metric_names = list(metrics.METRIC_NAMES)
    spelled = sorted(name for name in metric_names if f'"{name}"' in body)
    assert not spelled, f"носитель переписывает перечень метрик: {spelled}"
    codes = list(warnings_layer.WARNING_CODES)
    coded = sorted(code for code in codes if f'"{code}"' in body)
    assert not coded, f"носитель переписывает коды предупреждений `§11.4`: {coded}"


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


def test_манифест_датасета_из_ТЗ_держится_одним_слоем_а_полнота_выводится_из_записей() -> None:
    """`REQ-backtest-01` (манифест датасета) заведён срезом `R1` задачи `T-501` (`ADR-086`).

    Прежняя проба объявляла имена `datasets.manifest` и `history_gaps` запрещёнными: срез ещё не
    был. Срез завёл слой, поэтому проба перевёрнута — машинное имя строки `§11.1` обязано
    называться в слое, а не прятаться: иначе «манифест есть» было бы нельзя отличить от «есть
    какая-то форма». Границы загрузчика, архива и таблицы держит соседняя проба.

    Что здесь реально разъезжается тихо: сумма строк, объявленная вызывающим слоем вместо
    посчитанной; «наличие пропусков» числом без записей о разрывах; и вторая мера полноты, снятая
    вместе с кодом, — тогда совпадение двух чисел перестало бы быть доказательством.
    """
    names = tz_dataset_names()
    assert {"datasets.manifest", "history_gaps", "history_jobs"} <= set(
        names
    ), f"не удалось прочитать `§11.1`: {sorted(names)}"
    assert DATASET_CARRIER_SOURCE.exists(), "слой манифеста датасета пропал из пакета"

    layer = DATASET_CARRIER_SOURCE.read_text(encoding="utf-8")
    for machine_name in ("datasets.manifest", "history_gaps"):
        assert (
            machine_name in layer
        ), f"слой не называет машинное имя строки `§11.1`: {machine_name}"
    assert (
        datasets.MANIFEST_GAPS_KEY in names
    ), "имя раздела о разрывах больше не совпадает с машинным именем строки `§11.1`"
    assert (
        datasets.MANIFEST_GAPS_KEY in datasets.MANIFEST_COMPLETENESS_KEYS
    ), "раздел полноты больше не несёт раздел о разрывах: «наличие пропусков» не читается"

    block = tz_section("## 11.1 Загрузчик истории", "## 11.2 Событийный движок")
    assert datasets.CHECKSUM_ALGORITHM in block.lower().replace(
        "-", ""
    ), "алгоритм суммы больше не читается из строки `§11.1` («SHA-256 от канонической сортировки»)"
    assert (
        f">{datasets.LEGAL_STEP_INTERVALS} " in block
    ), "порог разрывов больше не читается строкой `§11.1`: слой считает разрывы по другому порогу"
    for form in (datasets.DATASET_SCHEMA, datasets.CHECKSUM_CANONICAL_FORM):
        assert re.fullmatch(r"[a-z][a-z-]*/[0-9]+", form), (
            f"форма {form!r} больше не несёт версии в имени: смена канонического вида суммы или "
            "манифеста перестала быть явной, и старый файл читался бы как новый"
        )
        assert f'"{form}"' in layer, f"форма {form!r} больше не названа в слое литералом"
    assert f'"{datasets.MANIFEST_FILE_NAME}"' in layer, (
        "имя опубликованного файла больше не названо в слое литералом: «прочитать историю целиком» "
        "читает другой набор файлов"
    )
    assert f'"{datasets.MANIFEST_PART_FILE_NAME}"' in layer, (
        "имя незавершённой публикации больше не названо в слое литералом: незаконченная публикация "
        "перестала называться, и «каталог прочитан целиком» становится молчанием"
    )
    for name, keys in (
        ("MANIFEST_KEYS", datasets.MANIFEST_KEYS),
        ("MANIFEST_COVERAGE_KEYS", datasets.MANIFEST_COVERAGE_KEYS),
        ("MANIFEST_GAP_KEYS", datasets.MANIFEST_GAP_KEYS),
    ):
        assert len(keys) == len(set(keys)), f"{name}: ключи раздела повторены"

    functions = {
        node.name: node
        for node in tree(DATASET_CARRIER_SOURCE).body
        if isinstance(node, ast.FunctionDef)
    }
    writer_calls = {
        node.func.attr
        for node in ast.walk(functions["write_manifest"])
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert "write_text" in writer_calls, (
        "публикация манифеста больше не пишет временный файл: «манифест публикуется один раз» "
        "читается как незаконченная запись"
    )
    assert "replace" in writer_calls, (
        "публикация манифеста больше не делается переименованием готового файла: между «пишется» и "
        "«опубликовано» появился бы зазор, в котором манифест читается неполностью"
    )
    for name, callee in (("dataset_facts", "row_geometry"), ("dataset_facts", "geometry_of")):
        calls = [
            f"{node.func.attr if isinstance(node.func, ast.Attribute) else ast.unparse(node.func)}"
            for node in ast.walk(functions[name])
            if isinstance(node, ast.Call)
        ]
        assert callee in calls, (
            f"`{name}` больше не зовёт `{callee}`: две независимые меры полноты (`ADR-062` и"
            " записи о разрывах) сверять нечем"
        )
    geometry_loops = [
        node
        for node in ast.walk(functions["dataset_facts"])
        if isinstance(node, ast.For)
        and any(
            isinstance(call, ast.Call)
            and (
                (isinstance(call.func, ast.Name) and call.func.id == "row_geometry")
                or getattr(call.func, "attr", "") == "row_geometry"
            )
            for call in ast.walk(node)
        )
    ]
    assert len(geometry_loops) == 1, (
        "сверка двух мер полноты больше не лежит в цикле по рядам: второй счёт выключен так, чтобы "
        "формальные вызовы сохранились"
    )
    assert "facts.ranges" in ast.unparse(geometry_loops[0].iter), (
        "цикл сверки полноты больше не перебирает ряды датасета: свёрка не выполняется ни на одном "
        "ряду, и совпадение двух мер ничего не доказывает"
    )
    assert "!= root" in ast.unparse(functions["manifest_path"]), (
        "путь манифеста больше не сверяется с корнем каталога: идентификатор датасета имел бы право "
        "выйти за пределы носителя"
    )
    assert warnings_layer.WARNING_GAPS_IN_DATA in warnings_layer.WARNING_UNMEASURABLE_CODES, (
        "код `GAPS_IN_DATA` перестал быть неизмеримым: классификацию разрывов выводит слой без"
        " носителя торговых сессий (`T-205`), и `ADR-062` п. 6 снимается только своим срезом"
    )


def test_загрузчика_истории_бинарного_архива_и_таблицы_датасетов_в_пакете_нет() -> None:
    """Остаток `T-501` и `T-206` не изображается: загрузчик, архив и таблица.

    Три границы среза держатся одними иглами по исходникам пакетов — иначе «половины нет» видно
    только по честному слову оформления:

    - **загрузчика истории** (`T-206`): машинное имя таблицы чекпойнтов загрузчика и имя метода
      источника котировок в исходниках пакетах не появляются — слой измеряет поданный ряд и к
      брокеру не ходит;
    - **бинарного архива ряда**: колоночный формат архива требует новой зависимости, а состав
      конвейера заперт двумя файлами блокировки (`ADR-077`) — новая зависимость здесь появляется
      только решением заказчика;
    - **таблицы схемы для датасетов**: голова Alembic `0008`, слоты `0009`/`0010` забронированы
      `ADR-051`, а ревизия `0003`, на которую намекает карточка `T-501`, занята цепочкой
      `0001…0004` — носителем выбран файл по значению заказчика (`ADR-080`).
    """
    needles = [
        "history_jobs",
        "GetCandles",
        "Parquet",
        "CREATE TABLE",
        "op.create_table",
        "sessionmaker",
        "create_engine",
        "alembic",
        "psycopg",
    ]
    assert_no_needles(needles, where="слой датасетов называет чужую половину")
    forbidden = sorted(
        path.name
        for path in (ROOT / "migrations" / "versions").iterdir()
        if path.name.startswith("0003_") and "backtest" in path.name
    )
    assert not forbidden, f"карточка `T-501` намекает на ревизию, а слот `0003` занят: {forbidden}"


def test_ADR_086_называет_прочтения_и_границы_этого_среЗА() -> None:
    """Оформление среза `R1` задачи `T-501` обязано называть прочтения `§11.1` и отказанные половины."""
    assert ADR_086.exists(), "оформление среза `T-501 R1` не найдено"
    text = ADR_086.read_text(encoding="utf-8")
    marks = (
        "ADR-086",
        "REQ-backtest-01",
        "datasets.manifest",
        "history_gaps",
        "dataset-manifest/1",
        "dataset-rows/1",
        "CHECKSUM_ALGORITHM",
        "CHECKSUM_CANONICAL_FORM",
        "MIN_UNIFORM_GRID_ROWS",
        "LEGAL_STEP_INTERVALS",
        "DATASET_REFERENCE_AMBIGUOUS",
        "DATASET_REFERENCE_UNDECLARED",
        "NO_DECLARED_CHECKSUM",
        "packages/backtest/datasets.py",
        "tests/unit/test_backtest_dataset_manifest.py",
        "test_dataset_manifest_reproducible",
        "row_geometry",
        "ADR-080",
        "ADR-062",
        "ADR-057",
        "ADR-051",
        "ADR-077",
        "T-206",
        "T-205",
        "0009",
        "0008",
    )
    missing = [mark for mark in marks if mark not in text]
    assert not missing, f"ADR-086 не называет: {missing}"

    # Ядро оформления обязано называться **не реже двух раз**: одиночное упоминание стирается
    # вместе с абзацем, и оформление перестаёт отвечать за прочтение, оставаясь «зелёным».
    double_mentions = (
        "packages/backtest/datasets.py",
        "tests/unit/test_backtest_dataset_manifest.py",
        "test_dataset_manifest_reproducible",
        "NO_DECLARED_CHECKSUM",
        "row_geometry",
        "CHECKSUM_ALGORITHM",
        "datasets.manifest",
        "history_gaps",
        "REQ-backtest-01",
        "T-205",
        "T-206",
        "ADR-080",
        "ADR-062",
        "ADR-086",
    )
    thin = [mark for mark in double_mentions if text.count(mark) < ADR_086_MARKER_MENTIONS]
    assert not thin, (
        f"ADR-086 называет ядро реже, чем {ADR_086_MARKER_MENTIONS} раза: {thin} — "
        "прочтение или граница среза держатся одним абзацем, который можно снять без отказа"
    )


def test_коды_предупреждений_из_ТЗ_живут_в_одном_слое_пакета() -> None:
    """Коды `§11.4` заведены оффлайн-половиной `T-506` и стоят ровно в `warnings.py`.

    Первая версия этого контракта требовала обратного: написаний кодов в пакете быть не могло,
    потому что предупреждения целиком относились к половине UI. Срез `T-506 R1` заводит вычисление
    кодов оффлайн (`ADR-062`), поэтому проверка перевёрнута, но не ослаблена: написания обязаны
    встречаться **только** в слое предупреждений, порядок обязан следовать за текстом `§11.4`,
    а чужого кода `§11.5` слой принять не вправе — сравнение эталонного прогона с обычным (`T-507`)
    оффлайн-половина не касается.
    """
    codes = tz_warning_code_order()
    assert {"FRAGILE", "GAPS_IN_DATA", "FORCED_EXITS", "LOOKAHEAD_DISABLED"} <= set(
        codes
    ), "не удалось прочитать перечень предупреждений `§11.4`"
    assert (
        tuple(WARNING_CODES) == WARNING_TZ_ORDER_EXPECTED
    ), f"написания или порядок кодов разошлись с `§11.4`: {WARNING_CODES}"
    assert tuple(code for code in codes if code in set(WARNING_CODES)) == tuple(
        WARNING_CODES
    ), "порядок кодов в слое больше не следует за текстом `§11.4`"
    assert "SUSPECT_MISMATCH" in tz_paper_section(), "`§11.5` больше не называет свой код"
    assert "SUSPECT_MISMATCH" not in WARNING_CODES, "слой принял чужой код сравнения прогонов"
    assert not set(WARNING_CODES) & set(WARNING_VERDICTS), "код предупреждения назван исходом"
    assert not set(WARNING_CODES) & set(
        PRODUCTION_USE_VERDICTS
    ), "код предупреждения назван вердиктом допуска"
    assert set(WARNING_TZ_BASES) == set(WARNING_CODES), "основание кода `§11.4` пропало"
    for code, basis in WARNING_TZ_BASES.items():
        assert basis.strip(), f"{code}: основание не названо"
        assert "§11.4" in basis, f"{code}: основание не ссылается на `§11.4`"
    assert WARNING_DISCLAIMER == WARNING_DISCLAIMER_TZ, "плашка `§11.4` пересказана своими словами"

    warnings_path = BACKTEST_PACKAGE / "warnings.py"
    body = warnings_path.read_text(encoding="utf-8")
    absent = [code for code in WARNING_CODES if code not in body]
    assert not absent, f"кода нет в слое предупреждений: {absent}"
    offenders = [
        f"{path.relative_to(ROOT)}: {code}"
        for path in slice_sources()
        if path != warnings_path
        for code in WARNING_CODES
        if code in path.read_text(encoding="utf-8")
    ]
    assert not offenders, "код предупреждения уехал в чужой файл пакета: " + ", ".join(offenders)


def test_половины_страницы_носителя_и_подтверждения_оператора_не_изображены() -> None:
    """Оффлайн-половина `T-506` не заводит страницу, носитель, журнал и состояние «закрыто».

    Строка `§11.4` требует сразу трёх вещей: показать предупреждения в карточке, записать
    подтверждение оператора в `audit_log` и блокировать запуск при незакрытых предупреждениях
    (`REQ-backtest-03`). Срез взял то, что исполняется оффлайн, — коды, исходы и гейт, — и назвал
    границу словами. Проверка разделяет «граница названа» и «половина сделана»: подстрки ищутся вне
    документаций и комментариев, иначе честный текст о незакрытой половине читался бы как нарушение,
    а настоящая половина — как позиция `docs/HANDOFF.md §4`.
    """
    section = tz_section("## 11.4 Прозрачность результата", "## 11.5")
    assert "REQ-backtest-03" in section, "`§11.4` больше не требует блокировки запуска"
    assert "audit_log" in section, "`§11.4` больше не требует записи подтверждения оператора"
    assert (
        "Карточка прогона обязана показывать" in section
    ), "`§11.4` больше не называет карточку прогона"

    needles = (
        "audit_log",
        "web_audit_outbox",
        "backtest_runs",
        "backtest_metrics",
        "INSERT",
        "alembic",
        "op.create_table",
        "packages.storage",
        "packages.identity",
        "apps/web",
        "jinja2",
    )
    offenders: list[str] = []
    for path in slice_sources():
        offenders.extend(
            f"{path.relative_to(ROOT)}: {needle}"
            for needle in hits_outside_docstrings(path, needles)
        )
    assert not offenders, (
        "половина хранения, страницы или журнала заведена без основания: "
        + ", ".join(sorted(set(offenders)))
    )

    assert not (ROOT / "apps" / "web" / "routes" / "backtests.py").exists(), (
        "страница карточки прогона появилась, а позиция `docs/HANDOFF.md §4` о носителе значения "
        "не снята — обновляйте их вместе"
    )
    ghost = "test_start_blocked_on_warnings"
    defined = [
        path
        for path in (ROOT / "tests").rglob("test_*.py")
        if re.search(rf"^def {ghost}\(", path.read_text(encoding="utf-8"), re.MULTILINE)
    ]
    assert not defined, (
        f"{ghost} заведена, а страница и носитель подтверждения ждёт решения заказчика — "
        "проверка и позиция §4 обязаны меняться в одном срезе"
    )

    audit_source = (ROOT / "packages" / "identity" / "audit.py").read_text(encoding="utf-8")
    actions = set(re.findall(r'"([a-z][a-z_]*\.[a-z_]+)"', audit_source))
    assert actions, "реестр событий `§8.7` не прочитан"
    invented = sorted(name for name in actions if name in body_of(BACKTEST_PACKAGE / "warnings.py"))
    assert not invented, f"слой сослался на имя журнала `§8.7` ({invented})"
    assert "журнал" in PRODUCTION_USE_BOUNDARY
    assert "§8.7" in PRODUCTION_USE_BOUNDARY, "граница подтверждения оператора не названа"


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


def test_словари_слоя_предупреждений_замкнуты_и_без_второго_правила() -> None:
    """Исходы, единицы, причины и вердикты гейта — закрытые словари; вывод допуска — один.

    Открытый словарь превращает предупреждение в строку на глаз: `warning`, `warn`, `low`, `none`
    выглядят правдоподобно и не обязывают назвать число, причину или единицу. Поэтому перечень
    сверяется в обе стороны, реестры неизменяемы, а вывод допуска не имеет права разезжаться по
    второй функции или считать что-то сам (`ADR-062` п. 3, п. 5).
    """
    assert tuple(WARNING_VERDICTS) == tuple(
        WARNING_VERDICTS_EXPECTED
    ), f"исходы предупреждения разошлись: {WARNING_VERDICTS}"
    assert set(WARNING_VERDICTS) == {
        WARNING_RAISED,
        WARNING_CLEAR,
        WARNING_UNMEASURED,
    }, "исход предупреждения появился без основания"
    assert dict(WARNING_MEASURED_UNITS) == dict(
        WARNING_UNITS_EXPECTED
    ), f"единицы измеренных чисел разошлись: {dict(WARNING_MEASURED_UNITS)}"
    assert (
        WARNING_MEASURED_UNITS[WARNING_LOOKAHEAD_DISABLED] is None
    ), "у кода о неприменимом режиме появилось число — второго смысла не у кого спрашивать"
    assert set(WARNING_MEASURED_UNITS) == set(WARNING_CODES), "код остался без описания единицы"
    own_reasons = {
        WARNING_REASON_NO_TRACES,
        WARNING_REASON_MODE_NOT_REPORTED,
        WARNING_REASON_POINT_NOT_REPORTED,
        WARNING_REASON_SESSION_CARRIER_ABSENT,
    }
    assert own_reasons == set(WARNING_REASONS_EXPECTED), "причина переименована в слое"
    assert set(WARNING_UNMEASURED_REASONS) == own_reasons | set(
        STABILITY_UNMEASURED_REASONS
    ), "перечень причин уехал от оснований: часть причин принадлежит оптимизатору (`ADR-061` п. 8)"
    vague = set(WARNING_UNMEASURED_REASONS) & {"NOT_MEASURED", "NONE", "UNKNOWN", ""}
    assert not vague, f"причина неизмеренного исхода размыта: {sorted(vague)}"
    assert tuple(PRODUCTION_USE_VERDICTS) == tuple(
        PRODUCTION_USE_EXPECTED
    ), f"вердикты гейта разошлись: {PRODUCTION_USE_VERDICTS}"
    for registry in (WARNING_TZ_BASES, WARNING_MEASURED_UNITS):
        assert isinstance(registry, MappingProxyType), "реестр слоя больше не `MappingProxyType`"
        dynamic: Any = registry
        with pytest.raises(TypeError):
            operator.setitem(dynamic, "новое_значение", "X")

    module = tree(BACKTEST_PACKAGE / "warnings.py")
    gate_functions = [
        node.name
        for node in module.body
        if isinstance(node, ast.FunctionDef) and "production_use" in node.name
    ]
    assert gate_functions == [
        "production_use_verdict"
    ], f"вывод допуска разъехался по функциям: {gate_functions}"
    calls = {
        node.func.attr
        for node in ast.walk(module)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    names = {
        node.func.id
        for node in ast.walk(module)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    self_made = calls & {"run_bars", "run_metrics", "sma", "ema", "rsi_value", "atr"} | names & {
        "run_bars",
        "run_metrics",
    }
    assert not self_made, f"слой предупреждений считает сам: {sorted(self_made)}"
    assert not any(
        isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow) for node in ast.walk(module)
    ), "в слое предупреждений появилось возведение в степень — это формула, а не подсчёт следа"


def test_FRAGILE_переводит_вердикт_оптимизатора_без_второго_порига() -> None:
    """`FRAGILE` — следствие вердикта `§11.3`, а не второе правило устойчивости.

    Порог 30 % и отклонение считает оптимизатор (`ADR-061` п. 8). Если слой назовёт порог числом
    или импортирует константу, в репозитории появятся два правила устойчивости: правка одного
    оставит второе живым, а карточка прогона и вердикт сетки начнут расходиться.
    """
    path = BACKTEST_PACKAGE / "warnings.py"
    body = body_of(path)
    module = tree(path)
    assert (
        "MAX_NEIGHBOUR_DIFFERENCE_PERCENT" in body
    ), "ссылка на единственный порог устойчивости из слоя исчезла"
    imported_symbols = {
        alias.name
        for node in ast.walk(module)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert (
        "MAX_NEIGHBOUR_DIFFERENCE_PERCENT" not in imported_symbols
    ), "порог оптимизатора импортируется в слой предупреждений"
    ints = {
        node.value
        for node in ast.walk(module)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    }
    assert (
        MAX_NEIGHBOUR_DIFFERENCE_PERCENT not in ints
    ), f"порог {MAX_NEIGHBOUR_DIFFERENCE_PERCENT} продублирован в слое числом"
    optimizer_symbols = {
        alias.name
        for node in ast.walk(module)
        if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("backtest.optimizer")
        for alias in node.names
    }
    assert {
        "StabilityOutcome",
        "STABILITY_OVERFIT",
        "STABILITY_STABLE",
        "STABILITY_UNMEASURED",
        "STABILITY_UNMEASURED_REASONS",
    } <= optimizer_symbols, (
        "слой предупреждений потерял импорт вердикта устойчивости: без него `FRAGILE` не может "
        "быть переводом и вынужден считать своё правило"
    )
    printed_numbers = [
        inner.value
        for node in ast.walk(module)
        if isinstance(node, ast.FunctionDef)
        for inner in ast.walk(node)
        if isinstance(inner, ast.Constant)
        and isinstance(inner.value, str)
        and re.search(r"\d+\s?%", inner.value)
    ]
    assert not printed_numbers, (
        f"в строку слоя вписано число правила: {printed_numbers} — карточка напечатала бы порог,"
        " которого слой не знает"
    )
    assert "limit_percent" in body
    assert (
        "max_difference_percent" in body
    ), "числа вердикта оптимизатора в слой не переносятся — карточка не знает порога"
    for state in (STABILITY_OVERFIT, STABILITY_STABLE, STABILITY_UNMEASURED):
        assert state in body, f"вердикт оптимизатора `{state}` слой не переводит в исход кода"
    assert set(STABILITY_UNMEASURED_REASONS) <= set(
        WARNING_UNMEASURED_REASONS
    ), "причина неизмеренного вердикта не переносится перечнем оптимизатора"


def test_GAPS_IN_DATA_в_этом_срезе_не_измерим_и_не_может_быть_снят() -> None:
    """Ряд без дыр — это не «разрывов нет»: носителя торгов сессий (`T-205`) в проекте нет.

    `REQ-backtest-01` относит контроль полноты к манифесту датасета, а `T-206` ещё не закрыт, поэтому
    код о разрывах обязан оставаться `unmeasured` с причиной: снять его — значит утверждать, что все
    дыры ряда объяснены календарём биржи. Проверка читает и словарь слоя (`WARNING_UNMEASURABLE_CODES`),
    и тело `gaps_warning`, и поведение `WarningReport`: «clear» по неизмеримому коду нельзя ни
    посчитать, ни собрать руками.
    """
    section = tz_section("## 11.4 Прозрачность результата", "## 11.5")
    assert WARNING_GAPS_IN_DATA in section, "`§11.4` больше не называет код о разрывах"
    path = BACKTEST_PACKAGE / "warnings.py"
    text = body_of(path)
    module = tree(path)
    gaps = next(
        (
            node
            for node in module.body
            if isinstance(node, ast.FunctionDef) and node.name == "gaps_warning"
        ),
        None,
    )
    assert gaps is not None, "слоя геометрии ряда нет"
    source = ast.get_source_segment(text, gaps) or ""
    assert "WARNING_UNMEASURED" in source, "разрывы ряда снимаются вместо честного «не измерено»"
    assert (
        "WARNING_REASON_SESSION_CARRIER_ABSENT" in source
    ), "причина неизмеримости кода о разрывах не названа"
    assert WARNING_CLEAR not in source, "слой снял код без носителя торговых сессий"
    assert "T-205" in source, "граница (носитель торгов сессий) в слое не названа"
    assert (
        tuple(WARNING_UNMEASURABLE_CODES) == WARNING_UNMEASURABLE_EXPECTED
    ), "перечень неизмеримых кодов разошёлся между слоем и контрактом"
    assert set(WARNING_UNMEASURABLE_CODES) <= set(
        WARNING_CODES
    ), "неизмеримым назван код, которого в перечне `§11.4` нет"

    geometry = RowGeometry(
        bars=3,
        first_bar_ts=datetime(2026, 1, 5, 10, 0, tzinfo=UTC),
        last_bar_ts=datetime(2026, 1, 5, 10, 2, tzinfo=UTC),
        interval_length=timedelta(minutes=1),
        holes=0,
        missing_bars=0,
        largest_step_multiple=1,
    )
    items = (
        WarningItem(
            code=WARNING_FRAGILE,
            verdict=WARNING_CLEAR,
            measured=Decimal(0),
            unit="percent",
            reasons=(),
            detail="FRAGILE: 0 percent",
        ),
        WarningItem(
            code=WARNING_GAPS_IN_DATA,
            verdict=WARNING_CLEAR,
            measured=Decimal(0),
            unit="missing_bars",
            reasons=(),
            detail="GAPS_IN_DATA: 0 missing_bars",
        ),
        WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_CLEAR,
            measured=Decimal(0),
            unit="count",
            reasons=(),
            detail="FORCED_EXITS: 0 count",
        ),
        WarningItem(
            code=WARNING_LOOKAHEAD_DISABLED,
            verdict=WARNING_CLEAR,
            measured=None,
            unit=None,
            reasons=(),
            detail="LOOKAHEAD_DISABLED: режим закрытых свечей применён",
        ),
    )
    assert (
        production_use_verdict(items) == PRODUCTION_USE_CLEAN
    ), "правило вывода допуска рассинхронизировано с перечнем вердиктов"
    with pytest.raises(WarningSetupError, match="не измеримы и не могут быть сняты"):
        WarningReport(
            items=items,
            production_use=PRODUCTION_USE_CLEAN,
            row_geometry=geometry,
            boundary=PRODUCTION_USE_BOUNDARY,
        )


def test_гейт_допуска_три_ishoda_и_одна_граница() -> None:
    """`REQ-backtest-03`: «поднятых нет» не равно «можно в бой», а граница не переписывается.

    Третье состояние нужно, потому что в этом срезе часть условий не измерима: без неё прогон с
    неизмеренным кодом выглядел бы «без предупреждений» и ушёл бы в реальную торговлю (`ADR-062` п. 5).
    """
    assert PRODUCTION_USE_BLOCKED in body_of(BACKTEST_PACKAGE / "warnings.py")
    assert PRODUCTION_USE_UNMEASURED in body_of(BACKTEST_PACKAGE / "warnings.py")
    assert PRODUCTION_USE_CLEAN in body_of(BACKTEST_PACKAGE / "warnings.py")
    assert len(set(PRODUCTION_USE_VERDICTS)) == 3, "вердиктов допуска не три"
    for verdict, basis in PRODUCTION_USE_EXPECTED.items():
        assert verdict in set(PRODUCTION_USE_VERDICTS), f"вердикт {verdict} вне перечня слоя"
        assert basis, f"вердикт {verdict} без основания"
    for part in ("журнал", "§8.7", "T-506"):
        assert part in PRODUCTION_USE_BOUNDARY, f"граница допуска не называет {part!r}"
    report_fields = {field.name for field in fields(WarningReport)}
    assert report_fields == {
        "items",
        "production_use",
        "row_geometry",
        "boundary",
    }, "у отчёта появилось поле состояния «предупреждение закрыто» — это половина подтверждения"
    assert not hasattr(WarningReport, "dismissed")
    assert not hasattr(WarningItem, "acknowledged"), "слой изобразил подтверждение оператора"
    for name in ("dismiss", "acknowledge", "confirm"):
        assert not any(
            isinstance(node, ast.FunctionDef) and name in node.name.lower()
            for node in ast.walk(tree(BACKTEST_PACKAGE / "warnings.py"))
        ), f"слой предлагает закрытие предупреждения ({name}) без носителя и журнала"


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
    for number in ("T-501", "T-503", "T-504", "T-505"):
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
        and name not in WARNING_CODE_NAME_BASIS
        and name not in DATASET_REGISTRY_NAME_BASIS
    ]
    assert not offenders, f"имя константы отсылает к чужой половине: {offenders}"
    own_bases = {
        **SEARCH_OWN_NUMBER_NAMES,
        **WARNING_CODE_NAME_BASIS,
        **DATASET_REGISTRY_NAME_BASIS,
    }
    stale = sorted(name for name in own_bases if name not in set(rule_free_constants))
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


def test_сторона_выхода_читает_оба_слагаемых_и_итог_того_же_бара() -> None:
    """Починка `ADR-063`: позиция на момент закрытия — «внесённая в бар» + «дельта этого бара».

    Одна строка фазы `ORDER_EXECUTION` показывает состояние **до** баровых исполнений (`ADR-057`
    п. 2), поэтому вывод стороны только по ней отвергал легальный прогон, где граница прекращения
    торгов открывает позицию и тут же закрывает её пометкой `forced_exit` (`ADR-059` п. 6).
    Поведенческие пробы (`test_metrics_degenerate_*`, `test_metrics_reference_*`) ловят это числом;
    эта проба — структурная: она не даёт переложить вывод стороны на одно слагаемое, на жёстко
    заданное значение или на строку последней свечи.
    """
    source = BACKTEST_PACKAGE / "metrics.py"
    module = tree(source)
    functions = {node.name: node for node in module.body if isinstance(node, ast.FunctionDef)}
    for name in FORCED_EXIT_READERS:
        assert name in functions, f"слой потерял точку чтения следа {name!r} (`ADR-063` п. 2)"
    side = functions.get("_forced_exit_side")
    assert side is not None, "слой потерял точку вывода стороны принудительного закрытия"

    called = {call.func.id for call in direct_calls(side) if isinstance(call.func, ast.Name)}
    missing = [name for name in FORCED_EXIT_READERS if name not in called]
    assert not missing, (
        "`_forced_exit_side` больше не читает оба слагаемых позиции на момент закрытия"
        f" (`ADR-063` п. 2): не вызвано {missing} — одно слагаемое значит чтение позиции «до» бара"
    )

    # сторона обязана оставаться следствием знака позиции, а не словом: возврат без условия по
    # знаку — это жёстко заданная сторона, и денежный поток исполнений разойдётся с кэшем следа.
    returns = [node for node in ast.walk(side) if isinstance(node, ast.Return)]
    assert any(
        isinstance(node.value, ast.IfExp) for node in returns
    ), "сторона закрытия перестала быть следствием знака позиции (`ADR-063` п. 2 п. 7)"

    # дельта обязана оставаться дельтой одного бара: фильтр по бару в теле `_bar_fill_delta`
    delta = functions["_bar_fill_delta"]
    bar_filters = [
        node
        for node in ast.walk(delta)
        if isinstance(node, ast.Compare)
        and any(
            isinstance(item, ast.Attribute) and item.attr == "bar_index"
            for item in (node.left, *node.comparators)
        )
    ]
    assert bar_filters, "`_bar_fill_delta` перестал фильтровать исполнения по бару (`ADR-063` п. 2)"
    read_attrs = {node.attr for node in ast.walk(delta) if isinstance(node, ast.Attribute)}
    assert "fills" in read_attrs, (
        "`_bar_fill_delta` перестал читать строки исполнений (`ADR-063` п. 2): дельта бара"
        " собирается по `fills`, тем же чтением, каким сделочные метрики берут исполнения"
    )
    assert "forced_exits" not in read_attrs, (
        "принудительное закрытие попало в собственную дельту (`ADR-063` п. 2 п. 2): объём выхода"
        " сверялся бы с числом, которое он же и породил"
    )

    # сверка итога читает строку состояния **того же** бара, а не последний ряд: иначе выход,
    # приписанный середине ряда, прятался бы за нулём последней свечи.
    states_reads = [
        node
        for node in ast.walk(side)
        if isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name)
        and node.value.id == "states"
    ]
    assert states_reads, "сверка итога бара пропала из `_forced_exit_side` (`ADR-063` п. 2 п. 4)"

    def reads_last_bar(node: ast.Subscript) -> bool:
        """Срез `[-1]`: отрицательное число пишется как `UnaryOp`, а не как `Constant`."""
        window = node.slice
        if isinstance(window, ast.Constant):
            return isinstance(window.value, int) and window.value < 0
        if isinstance(window, ast.UnaryOp) and isinstance(window.op, ast.USub):
            return isinstance(window.operand, ast.Constant) and isinstance(
                window.operand.value, int
            )
        return False

    last_bar = [node for node in states_reads if reads_last_bar(node)]
    assert not last_bar, (
        "`_forced_exit_side` читает итог не своего бара (`ADR-063` п. 2 п. 4): строка последней"
        " свечи прячет выход, приписанный середине ряда"
    )

    # фазы читаются именами из `phases.py`, а не написаниями-литералами: литерал разъезжается с
    # написаниями `§11.2`, которые сверяет с текстом ТЗ другой контроль этого контракта
    phase_imports = [
        node
        for node in ast.walk(module)
        if isinstance(node, ast.ImportFrom) and node.module == "packages.backtest.phases"
    ]
    imported = {alias.name for node in phase_imports for alias in node.names}
    lost = [name for name in PHASE_NAMES_USED if name not in imported]
    assert not lost, f"`metrics.py` больше не читает имена фаз из `phases.py`: {lost}"
    literals = [
        node.value
        for node in ast.walk(module)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value in {ORDER_EXECUTION, POSITION_AND_CASH_UPDATE}
    ]
    assert (
        not literals
    ), f"написание фазы записано литералом ({sorted(set(literals))}), а не именем из `phases.py`"


def test_отказ_про_нулевую_позицию_и_сверка_итога_бара_не_сняты() -> None:
    """`ADR-059` п. 6 не ослаблен: выход без позиции остаётся отказом, и он назван текстом.

    Правка меняет способ **вычислить** позицию на момент закрытия, а не правило: прогон, которому
    нечем закрывать (ни позицией, внесённой в бар, ни исполнением этого же бара), обязан отказывать.
    Без текста основания в коде снятие проверки выглядело бы зелёным, а «дефект следа» — нормой.
    """
    present = hits_outside_docstrings(BACKTEST_PACKAGE / "metrics.py", FORCED_EXIT_REFUSALS)
    missing = [needle for needle in FORCED_EXIT_REFUSALS if needle not in present]
    assert not missing, (
        "слой метрик перестал отказывать на словах "
        f"{missing}: правило `ADR-059` п. 6 и сверка `ADR-063` п. 3 п. 4 сняты с места"
    )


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


def test_ADR_062_называет_прочтения_и_границы_этого_среЗА() -> None:
    """Оформление оффлайн-половины `T-506`: прочтения `§11.4` и названные отказы среза.

    ADR обязан называть и то, что срез сделал, и то, чего он не делал: иначе «срез предупреждений»
    читается как «предупреждения закрыты», а половинка страницы остаётся незамеченной.
    """
    assert ADR_062.exists(), "оформление оффлайн-половины `T-506` не найдено"
    text = body_of(ADR_062)
    marks = (
        "ADR-062",
        "§11.4",
        "REQ-backtest-03",
        "packages/backtest/warnings.py",
        "FRAGILE",
        "GAPS_IN_DATA",
        "FORCED_EXITS",
        "LOOKAHEAD_DISABLED",
        "unmeasured",
        "TRADING_SESSION_CARRIER_ABSENT",
        "MAX_NEIGHBOUR_DIFFERENCE_PERCENT",
        "audit_log",
        "§8.7",
        "0009",
        "0010",
        "ADR-061",
        "ADR-060",
        "ADR-059",
        "ADR-057",
        "ADR-025",
        "ADR-051",
        "T-506",
        "T-507",
        "T-205",
        "T-402",
    )
    missing = [mark for mark in marks if mark not in text]
    assert not missing, f"ADR-062 не называет: {missing}"
    assert (
        warnings_layer.WARNING_DISCLAIMER in text
    ), "ADR-062 не называет плашку `§11.4`, которую карточка обязана показывать постоянно"
    for refusal in ("носителя прогонов нет", "страниц", "Alembic", "hypothesis", "optuna"):
        assert refusal in text, f"ADR-062 не называет отказ среза: {refusal!r}"


def test_ADR_063_называет_прочтения_и_границы_этого_среЗА() -> None:
    """Оформление починки слоя метрик: прочтения следа, сохранённое правило и названные отказы.

    Срез чинит отказ, который мешал легальному прогону; без оформления «починено» читалось бы как
    «правило нулевой позиции снято». Оформление обязано называть и то, чего срез не делал: носителя
    значений, страниц, ревизий Alembic и новых зависимостей.
    """
    assert ADR_063.exists(), "оформление починки слоя метрик не найдено"
    text = body_of(ADR_063)
    marks = (
        "ADR-063",
        "packages/backtest/metrics.py",
        "_forced_exit_side",
        "_carried_position",
        "_bar_fill_delta",
        "ORDER_EXECUTION",
        "POSITION_AND_CASH_UPDATE",
        "forced_exit",
        "FORMULA_VERSION",
        "backtest.metrics/1",
        "RULE_FREE_SOURCES",
        "при нулевой позиции",
        "не обнулило позицию следа",
        "ADR-061",
        "ADR-060",
        "ADR-059",
        "ADR-057",
        "ADR-058",
        "ADR-051",
        "0009",
        "0010",
        "T-504",
        "T-505",
        "T-506",
    )
    missing = [mark for mark in marks if mark not in text]
    assert not missing, f"ADR-063 не называет: {missing}"
    for refusal in ("носителя", "страниц", "Alembic", "hypothesis", "optuna", "подавлений"):
        assert refusal in text, f"ADR-063 не называет отказ среза: {refusal!r}"
    for probe in (
        "test_metrics_degenerate_сторона_принудительного_выхода_читается_следом",
        "test_metrics_degenerate_короткая_позиция_на_границе_закрывается_покупкой",
        "test_metrics_degenerate_выход_не_обнулил_позицию_бара_отказывается",
        "test_metrics_reference_переворот_на_границе_закрыт_выходом_по_новой_позиции",
        "test_metrics_reference_выход_на_баре_открытия_позиции_считан_руками",
        "test_metrics_reference_построитель_состояний_не_ведёт_вторую_книгу",
    ):
        assert probe in text, f"ADR-063 не называет проверку среза: {probe}"


def test_проверки_названные_оформлениями_бэктест_срезов_лежат_на_диске() -> None:
    """Ссылка оформления на несуществующую проверку неотличима от «проверки нет».

    Срез починки слоя метрик нашёл такую ссылку у собственного оформления: пункт 5 `ADR-063`
    называл файл-носитель отпечатка сетки, которого в репозитории никогда не было, — фактический
    носитель записанных координат выборки по семени лежит в
    `tests/unit/test_backtest_optimizer.py` (проверка
    `test_случайная_выборка_воспроизводима_по_семени_без_повторов_и_иначе_отказывается`).
    При пропаже такой проверки краснеть нечему: тот же класс дефекта, что мёртвый номер задачи
    `T-311` (`docs/HANDOFF.md §1.85`) и призрачные имена проверок из карточек (`ADR-061` §12).
    """
    missing: list[str] = []
    for adr in SLICE_ADR_TEXTS:
        assert adr.exists(), f"оформление бэктест-среза не найдено: {adr.name}"
        for candidate in sorted(set(TEST_PATH_IN_ADR.findall(body_of(adr)))):
            if not (ROOT / candidate).exists():
                missing.append(f"{adr.name} → {candidate}")
    assert not missing, (
        "оформления называют проверки, которых нет на диске (несуществующий файл неотличим от "
        f"снятой проверки): {missing}"
    )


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
