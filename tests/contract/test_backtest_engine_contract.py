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
from collections.abc import Mapping, Sequence
from dataclasses import fields, is_dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, cast

import pytest
import yaml

import packages.backtest as backtest
import packages.backtest.datasets as datasets
import packages.backtest.metrics as metrics
import packages.backtest.run_catalog as run_catalog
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
from packages.backtest.run_planner import (
    GRID_REFUSAL_REASONS,
    LABEL_DELIMITERS,
    PLAN_TIME_NOTE,
    SEGMENT_ROLE_STRESS,
    SEGMENT_ROLES,
    SEGMENT_SUMMARY_KEYS,
    PlanBudgetUse,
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
from packages.common.config import Contour
from packages.credentials.vault import CREDENTIAL_KINDS
from packages.identity.audit import AUDIT_ACTIONS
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
from packages.strategy_engine import lifecycle as lifecycle_layer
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
ADR_088: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-088-backtest-run-planner-row-reversal-boundary-gaps-and-budget-gate.md")
)
ADR_089: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-089-backtest-dataset-rows-archive-name-sum-atomic-publication-and-three-count-gate.md")
)
#: Оформление страницы раздела `§9.3` п. 19 (срез `R2` задачи `T-506`, `ADR-097`): раздел
#: консоли печатает окно последних записей и карточку прогона кодами `§11.4`, читая **тот же**
#: файловый носитель; второго носителя и состояния «предупреждение закрыто» у раздела нет.
ADR_097: Final = (
    ROOT / "docs" / "adr" / ("ADR-097-backtest-run-pages-list-and-card-warning-codes-gate.md")
)
#: Форма файлов раздела — закрытый шаблон имени: страница молча не заведёт себе второй модуль с
#: другим именем, и проба pairing находит раздел целиком.
WEB_PAGES_GLOB: Final = "backtests*.py"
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
    ADR_088,
    ADR_089,
    ADR_097,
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
#: `run_planner.py` заведён срезом `R3` задачи `T-505` (`ADR-088`) и держит план прогонов:
#: развёрнутый ряд покрытия, окна «обучение → проверка» и отрезки стресс-периодов с разрывами
#: внутри и **на границе**, сводку покрытия по ролям и предпосылки бюджетов `§11.3`. Он не
#: исполняет прогонов (порта стратегии и порта модели здесь нет), не пишет значение прогона
#: (`ADR-080`), не показывает страницу (`T-506`) и не измеряет время — часов у слоя нет.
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
        "run_planner.py",
        "warnings.py",
    },
    #: `params.py` заведён срезом `R1` задачи `T-402` (`ADR-087`) и держит закрытый реестр
    #: параметров `§5.2`, разбор конфигурации с отказом на неизвестное имя и отпечаток версии
    #: `params`, а также файловый носитель этой версии. У него нет словаря правил входа `§5.2`
    #: (это `T-405` и новая версия схемы), таблиц `strategy_instances`/`strategy_events` (слоты
    #: Alembic `0009`/`0010` забронированы `ADR-051`), контуров `sandbox`/`paper`/`production`
    #: и жизненного цикла экземпляра с отказом `409` на правку в `running`.
    #: `lifecycle.py` заведён срезом `R2` задачи `T-402` (`ADR-091`): закрытая таблица переходов,
    #: лента событий как второй носитель значения (запись публикуется атомарно и читается полным
    #: перечнем), смена версии параметров и смена контура с гейтом `paper → production`. У него нет
    #: маршрута консоли `PUT` с `409`, нет строк `audit_log` (имена журнала только заперты реестром),
    #: нет таблиц `strategy_instances`/`strategy_events` и нет реестра плагинов (`REQ-strategy-engine-02`).
    #: `plugins.py` заведён срезом `R3` задачи `T-402` (`ADR-140`): закрытый реестр плагинов
    #: (`plugin:<хвост>`, `TZ` §4.7), загрузчик исходника кандидата по грамматике `TZ` §5.4 и
    #: охрана импорта. У него нет каталога исходников внутри пакета — граница обязана быть вне
    #: `packages/`, иначе каталог кандидатов стал бы частью поставки; нет словаря правил входа
    #: `§5.2` (`T-405`), нет отношения `plugins` и ревизии `0019` (голова `0018`), нет страницы
    #: `§9.3`, нет нового имени `§8.7` (`AUDIT_ACTIONS` остаётся 43) и нет живой половины — она
    #: названа остатком оформления.
    STRATEGY_PACKAGE: {
        "__init__.py",
        "contract.py",
        "lifecycle.py",
        "params.py",
        "plugins.py",
    },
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
#: `lifecycle.py` входит в `RULE_FREE_SOURCES`: он описывает переходы, контуры и версии, а правил
#: модели исполнения не называет — таблицы `§11.2` в этом слое нет физически, и числа гейта `§11.3`
#: (`MIN_BACKTEST_RUNS_DEFAULT`, `MIN_PAPER_DAYS_DEFAULT`) читаются аргументами, а не выводятся из
#: модели исполнения (`ADR-091` п. 8).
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
    BACKTEST_PACKAGE / "run_planner.py",
    BACKTEST_PACKAGE / "warnings.py",
    STRATEGY_PACKAGE / "__init__.py",
    STRATEGY_PACKAGE / "contract.py",
    STRATEGY_PACKAGE / "lifecycle.py",
    STRATEGY_PACKAGE / "params.py",
    #: `plugins.py` входит (`ADR-140`): он поднимает код кандидата и сверяет его протокол, а правил
    #: модели исполнения `§11.2` не называет ни в каком виде — числа стратегии ему передаёт
    #: вызывающий слой через `StrategyParams`. В `MODEL_RULE_FREE_SOURCES` он **не** входит
    #: намеренно: у загрузчика есть законные числа своей строки ТЗ (длины идентификатора, глубина
    #: модуля, размер исходника) — тот же приём, что у `params.py` с числами `§5.2`.
    STRATEGY_PACKAGE / "plugins.py",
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
#: а не правила её получения (`ADR-086` п. 6). `run_planner.py` входит: он описывает **геометрию**
#: ряда и окна под прогоны, а правил модели не называет; числа `§11.3` он держит именами из
#: `optimizer.py` и значениями `SearchBudget` вызывающего слоя, а не своими литералами
#: (`ADR-088` п. 6).
MODEL_RULE_FREE_SOURCES: Final[tuple[Path, ...]] = (
    BACKTEST_PACKAGE / "datasets.py",
    BACKTEST_PACKAGE / "engine.py",
    BACKTEST_PACKAGE / "phases.py",
    BACKTEST_PACKAGE / "optimizer.py",
    BACKTEST_PACKAGE / "run_planner.py",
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
#: Корни `hashlib`, `json`, `pathlib` и `re` **не** добавлены в `ALLOWED_IMPORT_ROOTS`: остальным
#: файлам среза файловая система, хэширование и разбор имён файлов по-прежнему запрещены, а границы
#: поблажки держит проба `test_файловой_половиной_пакета_остаются_два_носителя` (прежняя проба
#: называла один файл — поправка 1 к `ADR-080`).
#: `re` добавлен в перечень срезом `R2` задачи `T-402` (`ADR-091` п. 4): закрытая грамматика имени
#: записи ленты (`event-<номер>-<отпечаток>.json`) живёт у носителя и обязана разбираться
#: тем же шаблоном, которым имя собирается; без этого имени на диске слой имел бы вторую,
#: не сверяемую грамматика разбора — ровно тот класс расхождения, который закрывают
#: `EVENT_SEQ_WIDTH`, `EVENT_PART_SUFFIX` и `MAX_EVENT_NAME_CHARS`. Ни один другой файл среза
#: `re` не импортирует, и снятие корня из перечня красит чужой файл.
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
#: Второй файловый носитель `strategy_engine` — лента событий экземпляра стратегии (срез `R2`
#: задачи `T-402`, `ADR-091`): закрытая форма `strategy-tape/1`, атомарная публикация записи,
#: полный перечень при чтении и отпечаток канонической формы. Поблажка по файловым корням
#: (`hashlib`, `json`, `pathlib`) читается по пакетам и называется обоими файлами: молча «забыть»
#: третий файл так же опасно, как молча завести четвёртый носитель в `backtest`. Таблиц `§4.7`
#: слой не заводит: слоты `0009`/`0010` забронированы `ADR-051`, следующий свободный `0011`.
LIFECYCLE_CARRIER_SOURCE: Final[Path] = STRATEGY_PACKAGE / "lifecycle.py"
#: Третий файловый слой `strategy_engine` — загрузчик плагинов (срез `R3` задачи `T-402`,
#: `ADR-140`). Ему законно читать диск: он поднимает **исходник кандидата** из каталога, который
#: называет оператор (значит нужен `pathlib`), и держит закрытую грамматику имени плагина и
#: относительного пути исходника теми же шаблонами, которыми эти имена разбираются (значит нужен
#: `re`). Поблажка читается по пакетам и называется обоими перечнями: молча «забыть» четвёртый
#: файл так же опасно, как молча завести пятого носителя в `backtest`. Отношения `plugins` у слоя
#: нет: слот `0019` не занимался, голова `0018`, каталог кандидатов вне пакета (`ADR-140` п. 3).
PLUGINS_CARRIER_SOURCE: Final[Path] = STRATEGY_PACKAGE / "plugins.py"
STRATEGY_CARRIER_SOURCES: Final[tuple[Path, ...]] = (
    STRATEGY_CARRIER_SOURCE,
    LIFECYCLE_CARRIER_SOURCE,
    PLUGINS_CARRIER_SOURCE,
)
ALL_CARRIER_SOURCES: Final[tuple[Path, ...]] = CARRIER_SOURCES + STRATEGY_CARRIER_SOURCES
CARRIER_ONLY_ROOTS: Final[frozenset[str]] = frozenset({"hashlib", "json", "pathlib", "re"})
#: Корни, разрешённые **одному** файлу пакета — загрузчику плагинов (срез `R3` задачи `T-402`,
#: `ADR-140`): `importlib` поднимает исходник кандидата, `sys` держит границу охранного окна,
#: `inspect` читает объявления протокола, `ast` разбирает дерево запретов, `contextlib` держит
#: саму охрану. Это **не** поблажка пакету: файл с любым из этих корней, кроме названного,
#: красит проба `test_импортов_пакетов_замкнуты_стандартной_библиотекой_и_своими_пакетами`,
#: а `compile`, `eval`, `exec`, `open` и `__import__` в самом носителе запрещены гейтом `ADR-140`
#: закрытым перечнем динамических вызовов с нулевым потолком.
PLUGIN_LOADER_ONLY_ROOTS: Final[frozenset[str]] = frozenset(
    {"ast", "contextlib", "importlib", "inspect", "sys"}
)
#: Слой плана прогонов (срез `R3` задачи `T-505`, `ADR-088`). Он **не** файловый носитель: права на
#: `hashlib`, `json` и `pathlib` у него нет, и держит это отдельный запрет имён ниже, а не молчание
#: пробы о носителях. Слой не знает и свечей: ряд он читает манифестом (`ADR-086`), поэтому
#: `packages.indicators` ему тоже запрещён — план строится по покрытию, а не по свечам.
PLANNER_SOURCE: Final = BACKTEST_PACKAGE / "run_planner.py"
#: Что планировщик обязан брать у оптимизатора: разделение ряда и точки. Второй грамматики сетки
#: и второго разделения слоя нет (`ADR-061` п. 3, п. 4).
PLANNER_OPTIMIZER_CALLS: Final[tuple[str, ...]] = (
    "walk_forward_split",
    "grid_points",
    "random_points",
)
#: Имена импортов, которые планировщику запрещены: файловая система и хэши (носитель — не он),
#: движок, метрики, модель, предупреждения и носитель записи прогона (план не исполняет и ничего не
#: пишет), база и метрология, индикаторы и веб-слой.
PLANNER_BANNED_IMPORT_ROOTS: Final[tuple[str, ...]] = (
    "hashlib",
    "json",
    "pathlib",
    "os",
    "subprocess",
    "time",
    "packages.backtest.engine",
    "packages.backtest.metrics",
    "packages.backtest.fill_model",
    "packages.backtest.warnings",
    "packages.backtest.run_catalog",
    "packages.indicators",
    "packages.common",
    "packages.storage",
    "apps",
)
#: Что планировщик не вызывает: ни прогона, ни записи, ни замера времени. `require_run_time` в
#: списке стоит потому, что лимит `§11.3` мерит **вызывающий слой**, и план не вправе прикинуться
#: измерившим (`ADR-088` п. 6).
PLANNER_FORBIDDEN_CALLS: Final[frozenset[str]] = frozenset(
    {
        "run_bars",
        "run_metrics",
        "require_run_time",
        "sma",
        "ema",
        "rsi_value",
        "macd",
        "atr",
        "bollinger_bands",
        "read_record",
        "write_record",
        "publish_record",
        "read_manifest",
        "write_manifest",
    }
)
#: Имён `optimizer.py`, чьё число планировщик не имеет права держать сам: потолок сетки, лимит
#: времени и разрешённые воркеры приходят значениями `SearchBudget` вызывающего слоя, а минимум
#: окон держит `walk_forward_split` — единственный владелец числа (`ADR-061` п. 8).
PLANNER_NUMBER_OWNERS: Final[tuple[str, ...]] = (
    "MAX_GRID_POINTS_DEFAULT",
    "RUN_TIME_LIMIT_MINUTES",
    "MAX_WORKERS_BY_CONTOUR",
    "MIN_WALK_FORWARD_WINDOWS",
)
#: Числа-литералы, которые планировщику разрешены: ноль и единица — границы позиций и шагов
#: перебора. Ни одного числа `§11.3` среди них нет (`ADR-088` п. 6).
PLANNER_ALLOWED_INT_LITERALS: Final[frozenset[int]] = frozenset({0, 1})
#: Где планировщику разрешено отказывать `DeclaredGridError`: единственная точка с причиной —
#: `_refuse_grid`, плюс внутренний контроль **вручную** собранного ряда (`DeclaredGrid`
#: сверяет свои позиции с моментами). Граница названа `ADR-088` п. 4: перечень причин держит
#: развёртку манифеста, а не ручную сборку значения, и вторая точка обязана быть названа, а не
#: появляться молча.
PLANNER_GRID_REFUSAL_OWNERS: Final[frozenset[str]] = frozenset(
    {"_refuse_grid", "DeclaredGrid.__post_init__"}
)

#: эталонные составы запретительных перечней гейта. Сами перечни **перечисляют** то, чего в слое
#: быть не может; если перечень усохнет на один элемент, проверка «такого импорта (вызова, имени)
#: в слое нет» становится мягче, а не красной. Поэтому состав сверяется эталоном в обе стороны —
#: тот же приём, что `SEGMENT_SUMMARY_KEYS_EXPECTED`.
PLANNER_BANNED_IMPORT_ROOTS_EXPECTED: Final[tuple[str, ...]] = (
    "hashlib",
    "json",
    "pathlib",
    "os",
    "subprocess",
    "time",
    "packages.backtest.engine",
    "packages.backtest.metrics",
    "packages.backtest.fill_model",
    "packages.backtest.warnings",
    "packages.backtest.run_catalog",
    "packages.indicators",
    "packages.common",
    "packages.storage",
    "apps",
)
PLANNER_FORBIDDEN_CALLS_EXPECTED: Final[tuple[str, ...]] = (
    "run_bars",
    "run_metrics",
    "require_run_time",
    "sma",
    "ema",
    "rsi_value",
    "macd",
    "atr",
    "bollinger_bands",
    "read_record",
    "write_record",
    "publish_record",
    "read_manifest",
    "write_manifest",
)
PLANNER_OPTIMIZER_CALLS_EXPECTED: Final[tuple[str, ...]] = (
    "walk_forward_split",
    "grid_points",
    "random_points",
)
PLANNER_NUMBER_OWNERS_EXPECTED: Final[tuple[str, ...]] = (
    "MAX_GRID_POINTS_DEFAULT",
    "RUN_TIME_LIMIT_MINUTES",
    "MAX_WORKERS_BY_CONTOUR",
    "MIN_WALK_FORWARD_WINDOWS",
)

#: Ветви отказа планировщика: **число** держится полом вниз, а **состав** — закрытым перечнем
#: условий. Пока пробы устроены как «этой ветви в слое нет», снятая ветвь выглядела бы порядком:
#: недостижимую извне ветвь поведением не покраснить (её и держит реестр слов п. 7), но само её
#: существование обязан называть гейт. Условия записаны той же грамматикой, которой их печатает
#: `ast.unparse`, — иначе проба сравнивает текст разбора с текстом исходника.
MIN_PLANNER_RAISES: Final[int] = 83
MIN_PLANNER_GUARD_MARKS: Final[int] = 36
PLANNER_GUARD_MARKS: Final[tuple[str, ...]] = (
    "reason not in GRID_REFUSAL_REASONS",
    "method not in SEARCH_METHODS",
    "method == 'random' and seed is None",
    "method == 'grid' and seed is not None",
    "not axes",
    "whole_total > budget.max_grid_points",
    "len(points) > budget.max_grid_points",
    "len(periods) < MIN_STRESS_PERIODS",
    "len(labels) != len(set(labels))",
    "period.until <= period.since",
    "self.role not in SEGMENT_ROLES",
    "self.rows != self.last_bar_index - self.first_bar_index + 1",
    "span <= timedelta(0)",
    "span_positions - missing != self.rows",
    "self.boundary_gap.before_bar_ts != self.last_bar_ts",
    "self.boundary_gap.after_bar_ts <= self.last_bar_ts",
    "not self.moments",
    "len(self.gaps) != len(self.gap_bars)",
    "start >= stop or stop > len(self.moments)",
    "gap.instrument_uid != self.instrument_uid or gap.interval != self.interval",
    "not self.first_bar_ts <= gap.before_bar_ts < gap.after_bar_ts <= self.last_bar_ts",
    "previous_after is not None and gap.before_bar_ts < previous_after",
    "later <= earlier",
    "self.moments[left] != gap.before_bar_ts or self.moments[right] != gap.after_bar_ts",
    "self.points_planned > self.grid_points_total",
    "self.workers_planned > self.workers_allowed",
    "not self.dataset_rows_sha256",
    "(self.method == 'random') != (self.seed is not None)",
    "not self.points",
    "len(self.stress_segments) != len(self.periods)",
    "self.runs_per_point != expected_runs",
    "self.runs_planned != expected_total",
    "pairs != sorted(pairs)",
    "set(pairs) != expected",
    "any((segment.role != SEGMENT_ROLE_STRESS for segment in self.stress_segments))",
    "(segment.first_bar_index, segment.last_bar_index + 1) != (start, stop)",
    "covered != blocks",
    "self.split.row_count != self.grid.rows",
    "covered + self.uncovered_trailing_bars != self.split.row_count",
    "foreign",
    "key in attributed",
)
PLANNER_GUARD_MARKS_COUNT: Final = len(PLANNER_GUARD_MARKS)

ADR_088_TABLE_EXCLUSIVE_ROWS: Final = (
    "MIN_WALK_FORWARD_WINDOWS",
    "MIN_STRESS_PERIODS",
    "MAX_GRID_POINTS_DEFAULT",
    "RUN_TIME_LIMIT_MINUTES",
    "LAYER_CONCURRENCY",
)

#: Заголовок раздела оформления, который держит таблицу границ. Строки читаются только внутри
#: этого раздела: строка с именем, которого нет ни в коде, ни в закрытом перечне строк
#: оформления, обязана быть названа, а не спрятана грамматикой разбора (тот же приём, что у
#: гейта `ADR-087`).
ADR_088_BOUNDARY_SECTION: Final = "Границы этого среза"
#: Ядро оформления обязано называться не реже этого числа раз (тот же приём, что
#: `ADR_086_MARKER_MENTIONS`).
ADR_088_MARKER_MENTIONS: Final = 2
#: Ключи сводки покрытия по ролям и ключи объяснения разрывов — **две разные меры**: первая считает
#: отрезки, вторая объясняет пробелы ряда. Второй словарь о том же свойстве запрещён, и пересечения
#: ключей у них быть не может (`ADR-062` п. 3 — приём «пустого ответа нет»).
SEGMENT_SUMMARY_KEYS_EXPECTED: Final[tuple[str, ...]] = (
    "segments",
    "bars",
    "holes",
    "missing_bars",
)
HOLE_COUNT_KEYS_EXPECTED: Final[tuple[str, ...]] = (
    "row_holes",
    "inside_segments",
    "on_boundaries",
    "uncovered_tail",
)
#: Слова, которыми говорит **каждая** контролирующая ветвь планировщика (`ADR-088` п. 7). Реестр
#: читается по AST: фраза обязана входить ровно в одно сообщение `raise ...Error(...)` или
#: `_refuse_grid(...)`. Смысл реестра — в защитных ветвях: их значение нельзя собрать поведением
#: (ни `DeclaredGrid`, ни `PlannedSegment` не пропускают такое значение в конструкторе), и без
#: реестра снятие такого контроля было бы зелёным. Фраза обязана быть различимой: ни одна фраза
#: реестра не имеет права быть подстрокой другой, иначе снятый контроль прятался бы за соседним
#: текстом.
PLANNER_CONTROL_WORDS: Final[tuple[str, ...]] = (
    "ряд манифеста пуст",
    "моменты ряда идут не по порядку",
    "а позиций у них",
    "стоит на позициях {left}..{right} вне ряда",
    "стоят другие моменты",
    "не является следующей свечой",
    "свечей {len(self.moments)}",
    "назван моментом, которого нет среди свечей",
    "объявлен шагом",
    "стоит вне сетки интервала",
    "претендуют на одну и ту же свечу",
    "покрытие называет строк",
    "кончается не теми свечами",
    "не совпал с объявленным покрытием по форме свечей",
    "покрытие называет одну свечу",
    "последняя свеча {coverage.last_bar_ts.isoformat()} не позже",
    "содержит записей покрытия",
    "разброс моментов {span} не кратен",
    "разброс моментов покрытия",
    "отрезок {self.label!r} не содержит ни одной свечи",
    "первая позиция {self.first_bar_index} позже последней",
    "счёт по позициям и счёт по числу свечей разошлись",
    "объявленные разрывы не объясняют отрезок",
    "выходит за границы отрезка",
    "перекрываются или идут не по порядку",
    "а отрезок принадлежит",
    "разрыв на границе отрезка {self.label!r} начинается",
    "обязан вести вперёд",
    "роль отрезка {self.role!r} вне закрытого перечня",
    "не построены формой",
    "не называет ни номера окна",
    "не должна содержать перевода строки",
    "не должно быть окна",
    "обязан быть номер окна от нуля",
    "не содержит ни одной свечи ряда",
    "отрезок [{start}, {stop}) вне ряда",
    "отрезки окон идут не по порядку",
    "не равен набору окон",
    "роли {role!r}: план берёт",
    "подписи отрезков не уникальны",
    "раньше самой ранней свечи окон плана",
    "свечей в отрезках окон {covered}",
    "окно плана читалось бы из ряда, которого у датасета нет",
    "а в ряду манифеста",
    "приписан двум отрезкам окон сразу",
    "приписан ему же дважды",
    "которых в ряду манифеста",
    "план проглотил пробел",
    "прогонов на точку {self.runs_per_point}",
    "второй счёт",
    "точек запланировано {self.points_planned}, а вся сетка",
    "вся сетка — {whole_total}",
    "не усекает сетку",
    "чем их есть на осях",
    "разрешено",
    "{len(self.periods)}, а `TZ`",
    "{len(periods)}, а `TZ`",
    "свой отрезок",
    "такого периода в плане нет",
    "без точек сетки",
    "отпечаток канонической формы ряда",
    "план случайного выбора без семени невоспроизводим",
    "без семени два плана одного входа разошлись бы",
    "сетка не принимает семя",
    "обязан получать число точек выборки",
    "метки стресс-периодов повторяются",
    "причина отказа ряда",
    "идентификатор инструмента прогона обязан быть непустой",
    "метка интервала обязана быть непустой строкой",
)
#: Пол вниз реестру слов: реестр обязан расти вместе со слоем, а не усохать молча при правке
#: гейта (`ADR-088` п. 7).
MIN_PLANNER_CONTROL_WORDS: Final[int] = 60

#: Числа закрытых перечней планировщика. Каждое выводится из самого перечня: перечень усохнет на
#: один элемент — и строка таблицы границ `ADR-088` разойдётся с кодом, а не промолчит.
PLANNER_CONTROL_WORDS_COUNT: Final = len(PLANNER_CONTROL_WORDS)
GRID_REFUSAL_REASON_COUNT: Final = len(GRID_REFUSAL_REASONS)
SEGMENT_ROLE_COUNT: Final = len(SEGMENT_ROLES)
SEGMENT_SUMMARY_KEY_COUNT: Final = len(SEGMENT_SUMMARY_KEYS)
HOLE_COUNT_KEY_COUNT: Final = len(HOLE_COUNT_KEYS_EXPECTED)
LABEL_DELIMITER_COUNT: Final = len(LABEL_DELIMITERS)
BANNED_IMPORT_ROOT_COUNT: Final = len(PLANNER_BANNED_IMPORT_ROOTS)
FORBIDDEN_CALL_COUNT: Final = len(PLANNER_FORBIDDEN_CALLS)
OPTIMIZER_CALL_COUNT: Final = len(PLANNER_OPTIMIZER_CALLS)
NUMBER_OWNER_COUNT: Final = len(PLANNER_NUMBER_OWNERS)
GRID_REFUSAL_OWNER_COUNT: Final = len(PLANNER_GRID_REFUSAL_OWNERS)
ALLOWED_LITERAL_COUNT: Final = len(PLANNER_ALLOWED_INT_LITERALS)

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
    ROOT / "tests" / "unit" / "test_backtest_run_planner.py",
)
ROWS_SUPPORT: Final = ROOT / "tests" / "unit" / "backtest_rows.py"

#: Число файлов проверок срезов `backtest` держится и полом, и составом. Поведенческая проверка,
#: снятая с глаз долой, не красит CI сама по себе — это названная граница (`ADR-088` п. 9 и матрица
#: п. 11, ряд `Z02`). Поэтому хотя бы перечень файлов-носителей обязан быть названным числом, а
#: выпавший из перечня файл — красить CI ещё и тем, что «проверок стало меньше» перестаёт быть
#: незаметным.
MIN_SLICE_TEST_FILES: Final[int] = 11
SLICE_TEST_FILES_COUNT: Final = len(SLICE_TEST_FILES)
#: Имя файла проверок плана прогонов (`ADR-088`) обязано оставаться в перечне: без него слой плана
#: остаётся без поведенческого носителя, а запретительные перечни гейта остаются единственной
#: проверкой его правил.
PLANNER_TEST_FILE: Final = "test_backtest_run_planner.py"

#: Таблица границ `ADR-088`; литералы в кортеже запрещены AST-пробой.
FLOOR_FORMS_088: Final = (
    MIN_PLANNER_CONTROL_WORDS,
    PLANNER_CONTROL_WORDS_COUNT,
    MIN_PLANNER_RAISES,
    MIN_PLANNER_GUARD_MARKS,
    PLANNER_GUARD_MARKS_COUNT,
    GRID_REFUSAL_REASON_COUNT,
    SEGMENT_ROLE_COUNT,
    SEGMENT_SUMMARY_KEY_COUNT,
    HOLE_COUNT_KEY_COUNT,
    LABEL_DELIMITER_COUNT,
    BANNED_IMPORT_ROOT_COUNT,
    FORBIDDEN_CALL_COUNT,
    OPTIMIZER_CALL_COUNT,
    NUMBER_OWNER_COUNT,
    GRID_REFUSAL_OWNER_COUNT,
    ALLOWED_LITERAL_COUNT,
    MIN_SLICE_TEST_FILES,
    SLICE_TEST_FILES_COUNT,
)

#: ---------------------------------------------------------------------------
#: Архив ряда датасета (`ADR-089`, срез `R2` задачи `T-501`).
#: ---------------------------------------------------------------------------

#: Отказные слова архива ряда. Состав держится контрактом в обе стороны: слово слоя обязано
#: стоять здесь, а строка этого перечня обязана употребляться в носителе после объявления. Один
#: текст на «архива нет», «ряд другой», «файл переписан» и «публикация была раньше» прятал бы
#: причину (`ADR-089` п. 6).
ARCHIVE_REFUSAL_WORDS_EXPECTED: Final[frozenset[str]] = frozenset(
    {
        "archive_absent",
        "archive_already_published",
        "archive_empty",
        "archive_line_count_differs",
        "archive_line_undecodable",
        "archive_name_foreign",
        "archive_part_unfinished",
        "archive_rows_differ_from_manifest",
        "archive_rows_sum_differs",
        "archive_stream_not_canonical",
        "archive_sum_not_declared_by_manifest",
        "archive_twice_published",
        "archive_unreadable",
        "archive_write_failed",
    }
)
ARCHIVE_REFUSAL_WORDS_COUNT: Final = len(ARCHIVE_REFUSAL_WORDS_EXPECTED)

#: Имена констант этих слов в носителе: по ним проба считает употребление слова и находит слово,
#: объявленное, но не использованное.
ARCHIVE_REFUSAL_WORD_NAMES: Final[tuple[str, ...]] = (
    "ARCHIVE_ABSENT",
    "ARCHIVE_ALREADY_PUBLISHED",
    "ARCHIVE_EMPTY",
    "ARCHIVE_LINES_DIFFER",
    "ARCHIVE_LINE_UNDECODABLE",
    "ARCHIVE_NAME_FOREIGN",
    "ARCHIVE_NOT_DECLARED",
    "ARCHIVE_PART_UNFINISHED",
    "ARCHIVE_ROWS_DIVERGE",
    "ARCHIVE_STREAM_NOT_CANONICAL",
    "ARCHIVE_TWICE_PUBLISHED",
    "ARCHIVE_UNREADABLE",
    "ARCHIVE_VALUES_DIVERGED",
    "ARCHIVE_WRITE_FAILED",
)

#: Функции архива ряда: имя и его грамматика, классификатор суммы из имени, признак наличия,
#: перечень притворщиков, сетка интервалов из манифеста, разбор строки и два входа — писатель и
#: читатель. Перечень закрыт: снятая функция архива не оставляет следа в поведении, а новая
#: функция, использующая отказные слова, обязана быть названа здесь (`ADR-089` п. 2, п. 6).
ARCHIVE_FUNCTIONS: Final[tuple[str, ...]] = (
    "_archive_refusal",
    "_require_archive_name",
    "rows_archive_checksum",
    "rows_archive_name",
    "_rows_archive_entries",
    "_rows_archive_impostors",
    "_impostor_refusal",
    "has_rows_archive",
    "interval_lengths_of",
    "_read_decimal_text",
    "_read_flag",
    "_decode_archive_line",
    "write_rows_archive",
    "read_rows_archive",
    "catalog_manifests",
)
ARCHIVE_FUNCTIONS_COUNT: Final = len(ARCHIVE_FUNCTIONS)

#: Знаки находок каталога о ряде. Каждое находка обязана называться своим текстом: «две копии»,
#: «недописанная публикация», «чужой файл» и «ряд другого датасета» — четыре разных утверждения,
#: и молча пропущенная находка сделала бы чтение истории усечением (`ADR-089` п. 7).
ARCHIVE_CATALOG_NOTES: Final[tuple[str, ...]] = (
    "незавершённая публикация",
    "посторонний файл",
    "архивов ряда",
    "объявляет сумму",
)
MIN_CATALOG_ARCHIVE_NOTES: Final[int] = len(ARCHIVE_CATALOG_NOTES)

#: Пол вниз числа вызовов отказного конструктора в носителе. Замер назван таблицей `ADR-089` п. 8;
#: пол стоит ниже замера намеренно — снять отказ можно только вместе с находкой.
MIN_ARCHIVE_REFUSAL_CALLS: Final[int] = 20

#: Число потребителей канонической строки ряда: сумма строк манифеста и писатель архива. Третьего
#: писателя строки быть не может — второй способ собрать строку из свечи разошёлся бы с первым в
#: тот же день, и архив читался бы рядом, о котором говорит другая сумма (`ADR-089` п. 2, п. 5).
MIN_CANONICAL_LINE_CALLERS: Final[int] = 2

#: Число полей суммы в прочитанном значении архива: имя, поток файла, разобранные значения. Меньше
#: трёх — значит один счёт убрали, и «ряд тот же» снова произносится одним числом (`ADR-089` п. 5).
MIN_ARCHIVE_SUM_FIELDS: Final[int] = 3

DATASET_TEST_FILE: Final = ROOT / "tests" / "unit" / "test_backtest_dataset_manifest.py"

#: Число проверок файла носителя датасетов и число проверок, держащих API архива ряда. Оба пола
#: стоят ниже замеров (замеры названы таблицей `ADR-089` п. 8): добавить проверку можно молча,
#: убрать — нельзя.
MIN_DATASET_UNIT_TESTS: Final[int] = 96
MIN_ARCHIVE_UNIT_TESTS: Final[int] = 18

#: API архива ряда: по этим именам проба считает проверки, которые держат архив. Имя из перечня
#: обязано оставаться импортируемым в файле проверок.
ARCHIVE_API_NAMES: Final[tuple[str, ...]] = (
    "write_rows_archive",
    "read_rows_archive",
    "has_rows_archive",
    "rows_archive_name",
    "rows_archive_checksum",
    "interval_lengths_of",
    "DatasetRowsArchive",
)


#: Закрытый перечень знаков контролируемых ветвей: условие ветви отказа, подмену которого
#: матрица нашла ненаблюдаемой (`ADR-089` раздел 7.3). Проверка требует, чтобы каждое
#: условие стояло в дереве носителя тем же текстом: правка оператора, связки или числа
#: внутри ветви меняет текст — и гейт краснеет.
DATASET_GUARD_MARKS: Final[tuple[str, ...]] = (
    "moment.tzinfo is None or moment.utcoffset() is None",
    "dataset_dir.parent != root or dataset_dir.name != key",
    "not name.startswith(ROWS_ARCHIVE_PREFIX) or not name.endswith(ROWS_ARCHIVE_SUFFIX)",
    "isinstance(self.step_intervals, bool) or not isinstance(self.step_intervals, int)",
    "isinstance(self.missing_bars, bool) or not isinstance(self.missing_bars, int)",
    "len(value) > max_chars",
    "not isinstance(value, timedelta) or value <= timedelta(0)",
    "not DATASET_UID_MIN_CHARS <= len(dataset_uid) <= DATASET_UID_MAX_CHARS",
    "self.after_bar_ts <= self.before_bar_ts",
    "self.missing_bars < 0",
    "self.rows > 1 and self.last_bar_ts <= self.first_bar_ts",
    "number < 1",
    "len(moments) >= MIN_UNIFORM_GRID_ROWS and len(set(multiples)) == 1 "
    "and (multiples[0] > LEGAL_STEP_INTERVALS)",
    "value % timedelta(seconds=1) != timedelta(0)",
    "entries",
    "self.missing_bars != self.step_intervals - 1",
    "step % interval_length != timedelta(0)",
)

#: Число знаков контролируемых ветвей: меньше — значит ветвь отказа перестала
#: называться условием, а не только существовать в коде.
MIN_DATASET_GUARD_MARKS: Final[int] = 17

#: Вхождений знаков контролируемых ветвей в дереве не меньше замолвленной меры: у одного знака
#: в носителе две точки (защита каталога датасета написана дважды), и ослабление связки в одной
#: из двух копий второй половиной знака не ловится (`ADR-089` раздел 13).
MIN_DATASET_GUARD_CONDITIONS: Final[int] = 18

DATASET_GUARD_MARKS_COUNT: Final = len(DATASET_GUARD_MARKS)

#: Имена проверок этого среза: их снятие ловится полом числа проверок, а переименование
#: ловится этим перечнем — иначе «проверка есть» перестаёт означать «проверка та же»
#: (`ADR-089` раздел 7.3, тот же приём, что `SLICE_TEST_NAMES_088`).
SLICE_TEST_NAMES_089: Final[tuple[str, ...]] = (
    "test_архив_ряда_читается_тремя_счётами_одной_суммы",
    "test_строка_архива_это_один_объект_и_те_же_поля_что_у_свечи",
    "test_ряд_под_тем_же_идентификатором_но_другой_не_публикуется",
    "test_повторная_публикация_отказывается_а_файл_остаётся",
    "test_публикации_одного_набора_строк_побайтово_совпадают",
    "test_сумма_рядов_не_зависит_от_порядка_строк",
    "test_сумма_рядов_не_зависит_от_написания_числа",
    "test_изменение_одной_цены_или_объёма_меняет_сумму",
    "test_пустого_манифеста_и_пустой_суммы_не_бывает",
    "test_покрытие_строится_из_строк_и_называет_границы_и_число_строк",
    "test_загрузчика_истории_бинарного_архива_и_таблицы_датасетов_в_пакете_нет",
)

#: Число имён проверок среза: ниже замера — значит перечня стали прятать.
MIN_SLICE_TEST_NAMES_089: Final[int] = 11

#: Ветвей отказа в носителе датасетов столько же, сколько их названо замером головы: снятая ветвь
#: обязана красить CI с первого снятия, а не после снятия нескольких (`ADR-089` раздел 13).
MIN_DATASET_RAISES: Final[int] = 125

#: Вызовы контроля и накопления доказательств в носителе: снятый вызов — это молча снятая
#: проверка (`_require_keys`, `_check_moment`) или молча снятая улика (`append`, `update`).
#: Пол меряет общее число точек вызова, а не наличие имени в слое.
DATASET_GUARD_CALLS: Final[tuple[str, ...]] = (
    "_require_consistency",
    "_require_archive_name",
    "_require_dataset_uid",
    "_require_description",
    "_require_hex",
    "_require_keys",
    "_check_grid",
    "_check_moment",
    "_seconds_value",
    "append",
    "mkdir",
    "replace",
    "unlink",
    "update",
    "write_text",
)

#: Число точек вызова перечисленного контроля в носителе (замер головы). Ниже — значит один
#: вызов сняли, и «слой проверяет» произносится без проверки.
MIN_DATASET_GUARD_CALLS: Final[int] = 62

#: Слова носителя, запертые значениями: имя манифеста, имя его части, префикс и суффикс имени
#: архива ряда, имя части ряда и слова вердиктов. Подмена слова — подмена продукта (`§11.4`),
#: а не детали реализации; матрица нашла эти подмены ненаблюдаемыми (`ADR-089` раздел 13).
DATASET_LOCKED_WORDS: Final[tuple[tuple[str, str], ...]] = (
    ("MANIFEST_FILE_NAME", "manifest.json"),
    ("MANIFEST_PART_FILE_NAME", "manifest.json.part"),
    ("ROWS_ARCHIVE_PREFIX", "rows-"),
    ("ROWS_ARCHIVE_SUFFIX", ".jsonl"),
    ("ROWS_ARCHIVE_PART_FILE_NAME", "rows.jsonl.part"),
    ("DATASET_ROWS_MATCH", "rows_match_manifest"),
    ("DATASET_ROWS_DIVERGED", "rows_differ_from_manifest"),
    ("DATASET_REFERENCE_COVERED", "reference_covered_by_manifest"),
    ("DATASET_REFERENCE_DIVERGED", "reference_checksum_diverged"),
    ("DATASET_REFERENCE_AMBIGUOUS", "reference_matches_several_manifests"),
    ("DATASET_REFERENCE_UNCOVERED", "reference_outside_any_manifest"),
    ("DATASET_REFERENCE_UNDECLARED", "reference_checksum_not_declared"),
)
MIN_DATASET_WORD_LOCKS: Final[int] = 12

#: Слова, запертые этим срезом (`ADR-092`): два новых вердикта сверки ссылки и одна строка
#: карточки. Прежний реестр `ADR-089` (12 слов) не переснимается: его таблица границ датирована,
#: а новые слова держит этот срез — и наоборот, снятие прежних слов по-прежнему красит CI.
#: Значения заперты в обе стороны: имя без значения и значение без имени — вторая грамматика
#: вердикта под видом первой.
DATASET_LOCKED_WORDS_092: Final[tuple[tuple[str, str], ...]] = (
    ("DATASET_REFERENCE_IDENTITY_DIVERGED", "reference_manifest_identity_diverged"),
    ("DATASET_REFERENCE_UNIDENTIFIED", "reference_manifest_not_named"),
    (
        "NO_MANIFEST_IDENTITY",
        (
            "манифеста датасета в записи нет: ссылку объявил вызывающий слой, ряд ни с каким"
            " манифестом не сверялся"
        ),
    ),
)
MIN_DATASET_WORD_LOCKS_092: Final[int] = 3

#: Ветви разбора ссылки, названные различимым словом (`ADR-092`): снятая ветвь красит CI даже
#: тогда, когда поведение оставшееся совпадает со снятой — ровно тот приём, что `PLANNER_GUARD_MARKS`
#: и `DATASET_GUARD_MARKS`.
DATASET_092_GUARD_MARKS: Final[tuple[str, ...]] = (
    "разошлись половины носителя",
    "совпал половинами носителя",
    "обеим половинам носителя",
    "но какой именно датасет стоял за прогоном",
    "ни с одним кандидатом каталога",
)
MIN_DATASET_092_GUARD_MARKS: Final[int] = 5

#: Отказы этого среза, названные словами: форма ссылки, которой нет, обязана быть названа,
#: а не промолчена или подменена чужим отказом.
DATASET_092_REFUSAL_WORDS: Final[tuple[str, ...]] = (
    "манифест назван, а сумма ряда не объявлена",
    "отпечатки половин манифеста пишутся парой",
    "названа только половина",
    "обязан называть датасеты-кандидаты и разошедшиеся половины носителя",
    "обязан назвать датасет: отрезок его",
    "обязан печатать ровно ту же строку карточки, что и её писатель",
    "не вправе называть половины носителя",
    "расхождение половин носителя обязано быть отсортированным",
    "половина носителя",
    "вне закрытого перечня половин",
    "обязан печатать ту же строку, что и карточка прогона",
    "обязан называть границу словами",
)
MIN_DATASET_092_REFUSAL_WORDS: Final[int] = 12

#: Три имени половин манифеста (`coverage`, `gaps`, `checksum`): половина обязана называться
#: своим словом, иначе «сверка половин» произносится над непонятно чем.
DATASET_HALF_WORDS: Final[tuple[str, ...]] = ("coverage", "gaps", "checksum")
MIN_DATASET_HALF_WORDS: Final[int] = 3

#: Числа границ описания датасета, запертые значениями: матрица нашла их подмену ненаблюдаемой
#: (`ADR-089` раздел 13). Поведенческая половина — пробы границ в файле носителя.
DATASET_LOCKED_NUMBERS: Final[tuple[tuple[str, int], ...]] = (
    ("DATASET_UID_MIN_CHARS", 8),
    ("DATASET_UID_MAX_CHARS", 64),
    ("DATASET_NAME_MAX_CHARS", 128),
    ("DATASET_SOURCE_MAX_CHARS", 256),
    ("DATASET_EXTRACT_VERSION_MAX_CHARS", 64),
)
MIN_DATASET_NUMBER_LOCKS: Final[int] = 5


#: Заголовок раздела границ оформления: разбор читает строки только внутри этого
#: раздела и по подстроке, поэтому заголовок обязан называться точно (находка матрицы
#: подмен документов, `ADR-089` раздел 13).
ADR_089_BOUNDARY_HEADING: Final = "## 8. Границы этого среза"

#: Пол для каждой отметки оформления — замер головы, а не общая двойка: снятая ссылка
#: или снятое слово причины обязаны красить CI с первого снятия.
ADR_089_MARKER_FLOORS: Final[tuple[tuple[str, int], ...]] = (
    ("ADR-089", 3),
    ("T-501", 4),
    ("`R2`", 4),
    ("ADR-086", 7),
    ("ADR-080", 5),
    ("ADR-088", 3),
    ("ADR-085", 3),
    ("§11.4", 3),
    ("packages/backtest/datasets.py", 2),
    ("tests/unit/test_backtest_dataset_manifest.py", 2),
    ("tests/contract/test_backtest_engine_contract.py", 3),
    ("`rows-`", 1),
    ("`.jsonl`", 1),
    ("`rows.jsonl.part`", 2),
    ("`newline`", 2),
    ("`_row_sort_key`", 3),
)

#: Отметки собственного остатка: то, что срез сознательно не закрыл, обязано
#: называться в оформлении столько раз, сколько названо сейчас.
ADR_089_HONESTY_FLOORS: Final[tuple[tuple[str, int], ...]] = (
    ("ответ `text_rows`", 2),
    ("Матрица подмен исходного кода носителя снята", 1),
    ("Названный остаток матрицы", 1),
    ("Ссылка прогона на ряд не заведена", 1),
    ("Загрузчика ряда в прогон нет", 1),
    ("Таблицы-носителя в базе нет", 1),
)

#: Число отметок оформления с индивидуальным полом: меньше — значит реестр сокращён,
#: и снятое прочтение красит CI тишиной.
MIN_DATASET_DOC_MARKS: Final[int] = 22

#: Раздел границ оформления `ADR-089` и закрытый перечень его строк.
ADR_089_BOUNDARY_SECTION: Final = "Границы этого среза"
FLOOR_FORMS_089: Final = (
    ARCHIVE_REFUSAL_WORDS_COUNT,
    MIN_ARCHIVE_REFUSAL_CALLS,
    ARCHIVE_FUNCTIONS_COUNT,
    MIN_ARCHIVE_SUM_FIELDS,
    MIN_CANONICAL_LINE_CALLERS,
    MIN_CATALOG_ARCHIVE_NOTES,
    MIN_DATASET_UNIT_TESTS,
    MIN_ARCHIVE_UNIT_TESTS,
    MIN_DATASET_RAISES,
    DATASET_GUARD_MARKS_COUNT,
    MIN_DATASET_GUARD_MARKS,
    MIN_DATASET_GUARD_CONDITIONS,
    MIN_DATASET_GUARD_CALLS,
    MIN_DATASET_WORD_LOCKS,
    MIN_DATASET_HALF_WORDS,
    MIN_DATASET_NUMBER_LOCKS,
    MIN_SLICE_TEST_NAMES_089,
    MIN_DATASET_DOC_MARKS,
)

#: Строки таблицы границ `ADR-088`, которые называют числа не проверки, а чужого слоя
#: (`optimizer.py`): они обязаны быть названы, потому что планировщик обязан оставаться их
#: слепым, и это граница среза, а не число гейта.
ALLOWED_PROJECT_ROOTS: Final[dict[Path, frozenset[str]]] = {
    BACKTEST_PACKAGE: frozenset(
        {"packages.backtest", "packages.indicators", "packages.strategy_engine"}
    ),
    #: `packages.common.config` добавлен срезом `R2` задачи `T-402` (`ADR-091` п. 2): контуры
    #: `sandbox`/`paper`/`production` (`TZ` §2.4) имеют один носитель написания — `Contour` этого
    #: модуля (`ADR-083` п. 3 называет его же носителем имён площадок). Перечислять контуры
    #: строками внутри `strategy_engine` значило бы завести второй носитель значения: правка
    #: написания в одном месте разошлась бы с гейтом `paper → production` и с журналом смены
    #: контура, а расхождения агент не измеряет. Других модулей `packages.common` слой не читает:
    #: базу, метрологию и журнал держит игла пробы `test_импортов_базы_Alembic_и_метрологии_в_пакетах_нет`.
    STRATEGY_PACKAGE: frozenset(
        {"packages.strategy_engine", "packages.indicators", "packages.common.config"}
    ),
}

#: Закрытый список имён констант верхнего уровня обоих пакетов. Любая новая константа обязана быть
#: названа здесь; имена вида `DEFAULT_PERIOD`, `PARTICIPATION_CAP`, `COMMISSION_MODEL` в этом списке
#: появиться не могут — это числа отсутствующих половин (`T-503`, `T-502`).
#: Константы слоя жизненного цикла (срез `R2` задачи `T-402`, `ADR-091`): закрытая таблица
#: переходов, состояния, рода событий и лент, гейт `paper → production`, форма записи ленты и
#: 26 слов отказа. Каждое имя обязано живеть в носителе: снятое слово отказа красит перечень,
#: а снятая проверка — состав файлов пакета.
LIFECYCLE_CONSTANTS: Final[frozenset[str]] = frozenset(
    {
        "AUDIT_CONTOUR_CHANGED",
        "AUDIT_ENTITY_NAME",
        "AUDIT_LINE_KEYS",
        "AUDIT_MISSING_NAMES",
        "AUDIT_NAME_BY_EXTRA_KIND",
        "AUDIT_PAUSED",
        "AUDIT_PARAMS_VERSION_BUMPED",
        "AUDIT_PRODUCED_NAMES",
        "AUDIT_REQUIRED_NAMES",
        "AUDIT_STARTED",
        "AUDIT_STATE_CHANGED",
        "AUDIT_STOPPED",
        "AUDIT_TAPE_APPENDED",
        "AUDIT_TAPE_ONLY_KINDS",
        "CANONICAL_FORM",
        "CONTOURS",
        "CONTOUR_BROKER_MUTATION",
        "CONTOUR_CHANGE_STATES",
        "CONTOUR_CREDENTIAL_KIND",
        "EVENT_FILE_PREFIX",
        "EVENT_FILE_SUFFIX",
        "EVENT_KINDS",
        "EVENT_NAME_RE",
        "EVENT_PART_SUFFIX",
        "EVENT_SCHEMA",
        "EVENT_SECTION_KEYS",
        "EVENT_SEQ_MAX",
        "EVENT_SEQ_WIDTH",
        "GATE_KEYS",
        "GATE_KIND_MARK",
        "IDENTITY_KEYS",
        "INSTANCE_KEYS",
        "INSTANCE_STATES",
        "MIN_GATE_BACKTEST_RUNS",
        "MIN_GATE_PAPER_DAYS",
        "MIN_INSTANCE_STATES",
        "REFUSAL_CARRIER_COLLIDE",
        "REFUSAL_CONTOUR_SAME",
        "REFUSAL_CONTOUR_STATE",
        "REFUSAL_CREDENTIAL_CONTOUR",
        "REFUSAL_FACTS_NEGATIVE",
        "REFUSAL_GATE_COUNTS",
        "REFUSAL_GATE_DAYS",
        "REFUSAL_GATE_RUNS",
        "REFUSAL_KIND_UNKNOWN",
        "REFUSAL_NAME_MISMATCH",
        "REFUSAL_NOT_RUNNING",
        "REFUSAL_PAPER_MUTATION",
        "REFUSAL_PARAMS_HASH",
        "REFUSAL_PARAM_NOT_PUBLISHED",
        "REFUSAL_PARAM_PAUSE",
        "REFUSAL_PARAM_UNCHANGED",
        "REFUSAL_SEQ_JUMP",
        "REFUSAL_SEQ_TAKEN",
        "REFUSAL_TAPE_CREATION",
        "REFUSAL_TAPE_HOLE",
        "REFUSAL_TAPE_STATE",
        "REFUSAL_TAPE_TIME",
        "REFUSAL_TAPE_VERSION",
        "REFUSAL_TOTP",
        "REFUSAL_TOTP_UNUSED",
        "REFUSAL_TRANSITION",
        "REFUSAL_WORDS",
        "ROOT_KEYS",
        "RUNNING_STATES",
        "SAME_STATE_KINDS",
        "SECONDS_PER_DAY",
        "STRATEGY_KIND_NAMES",
        "SUSPENDED_STATES",
        "TERMINAL_STATES",
        "TRANSITION_RULES",
        "MIN_AUDIT_LINE_KEYS",
        "MIN_AUDIT_NAME_BY_EXTRA_KIND",
        "MIN_AUDIT_PRODUCED_NAMES",
        "MIN_AUDIT_REQUIRED_NAMES",
        "MIN_STRATEGY_AUDIT_LINES",
    }
)

#: Константы слоя плагинов (срез `R3` задачи `T-402`, `ADR-140`): закрытый реестр
#: `plugin:<хвост>`, грамматика имени и относительного пути, роды отказа, вердикты допуска,
#: состояния отказа кандидата, перечень запрещённых имён и членов протокола, имена охр
#: импорта. Чисел здесь только границы грамматик и размеров; тарифа, доли объёма бара,
#: проскальзывания, окна стратегии и порога предупреждения тут быть не может (`ADR-140` п. 8).
PLUGINS_CONSTANTS: Final[frozenset[str]] = frozenset(
    {
        "MIN_PLUGIN_ADMISSION_VERDICTS",
        "MIN_PLUGIN_CARRIER_IMPORT_ROOTS",
        "MIN_PLUGIN_CODE_TREE_ROOTS",
        "MIN_PLUGIN_DATA_WORDS",
        "MIN_PLUGIN_FAULT_STATES",
        "MIN_PLUGIN_PROTOCOL_MEMBERS",
        "MIN_PLUGIN_REFUSAL_WORDS",
        "MIN_PLUGIN_SETUP_WORDS",
        "MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS",
        "MIN_PLUGIN_SOURCE_FORBIDDEN_BUILTINS",
        "MIN_PLUGIN_SOURCE_FORBIDDEN_MEMBERS",
        "MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS",
        "MIN_PLUGIN_STATES",
        "MIN_PLUGIN_TZ_KIND_ANCHORS",
        "MIN_PLUGIN_TZ_NAMED_ROOTS",
        "PLUGIN_ADMISSION_ADMITTED",
        "PLUGIN_ADMISSION_NOT_ADMISSION",
        "PLUGIN_ADMISSION_VERDICTS",
        "PLUGIN_ALL_WORDS",
        "PLUGIN_ARG_CANDIDATE_FORM",
        "PLUGIN_ARG_MODULE_FORM",
        "PLUGIN_ARG_REGISTRY_FORM",
        "PLUGIN_ARG_SOURCE_DIR_FORM",
        "PLUGIN_BUILT_IN_KINDS",
        "PLUGIN_CANDIDATE_MISSING",
        "PLUGIN_CARRIER_IMPORT_ROOTS",
        "PLUGIN_CLASSES",
        "PLUGIN_CLASS_BUILT_IN",
        "PLUGIN_CLASS_PLUGIN",
        "PLUGIN_CODE_TREE_MODULE",
        "PLUGIN_CODE_TREE_ROOTS",
        "PLUGIN_DATA_WORDS",
        "PLUGIN_DB_DRIVER_ROOT",
        "PLUGIN_FACTS_FORM",
        "PLUGIN_FAULT_STATES",
        "PLUGIN_FAULT_STATE_BY_WORD",
        "PLUGIN_FAULT_STATE_DRAFT",
        "PLUGIN_FAULT_STATE_ERROR",
        "PLUGIN_FAULT_STATE_STRICTNESS",
        "PLUGIN_FINDER_MARK",
        "PLUGIN_GUARD_REENTRANT",
        "PLUGIN_ID_MAX_CHARS",
        "PLUGIN_ID_PREFIX",
        "PLUGIN_ID_TAIL_MAX_CHARS",
        "PLUGIN_ID_TAIL_MIN_CHARS",
        "PLUGIN_ID_TAIL_RE",
        "PLUGIN_ID_UNREGISTERED",
        "PLUGIN_KIND_FORM",
        "PLUGIN_KIND_ID_DIVERGED",
        "PLUGIN_MEMBER_ATTRIBUTE",
        "PLUGIN_MEMBER_KINDS",
        "PLUGIN_MEMBER_METHOD",
        "PLUGIN_MODULE_FORM",
        "PLUGIN_MODULE_MAX_DEPTH",
        "PLUGIN_MODULE_PRELOADED",
        "PLUGIN_MODULE_RE",
        "PLUGIN_MODULE_UNLISTED",
        "PLUGIN_PATH_REFUSED",
        "PLUGIN_PROTOCOL_ARG_NAME",
        "PLUGIN_PROTOCOL_ARITY",
        "PLUGIN_PROTOCOL_ATTRIBUTE_SIGNATURE",
        "PLUGIN_PROTOCOL_MEMBERS",
        "PLUGIN_PROTOCOL_MEMBER_DIVERGED",
        "PLUGIN_PROTOCOL_MEMBER_MISSING",
        "PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE",
        "PLUGIN_PROTOCOL_RETURN_MEMBER",
        "PLUGIN_PROTOCOL_RETURN_TZ_MARK",
        "PLUGIN_PROTOCOL_VERSION",
        "PLUGIN_REGISTRY_DUPLICATE_ID",
        "PLUGIN_REGISTRY_EMPTY",
        "PLUGIN_REGISTRY_ENTRY_FORM",
        "PLUGIN_REGISTRY_MAX_ENTRIES",
        "PLUGIN_REGISTRY_TOO_MANY",
        "PLUGIN_SETUP_WORDS",
        "PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS",
        "PLUGIN_SOURCE_FORBIDDEN_BUILTIN",
        "PLUGIN_SOURCE_FORBIDDEN_BUILTINS",
        "PLUGIN_SOURCE_FORBIDDEN_IMPORT",
        "PLUGIN_SOURCE_FORBIDDEN_MEMBER",
        "PLUGIN_SOURCE_FORBIDDEN_MEMBERS",
        "PLUGIN_SOURCE_FORBIDDEN_ROOTS",
        "PLUGIN_SOURCE_FORM",
        "PLUGIN_SOURCE_SYNTAX",
        "PLUGIN_STATES",
        "PLUGIN_STATE_ADMITTED",
        "PLUGIN_TZ_53_ANCHOR_MISSING",
        "PLUGIN_TZ_54_MODULE_DIVERGED",
        "PLUGIN_TZ_KIND_ANCHORS",
        "PLUGIN_TZ_MODULE_TOKEN_RE",
        "PLUGIN_TZ_NAMED_REASON",
        "PLUGIN_TZ_NAMED_ROOTS",
        "PLUGIN_UNCARRIED_KINDS",
        "_CANDIDATE_SCALAR_FORMS",
        "_GUARD_ACTIVE",
        "_GUARD_ALLOWED",
        "_GUARD_SOURCE_DIR",
        "_REFUSAL_JOURNAL",
    }
)

PACKAGE_CONSTANTS: Final[frozenset[str]] = (
    frozenset(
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
            # --- имена `run_planner.py` (срез `R3` задачи `T-505`, `ADR-088`). Чисел `§11.3` здесь
            # нет: единственный держатель чисел — `optimizer.py`, а сами значения бюджетов приходят
            # `SearchBudget` вызывающего слоя. `MIN_WALK_FORWARD_WINDOWS`, `MIN_STRESS_PERIODS`,
            # `MAX_GRID_POINTS_DEFAULT` и `RUN_TIME_LIMIT_MINUTES` в этом перечне появиться не могут:
            # число уже названо именем `optimizer.py`, а второй держатель красен (`ADR-061` п. 8).
            "SEGMENT_ROLE_STRESS",
            "SEGMENT_ROLES",
            "SEGMENT_SUMMARY_KEYS",
            "GRID_REFUSAL_REASONS",
            "LABEL_DELIMITERS",
            "_SEGMENT_LABEL_FORMS",
            "PLAN_TIME_NOTE",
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
            "NO_MANIFEST_IDENTITY",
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
            # --- имена `datasets.py` (срез `R1` задачи `T-501`, `ADR-086`, и архив ряда срезом `R2`,
            # `ADR-089`). Чисел здесь только грамматики идентификатора, потолки длины описательных
            # строк и граница «ряд из трёх свечей уже позволяет увидеть ровную кратность шагов»: сумм
            # бюджета, окон стратегии, порога предупреждения или шага цены тут быть не может
            # (`ADR-086` п. 10, `ADR-089` п. 12).
            "ARCHIVE_ABSENT",
            "ARCHIVE_ALREADY_PUBLISHED",
            "ARCHIVE_EMPTY",
            "ARCHIVE_LINES_DIFFER",
            "ARCHIVE_LINE_UNDECODABLE",
            "ARCHIVE_NAME_FOREIGN",
            "ARCHIVE_NOT_DECLARED",
            "ARCHIVE_PART_UNFINISHED",
            "ARCHIVE_ROWS_DIVERGE",
            "ARCHIVE_STREAM_NOT_CANONICAL",
            "ARCHIVE_TWICE_PUBLISHED",
            "ARCHIVE_UNREADABLE",
            "ARCHIVE_VALUES_DIVERGED",
            "ARCHIVE_WRITE_FAILED",
            "CANDLE_FIELD_NAMES",
            "CHECKSUM_ALGORITHM",
            "CHECKSUM_CANONICAL_FORM",
            "DATASET_EXTRACT_VERSION_MAX_CHARS",
            "DATASET_HALF_NAMES",
            "DATASET_NAME_MAX_CHARS",
            "DATASET_REFERENCE_AMBIGUOUS",
            "DATASET_REFERENCE_COVERED",
            "DATASET_REFERENCE_DIVERGED",
            "DATASET_REFERENCE_IDENTITY_DIVERGED",
            "DATASET_REFERENCE_UNCOVERED",
            "DATASET_REFERENCE_UNDECLARED",
            "DATASET_REFERENCE_UNIDENTIFIED",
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
            "PRICE_FIELD_NAMES",
            "ROWS_ARCHIVE_PART_FILE_NAME",
            "ROWS_ARCHIVE_PREFIX",
            "ROWS_ARCHIVE_REFUSALS",
            "ROWS_ARCHIVE_SUFFIX",
            "ROWS_LINE_KEYS",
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
    | LIFECYCLE_CONSTANTS
    | PLUGINS_CONSTANTS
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


#: Проверки конфигурации стратегии (`T-402` `R1`, `ADR-087`): другой ряд проверок — они не читают
#: ряд свечей, поэтому общий носитель рядов (`ROWS_SUPPORT`) от них не требуется и в общий список
#: `SLICE_TEST_FILES` они не вписаны: та проба требует от каждого своего файла импортировать
#: `tests.unit.backtest_rows`, и конфигурация под это требование не подпадает. Закрытость их
#: носителя и отсутствие подавлений держит `tests/contract/test_strategy_params_contract.py`.
STRATEGY_CHECK_FILES: Final = (
    ROOT / "tests" / "unit" / "test_strategy_params.py",
    ROOT / "tests" / "contract" / "test_strategy_params_contract.py",
    # поведенческая половина ленты событий, переходов и гейта (срез `R2`, `ADR-091`)
    ROOT / "tests" / "unit" / "test_strategy_lifecycle.py",
    # поведенческая половина реестра, загрузчика и охраны импорта (срез `R3`, `ADR-140`)
    ROOT / "tests" / "unit" / "test_strategy_plugins_layer.py",
    ROOT / "tests" / "contract" / "test_strategy_plugins_contract.py",
)


# --- разбор текста ТЗ ---------------------------------------------------------------------


def lifecycle_layer_source() -> str:
    """Текст носителя жизненного цикла: имена отказов и правила читаются по тексту файла."""
    return LIFECYCLE_CARRIER_SOURCE.read_text(encoding="utf-8")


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

    Класс ищется по всем исходникам `packages/` и `apps/`: вторая копия `Intent` (в `risk_gate`,
    срез `R1` задачи `T-303` — оформление `ADR-101`, или в `backtest`) означает два разных входа на
    одном имени — ровно то, что `REQ-arch-03` запрещает словом «один код стратегии». Пакет
    риск-гейта заведён этим срезом, поэтому отсечка по отсутствию каталога снята: ответ держит
    перечисление владельцев имени по всем исходникам, а не проверка существования каталога.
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
    assert len(owners) == 1, f"`Intent` должен иметь одного владельца: {owners}"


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
            if path == PLUGINS_CARRIER_SOURCE:
                extra = extra | PLUGIN_LOADER_ONLY_ROOTS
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
    pages = sorted((ROOT / "apps" / "web" / "routes").glob(WEB_PAGES_GLOB))
    if pages:
        # Остаток «страниц консоли нет» закрыт срезом `R2` задачи `T-506`, и закрытие держится
        # оформлением того же среза: `ADR-097` существует, а `ADR-080` называет его поправкой.
        # Раздел при этом обязан читать **тот же** файловый носитель: проба ниже запрещает ему
        # SQLAlchemy и Alembic, а проба «носителем значения остаётся файл, а не таблица» — выше.
        assert ADR_097.exists(), (
            f"страницы раздела `§9.3` п. 19 заведены ({[path.name for path in pages]}), а "
            f"оформления среза нет: {ADR_097}"
        )
        text = ADR_080.read_text(encoding="utf-8")
        assert "ADR-097" in text, (
            "`ADR-080` не называет поправки, закрывающей остаток про страницы раздела: страницы "
            "есть, а остаток остаётся незакрытым"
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

    page = ROOT / "apps" / "web" / "routes" / "backtests.py"
    if page.exists():
        # Страница заведена срезом `R2` (`ADR-097`): остаток закрыт и назван в обоих оформлениях.
        # Основанием раздела остаётся тот же файловый носитель (позиция `§4` о носителе закрыта
        # ответом заказчика 2026-12-07). Собственного состояния «предупреждение закрыто» и
        # подтверждения оператора у раздела по-прежнему нет — это держат иглы выше и проба
        # призрачных имён ниже, а не отсутствие файла страницы.
        assert ADR_097.exists(), f"страница {page.name} заведена, а оформления среза нет: {ADR_097}"
        text = ADR_080.read_text(encoding="utf-8")
        assert (
            "ADR-097" in text
        ), "`ADR-080` не называет поправки про страницы раздела, которые уже заведены"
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
            # Прежняя игла `packages.common` запрещала слою весь общий пакет, включая единственный
            # носитель контуров `packages/common/config.py` (`Contour`). Срез `R2` задачи `T-402`
            # (`ADR-091` п. 2) сужает иглу до модуля базы: запрет метрологии, базы и журнала
            # остаётся полным (`sqlalchemy`, `sessionmaker`, `create_engine`, `packages.storage`,
            # `metric_catalog`, `prometheus_client`, `tbot_`), а доменное значение контура перестаёт
            # быть запрещённым — иначе слой либо не имел бы контуров вовсе, либо перечислил бы их
            # своими строками, то есть завёл бы второй носитель значения.
            "packages.common.db",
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


# --- планировщик прогонов (`T-505` `R3`, `ADR-088`) -----------------------------------------


def test_планировщик_берёт_ряд_и_точки_у_слоя_а_не_заводит_второй_грамматики() -> None:
    """План строится поверх манифеста и оптимизатора: своей грамматики ряда, сетки и покрытия нет.

    Смысл среза — в проверяемом утверждении «окно плана построено на том ряде, который у датасета».
    Если планировщик выводит разделение или точки заново, совпадение с тем, что оптимизатор
    действительно переберёт, держится только совпадением текстов (`ADR-061` п. 3, п. 4). Если он
    описывает покрытие вторым набором полей, сверка `grid()` перестаёт отвечать за обратимость ряда
    (`ADR-086` п. 9, `ADR-088` п. 3). И ничего из этого не исполняется: порта стратегии, порта
    модели и записи прогона в слое нет — план нельзя принять за результат (`ADR-088` п. 9).
    """
    assert PLANNER_SOURCE.exists(), "слоя плана прогонов нет"
    module = tree(PLANNER_SOURCE)
    imported = {
        node.module for node in ast.walk(module) if isinstance(node, ast.ImportFrom) and node.module
    } | {
        alias.name
        for node in ast.walk(module)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    banned = sorted(
        root
        for root in imported
        if any(root == stop or root.startswith(stop + ".") for stop in PLANNER_BANNED_IMPORT_ROOTS)
    )
    assert not banned, f"планировщик получил запретный импорт: {banned}"

    names = {
        call.func.id
        for call in ast.walk(module)
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
    }
    attr_names = {
        call.func.attr
        for call in ast.walk(module)
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
    }
    for name in PLANNER_OPTIMIZER_CALLS:
        assert name in names, f"планировщик перестал звать `{name}` оптимизатора"
    executing = sorted((names | attr_names) & PLANNER_FORBIDDEN_CALLS)
    assert not executing, f"планировщик исполняет, пишет или мерит время: {executing}"

    built = [
        node
        for node in ast.walk(module)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "DatasetRange"
    ]
    assert len(built) == 1, (
        f"покрытие описано {len(built)} местами: прямое чтение манифеста, обратное сжатие ряда и"
        " описание отрезка обязаны строить одну и ту же форму (`ADR-088` п. 3)"
    )
    methods = [
        node
        for node in ast.walk(module)
        if isinstance(node, ast.FunctionDef) and node.name == "declared_range"
    ]
    assert len(methods) == 2, "описателей покрытия должно быть два: ряд и отрезок"
    for method in methods:
        called = {call.func.id for call in direct_calls(method) if isinstance(call.func, ast.Name)}
        assert (
            "declared_range_of" in called
        ), f"`declared_range` больше не зовёт `declared_range_of`: {method.lineno}"

    text = body_of(PLANNER_SOURCE)
    for needle in (
        "row_count_diverged_from_grid",
        "span_not_multiple_of_interval",
        "gap_step_diverged_from_moments",
        "gap_endpoint_outside_coverage",
    ):
        assert needle in text, f"планировщик перестал называть причину отказа ряда {needle!r}"
    assert "history_gaps" not in text, (
        "планировщик выводит разрывы рядом свечей: разрывы приходят записями манифеста (`ADR-086`"
        " п. 5), а не домыслом по интервалам"
    )


def test_закрытые_перечни_планировщика_сходятся_и_каждая_причина_достижима() -> None:
    """Роли, ключи сводки и причины отказа ряда — закрытые перечни, а не свободные строки.

    «Ряд не сошёлся» неотличимо от «ряд короткий», а роль `stress` от роли `stress_period` — от
    опечатки. Поэтому перечень причин сверяется с вызовами `_refuse_grid` **в обе стороны**: и
    причина вне перечня красна, и объявленная причина, которую никто не вызывает, красна (её
    нельзя проверить поведением). Две меры покрытия не имеют права склеиваться в один словарь:
    первая считает отрезки, вторая объясняет пробелы, и общее слово сделало бы сводку
    неоднозначной (`ADR-088` п. 4, п. 5).
    """
    assert tuple(SEGMENT_ROLES) == (
        ROLE_IN_SAMPLE,
        ROLE_OUT_OF_SAMPLE,
        SEGMENT_ROLE_STRESS,
    ), f"роли отрезков уехали: {SEGMENT_ROLES}"
    assert (
        SEGMENT_ROLE_STRESS not in WINDOW_ROLES
    ), "роль стресс-периода совпала с ролью окна: отрезки перестали различаться"
    assert len(set(SEGMENT_ROLES)) == len(SEGMENT_ROLES), "роли повторяются"
    assert LABEL_DELIMITERS == ("[", "]"), "разделители меток отрезков уехали"
    assert (
        tuple(SEGMENT_SUMMARY_KEYS) == SEGMENT_SUMMARY_KEYS_EXPECTED
    ), f"ключи сводки покрытия уехали: {SEGMENT_SUMMARY_KEYS}"
    assert not set(SEGMENT_SUMMARY_KEYS) & set(
        HOLE_COUNT_KEYS_EXPECTED
    ), "две меры покрытия склеиваются в один словарь ключей"

    module = tree(PLANNER_SOURCE)
    used: set[str] = set()
    for node in ast.walk(module):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_refuse_grid"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            used.add(node.args[0].value)
    assert used == set(GRID_REFUSAL_REASONS), (
        "причина отказа ряда разошлась с перечнем: "
        f"вне перечня {sorted(used - set(GRID_REFUSAL_REASONS))},"
        f" не вызвана {sorted(set(GRID_REFUSAL_REASONS) - used)}"
    )
    owners: list[str] = []

    def collect(node: ast.AST, owner: str) -> None:
        for child in ast.walk(node):
            if (
                isinstance(child, ast.Raise)
                and isinstance(child.exc, ast.Call)
                and isinstance(child.exc.func, ast.Name)
                and child.exc.func.id == "DeclaredGridError"
            ):
                owners.append(owner)

    for node in module.body:
        if isinstance(node, ast.FunctionDef):
            collect(node, node.name)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.FunctionDef):
                    collect(item, f"{node.name}.{item.name}")
    stray = sorted(set(owners) - PLANNER_GRID_REFUSAL_OWNERS)
    assert not stray, (
        f"отказ ряда без причины появился в новом месте: {stray} — причина обязана идти через"
        " `_refuse_grid` (`ADR-088` п. 4)"
    )
    assert "_refuse_grid" in owners, "единственной точки с причиной не стало"

    # мера объяснённости разрывов обязана оставаться пересчётом, а не полем плана
    measures = {
        node.name: node
        for node in ast.walk(module)
        if isinstance(node, ast.FunctionDef) and node.name in {"_hole_counts", "hole_explanation"}
    }
    assert set(measures) == {"_hole_counts", "hole_explanation"}, "меры объяснённости разъехались"
    called = {
        call.func.attr if isinstance(call.func, ast.Attribute) else call.func.id
        for call in direct_calls(measures["hole_explanation"])
        if isinstance(call.func, ast.Attribute | ast.Name)
    }
    assert "_hole_counts" in called, (
        "`hole_explanation` перестал пересчитывать меру: значение стало полем, которое можно"
        " переписать при сборке плана (`ADR-088` п. 5)"
    )
    body = measures["_hole_counts"]
    keys = [
        item.value
        for node in ast.walk(body)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "MappingProxyType"
        for arg in node.args
        if isinstance(arg, ast.Dict)
        for item in arg.keys
        if isinstance(item, ast.Constant)
    ]
    assert tuple(keys) == HOLE_COUNT_KEYS_EXPECTED, f"ключи объяснения разрывов уехали: {keys}"


def test_планировщик_не_знает_чисел_бюджета_и_не_обещает_соблюдение_лимита_времени() -> None:
    """Числа `§11.3` держит `optimizer.py` и `SearchBudget` вызывающего слоя, а не план.

    Потолок сетки, лимит времени и число воркеров — предпосылки плана: если планировщик назовёт их
    сам, в репозитории появится второй держатель числа, и правка одного оставит второе живым
    (`ADR-061` п. 8). Лимит времени план **не** подтверждает: часов у слоя нет, факт мерит
    `optimizer.require_run_time`, а план называет только число запланированных прогонов и строку
    границы (`ADR-088` п. 6).
    """
    module = tree(PLANNER_SOURCE)
    ints = {
        node.value
        for node in ast.walk(module)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    }
    outside = sorted(ints - PLANNER_ALLOWED_INT_LITERALS)
    assert not outside, f"у планировщика появилось число правила: {outside}"
    assert not any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Decimal"
        for node in ast.walk(module)
    ), "планировщик заводит своё число бюджетного лимита"

    text = body_of(PLANNER_SOURCE)
    owned = [name for name in PLANNER_NUMBER_OWNERS if name in text]
    assert not owned, f"планировщик держит число оптимизатора: {owned}"
    for field in ("max_grid_points", "time_limit_minutes", "workers_limit", "contour"):
        assert field in text, f"план перестал читать значение бюджета {field!r}"
    assert "LAYER_CONCURRENCY" in text, "план перестал читать фактическую параллельность слоя"
    assert "MIN_STRESS_PERIODS" in text, "минимум стресс-периодов план читает именем оптимизатора"

    assert "§11.3" in PLAN_TIME_NOTE, "строка плана больше не называет лимит `§11.3`"
    assert "30" in PLAN_TIME_NOTE, "лимит времени назван без числа строки `§11.3`"
    for needle in ("require_run_time", "источника времени", "ничего не говорит"):
        assert needle in PLAN_TIME_NOTE, f"строка плана не называет границу времени: {needle!r}"
    assert "MEMORY_BUDGET_NOTE" in text, (
        "план перестал переносить единственную строку оптимизатора о памяти — второй текст границы"
        " план придумал бы сам (`ADR-061` п. 6)"
    )
    squeezed = "".join(text.split())
    assert (
        "memory_note=MEMORY_BUDGET_NOTE" in squeezed
    ), "план подаёт свою строку о памяти вместо единственной строки оптимизатора"
    assert "time_note=PLAN_TIME_NOTE" in squeezed, "план подаёт свою строку о времени"
    budget_fields = {field.name for field in fields(PlanBudgetUse)}
    assert {
        "time_note",
        "memory_note",
        "time_limit_minutes",
        "workers_allowed",
    } <= budget_fields, f"у сводки бюджета плана уехали поля: {sorted(budget_fields)}"


# --- проверки и оформление ---------------------------------------------------------------


def test_каждая_контролирующая_ветвь_планировщика_названа_своим_словом() -> None:
    """Защитные ветви планировщика не снимаются зелёным: каждая названа различимой фразой.

    Часть контролей слоя нельзя вызвать поведением: `DeclaredGrid` и `PlannedSegment` не пропускают
    дефектное значение в собственный конструктор, поэтому «отрезок пуст», «разрыв на границе ведёт
    назад», «разрыв приписан двум отрезкам» и «правая граница разрыва отделена лишней свечой»
    недоступны снаружи — и снятие такого контроля осталось бы зелёным. Реестр слов закрывает ровно
    эту половину: фраза обязана входить **ровно в одно** сообщение отказа (`raise …Error(…)` или
    `_refuse_grid(…)`), фразы не имеют права быть подстроками друг друга, иначе снятый контроль
    прятался бы за соседним текстом, а число реестра держится полом вниз (`ADR-088` п. 7).
    """
    assert len(PLANNER_CONTROL_WORDS) >= MIN_PLANNER_CONTROL_WORDS, (
        f"реестр слов планировщика усох до {len(PLANNER_CONTROL_WORDS)}"
        f" при поле {MIN_PLANNER_CONTROL_WORDS}"
    )
    assert len(set(PLANNER_CONTROL_WORDS)) == len(
        PLANNER_CONTROL_WORDS
    ), "в реестре слов появилась повторная фраза"
    nested = sorted(
        first
        for first in PLANNER_CONTROL_WORDS
        for second in PLANNER_CONTROL_WORDS
        if first != second and first in second
    )
    assert not nested, f"фраза реестра тонет в другой фразе реестра: {nested}"

    module = tree(PLANNER_SOURCE)
    messages: list[str] = []
    for node in ast.walk(module):
        if (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)) or (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_refuse_grid"
        ):
            messages.append(ast.unparse(node))
    assert messages, "у планировщика не осталось ни одного сообщения отказа"

    for word in PLANNER_CONTROL_WORDS:
        hits = sum(1 for message in messages if word in message)
        assert hits == 1, (
            f"контролирующая ветвь названа не одним словом ({hits} совпадений): {word!r} —"
            " снятие или перенос контроля не должен прятаться за соседним текстом"
        )


def test_запретительные_перечни_гейта_не_усыхают_а_сверяются_эталоном() -> None:
    """Состав запретительных перечней гейта замкнут эталоном: снять элемент — красить голову.

    Половина проб планировщика устроена как «такого импорта (вызова, имени числа) в слое нет».
    Сама по себе такая проба безразлична к тому, что кто-то вычеркнет элемент из перечня: мягкость
    контроля неотличима от порядка, а дыра — именно в мягкости. Поэтому состав каждого перечня
    сверяется отдельным эталоном в обе стороны, а число стоит строкой таблицы границ п. 8.3.
    """
    for name, actual, expected in (
        (
            "PLANNER_BANNED_IMPORT_ROOTS",
            PLANNER_BANNED_IMPORT_ROOTS,
            PLANNER_BANNED_IMPORT_ROOTS_EXPECTED,
        ),
        ("PLANNER_FORBIDDEN_CALLS", PLANNER_FORBIDDEN_CALLS, PLANNER_FORBIDDEN_CALLS_EXPECTED),
        ("PLANNER_OPTIMIZER_CALLS", PLANNER_OPTIMIZER_CALLS, PLANNER_OPTIMIZER_CALLS_EXPECTED),
        ("PLANNER_NUMBER_OWNERS", PLANNER_NUMBER_OWNERS, PLANNER_NUMBER_OWNERS_EXPECTED),
    ):
        assert set(actual) == set(expected), (
            f"перечень {name} разошёлся с эталоном: "
            f"лишнее {sorted(set(actual) - set(expected))}, снятое {sorted(set(expected) - set(actual))}"
        )
        assert len(actual) == len(expected), f"перечень {name} содержит дубль элемента"


def planner_guard_conditions() -> set[str]:
    """Условия ветвей, внутри которых планировщик отказывает (`ast.unparse`)."""
    tree = ast.parse(PLANNER_SOURCE.read_text(encoding="utf-8"), filename=str(PLANNER_SOURCE))
    conditions: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        if any(isinstance(statement, ast.Raise) for statement in ast.walk(node)):
            conditions.add(ast.unparse(node.test))
    return conditions


def test_ветвей_отказа_планировщика_меньше_чем_сейчас_не_становится() -> None:
    """Число ветвей отказа держится полом, а состав важных ветвей — закрытым перечнем условий.

    Проба отвечает на вопрос «а была ли проверка»: снятая ветвь (или ветвь, у которой отказ
    заменён молчанием) уменьшает число `raise` и выбивает условие из перечня знаков. Это тот же
    класс контроля, что реестр слов п. 7, но держит он **ветвь**, а не **текст**: текст можно
    перенести, а ветвь — нет.
    """
    tree = ast.parse(PLANNER_SOURCE.read_text(encoding="utf-8"), filename=str(PLANNER_SOURCE))
    refusals = sum(1 for node in ast.walk(tree) if isinstance(node, ast.Raise))
    assert refusals >= MIN_PLANNER_RAISES, (
        f"ветвей отказа в слое {refusals}, а гейт ждёт не меньше {MIN_PLANNER_RAISES}: отказ или "
        "объединён, или заменён молчанием — недостижимую поведением ветвь это прячет полностью"
    )
    conditions = planner_guard_conditions()
    assert len(PLANNER_GUARD_MARKS) >= MIN_PLANNER_GUARD_MARKS, (
        f"перечень знаков ветвей усох до {len(PLANNER_GUARD_MARKS)} при поле "
        f"{MIN_PLANNER_GUARD_MARKS}"
    )
    assert len(set(PLANNER_GUARD_MARKS)) == len(
        PLANNER_GUARD_MARKS
    ), "в перечне знаков ветвей появился дубль: один знак отвечает за две ветви"
    absent = [mark for mark in PLANNER_GUARD_MARKS if mark not in conditions]
    assert not absent, (
        "важной ветви отказа в слое больше нет (условие исчезло вместе с отказом): " f"{absent}"
    )


def test_файлов_проверок_срезов_backtest_меньше_чем_сейчас_не_становится() -> None:
    """Перечень файлов проверок срезов держится и полом, и составом: снятая проверка носителя не имеет.

    Поведенческая проверка, снятая с глаз долой, не красит CI сама по себе — это названная граница
    (`ADR-088` п. 9, матрица п. 11 ряд `Z02`): у неё нет второго носителя, и снимать её нельзя
    приёмом, которого в репозитории нет. Поэтому по крайней мере **число** файлов-носителей
    проверок срезов названо числом, каждый файл обязан лежать на диске, дубль красен, а имя файла
    проверок плана прогонов обязано оставаться в перечне: иначе «проверок стало меньше» прячется
    молча, а вместе с ним исчезает и поведенческая половина правил планировщика.
    """
    assert len(SLICE_TEST_FILES) >= MIN_SLICE_TEST_FILES, (
        f"файлов проверок срезов {len(SLICE_TEST_FILES)}, а граница {MIN_SLICE_TEST_FILES}: снятый"
        " файл проверок красит CI ещё и числом (`ADR-088` п. 8)"
    )
    unique_files = set(SLICE_TEST_FILES)
    assert (
        len(unique_files) == SLICE_TEST_FILES_COUNT
    ), "перечень файлов проверок срезов содержит дубль"
    absent = sorted(str(path.relative_to(ROOT)) for path in SLICE_TEST_FILES if not path.exists())
    assert not absent, f"файла проверок среза нет на диске: {absent}"
    assert PLANNER_TEST_FILE in {
        path.name for path in SLICE_TEST_FILES
    }, f"файл проверок плана прогонов `{PLANNER_TEST_FILE}` выпал из перечня файлов среза"


def adr_088_boundary_section_lines() -> list[str]:
    """Строки раздела границ `ADR-088`: от его заголовка до следующего заголовка."""
    lines = ADR_088.read_text(encoding="utf-8").splitlines()
    start: int | None = None
    for number, line in enumerate(lines):
        if line.startswith("## ") and ADR_088_BOUNDARY_SECTION in line:
            start = number + 1
            break
    if start is None:
        raise AssertionError(
            f"в оформлении `ADR-088` нет раздела `{ADR_088_BOUNDARY_SECTION}` с таблицей границ"
        )
    for number in range(start, len(lines)):
        if lines[number].startswith("## "):
            return lines[start:number]
    return lines[start:]


def adr_088_boundary_rows() -> dict[str, int]:
    """Строки таблицы границ вида ``| `ИМЯ` | ЧИСЛО | … |`` — только внутри своего раздела."""
    rows: dict[str, int] = {}
    for line in adr_088_boundary_section_lines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        name = cells[0].strip("`")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", name):
            continue
        try:
            rows[name] = int(cells[1])
        except ValueError:
            continue
    return rows


def floor_names_088_in_probe() -> set[str]:
    """Имена границ, перечисленные в `FLOOR_FORMS_088` (AST: граница литералом — отказ)."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(__file__))
    found: set[str] = set()
    for node in ast.walk(tree):
        targets: list[ast.expr]
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and target.id == "FLOOR_FORMS_088":
                if not isinstance(value, ast.Tuple):
                    raise AssertionError("FLOOR_FORMS_088 обязан быть кортежем")
                for element in value.elts:
                    assert isinstance(element, ast.Name), (
                        "граница в FLOOR_FORMS_088 записана литералом: проверка перестала читать "
                        "число из имени"
                    )
                    found.add(element.id)
    return found


def test_границы_планировщика_сверяются_с_таблицей_оформления_без_литералов() -> None:
    """Число каждой границы читается таблицей `ADR-088`; литералы границы запрещены.

    Приём тот же, что у гейта `ADR-087`: строка снята, число в строке подменено, имя строки
    выдумано — всё это красит голову. Числа закрытых перечней выводятся из самих перечней,
    поэтому усохший перечень (например `GRID_REFUSAL_REASONS` без одной причины) расходится с
    оформлением и красит ещё и пробу достижимости.
    """
    rows = adr_088_boundary_rows()
    expected = {
        "MIN_PLANNER_CONTROL_WORDS": MIN_PLANNER_CONTROL_WORDS,
        "PLANNER_CONTROL_WORDS_COUNT": PLANNER_CONTROL_WORDS_COUNT,
        "MIN_PLANNER_RAISES": MIN_PLANNER_RAISES,
        "MIN_PLANNER_GUARD_MARKS": MIN_PLANNER_GUARD_MARKS,
        "PLANNER_GUARD_MARKS_COUNT": PLANNER_GUARD_MARKS_COUNT,
        "GRID_REFUSAL_REASON_COUNT": GRID_REFUSAL_REASON_COUNT,
        "SEGMENT_ROLE_COUNT": SEGMENT_ROLE_COUNT,
        "SEGMENT_SUMMARY_KEY_COUNT": SEGMENT_SUMMARY_KEY_COUNT,
        "HOLE_COUNT_KEY_COUNT": HOLE_COUNT_KEY_COUNT,
        "LABEL_DELIMITER_COUNT": LABEL_DELIMITER_COUNT,
        "BANNED_IMPORT_ROOT_COUNT": BANNED_IMPORT_ROOT_COUNT,
        "FORBIDDEN_CALL_COUNT": FORBIDDEN_CALL_COUNT,
        "OPTIMIZER_CALL_COUNT": OPTIMIZER_CALL_COUNT,
        "NUMBER_OWNER_COUNT": NUMBER_OWNER_COUNT,
        "GRID_REFUSAL_OWNER_COUNT": GRID_REFUSAL_OWNER_COUNT,
        "ALLOWED_LITERAL_COUNT": ALLOWED_LITERAL_COUNT,
        "MIN_SLICE_TEST_FILES": MIN_SLICE_TEST_FILES,
        "SLICE_TEST_FILES_COUNT": SLICE_TEST_FILES_COUNT,
    }
    missing = sorted(set(expected) - set(rows))
    assert not missing, f"строки границ пропали из таблицы оформления: {missing}"
    for name, value in expected.items():
        assert (
            rows[name] == value
        ), f"строка `{name}`: оформление ждёт {rows[name]}, а код даёт {value}"
    extra = set(rows) - set(expected)
    assert extra <= set(ADR_088_TABLE_EXCLUSIVE_ROWS), (
        "строки таблицы границ назвать нечем: "
        f"{sorted(extra - set(ADR_088_TABLE_EXCLUSIVE_ROWS))}"
    )
    assert set(rows) == set(expected) | set(ADR_088_TABLE_EXCLUSIVE_ROWS), (
        "таблица границ разошлась с закрытым перечнем строк: "
        f"{sorted(set(rows) ^ (set(expected) | set(ADR_088_TABLE_EXCLUSIVE_ROWS)))}"
    )
    assert len(rows) == len(expected) + len(ADR_088_TABLE_EXCLUSIVE_ROWS)
    assert floor_names_088_in_probe() == set(expected)
    assert len(FLOOR_FORMS_088) == len(expected)


def test_ADR_088_называет_прочтения_и_границы_этого_среЗА() -> None:  # рифма с гейтами 057…063
    """Оформление обязано назвать каждое прочтение среза и не объявлять лишнего носителя."""
    assert ADR_088.exists(), "оформление среза `T-505 R3` не найдено"
    text = ADR_088.read_text(encoding="utf-8")
    marks = (
        "ADR-088",
        "T-505",
        "`R3`",
        "ADR-086",
        "ADR-080",
        "ADR-061",
        "ADR-056",
        "ADR-051",
        "ADR-077",
        "§11.3",
        "packages/backtest/run_planner.py",
        "tests/unit/test_backtest_run_planner.py",
        "tests/contract/test_backtest_engine_contract.py",
        "tests/unit/backtest_rows.py",
        "coverage_range_absent",
        "span_not_multiple_of_interval",
        "row_count_diverged_from_grid",
        "gap_endpoint_outside_coverage",
        "gap_step_diverged_from_moments",
        "gaps_overlap",
        "gap_after_is_not_next_bar",
        "GRID_REFUSAL_REASONS",
        "PLANNER_CONTROL_WORDS",
        "declared_range_of",
        "DeclaredGrid",
        "PlannedSegment",
        "boundary_gap",
        "gaps_inside",
        "hole_explanation",
        "row_holes",
        "inside_segments",
        "on_boundaries",
        "uncovered_tail",
        "PLAN_TIME_NOTE",
        "MEMORY_BUDGET_NOTE",
        "MIN_STRESS_PERIODS",
        "MIN_WALK_FORWARD_WINDOWS",
        "walk_forward_split",
        "grid_points",
        "random_points",
        "SearchBudget",
        "StressPeriod",
        "WINDOW_ROLES",
        "LAYER_CONCURRENCY",
        "run_bars",
        "T-205",
        "T-206",
        "0008",
        "0009",
    )
    absent = [mark for mark in marks if mark not in text]
    assert not absent, f"ADR-088 не называет: {absent}"

    thin = [
        mark
        for mark in (
            "packages/backtest/run_planner.py",
            "tests/unit/test_backtest_run_planner.py",
            "tests/contract/test_backtest_engine_contract.py",
            "GRID_REFUSAL_REASONS",
            "PLANNER_CONTROL_WORDS",
            "declared_range_of",
            "boundary_gap",
            "hole_explanation",
            "PLAN_TIME_NOTE",
            "MEMORY_BUDGET_NOTE",
            "MIN_STRESS_PERIODS",
            "ADR-086",
            "ADR-080",
            "ADR-088",
            "§11.3",
        )
        if text.count(mark) < ADR_088_MARKER_MENTIONS
    ]
    assert not thin, (
        f"ADR-088 называет ядро реже, чем {ADR_088_MARKER_MENTIONS} раза: {thin} — прочтение или "
        "граница среза держатся одним абзацем, который можно снять без отказа"
    )

    # Планировщик не объявляет ни таблицы, ни ревизии, ни страницы: оформление вправе назвать
    # остаток словами, но не вправе объявить носитель сделанным (`ADR-080` п. 9, `ADR-086` п. 9).
    for forbidden in ("таблица `run_plans`", "ревизия `0009` заведена", "страница заведена"):
        assert forbidden not in text, f"оформление объявляет несделанный носитель: {forbidden}"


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


# --- архив ряда датасета (`ADR-089`, срез `T-501 R2`) ------------------------------------


def archive_defs() -> dict[str, ast.FunctionDef]:
    """Функции верхнего уровня носителя датасетов (`ADR-089`)."""
    module = tree(DATASET_CARRIER_SOURCE)
    return {node.name: node for node in module.body if isinstance(node, ast.FunctionDef)}


def archive_class(name: str) -> ast.ClassDef:
    for node in tree(DATASET_CARRIER_SOURCE).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"в носителе датасетов нет класса {name}")


def archive_callee(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def referenced_names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def referenced_attrs(node: ast.AST) -> set[str]:
    return {item.attr for item in ast.walk(node) if isinstance(item, ast.Attribute)}


def string_constants(node: ast.AST) -> list[str]:
    return [
        item.value
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    ]


def archive_floor_rows() -> dict[str, int]:
    """Строки таблицы границ `ADR-089`: имя строки — имя константы гейта."""
    return {
        "ARCHIVE_REFUSAL_WORDS_COUNT": ARCHIVE_REFUSAL_WORDS_COUNT,
        "MIN_ARCHIVE_REFUSAL_CALLS": MIN_ARCHIVE_REFUSAL_CALLS,
        "ARCHIVE_FUNCTIONS_COUNT": ARCHIVE_FUNCTIONS_COUNT,
        "MIN_ARCHIVE_SUM_FIELDS": MIN_ARCHIVE_SUM_FIELDS,
        "MIN_CANONICAL_LINE_CALLERS": MIN_CANONICAL_LINE_CALLERS,
        "MIN_CATALOG_ARCHIVE_NOTES": MIN_CATALOG_ARCHIVE_NOTES,
        "MIN_DATASET_UNIT_TESTS": MIN_DATASET_UNIT_TESTS,
        "MIN_ARCHIVE_UNIT_TESTS": MIN_ARCHIVE_UNIT_TESTS,
        "MIN_DATASET_RAISES": MIN_DATASET_RAISES,
        "DATASET_GUARD_MARKS_COUNT": DATASET_GUARD_MARKS_COUNT,
        "MIN_DATASET_GUARD_MARKS": MIN_DATASET_GUARD_MARKS,
        "MIN_DATASET_GUARD_CONDITIONS": MIN_DATASET_GUARD_CONDITIONS,
        "MIN_DATASET_GUARD_CALLS": MIN_DATASET_GUARD_CALLS,
        "MIN_DATASET_WORD_LOCKS": MIN_DATASET_WORD_LOCKS,
        "MIN_DATASET_HALF_WORDS": MIN_DATASET_HALF_WORDS,
        "MIN_DATASET_NUMBER_LOCKS": MIN_DATASET_NUMBER_LOCKS,
        "MIN_SLICE_TEST_NAMES_089": MIN_SLICE_TEST_NAMES_089,
        "MIN_DATASET_DOC_MARKS": MIN_DATASET_DOC_MARKS,
    }


def test_имя_архива_ряда_называет_сумму_и_не_имеет_второй_грамматики() -> None:
    """Имя архива — сумма ряда, разобранная той же грамматикой отпечатка, что и суммы манифеста.

    Второй длины отпечатка и второго разбора имени в пакете быть не может: иначе писатель и
    читатель сошлись бы по имени файла, а не по сумме (`ADR-089` п. 2).
    """
    defs = archive_defs()
    undefined = sorted(name for name in ARCHIVE_FUNCTIONS if name not in defs)
    assert not undefined, f"функций архива ряда в носителе нет: {undefined}"

    marks = set(ARCHIVE_REFUSAL_WORD_NAMES) | {
        "ROWS_ARCHIVE_REFUSALS",
        "ROWS_ARCHIVE_PREFIX",
        "ROWS_ARCHIVE_SUFFIX",
        "_archive_refusal",
        "_require_archive_name",
        "_rows_archive_entries",
        "rows_archive_checksum",
    }
    users = {name for name, node in defs.items() if referenced_names(node) & marks}
    outside = sorted(users - set(ARCHIVE_FUNCTIONS))
    assert (
        not outside
    ), f"функции, говорящие языком архива ряда, не названы перечнем гейта: {outside}"

    for name in ("_require_archive_name", "rows_archive_name"):
        callees = {archive_callee(call) for call in direct_calls(defs[name])}
        assert "_require_hex" in callees, (
            f"{name} не проверяет отпечаток имени общим `_require_hex`: в пакете появляется"
            " вторая грамматика отпечатка"
        )
        names = referenced_names(defs[name])
        assert (
            "ROWS_ARCHIVE_PREFIX" in names
        ), f"{name} не держит начало грамматики имени константой префикса"
        assert (
            "ROWS_ARCHIVE_SUFFIX" in names
        ), f"{name} не держит конец грамматики имени константой суффикса"

    reader = defs["read_rows_archive"]
    declared_comparisons = [
        node
        for node in ast.walk(reader)
        if isinstance(node, ast.Compare)
        and isinstance(node.left, ast.Name)
        and node.left.id == "declared"
    ]
    assert declared_comparisons, (
        "читатель архива не сверяет сумму, объявленную именем, с суммой манифеста: архив другого"
        " датасета выглядел бы рядом этого"
    )
    assert "ARCHIVE_NOT_DECLARED" in referenced_names(
        reader
    ), "расхождение суммы имени и суммы манифеста не называется своим словом"

    built = [
        call
        for call in ast.walk(reader)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "DatasetRowsArchive"
    ]
    assert len(built) == 1, "читатель архива собирает прочитанное значение не одним конструктором"
    keywords = {str(keyword.arg) for keyword in built[0].keywords}
    sums = {name for name in keywords if name.endswith("_sha256")}
    assert (
        len(sums) >= MIN_ARCHIVE_SUM_FIELDS
    ), f"в прочитанном значении поля суммы {sorted(sums)}: один из трёх счётов убрали"
    assert keywords == {
        "dataset_uid",
        "rows_sha256",
        "stream_sha256",
        "values_sha256",
        "line_count",
        "rows",
    }, f"прочитанное значение архива разошлось с перечнем полей: {sorted(keywords)}"

    guard_methods = [
        node
        for node in archive_class("DatasetRowsArchive").body
        if isinstance(node, ast.FunctionDef) and node.name == "__post_init__"
    ]
    assert len(guard_methods) == 1, "у прочитанного значения архива нет стража целостности"
    guarded_attrs = referenced_attrs(guard_methods[0])
    guarded_words = set(string_constants(guard_methods[0]))
    for field in ("line_count", "rows", "dataset_uid"):
        assert field in guarded_attrs, f"страж значения не сверяет поле {field}: расхождение молчит"
    for field in ("rows_sha256", "stream_sha256", "values_sha256"):
        assert (
            field in guarded_words
        ), f"страж значения не сверяет счёт {field}: один из трёх счётов исключён из охраны"

    assert (
        ("instrument_uid", *datasets.CANDLE_FIELD_NAMES) == datasets.ROWS_LINE_KEYS
    ), "ключи строки архива разошлись с полями свечи: второй перечень полей завёлся бы молча"
    separate = {"interval", "ts", "volume", "is_complete"}
    assert (
        set(datasets.PRICE_FIELD_NAMES) & separate == set()
    ), "ценовые поля пересекаются с полями, у которых свой разбор: строка читалась бы дважды"
    assert set(datasets.PRICE_FIELD_NAMES) | separate == set(
        datasets.CANDLE_FIELD_NAMES
    ), "объединение ценовых полей и полей с отдельным разбором не равно полям свечи"


def test_ряд_пишется_канонической_строкой_и_атомарно_а_читается_байтами() -> None:
    """Каноническая строка одна, публикация — временное имя и переименование, чтение — байты.

    Текстовый режим чтения переводит разделители, и счёт по байтам файла перестал бы быть
    независимым: переписанный поток выглядел бы каноническим (`ADR-089` п. 4). Отказ обязан
    предшествовать записи: иначе под тем же идентификатором лёг бы ряд, которого манифест никогда
    не объявлял.
    """
    defs = archive_defs()
    callers = sorted(
        name
        for name, node in defs.items()
        if any(archive_callee(call) == "_canonical_line" for call in direct_calls(node))
    )
    assert callers == sorted(["rows_sha256", "write_rows_archive"]), (
        f"каноническую строку ряда собирают {callers}: второй писатель строки разошёлся бы с"
        " суммой манифеста"
    )
    assert len(callers) >= MIN_CANONICAL_LINE_CALLERS
    for name in callers:
        bypass = {"_canonical", "_row_payload"} & {
            archive_callee(call) for call in direct_calls(defs[name])
        }
        assert not bypass, (
            f"{name} собирает материал суммы в обход `_canonical_line`: второй каноники строки"
            f" быть не может ({sorted(bypass)})"
        )

    for name in ("rows_sha256", "write_rows_archive"):
        sorts = [
            call
            for call in ast.walk(defs[name])
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "sorted"
        ]
        assert sorts, f"{name} не сортирует ряд: материал суммы и тело архива разошлись бы порядком"
        for call in sorts:
            key = next((kw.value for kw in call.keywords if kw.arg == "key"), None)
            assert isinstance(
                key, ast.Name
            ), f"{name}: сортировка ряда в сумме и у писателя осталась бы без общего ключа"
            assert key.id == "_row_sort_key", (
                f"{name}: ряд сортируется не общим ключом `_row_sort_key` — счёт по байтам файла"
                " перестал бы держать порядок строк, и переставленный ряд выглядел бы целым"
            )

    writer = defs["write_rows_archive"]
    writes = [
        call
        for call in ast.walk(writer)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "write_text"
    ]
    assert len(writes) == 1, "писатель архива ряда пишет файл не одним обращением"
    keywords = {keyword.arg: keyword.value for keyword in writes[0].keywords}
    newline = keywords.get("newline")
    assert isinstance(
        newline, ast.Constant
    ), "запись архива ряда не фиксирует перевод строки знаком `\\n`"
    assert newline.value == "\n", (
        "запись архива ряда не фиксирует перевод строки знаком `\\n`: на windows файл ряда"
        " состоял бы из перевода системы, а счёт по байтам перестал бы совпадать с материалом суммы"
    )
    encoding = keywords.get("encoding")
    assert isinstance(encoding, ast.Constant), "запись архива ряда не называет кодировку записи"
    assert encoding.value == "utf-8", "запись архива ряда не называет единственную кодировку ряда"
    replaces = [
        call
        for call in ast.walk(writer)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "replace"
    ]
    assert len(replaces) == 1, "публикация архива ряда не делает ровно одного переименования"
    assert (
        writes[0].lineno < replaces[0].lineno
    ), "переименование предшествует записи: под итоговым именем оказался бы пустой файл"
    raises = sorted(node.lineno for node in ast.walk(writer) if isinstance(node, ast.Raise))
    assert raises, "писатель архива ряда не поднимает ни одного отказа"
    assert (
        raises[0] < writes[0].lineno
    ), "писатель архива не отказывает до обращения к файловой системе"
    callees = {archive_callee(call) for call in direct_calls(writer)}
    for needed in ("verify_rows", "interval_lengths_of", "read_manifest", "rows_archive_name"):
        assert needed in callees, f"писатель архива не зовёт {needed}: сверка ряда или имя теряются"

    halves = sum(
        1
        for node in ast.walk(writer)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "unlink"
    )
    handled = sum(
        1
        for trial in ast.walk(writer)
        if isinstance(trial, ast.Try)
        and any(
            isinstance(item.type, ast.Name) and item.type.id == "OSError" for item in trial.handlers
        )
        for node in ast.walk(trial)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "unlink"
    )
    assert halves >= 1, "писатель архива не снимает временный файл после отказа файловой системы"
    assert handled == halves, (
        "писатель архива снимает временный файл вне ветви отказа файловой системы: половина"
        " публикации осталась бы в каталоге без причины"
    )

    reader = defs["read_rows_archive"]
    attrs = referenced_attrs(reader)
    assert (
        "read_bytes" in attrs
    ), "читатель архива не читает байты: счёт по потоку файла перестал бы быть независимым"
    assert "read_text" not in attrs, (
        "читатель архива ряда использует текстовый режим: перевод разделителей скрыл бы переписанный"
        " поток"
    )
    assert "decode" in attrs, "читатель архива не называет кодировку прочитанных байтов"
    callees = {archive_callee(call) for call in direct_calls(reader)}
    assert "rows_sha256" in callees, (
        "счёт по разобранным значениям считается не общей суммой слоя: третий счёт архива"
        " отличался бы от суммы манифеста способом подсчёта"
    )
    assert "sha256" in attrs, "счёт по байтам файла в читателе архива не вычисляется"
    for word in ("ARCHIVE_STREAM_NOT_CANONICAL", "ARCHIVE_VALUES_DIVERGED", "ARCHIVE_LINES_DIFFER"):
        assert word in referenced_names(reader), f"расхождение архива не называется словом {word}"


def test_отказные_слова_архива_ряда_замкнуты_употреблены_и_не_смешиваются() -> None:
    """Перечень отказных слов архива закрыт в обе стороны и не пересекается с вердиктами.

    Слоевое отказное слово вне перечня — отказ самого гейта (`_archive_refusal`), а слово,
    объявленное и не употреблённое, означает снятую находку: её отсутствие в поведении неотличимо
    от снятой проверки (`ADR-089` п. 6).
    """
    assert set(datasets.ROWS_ARCHIVE_REFUSALS) == set(ARCHIVE_REFUSAL_WORDS_EXPECTED), (
        "перечень отказных слов архива разошёлся с контрактом: "
        f"{set(datasets.ROWS_ARCHIVE_REFUSALS) ^ set(ARCHIVE_REFUSAL_WORDS_EXPECTED)}"
    )
    declared = {
        value
        for name in module_constants(DATASET_CARRIER_SOURCE)
        for value in [getattr(datasets, name)]
        if isinstance(value, str) and value.startswith("archive_")
    }
    extra = sorted(declared - set(ARCHIVE_REFUSAL_WORDS_EXPECTED))
    assert not extra, f"слой называет отказными словами архива неперечисленное: {extra}"

    defs = archive_defs()
    used = {
        name
        for node in defs.values()
        for name in referenced_names(node)
        if name in ARCHIVE_REFUSAL_WORD_NAMES
    }
    unused = sorted(set(ARCHIVE_REFUSAL_WORD_NAMES) - used)
    assert not unused, f"отказные слова объявлены и не употреблены — находка снята молча: {unused}"

    refusal_calls = sum(
        1
        for node in defs.values()
        for call in direct_calls(node)
        if archive_callee(call) == "_archive_refusal"
    )
    assert refusal_calls >= MIN_ARCHIVE_REFUSAL_CALLS, (
        f"вызовов отказного конструктора {refusal_calls}, а граница {MIN_ARCHIVE_REFUSAL_CALLS}:"
        " снятая находка архива не красит CI"
    )

    guard = defs["_archive_refusal"]
    checks = [
        node
        for node in ast.walk(guard)
        if isinstance(node, ast.Compare)
        and any(operator.__class__ is ast.NotIn for operator in node.ops)
    ]
    assert checks, "отказный конструктор не проверяет слово закрытым перечнем"
    assert "ROWS_ARCHIVE_REFUSALS" in referenced_names(
        guard
    ), "страж отказного слова читает не закрытый перечень слоя"
    assert any(
        isinstance(node, ast.Raise) for node in ast.walk(guard)
    ), "отказный конструктор не поднимает отказ на слове вне перечня"

    vocabularies = (
        datasets.DATASET_ROWS_VERDICTS,
        datasets.DATASET_REFERENCE_VERDICTS,
        datasets.DATASET_HALF_NAMES,
        datasets.MANIFEST_KEYS,
        datasets.MANIFEST_CHECKSUM_KEYS,
        datasets.ROWS_LINE_KEYS,
        warnings_layer.PRODUCTION_USE_VERDICTS,
        run_catalog.REPRO_VERDICTS,
        warnings_layer.WARNING_VERDICTS,
        warnings_layer.WARNING_CODES,
    )
    for vocabulary in vocabularies:
        overlap = set(ARCHIVE_REFUSAL_WORDS_EXPECTED) & set(vocabulary)
        assert not overlap, f"словарь отказов архива пересекается со словарём {sorted(overlap)}"
    for word in ARCHIVE_REFUSAL_WORDS_EXPECTED:
        assert word.startswith("archive_"), f"отказное слово архива названо вне префикса: {word}"


def test_каталог_датасетов_докладывает_аномалии_ряда_своим_словом() -> None:
    """Чтение каталога называет находки ряда, а не пропускает их: усечённая история — отказ.

    Два архива, недописанная публикация, посторонний файл и чужая сумма в имени — четыре разных
    утверждения (`ADR-089` п. 7), и каждое держится текстом находки.
    """
    catalog = archive_defs()["catalog_manifests"]
    text = " ".join(string_constants(catalog))
    missing = [note for note in ARCHIVE_CATALOG_NOTES if note not in text]
    assert not missing, f"каталог датасетов не называет находки ряда: {missing}"

    callees = [archive_callee(call) for call in direct_calls(catalog)]
    assert callees.count("rows_archive_checksum") >= 2, (
        "каталог отличает архив ряда от постороннего файла меньше чем двумя обращениями к"
        " классификатору имени"
    )
    assert (
        "rows_archive_name" in callees
    ), "каталог не сверяет имя архива с суммой манифеста: ряд другого датасета молчит"
    assert "ROWS_ARCHIVE_PART_FILE_NAME" in referenced_names(
        catalog
    ), "каталог не различает недописанную публикацию ряда и посторонний файл"
    over_one = [
        node
        for node in ast.walk(catalog)
        if isinstance(node, ast.Compare)
        and len(node.ops) == 1
        and isinstance(node.ops[0], ast.Gt)
        and isinstance(node.comparators[0], ast.Constant)
        and node.comparators[0].value == 1
    ]
    assert over_one, "каталог не отвергает больше одного архива ряда в каталоге датасета"


def test_проверки_носителя_датасетов_не_становятся_меньше() -> None:
    """Число проверок файла носителя и число проверок архива ряда держатся полами.

    Поведенческая проверка, снятая с глаз долой, сама CI не красит — это та же названная граница,
    что `MIN_SLICE_TEST_FILES` (`ADR-088` п. 9). Поэтому числа держатся полом, а замеры названы
    таблицей `ADR-089` п. 8.
    """
    assert (
        DATASET_TEST_FILE in SLICE_TEST_FILES
    ), "файл проверок носителя датасетов выпал из перечня файлов срезов"
    source = DATASET_TEST_FILE.read_text(encoding="utf-8")
    body = ast.parse(source, filename=str(DATASET_TEST_FILE))
    tests = [
        node
        for node in body.body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    ]
    assert (
        len(tests) >= MIN_DATASET_UNIT_TESTS
    ), f"проверок в файле носителя {len(tests)}, а граница {MIN_DATASET_UNIT_TESTS}"
    archive_tests = [
        node for node in tests if any(name in ast.dump(node) for name in ARCHIVE_API_NAMES)
    ]
    assert len(archive_tests) >= MIN_ARCHIVE_UNIT_TESTS, (
        f"проверок архива ряда {len(archive_tests)}, а граница {MIN_ARCHIVE_UNIT_TESTS}: снятая"
        " проверка архива выглядела бы «архива больше не проверяют»"
    )
    for name in ARCHIVE_API_NAMES:
        assert name in source, f"файл проверок больше не держит API архива {name}"


def adr_089_boundary_section_lines() -> list[str]:
    """Строки раздела границ `ADR-089`: от его заголовка до следующего заголовка."""
    lines = ADR_089.read_text(encoding="utf-8").splitlines()
    start: int | None = None
    for number, line in enumerate(lines):
        if line.startswith("## ") and ADR_089_BOUNDARY_SECTION in line:
            start = number + 1
            break
    if start is None:
        raise AssertionError(
            f"в оформлении `ADR-089` нет раздела `{ADR_089_BOUNDARY_SECTION}` с таблицей границ"
        )
    for number in range(start, len(lines)):
        if lines[number].startswith("## "):
            return lines[start:number]
    return lines[start:]


def adr_089_boundary_rows() -> dict[str, int]:
    """Строки таблицы границ вида ``| `ИМЯ` | ЧИСЛО | … |`` — только внутри своего раздела."""
    rows: dict[str, int] = {}
    for line in adr_089_boundary_section_lines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        name = cells[0].strip("`")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", name):
            continue
        try:
            rows[name] = int(cells[1])
        except ValueError:
            continue
    return rows


def floor_names_089_in_probe() -> set[str]:
    """Имена границ, перечисленные в `FLOOR_FORMS_089` (AST: граница литералом — отказ)."""
    module = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(__file__))
    found: set[str] = set()
    for node in ast.walk(module):
        targets: list[ast.expr]
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and target.id == "FLOOR_FORMS_089":
                if not isinstance(value, ast.Tuple):
                    raise AssertionError("FLOOR_FORMS_089 обязан быть кортежем")
                for element in value.elts:
                    assert isinstance(element, ast.Name), (
                        "граница в FLOOR_FORMS_089 записана литералом: проверка перестала читать"
                        " число из имени"
                    )
                    found.add(element.id)
    return found


def test_границы_архива_ряда_сверяются_с_таблицей_оформления_без_литералов() -> None:
    """Число каждой границы читается таблицей `ADR-089`; литералы границы запрещены."""
    rows = adr_089_boundary_rows()
    expected = archive_floor_rows()
    missing = sorted(set(expected) - set(rows))
    assert not missing, f"строки границ пропали из таблицы оформления: {missing}"
    for name, value in expected.items():
        assert (
            rows[name] == value
        ), f"строка `{name}`: оформление ждёт {rows[name]}, а код даёт {value}"
    extra = sorted(set(rows) - set(expected))
    assert not extra, f"строки таблицы границ назвать нечем: {extra}"
    assert len(rows) == len(expected)
    assert floor_names_089_in_probe() == set(expected)
    assert len(FLOOR_FORMS_089) == len(expected)


def test_ADR_089_называет_прочтения_и_границы_этого_среЗА() -> None:
    """Оформление обязано назвать каждое прочтение среза и не объять лишнего носителя.

    Индивидуальные полы отметок (реестры `ADR_089_MARKER_FLOORS` и `ADR_089_HONESTY_FLOORS`)
    пришли из матрицы подмен документов: прежний общий пол «не реже двух раз» пропускал снятую
    ссылку, если то же слово стояло в документе ещё раз (`ADR-089` раздел 13).
    """
    assert ADR_089.exists(), "оформление среза `T-501 R2` не найдено"
    text = ADR_089.read_text(encoding="utf-8")
    registry = tuple(ADR_089_MARKER_FLOORS) + tuple(ADR_089_HONESTY_FLOORS)
    thin = [
        f"{mark!r}: стоит {text.count(mark)} раз, пол {floor}"
        for mark, floor in registry
        if text.count(mark) < floor
    ]
    assert not thin, f"прочтения и остаток среза названы в оформлении реже пола: {thin}"

    rows = adr_089_boundary_rows()
    untabled = sorted(set(archive_floor_rows()) - set(rows))
    assert not untabled, f"границы не читаются таблицей оформления: {untabled}"

    assert "Матрица подмен исходного кода носителя снята" in text, (
        "оформление перестаёт называть снятую матрицу подмен исходного кода носителя: находки"
        " матрицы выглядели бы неснятыми"
    )


# --- матрица подмен исходного кода носителя (`ADR-089` раздел 13) ---------------------------


def carrier_guard_conditions() -> dict[str, int]:
    """Условия ветвей отказа носителя: текст условия → сколько таких ветвей в дереве.

    Ветвью отказа считается `if`, внутри которого слой отказывает (`raise`): знак ветви — это
    текст её условия, разобранной тем же `ast.unparse`, которым гейт читает дерево.
    """
    counts: dict[str, int] = {}
    for node in ast.walk(tree(DATASET_CARRIER_SOURCE)):
        if isinstance(node, ast.If) and any(isinstance(item, ast.Raise) for item in ast.walk(node)):
            key = ast.unparse(node.test)
            counts[key] = counts.get(key, 0) + 1
    return counts


def carrier_call_sites() -> dict[str, int]:
    """Точки вызова контроля в носителе: имя вызывающего символа → число точек вызова."""
    sites = {name: 0 for name in DATASET_GUARD_CALLS}
    for node in ast.walk(tree(DATASET_CARRIER_SOURCE)):
        if not isinstance(node, ast.Call):
            continue
        name = archive_callee(node)
        if name in sites:
            sites[name] += 1
    return sites


def carrier_literal_values() -> dict[str, object]:
    """Значения констант верхнего уровня носителя, разобранные из дерева (только литералы)."""
    values: dict[str, object] = {}
    for node in tree(DATASET_CARRIER_SOURCE).body:
        targets: list[ast.expr]
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        else:
            continue
        if value is None:
            continue
        try:
            literal = ast.literal_eval(value)
        except ValueError:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                values[target.id] = literal
    return values


def test_ветвей_отказа_носителя_датасетов_меньше_не_становится() -> None:
    """Ветвей отказа в носителе не меньше замера: снятая ветвь — молча снятая проверка.

    Матрица нашла, что из 125 ветвей отказа носителя 29 можно снять (`raise` → `pass`), и набор
    проверок остаётся зелёным: слой перестаёт отказывать, а CI об этом молчит. Пол стоит ровно
    на замере, потому что «одну ветвь можно снять» — это и есть находка, а не допуск
    (`ADR-089` раздел 13).
    """
    raises = sum(
        1 for node in ast.walk(tree(DATASET_CARRIER_SOURCE)) if isinstance(node, ast.Raise)
    )
    assert raises >= MIN_DATASET_RAISES, (
        f"ветвей отказа в носителе {raises}, а граница {MIN_DATASET_RAISES}: снятая ветвь отказа "
        "означает, что слой больше не отказывает там, где обязан, и молча принимает испорченное"
    )


def test_каждая_контролирующая_ветвь_носителя_названа_своим_знаком() -> None:
    """Условия найденных матрицей контролируемых ветвей обязаны стоять в дереве без изменений.

    Оператор, связка или число внутри такой ветви — часть правила: подмена (`>=` вместо `>`,
    `or` вместо `and`, `0` вместо `1`) переводит ветвь в другую ветвь, и знак перестаётся
    читаться. Закрытый перечень знаков и его пол не дают спрятать это молчанием
    (`ADR-089` раздел 13).

    Вторую половину находки держит счёт **вхождений**: у знака в носителе может быть две точки
    (защита каталога датасета написана дважды), и ослабление связки в одной из них вторую
    половину знака не убирает — поэтому суммарное число вхождений знаков тоже стоит полом
    (`MIN_DATASET_GUARD_CONDITIONS`).
    """
    guards = carrier_guard_conditions()
    absent = sorted(mark for mark in DATASET_GUARD_MARKS if not guards.get(mark))
    assert not absent, (
        "условия контролируемых ветвей больше не стоят в дереве носителя своим текстом: "
        f"{absent}"
    )
    assert DATASET_GUARD_MARKS_COUNT >= MIN_DATASET_GUARD_MARKS, (
        f"знаков контролируемых ветвей {DATASET_GUARD_MARKS_COUNT}, а граница "
        f"{MIN_DATASET_GUARD_MARKS}: перечень сокращён, и найденная матрицей ветвь снова"
        "остаётся без знака"
    )
    assert (
        len(DATASET_GUARD_MARKS) == DATASET_GUARD_MARKS_COUNT
    ), "размер перечня знаков и его счёт различаются: перечнем играют мимо замера"
    occurrences = sum(guards[mark] for mark in DATASET_GUARD_MARKS)
    assert occurrences >= MIN_DATASET_GUARD_CONDITIONS, (
        f"вхождений знаков контролируемых ветвей {occurrences}, а граница "
        f"{MIN_DATASET_GUARD_CONDITIONS}: у одной из двух одинаковых защит каталога ослаблена "
        "связка (или снята одна копия ветви) — вторая копия того же условия этого не прячет"
    )
    ordinary = {
        ast.unparse(node.test)
        for node in ast.walk(tree(DATASET_CARRIER_SOURCE))
        if isinstance(node, ast.If)
    }
    outside = sorted(mark for mark in DATASET_GUARD_MARKS if mark not in ordinary)
    assert not outside, f"знак ветви не является условием ветви носителя: {outside}"


def test_вызовов_контроля_носителя_датасетов_меньше_не_становится() -> None:
    """Каждое имя контроля живёт в носителе, а общих точек вызова не меньше замера.

    Снятие вызова `_require_keys`/`_check_moment`/`unlink` ничего не меняет в перечнях и полях,
    поэтому перечни его не видят: их видит только счёт точек вызова (`ADR-089` раздел 13).
    """
    sites = carrier_call_sites()
    carrier_tree = tree(DATASET_CARRIER_SOURCE)
    grid_calls = [
        node
        for node in ast.walk(carrier_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_check_grid"
    ]
    assert len(grid_calls) == 1, (
        "точка вызова проверки сетки одна по замолвленной мере, и иначе утверждение о том, что её"
        f" значение возврата не читается, перестает быть замером: {len(grid_calls)}"
    )
    parents = {
        id(child): node for node in ast.walk(carrier_tree) for child in ast.iter_child_nodes(node)
    }
    assert isinstance(parents[id(grid_calls[0])], ast.Expr), (
        "значение возврата проверки сетки читается вызовом: эквивалентность `return 1` для ряда"
        " из одного бара больше не эквивалентность и её надо переснимать"
    )
    silent = sorted(name for name, count in sites.items() if count == 0)
    assert not silent, f"контроля с таким именем в носителе больше нет: {silent}"
    total = sum(sites.values())
    assert total >= MIN_DATASET_GUARD_CALLS, (
        f"точек вызова контроля в носителе {total}, а граница {MIN_DATASET_GUARD_CALLS}: один"
        " вызов снят, и проверка молча исчезла из слоя, оставив перечни нетронутыми"
    )


def test_слов_и_чисел_носителя_датасетов_подменено_не_было() -> None:
    """Слова имён файлов, слов вердиктов, имён половин и чисел границ заперты значениями.

    Подменённое слово читается слоем сам с собой и потому не видно поведением: имена обязаны быть
    названы гейтом числами (`ADR-089` раздел 13, приём `ADR-085` с реестром слов строки).
    """
    values = carrier_literal_values()
    wrong: list[str] = []
    for name, expected in DATASET_LOCKED_WORDS:
        got = values.get(name, "<константы нет>")
        if got != expected:
            wrong.append(f"{name}: слой даёт {got!r}, гейт ждёт {expected!r}")
    for name, expected_number in DATASET_LOCKED_NUMBERS:
        got_number = values.get(name, "<константы нет>")
        if got_number != expected_number:
            wrong.append(f"{name}: слой даёт {got_number!r}, гейт ждёт {expected_number}")
    halves = values.get("DATASET_HALF_NAMES", "<константы нет>")
    if halves != DATASET_HALF_WORDS:
        wrong.append(f"DATASET_HALF_NAMES: слой даёт {halves!r}, гейт ждёт {DATASET_HALF_WORDS}")
    assert not wrong, "носитель называет другие слова или числа: " + "; ".join(wrong)
    assert (
        len(DATASET_LOCKED_WORDS) >= MIN_DATASET_WORD_LOCKS
    ), f"запертых слов {len(DATASET_LOCKED_WORDS)}, а граница {MIN_DATASET_WORD_LOCKS}"
    assert (
        len(DATASET_HALF_WORDS) >= MIN_DATASET_HALF_WORDS
    ), f"слов половин манифеста {len(DATASET_HALF_WORDS)}, а граница {MIN_DATASET_HALF_WORDS}"
    assert (
        len(DATASET_LOCKED_NUMBERS) >= MIN_DATASET_NUMBER_LOCKS
    ), f"запертых чисел {len(DATASET_LOCKED_NUMBERS)}, а граница {MIN_DATASET_NUMBER_LOCKS}"


def test_имён_проверок_этого_среза_не_переношено() -> None:
    """Имена проверок среза записаны перечнем: переименование — это снятая проверка.

    Пол числа проверок видит снятую проверку только если она исчезла из файла; переименованная в
    не-тест функция остаётся в файле и остаётся невидимой для запуска (находка матрицы,
    `ADR-089` раздел 13).
    """
    unit_names = {
        node.name for node in tree(DATASET_TEST_FILE).body if isinstance(node, ast.FunctionDef)
    }
    gate_names = {
        node.name for node in tree(Path(__file__)).body if isinstance(node, ast.FunctionDef)
    }
    lost = sorted(name for name in SLICE_TEST_NAMES_089 if name not in unit_names | gate_names)
    assert not lost, (
        "имени проверки среза нет среди функций проверок — проверка переименована (или снята) и "
        f"больше не запускается: {lost}"
    )
    assert len(SLICE_TEST_NAMES_089) >= MIN_SLICE_TEST_NAMES_089, (
        f"имён проверок в перечне {len(SLICE_TEST_NAMES_089)}, а граница "
        f"{MIN_SLICE_TEST_NAMES_089}: перечень сокращён"
    )


def test_оформление_среза_держит_заголовок_границ_и_пол_каждой_отметки() -> None:
    """Заголовок раздела границ точен, а каждая отметка оформления стоит не реже своего пола.

    Прежний общий пол «не реже двух раз» пропускал снятую ссылку и снятое слово причины, если
    то же слово встречалось в документе ещё раз (находка матрицы подмен документов,
    `ADR-089` раздел 13). Полы стоят на замерах головы и названы оформлением.
    """
    text = ADR_089.read_text(encoding="utf-8")
    headings = [
        line
        for line in text.splitlines()
        if line.startswith("#") and ADR_089_BOUNDARY_SECTION in line
    ]
    assert headings, f"в оформлении нет заголовка раздела границ {ADR_089_BOUNDARY_SECTION!r}"
    wrong_heading = sorted(line for line in headings if line != ADR_089_BOUNDARY_HEADING)
    assert not wrong_heading, (
        f"заголовок раздела границ должен быть {ADR_089_BOUNDARY_HEADING!r}, а оформление пишет "
        f"{wrong_heading}: разбор таблицы читает раздел по подстроке и не заметил бы переименования"
    )
    registry = tuple(ADR_089_MARKER_FLOORS) + tuple(ADR_089_HONESTY_FLOORS)
    thin = [
        f"{mark!r}: стоит {text.count(mark)} раз, пол {floor}"
        for mark, floor in registry
        if text.count(mark) < floor
    ]
    assert not thin, "оформление перестаёт называть свои прочтения и свой остаток: " + "; ".join(
        thin
    )
    assert len(registry) >= MIN_DATASET_DOC_MARKS, (
        f"отметок оформления с индивидуальным полом {len(registry)}, а граница "
        f"{MIN_DATASET_DOC_MARKS}: реестр отметок сокращён, и снятое прочтение красит CI тишиной"
    )


# --- жизненный цикл экземпляра стратегии (`T-402` срез `R2`, `ADR-091`) ----------------------

#: Оформление этого среза: таблица границ читается машинно, а разрыв `§8.7` обязан быть назван
#: словом — иначе «имени журнала нет» выглядит как «имя не нужно».
ADR_091: Final = (
    ROOT / "docs" / "adr" / "ADR-091-strategy-instance-lifecycle-contours-and-event-tape-gate.md"
)
LIFECYCLE_FLOOR_SECTION: Final = "Границы среза (`ADR-091`)"
LIFECYCLE_GAP_MARKS: Final[tuple[str, ...]] = (
    "strategy.contour_changed",
    "разрыв закрытого реестра",
    "решение заказчика",
)
MIN_LIFECYCLE_GAP_MARKS: Final[int] = 2
MIN_LIFECYCLE_REFUSAL_WORDS: Final[int] = 26
MIN_LIFECYCLE_TOTP_RULES: Final[int] = 2
MIN_LIFECYCLE_FLOOR_ROWS: Final[int] = 8

#: Оформление закрытия разрыва (`ADR-094`): четыре имени, дата решения заказчика, идентификатор
#: пакета его ответов и само слово о закрытии. Строки проверяются в обе стороны: в ТЗ (§8.7) и
#: в оформлении — иначе «разрыв закрыт» осталось бы текстом одного документа, а не правкой ТЗ.
ADR_094: Final = (
    ROOT / "docs" / "adr" / "ADR-094-strategy-journal-names-amendment-and-tape-audit-writer.md"
)
ADR_094_FLOOR_SECTION: Final = "Границы среза (`ADR-094`)"
MIN_LIFECYCLE_CLOSURE_NAMES: Final[int] = 4
#: Дополнение §8.7 обязано называть каждое из четырёх имён **отдельным пунктом** перечня,
#: сохранять закрывающую фразу о том, что прежние имена не переименованы, и упоминать имя
#: смены контура дважды (пункт перечня + фраза об отдельном событии). Сверка множеством
#: не отличила бы правку половины правки: пункт живёт, фраза ушла — или наоборот.
MIN_TZ_CLOSURE_BULLETS: Final = 4
MIN_TZ_CONTOUR_NAME_COUNT: Final = 2
#: Ответы заказчика в §8.7 обязаны читаться закавыченными именами ответов: без кавычек подмена
#: `add_contour_changed` на `add_contour_change` остаётся подстрокой текста и не красит голову.
LIFECYCLE_CLOSURE_ANSWER_MARKS: Final[tuple[str, ...]] = (
    "add_contour_changed",
    "contour_plus_tape",
)
MIN_ADR_094_FLOOR_ROWS: Final[int] = 10
#: Имена границ этого оформления: число каждой обязано совпасть с держателем — константой слоя
#: или числом самого перечня проверок. Литералов в кортеже нет (AST-проба прежних слоёв).
FLOOR_FORMS_094: Final[tuple[str, ...]] = (
    "MIN_AUDIT_REQUIRED_NAMES",
    "MIN_AUDIT_PRODUCED_NAMES",
    "MIN_AUDIT_NAME_BY_EXTRA_KIND",
    "MIN_AUDIT_LINE_KEYS",
    "MIN_STRATEGY_AUDIT_LINES",
    "MIN_LIFECYCLE_CLOSURE_NAMES",
    "MIN_LIFECYCLE_CLOSURE_MARKS_COUNT",
    "MIN_TZ_CLOSURE_BULLETS",
    "MIN_TZ_CONTOUR_NAME_COUNT",
    "MIN_ADR_094_FLOOR_ROWS",
)
TZ_SECURITY: Final = ROOT / "docs" / "tz" / "08-security-auth-2fa.md"
LIFECYCLE_CLOSURE_NAMES: Final[tuple[str, ...]] = (
    "strategy.contour_changed",
    "strategy.tape_appended",
    "strategy.params_version_bumped",
    "strategy.state_changed",
)
LIFECYCLE_CLOSURE_MARKS: Final[tuple[str, ...]] = (
    "30838030-e0ee-461e-9c82-8f21e66bae20",
    "add_contour_changed",
    "contour_plus_tape",
    "ADR-094",
    "12.12.2026",
)
#: Пометка правки ТЗ: закрытый перечень правится только заказчиком, и агентская правка обязана
#: быть помечена к редакции — иначе «разрыв закрыт» не отличается от самовольной правки контракта.
LIFECYCLE_CLOSURE_AMENDMENT: Final = "редакции 1.0"
MIN_LIFECYCLE_CLOSURE_MARKS: Final[int] = 1
#: Число оснований в закрытом перечне: усохший перечень красит голову, а не перестаёт требовать
#: одно из оснований (тот же приём, что пол у перечня имён закрытия).
MIN_LIFECYCLE_CLOSURE_MARKS_COUNT: Final = 5


def test_домен_состояний_и_контуров_ленты_сверяются_с_текстом_ТЗ() -> None:
    """Домены читаются из `§4.7`, а не из памяти автора среза: правка ТЗ красит CI."""
    data_tz = (ROOT / "docs" / "tz" / "04-data-model.md").read_text(encoding="utf-8")
    section = data_tz.split("## 4.7", 1)[1].split("## 4.8", 1)[0]
    state_spec = re.search(r"state in \(([^)]*)\)", section)
    contour_spec = re.search(r"contour in \(([^)]*)\)", section)
    if state_spec is None:
        raise AssertionError(
            "`§4.7` больше не содержит проверочного ограничения `state` — домен состояния слоя"
            " стало нечем сверять"
        )
    if contour_spec is None:
        raise AssertionError(
            "`§4.7` больше не содержит проверочного ограничения `contour` — домен контуров слоя"
            " стало нечем сверять"
        )
    states = re.findall(r"'([a-z_]+)'", state_spec.group(1))
    contours = re.findall(r"'([a-z_]+)'", contour_spec.group(1))
    assert tuple(states) == lifecycle_layer.INSTANCE_STATES, (
        "домен состояния экземпляра разошёлся с проверочным ограничением `§4.7`:"
        f" ТЗ — {states}, слой — {tuple(lifecycle_layer.INSTANCE_STATES)}"
    )
    assert tuple(contours) == lifecycle_layer.CONTOURS, (
        "домен контуров разошёлся с `§4.7` и с `Contour`:"
        f" ТЗ — {contours}, слой — {tuple(lifecycle_layer.CONTOURS)}"
    )
    assert tuple(member.value for member in Contour) == tuple(
        lifecycle_layer.CONTOURS
    ), "`Contour` и слой разошлись: второй носитель написания контура заведён в слое"
    assert len(lifecycle_layer.INSTANCE_STATES) >= lifecycle_layer.MIN_INSTANCE_STATES


def test_числа_гейта_читаются_из_текста_REQ_arch_06_а_пороги_аргументами() -> None:
    """`N` и `M` гейта — числа ТЗ, а не настройки процесса: слой принимает их параметром."""
    arch = architecture_tz()
    match = re.search(
        r"≥ N прогонов бэктеста и\s*\n?≥ M дней в `paper`[^\n]*по умолчанию (\d+) и (\d+)",
        arch,
    )
    assert match, "`REQ-arch-06` больше не называет значения `N` и `M` по умолчанию"
    assert (
        int(match.group(1)) == lifecycle_layer.MIN_GATE_BACKTEST_RUNS
    ), "`N` гейта разошёлся с `REQ-arch-06`"
    assert (
        int(match.group(2)) == lifecycle_layer.MIN_GATE_PAPER_DAYS
    ), "`M` гейта разошёлся с `REQ-arch-06`"
    tree = ast.parse(lifecycle_layer_source())
    defaults = [
        default.value
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        for default in [*node.args.kw_defaults, *node.args.defaults]
        if isinstance(default, ast.Constant)
        and isinstance(default.value, int)
        and not isinstance(default.value, bool)
    ]
    assert not defaults, (
        "у функций слоя появился числовой литерал в значении по умолчанию: пороги гейта обязан"
        " подавать вызывающий слой (`ADR-091` п. 8), а не прятать их в сигнатуре"
    )
    signature = inspect.signature(lifecycle_layer.plan_contour_change)
    for name in ("backtest_run_count", "paper_days_measured"):
        assert (
            signature.parameters[name].default is inspect.Parameter.empty
        ), f"`{name}` получил значение по умолчанию: гейт обязан измерять, а не угадывать"


def test_имена_журнала_ленты_сверяются_с_реестром_а_разрыв_закрыт_решением_заказчика() -> None:
    """Все семь имён обязаны жить в `AUDIT_ACTIONS`, а перечень разрыва — обязано быть пустым.

    Срез `R2` задачи `T-402` (`ADR-091` п. 5) застал разрыв: §4.7 требует строку журнала при
    смене контура и при каждой публикации записи ленты, а закрытый перечень §8.7 имён для этих
    событий не называл, и слой не имел права их изобрести. Разрыв закрыт решением заказчика от
    12.12.2026 (пакет `30838030-e0ee-461e-9c82-8f21e66bae20`, ответ `add_contour_changed`, выбор
    `contour_plus_tape`): имена вписаны в §8.7 пометкой к редакции 1.0 и в реестр одним срезом,
    оформленным `ADR-094`. Пустой перечень разрыва — не «потом», а проверяемое состояние: любое
    имя под ним снова красит CI, потому что значит, что реестр §8.7 опять отстал от §4.7.
    """
    required = tuple(lifecycle_layer.AUDIT_REQUIRED_NAMES)
    assert (
        len(required) >= lifecycle_layer.MIN_AUDIT_REQUIRED_NAMES
    ), f"имён журнала {len(required)}, а граница {lifecycle_layer.MIN_AUDIT_REQUIRED_NAMES}"
    assert len(set(required)) == len(required), "в перечне обязательных имён появился дубль"
    absent = sorted(set(required) - set(AUDIT_ACTIONS))
    assert not absent, (
        "имя ленты выпало из закрытого реестра `AUDIT_ACTIONS` — правка перечня §8.7 — решение"
        f" заказчика не отменяет того, что слой обязан сверять каждое имя с реестром: {absent}"
    )
    assert lifecycle_layer.AUDIT_MISSING_NAMES == (), (
        "под перечнем разрыва `AUDIT_MISSING_NAMES` снова появилось имя — реестр §8.7 отстал от"
        f" требования §4.7, и молчать об этом нельзя: {lifecycle_layer.AUDIT_MISSING_NAMES}"
    )
    undeclared = (
        set(lifecycle_layer.EVENT_KINDS)
        - set(lifecycle_layer.TRANSITION_RULES)
        - set(lifecycle_layer.AUDIT_NAME_BY_EXTRA_KIND)
    )
    assert not undeclared, (
        "род ленты не покрыт ни таблицей переходов, ни закрытым отображением имён — у него не "
        f"будет имени журнала: {sorted(undeclared)}"
    )
    unnamed = [
        kind for kind in lifecycle_layer.EVENT_KINDS if not lifecycle_layer.kind_audit_name(kind)
    ]
    assert not unnamed, (
        "у рода ленты нет имени журнала, хотя §8.7 после дополнения к редакции 1.0 назвал имя"
        f" для всех родов: {sorted(unnamed)}"
    )
    produced = set(lifecycle_layer.AUDIT_PRODUCED_NAMES)
    assert produced == set(lifecycle_layer.AUDIT_REQUIRED_NAMES), (
        "перечень порождаемых имён разошёлся с перечнем обязательных — имя реестра без"
        f" производителя или имя правила вне реестра:"
        f" {sorted(produced ^ set(lifecycle_layer.AUDIT_REQUIRED_NAMES))}"
    )
    assert len(produced) >= lifecycle_layer.MIN_AUDIT_PRODUCED_NAMES
    assert (
        len(lifecycle_layer.AUDIT_NAME_BY_EXTRA_KIND)
        >= lifecycle_layer.MIN_AUDIT_NAME_BY_EXTRA_KIND
    ), "закрытое отображение имён для родов вне таблицы переходов усохло ниже границы среза"
    invented = set(lifecycle_layer.AUDIT_NAME_BY_EXTRA_KIND.values()) - set(
        lifecycle_layer.AUDIT_REQUIRED_NAMES
    )
    assert (
        not invented
    ), f"слой изобрёл имя журнала вне своего закрытого перечня: {sorted(invented)}"


def test_закрытое_правило_строк_журнала_ленты_замкнуто_и_имеет_основание() -> None:
    """Правило «какие имена порождает публикация записи» заперто перечнем и обосновано ТЗ.

    Имена обязан называть и §8.7 (ТЗ), и оформление среза (`ADR-094`): правка ТЗ красит CI,
    а не оставляет слою право придумать имя по месту — ровно тот порядок, которым закрыт
    разрыв `ADR-091` п. 5.
    """
    section = re.search(
        r"## 8\.7 .*\n(.*?)(?=\n## )", TZ_SECURITY.read_text(encoding="utf-8"), re.S
    )
    assert section is not None, "в ТЗ нет секции 8.7 — сверка имён ленты потеряла основание"
    body = re.sub(r"\s+", "", section.group(0))
    bullets = set(re.findall(r"^- `([a-z_.]+)`", section.group(0), re.M))
    lost = sorted(set(LIFECYCLE_CLOSURE_NAMES) - bullets)
    assert not lost, f"имя выпало из перечня пунктов §8.7: {lost}"
    named = sorted(set(LIFECYCLE_CLOSURE_NAMES) & bullets)
    assert len(named) >= MIN_TZ_CLOSURE_BULLETS, (
        f"пунктами перечня §8.7 названо лишь {len(named)} имён, а ждём"
        f" {MIN_TZ_CLOSURE_BULLETS}: без пункта перечня имя не становится обязательным событием"
    )
    closing = re.search(
        r"Имена `strategy\.started`, `strategy\.paused`, `strategy\.stopped`[^.]*"
        r"не\s+переименовываются",
        section.group(0),
    )
    assert closing is not None, (
        "из §8.7 ушла закрывающая фраза о том, что прежние имена не переименованы: без неё"
        " дополнение читается как замена перечня, а не как дополнение"
    )
    contour_mentions = section.group(0).count("strategy.contour_changed")
    assert contour_mentions == MIN_TZ_CONTOUR_NAME_COUNT, (
        f"`strategy.contour_changed` упоминается в §8.7 {contour_mentions} раз(а), а ждём ровно"
        f" {MIN_TZ_CONTOUR_NAME_COUNT}: пункт перечня и фраза об отдельном событии"
    )
    assert len(LIFECYCLE_CLOSURE_MARKS) == MIN_LIFECYCLE_CLOSURE_MARKS_COUNT, (
        f"перечень оснований закрытия усох до {len(LIFECYCLE_CLOSURE_MARKS)}: каждое основание"
        " правки закрытого перечня обязано читаться в тексте §8.7"
    )
    for mark in LIFECYCLE_CLOSURE_MARKS:
        assert mark in body, f"ТЗ §8.7 перестал называть основание своей правки: {mark}"
        #: поиск ограниченным токеном: `add_contour_change` остаётся подстрокой
        #: `add_contour_changed`, и без границы знак ответа считался бы названным
        token_re = re.compile(
            r"(?<![0-9A-Za-z_])" + re.escape(mark) + r"(?![0-9A-Za-z_])",
        )
        assert token_re.search(
            section.group(0)
        ), f"основание правки §8.7 названо лишь как часть другого токена: {mark}"
    for mark in LIFECYCLE_CLOSURE_ANSWER_MARKS:
        assert f"`{mark}`" in section.group(0), (
            f"основание правки §8.7 читается только как подстрока ({mark}): ответ заказчика"
            " обязан быть назван полным именем ответа, иначе подмена имени ответа незаметна"
        )
    assert re.sub(r"\s+", "", LIFECYCLE_CLOSURE_AMENDMENT) in body, (
        "абзац дополнения §8.7 не помечен к редакции: агентская правка закрытого перечня обязана"
        " быть названа пометкой, а не выглядеть выбором автора среза"
    )
    dated = ADR_091.read_text(encoding="utf-8")
    thin_gap = [mark for mark in LIFECYCLE_GAP_MARKS if dated.count(mark) < MIN_LIFECYCLE_GAP_MARKS]
    assert not thin_gap, (
        "оформление `ADR-091` перестало называть объявленный им разрыв: датированная запись"
        f" среза не имеет права исчезать вместе с закрытием: {thin_gap}"
    )
    assert "ADR-094" in dated, (
        "`ADR-091` не указывает оформление, которым закрыт его разрыв: читатель остался бы с"
        " позицией «имени нет», хотя имя вписано в §8.7"
    )
    adr = ADR_094.read_text(encoding="utf-8")
    thin = [
        mark for mark in LIFECYCLE_CLOSURE_MARKS if adr.count(mark) < MIN_LIFECYCLE_CLOSURE_MARKS
    ]
    assert not thin, f"оформление перестало называть основание закрытия разрыва: {thin}"
    for name in LIFECYCLE_CLOSURE_NAMES:
        assert name in adr, f"оформление `ADR-094` перестало называть имя {name}"
    keys = lifecycle_layer.AUDIT_LINE_KEYS
    assert (
        len(keys) >= lifecycle_layer.MIN_AUDIT_LINE_KEYS
    ), "перечень ключей `details` усох ниже границы среза"
    assert len(set(keys)) == len(keys), "в перечне ключей `details` появился дубль"


def test_границы_оформления_ADR_094_читаются_из_носителя() -> None:
    """Таблица границ `ADR-094` обязана называть те же числа, что держат слой и проверки.

    Оформление без машинной сверки чисел — это проза: снятый пол (`AUDIT_LINE_KEYS`,
    `MIN_AUDIT_NAME_BY_EXTRA_KIND`) или опущенная строка таблицы оставили бы CI зелёным при
    усохшем правиле, и «граница названа» перестало бы чем-либо измеряться.
    """
    text = ADR_094.read_text(encoding="utf-8")
    section = text.split(ADR_094_FLOOR_SECTION, 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", section, re.MULTILINE)
    assert rows, f"в оформлении нет таблицы границ раздела {ADR_094_FLOOR_SECTION!r}"
    declared = {name: int(value) for name, value in rows}
    assert (
        len(rows) >= MIN_ADR_094_FLOOR_ROWS
    ), f"строк таблицы границ {len(rows)}, а граница {MIN_ADR_094_FLOOR_ROWS}"
    missing = sorted(set(FLOOR_FORMS_094) - set(declared))
    assert not missing, f"граница не названа в таблице оформления: {missing}"
    extra = sorted(set(declared) - set(FLOOR_FORMS_094))
    assert not extra, f"таблица называет границу вне закрытого перечня проверки: {extra}"
    wrong = []
    for name in FLOOR_FORMS_094:
        holder = getattr(lifecycle_layer, name, None)
        if holder is None:
            holder = globals().get(name)
        if holder != declared[name]:
            wrong.append(f"{name}: оформление пишет {declared[name]}, носитель — {holder!r}")
    assert not wrong, "число оформления разъехалось с числом носителя: " + "; ".join(wrong)


# --- закрытие предупреждения прогона: имя журнала и имя без производителя (`ADR-113`) ------

#: Имя события журнала, названное дополнением к редакции 1.0 `§8.7`. Правка закрытого перечня —
#: решение заказчика (пакет `d527e442-c7be-4144-9c64-b6c4541ea546`, ответ `create_agent_amends`,
#: позиция `docs/HANDOFF.md §4` п. 30): агент исполняет её пометкой к редакции, а не молча, и
#: та же пометка обязана читаться в тексте ТЗ.
WARNING_CLOSE_EVENT: Final = "backtest.warning_closed"

#: Основания правки, обязанные читаться в `§8.7`, в `§11.4` и в оформлении полным токеном
#: (приём `LIFECYCLE_CLOSURE_MARKS`): усохший перечень красит голову, а не перестаёт требовать
#: одно из оснований. Значение пакета ответов взято из `docs/HANDOFF.md §4` п. 30 без пересъёмки.
WARNING_CLOSE_MARKS: Final[tuple[str, ...]] = (
    "d527e442-c7be-4144-9c64-b6c4541ea546",
    "create_agent_amends",
    "ADR-113",
    "2026-12-17",
)
MIN_WARNING_CLOSE_MARKS_COUNT: Final[int] = 4

#: Имя ответа заказчика в тексте ТЗ обязано читаться закавыченным: без кавычек подмена
#: `create_agent_amends` на `create_agent_amend` остаётся подстрокой (приём `ADR-094`).
WARNING_CLOSE_ANSWER_MARK: Final = "create_agent_amends"

#: Пометка правки ТЗ: без неё правка закрытого перечня событий агентом не отличалась бы от
#: самовольной (`ADR-019`: репозиторий публичный, историю не переписывать).
WARNING_CLOSE_AMENDMENT: Final = "Дополнение к редакции 1.0"

#: Названные состояния предупреждения карточки прогона. Это состояние карточки, а не код
#: предупреждения: обратное держит проба ниже (`tz_warning_code_order` по голове ТЗ).
WARNING_CLOSE_STATE_LABELS: Final[tuple[str, ...]] = ("«незакрыто»", "«предупреждение закрыто»")
MIN_WARNING_CLOSE_STATE_LABELS: Final[int] = 2

#: Притязания правки `§11.4` о том, чем именно закрывается предупреждение. Текстовый реестр
#: держит смысл закрытия: без него правка могла бы назвать состояния, но не сказать, что
#: закрытие совершает подтверждение оператора (приём `REMAINDER_CLAIM_MARKS_097`).
WARNING_CLOSE_STATE_CLAIMS: Final[tuple[str, ...]] = (
    "только от явного подтверждения оператора",
    "не от времени",
    "не от перезапуска страницы",
    "не от повторного расчёта тех же кодов",
)
MIN_WARNING_CLOSE_STATE_CLAIMS: Final[int] = 4

#: Имена группы `backtest.` закрытого реестра — без писателя и с писателем. Пустота перечня
#: «без писателя» названа именованной константой, а не литералом `frozenset()`/`set()`: пустой
#: перечень, записанный литералом, прятал находку «писателя нет» (запрет держит AST-проба в
#: проверке ниже). Срез носителя подтверждения (`ADR-114`) завёл писателя: перечень без писателя
#: опустел **названным значением** (приём `IDENTITY_EVENTS_WITHOUT_PRODUCER` `ADR-025` и
#: `AUDIT_MISSING_NAMES` `ADR-094` — снятие имени или перечня на красноту не меняет).
CLOSE_EVENT_NAMES_WITHOUT_WRITER: Final[tuple[str, ...]] = ()
WARNING_CLOSE_UNPRODUCED_NAMES: Final[frozenset[str]] = frozenset(CLOSE_EVENT_NAMES_WITHOUT_WRITER)

#: Имена группы `backtest.`, у которых производитель есть: парное перечисление к перечню имён без
#: писателя. Срез `ADR-114` перенёс имя из одного перечня в другое — имя не удалялось и не
#: заводилось заново, и группа закрытого реестра обязана сходиться с объединением двух перечней.
WARNING_CLOSE_PRODUCED_NAMES: Final[frozenset[str]] = frozenset({WARNING_CLOSE_EVENT})

#: Роль первая: файл объявляет имя **строковой константой в коде** (не в комментарии и не в
#: docstring-е). Путь в форме POSIX, чтобы перечень не зависел от машины разработчика: прежняя
#: текстовая мера печатала обратные слэши Windows и называла писателем файл с одним упоминанием —
#: под неё попадал `packages/storage/models.py`, где имя события стоит только в комментарии к
#: колонке-ссылке `audit_id` и никаким значением в коде не является.
WARNING_CLOSE_DECLARING_SOURCES: Final[frozenset[str]] = frozenset(
    {"packages/storage/warning_closure_store.py"}
)

#: Роль вторая: файл вызывает писателя журнала (`insert_audit_line`) и держит имя значением в коде —
#: то есть действительно производит строку `backtest.warning_closed`. Объявить имя мало: строку
#: пишет только вызов.
WARNING_CLOSE_WRITING_SOURCES: Final[frozenset[str]] = frozenset(
    {"packages/storage/warning_closure_store.py"}
)

#: Файл закрытого реестра: он перечисляет имя и производителем не считается (иначе реестр
#: доказывал бы сам себя).
WARNING_CLOSE_REGISTRY_SOURCE: Final = "packages/identity/audit.py"

#: Границы по замеру этой головы: снятие объявления или снятие вызова красит CI, а не оставляет
#: зелёный ответ «имя кем-то порождается».
MIN_WARNING_CLOSE_DECLARING_SOURCES: Final[int] = 1
MIN_WARNING_CLOSE_WRITING_SOURCES: Final[int] = 1
MIN_WARNING_CLOSE_GROUP: Final[int] = 1

#: Число имён закрытого реестра по замеру этой головы: перечень не имеет права усохать молча
#: (прежняя проверка читала только состав пунктов `§8.7`, а размер реестра не держала).
MIN_AUDIT_ACTIONS_NAMES: Final[int] = 43

#: Реестр имён живёт в `packages/identity`; поиск производителя читает весь код кроме него.
AUDIT_REGISTRY_SOURCE: Final = ROOT / "packages" / "identity" / "audit.py"
PRODUCER_SCAN_ROOTS: Final[tuple[Path, ...]] = (ROOT / "packages", ROOT / "apps")

#: Корни поиска производителя записаны реестром: снятие одного корня сужает ответ на вопрос
#: «где объявитель и где писатель», и снятие `apps/` оставалось зелёным (ряд `PRODUCER_SCAN_ROOTS
#: elt[1]` матрицы подмен `ADR-121`: писатель носителя живёт в `packages/`, поэтому сужение
#: перечня молча не меняло вердикта, а будущего писателя в `apps/` скан бы уже не увидел).
PRODUCER_SCAN_ROOT_DIRS_121: Final[tuple[str, ...]] = ("packages", "apps")

#: Оформление этого среза и его таблица границ: имя строки обязано совпасть с именем константы
#: проверки, а число — со значением константы (приём `FLOOR_FORMS_094`).
ADR_113: Final = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-113-backtest-warning-closed-journal-name-and-unproduced-name-gate.md"
)
ADR_113_FLOOR_SECTION: Final = "Границы среза (`ADR-113`)"
FLOOR_FORMS_113: Final[tuple[str, ...]] = (
    "MIN_WARNING_CLOSE_MARKS_COUNT",
    "MIN_WARNING_CLOSE_STATE_LABELS",
    "MIN_WARNING_CLOSE_STATE_CLAIMS",
    "MIN_WARNING_CLOSE_GROUP",
    "MIN_WARNING_CLOSE_DECLARING_SOURCES",
    "MIN_WARNING_CLOSE_WRITING_SOURCES",
    "MIN_AUDIT_ACTIONS_NAMES",
    "MIN_ADR_113_FLOOR_ROWS",
)
MIN_ADR_113_FLOOR_ROWS: Final[int] = 8

#: Оформление среза носителя подтверждения: поправка 1 к `ADR-113` обязана называть срез, который
#: закрыл пробел «имя без производителя» (приём `ADR-082` поправка 1: поправка сверяется
#: заголовком и ссылкой на файл, а не прозой).
ADR_114: Final = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-114-backtest-warning-confirmation-row-carrier-and-journal-link-gate.md"
)
ADR_114_AMENDMENT_HEADING: Final = "Поправка 1"

# --- вторая правка `§11.4`: пара «прогон и код» и половины отпечатка (`ADR-148`) -------------

#: Пометка второй правки текста `§11.4`. Правка закрытого раздела ТЗ агентом обязана быть
#: названа пометкой к редакции и основанием — тем же держателем, что у правки `§8.7`
#: (`WARNING_CLOSE_AMENDMENT`, `ADR-113`): иначе агентская правка контракта не отличалась бы от
#: самовольной (`ADR-019`: репозиторий публичный, историю не переписывать).
ADR_148_AMENDMENT: Final = "Дополнение к редакции 1.0 от 2026-12-31"

#: Основания второй правки, обязанные читаться в тексте `§11.4` и в оформлении полным токеном
#: (приём `WARNING_CLOSE_MARKS`: усохший перечень красит голову, а не перестаёт требовать одно
#: из оснований; пакет ответов — `docs/HANDOFF.md §4` п. 36).
ADR_148_MARKS: Final[tuple[str, ...]] = (
    "a8b26825-668e-42ea-af64-2f76231c1972",
    "authorize_agent",
    "ADR-148",
    "2026-12-31",
)
MIN_ADR_148_MARKS_COUNT: Final[int] = 4

#: Имя ответа заказчика в тексте ТЗ обязано читаться закавыченным: без кавычек подмена
#: `authorize_agent` на `authorize_agent2` остаётся подстрокой (приём `ADR-094`, `ADR-113`).
ADR_148_ANSWER_MARK: Final = "authorize_agent"

#: Колонки натуральной ключевой пары, названные правкой `§11.4`. Тот же состав, что держит
#: носитель (`packages/storage/warning_closure_store.py:CLOSURE_KEY_COLUMNS`): текст ТЗ и
#: носитель сверяются двумя независимыми счётами, а не переписываются из одного места.
CLOSURE_PAIR_COLUMNS_148: Final[tuple[str, ...]] = ("run_uid", "warning_code")
MIN_CLOSURE_PAIR_COLUMNS_148: Final[int] = 2

#: Обе половины отпечатка расчёта прогона, названные правкой `§11.4`: без них «закрыто» осталось
#: бы утверждением без проверяемого содержимого (позиция `docs/HANDOFF.md §4` п. 36 до ответа).
CLOSURE_DIGEST_COLUMNS_148: Final[tuple[str, ...]] = ("inputs_sha256", "outcome_sha256")
MIN_CLOSURE_DIGEST_COLUMNS_148: Final[int] = 2

#: Число колонок тела ряда подтверждений по замеру головы (`CLOSURE_BODY_COLUMNS` носителя: две
#: половины отпечатка плюс автор, момент и номер строки журнала). Пол стоит ровно на замере:
#: без него правка могла бы назвать половины, а тело ряда усохло бы незаметно.
MIN_CLOSURE_BODY_COLUMNS_148: Final[int] = 5

#: Имя ограничения пары. Правка ТЗ его не печатает (в тексте оно названо словами «имя
#: ограничения пары держится носителем и ревизией и называется в оформлении среза»), поэтому
#: держатель один — сверка с носителем и с оформлением, а не с текстом `§11.4`.
CLOSURE_PAIR_KEY_NAME_148: Final = "uq_backtest_warning_closures_run_uid_warning_code"

#: Притязания второй правки о том, что именно держит ряд подтверждения. Текстовый реестр держит
#: смысл: правка могла бы назвать колонки и не сказать, чем заканчивается повтор и чужое
#: подтверждение (приём `WARNING_CLOSE_STATE_CLAIMS`).
TZ_CLOSURE_PAIR_CLAIMS_148: Final[tuple[str, ...]] = (
    "ровно один ряд",
    "не плодит ни ряда, ни строки журнала",
    "другим подтверждением читается вердиктом",
    "обе половины отпечатка расчёта прогона",
    "не входит в закрытый перечень",
)
MIN_TZ_CLOSURE_PAIR_CLAIMS_148: Final[int] = 5

#: Второй счёт имён — исходники носителя, прочитанные деревом, без импорта модуля: иначе гейт
#: доказывал бы имена тем же объектом, который их объявляет (приём `_code_string_mentions`).
CLOSURE_STORE_SOURCE_148: Final = ROOT / "packages" / "storage" / "warning_closure_store.py"
CLOSURE_MODELS_SOURCE_148: Final = ROOT / "packages" / "storage" / "models.py"
CLOSURE_STORE_KEY_REGISTRY_148: Final = "CLOSURE_KEY_COLUMNS"
CLOSURE_STORE_BODY_REGISTRY_148: Final = "CLOSURE_BODY_COLUMNS"
CLOSURE_MODELS_KEY_NAME_148: Final = "CLOSURE_UNIQUE_KEY_NAME"

#: Оформление этого среза и его таблица границ: имя строки обязано совпасть с именем константы
#: проверки, а число — со значением константы (приём `FLOOR_FORMS_113`, `FLOOR_FORMS_094`).
ADR_148: Final = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-148-backtest-warning-closure-natural-key-pair-and-digest-halves-gate.md"
)
ADR_148_FLOOR_SECTION: Final = "Границы среза (`ADR-148`)"
FLOOR_FORMS_148: Final[tuple[str, ...]] = (
    "MIN_ADR_148_MARKS_COUNT",
    "MIN_CLOSURE_PAIR_COLUMNS_148",
    "MIN_CLOSURE_DIGEST_COLUMNS_148",
    "MIN_CLOSURE_BODY_COLUMNS_148",
    "MIN_TZ_CLOSURE_PAIR_CLAIMS_148",
    "MIN_ADR_148_FLOOR_ROWS",
)
MIN_ADR_148_FLOOR_ROWS: Final[int] = 6


def _carrier_literal_148(source: str, name: str) -> ast.expr:
    """Единственное присваивание верхнего уровня с таким именем — как узел значения.

    Значение читается из дерева, а не импортом модуля: импорт дал бы проверку «носитель называет
    сам себя». Присваиваний обязано быть ровно одно: второе означало бы второй перечень тех же
    колонок, а ноль — что имени в носителе больше нет (приём `ADR-105` п. 15: разбор держит и
    половину чтения, а снятый перечень красен, а не пуст).
    """
    tree = ast.parse(source)
    found: list[ast.expr] = []
    for node in tree.body:
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            value = node.value
            if len(node.targets) == 1:
                target = node.targets[0]
        elif isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        if isinstance(target, ast.Name) and target.id == name and value is not None:
            found.append(value)
    if len(found) != 1:
        raise AssertionError(
            f"присваиваний {name!r}: {len(found)}, а ждём ровно одно: второго перечня колонок"
            " у носителя нет, а отсутствие значения читается отказом, а не пустым кортежем"
        )
    return found[0]


def _literal_texts_148(node: ast.expr) -> tuple[str, ...]:
    """Строки кортежа строковых литералов; пустой кортеж — если форма не та.

    Список вместо кортежа принимается и помечается отдельно вызывающим слоем: и то и другое —
    второй перечень, которого у носителя быть не может, но назвать отказ одним словом обязывает
    закрытый держатель, а не тип узла.
    """
    if not isinstance(node, ast.Tuple | ast.List):
        return ()
    строки: list[str] = []
    for элемент in node.elts:
        if not isinstance(элемент, ast.Constant) or not isinstance(элемент.value, str):
            return ()
        строки.append(элемент.value)
    return tuple(строки)


def _carrier_names_148(source: str, name: str) -> tuple[str, ...]:
    """Закрытый перечень колонок носителя, прочитанный деревом, а не импортом модуля."""
    имена = _literal_texts_148(_carrier_literal_148(source, name))
    if not имена:
        raise AssertionError(
            f"присваивание {name!r} не читается перечнем непустых строковых литералов:"
            " второго перечня колонок у носителя быть не может, а пустой перечень — снятие"
            " правила, а не значение"
        )
    return имена


def _carrier_word_148(source: str, name: str) -> str:
    """Строковая константа носителя (имя охранного ограничения пары), прочитанная деревом."""
    узел = _carrier_literal_148(source, name)
    значение = узел.value if isinstance(узел, ast.Constant) else None
    if not isinstance(значение, str) or not значение:
        raise AssertionError(
            f"присваивание {name!r} не читается непустой строковой константой: имя ограничения"
            " держится одной константой модели"
        )
    return значение


def _closure_amendment_region_148() -> str:
    """Регион второй правки `§11.4`: от пометки до конца раздела.

    Пометка обязана стоять ровно один раз: вторая означала бы, что правка разошлась по двум
    местам одного раздела и «дополнение» больше не читается как одна правка с одним основанием
    (приём `_warning_close_paragraph`).
    """
    section = tz_section("## 11.4 Прозрачность результата в UI", "## 11.5 Проверка")
    части = section.split(ADR_148_AMENDMENT)
    if len(части) != 2:
        raise AssertionError(
            f"пометок правки {ADR_148_AMENDMENT!r} в `§11.4`: {len(части) - 1}, а ждём ровно одну"
        )
    return ADR_148_AMENDMENT + части[1]


def _warning_close_paragraph(text: str) -> str:
    """Один абзац правки ТЗ, называющий имя. Пометка и основания читаются по секции целиком.

    Абзацев, называющих имя, обязан быть ровно один: второй означал бы, что правка разошлась по
    двум местам одного раздела, и «дополнение» больше не читается как одна правка с одним
    основанием.
    """
    paragraphs = [part for part in text.split("\n\n") if WARNING_CLOSE_EVENT in part]
    if len(paragraphs) != 1:
        raise AssertionError(
            f"абзацев, называющих {WARNING_CLOSE_EVENT!r}: {len(paragraphs)}, а ждём ровно один"
        )
    return paragraphs[0]


def _full_token_re(token: str) -> re.Pattern[str]:
    """Границы токена: `create_agent_amend` названным именем ответа не считается."""
    return re.compile(r"(?<![0-9A-Za-z_])" + re.escape(token) + r"(?![0-9A-Za-z_])")


def _flat(text: str) -> str:
    """Текст без переносов и подъёмов: правка ТЗ набрана перенесёнными строками."""
    return re.sub(r"\s+", " ", text)


#: Закрытое перечисление имён, которые добавляют строку `audit_log`: единственный писатель
#: `packages/storage/audit_store.py` (`append_audit_record`, приём `ADR-025`/`ADR-026`). Расширять
#: перечень можно только названным здесь именем: второго способа сказать «строка журнала записана»
#: у репозитория нет, и без перечня «писателем» считался бы любой вызов с именем события в аргументах.
WARNING_CLOSE_JOURNAL_CALLS: Final[frozenset[str]] = frozenset({"append_audit_record"})


def _code_string_mentions(source: str) -> tuple[str, ...]:
    """Строковые константы исходника, не являющиеся docstring-ами.

    Текстовый поиск подстрокой («имя встречается в файле») называет производителем файл, где имя
    стоит в комментарии или в docstring-е: `packages/storage/models.py` до среза `R5` упоминал
    событие только в комментариях, и писателем не являлся. Поэтому разбор — по дереву: значением в
    коде считается `ast.Constant` типа `str`, снятый с docstring-ов модуля, класса и функции
    (приём `ADR-105` п. 15: разбор держит и половину чтения)."""
    tree = ast.parse(source)
    doc_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                doc_nodes.add(id(body[0].value))
    return tuple(
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in doc_nodes
    )


def _string_assignments(source: str) -> dict[str, str]:
    """Пара «имя константы → значение строки» по объявлениям и присваиваниям исходника."""
    values: dict[str, str] = {}
    for node in ast.walk(ast.parse(source)):
        targets: list[ast.expr]
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        else:
            continue
        if value is None or not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                values[target.id] = value.value
    return values


def _journal_call_names(source: str) -> tuple[str, ...]:
    """Имена добавляющих журнал вызовов, встречающихся в исходнике (разбор дерева).

    Вызов читается и как голое имя (`append_audit_record(...)`), и как обращение через модуль
    (`audit_store.append_audit_record(...)`): срез мог импортировать модуль целиком, и мера не
    имеет права промахнуться из-за формы импорта. Аргументы разбор не читает: имя события рядом
    со скобкой записью журнала не считается — писателем считается вызов из закрытого перечня.
    """
    names: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if isinstance(function, ast.Name):
            called = function.id
        elif isinstance(function, ast.Attribute):
            called = function.attr
        else:
            continue
        if called in WARNING_CLOSE_JOURNAL_CALLS:
            names.append(called)
    return tuple(names)


def _warning_close_role_paths() -> tuple[set[str], set[str]]:
    """Два роли одного вопроса: где имя объявлено значением в коде и где строка журнала пишется."""
    declared: set[str] = set()
    written: set[str] = set()
    for root in PRODUCER_SCAN_ROOTS:
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts or path.relative_to(ROOT).as_posix() == (
                WARNING_CLOSE_REGISTRY_SOURCE
            ):
                continue
            source = path.read_text(encoding="utf-8")
            if WARNING_CLOSE_EVENT not in _code_string_mentions(source):
                continue
            relative = path.relative_to(ROOT).as_posix()
            declared.add(relative)
            if set(_journal_call_names(source)) & set(WARNING_CLOSE_JOURNAL_CALLS):
                written.add(relative)
    return declared, written


def test_имя_закрытия_предупреждения_в_реестре_и_в_тексте_8_7_в_обе_стороны() -> None:
    """Имя живёт и в закрытом реестре, и пунктом перечня `§8.7`, и ничего лишнего.

    Находка этого среза — названное расхождение: `§11.4` `REQ-backtest-03` требует явное
    подтверждение оператора с записью в журнал, а закрытый перечень `§8.7` такого имени не
    называл. Ответ заказчика `create_agent_amends` (`docs/HANDOFF.md §4` п. 30) уполномочил
    агента исправить ТЗ, поэтому правка лежит в тексте с пометкой к редакции, а не в коде: агент
    не имел права изобрести имя и записать его в реестр без пункта ТЗ, и не имел права оставить
    реестр без имени, которое назвал заказчик.

    Сверка двусторонняя: имя реестра без пункта перечня — красная голова, пункт перечня без
    имени реестра — тоже. Основания (пакет, ответ, номер оформления, дата) обязан называть и
    `§8.7`, и `§11.4`: основание, названное только в одном месте, позволяет второй половине
    правки выглядеть самовольной.
    """
    section = re.search(
        r"## 8\.7 .*\n(.*?)(?=\n## )", TZ_SECURITY.read_text(encoding="utf-8"), re.S
    )
    assert section is not None, "в ТЗ нет секции 8.7 — сверка имени потеряла основание"
    body = section.group(0)

    assert len(AUDIT_ACTIONS) >= MIN_AUDIT_ACTIONS_NAMES, (
        f"в закрытом реестре {len(AUDIT_ACTIONS)} имён, а граница {MIN_AUDIT_ACTIONS_NAMES}:"
        " перечень не имеет права усохать молча"
    )
    assert WARNING_CLOSE_EVENT in AUDIT_ACTIONS, (
        f"реестр `AUDIT_ACTIONS` не содержит {WARNING_CLOSE_EVENT!r}: правка ТЗ есть, а реестра"
        " нет — страница не сможет предъявить это имя"
    )

    group = {name for name in AUDIT_ACTIONS if name.startswith("backtest.")}
    assert len(group) >= MIN_WARNING_CLOSE_GROUP, (
        f"имён группы `backtest.` в реестре {len(group)}, а ждём не меньше"
        f" {MIN_WARNING_CLOSE_GROUP}: снятое имя перечня не имеет права исчезать молча"
    )
    bullets = set(re.findall(r"^- `(backtest\.[a-z_]+)`", body, re.M))
    lost = sorted(group - bullets)
    assert not lost, f"есть в реестре, но не названо пунктом перечня `§8.7`: {lost}"
    invented = sorted(bullets - group)
    assert (
        not invented
    ), f"`§8.7` называет имя группы `backtest.`, которого нет в реестре: {invented}"

    paragraph = _warning_close_paragraph(body)
    assert paragraph.lstrip().startswith(f"- `{WARNING_CLOSE_EVENT}`"), (
        "дополнение закрытого перечня событий набрано не пунктом перечня: имя обязано стоять"
        " пунктом, а не prose-упоминанием"
    )
    assert WARNING_CLOSE_AMENDMENT in _flat(body), (
        f"в `§8.7` нет пометки правки {WARNING_CLOSE_AMENDMENT!r}: агентская правка закрытого"
        " перечня без пометки к редакции неотличима от самовольной"
    )
    for mark in WARNING_CLOSE_MARKS:
        assert _full_token_re(mark).search(_flat(body)), (
            f"основание правки {mark!r} не читается полным токеном в `§8.7`: подменённое"
            " основание перестаёт быть ссылкой на решение заказчика"
        )
    # Находка матрицы подмен `ADR-117`: снимание элемента перечня оснований само по себе CI не
    # красило — перечисление просто теряло одну итерацию, а `MIN_WARNING_CLOSE_MARKS_COUNT`
    # стоял в таблице границ, но сравнивался только с числом оформления. Число перечня держится
    # равенством: снятое основание красит голову, а не перестаёт требоваться.
    assert len(WARNING_CLOSE_MARKS) == MIN_WARNING_CLOSE_MARKS_COUNT, (
        f"оснований правки {len(WARNING_CLOSE_MARKS)}, а ждёт {MIN_WARNING_CLOSE_MARKS_COUNT}:"
        " снятие основания из закрытого перечня не имеет права оставаться молчанием"
    )
    assert (
        f"`{WARNING_CLOSE_ANSWER_MARK}`" in body
    ), f"имя ответа заказчика {WARNING_CLOSE_ANSWER_MARK!r} в `§8.7` не закавычено"
    assert len(bullets) == len(group) == MIN_WARNING_CLOSE_GROUP, (
        "состав группы `backtest.` разошёлся с перечнем: сверка в обе стороны перестала быть"
        " закрытой"
    )


def test_состояние_закрытия_названо_в_тексте_11_4_и_не_становится_кодом() -> None:
    """`§11.4` называет состояния и имя; кодов предупреждений по-прежнему ровно четыре.

    Дополнение к редакции не имеет права превратить состояние карточки в пятый код: `§11.4`
    перечисляет предупреждения закрытым списком, а порядок четырёх кодов держит `ADR-062`.
    """
    section = tz_section("## 11.4 Прозрачность результата", "## 11.5")
    flat = _flat(section)

    named = [label for label in WARNING_CLOSE_STATE_LABELS if label in flat]
    assert (
        len(named) == len(WARNING_CLOSE_STATE_LABELS) == MIN_WARNING_CLOSE_STATE_LABELS
    ), f"названные состояния закрытия: {named}, а ждём {list(WARNING_CLOSE_STATE_LABELS)}"
    assert f"`{WARNING_CLOSE_EVENT}`" in section, (
        "`§11.4` не называет имя журнала, которым закрывается предупреждение: правка `§8.7`"
        " осталась бы без требования в разделе предупреждений"
    )
    paragraph = _warning_close_paragraph(section)
    flat_paragraph = _flat(paragraph)
    for claim in WARNING_CLOSE_STATE_CLAIMS:
        assert claim in flat, (
            f"правка `§11.4` не называет притязание {claim!r}: состояния есть, а чем именно"
            " закрывается предупреждение — не сказано"
        )
    assert len(WARNING_CLOSE_STATE_CLAIMS) == MIN_WARNING_CLOSE_STATE_CLAIMS, (
        f"притязаний `§11.4` о закрытии {len(WARNING_CLOSE_STATE_CLAIMS)}, а граница"
        f" {MIN_WARNING_CLOSE_STATE_CLAIMS}: снятое притязание обязано красить CI"
    )
    assert (
        "audit_log" in flat_paragraph
    ), "закрытие не называет журнал: строка `audit_log` — то, что требует `REQ-backtest-03`"
    assert "§8.7" in flat_paragraph, (
        "абзац `§11.4` не указывает на закрытый перечень `§8.7`: имя могло бы читаться"
        " выдуманным этим разделом"
    )
    assert (
        WARNING_CLOSE_AMENDMENT in flat
    ), f"в `§11.4` нет пометки правки {WARNING_CLOSE_AMENDMENT!r}"
    for mark in WARNING_CLOSE_MARKS:
        assert _full_token_re(mark).search(
            flat
        ), f"основание правки {mark!r} не читается полным токеном в `§11.4`"

    codes = tz_warning_code_order()
    assert codes == list(WARNING_TZ_ORDER_EXPECTED), (
        f"дополнение `§11.4` изменило перечень кодов: {codes}, а ждём"
        f" {list(WARNING_TZ_ORDER_EXPECTED)}"
    )
    assert WARNING_CLOSE_EVENT not in codes, "имя журнала стало кодом предупреждения"
    # Ряд `W994` матрицы `ADR-117`: `rsplit(".", 1)` и `rsplit(".", 2)` совпадали молча, потому
    # что у имени ровно одна точка. Посылка заперта до того, как форма имени стала основанием.
    assert WARNING_CLOSE_EVENT.count(CLOSE_EVENT_DOT_118) == MIN_CLOSE_EVENT_DOTS_118, (
        f"в имени {WARNING_CLOSE_EVENT!r} не одна разделяющая точка: форма пары «группа → имя»"
        " перестала быть одной точкой, и сверка `rsplit` перестала бы отвечать на вопрос"
        " о форме имени (ряд `W994` матрицы `ADR-117`)"
    )
    assert WARNING_CLOSE_EVENT.rsplit(".", 1) == [
        CLOSE_EVENT_GROUP_117,
        CLOSE_EVENT_LOCAL_NAME_117,
    ], (
        f"имя журнала {WARNING_CLOSE_EVENT!r} перестало читаться парой «{CLOSE_EVENT_GROUP_117}.…»:"
        f" форма имени — часть правила `§8.7`"
    )
    assert (
        CLOSE_EVENT_LOCAL_NAME_117 not in codes
    ), "слово закрытия вошло в перечень кодов в другой форме"


def test_имя_закрытия_порождается_носителем_подтверждения_и_перечни_пересняты() -> None:
    """У имени появился писатель ряда подтверждения — и оба перечня названы, а не смолчали.

    `ADR-113` застал пробел («имя названо, производителя нет») закрытым перечнем имён без писателя.
    Срез `ADR-114` (`packages/storage/warning_closure_store.py`) объявил константу
    `CLOSURE_JOURNAL_ACTION` и вызывает писателя журнала: перечень имён без писателя опустел
    **названным значением**, а перечень с писателем разведён на две роли — где имя объявлено
    значением в коде и где строка журнала действительно пишется. Проверка обязана покраснеть:

    1. писатель исчез (носитель удалён или вызов `append_audit_record` убран из него);
    2. появился второй объявитель или второй писатель, которого перечень не называет;
    3. пустоту перечня снова записали литералом `frozenset()`/`set()` — находка `ADR-113`, из-за
       которой пробел можно было спрятать молча;
    4. производителем стал бы файл, где имя стоит только в комментарии или docstring-е, — отсюда
       разбор деревом и две синтетические пробы на саму меру.
    """
    assert (
        tuple(p.relative_to(ROOT).as_posix() for p in PRODUCER_SCAN_ROOTS)
        == PRODUCER_SCAN_ROOT_DIRS_121
    ), (
        "корни поиска производителя разошлись с закрытым реестром: снятый корень молча сужает"
        " поиск — писатель в `apps/` или новый объявитель в `packages/` исчезли бы из ответа"
        " не красным рядом, а отсутствием проверки (ряд `PRODUCER_SCAN_ROOTS elt[1]` матрицы"
        " подмен `ADR-121`)"
    )
    declared, written = _warning_close_role_paths()
    assert declared == set(WARNING_CLOSE_DECLARING_SOURCES), (
        f"объявители {WARNING_CLOSE_EVENT!r} в коде: {sorted(declared)}, а закрытый перечень называет"
        f" {sorted(WARNING_CLOSE_DECLARING_SOURCES)}: срез носителя подтверждения обязан переснять"
        " перечень, а не молча принять новое состояние"
    )
    assert written == set(WARNING_CLOSE_WRITING_SOURCES), (
        f"писатели строки {WARNING_CLOSE_EVENT!r}: {sorted(written)}, а закрытый перечень называет"
        f" {sorted(WARNING_CLOSE_WRITING_SOURCES)}: у объявления имени нет права называться"
        " производителем строки журнала"
    )
    assert written <= declared, (
        "писатель строки журнала не объявляет имя значением в коде: связь «вызов и константа»"
        " порвалась"
    )
    assert (
        len(declared) >= MIN_WARNING_CLOSE_DECLARING_SOURCES
    ), f"объявителей имени {len(declared)}, а граница {MIN_WARNING_CLOSE_DECLARING_SOURCES}"
    assert len(written) >= MIN_WARNING_CLOSE_WRITING_SOURCES, (
        f"писателей имени {len(written)}, а граница {MIN_WARNING_CLOSE_WRITING_SOURCES}: снятие"
        " вызова писателя журнала не имеет права оставлять CI зелёным"
    )

    carrier = ROOT / sorted(WARNING_CLOSE_WRITING_SOURCES)[0]
    assert carrier.is_file(), f"перечень называет писателем отсутствующий файл {carrier}"
    assignments = _string_assignments(carrier.read_text(encoding="utf-8"))
    assert assignments.get("CLOSURE_JOURNAL_ACTION") == WARNING_CLOSE_EVENT, (
        "носитель держит действие строки журнала другим значением: имя журнала и закрытый реестр"
        " `AUDIT_ACTIONS` разошлись"
    )

    group = {name for name in AUDIT_ACTIONS if name.startswith("backtest.")}
    assert group == set(WARNING_CLOSE_UNPRODUCED_NAMES) | set(WARNING_CLOSE_PRODUCED_NAMES), (
        f"группа `backtest.` реестра {sorted(group)} не совпала с закрытыми перечнями имён:"
        f" без писателя {sorted(WARNING_CLOSE_UNPRODUCED_NAMES)}, с писателем"
        f" {sorted(WARNING_CLOSE_PRODUCED_NAMES)}"
    )
    assert (
        len(group) >= MIN_WARNING_CLOSE_GROUP
    ), f"имён группы `backtest.` в реестре {len(group)}, а граница {MIN_WARNING_CLOSE_GROUP}"
    assert not (
        set(WARNING_CLOSE_UNPRODUCED_NAMES) & set(WARNING_CLOSE_PRODUCED_NAMES)
    ), "одно имя стоит и с производителем, и без него"
    assert (
        WARNING_CLOSE_REGISTRY_SOURCE not in declared
    ), "файл закрытого реестра называет себя производителем собственных имён"

    # Пустота перечня обязана оставаться названным значением: литерал `frozenset()`/`set()`
    # прячет находку (приём `ADR-113`, находка среза `R4`); половина разбора обязана видеть
    # и `AnnAssign` — находка `K836` матрицы подмен `ADR-117`.
    assert len(EMPTY_WATCH_NAMES_117) == MIN_EMPTY_WATCH_NAMES_117, (
        f"имён под наблюдением {len(EMPTY_WATCH_NAMES_117)}, а граница"
        f" {MIN_EMPTY_WATCH_NAMES_117}: снятое имя красит CI"
    )
    пустота = _own_empty_literal_defects_117(
        Path(__file__).read_text(encoding="utf-8"), EMPTY_WATCH_NAMES_117
    )
    assert not пустота, (
        f"пустота перечня записана литералом {пустота}: находка «писателя нет» не имеет права"
        " прятаться за `frozenset()`/`set()`"
    )

    # Мера обязана оставаться чувствительной: файл, где имя стоит только в docstring-е,
    # писателем не является (иначе перечень расплылся бы до «всех, кто упоминает»).
    docstring_only = '"""про то, что существует backtest.warning_closed"""\nx = 1\n'
    assert WARNING_CLOSE_EVENT not in _code_string_mentions(
        docstring_only
    ), "docstring называет файл производителем события: мера разъехалась с правилом"
    assert WARNING_CLOSE_EVENT in _code_string_mentions(
        'ACTION = "backtest.warning_closed"\n'
    ), "строковая константа перестала считаться значением в коде: писателя не найти мерой"
    assert not _journal_call_names('x = describe("backtest.warning_closed")\n'), (
        "любой вызов с именем события в аргументе стал считаться записью строки журнала:"
        " писатель определяется закрытым перечнем, а не наличием имени рядом со скобкой"
    )
    assert _journal_call_names("append_audit_record(session, record)\n") == (
        "append_audit_record",
    ), "писатель журнала перестал читаться мерой: второе направление замера не сходится"
    assert _journal_call_names("audit_store.append_audit_record(session, record)\n") == (
        "append_audit_record",
    ), "вызов писателя через модуль не читается мерой: форма импорта ломает перечень"

    adr = ADR_113.read_text(encoding="utf-8")
    assert WARNING_CLOSE_EVENT in adr, "оформление среза не называет имя журнала"
    assert "0015" in adr, (
        "оформление не называет следующий свободный слот ревизий по состоянию своего замера:"
        " граница носителя подтверждения не должна читаться домыслом"
    )
    assert ADR_114.is_file(), f"оформление среза носителя подтверждения не существует: {ADR_114}"
    assert ADR_114.name in adr, (
        "`ADR-113` не называет оформление среза, закрывшего пробел «имя без производителя»:"
        " поправка обязана быть сверяемой ссылкой на файл"
    )
    assert (
        ADR_114_AMENDMENT_HEADING in adr
    ), "в `ADR-113` нет заголовка поправки, переснимающей состояние «производителя нет»"
    for mark in WARNING_CLOSE_MARKS:
        assert mark in adr, f"оформление среза не называет основание правки {mark!r}"


def test_границы_оформления_ADR_113_читаются_из_носителя() -> None:
    """Таблица границ `ADR-113` обязана называть те же числа, что держат проверки.

    Приём `ADR-094`: без машинной сверки чисел таблица границ — проза, снятый пол или
    опущенная строка оставили бы CI зелёным при усохшем правиле.
    """
    text = ADR_113.read_text(encoding="utf-8")
    части = text.split(ADR_113_FLOOR_SECTION)
    assert len(части) == 2, (
        f"раздел границ {ADR_113_FLOOR_SECTION!r} встречается в оформлении"
        f" {len(части) - 1} раз: строки таблицы читались бы из чужого раздела"
    )
    section = части[1].split("\n## ")[0]
    rows = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", section, re.MULTILINE)
    assert rows, f"в оформлении нет таблицы границ раздела {ADR_113_FLOOR_SECTION!r}"
    declared = {name: int(value) for name, value in rows}
    assert len(rows) == MIN_ADR_113_FLOOR_ROWS, (
        f"строк таблицы границ {len(rows)}, а граница {MIN_ADR_113_FLOOR_ROWS}: пол"
        " стоит ровно на замере, поэтому снятая, лишняя или пропущенная строка красит CI"
    )
    missing = sorted(set(FLOOR_FORMS_113) - set(declared))
    assert not missing, f"граница не названа в таблице оформления: {missing}"
    extra = sorted(set(declared) - set(FLOOR_FORMS_113))
    assert not extra, f"таблица называет границу вне закрытого перечня проверки: {extra}"
    wrong = _doc_floor_mismatches_118(FLOOR_FORMS_113, globals(), declared)
    assert len(FLOOR_FORMS_113) == MIN_ADR_113_FLOOR_ROWS, (
        f"строк в закрытом перечне {len(FLOOR_FORMS_113)}, а граница"
        f" {MIN_ADR_113_FLOOR_ROWS}: пол стоит ровно на замере, поэтому снятая, лишняя или"
        " пропущенная строка красит CI"
    )
    assert not wrong, "число оформления разъехалось с числом носителя: " + "; ".join(wrong)


def test_правка_11_4_называет_пару_половины_отпечатка_и_основания() -> None:
    """Вторая правка `§11.4` названа пометкой, основаниями и притязаниями о ряде подтверждения.

    Держатель — не факт наличия абзаца, а закрытые перечни: правка могла бы назвать колонки пары
    и не сказать, чем заканчивается повтор доставки и чужое подтверждение, или ввести пятое
    написание кода предупреждения под видом состояния. Четвёртый код и его порядок держит
    `test_коды_предупреждений_читаются_из_11_4_в_обе_стороны` (`tz_warning_codes`), а здесь
    дополнительно запрещены закавыченные написания кодов внутри самого дополнения.
    """
    region = _closure_amendment_region_148()
    flat = _flat(region)
    for claim in TZ_CLOSURE_PAIR_CLAIMS_148:
        assert claim in flat, f"правка `§11.4` не называет притязание {claim!r}"
    assert len(TZ_CLOSURE_PAIR_CLAIMS_148) == MIN_TZ_CLOSURE_PAIR_CLAIMS_148, (
        f"притязаний правки {len(TZ_CLOSURE_PAIR_CLAIMS_148)}, а ждёт"
        f" {MIN_TZ_CLOSURE_PAIR_CLAIMS_148}: снятая строка перечня просто теряла бы итерацию"
    )
    for name in CLOSURE_PAIR_COLUMNS_148 + CLOSURE_DIGEST_COLUMNS_148:
        assert f"`{name}`" in region, f"правка `§11.4` не называет колонку {name!r} закавыченно"
    for mark in ADR_148_MARKS:
        assert _full_token_re(mark).search(
            region
        ), f"правка `§11.4` не называет полным токеном основание {mark!r}"
    assert (
        len(ADR_148_MARKS) == MIN_ADR_148_MARKS_COUNT
    ), f"оснований правки {len(ADR_148_MARKS)}, а ждёт {MIN_ADR_148_MARKS_COUNT}"
    assert (
        f"`{ADR_148_ANSWER_MARK}`" in region
    ), f"имя ответа заказчика {ADR_148_ANSWER_MARK!r} в правке `§11.4` не закавычено"
    codes = re.findall(r"`([A-Z][A-Z_]{3,})`", region)
    assert not codes, (
        f"дополнение к `§11.4` вводит закавыченные написания кодов {sorted(set(codes))}: у "
        "раздела ровно четыре кода `§11.4`, а закрытие предупреждения — состояние карточки"
    )


def test_правка_11_4_сверяется_с_носителем_подтверждений_двумя_счётами() -> None:
    """Имена пары и половин отпечатка из правки `§11.4` обязаны совпасть с носителем.

    Первый счёт — текст ТЗ, второй — присваивания носителя и модели, прочитанные деревом без
    импорта: переименование колонки в носителе красит голову, а не оставляет ТЗ утверждать то,
    чего в базе больше нет. Третий счёт — имя ограничения из модели: его правка ТЗ словами не
    печатает, и держится оно сверкой с оформлением среза (проверка ниже).
    """
    store = CLOSURE_STORE_SOURCE_148.read_text(encoding="utf-8")
    models = CLOSURE_MODELS_SOURCE_148.read_text(encoding="utf-8")
    key = _carrier_names_148(store, CLOSURE_STORE_KEY_REGISTRY_148)
    body = _carrier_names_148(store, CLOSURE_STORE_BODY_REGISTRY_148)
    key_name = _carrier_word_148(models, CLOSURE_MODELS_KEY_NAME_148)
    assert (
        key == CLOSURE_PAIR_COLUMNS_148
    ), f"носитель называет пару {key}, а правка `§11.4` — {CLOSURE_PAIR_COLUMNS_148}"
    assert key_name == CLOSURE_PAIR_KEY_NAME_148, (
        f"модель называет ограничение пары {key_name!r}, а оформление и носитель —"
        f" {CLOSURE_PAIR_KEY_NAME_148!r}"
    )
    assert body[:MIN_CLOSURE_DIGEST_COLUMNS_148] == CLOSURE_DIGEST_COLUMNS_148, (
        f"носитель называет половины отпечатка {body[:2]}, а правка `§11.4` —"
        f" {CLOSURE_DIGEST_COLUMNS_148}"
    )
    assert len(body) == MIN_CLOSURE_BODY_COLUMNS_148, (
        f"колонок тела ряда подтверждений {len(body)}, а граница"
        f" {MIN_CLOSURE_BODY_COLUMNS_148}: пол стоит ровно на замере, поэтому снятая колонка"
        " тела красит CI, а не сужает ряд молча"
    )
    assert not (set(key) & set(body)), "колонка пары стоит и в теле ряда — составы разошлись"
    region = _closure_amendment_region_148()
    for name in key + body[:MIN_CLOSURE_DIGEST_COLUMNS_148]:
        assert f"`{name}`" in region, f"правка `§11.4` не называет колонку {name!r} из носителя"


def test_оформление_ADR_148_называет_ограничение_пары_и_основания() -> None:
    """Оформление обязано назвать имя ограничения пары, отступление от `§4.1` и основания.

    Правка ТЗ говорит про пару словами, а именем ограничения распоряжается носитель и ревизия
    `0016`: единственное место, где имя сверяется с текстом, — оформление среза. Отступление от
    закрытого перечня `§4.1` обязано быть названо основанием, иначе «отношения нет в перечне»
    выглядело бы позабытым, а не решённым (приём `ADR-114` п. 4 и `ADR-082` поправка 1).
    """
    text = ADR_148.read_text(encoding="utf-8")
    assert (
        CLOSURE_PAIR_KEY_NAME_148 in text
    ), "оформление не называет имя ограничения пары, которое держат носитель и ревизия"
    for name in CLOSURE_PAIR_COLUMNS_148 + CLOSURE_DIGEST_COLUMNS_148:
        assert f"`{name}`" in text, f"оформление не называет колонку {name!r}"
    for mark in ADR_148_MARKS:
        assert mark in text, f"оформление не называет основание правки {mark!r}"
    for phrase in ("§4.1", "§4.8", "§11.4"):
        assert phrase in text, f"оформление не называет раздел {phrase}: отступление не названо"


def test_границы_оформления_ADR_148_читаются_из_носителя() -> None:
    """Таблица границ `ADR-148` обязана называть те же числа, что держат проверки.

    Приём `FLOOR_FORMS_113`, `FLOOR_FORMS_094`: без машинной сверки чисел таблица границ —
    проза, снятый пол или опущенная строка оставили бы CI зелёным при усохшем правиле.
    """
    text = ADR_148.read_text(encoding="utf-8")
    части = text.split(ADR_148_FLOOR_SECTION)
    assert len(части) == 2, (
        f"раздел границ {ADR_148_FLOOR_SECTION!r} встречается в оформлении"
        f" {len(части) - 1} раз: строки таблицы читались бы из чужого раздела"
    )
    section = части[1].split("\n## ")[0]
    rows = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", section, re.MULTILINE)
    assert rows, f"в оформлении нет таблицы границ раздела {ADR_148_FLOOR_SECTION!r}"
    declared = {name: int(value) for name, value in rows}
    assert len(rows) == MIN_ADR_148_FLOOR_ROWS, (
        f"строк таблицы границ {len(rows)}, а граница {MIN_ADR_148_FLOOR_ROWS}: пол"
        " стоит ровно на замере, поэтому снятая, лишняя или пропущенная строка красит CI"
    )
    missing = sorted(set(FLOOR_FORMS_148) - set(declared))
    assert not missing, f"граница не названа в таблице оформления: {missing}"
    extra = sorted(set(declared) - set(FLOOR_FORMS_148))
    assert not extra, f"таблица называет границу вне закрытого перечня проверки: {extra}"
    wrong = _doc_floor_mismatches_118(FLOOR_FORMS_148, globals(), declared)
    assert len(FLOOR_FORMS_148) == MIN_ADR_148_FLOOR_ROWS, (
        f"строк в закрытом перечне {len(FLOOR_FORMS_148)}, а граница"
        f" {MIN_ADR_148_FLOOR_ROWS}: пол стоит ровно на замере, поэтому снятая, лишняя или"
        " пропущенная строка красит CI"
    )
    assert not wrong, "число оформления разъехалось с числом носителя: " + "; ".join(wrong)


def test_слова_отказа_и_правила_TOTP_замкнуты_и_достижимы() -> None:
    """Каждое слово отказа звучит в носителе не один раз, а TOTP требуют ровно две операции."""
    source = lifecycle_layer_source()
    assert (
        len(lifecycle_layer.REFUSAL_WORDS) >= MIN_LIFECYCLE_REFUSAL_WORDS
    ), "закрытый перечень слов отказа усох ниже границы среза"
    thin = [
        name
        for name in lifecycle_layer.REFUSAL_WORDS
        if re.search(rf"\b{name}\b", source) is None or len(re.findall(rf"\b{name}\b", source)) < 2
    ]
    assert not thin, f"слово отказа объявлено и не используется (снятая ветвь отказа): {thin}"
    totp_rules = tuple(
        rule.kind for rule in lifecycle_layer.TRANSITION_RULES.values() if rule.requires_totp
    )
    assert set(totp_rules) == {"contour_change", "released"}, (
        "требование TOTP разошлось с `§2` (смена контура) и `§2.5`/`§5.3` (ручная разблокировка):"
        f" слой требует её у {totp_rules}"
    )
    assert len(totp_rules) >= MIN_LIFECYCLE_TOTP_RULES


def test_запись_токена_и_право_мутации_сверяются_с_перечнем_кредитований() -> None:
    """Контур адресует уже существующую запись `credentials`, а не заводит третий `kind`."""
    kinds = lifecycle_layer.CONTOUR_CREDENTIAL_KIND
    assert set(kinds) == set(lifecycle_layer.CONTOURS), "отображение контуров неполное"
    assert set(kinds.values()) <= set(
        CREDENTIAL_KINDS
    ), f"слой завёл бы новый `kind`: {sorted(set(kinds.values()) - set(CREDENTIAL_KINDS))}"
    mutation = lifecycle_layer.CONTOUR_BROKER_MUTATION
    assert set(mutation) == set(lifecycle_layer.CONTOURS)
    assert {c for c, allowed in mutation.items() if allowed} == {
        "sandbox",
        "production",
    }, "`paper` получил право на брокерскую мутацию (`§2.4`: у него только внутренняя книга)"


def test_границы_оформления_среза_читаются_из_носителя() -> None:
    """Таблица границ `ADR-091` обязана называть те же числа, что держит носитель."""
    text = ADR_091.read_text(encoding="utf-8")
    section = text.split(LIFECYCLE_FLOOR_SECTION, 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", section, re.MULTILINE)
    assert rows, f"в оформлении нет таблицы границ раздела {LIFECYCLE_FLOOR_SECTION!r}"
    assert (
        len(rows) >= MIN_LIFECYCLE_FLOOR_ROWS
    ), f"строк таблицы границ {len(rows)}, а граница {MIN_LIFECYCLE_FLOOR_ROWS}"
    wrong = []
    for name, declared in rows:
        holder = lifecycle_layer if hasattr(lifecycle_layer, name) else None
        value = getattr(holder, name, None) if holder is not None else globals().get(name)
        if value != int(declared):
            wrong.append(f"{name}: оформление пишет {declared}, носитель — {value!r}")
    assert not wrong, "число оформления разъехалось с числом носителя: " + "; ".join(wrong)
    again = sorted({name for name, _ in rows if [n for n, _ in rows].count(name) > 1})
    assert not again, f"имя границы названо в таблице дважды: {again}"


# --- ссылка прогона на ряд, сверяемая манифестом (`T-506` срез `R2a`, `ADR-092`) ----------

#: Оформление этого среза: форма ссылки, исходы сверки и границы читаются машинно, а остаток
#: обязан быть назван словом — иначе «ссылка сверяемая» выглядит как «ссылка есть».
ADR_092: Final = (
    ROOT
    / "docs"
    / "adr"
    / ("ADR-092-backtest-run-record-dataset-reference-manifest-link-and-verifiable-row-gate.md")
)
RUN_LINK_FLOOR_SECTION: Final = "Границы среза (`ADR-092`)"
MIN_RUN_LINK_FLOOR_ROWS: Final[int] = 7
RUN_LINK_FLOOR_NAMES: Final[tuple[str, ...]] = (
    "MIN_DATASET_WORD_LOCKS_092",
    "MIN_DATASET_092_GUARD_MARKS",
    "MIN_DATASET_092_REFUSAL_WORDS",
    "MIN_RUN_LINK_FORMS",
    "MIN_RUN_LINK_VERDICTS",
    "MIN_RUN_LINK_HALVES",
    "MIN_RUN_LINK_COUNTS",
)
MIN_RUN_LINK_FORMS: Final[int] = 3
MIN_RUN_LINK_VERDICTS: Final[int] = 7
MIN_RUN_LINK_HALVES: Final[int] = 2
MIN_RUN_LINK_COUNTS: Final[int] = 3

#: Ядро оформления среза обязано называться не реже двух раз: одиночное упоминание стирается
#: вместе с абзацем, и оформление перестаёт отвечать за форму ссылки, оставаясь зелёным.
RUN_LINK_MARKS: Final[tuple[str, ...]] = (
    "ADR-092",
    "T-506",
    "run-record/2",
    "run-record/1",
    "packages/backtest/run_catalog.py",
    "packages/backtest/datasets.py",
    "tests/unit/test_backtest_run_catalog.py",
    "tests/unit/test_backtest_dataset_manifest.py",
    "manifest_descriptor_sha256",
    "manifest_facts_sha256",
    "NO_MANIFEST_IDENTITY",
    "reference_manifest_not_named",
    "reference_manifest_identity_diverged",
    "DatasetReference",
    "ADR-080",
    "ADR-086",
    "ADR-089",
)
MIN_RUN_LINK_MARKER_MENTIONS: Final = 2


def carrier_constant_values(source: Path) -> dict[str, object]:
    """Значения констант верхнего уровня исходника, разобранные из дерева (только литералы)."""
    values: dict[str, object] = {}
    for node in tree(source).body:
        targets: list[ast.expr]
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        else:
            continue
        if value is None:
            continue
        try:
            literal = ast.literal_eval(value)
        except ValueError:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                values[target.id] = literal
    return values


def module_constant_names(source: Path, name: str) -> tuple[str, ...]:
    """Имена, из которых собран кортеж константы верхнего уровня: второй грамматики перечня нет."""
    for node in tree(source).body:
        target: ast.expr
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        else:
            continue
        if not isinstance(target, ast.Name) or target.id != name:
            continue
        if isinstance(value, ast.Tuple | ast.List):
            return tuple(element.id for element in value.elts if isinstance(element, ast.Name))
    raise AssertionError(f"константы {name!r} в исходнике {source.name} нет или она не кортеж имён")


def test_слов_сверки_ссылки_с_манифестом_подменено_не_было() -> None:
    """Два новых вердикта и строка «манифеста нет» заперты значениями, перечень исходов замкнут.

    Слово вердикта читается слоем само с собой: подмена не видна поведением, потому что и писатель,
    и читатель используют одну константу. Поэтому имена и значения названы гейтом числами (приём
    `DATASET_LOCKED_WORDS`), а закрытость перечня исходов сверяется в обе стороны: вычеркнутый
    исход красит голову так же, как лишняя пара «вердикт без имени в замке».
    """
    assert len(DATASET_LOCKED_WORDS_092) >= MIN_DATASET_WORD_LOCKS_092, (
        f"запертых слов среза {len(DATASET_LOCKED_WORDS_092)}, а граница"
        f" {MIN_DATASET_WORD_LOCKS_092}"
    )
    names = [name for name, _ in DATASET_LOCKED_WORDS_092]
    assert len(set(names)) == len(names), "в реестре слов среза появилось повторное имя"

    values = carrier_constant_values(DATASET_CARRIER_SOURCE) | carrier_constant_values(
        CARRIER_SOURCE
    )
    wrong: list[str] = []
    for name, expected in DATASET_LOCKED_WORDS_092:
        got = values.get(name, "<константы нет>")
        if got != expected:
            wrong.append(f"{name}: слой даёт {got!r}, гейт ждёт {expected!r}")
    assert not wrong, "носитель называет другие слова: " + "; ".join(wrong)

    listed = module_constant_names(DATASET_CARRIER_SOURCE, "DATASET_REFERENCE_VERDICTS")
    assert tuple(datasets.DATASET_REFERENCE_VERDICTS) == tuple(
        getattr(datasets, name) for name in listed
    ), "перечень исходов собран не именами констант — появилась вторая грамматика вердикта"
    locked_verdicts = {
        name
        for name, _ in DATASET_LOCKED_WORDS + DATASET_LOCKED_WORDS_092
        if name.startswith("DATASET_REFERENCE_")
    }
    assert set(listed) == locked_verdicts, (
        "исход сверки ссылки не заперт значением или заперт без имени: "
        f"{sorted(set(listed) ^ locked_verdicts)}"
    )
    assert (
        len(listed) >= MIN_RUN_LINK_VERDICTS
    ), f"исходов сверки ссылки {len(listed)}, а граница {MIN_RUN_LINK_VERDICTS}"

    # Строка «манифеста нет» живёт одним носителем: второй словарь о том же свойстве обязан быть
    # видимым, а не молчаливым — `datasets.py` обязан импортировать имя, а не объявлять своё.
    assigned: set[str] = set()
    for node in tree(DATASET_CARRIER_SOURCE).body:
        targets: list[ast.expr]
        if isinstance(node, ast.AnnAssign):
            targets = [node.target]
        elif isinstance(node, ast.Assign):
            targets = list(node.targets)
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name) and target.id == "NO_MANIFEST_IDENTITY":
                assigned.add(target.id)
    assert not assigned, "datasets.py объявил свою строку «манифеста нет» — второй носитель слова"
    imported = {
        alias.name
        for node in tree(DATASET_CARRIER_SOURCE).body
        if isinstance(node, ast.ImportFrom) and node.module == "packages.backtest.run_catalog"
        for alias in node.names
    }
    assert (
        "NO_MANIFEST_IDENTITY" in imported
    ), "datasets.py перестал читать строку карточки из её носителя"
    assert (
        "DIGEST_HEX_CHARS" in imported
    ), "грамматика отпечатка разъехалась: datasets.py перестал читать длину отпечатка у носителя"
    dataset_digest_chars = getattr(datasets, "DIGEST_HEX_CHARS", None)
    assert isinstance(
        dataset_digest_chars, int
    ), "грамматика отпечатка разъехалась: у слоя датасетов нет общей длины отпечатка"
    assert dataset_digest_chars == run_catalog.DIGEST_HEX_CHARS, (
        "у отпечатка манифеста и у отпечатка записи разная длина — одна грамматика перестала"
        " быть общей"
    )


def test_защитных_ветвей_и_отказов_сверки_ссылки_с_манифестом_снято_не_было() -> None:
    """Ветви разбора и отказы этого среза названы различимыми фразами по одному разу.

    Половину защит нельзя вызвать поведением: `DatasetReferenceVerdict` не пропускает противоречие
    в собственный конструктор, а `DatasetReference` — четвёртую форму ссылки. Снятие такой ветви
    осталось бы зелёным, поэтому фраза отказа обязана входить ровно в одно сообщение (приём
    `PLANNER_CONTROL_WORDS`), а фраза ветви — ровно в один конструктор исхода.
    """
    assert len(DATASET_092_GUARD_MARKS) >= MIN_DATASET_092_GUARD_MARKS, (
        f"реестр слов ветвей усох до {len(DATASET_092_GUARD_MARKS)} при поле"
        f" {MIN_DATASET_092_GUARD_MARKS}"
    )
    assert len(DATASET_092_REFUSAL_WORDS) >= MIN_DATASET_092_REFUSAL_WORDS, (
        f"реестр слов отказов усох до {len(DATASET_092_REFUSAL_WORDS)} при поле"
        f" {MIN_DATASET_092_REFUSAL_WORDS}"
    )
    for registry in (DATASET_092_GUARD_MARKS, DATASET_092_REFUSAL_WORDS):
        assert len(set(registry)) == len(registry), "в реестре появилась повторная фраза"
        nested = sorted(
            first
            for first in registry
            for second in registry
            if first != second and first in second
        )
        assert not nested, f"фраза реестра тонет в другой фразе того же реестра: {nested}"

    refusals: list[str] = []
    verdict_rows: list[str] = []
    for source in (DATASET_CARRIER_SOURCE, CARRIER_SOURCE):
        for node in ast.walk(tree(source)):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
                refusals.append(ast.unparse(node))
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "DatasetReferenceVerdict"
            ):
                verdict_rows.append(ast.unparse(node))
    assert refusals, "у носителя не осталось ни одного сообщения отказа"
    assert verdict_rows, "у носителя не осталось ни одного конструктора исхода"

    for word in DATASET_092_REFUSAL_WORDS:
        hits = sum(1 for message in refusals if word in message)
        assert hits == 1, (
            f"отказ этого среза назван не одним сообщением ({hits} совпадений): {word!r} —"
            " снятие или перенос отказа не должен прятаться за соседним текстом"
        )
    for mark in DATASET_092_GUARD_MARKS:
        hits = sum(1 for row in verdict_rows if mark in row)
        assert hits == 1, (
            f"ветвь разбора названа не одним исходом ({hits} совпадений): {mark!r} —"
            " снятая ветвь обязана красить CI, а не молчать"
        )


def test_формы_ссылки_и_счёта_её_проверки_замкнуты_числами() -> None:
    """Три формы ссылки, две половины манифеста и три счёта его проверки — числа этого среза.

    Четвёртой формы нет: «манифест без суммы» означает две разные суммы в одной записи, а «одна
    половина» не отвечает на вопрос «тот ли это манифест». Отпечаток манифеста обязан читаться
    тремя независимыми прогонами: файл манифеста при чтении, разобранный манифест при сверке и
    ссылка, собранная из манифеста. Числа держит этот гейт, потому что поведение их не видит:
    лишний ключ раздела отвергается, а снятый счёт — нет.
    """
    keys = carrier_constant_values(CARRIER_SOURCE).get("DATASET_KEYS")
    assert isinstance(keys, tuple), f"DATASET_KEYS читаются не списком: {keys!r}"
    assert {
        "manifest_descriptor_sha256",
        "manifest_facts_sha256",
    } <= set(keys), f"ссылка прогона перестала хранить половины манифеста: {keys}"

    # Аргументы конструктора собираются словарём: сами семь форм перечислены ниже,
    # и каждая из них обязана быть названа, а не собрана общей грамматикой.
    base: dict[str, Any] = {
        "label": "ряд",
        "instrument_uid": "INSTR-M1",
        "interval_length": timedelta(days=1),
        "rows": 4,
        "first_bar_ts": datetime(2026, 6, 1, tzinfo=UTC),
        "last_bar_ts": datetime(2026, 6, 5, tzinfo=UTC),
        "declared_rows_sha256": None,
    }
    digest_a, digest_b = "a" * 64, "b" * 64
    accepted = 0
    legal_refusals: list[str] = []
    for changes in (
        {},
        {"declared_rows_sha256": digest_a},
        {
            "declared_rows_sha256": digest_a,
            "manifest_descriptor_sha256": digest_a,
            "manifest_facts_sha256": digest_b,
        },
    ):
        try:
            run_catalog.DatasetReference(**{**base, **changes})
        except run_catalog.RunCatalogSetupError:
            legal_refusals.append(str(sorted(changes)))
        else:
            accepted += 1
    assert (
        not legal_refusals
    ), f"законная форма ссылки отказала: {legal_refusals} — форма ссылки сократилась"
    assert accepted >= MIN_RUN_LINK_FORMS, (
        f"форм ссылки {accepted}, а граница {MIN_RUN_LINK_FORMS}: «ничего», «сумма» и"
        " «сумма + манифест» обязаны различаться"
    )

    refused = 0
    passed_illegal: list[str] = []
    for changes in (
        # манифест назван, суммы нет; одна половина без второй; та же ошибка с другой половины;
        # отпечаток не по грамматике — четыре отказа, и все четыре названы слоем словами
        {"manifest_descriptor_sha256": digest_a, "manifest_facts_sha256": digest_b},
        {"declared_rows_sha256": digest_a, "manifest_descriptor_sha256": digest_a},
        {"declared_rows_sha256": digest_a, "manifest_facts_sha256": digest_b},
        {
            "declared_rows_sha256": digest_a,
            "manifest_descriptor_sha256": digest_a,
            "manifest_facts_sha256": "не отпечаток",
        },
    ):
        try:
            run_catalog.DatasetReference(**{**base, **changes})
        except run_catalog.RunCatalogSetupError:
            refused += 1
        else:
            passed_illegal.append(str(sorted(changes)))
    assert not passed_illegal, (
        f"форма ссылки, которой нет, прошла конструктор: {passed_illegal} — четвёртая форма стала"
        " законной"
    )
    assert refused == 4, f"отказанных форм {refused} — перечень законных форм размывается"

    reference_fields = {field.name for field in fields(run_catalog.DatasetReference)}
    assert {
        "declared_rows_sha256",
        "manifest_descriptor_sha256",
        "manifest_facts_sha256",
    } <= reference_fields, f"у ссылки уехали поля сверки: {sorted(reference_fields)}"

    halves = datasets.MANIFEST_DIGEST_KEYS
    assert set(halves) == {"descriptor", "facts"}, f"половины манифеста разъехались: {halves}"
    assert len(halves) >= MIN_RUN_LINK_HALVES, (
        f"половин манифеста {len(halves)}, а граница {MIN_RUN_LINK_HALVES}: третья половина —"
        " вторая версия формы под видом нынешней"
    )

    def digest_sites(function_name: str) -> int:
        function = next(
            (
                node
                for node in tree(DATASET_CARRIER_SOURCE).body
                if isinstance(node, ast.FunctionDef) and node.name == function_name
            ),
            None,
        )
        if function is None:
            return 0
        hits = 0
        for node in ast.walk(function):
            rendered = ast.unparse(node)
            if isinstance(node, ast.Call | ast.Compare) and "digest" in rendered:
                hits += 1
        return hits

    counts = {
        "decode_manifest": digest_sites("decode_manifest"),
        "reference_verdict": digest_sites("reference_verdict"),
        "dataset_reference": digest_sites("dataset_reference"),
    }
    missing = sorted(name for name, hits in counts.items() if hits == 0)
    assert not missing, (
        f"отпечаток манифеста больше не перечитывается в {missing} — счёт сверки пропал, а вердикт"
        " остался"
    )
    total = sum(counts.values())
    assert total >= MIN_RUN_LINK_COUNTS, (
        f"счетов отпечатка манифеста {total}, а граница {MIN_RUN_LINK_COUNTS}: файл манифеста,"
        " разобранный манифест и ссылка, собранная по нему"
    )

    body = next(
        node
        for node in tree(DATASET_CARRIER_SOURCE).body
        if isinstance(node, ast.FunctionDef) and node.name == "run_record_verdict"
    )
    calls: dict[str, int] = {"catalog_manifests": 0, "reference_verdict": 0}
    for node in ast.walk(body):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in calls:
            calls[node.func.id] += 1
    assert calls == {
        "catalog_manifests": 1,
        "reference_verdict": 1,
    }, f"стык записи прогона и каталога обзавёлся вторым чтением или второй сверкой: {calls}"


def test_чисел_границ_этого_оформления_и_носителя_одинаковы() -> None:
    """Таблица границ `ADR-092` обязана называть те же числа, что держит гейт и носитель."""
    text = ADR_092.read_text(encoding="utf-8")
    section = text.split(RUN_LINK_FLOOR_SECTION, 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", section, re.MULTILINE)
    assert rows, f"в оформлении нет таблицы границ раздела {RUN_LINK_FLOOR_SECTION!r}"
    assert (
        len(rows) >= MIN_RUN_LINK_FLOOR_ROWS
    ), f"строк таблицы границ {len(rows)}, а граница {MIN_RUN_LINK_FLOOR_ROWS}"
    assert len(RUN_LINK_FLOOR_NAMES) == MIN_RUN_LINK_FLOOR_ROWS, (
        "пол числа строк таблицы границ обязан равняться числу названных гейтом границ:"
        " понизить пол, не пересняв перечень, нельзя"
    )
    missing = sorted(set(RUN_LINK_FLOOR_NAMES) - {name for name, _ in rows})
    assert not missing, f"описание перестало называть границу гейта: {missing}"
    unknown = sorted({name for name, _ in rows} - set(RUN_LINK_FLOOR_NAMES))
    assert not unknown, f"описание назвало границу, которой гейт не держит: {unknown}"
    wrong = []
    for name, declared in rows:
        value = globals().get(name)
        if value != int(declared):
            wrong.append(f"{name}: оформление пишет {declared}, гейт — {value!r}")
    assert not wrong, "число оформления разъехалось с числом гейта: " + "; ".join(wrong)
    again = sorted({name for name, _ in rows if [n for n, _ in rows].count(name) > 1})
    assert not again, f"имя границы названо в таблице дважды: {again}"


def test_ADR_092_называет_формы_ссылки_и_её_остатки() -> None:
    """Оформление обязано называть форму ссылки, два новых исхода и отказанные половины."""
    assert ADR_092.exists(), "оформление среза `T-506 R2a` не найдено"
    text = ADR_092.read_text(encoding="utf-8")
    thin = [mark for mark in RUN_LINK_MARKS if text.count(mark) < MIN_RUN_LINK_MARKER_MENTIONS]
    assert not thin, f"оформление перестало называть ядро среза: {thin}"


# --- страницы раздела «Прогоны»: слова, подписи и числа слоя (`ADR-097` поправка 1) ---------
#
# Матрица подмен текста слоя `apps/web/routes/backtests.py` (`ADR-097` раздел 8) показала
# системный пробел: проверки раздела держали подписи, домены и числа **импортами из самого
# слоя**, поэтому подмена литерала у определения оставалась зелёной — слой ссылался сам на
# себя. Реестры ниже держат те же значения литералами контракта: подмена слова, подписи,
# ключа контекста, доменного вердикта или inline-числа красит CI, даже когда слой остался
# внутренне непротиворечивым. Каждая строка реестра обязана встречаться в слое.

PAGE_LAYER_097: Final = ROOT / "apps" / "web" / "routes" / "backtests.py"

#: Отметки констант-фраз слоя: имя константы → подстрока, обязана стоять в её значении
#: ровно один раз. Для четырёх имён-путей и состояний `app.state` подстрока обязана
#: совпадать со значением целиком (`PAGE_PATH_NAMES_097`).
PAGE_MARKS_097: Final = MappingProxyType(
    {
        "BACKTESTS_PATH": "/backtests",
        "RUN_UID_SEGMENT": "run_uid",
        "RUNS_DIR_STATE": "backtest_runs_dir",
        "DATASETS_DIR_STATE": "backtest_datasets_dir",
        "LIST_EMPTY_NOTE": "Это не «бэктесты не запускались»",
        "RUNS_DIR_UNSET_NOTE": "«записей нет» и «носитель не подключён» — разные утверждения",
        "TRUNCATION_NOTE": "скрытые записи — самые старые",
        "DATASETS_DIR_UNSET_NOTE": "отсутствие сверки манифеста — названная граница",
        "GAPS_IN_DATA_NOTE": "код остаётся неизмеренным",
        "CARD_ABSENT_NOTE": "Ответ один для трёх случаев",
        "CARD_UNREADABLE_NOTE": "Значения не печатаются",
        "REMAINDER_LAUNCH_NOTE": "запуска с этой страницы нет",
        "REMAINDER_TRADES_NOTE": "разошёлся бы с движком прогона",
        "REMAINDER_EQUITY_NOTE": "график с заштрихованной просадкой",
        # Отметка переснята срезом `ADR-116`: основание границы дополнено фразой о том, что
        # подтверждение оператора заведено, и прежняя отметка «страницы сравнения нет» из него
        # выпала. Новая отметка держит ту же границу, но полной формулировкой слоя.
        "REMAINDER_COMPARE_NOTE": "страницы сравнения двух прогонов нет",
        # `ADR-116`: закрытие кода подтверждением оператора. Отметки выбираются так, чтобы ни
        # одна не входила в текст другой: подмена одной фразы другой стала бы невидимой.
        "CLOSURE_TABLE_NOTE": "не её имя и не время",
        "CLOSE_NOT_RAISED_NOTE": "если код не поднят",
        "CLOSE_REASON_FIELD": "reason",
        "NOTE_QUERY": "note",
        "WARNING_CLOSE_SEGMENT": "warnings",
        "WARNING_CLOSE_ACTION": "close",
        "WARNING_CODE_SEGMENT": "warning_code",
        # `ADR-116`: отметка непонятой отметки итога. Отметка выбрана полной фразой основания,
        # чтобы подмена текста границы не осталась зелёной.
        "NOTE_UNPARSED_TEXT": "кода такой отметки нет в перечне итогов раздела",
    }
)

PAGE_PATH_NAMES_097: Final = frozenset(
    {"BACKTESTS_PATH", "RUN_UID_SEGMENT", "RUNS_DIR_STATE", "DATASETS_DIR_STATE"}
)

#: Границы и коды ответов раздела — значения контракта, а не импорты слоя.
PAGE_NUMBERS_097: Final = MappingProxyType(
    {"RUNS_PAGE_ROWS": 20, "ABSENT_STATUS": 404, "UNREADABLE_STATUS": 500}
)

#: Подписи строк карточки, запертые по таблице сборки: имя функции слоя → кортеж подписей
#: в порядке печати. Порядок — часть правила (колонки карточки обязан читать человек).
PAGE_ROW_LABELS_097: Final = MappingProxyType(
    {
        "_identity_rows": (
            "Идентификатор прогона",
            "Форма записи",
            "Момент выпуска записи",
            "Экземпляр стратегии",
            "Режим заглядывания вперёд",
            "Версия формул",
            "Отпечаток половины входа",
            "Отпечаток половины результата",
        ),
        "_dataset_rows": (
            "Метка датасета",
            "Инструмент прогона",
            "Интервал",
            "Свечей в отрезке",
            "Первая свеча отрезка",
            "Последняя свеча отрезка",
            "Сумма строк ряда (объявлена прогоном)",
            "Половина описания манифеста",
            "Половина контрольных значений манифеста",
            "Сверка ссылки с каталогом манифестов",
            "Сверка ссылки с каталогом манифестов",
        ),
        "_configuration_rows": (
            "Начальный капитал",
            "Наблюдений в году",
            "Комиссия, б.п.",
            "Минимальная комиссия",
            "Комиссия за лот",
            "Источник спреда",
            "Постоянный спред, б.п.",
            "Позиция в очереди",
            "Предел участия",
            "Проскальзывание рыночной заявки, б.п.",
            "Правило гэпа",
            "Корпоративные события",
            "Реинвестирование дивидендов",
            "Налог",
        ),
        "_geometry_rows": (
            "Свечей в ряду",
            "Первая свеча",
            "Последняя свеча",
            "Длительность интервала",
            "Разрывов между соседними свечами",
            "Баров подразумевается в разрывах",
            "Наибольший шаг, в интервалах",
        ),
        "_manifest_rows": (
            "Исход сверки ссылки",
            "Датасеты-кандидаты",
            "Поля объявления, которые разошлись",
            "Половины носителя, которые разошлись",
        ),
    }
)

MIN_PAGE_ROW_LABELS_097: Final = 44

#: Поля датаклассов вывода слоя с аннотациями: подмена имени поля красит контракт, а
#: пустое значение по умолчанию у `CardRow.note` — обязанность слоя не печатать пояснение.
PAGE_ROW_FIELDS_097: Final = MappingProxyType(
    {
        "ListRow": (
            ("run_uid", "str"),
            ("address", "str"),
            ("strategy_id", "str"),
            ("interval", "str"),
            ("period", "str"),
            ("net_result", "str"),
            ("drawdown_max_depth", "str"),
            ("trades_completed", "str"),
            ("gate_label", "str"),
            ("gate_class", "str"),
            ("raised_count", "str"),
        ),
        "CardRow": (("label", "str"), ("value", "str"), ("note", "str")),
        "WarningRow": (
            ("code", "str"),
            ("code_label", "str"),
            ("verdict", "str"),
            ("verdict_label", "str"),
            ("verdict_class", "str"),
            ("verdict_hint", "str"),
            ("measured", "str"),
            ("detail", "str"),
            ("reasons", "tuple[str, ...]"),
            ("close_state", "str"),
            ("close_label", "str"),
            ("close_class", "str"),
            ("close_hint", "str"),
            ("close_author", "str"),
            ("close_moment", "str"),
            ("close_journal", "str"),
            ("close_address", "str"),
        ),
        # `ADR-116`: состояние закрытия кода — отдельное отображение слоя, а не поле `WarningRow`:
        # у него своя граница («не прочитано» ≠ «не закрыто») и свой адрес формы.
        "ClosureState": (
            ("code", "str"),
            ("state", "str"),
            ("author", "str"),
            ("moment", "str"),
            ("journal", "str"),
            ("address", "str"),
        ),
        "ScalarRow": (("name", "str"), ("value", "str"), ("unit", "str"), ("absent_reason", "str")),
        "SeriesRow": (
            ("name", "str"),
            ("points", "str"),
            ("unit", "str"),
            ("absent_reason", "str"),
        ),
    }
)

#: Пара «поле списка → имя метрики `§11.2»`. Отдельный реестр заведён из-за находки матрицы
#: подмен (`ADR-097`, поправка 1): страница спрашивала `net_profit`, `max_drawdown` и
#: `total_trades`, которых в наборе метрик нет, и три клетки списка печатали пустоту.
PAGE_LIST_METRICS_097: Final = (
    ("net_result", "net_result"),
    ("drawdown_max_depth", "drawdown_max_depth"),
    ("trades_completed", "trades_completed"),
)

MIN_PAGE_LIST_METRICS_097: Final = 3

#: Ключи контекста страниц: набор замкнут, лишний или пропавший ключ красит контракт
#: (шаблон читает именно эти имена).
PAGE_CONTEXT_KEYS_097: Final = MappingProxyType(
    {
        "backtests_page": (
            "page_title",
            "placard",
            "rows",
            "shown",
            "total",
            "hidden",
            "truncated",
            "window",
            "boundary_note",
            "empty_note",
            "truncation_note",
        ),
        "_card_base": (
            "state_note",
            "action_note",
            "page_title",
            "placard",
            "run_uid",
            "closure_boundary",
            "closure_note",
            "close_not_raised_note",
            "close_reason_field",
            "close_reason_min",
            "close_reason_max",
            "identity_rows",
            "dataset_rows",
            "configuration_rows",
            "parameter_rows",
            "scalar_rows",
            "series_rows",
            "warning_rows",
            "geometry_rows",
            "gaps_note",
            "remainders",
        ),
        "backtest_run_page": (
            # `ADR-116`: карточка называется состояние закрытия кодов отдельной границей, когда
            # носитель подтверждений отказал, — перечень ключей переснят этим срезом.
            "closure_boundary",
            "identity_rows",
            "dataset_rows",
            "configuration_rows",
            "parameter_rows",
            "scalar_rows",
            "series_rows",
            "warning_rows",
            "geometry_rows",
            "gate_label",
            "gate_class",
            "gate_boundary",
        ),
    }
)

#: Основания, названные докстрингами слоя: имя (модуль, класс или функция) → подстроки,
#: которые обязаны стоять в его докстринге. Переписанный без основания докстринг красит CI.
PAGE_DOCSTRINGS_097: Final = MappingProxyType(
    {
        "__module__": ("§9.3 п. 19", "§11.4", "ничего не"),
        "ListRow": ("три числа результата", "подменяется нулём"),
        "CardRow": ("подпись → значение"),
        "WarningRow": ("Один код `§11.4`"),
        "ScalarRow": ("Скалярная метрика `§11.2`"),
        "SeriesRow": ("Сам ряд страница не печатает"),
        "_state_dir": ("пустым значением по умолчанию",),
        "_carrier_records": ("Половинчатого перечня страница не печатает никогда",),
        "_interval_text": ("минуты целиком", "второго перечня интервалов"),
        "_list_row": ("набора `§11.2`",),
        "_scalar_value": ("вне закрытого набора",),
        "_measured_text": ("у кода без числа единицы нет намеренно",),
        "_warning_rows": ("а не по алфавиту",),
        "_geometry_rows": ("рядом с неизмеримым `GAPS_IN_DATA`",),
        "_manifest_rows": ("словами носителя",),
        "_dataset_rows": ("`NO_DECLARED_CHECKSUM`",),
        "_configuration_rows": ("не подставляет «значения по умолчанию»",),
        "_card_state": ("запись не читается",),
        "backtests_page": ("окно последних `RUNS_PAGE_ROWS`",),
        "_card_base": ("отдельная страница-исключение",),
        "backtest_run_page": ("сверка ссылки — одним вызовом `run_record_verdict`",),
    }
)


def _page_layer_tree() -> ast.Module:
    return tree(PAGE_LAYER_097)


def _page_module_constants(module: ast.Module) -> dict[str, ast.expr]:
    values: dict[str, ast.expr] = {}
    for node in module.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                values[node.target.id] = node.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value
    return values


def _page_function(module: ast.Module, name: str) -> ast.FunctionDef:
    for node in module.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"в слое страниц нет функции {name!r}: {PAGE_LAYER_097}")


def test_слова_страниц_раздела_заперты_значениями_контракта_а_не_импортами_слоя() -> None:
    """Подмена фразы раздела не может остаться зелёной: отметки живут литералами контракта."""
    module = _page_layer_tree()
    constants = _page_module_constants(module)
    missing = [name for name in PAGE_MARKS_097 if name not in constants]
    assert not missing, f"константы фраз раздела пропали из слоя: {missing}"
    extra = sorted(
        name
        for name, value in constants.items()
        if isinstance(value, ast.Constant)
        and isinstance(value.value, str)
        and name not in PAGE_MARKS_097
        and not name.startswith("_")
    )
    assert not extra, f"в слое появилась необъяснённая строковая константа: {extra}"
    marks: dict[str, str] = {}
    texts: dict[str, str] = {}
    for name, mark in PAGE_MARKS_097.items():
        value = constants[name]
        assert isinstance(value, ast.Constant), f"{name}: значение обязано быть литералом"
        text = value.value
        assert isinstance(text, str), f"{name}: значение обязано быть строковым литералом"
        дефект = _mark_occurrence_defect_117(
            name, mark, text, точное_совпадение=name in PAGE_PATH_NAMES_097
        )
        assert дефект is None, дефект
        marks[name] = mark
        texts[name] = text
    clash = _mark_clashes_117(marks, texts)
    assert len(clash) == MAX_PAGE_MARK_CLASHES_117, (
        f"отметки двух констант совпали ({len(clash)} при замере"
        f" {MAX_PAGE_MARK_CLASHES_117}) — подмена одной стала бы невидимой: {clash}"
    )


def test_числа_границ_и_кодов_ответов_раздела_сверяются_литералами() -> None:
    """Граница окна и два кода ответа читаются контрактом числами, а не импортом из слоя."""
    constants = _page_module_constants(_page_layer_tree())
    for name, expected in PAGE_NUMBERS_097.items():
        value = constants.get(name)
        assert isinstance(value, ast.Constant), (
            f"{name}: обязан быть литералом {expected}, а не "
            f"{ast.unparse(value) if value else None}"
        )
        assert value.value == expected, f"{name}: обязан быть равен {expected}"


def _page_string_literals(module: ast.Module) -> dict[str, str]:
    """Именованные строковые константы модуля страниц: основание границы обязано быть одной из них."""
    литералы: dict[str, str] = {}
    for узел in module.body:
        if not isinstance(узел, ast.AnnAssign) or not isinstance(узел.target, ast.Name):
            continue
        значение = узел.value
        if значение is None or not isinstance(значение, ast.Constant):
            continue
        if isinstance(значение.value, str):
            литералы[узел.target.id] = значение.value
    return литералы


def test_пары_границ_раздела_замкнуты_реестром_оснований() -> None:
    """Каждая граница раздела обязана называться своим словом и иметь своё основание.

    Подмена подписи границы другим доменным литералом красит контракт: таблица «Границы
    раздела» — то, что человек читает вместо отсутствующей готовности.
    """
    module = _page_layer_tree()
    assigns = [
        node
        for node in module.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "CARD_REMAINDERS"
    ]
    assert len(assigns) == 1, "перечень границ раздела заведён не одной константой"
    value = assigns[0].value
    assert isinstance(value, ast.Tuple), "перечень границ — литерал кортежа"
    литералы = _page_string_literals(module)
    pairs: list[tuple[str, str]] = []
    for item in value.elts:
        assert isinstance(item, ast.Tuple), "граница — пара «подпись → основание»"
        assert len(item.elts) == 2, "граница — пара из двух элементов"
        подпись, имя_основания = item.elts
        assert isinstance(подпись, ast.Constant), "подпись границы — литерал слоя"
        assert isinstance(подпись.value, str), "подпись границы — строковый литерал"
        assert isinstance(имя_основания, ast.Name), "основание границы — именованная константа слоя"
        assert имя_основания.id in литералы, "основание границы не найдено среди констант слоя"
        pairs.append((str(подпись.value), литералы[имя_основания.id][:PAGE_REMAINDER_PREFIX_CHARS]))
    assert pairs == list(
        PAGE_REMAINDER_PAIRS_097
    ), f"пары границ разъехались\nожидались: {PAGE_REMAINDER_PAIRS_097}\nв слое: {pairs}"
    assert len(pairs) == MIN_PAGE_REMAINDER_PAIRS_097, (
        f"границ раздела {len(pairs)}, а закрытый перечень называет"
        f" {MIN_PAGE_REMAINDER_PAIRS_097}: пол стоит ровно на замере"
    )
    for метка, основание in pairs:
        дефект = _remainder_measure_defect_117(метка, основание, PAGE_REMAINDER_PREFIX_CHARS)
        assert дефект is None, дефект


#: Классы отказа читателя каталога манифестов, которые карточка обязана ловить и печатать клеткой
#: (`ADR-097`, поправка 1). Находка матрицы подмен: ловушка на одну ветвь роняла страницу в 500,
#: потому что `catalog_manifests` отказывает и `DatasetSetupError`, и `DatasetManifestError`.
PAGE_CATALOG_REFUSAL_CLASSES_097: Final = ("DatasetError",)


def test_отказ_читателя_каталога_ловится_слоем_и_называется_клеткой() -> None:
    """Сборка строк ряда не имеет права ронять карточку: отказ называется пустотой и текстом.

    Класс ловушки — имя из импортов слоя и из закрытого реестра: подмена на знакомую ветвь
    (`DatasetSetupError`) оставляла код читаемым, а страницу — мёртвой на постороннем файле.
    """
    module = _page_layer_tree()
    функции = {node.name: node for node in module.body if isinstance(node, ast.FunctionDef)}
    функция = функции.get("_dataset_rows")
    assert функция is not None, "сборка строк ряда пропала из слоя страницы"
    обработчики = [
        обработчик
        for узел in ast.walk(функция)
        if isinstance(узел, ast.Try)
        for обработчик in узел.handlers
    ]
    assert обработчики, "у сборки строк ряда не осталось ни одной ловушки отказа читателя"
    имена: set[str] = set()
    for обработчик in обработчики:
        тип = обработчик.type
        assert тип is not None, "голая ловушка `except:` под запретом"
        if isinstance(тип, ast.Name):
            узлы: tuple[ast.expr, ...] = (тип,)
        else:
            assert isinstance(тип, ast.Tuple), "перечень классов ловушки — кортеж имён"
            узлы = tuple(тип.elts)
        for узел in узлы:
            assert isinstance(узел, ast.Name), "класс отказа обязан быть именем импорта слоя"
            имена.add(узел.id)
    assert имена, "ловушка не называет класс отказа"
    assert имена <= set(
        PAGE_CATALOG_REFUSAL_CLASSES_097
    ), f"классы ловушки {sorted(имена)} вне реестра {list(PAGE_CATALOG_REFUSAL_CLASSES_097)}"
    for обработчик in обработчики:
        тело = ast.unparse(обработчик)
        assert "CardRow" in тело, "отказ читателя каталога не напечатан строкой таблицы"
        assert "NO_DATA_LABEL" in тело, "отказ читателя каталога напечатан не знаком пустоты"
        assert "error" in тело, "текст отказа читателя каталога не напечатан вторым счётом"


def test_подписи_функций_слоя_замкнуты_реестром() -> None:
    """Аннотации параметров и возврата каждой функции слоя заперты реестром контракта.

    Укорочение `tuple[X, ...]` до `tuple[X,]` не меняет поведение прогона, поэтому держится
    только этим реестром: перечень функций замкнут, лишняя или пропавшая функция красит CI.
    """
    module = _page_layer_tree()
    functions = [node for node in ast.walk(module) if isinstance(node, ast.FunctionDef)]
    names = {node.name for node in functions}
    assert names == set(PAGE_SIGNATURES_097), (
        "набор функций слоя разошёлся с реестром\n"
        f"лишние: {sorted(names - set(PAGE_SIGNATURES_097))}\n"
        f"пропавшие: {sorted(set(PAGE_SIGNATURES_097) - names)}"
    )
    assert len(names) == len(PAGE_SIGNATURES_097) == MIN_PAGE_SIGNATURES_097, (
        f"имён функций слоя {len(names)}, реестра {len(PAGE_SIGNATURES_097)}, а граница"
        f" {MIN_PAGE_SIGNATURES_097}: пол стоит ровно на замере"
    )
    assert len(functions) == MIN_PAGE_LAYER_DEFS_117, (
        f"определений `def` в слое {len(functions)}, а запертый замер"
        f" {MIN_PAGE_LAYER_DEFS_117}: вложенное определение появилось молча"
    )
    for node in functions:
        params = tuple(
            "" if arg.annotation is None else ast.unparse(arg.annotation) for arg in node.args.args
        )
        returns = "" if node.returns is None else ast.unparse(node.returns)
        expected_params, expected_returns = PAGE_SIGNATURES_097[node.name]
        assert (
            params == expected_params
        ), f"{node.name}: параметры разъехались\nожидались: {expected_params}\nв слое: {params}"
        assert (
            returns == expected_returns
        ), f"{node.name}: возврат разъехались\nожидалось: {expected_returns!r}\nв слое: {returns!r}"


def test_аннотации_констант_слоя_замкнуты_реестром() -> None:
    """Аннотация каждой модульной константы заперта реестром: срез не теряет `Final` и форму."""
    module = _page_layer_tree()
    assigns = [
        node
        for node in module.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    ]
    got: dict[str, str] = {}
    for node in assigns:
        target = node.target
        annotation = node.annotation
        assert isinstance(target, ast.Name), "мишень аннотируемого присваивания — имя"
        got[target.id] = ast.unparse(annotation)
    assert set(got) == set(PAGE_ANNOTATIONS_097), (
        "аннотируемые константы разошлись с реестром\n"
        f"лишние: {sorted(set(got) - set(PAGE_ANNOTATIONS_097))}\n"
        f"пропавшие: {sorted(set(PAGE_ANNOTATIONS_097) - set(got))}"
    )
    assert len(got) == MIN_PAGE_ANNOTATIONS_097, (
        f"констант слоя {len(got)}, а закрытый перечень называет"
        f" {MIN_PAGE_ANNOTATIONS_097}: пол стоит ровно на замере"
    )
    разъезд = {
        name: (got[name], PAGE_ANNOTATIONS_097[name])
        for name in got
        if got[name] != PAGE_ANNOTATIONS_097[name]
    }
    assert not разъезд, f"аннотации констант подменены: {разъезд}"


def test_имена_метрик_списка_лежат_в_наборе_метрик_и_соответствуют_полям() -> None:
    """Каждая клетка списка ищется по имени метрики из `§11.2`, а не по выдуманному имени.

    Проверка держит три вещи: поле `ListRow` обязан заполнять поиск по записи, имя обязано
    быть литералом и лежать в `METRIC_NAMES` носителя метрик, и пара «поле → имя» обязана
    совпасть с реестром. Именно этого не хватало в первом срезе: имена `net_profit`,
    `max_drawdown` и `total_trades` не принадлежат набору, и список печатал пустоту там, где
    запись держит числа.
    """
    module = _page_layer_tree()
    вызовы = [
        node
        for node in ast.walk(module)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "ListRow"
    ]
    assert len(вызовы) == 1, f"список собирает `ListRow` не в одном месте: {len(вызовы)}"
    поля: dict[str, str] = {}
    для_полей = {имя_поля for имя_поля, _ in PAGE_LIST_METRICS_097}
    for ключ in вызовы[0].keywords:
        if ключ.arg not in для_полей:
            continue
        значение = ключ.value
        функция = значение.func if isinstance(значение, ast.Call) else None
        имя_функции = функция.id if isinstance(функция, ast.Name) else None
        assert имя_функции == "_scalar_value", (
            f"поле {ключ.arg}: обязано заполняться поиском метрики в записи, а не "
            f"{ast.unparse(значение)}"
        )
        аргументы = значение.args if isinstance(значение, ast.Call) else []
        assert len(аргументы) == 2, f"поле {ключ.arg}: у поиска метрики должно быть два аргумента"
        литерал = аргументы[1]
        assert isinstance(
            литерал, ast.Constant
        ), f"поле {ключ.arg}: имя метрики обязано быть литералом, а не {ast.unparse(литерал)}"
        поля[ключ.arg] = str(литерал.value)
    assert (
        len(поля) == len(для_полей) == MIN_PAGE_LIST_METRICS_097
    ), f"у списка три метрики, а найдено {len(поля)}: {sorted(поля)}"
    фактические = tuple(sorted(поля.items()))
    эталон = tuple(sorted(PAGE_LIST_METRICS_097))
    assert (
        фактические == эталон
    ), f"пара «поле → имя метрики» разошлась с реестром: {фактические} != {эталон}"
    имена = {имя for _, имя in PAGE_LIST_METRICS_097}
    assert len(имена) == len(PAGE_LIST_METRICS_097), "реестр метрик списка содержит дубль"
    вне_набора = sorted(имена - set(metrics.METRIC_NAMES))
    assert (
        not вне_набора
    ), f"страница спрашивает метрики, которых нет в наборе `§11.2`: {вне_набора}"


def test_числа_вне_констант_раздела_сверяются_формой_и_литералом() -> None:
    """Минуты интервала и счётчик `raised` — inline-числа: их подмена красит контракт."""
    module = _page_layer_tree()
    interval = _page_function(module, "_interval_text")
    divs = [
        node
        for node in ast.walk(interval)
        if isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.FloorDiv)
        and isinstance(node.right, ast.Constant)
        and node.right.value == 60
    ]
    assert (
        len(divs) == 1
    ), "перевод интервала в минуты обязан быть ровно одним `// 60` внутри `total_seconds()`"
    assert any(
        isinstance(node, ast.Attribute) and node.attr == "total_seconds"
        for node in ast.walk(interval)
    ), "минуты обязан считать `total_seconds()` записи, а не своё число"
    raised = _page_function(module, "_raised_count")
    sums = [
        node
        for node in ast.walk(raised)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "sum"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.comprehension) is False
    ]
    assert len(sums) == 1, "`_raised_count` обязан остаться единственным `sum(...)`"
    generator = sums[0].args[0]
    assert isinstance(
        generator, ast.GeneratorExp
    ), "`_raised_count` обязан остаться `sum` по генератору"
    ones = [
        node for node in ast.walk(generator) if isinstance(node, ast.Constant) and node.value == 1
    ]
    assert len(ones) == 1, "единица счётчика `raised` подменена: {ast.unparse(generator)}"
    geometry = _page_function(module, "_geometry_rows")
    minute_divs = [
        node
        for node in ast.walk(geometry)
        if isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Div)
        and isinstance(node.right, ast.Constant)
        and node.right.value == 60
    ]
    assert len(minute_divs) == 1, "длительность интервала обязана печататься одним делением на 60"
    unit = [
        node
        for node in ast.walk(geometry)
        if isinstance(node, ast.JoinedStr) and " мин" in ast.unparse(node)
    ]
    assert unit, "ряд «Длительность интервала» обязан печатать единицу «мин» строкой записи"


#: Пары «граница раздела → основание» таблицы «Границы раздела»: находка матрицы подмен
#: (`ADR-097`, поправка 1) — подписи границ лежали в константе слоя, и подмена подписи другим
#: доменным литералом не красила ничего: проверка сравнивала слой с ним самим.
PAGE_REMAINDER_PAIRS_097: Final = (
    (
        "Запуск прогона из интерфейса",
        "Планировщик прогонов (`ADR-088`) строит план и проверяет бюджеты, но прогон не и",
    ),
    (
        "Таблица сделок и P&L по сделкам",
        "Носитель записей (`ADR-080`) строк сделок не держит, а второго источника сделок ",
    ),
    (
        "Кривая эквити с заштрихованной просадкой",
        "Ряды `equity_curve`, `monthly_returns` и `daily_returns` в записи есть — ниже на",
    ),
    (
        "Сравнение двух прогонов",
        "Слой сверяет отпечатки записей (`reproducibility_verdict`), а страницы сравнения",
    ),
)

#: Мера основания границы: сравниваются первые 80 знаков основания. Длина меры заперта
#: проверкой, чтобы сужение меры не выглядело зелёным.
PAGE_REMAINDER_PREFIX_CHARS: Final = 80

MIN_PAGE_REMAINDER_PAIRS_097: Final = 4

#: Подписи функций слоя: параметры (по порядку) и возврат. Находка матрицы: укорочение
#: `tuple[X, ...]` до `tuple[X,]` не меняло поведение прогона и оставалось зелёным — тип
#: держит только `mypy`, а его ноги матрицы не читают.
PAGE_SIGNATURES_097: Final = MappingProxyType(
    {
        "_action_note": (("Request",), "str"),
        "_unreadable_states": (("RunRecord",), "tuple[ClosureState, ...]"),
        "_closure_state": (
            ("Store", "RunRecord", "str", "str", "ClosureRow | None"),
            "ClosureState",
        ),
        "_closure_states": (("Store", "RunRecord"), "tuple[tuple[ClosureState, ...], str]"),
        "_state_dir": (("Request", "str"), "Path | None"),
        "_carrier_records": (("Request",), "tuple[tuple[RunRecord, ...], str]"),
        "_interval_text": (("timedelta",), "str"),
        "_scalar_value": (("RunRecord", "str"), "str"),
        "_raised_count": (("WarningReport",), "int"),
        "_list_row": (("RunRecord",), "ListRow"),
        "_measured_text": (("WarningItem",), "str"),
        "_warning_rows": (("WarningReport", "dict[str, ClosureState]"), "tuple[WarningRow, ...]"),
        "_geometry_rows": (("RowGeometry",), "tuple[CardRow, ...]"),
        "_manifest_rows": (("DatasetReferenceVerdict",), "tuple[CardRow, ...]"),
        "_dataset_rows": (("RunRecord", "Path | None"), "tuple[CardRow, ...]"),
        "_identity_rows": (("RunRecord",), "tuple[CardRow, ...]"),
        "_configuration_rows": (("RunRecord",), "tuple[CardRow, ...]"),
        "_parameter_rows": (("RunRecord",), "tuple[CardRow, ...]"),
        "_scalar_rows": (("RunRecord",), "tuple[ScalarRow, ...]"),
        "_series_rows": (("RunRecord",), "tuple[SeriesRow, ...]"),
        "_card_state": (
            ("Request", "Principal", "str", "str", "int"),
            "HTMLResponse",
        ),
        "backtests_page": (("Request", "AdminSession"), "HTMLResponse"),
        "_card_base": (("str", "str", "str"), "dict[str, object]"),
        "backtest_run_page": (("Request", "str", "AdminSession", "StoreDep"), "HTMLResponse"),
        # `ADR-116`: мутация раздела — отдельная зависимость допуска и отдельный обработчик;
        # подпись зависимости заперта, потому что порядок шагов цепочки — часть правила.
        "require_admin_role_mutation": (("FullMutation", "StoreDep"), "Principal"),
        "_close_redirect": (("str", "str"), "RedirectResponse"),
    }
)

MIN_PAGE_SIGNATURES_097: Final = 26

#: Аннотации модульных констант слоя: аннотация `Final[tuple[tuple[str, str], ...]]` у
#: перечня границ — тоже носитель правила, и её укорочение красит контракт.
PAGE_ANNOTATIONS_097: Final = MappingProxyType(
    {
        "BACKTESTS_PATH": "Final",
        "RUN_UID_SEGMENT": "Final",
        "BACKTEST_RUN_PATH": "Final",
        "RUNS_DIR_STATE": "Final",
        "DATASETS_DIR_STATE": "Final",
        "RUNS_PAGE_ROWS": "Final",
        "LIST_EMPTY_NOTE": "Final",
        "RUNS_DIR_UNSET_NOTE": "Final",
        "TRUNCATION_NOTE": "Final",
        "DATASETS_DIR_UNSET_NOTE": "Final",
        "GAPS_IN_DATA_NOTE": "Final",
        "CARD_ABSENT_NOTE": "Final",
        "CARD_UNREADABLE_NOTE": "Final",
        "ABSENT_STATUS": "Final",
        "UNREADABLE_STATUS": "Final",
        "REMAINDER_LAUNCH_NOTE": "Final",
        "REMAINDER_TRADES_NOTE": "Final",
        "REMAINDER_EQUITY_NOTE": "Final",
        "REMAINDER_COMPARE_NOTE": "Final",
        "WARNING_CLOSE_SEGMENT": "Final",
        "WARNING_CLOSE_ACTION": "Final",
        "WARNING_CODE_SEGMENT": "Final",
        "WARNING_CLOSE_PATH": "Final",
        "CLOSE_REASON_FIELD": "Final",
        "NOTE_QUERY": "Final",
        "CLOSE_REASON_MIN_CHARS": "Final",
        "CLOSE_REASON_MAX_CHARS": "Final",
        "CLOSE_NOTES": "Final[dict[str, str]]",
        "CLOSURE_TABLE_NOTE": "Final",
        "CLOSE_NOT_RAISED_NOTE": "Final",
        "NOTE_UNPARSED_TEXT": "Final",
        "_FALLBACK_STATE": "Final",
        "CARD_REMAINDERS": "Final[tuple[tuple[str, str], ...]]",
    }
)

MIN_PAGE_ANNOTATIONS_097: Final = 33


def test_подписи_строк_карточки_замкнуты_реестром_по_таблицам_сборки() -> None:
    """Каждая таблица карточки обязана печатать ровно свои подписи в своём порядке."""
    module = _page_layer_tree()
    total = 0
    for name, expected in PAGE_ROW_LABELS_097.items():
        func = _page_function(module, name)
        labels: list[str] = []
        for node in ast.walk(func):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "CardRow"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                labels.append(node.args[0].value)
        assert (
            tuple(labels) == expected
        ), f"{name}: подписи разъехались\nожидались: {expected}\nв слое: {tuple(labels)}"
        total += len(labels)
    assert total == MIN_PAGE_ROW_LABELS_097, (
        f"подписей карточки {total}, а закрытый перечень называет"
        f" {MIN_PAGE_ROW_LABELS_097}: пол стоит ровно на замере"
    )
    plain = [label for labels in PAGE_ROW_LABELS_097.values() for label in labels]
    duplicates = sorted({label for label in plain if plain.count(label) > 1})
    assert duplicates == [
        "Сверка ссылки с каталогом манифестов"
    ], f"повторы подписи вне названного места: {duplicates}"


def test_поля_строк_вывода_и_их_аннотации_сверяются_реестром() -> None:
    """Подмена имени поля строки вывода красит контракт, а не тихо меняет шаблон."""
    module = _page_layer_tree()
    names = set(PAGE_ROW_FIELDS_097)
    present = {node.name for node in module.body if isinstance(node, ast.ClassDef)}
    assert names <= present, f"датаклассов вывода не хватает: {sorted(names - present)}"
    for name, expected in PAGE_ROW_FIELDS_097.items():
        klass = next(
            node for node in module.body if isinstance(node, ast.ClassDef) and node.name == name
        )
        got: list[tuple[str, str]] = []
        defaults: dict[str, ast.expr] = {}
        for node in klass.body:
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                got.append((node.target.id, ast.unparse(node.annotation)))
                if node.value is not None:
                    defaults[node.target.id] = node.value
        assert tuple(got) == expected, f"{name}: поля разъехались: {tuple(got)}"
        for поле in PAGE_EMPTY_DEFAULT_FIELDS_117.get(name, ()):
            дефект = _field_default_defect_117(defaults, поле)
            assert дефект is None, дефект


def test_ключи_контекста_страниц_замкнуты_реестром_и_полны() -> None:
    """Шаблон читает названные ключи: лишние и пропавшие ключи контекста красят CI."""
    module = _page_layer_tree()
    for name, expected in PAGE_CONTEXT_KEYS_097.items():
        func = _page_function(module, name)
        ключевых, глухих = _context_literals_117(func, expected)
        assert ключевых == MIN_PAGE_CONTEXT_DICTS_117, (
            f"{name}: словарных литералов контекста {ключевых}, а закрытый перечень"
            f" называет {MIN_PAGE_CONTEXT_DICTS_117}"
        )
        assert глухих == MAX_PAGE_NON_CONSTANT_KEYS_117, (
            f"{name}: словарей с неключевыми литералами {глухих} при замере"
            f" {MAX_PAGE_NON_CONSTANT_KEYS_117}: посылка названной эквивалентности держится"
            " отдельно от состава ключей"
        )
        dicts = [
            tuple(
                ключ.value
                for ключ in узел.keys
                if isinstance(ключ, ast.Constant) and isinstance(ключ.value, str)
            )
            for узел in ast.walk(func)
            if isinstance(узел, ast.Dict)
            and len(узел.keys) == len(expected)
            and all(
                isinstance(ключ, ast.Constant) and isinstance(ключ.value, str) for ключ in узел.keys
            )
        ]

        wrong = [отказ for ключи in dicts for отказ in _context_key_defects_117(ключи, expected)]
        # Ряд `K936` матрицы `ADR-117`: инверсия фильтра ширины не выбирала ни одного
        # кандидата, и пустая выборка выглядела зелёной. Два счётца считаются разными
        # частями кода и обязаны сойтись.
        assert len(dicts) == ключевых, (
            f"{name}: кандидатов словарей контекста {len(dicts)}, а счётчик ключевого"
            f" литерала — {ключевых}: фильтр ширины опустел или набрал лишнее"
        )
        assert (
            not wrong
        ), f"{name}: ключи контекста разъехались\nожидались: {expected}\nв слое: {wrong}"


def test_докстринги_слоя_раздела_называют_основания_а_не_переписываются_без_следа() -> None:
    """Снятая фраза основания в докстринге — красная строка, а не косметика."""
    module = _page_layer_tree()
    docs: dict[str, str] = {"__module__": ast.get_docstring(module) or ""}
    for node in module.body:
        if isinstance(node, ast.ClassDef | ast.FunctionDef):
            docs[node.name] = ast.get_docstring(node) or ""
    missing: list[str] = []
    сверено = 0
    for name, claims in PAGE_DOCSTRINGS_097.items():
        doc = docs.get(name)
        assert doc, f"докстринг {name} пропал из слоя"
        сверено += len(claims)
        for отказ in _docstring_absences_117(doc, claims):
            missing.append(f"{name}: {отказ!r}")
    assert (
        сверено
        == MIN_PAGE_DOCSTRING_CLAIMS_117
        == sum(len(claims) for claims in PAGE_DOCSTRINGS_097.values())
    ), (
        f"притязаний докстрингов сверяется {сверено}, а закрытый перечень называет"
        f" {MIN_PAGE_DOCSTRING_CLAIMS_117}: снятый притязание обязан красить CI"
    )
    assert not missing, f"докстринги слоя потеряли названные основания: {missing}"


# ---------------------------------------------------------------------------
# Срез носителя подтверждений оператора (`ADR-114`, `T-506` срез `R5`):
# закрытые перечни носителя, размер оффлайн-половины, живая половина и её шаг
# ---------------------------------------------------------------------------

#: Носитель и его оффлайн-половина. Живая половина исполняется **только** шагом job'а
#: `миграции` на живой базе и оффлайном не подменяется (приём `ADR-105` п. 12 п. 2,
#: `ADR-107` п. 13).
STORE_FILE_114: Final = ROOT / "packages" / "storage" / "warning_closure_store.py"
STORE_UNIT_FILE_114: Final = ROOT / "tests" / "unit" / "test_warning_closure_store.py"
LIVE_FILE_114: Final = ROOT / "tests" / "integration" / "test_warning_closure_db.py"

#: Шаг job'а `миграции`: имя держится целиком, а не фрагментом — в job'е много похожих шагов,
#: и фрагмент проверял бы не тот шаг (приём `ADR-108` про `CI_STEPS`).
CI_JOB_MIGRATIONS: Final = "migrations"
CI_STEP_LIVE_114: Final = (
    "подтверждения оператора закрывают предупреждения на живой базе "
    "(TZ §11.4, ADR-113, ADR-114, T-506 R5)"
)
CI_RUN_LIVE_114: Final = "python -m pytest tests/integration/test_warning_closure_db.py -q -rs"

#: Соседи шага по job'у: порядок — часть правила. Шаг обязан идти **после** применённой схемы
#: и живых проверок журнал-содержащих носителей, и **до** наводки партиций (закрытие
#: предупреждений не влияет на разрешения, решения гейта, свечи, ленту, карточки и задания).
CI_STEP_MIGRATE_114: Final = "upgrade head"
CI_STEP_PREDECESSOR_114: Final = (
    "ряды разрешений и журнал решений риск-гейта на живой базе (TZ §4.8, ADR-105, T-303 R4)"
)
CI_STEP_SUCCESSOR_114: Final = (
    "границы переносчика партиций прочитаны, а не переписаны "
    "(TZ §4.12, ADR-098, ADR-108, T-204 R2)"
)

#: Проба живой половины названа перечнем, а держится **равенством** числа и состава: снятая или
#: переименованная проба красит CI, а не тихо снижает границу (приём `ADR-099` про реестры
#: `LIVE_*`, `ADR-105` п. 15, `ADR-109` про `SLICE_TEST_NAMES_109`).
LIVE_PROBE_NAMES_114: Final[tuple[str, ...]] = (
    "test_форма_отношения_колонок_типов_и_заводских_значений",
    "test_имена_охран_лежат_в_каталоге_а_пара_названа_вторым_счетом",
    "test_домен_кода_предупреждения_кушается_названным_именем",
    "test_окно_длины_имени_прогона_держит_границы",
    "test_форма_отпечатков_половин_держит_оба_поля",
    "test_ссылки_на_несуществующие_журнал_и_учетную_запись_отказывают",
    "test_второго_подтверждения_той_же_пары_не_бывает",
    "test_носитель_пишет_ряд_и_событие_одним_вызовом_тремя_счетами",
    "test_перечитанный_ряд_совпадает_с_идентификаторами_оператора",
    "test_повтор_доставки_не_плодит_ряда_и_не_пишет_события",
    "test_иное_содержимое_прогона_называется_расхождением_а_не_вторым_рядом",
    "test_иной_автор_подтверждения_тоже_называется_расхождением",
    "test_разные_коды_одного_прогона_закрываются_раздельно",
    "test_состояние_читается_по_содержимому_прогона_а_не_по_его_имени",
    "test_подтверждение_не_держится_временем",
    "test_цепочка_журнала_продолжается_после_подтверждения",
    "test_приложение_не_правит_и_не_стирает_подтверждения",
    "test_приложение_пишет_но_не_создаёт_отношений_и_не_правит_журнал",
    "test_повторный_прогон_файла_прав_не_теряет_ни_раздачи_ни_отзыва",
    "test_доказательство_нельзя_удалить_оставив_состояние",
    "test_отказ_не_оставляет_ни_ряда_ни_события",
    "test_ряд_вне_домена_слоя_называется_при_чтении_а_не_уезжает_в_карточку",
    "test_номера_строк_выдаёт_база_а_счётчиков_у_носителя_нет",
)

#: Знаки того, что живая половина мерит именно базу: имя писателя журнала (ряд и событие пишутся
#: одним вызовом), имя ограничения пары (его отказ держит носитель), **второй счёт** состава
#: ключа по каталогу (находка живого прогона `ADR-105` п. 14 п. 3: печать определения — проза),
#: файл прав (повторный идемпотентный прогон ролью-владельцем), продолжение цепочки журнала
#: (`ADR-025`) и запрет `TRUNCATE` ролью приложения (append-only, `ADR-025` п. 4).
LIVE_MARKS_114: Final[tuple[str, ...]] = (
    "CLOSURE_JOURNAL_ACTION",
    "uq_backtest_warning_closures_run_uid_warning_code",
    "pg_constraint.conkey",
    "pg_index",
    "roles.sql",
    "hash_prev",
    "TRUNCATE",
)

#: Живая половина не имеет права подменяться заглушкой: ни пропуска, ни подставного носителя
#: (приём `ADR-107`: `SOURCE_STUB_BANS_107`).
LIVE_STUB_BANS_114: Final[tuple[str, ...]] = (
    "pytest.skip(",
    "@pytest.mark.skip",
    "monkeypatch",
    "Mock(",
)

#: Границы по замеру этой головы. Живая половина — **равенством** (состав перечня и число проб):
#: снятая проба обязана красить голову. Перечни носителя — полом, равным замеру: снятое слово,
#: вердикт или имя охраны красит CI, а не размывает перечень (приём `ADR-089`
#: `MIN_DATASET_GUARD_MARKS`, `ADR-110` про переснятые полы).
MIN_LIVE_TESTS_114: Final[int] = 23
MIN_LIVE_PROBE_NAMES_114: Final[int] = 23
MIN_LIVE_MARKS_114: Final[int] = 7
MIN_LIVE_STUB_BANS_114: Final[int] = 4
MIN_LIVE_STUB_HITS_114: Final[int] = 0
MIN_STORE_PUBLIC_NAMES_114: Final[int] = 50
MIN_STORE_REFUSAL_WORDS_114: Final[int] = 21
MIN_STORE_WRITE_REFUSALS_114: Final[int] = 18
MIN_STORE_READ_REFUSALS_114: Final[int] = 3
MIN_STORE_WRITE_VERDICTS_114: Final[int] = 3
MIN_STORE_CONSTRAINT_WORDS_114: Final[int] = 6
MIN_STORE_GUARD_NAMES_114: Final[int] = 7
MIN_STORE_RAISES_114: Final[int] = 16
MIN_STORE_UNIT_TESTS_114: Final[int] = 82

#: Таблица границ оформления `ADR-114`: имя строки обязано совпасть с именем константы, а число —
#: со значением константы (приём `FLOOR_FORMS_113` / `FLOOR_FORMS_094`).
ADR_114_FLOOR_SECTION: Final = "Границы среза (`ADR-114`)"
FLOOR_FORMS_114: Final[tuple[str, ...]] = (
    "MIN_LIVE_TESTS_114",
    "MIN_LIVE_PROBE_NAMES_114",
    "MIN_LIVE_MARKS_114",
    "MIN_LIVE_STUB_BANS_114",
    "MIN_STORE_PUBLIC_NAMES_114",
    "MIN_STORE_REFUSAL_WORDS_114",
    "MIN_STORE_WRITE_REFUSALS_114",
    "MIN_STORE_READ_REFUSALS_114",
    "MIN_STORE_WRITE_VERDICTS_114",
    "MIN_STORE_CONSTRAINT_WORDS_114",
    "MIN_STORE_GUARD_NAMES_114",
    "MIN_STORE_RAISES_114",
    "MIN_STORE_UNIT_TESTS_114",
)
MIN_ADR_114_FLOOR_ROWS: Final[int] = 13


def _slice_module_tree_114(path: Path) -> ast.Module:
    """Разбор файла среза; снятый файл красит голову, а не снимает проверку."""
    assert path.is_file(), f"файл среза исчез из дерева: {path}"
    return ast.parse(path.read_text(encoding="utf-8"))


def _slice_test_names_114(path: Path) -> list[str]:
    """Имена проб модуля файла, по порядку дерева (без обхода вложенных функций)."""
    return [
        node.name
        for node in _slice_module_tree_114(path).body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    ]


def _ci_job_steps_114(job: str) -> list[dict[str, Any]]:
    """Шаги job'а `миграции`: разбор yaml, а не поиск по тексту файла (приём `ADR-108`)."""
    payload = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    assert isinstance(payload, dict), "ci.yml не разбирается как отображение"
    jobs = payload.get("jobs")
    assert isinstance(jobs, dict), "в ci.yml нет перечня job'ов"
    assert job in jobs, f"в ci.yml нет job'а {job!r}"
    шаги = jobs[job]["steps"]
    assert isinstance(шаги, list), f"шаги job'а {job!r} разобраны не перечнем"
    return [шаг for шаг in шаги if isinstance(шаг, dict)]


def _ci_step_index_114(шаги: list[dict[str, Any]], имя: str) -> int:
    """Индекс шага по полному имени: ровно один, иначе имя держится не целиком."""
    позиции = [индекс for индекс, шаг in enumerate(шаги) if шаг.get("name") == имя]
    assert len(позиции) == 1, (
        f"шагов с полным именем {имя!r}: {len(позиции)} — ровно одно (имена держатся целиком,"
        " фрагмент проверял бы не тот шаг)"
    )
    return позиции[0]


def test_носитель_подтверждений_114_держит_закрытые_перечни_числом() -> None:
    """Составы перечней носителя подтверждений держатся числом по замеру этой головы.

    Снятое слово отказа, снятый вердикт, снятое имя охраны или снятая константа публичного
    перечня красят голову, а не размывают перечень: проверка читает **значения модуля**, а не
    пересобирает второй перечень (приём `ADR-107`: состав выводится из носителя). Число `raise`
    в носителе — третья мера: снятая ветвь отказа оставляет перечни целыми, но лишает их
    производителя (приём `ADR-089` `MIN_DATASET_RAISES`).
    """
    from packages.storage import warning_closure_store as store

    assert store.CLOSURE_JOURNAL_ACTION == WARNING_CLOSE_EVENT, (
        "носитель подтверждений называет другое имя журнала, чем дополнение `§8.7` и закрытый"
        " реестр `AUDIT_ACTIONS`: строка `backtest.warning_closed` обязана порождаться именно"
        " этим именем"
    )
    assert len(store.__all__) >= MIN_STORE_PUBLIC_NAMES_114, (
        f"публичных имён носителя {len(store.__all__)}, а граница {MIN_STORE_PUBLIC_NAMES_114}:"
        " снятое имя отказа или вердикта из `__all__` — это снятый контроль, а не косметика"
    )
    assert len(store.CLOSURE_ALL_REFUSALS) >= MIN_STORE_REFUSAL_WORDS_114, (
        f"слов отказа носителя {len(store.CLOSURE_ALL_REFUSALS)},"
        f" а граница {MIN_STORE_REFUSAL_WORDS_114}: усохший перечень красен, а не смягчён"
    )
    assert len(store.CLOSURE_WRITE_REFUSALS) >= MIN_STORE_WRITE_REFUSALS_114, (
        f"слов отказа записи {len(store.CLOSURE_WRITE_REFUSALS)},"
        f" а граница {MIN_STORE_WRITE_REFUSALS_114}"
    )
    assert len(store.CLOSURE_READ_REFUSALS) >= MIN_STORE_READ_REFUSALS_114, (
        f"слов отказа чтения {len(store.CLOSURE_READ_REFUSALS)}, а граница"
        f" {MIN_STORE_READ_REFUSALS_114}: половина «ряд есть» неотличима от «ряд применим»"
        " без слов разбора (приём `ADR-105` п. 15)"
    )
    assert len(store.CLOSURE_ALL_REFUSALS) == len(store.CLOSURE_WRITE_REFUSALS) + len(
        store.CLOSURE_READ_REFUSALS
    ), (
        "склейка двух перечней не сходится с общим: третье множество слов появляется молча"
        " (приём `ADR-085` про склейки сводки)"
    )
    assert len(store.CLOSURE_WRITE_VERDICTS) >= MIN_STORE_WRITE_VERDICTS_114, (
        f"вердиктов записи {len(store.CLOSURE_WRITE_VERDICTS)},"
        f" а граница {MIN_STORE_WRITE_VERDICTS_114}: исход «уже закрыто» свёрнут в два"
        " вердикта — повтор доставки и чужое подтверждение неразличимы"
    )
    assert len(store.CLOSURE_CONSTRAINT_WORDS) >= MIN_STORE_CONSTRAINT_WORDS_114, (
        f"охран, названных словом, {len(store.CLOSURE_CONSTRAINT_WORDS)},"
        f" а граница {MIN_STORE_CONSTRAINT_WORDS_114}: отказ базы без имени ограничения"
        " лечится правкой носителя там, где кривой ряд (приём `ADR-098` про"
        " `CANDLE_WRITE_NO_PARTITION`)"
    )
    assert len(store.CLOSURE_GUARD_NAMES) >= MIN_STORE_GUARD_NAMES_114, (
        f"имён охран из каталога {len(store.CLOSURE_GUARD_NAMES)},"
        f" а граница {MIN_STORE_GUARD_NAMES_114}: снятое имя охраны меняет разбор отказа"
    )
    tree = _slice_module_tree_114(STORE_FILE_114)
    raises = sum(isinstance(node, ast.Raise) for node in ast.walk(tree))
    assert raises >= MIN_STORE_RAISES_114, (
        f"точек отказа в носителе {raises}, а граница {MIN_STORE_RAISES_114}: снятая ветвь"
        " отказа оставляет перечни слов целыми (приём `ADR-089`, `ADR-100`)"
    )


def test_оффлайн_половина_114_названа_числом_проб_этой_головы() -> None:
    """Батарея оффлайн-половины не имеет права усохнуть: число проб держится полом по замеру."""
    names = _slice_test_names_114(STORE_UNIT_FILE_114)
    assert len(names) >= MIN_STORE_UNIT_TESTS_114, (
        f"проб в файле оффлайн-половины {len(names)}, а граница {MIN_STORE_UNIT_TESTS_114}:"
        " снятая проба красит CI, а не уменьшает батарею молча (приём `ADR-102`"
        " `MIN_SLICE_UNIT_TESTS`, `ADR-109` `MIN_OFFLINE_TEST_DEFS_109`)"
    )


def test_живая_половина_114_названа_пробами_и_держится_равенством() -> None:
    """Каждая проба живой половины названа перечнем; число и состав — равенством.

    Равенство, а не пол: живая половина этого среза исполняется только в job'е `миграции`,
    и её батарея — единственная половина, измеряющая базу. Снятие пробы (или переименование)
    обязано красить оффлайн-гейт, иначе база остаётся без доказательств незаметно (приём
    `ADR-099` `LIVE_ROLE_MARKS`, `ADR-108` `LIVE_WINDOW_MARKS_108`).
    """
    names = _slice_test_names_114(LIVE_FILE_114)
    assert len(LIVE_PROBE_NAMES_114) == MIN_LIVE_PROBE_NAMES_114, (
        f"перечень названных проб живой половины усох до {len(LIVE_PROBE_NAMES_114)}:"
        f" граница {MIN_LIVE_PROBE_NAMES_114}"
    )
    assert len(names) == MIN_LIVE_TESTS_114 == len(LIVE_PROBE_NAMES_114), (
        f"проб в живом файле {len(names)}, перечне {len(LIVE_PROBE_NAMES_114)},"
        f" граница {MIN_LIVE_TESTS_114} — все три числа обязаны совпасть"
    )
    assert tuple(names) == LIVE_PROBE_NAMES_114, (
        "состав или порядок проб живой половины разъехались с перечнем\n"
        f"в файле: {names}\nв перечне: {list(LIVE_PROBE_NAMES_114)}"
    )


def test_живая_половина_114_мерит_базу_и_не_подменяется_заглушкой() -> None:
    """Живой файл держит знаки базы и не содержит заглушек.

    Первый счёт — имена писателя журнала и ограничения пары; второй счёт — каталог
    (`pg_constraint.conkey`, `pg_index`): порядок колонок уникальной пары по печати
    определения — проза (находка живого прогона `ADR-105` п. 14 п. 3). Третий знак —
    `roles.sql`: набор прав проверяется до и после повторного идемпотентного прогона файла
    ролью-владельцем (`ADR-018`, `ADR-051` п. 12). Заглушка запрещена: живой файл не может
    пропускать пробы или подставлять носителя (приём `ADR-107` `SOURCE_STUB_BANS_107`).
    """
    assert len(LIVE_MARKS_114) == MIN_LIVE_MARKS_114, (
        f"перечень знаков живой половины усох до {len(LIVE_MARKS_114)}:"
        f" граница {MIN_LIVE_MARKS_114}"
    )
    assert len(LIVE_STUB_BANS_114) == MIN_LIVE_STUB_BANS_114, (
        f"перечень запрещённых заглушек усох до {len(LIVE_STUB_BANS_114)}:"
        f" граница {MIN_LIVE_STUB_BANS_114}"
    )
    text = LIVE_FILE_114.read_text(encoding="utf-8")
    missing = [mark for mark in LIVE_MARKS_114 if mark not in text]
    assert not missing, f"живая половина перестала называть знаки базы: {missing}"
    hits = [ban for ban in LIVE_STUB_BANS_114 if ban in text]
    assert len(hits) == MIN_LIVE_STUB_HITS_114, (
        f"в живой половине есть запрещённые написания: {hits} — пропуск пробы или подставной"
        " носитель выдаёт «проверено» за «не проверяли»"
    )


def test_шаг_живой_половины_114_назван_и_стоит_между_правильными_шагами() -> None:
    """Шаг job'а `миграции` держится полным именем, точной командой и порядком.

    Порядок — часть правила: шаг обязан идти после применённой схемы `0016` и после живых
    проверок носителей, пишущих в журнал, и до наводки партиций (закрытия предупреждений не
    влияют на партиции месяцев). Флаг `-rs` обязателен: пропуск живой пробы обязан быть
    напечатан, а не съеден зелёным исходом (приём `ADR-108`, `ADR-105`).
    """
    шаги = _ci_job_steps_114(CI_JOB_MIGRATIONS)
    индекс = _ci_step_index_114(шаги, CI_STEP_LIVE_114)
    запуск = str(шаги[индекс].get("run", "")).strip()
    assert (
        запуск == CI_RUN_LIVE_114
    ), f"шаг живой половины запускает не то: {запуск!r}\nожидалось: {CI_RUN_LIVE_114!r}"
    assert "-rs" in запуск, "шаг живой половины потерял `-rs`: пропуск пробы не напечатан"
    assert (
        LIVE_FILE_114.relative_to(ROOT).as_posix() in запуск
    ), "шаг job'а запускает не тот живой файл: имя файла обязано совпасть с LIVE_FILE_114"
    for имя, направление in ((CI_STEP_MIGRATE_114, "после"), (CI_STEP_PREDECESSOR_114, "после")):
        чужой = _ci_step_index_114(шаги, имя)
        assert (индекс > чужой) if направление == "после" else (индекс < чужой), (
            f"шаг {CI_STEP_LIVE_114!r} обязан идти {направление} шага {имя!r}:"
            f" {индекс} против {чужой}"
        )
    следующий = _ci_step_index_114(шаги, CI_STEP_SUCCESSOR_114)
    assert индекс < следующий, (
        f"шаг {CI_STEP_LIVE_114!r} обязан идти до наводки партиций ({индекс} против"
        f" {следующий}): закрытия предупреждений не имеют отношения к партициям месяцев,"
        " и перестановка меняла бы состав измеряемого"
    )


def test_оформление_114_называет_живую_половину_и_границы_своего_замера() -> None:
    """Оформление среза обязано называть живую половину, её шаг и таблицу границ.

    Приём `ADR-094`/`ADR-113`: без машинной сверки таблица границ — проза, а снятая строка или
    опущенное число оставляли бы CI зелёным при усохшем правиле.
    """
    assert ADR_114.is_file(), f"оформление среза носителя подтверждения не существует: {ADR_114}"
    text = ADR_114.read_text(encoding="utf-8")
    assert LIVE_FILE_114.name in text, (
        "оформление не называет файл живой половины: остаток «живой половины нет» читался бы"
        " исполненным (приём `ADR-105` п. 12)"
    )
    for mark in (
        CI_STEP_LIVE_114,
        "0016",
        "backtest_warning_closures",
        "uq_backtest_warning_closures_run_uid_warning_code",
        "backtest.warning_closed",
    ):
        assert mark in text, f"оформление среза не называет названную границу {mark!r}"
    section = text.split(ADR_114_FLOOR_SECTION, 1)
    assert len(section) > 1, f"в оформлении нет раздела границ {ADR_114_FLOOR_SECTION!r}"
    rows = re.findall(
        r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", section[1].split("\n## ", 1)[0], re.MULTILINE
    )
    assert rows, "в разделе границ нет таблицы вида ``| `ИМЯ` | число |``"
    declared = dict(rows)
    assert len(rows) >= MIN_ADR_114_FLOOR_ROWS, (
        f"строк таблицы границ {len(rows)}, а граница {MIN_ADR_114_FLOOR_ROWS}: опущенная строка"
        " снимает держатель молча (приём `FLOOR_FORMS_113`)"
    )
    namespace = globals()
    расхождения: list[str] = []
    for имя in FLOOR_FORMS_114:
        if имя not in declared:
            расхождения.append(f"{имя}: строки таблицы нет")
            continue
        значение = namespace.get(имя)
        if not isinstance(значение, int):
            расхождения.append(f"{имя}: константы проверки нет или она не число")
        elif int(declared[имя]) != значение:
            расхождения.append(f"{имя}: в таблице {declared[имя]}, в коде {значение}")
    assert not расхождения, "таблица границ разошлась с константами:\n" + "\n".join(расхождения)
    лишние = sorted(set(declared) - set(FLOOR_FORMS_114))
    assert not лишние, (
        f"таблица границ называет константы вне закрытого перечня: {лишние} — второй источник"
        " границ запрещён (приём `ADR-105` про реестры текста)"
    )


# --- закрытие предупреждения: публикация ряда держится структурой кода (`ADR-117`) ------------
#
# Матрица подмен исходного кода `apps/web/routes/backtests.py` (срез `ADR-117`) показала ряд,
# который оффлайн не красился никак: снятый `store.commit()` после вызова носителя. Подставный
# носитель памяти (`tests/integration/web_support.py`) транзакции не держит, поэтому проба
# «ряд прочитан из магазина» оставалась зелёной, а в бою ряд подтверждения остался бы
# незакоммиченным (`ADR-025` п. 6). Поведение этого дефекта оффлайн не видит, поэтому ответ
# держит структура кода обработчика мутации.

#: Имя обработчика мутации страницы `§9.3` п. 19 — имя держит константа, а не литерал в теле.
CLOSE_HANDLER_117: Final = "backtest_warning_close_page"

#: Имя атрибута завершения транзакции, которое обязана содержать ветвь «ряд опубликован».
CLOSE_COMMIT_ATTRIBUTE_117: Final = "commit"

#: Отметка исхода носителя, по которой выбирается ветвь публикации (`ADR-114`).
CLOSE_PUBLISHED_MARK_117: Final = "CLOSURE_ROW_PUBLISHED"

#: Потолок числа вызовов завершения транзакции в обработчике: второй вызов означал бы, что
#: коммит уехал в отказанную ветвь, где подтверждённого ряда нет.
MAX_CLOSE_COMMIT_CALLS_117: Final[int] = 1


def test_ветвь_публикации_ряда_подтверждения_завершает_транзакцию_структурой() -> None:
    """Ветвь «ряд опубликован» обязана содержать завершение транзакции — структурой, не поведением.

    Снятие `store.commit()` в обработчике закрытия не меняло ни одной оффлайн-пробы: память
    (`MemoryStore`) транзакции не держит, и «ряд виден магазину» оставалось верным (находка
    матрицы подмен `ADR-117`, ряд `X072`). Считать вызовы поведением тоже нельзя: счётчик
    `commits` у памяти двигает и охрана частоты мутаций (`apps/web/security/rate_limit.py`),
    поэтому на зелёном дереве он differs от нуля и на отказанном исходе. Ответ держит структура
    кода: у обработчика мутации ровно одна ветвь сравнения вердикта носителя с отметкой
    «ряд опубликован», её первым оператором стоит вызов завершения транзакции, а всего таких
    вызовов в обработчике не больше `MAX_CLOSE_COMMIT_CALLS_117`. Сдвинуть коммит в соседнюю
    ветвь или снять его — красит CI, а не прячется за зелёными пробами.
    """
    nodes = tree(PAGE_LAYER_097).body
    обработчик = next(
        (
            node
            for node in nodes
            if isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef)
            and node.name == CLOSE_HANDLER_117
        ),
        None,
    )
    assert обработчик is not None, f"обработчик {CLOSE_HANDLER_117!r} исчез из слоя страницы"

    branches = [
        node
        for node in ast.walk(обработчик)
        if isinstance(node, ast.If) and CLOSE_PUBLISHED_MARK_117 in ast.unparse(node.test)
    ]
    assert len(branches) == 1, (
        f"ветвей с отметкой {CLOSE_PUBLISHED_MARK_117!r} в обработчике {len(branches)}: исходов"
        f" носителя три, и выборка ряда обязана идти ровно из одной ветви ({CLOSE_HANDLER_117})"
    )
    branch = branches[0]
    assert branch.body, "ветвь «ряд опубликован» пуста: ряд писался бы без завершения"
    stmt = branch.body[0]
    assert isinstance(stmt, ast.Expr), (
        f"первым оператором ветви публикации идёт {type(stmt).__name__}, а не вызов"
        f" завершения транзакции {CLOSE_COMMIT_ATTRIBUTE_117!r}"
    )
    call = stmt.value
    assert isinstance(call, ast.Call), (
        f"первым оператором ветви публикации стоит не вызов, а {ast.unparse(stmt)!r}:"
        f" завершение транзакции {CLOSE_COMMIT_ATTRIBUTE_117!r} снято"
    )
    assert isinstance(call.func, ast.Attribute), (
        f"ветвь публикации начинается вызовом {ast.unparse(call)!r}, а не методом магазина:"
        f" завершение транзакции {CLOSE_COMMIT_ATTRIBUTE_117!r} уехало или переименовано"
    )
    assert call.func.attr == CLOSE_COMMIT_ATTRIBUTE_117, (
        f"первым оператором ветви {CLOSE_PUBLISHED_MARK_117} стоит вызов"
        f" {ast.unparse(call)!r}: завершение обязано называться {CLOSE_COMMIT_ATTRIBUTE_117!r}"
    )
    commits = sum(
        1
        for node in ast.walk(обработчик)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == CLOSE_COMMIT_ATTRIBUTE_117
    )
    assert commits <= MAX_CLOSE_COMMIT_CALLS_117, (
        f"вызовов завершения транзакции в обработчике {commits}, а потолок"
        f" {MAX_CLOSE_COMMIT_CALLS_117}: второй коммит означает запись в отказанной ветви"
    )


# ---------------------------------------------------------------------------
# Срез матрицы подмен исходного кода слоя страницы и текста оффлайн-половины
# (`ADR-117`, `T-506` срез `R6`). Общий род находок: правило держалось телом самой
# проверки, и снятая ветвь `if` оставалась зелёной, пока прогон сам не вносил дефект
# состояния. Такие правила переезжают в помощников: меру обязан предъявить вызов с
# синтетической пробой в обе стороны, а не молчание дерева.
# ---------------------------------------------------------------------------

#: Отметку закрытия поднимает слоем эта функция: её литералы обязан породить каждый ключ.
CLOSE_NOTE_PRODUCER_117: Final = "_close_redirect"
MIN_CLOSE_NOTE_CODES_117: Final = 9
MIN_CLOSE_NOTE_PRODUCED_117: Final = 11
MIN_CLOSE_NOTE_DISTINCT_VALUES_117: Final = 9
CLOSE_NOTE_VALUE_MIN_CHARS_117: Final = 100
MIN_CLOSE_NOTE_LONG_VALUES_117: Final = 9
MAX_CLOSE_NOTE_TRUNCATED_117: Final = 0

#: Форма имени журнала закрытия «группа.имя» — часть правила `§8.7`.
CLOSE_EVENT_GROUP_117: Final = "backtest"
CLOSE_EVENT_LOCAL_NAME_117: Final = "warning_closed"

#: Поля датаклассов вывода с заведомо пустым литералом по умолчанию (`ADR-116`).
PAGE_EMPTY_DEFAULT_FIELDS_117: Final = MappingProxyType({"CardRow": ("note",)})
MIN_PAGE_EMPTY_DEFAULT_CLASSES_117: Final = 1
MIN_PAGE_EMPTY_DEFAULT_FIELDS_117: Final = 1

#: Посылки оффлайн-половины: по одному словарю контекста на функцию раздела и ноль
#: словарей с неключевыми литералами (ряд `B789` назван эквивалентностью, посылка — здесь).
MIN_PAGE_CONTEXT_DICTS_117: Final = 1
MAX_PAGE_NON_CONSTANT_KEYS_117: Final = 0
MAX_PAGE_MARK_CLASHES_117: Final = 0

#: Всего притязаний в закрытом перечне докстрингов слоя (сумма по всем именам).
MIN_PAGE_DOCSTRING_CLAIMS_117: Final = 108

#: Определений `def` в слое страницы (включая вложенное) — запертый замер.
MIN_PAGE_LAYER_DEFS_117: Final = 26

#: Длина меры основания границы раздела: «заперта проверкой» теперь машинно.
MIN_PAGE_REMAINDER_PREFIX_CHARS_117: Final = 80

#: Границы среза, обязанные сверяться равенством замера, а не «не меньше» (приём `ADR-112`:
#: находки того среза `F006`, `F010`, `F014`, `F016`, `F024`, `W002` оставались зелёными).
EQUALITY_FLOORS_117: Final[tuple[str, ...]] = (
    "MIN_PAGE_SIGNATURES_097",
    "MIN_PAGE_ANNOTATIONS_097",
    "MIN_PAGE_ROW_LABELS_097",
    "MIN_PAGE_REMAINDER_PAIRS_097",
    "MIN_PAGE_CONTEXT_DICTS_117",
    "MIN_PAGE_DOCSTRING_CLAIMS_117",
    "MIN_PAGE_EMPTY_DEFAULT_CLASSES_117",
    "MIN_PAGE_EMPTY_DEFAULT_FIELDS_117",
    "MIN_CLOSE_NOTE_CODES_117",
    "MIN_CLOSE_NOTE_PRODUCED_117",
    "MIN_CLOSE_NOTE_DISTINCT_VALUES_117",
    "MIN_CLOSE_NOTE_LONG_VALUES_117",
    "MAX_CLOSE_NOTE_TRUNCATED_117",
    "MIN_WARNING_CLOSE_STATE_CLAIMS",
    "MIN_ADR_113_FLOOR_ROWS",
    "MIN_PAGE_REMAINDER_PREFIX_CHARS_117",
    "MIN_PAGE_LAYER_DEFS_117",
    "MAX_PAGE_NON_CONSTANT_KEYS_117",
    "MAX_PAGE_MARK_CLASHES_117",
    "MIN_PAGE_ROW_CLASSES_117",
    "MIN_PAGE_NUMBERS_PAIRS_117",
    "MIN_PAGE_CONTEXT_PAIRS_117",
    "MIN_PAGE_PATH_NAMES_117",
    "MIN_GATE_CHECKS_117",
    "MIN_GATE_ASSERT_STATEMENTS_117",
    "MIN_EMPTY_WATCH_NAMES_117",
    "MIN_PROBED_HELPERS_117",
)
MIN_EQUALITY_FLOORS_117: Final = 27

#: Помощники правила, которым обязаны существовать синтетические пробы.
PROBED_HELPERS_117: Final[tuple[str, ...]] = (
    "_empty_registry_literal_117",
    "_mark_occurrence_defect_117",
    "_mark_clashes_117",
    "_field_default_defect_117",
    "_context_key_defects_117",
    "_docstring_absences_117",
    "_floor_row_mismatch_117",
    "_remainder_measure_defect_117",
    "_close_note_pairs_117",
    "_close_redirect_codes_117",
    "_own_empty_literal_defects_117",
    "_context_literals_117",
    "_doc_floor_mismatches_118",
    "_offline_half_counts_118",
)
MIN_PROBED_HELPERS_117: Final = 14

#: Составы закрытых реестров страницы — держатели против снятой половины (находки `T1105`…
#: `T1261` матрицы подмен `ADR-117`).
MIN_PAGE_ROW_CLASSES_117: Final = 6
MIN_PAGE_NUMBERS_PAIRS_117: Final = 3
MIN_PAGE_CONTEXT_PAIRS_117: Final = 3
MIN_PAGE_PATH_NAMES_117: Final = 4
MIN_GATE_CHECKS_117: Final = 130
MIN_GATE_ASSERT_STATEMENTS_117: Final = 817
MIN_EMPTY_WATCH_NAMES_117: Final = 5

#: Имена закрытых реестров гейта, которым не позволено быть пустыми литералами.
EMPTY_WATCH_NAMES_117: Final[tuple[str, ...]] = (
    "WARNING_CLOSE_UNPRODUCED_NAMES",
    "WARNING_CLOSE_PRODUCED_NAMES",
    "WARNING_CLOSE_DECLARING_SOURCES",
    "WARNING_CLOSE_WRITING_SOURCES",
    "CLOSE_EVENT_NAMES_WITHOUT_WRITER",
)


def _int_floors_117(дерево: ast.Module) -> set[str]:
    """Целочисленные константы модуля гейта (тот же счёт, что у `ADR-112`)."""
    имена: set[str] = set()
    for узел in дерево.body:
        if isinstance(узел, ast.AnnAssign) and isinstance(узел.target, ast.Name):
            имя, значение = узел.target.id, узел.value
        elif (
            isinstance(узел, ast.Assign)
            and len(узел.targets) == 1
            and isinstance(узел.targets[0], ast.Name)
        ):
            имя, значение = узел.targets[0].id, узел.value
        else:
            continue
        if isinstance(значение, ast.Constant) and isinstance(значение.value, int):
            имена.add(имя)
    return имена


def _equality_compared_117(дерево: ast.Module) -> set[str]:
    """Имена границ, которые сверяются `==`/`!=`; снятое равенство красит реестр."""
    сравнены: set[str] = set()
    for узел in ast.walk(дерево):
        if not isinstance(узел, ast.Compare):
            continue
        if not any(isinstance(оператор, ast.Eq | ast.NotEq) for оператор in узел.ops):
            continue
        for операнд in (узел.left, *узел.comparators):
            if isinstance(операнд, ast.Name):
                сравнены.add(операнд.id)
    return сравнены


def _expr_of_117(текст: str) -> ast.expr:
    """Выражение из строки-пробы: синтетическое дерево помощника, а не слой репозитория."""
    узел = ast.parse(текст).body[0]
    if not isinstance(узел, ast.Assign):
        raise TypeError(f"проба обязана быть присваиванием: {текст!r}")
    return узел.value


def _empty_registry_literal_117(значение: ast.expr | None) -> str | None:
    """Пустота закрытого перечня, записанная литералом, — находка, а не значение."""
    if not isinstance(значение, ast.Call) or not isinstance(значение.func, ast.Name):
        return None
    if значение.func.id not in {"frozenset", "set"}:
        return None
    if значение.args or значение.keywords:
        return None
    return ast.unparse(значение)


def _own_empty_literal_defects_117(источник: str, имена: Sequence[str]) -> tuple[str, ...]:
    """Пустота закрытого перечня имён гейта, записанная литералом, — находка правила.

    Разбор видит и `Assign`, и `AnnAssign`: реестры объявлены с `: Final`, и прежняя половина
    разбора, смотревшая только `Assign`, не находила ни одного кандидата (находка `K836`
    матрицы подмен `ADR-117`).
    """
    наблюдаемые = set(имена)
    дефекты: list[str] = []
    for узел in ast.walk(ast.parse(источник)):
        целевые: list[str] = []
        значение: ast.expr | None = None
        if isinstance(узел, ast.Assign):
            целевые = [цель.id for цель in узел.targets if isinstance(цель, ast.Name)]
            значение = узел.value
        elif isinstance(узел, ast.AnnAssign) and isinstance(узел.target, ast.Name):
            целевые = [узел.target.id]
            значение = узел.value
        else:
            continue
        if not set(целевые) & наблюдаемые or значение is None:
            continue
        метка = _empty_registry_literal_117(значение)
        if метка is not None:
            дефекты.append(метка)
    return tuple(дефекты)


def _context_literals_117(func: ast.FunctionDef, ожидание: Sequence[str]) -> tuple[int, int]:
    """Два счётца словарных литералов контекста: ключевой и «глухой».

    Ширина ключей и форма литерала — два разных признака; пары счётцев позволяют красить и
    сужение ширины, и потерю различения ключевого литерала (находки `B915`, `K918`, `B919`
    матрицы держались только телом самой проверки).
    """
    ширина = len(ожидание)
    ключевые = 0
    глухие = 0
    for узел in ast.walk(func):
        if not isinstance(узел, ast.Dict) or len(узел.keys) != ширина:
            continue
        if all(
            isinstance(ключ, ast.Constant) and isinstance(ключ.value, str) for ключ in узел.keys
        ):
            ключевые += 1
        else:
            глухие += 1
    return ключевые, глухие


def _mark_occurrence_defect_117(
    имя: str, отметка: str, текст: str, *, точное_совпадение: bool
) -> str | None:
    """Два правила чтения значения константы: адрес совпадает целиком, отметка — один раз."""
    if точное_совпадение:
        return None if текст == отметка else f"{имя}: значение {текст!r} не совпало с {отметка!r}"
    повтор = текст.count(отметка)
    if повтор != 1:
        return f"{имя}: отметка {отметка!r} встречается {повтор} раз(а), а не один"
    return None


def _mark_clashes_117(
    отметки: Mapping[str, str], тексты: Mapping[str, str]
) -> tuple[tuple[str, str], ...]:
    """Упорядоченные пары: «отметка одной константы внутри значения другой» проверяется
    каждое направление отдельно, иначе одностороннее совпадение пряталось за связкой `or`."""
    return tuple(
        (имя, чужое)
        for имя in отметки
        for чужое in тексты
        if имя != чужое and отметки[имя] in тексты[чужое]
    )


def _field_default_defect_117(значения: Mapping[str, ast.expr], поле: str) -> str | None:
    """Пояснение карточки обязано быть пустым литералом: значение-метка печаталось бы всегда."""
    if поле not in значения:
        return f"у поля {поле!r} нет литерала по умолчанию"
    узел = значения[поле]
    if not isinstance(узел, ast.Constant):
        return f"пояснение {поле!r} — не литерал: {ast.unparse(узел)}"
    if узел.value != "":
        return f"пояснение {поле!r} обязано быть пустым по умолчанию, а не {узел.value!r}"
    return None


def _context_key_defects_117(ключи: Sequence[str], ожидание: Sequence[str]) -> tuple[str, ...]:
    """Состав ключей и их порядок — два отдельных дефекта, а не одна связка."""
    if set(ключи) != set(ожидание):
        return ("состав: " + ", ".join(sorted(set(ожидание) ^ set(ключи))),)
    if tuple(ключи) != tuple(ожидание):
        return ("порядок: " + ", ".join(ключи),)
    return ()


def _docstring_absences_117(докс: str, притязания: Sequence[str]) -> tuple[str, ...]:
    """Притязание основания, которое докстринг перестал называть."""
    return tuple(притязание for притязание in притязания if притязание not in докс)


def _floor_row_mismatch_117(имя: str, носитель: object, оформление: int) -> str | None:
    """Число оформления обязано совпасть с числом носителя правила."""
    if носитель == оформление:
        return None
    return f"{имя}: оформление пишет {оформление}, носитель — {носитель!r}"


def _remainder_measure_defect_117(метка: str, основание: str, знаков: int) -> str | None:
    """Мера основания сравнивает ровно названное число знаков начала строки."""
    if len(основание) == знаков:
        return None
    return f"мера основания границы {метка!r} = {len(основание)} знаков, ожидалось {знаков}"


def _close_note_pairs_117(слой: ast.Module) -> tuple[tuple[str, str], ...]:
    """Пары «отметка → пояснение» закрытого реестра слоя страницы."""
    for узел in слой.body:
        if not isinstance(узел, ast.AnnAssign) or not isinstance(узел.target, ast.Name):
            continue
        if узел.target.id != "CLOSE_NOTES":
            continue
        значение = узел.value
        if isinstance(значение, ast.Call) and значение.args:
            значение = значение.args[0]
        if not isinstance(значение, ast.Dict):
            raise TypeError("CLOSE_NOTES заведён не словарным литералом")
        пары: list[tuple[str, str]] = []
        for ключ, клетка in zip(значение.keys, значение.values, strict=True):
            if not isinstance(ключ, ast.Constant) or not isinstance(ключ.value, str):
                raise TypeError("ключ отметки закрытия — не строковый литерал")
            if not isinstance(клетка, ast.Constant) or not isinstance(клетка.value, str):
                raise TypeError("пояснение отметки закрытия — не строковый литерал")
            пары.append((ключ.value, клетка.value))
        return tuple(пары)
    raise AssertionError("реестр отметок закрытия не найден среди констант слоя")


def _close_redirect_codes_117(слой: ast.Module) -> tuple[str, ...]:
    """Коды отметок, которые слой действительно порождает вызовом `CLOSE_NOTE_PRODUCER_117`."""
    коды: list[str] = []
    for узел in ast.walk(слой):
        if (
            not isinstance(узел, ast.Call)
            or not isinstance(узел.func, ast.Name)
            or узел.func.id != CLOSE_NOTE_PRODUCER_117
            or len(узел.args) != 2
        ):
            continue
        for аргумент in ast.walk(узел.args[1]):
            if isinstance(аргумент, ast.Constant) and isinstance(аргумент.value, str):
                коды.append(аргумент.value)
    return tuple(коды)


def test_отметки_закрытия_замкнуты_числом_производителями_и_значениями() -> None:
    """Ключ `CLOSE_NOTES` без порождённого кода и код без ключа красят CI.

    Находка матрицы подмен исходного кода слоя (`ADR-117`, семейство `N`): снятие пары
    «ключ → пояснение» из реестра не меняло ни одной пробы — веб-слой отвечал тем же кодом
    состояния, а пояснение переставало печататься. Ни один держатель не сверял реестр слоя с
    ним самим. Теперь реестр связывают независимые счёта: число ключей, число литералов,
    порождённых `CLOSE_NOTE_PRODUCER_117`, совпадение наборов в обе стороны и длина пояснений.
    """
    слой = _page_layer_tree()
    пары = _close_note_pairs_117(слой)
    assert len(пары) == MIN_CLOSE_NOTE_CODES_117, (
        f"отметок закрытия в реестре слоя {len(пары)}, а граница {MIN_CLOSE_NOTE_CODES_117}: "
        "снятая пара красит CI, а не молчит"
    )
    assert len({ключ for ключ, _ in пары}) == MIN_CLOSE_NOTE_CODES_117, "ключ отметки повторяется"
    assert (
        len({значение for _, значение in пары}) == MIN_CLOSE_NOTE_DISTINCT_VALUES_117
    ), "пояснения двух отметок совпали — подмена одной другой стала бы невидимой"
    усечённые = [ключ for ключ, значение in пары if len(значение) < CLOSE_NOTE_VALUE_MIN_CHARS_117]
    assert (
        len(усечённые) == MAX_CLOSE_NOTE_TRUNCATED_117
    ), f"пояснения усечены ниже меры: {усечённые}"
    длинных = sum(1 for _, значение in пары if len(значение) >= CLOSE_NOTE_VALUE_MIN_CHARS_117)
    assert длинных == MIN_CLOSE_NOTE_LONG_VALUES_117, (
        f"пояснений длиной не меньше {CLOSE_NOTE_VALUE_MIN_CHARS_117} знаков — {длинных}, а "
        f"граница {MIN_CLOSE_NOTE_LONG_VALUES_117}"
    )
    коды = _close_redirect_codes_117(слой)
    assert len(коды) == MIN_CLOSE_NOTE_PRODUCED_117, (
        f"литералов отметок в вызовах {CLOSE_NOTE_PRODUCER_117} — {len(коды)}, а граница "
        f"{MIN_CLOSE_NOTE_PRODUCED_117}: снятый отказ мутации красит CI"
    )
    assert (
        len(set(коды)) == MIN_CLOSE_NOTE_CODES_117
    ), f"порождаемых отметок {len(set(коды))}, а ключей реестра {MIN_CLOSE_NOTE_CODES_117}"
    вне_реестра = sorted(set(коды) - {ключ for ключ, _ in пары})
    assert not вне_реестра, (
        f"слой порождает отметку без пояснения: {вне_реестра} — ответ браузеру не обязан "
        "называть то, чего нет в закрытом реестре"
    )
    без_производителя = sorted({ключ for ключ, _ in пары} - set(коды))
    assert not без_производителя, (
        f"пояснение есть, а породить его слой нечем: {без_производителя} — ключ без кода "
        "прятал находку матрицы"
    )
    assert CLOSE_EVENT_LOCAL_NAME_117 not in {
        ключ for ключ, _ in пары
    }, "имя журнала закрытия стало отметкой: два разных носителя правила смешались"


def test_помощники_правила_предъявляются_синтетическими_пробами() -> None:
    """Каждый помощник обязан назвать внесённый дефект и промолчать на чистом дереве.

    Приём `ADR-105` (поведенческие пробы на снятые отказы) и `ADR-108` (печатаемые написания):
    снятая ветвь внутри помощника красит CI именно здесь, а не там, где прогон случайно
    вносит дефект состояния. Ряды матрицы `P703`, `P704`, `P717`, `P722`, `P738`, `P783`,
    `P796`, `K706`, `K748`, `K788`, `B705`, `B727`, `B789`, `W1236` держались телом проверки.
    """
    assert len(PROBED_HELPERS_117) == MIN_PROBED_HELPERS_117, (
        f"помощников с пробами {len(PROBED_HELPERS_117)}, а перечислено "
        f"{MIN_PROBED_HELPERS_117}: снятый помощник обязан красить CI"
    )
    for имя in PROBED_HELPERS_117:
        assert callable(globals().get(имя)), f"помощник {имя} не найден в модуле гейта"

    for имя in EMPTY_WATCH_NAMES_117:
        пустота = _own_empty_literal_defects_117(
            f"{имя}: Final = frozenset()\nнезрячее = set()\n", (имя,)
        )
        assert len(пустота) == 1, (
            f"AnnAssign-объявление закрытого реестра {имя} с пустым литералом дало {пустота}:"
            " прежняя половина разбора смотрела только `Assign` и молчала (находка `K836`"
            " матрицы); пустота обязана называться для каждого имени закрытого перечня"
            " (ряд `W1022` матрицы `ADR-117`)"
        )
    всего_пустот = sum(
        len(_own_empty_literal_defects_117(f"{имя}: Final = frozenset()\n", (имя,)))
        for имя in EMPTY_WATCH_NAMES_117
    )
    assert всего_пустот == len(EMPTY_WATCH_NAMES_117), (
        f"из закрытого перечня пустотой названы {всего_пустот} объявлений, а имён"
        f" {len(EMPTY_WATCH_NAMES_117)}: пропущенное имя — та же дыра, что и снятая проба"
    )
    # Починка ряда `W1046` (матрица `ADR-121`, предписание п. 6.8 `ADR-117`): обе позиции
    # пробы обязаны называть одно имя. Прежняя форма подавала `EMPTY_WATCH_NAMES_117[0]` двумя
    # отдельными индексами, и сдвиг одного из них оставлял пробу зелёной, проверяя уже два
    # разных имени: отрицательная проба ведёт себя одинаково для любого имени закрытого
    # перечня. Цикл по перечню делает расхождение позиций структурно невозможным и усиливает
    # пробу: отрицательное свойство проверяется для каждого из пяти наблюдаемых имён.
    for наблюдаемое in EMPTY_WATCH_NAMES_117:
        assert (
            _own_empty_literal_defects_117(
                f"{наблюдаемое}: Final = ('a',)\nнезрячее = frozenset()\n",
                (наблюдаемое,),
            )
            == ()
        ), (
            f"помощник назвал пустоту имени вне наблюдаемого набора для {наблюдаемое}: фильтр"
            " имён красит чистое дерево (починка ряда `W1046`, `ADR-122`)"
        )
    assert (
        len(
            _own_empty_literal_defects_117(
                f"{EMPTY_WATCH_NAMES_117[0]} = set()\n", (EMPTY_WATCH_NAMES_117[0],)
            )
        )
        == 1
    ), "обычное присваивание с пустым литералом перестало называться (находка `P834`)"
    синт = ast.parse(
        "def f():\n"
        "    a = {'x': 1, 'y': 2}\n"
        "    b = {'x': 1, заглавие: 2}\n"
        "    c = {'x': 1}\n"
    )
    синт_функция = cast(ast.FunctionDef, синт.body[0])
    ключевых, глухих = _context_literals_117(синт_функция, ("x", "y"))
    assert (ключевых, глухих) == (1, 1), (
        f"синтетическое дерево дало ({ключевых}, {глухих}), а ждалось (1, 1): ширина ключей или"
        " различение ключевого литерала разъехались (находки `B915`, `K918`, `B919`)"
    )
    чисто = cast(ast.FunctionDef, ast.parse("def f():\n    a = {'x': 1, 'y': 2}\n").body[0])
    assert _context_literals_117(чисто, ("x", "y")) == (
        1,
        0,
    ), "чистое синтетическое дерево назвало глухой словарь: второй счётчик красит зелёное дерево"

    половина = _offline_half_counts_118(
        "def test_a():\n    assert 1\n\ndef helper():\n    assert 2\n"
    )
    assert половина == (1, 2), (
        f"синтетическое дерево оффлайн-половины дало {половина}, а ждалось (1, 2): счётчики"
        " числа проверок и числа утверждений разъехались — пол держится помощником, а не"
        " телом прогона (приём `ADR-105`)"
    )
    assert _offline_half_counts_118("x = 1\n") == (
        0,
        0,
    ), "пустой модуль оффлайн-половины назван ненулевым: счётчик красит зелёное дерево"
    разъезд_цикла = _doc_floor_mismatches_118(("X",), {"X": 6}, {"X": 7})
    assert разъезд_цикла, (
        f"ветвь сборки расхождений таблицы границ перестала называть разъезд:"
        f" {'; '.join(разъезд_цикла)}"
        " (находка `P867` матрицы `ADR-117`: на чистом дереве ветвь не исполнялась)"
    )
    assert (
        len(разъезд_цикла) == 1
    ), "ветвь называет расхождений больше, чем внесено: мера меряет не только свою пару"
    assert (
        _doc_floor_mismatches_118(("X",), {"X": 7}, {"X": 7}) == ()
    ), "совпавшие числа названы разъехавшимися: мера даёт ложную находку"

    пусто = _expr_of_117("x = frozenset()")
    наполнено = _expr_of_117("x = frozenset({1})")
    assert (
        _empty_registry_literal_117(пусто) == "frozenset()"
    ), "пустота перечня перестала называться: находку можно спрятать литералом"
    assert (
        _empty_registry_literal_117(наполнено) is None
    ), "непустой перечень назван пустотой: мера даёт ложную находку"
    assert _empty_registry_literal_117(None) is None, "отсутствующее значение названо пустотой"

    assert _mark_occurrence_defect_117("A", "алфа", "алфа", точное_совпадение=True) is None
    дефект_адреса = _mark_occurrence_defect_117("A", "алфа", "алфа-бета", точное_совпадение=True)
    assert дефект_адреса, "адрес консоли перестал сверяться целиком: подмена пути прошла бы зелёной"
    assert _mark_occurrence_defect_117("B", "алфа", "алфа", точное_совпадение=False) is None
    assert _mark_occurrence_defect_117(
        "B", "алфа", "алфа алфа", точное_совпадение=False
    ), "повтор отметки в значении перестал называться: отметка одной константы съела бы другую"

    чистое = _mark_clashes_117({"A": "алфа", "B": "бета"}, {"A": "алфа", "B": "бета"})
    assert чистое == (), f"чистое дерево названо совпадением: {чистое}"
    односторонее = _mark_clashes_117(
        {"A": "алфа", "B": "внутри алфа"}, {"A": "алфа", "B": "внутри алфа"}
    )
    assert односторонее == (("A", "B"),), (
        f"односторонее совпадение отметок названо иначе: {односторонее} — ряд матрицы связки"
        " держался тем, что направление не проверялось"
    )
    assert (
        len(_mark_clashes_117({"A": "x", "B": "yx"}, {"A": "x", "B": "yx"})) == 1
    ), "мера считает обратное направление там, где совпадение односторонее"

    note = _expr_of_117("x = ''")
    меткой = _expr_of_117("x = 'уже закрыто'")
    assert _field_default_defect_117({"note": note}, "note") is None
    нет_литерала = _field_default_defect_117({}, "note")
    assert нет_литерала, "у поля карточки не осталось литерала по умолчанию, а проверка молчит"
    не_пусто = _field_default_defect_117({"note": меткой}, "note")
    assert не_пусто, "пояснение карточки стало значением-меткой, а проверка молчит"

    assert _context_key_defects_117(("a", "b"), ("a", "b")) == ()
    состав = _context_key_defects_117(("a", "c"), ("a", "b"))
    assert len(состав) == 1, f"пропавший ключ контекста назван иначе: {состав}"
    assert состав[0].startswith("состав:"), f"пропавший ключ контекста назван иначе: {состав}"
    порядок = _context_key_defects_117(("b", "a"), ("a", "b"))
    assert len(порядок) == 1, f"перестановка ключей контекста названа иначе: {порядок}"
    assert порядок[0].startswith(
        "порядок:"
    ), f"перестановка ключей контекста названа иначе: {порядок} — шаблон читает порядок"

    assert _docstring_absences_117("абзац про носитель", ("носитель",)) == ()
    assert _docstring_absences_117("абзац без основания", ("основание",)) == (
        "основание",
    ), "снятая фраза основания докстринга перестала называться"

    assert _floor_row_mismatch_117("X", 7, 7) is None
    разъезд = _floor_row_mismatch_117("X", 6, 7)
    assert разъезд, "число носителя и число оформления разошлись, а проверка молчит"

    assert _remainder_measure_defect_117("граница", "а" * 80, 80) is None
    усечение = _remainder_measure_defect_117("граница", "а" * 79, 80)
    assert усечение, "мера основания перестала требовать ровно названное число знаков"
    assert PAGE_REMAINDER_PREFIX_CHARS == MIN_PAGE_REMAINDER_PREFIX_CHARS_117, (
        f"мера основания — {PAGE_REMAINDER_PREFIX_CHARS} знаков, а запертая граница "
        f"{MIN_PAGE_REMAINDER_PREFIX_CHARS_117}"
    )

    assert len(PAGE_EMPTY_DEFAULT_FIELDS_117) == MIN_PAGE_EMPTY_DEFAULT_CLASSES_117, (
        f"датаклассов с пустым пояснением {len(PAGE_EMPTY_DEFAULT_FIELDS_117)}, а граница "
        f"{MIN_PAGE_EMPTY_DEFAULT_CLASSES_117}"
    )
    assert (
        sum(len(поля) for поля in PAGE_EMPTY_DEFAULT_FIELDS_117.values())
        == MIN_PAGE_EMPTY_DEFAULT_FIELDS_117
    ), "полей с пустым литералом по умолчанию должно быть ровно одно: реестр закрыт"


def test_границы_замеров_среза_держатся_равенством_и_перечислены() -> None:
    """Границы из `EQUALITY_FLOORS_117` сверяются равенством замера, а не «не меньше».

    Находка матрицы подмен текста оффлайн-половины (`ADR-117`): у пола, объявленного
    «не меньше», понижение пола и снятая строка таблицы границ не имели держателя — ряды
    семейств `K`/`F`/`J`/`W` оставались зелёными. Приём `ADR-112`: закрытый реестр имён и
    разбор дерева гейта красят CI, если сравнение снято или заменено на «не меньше».
    """
    дерево = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    assert len(EQUALITY_FLOORS_117) == MIN_EQUALITY_FLOORS_117, (
        f"в реестре равенственных границ {len(EQUALITY_FLOORS_117)} при замере "
        f"{MIN_EQUALITY_FLOORS_117}: пол стоит ровно на замере"
    )
    границы = _int_floors_117(дерево)
    вне_констант = sorted(set(EQUALITY_FLOORS_117) - границы)
    assert (
        not вне_констант
    ), f"реестр называет границу, которой нет среди целых констант гейта: {вне_констант}"
    сравнены = _equality_compared_117(дерево)
    мягкие = sorted(set(EQUALITY_FLOORS_117) - сравнены)
    assert not мягкие, (
        "граница перестала сверяться равенством замера (сравнение снято или заменено на "
        f"«не меньше»): {мягкие}"
    )


def test_состав_реестров_страницы_замкнут_классами_и_числами_117() -> None:
    """Снятая половина закрытого реестра страницы не имеет права прятать правило.

    Матрица подмен `ADR-117` показала зелёными ряды `T1105`…`T1261`: снятая пара или снятый
    элемент реестра сокращали объём сверки молча, потому что прежняя сверка была подмножеством
    (`names <= present`), а числа пар держались полом «не меньше». Держатель — равенство:
    состав датаклассов вывода обязан совпасть с ключами реестра полей, а число пар каждого
    реестра — с числом носителя правила (приём `ADR-112`: на равенство переводятся ровно те
    границы, где матрица показала зелёное снятие держателя).
    """
    слой = _page_layer_tree()
    классы = {узел.name for узел in слой.body if isinstance(узел, ast.ClassDef)}
    assert классы == set(PAGE_ROW_FIELDS_097), (
        f"датаклассов вывода в слое {sorted(классы)}, а реестр полей называет"
        f" {sorted(PAGE_ROW_FIELDS_097)}: датакласс вне реестра остаётся без сверки полей,"
        " а снятая пара реестра перестаёт сверять что-либо"
    )
    assert (
        len(PAGE_ROW_FIELDS_097) == MIN_PAGE_ROW_CLASSES_117
    ), f"пар реестра полей {len(PAGE_ROW_FIELDS_097)}, а граница {MIN_PAGE_ROW_CLASSES_117}"
    assert len(PAGE_NUMBERS_097) == MIN_PAGE_NUMBERS_PAIRS_117, (
        f"пар границ и кодов ответов раздела {len(PAGE_NUMBERS_097)}, а граница"
        f" {MIN_PAGE_NUMBERS_PAIRS_117}"
    )
    assert len(PAGE_CONTEXT_KEYS_097) == MIN_PAGE_CONTEXT_PAIRS_117, (
        f"реестров ключей контекста {len(PAGE_CONTEXT_KEYS_097)}, а граница"
        f" {MIN_PAGE_CONTEXT_PAIRS_117}"
    )
    assert (
        len(PAGE_PATH_NAMES_097) == MIN_PAGE_PATH_NAMES_117
    ), f"имён путей раздела {len(PAGE_PATH_NAMES_097)}, а граница {MIN_PAGE_PATH_NAMES_117}"


def test_гейт_раздела_держит_закрытое_число_проверок_117() -> None:
    """Снятая проверка гейта красит CI числом, а не молчанием соседних проб.

    Ряды семейств `Q` и `Y` этой половины показывали снятую проверку раздела зелёной: у числа
    проверок держателя не было. Приём `ADR-108` (клетка `GATE_CHECKS` сверяется с фактическим
    числом `def test_`), переснятый равенством по приёму `ADR-112`.
    """
    дерево = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    проверки = [
        узел.name
        for узел in дерево.body
        if isinstance(узел, ast.FunctionDef) and узел.name.startswith("test_")
    ]
    assert len(проверки) == MIN_GATE_CHECKS_117, (
        f"проверок гейта {len(проверки)}, а закрытая граница {MIN_GATE_CHECKS_117}: снятая"
        " проверка раздела — молчаливое ослабление гейта"
    )
    утверждений = sum(1 for узел in ast.walk(дерево) if isinstance(узел, ast.Assert))
    assert утверждений == MIN_GATE_ASSERT_STATEMENTS_117, (
        f"утверждений в гейте {утверждений}, а закрытая граница"
        f" {MIN_GATE_ASSERT_STATEMENTS_117}: снятое утверждение внутри проверки — то же"
        " молчаливое ослабление, что и снятая проверка (ряды `A076`, `A095`, `A103`, `A142`,"
        " `A160`, `A238`, `A251` матрицы были зелёными)"
    )


# ---------------------------------------------------------------------------
# Срез `ADR-118` (`T-506` срез `R7`): полы оффлайн-половин страницы, посылка
# окна причины, таблица границ оформления и равенства новых границ
# ---------------------------------------------------------------------------

#: Оформление этого среза: таблица границ читается машинно (приём `ADR-094`).
ADR_118: Final = (
    ROOT / "docs" / "adr" / "ADR-118-web-offline-half-count-floors-reason-window-premise-and-"
    "pages-text-substitution-gate.md"
)
ADR_118_FLOOR_SECTION: Final = "Границы среза (`ADR-118`)"

#: Закрытый перечень строк таблицы границ этого среза.
FLOOR_FORMS_118: Final[tuple[str, ...]] = (
    "MIN_WEB_OFFLINE_CLOSURE_CHECKS_118",
    "MIN_WEB_OFFLINE_CLOSURE_ASSERTS_118",
    "MIN_WEB_OFFLINE_PAGES_CHECKS_118",
    "MIN_WEB_OFFLINE_PAGES_ASSERTS_118",
    "MIN_OFFLINE_HALF_TOTAL_CHECKS_118",
    "MIN_OFFLINE_HALF_TOTAL_ASSERTS_118",
    "CLOSURE_REASON_MIN_CARRIER_118",
    "CLOSURE_REASON_MAX_CARRIER_118",
    "MIN_REASON_WINDOW_GAP_118",
    "MIN_CLOSE_EVENT_DOTS_118",
    "MIN_GATE_CHECKS_117",
    "MIN_GATE_ASSERT_STATEMENTS_117",
    "MIN_ADR_118_FLOOR_ROWS",
)
MIN_ADR_118_FLOOR_ROWS: Final = 13

#: Оффлайн-половины страницы `§9.3` п. 19 — файлы, чьи числа теперь держатся гейтом.
WEB_OFFLINE_CLOSURE_FILE_118: Final = ROOT / "tests" / "integration" / "test_web_warning_closure.py"
WEB_OFFLINE_PAGES_FILE_118: Final = ROOT / "tests" / "integration" / "test_web_backtest_pages.py"

#: Числа оффлайн-половин — замеры этой головы, сверяемые равенством (ряды `Y`/`Q` `ADR-117`).
MIN_WEB_OFFLINE_CLOSURE_CHECKS_118: Final = 29
MIN_WEB_OFFLINE_CLOSURE_ASSERTS_118: Final = 129
MIN_WEB_OFFLINE_PAGES_CHECKS_118: Final = 35
MIN_WEB_OFFLINE_PAGES_ASSERTS_118: Final = 222
MIN_OFFLINE_HALF_TOTAL_CHECKS_118: Final = 64
MIN_OFFLINE_HALF_TOTAL_ASSERTS_118: Final = 351

#: Разделяющая точка имени журнала `§8.7` и её ожидаемое число (ряд `W994` `ADR-117`).
CLOSE_EVENT_DOT_118: Final = "."
MIN_CLOSE_EVENT_DOTS_118: Final[int] = 1

#: Числа окна причины у носителя подтверждений (`ADR-114`): веб-слой копирует их импортом.
CLOSURE_REASON_MIN_CARRIER_118: Final[int] = 3
CLOSURE_REASON_MAX_CARRIER_118: Final[int] = 500
MIN_REASON_WINDOW_GAP_118: Final[int] = 497

#: Границы этого среза, обязанные сверяться равенством замера (приём `ADR-112`).
EQUALITY_FLOORS_118: Final[tuple[str, ...]] = (
    "MIN_WEB_OFFLINE_CLOSURE_CHECKS_118",
    "MIN_WEB_OFFLINE_CLOSURE_ASSERTS_118",
    "MIN_WEB_OFFLINE_PAGES_CHECKS_118",
    "MIN_WEB_OFFLINE_PAGES_ASSERTS_118",
    "MIN_OFFLINE_HALF_TOTAL_CHECKS_118",
    "MIN_OFFLINE_HALF_TOTAL_ASSERTS_118",
    "CLOSURE_REASON_MIN_CARRIER_118",
    "CLOSURE_REASON_MAX_CARRIER_118",
    "MIN_REASON_WINDOW_GAP_118",
    "MIN_CLOSE_EVENT_DOTS_118",
    "MIN_ADR_118_FLOOR_ROWS",
    "MIN_EQUALITY_FLOORS_118",
)
MIN_EQUALITY_FLOORS_118: Final = 12


def _offline_half_counts_118(источник: str) -> tuple[int, int]:
    """Два счётца оффлайн-половины: число `def test_` и число `assert` модуля.

    Пол числа держится этим помощником и мерится синтетической пробой (приём `ADR-105`):
    снятый счётчик внутри помощника красит CI здесь, а не там, где прогон случайно теряет
    пробу. Ряды `Y`/`Q` матрицы `ADR-117` показывали снятую пробу зелёной именно потому,
    что у этих чисел держателя не было (остаток `ADR-117` §6.1).
    """
    проверки = 0
    утверждений = 0
    for узел in ast.walk(ast.parse(источник)):
        if isinstance(узел, ast.FunctionDef) and узел.name.startswith("test_"):
            проверки += 1
        if isinstance(узел, ast.Assert):
            утверждений += 1
    return проверки, утверждений


def _doc_floor_mismatches_118(
    имена: Sequence[str], носитель: Mapping[str, object], оформление: Mapping[str, int]
) -> tuple[str, ...]:
    """Числа оформления, разъехавшиеся с числами носителя: цикл со сбором расхождений.

    Находка `P867` матрицы `ADR-117`: ветвь «отказ не пуст» на чистом дереве не исполнялась
    ни разу и синтетической пробы не имела — снятая ветвь краснела бы молча. Ветвь перенесена
    в помощника, а помощника мерит своя проба (`test_помощники_правила_предъявляются...`).
    """
    return tuple(
        отказ
        for имя in имена
        if (отказ := _floor_row_mismatch_117(имя, носитель.get(имя), оформление[имя])) is not None
    )


def test_оффлайн_половины_страниц_держат_числа_проверок_и_утверждений_118() -> None:
    """Числа проверок и утверждений оффлайн-половин страницы — закрытые границы гейта.

    Остаток `ADR-117` §6.1: у оглушённых до `True` высказываний и снятых утверждений внутри
    проб (ряды `A`/`N`/`Q`/`Y` той матрицы) держателя в самих оффлайн-половинах не было, а
    пол числа утверждений был заведён только для гейта. Здесь держатель — равенство двух
    счётцов каждого файла и суммы по половине (приём `ADR-112`: ровно те границы, где
    матрица показала зелёное снятие).
    """
    закрытия = _offline_half_counts_118(WEB_OFFLINE_CLOSURE_FILE_118.read_text(encoding="utf-8"))
    страницы = _offline_half_counts_118(WEB_OFFLINE_PAGES_FILE_118.read_text(encoding="utf-8"))
    assert закрытия[0] == MIN_WEB_OFFLINE_CLOSURE_CHECKS_118, (
        f"проверок в `{WEB_OFFLINE_CLOSURE_FILE_118.name}` {закрытия[0]}, а закрытая граница"
        f" {MIN_WEB_OFFLINE_CLOSURE_CHECKS_118}: снятая проба оффлайн-половины — ослабление"
        " доказательства, а не рефакторинг (ряды `Q` матрицы `ADR-117`)"
    )
    assert закрытия[1] == MIN_WEB_OFFLINE_CLOSURE_ASSERTS_118, (
        f"утверждений в `{WEB_OFFLINE_CLOSURE_FILE_118.name}` {закрытия[1]}, а граница"
        f" {MIN_WEB_OFFLINE_CLOSURE_ASSERTS_118}: оглушённое или снятое высказывание внутри"
        " пробы — то же молчаливое ослабление, что ряды `A`/`N` `ADR-117`"
    )
    assert страницы[0] == MIN_WEB_OFFLINE_PAGES_CHECKS_118, (
        f"проверок в `{WEB_OFFLINE_PAGES_FILE_118.name}` {страницы[0]}, а граница"
        f" {MIN_WEB_OFFLINE_PAGES_CHECKS_118}: текстовая матрица этой половины снимается"
        " этим срезом, и снятая проверка обязана красить CI числом"
    )
    assert страницы[1] == MIN_WEB_OFFLINE_PAGES_ASSERTS_118, (
        f"утверждений в `{WEB_OFFLINE_PAGES_FILE_118.name}` {страницы[1]}, а граница"
        f" {MIN_WEB_OFFLINE_PAGES_ASSERTS_118}: снятый `assert` остаётся зелёным без"
        " держателя — находка того же рода, что `A076`/`A095` гейта"
    )
    assert закрытия[0] + страницы[0] == MIN_OFFLINE_HALF_TOTAL_CHECKS_118, (
        f"проверок по обеим оффлайн-половинам {закрытия[0] + страницы[0]}, а сумма-граница"
        f" {MIN_OFFLINE_HALF_TOTAL_CHECKS_118}: число половины могло уехать за счёт другой"
    )
    assert закрытия[1] + страницы[1] == MIN_OFFLINE_HALF_TOTAL_ASSERTS_118, (
        f"утверждений по обеим половинам {закрытия[1] + страницы[1]}, а сумма-граница"
        f" {MIN_OFFLINE_HALF_TOTAL_ASSERTS_118}: тот же инвариант суммы для утверждений"
    )


def test_окно_причины_носителя_состоит_из_двух_различных_чисел() -> None:
    """Посылка названной эквивалентности `K296` (`ADR-117` §6.5) заперта отдельно.

    Сдвиг строгого сравнения окна причины в нестрогое на двух различных числах не менял
    вердикта, и ряд остался зелёным, названный эквивалентностью; посылка «окно состоит из
    двух различных чисел» отдельной проверкой не держалась — это закрытый остаток §6.5.
    Числа принадлежат носителю подтверждений, а веб-слой копирует их импортом (`ADR-116`:
    форма держит окно числа носителя, второго набора чисел нет), поэтому сверка идёт с
    носителем и с числами оформления этого среза.
    """
    from packages.storage.warning_closure_store import (
        CLOSURE_REASON_MAX_CHARS,
        CLOSURE_REASON_MIN_CHARS,
    )

    assert CLOSURE_REASON_MIN_CARRIER_118 == CLOSURE_REASON_MIN_CHARS, (
        f"оформление пишет {CLOSURE_REASON_MIN_CARRIER_118}, а носитель — "
        f"{CLOSURE_REASON_MIN_CHARS}: нижняя граница окна уехала, и её обязаны переснять"
        " этим срезом носителя, а не молча"
    )
    assert CLOSURE_REASON_MAX_CARRIER_118 == CLOSURE_REASON_MAX_CHARS, (
        f"описание {CLOSURE_REASON_MAX_CARRIER_118}, а носитель — "
        f"{CLOSURE_REASON_MAX_CHARS}: верхняя граница окна уехала"
    )
    assert CLOSURE_REASON_MIN_CARRIER_118 != CLOSURE_REASON_MAX_CARRIER_118, (
        "окно причины перестало состоять из двух различных чисел: посылка названной"
        " эквивалентности `K296` исчезла, и её зелёный ряд обязан красить CI"
    )
    зазор = CLOSURE_REASON_MAX_CARRIER_118 - CLOSURE_REASON_MIN_CARRIER_118
    assert зазор == MIN_REASON_WINDOW_GAP_118, (
        f"зазор окна {зазор}, а граница {MIN_REASON_WINDOW_GAP_118}: зазор стоит ровно на"
        " замере — правка окна относится к срезу носителя, а не к этой границе"
    )
    assert (
        CLOSURE_REASON_MIN_CARRIER_118 < CLOSURE_REASON_MAX_CARRIER_118
    ), "окно формы вырождено: охрана носителя не приняла бы ни одну причину"


def test_границы_оформления_ADR_118_читаются_из_носителя() -> None:
    """Таблица границ `ADR-118` обязана называть те же числа, что держат проверки.

    Приём `ADR-094`/`ADR-113`: без машинной сверки чисел таблица границ — проза. Сбор
    расхождений идёт помощником `_doc_floor_mismatches_118` (находка `P867`), поэтому ветвь
    «число разъехалось» имеет собственную пробу.
    """
    текст = ADR_118.read_text(encoding="utf-8")
    части = текст.split(ADR_118_FLOOR_SECTION)
    assert len(части) == 2, (
        f"раздел границ {ADR_118_FLOOR_SECTION!r} встречается в оформлении"
        f" {len(части) - 1} раз: строки таблицы читались бы из чужого раздела"
    )
    таблица = части[1].split("\n## ")[0]
    строки = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", таблица, re.MULTILINE)
    assert строки, f"в оформлении нет таблицы границ раздела {ADR_118_FLOOR_SECTION!r}"
    названо = {имя: int(число) for имя, число in строки}
    assert len(строки) == MIN_ADR_118_FLOOR_ROWS, (
        f"строк таблицы границ {len(строки)}, а граница {MIN_ADR_118_FLOOR_ROWS}: пол стоит"
        " ровно на замере, поэтому снятая, лишняя или пропущенная строка красит CI"
    )
    снято = sorted(set(FLOOR_FORMS_118) - set(названо))
    assert not снято, f"граница не названа в таблице оформления: {снято}"
    лишнее = sorted(set(названо) - set(FLOOR_FORMS_118))
    assert not лишнее, f"таблица называет границу вне закрытого перечня проверки: {лишнее}"
    разъезды = _doc_floor_mismatches_118(FLOOR_FORMS_118, globals(), названо)
    assert not разъезды, "число оформления разъехалось с числом носителя: " + "; ".join(разъезды)
    assert len(FLOOR_FORMS_118) == MIN_ADR_118_FLOOR_ROWS, (
        f"закрытый перечень таблицы {len(FLOOR_FORMS_118)}, а граница"
        f" {MIN_ADR_118_FLOOR_ROWS}: усохший перечень красен, а не мягче"
    )


def test_границы_ADR_118_перечислены_и_сверяются_равенством() -> None:
    """Новые границы этого среза перечислены закрытым реестром и сверяются равенством.

    Приём `ADR-112`/`ADR-117`: на равенство переводятся ровно те границы, где матрица
    подмен показала зелёное снятие держателя. Ряд `W1022` держался поимённым перебором
    закрытого перечня, а не единичным обращением к первому имени.
    """
    дерево = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    assert len(EQUALITY_FLOORS_118) == MIN_EQUALITY_FLOORS_118, (
        f"в реестре равенственных границ {len(EQUALITY_FLOORS_118)} при замере"
        f" {MIN_EQUALITY_FLOORS_118}: пол стоит ровно на замере"
    )
    границы = _int_floors_117(дерево)
    вне = sorted(set(EQUALITY_FLOORS_118) - границы)
    assert not вне, f"реестр называет границу, которой нет среди целых констант гейта: {вне}"
    сравнены = _equality_compared_117(дерево)
    мягкие = sorted(set(EQUALITY_FLOORS_118) - сравнены)
    assert not мягкие, (
        "граница перестала сверяться равенством замера (сравнение снято или заменено на"
        f" «не меньше»): {мягкие}"
    )


# ---------------------------------------------------------------------------
# Срез `ADR-123` (`T-506` срез `R7`): названный остаток `ADR-122` — девять рядов
# семейства `G`, державшихся только числовым полом высказываний. Восемь получают
# вторую поведенческую пробу оффлайн-половины, девятый (`G1557`) — структурного
# держателя посылки в этом гейте, потому что подмена слоя для него инертна.
# ---------------------------------------------------------------------------

#: Оформление этого среза: таблица границ читается машинно (приём `ADR-094`/`ADR-118`).
ADR_123: Final = (
    ROOT / "docs" / "adr" / "ADR-123-g-pair-behavioural-probes-and-inert-placeholder-"
    "premise-gate.md"
)
ADR_123_FLOOR_SECTION: Final = "Границы среза (`ADR-123`)"

#: Проба оффлайн-половины закрытия — файл, чьи числа держит гейт (`ADR-118`).
WEB_OFFLINE_CLOSURE_SOURCE_123: Final = WEB_OFFLINE_CLOSURE_FILE_118

#: Восемь поведенческих проб, заведённых этим срезом: по одной на каждый из восьми
#: дефектов семейства `G`, у которых раньше был единственный поведенческий свидетель.
#: Снятие любого имени из перечня или переименование пробы красит эту проверку, а не
#: уводит молча число высказываний (приём `ADR-105`: имена заперты закрытым составом).
CLOSE_PROBE_NAMES_123: Final[tuple[str, ...]] = (
    "test_публикация_ряда_фиксируется_коммитом_раздела",
    "test_граница_окна_причины_проходит_между_границей_и_знаком_ниже",
    "test_отказанная_причина_не_закрывает_код_и_объяснена_карточкой",
    "test_клетка_состояния_названа_классом_и_пояснением_не_прочитано",
    "test_запасная_клетка_названа_классом_и_пояснением_не_прочитано",
    "test_роль_без_допуска_отвергается_до_чтения_записи_прогона",
    "test_объяснение_отказа_для_снятого_кода_напечатано_словами_перечня",
    "test_неизвестному_прогону_не_остаётся_ни_ряда_ни_строки_журнала",
)
MIN_CLOSE_PROBE_NAMES_123: Final = 8
MIN_CLOSE_PROBE_ASSERTS_123: Final = 33

#: Ряд `G1557`: ключ плашки границы в каркасе — пустой знак без производителя
#: непустого значения. Единственный писатель непустого значения ставит ключ после
#: слияния каркаса, поэтому перенос имени ключа в `_card_base` ничего не меняет в
#: напечатанной странице. Посылка заперта структурной проверкой ниже.
CLOSURE_BOUNDARY_KEY_123: Final = "closure_boundary"
CLOSURE_BOUNDARY_EMPTY_FUNCTION_123: Final = "_card_base"
CLOSURE_BOUNDARY_REWRITE_FUNCTION_123: Final = "backtest_run_page"
CLOSURE_BOUNDARY_KIND_EMPTY: Final = "пустая_строка"
CLOSURE_BOUNDARY_KIND_EXPRESSION: Final = "выражение"
MIN_CLOSURE_BOUNDARY_SITES_123: Final = 2

#: Ряд `G1705`: ветвь «каталога прогонов нет» обязана вернуть отказ **до** первого
#: обращения к носителю записей. Снятие тела этой ветви наблюдательно не отличается от
#: прежнего отказа (носитель сам отказывает тем же словом), поэтому ряд держит
#: структурный посылочный держатель, а не вторая поведенческая проба.
ABSENT_CATALOG_FUNCTION_123: Final = "backtest_warning_close_page"
ABSENT_CATALOG_TEST_123: Final = "catalog_dir is None"
ABSENT_CATALOG_CALL_123: Final = "record_path"
ABSENT_CATALOG_VERDICTS_123: Final[tuple[str, ...]] = (
    "ветвь_найдена",
    "один_возврат",
    "возврат_до_носителя",
)
MIN_ABSENT_CATALOG_RETURNS_123: Final = 1

#: Закрытый перечень строк таблицы границ этого среза; клетку читает машинная сверка.
FLOOR_FORMS_123: Final[tuple[str, ...]] = (
    "MIN_WEB_OFFLINE_CLOSURE_CHECKS_118",
    "MIN_WEB_OFFLINE_CLOSURE_ASSERTS_118",
    "MIN_OFFLINE_HALF_TOTAL_CHECKS_118",
    "MIN_OFFLINE_HALF_TOTAL_ASSERTS_118",
    "MIN_CLOSE_PROBE_NAMES_123",
    "MIN_CLOSE_PROBE_ASSERTS_123",
    "MIN_CLOSURE_BOUNDARY_SITES_123",
    "MIN_GATE_CHECKS_117",
    "MIN_GATE_ASSERT_STATEMENTS_117",
    "MIN_ADR_123_FLOOR_ROWS",
    "MIN_EQUALITY_FLOORS_123",
    "MIN_ABSENT_CATALOG_RETURNS_123",
)
MIN_ADR_123_FLOOR_ROWS: Final = 12

#: Границы этого среза, обязанные сверяться равенством замера (приём `ADR-112`/`ADR-118`).
EQUALITY_FLOORS_123: Final[tuple[str, ...]] = (
    "MIN_WEB_OFFLINE_CLOSURE_CHECKS_118",
    "MIN_WEB_OFFLINE_CLOSURE_ASSERTS_118",
    "MIN_OFFLINE_HALF_TOTAL_CHECKS_118",
    "MIN_OFFLINE_HALF_TOTAL_ASSERTS_118",
    "MIN_CLOSE_PROBE_NAMES_123",
    "MIN_CLOSE_PROBE_ASSERTS_123",
    "MIN_CLOSURE_BOUNDARY_SITES_123",
    "MIN_GATE_CHECKS_117",
    "MIN_GATE_ASSERT_STATEMENTS_117",
    "MIN_ADR_123_FLOOR_ROWS",
    "MIN_EQUALITY_FLOORS_123",
    "MIN_ABSENT_CATALOG_RETURNS_123",
)
MIN_EQUALITY_FLOORS_123: Final = 12


def _closure_probe_facts_123(источник: str, имена: Sequence[str]) -> tuple[tuple[str, int], ...]:
    """Пары «имя пробы → число высказываний внутри неё» для закрытого перечня имён.

    Отсутствующая или переименованная проба даёт ноль: так снятая проба не становится
    просто отсутствующим элементом перечня, а `sum` по числам не теряет её молча.
    """
    множества = set(имена)
    счёт: dict[str, int] = {}
    for узел in ast.walk(ast.parse(источник)):
        if isinstance(узел, ast.FunctionDef) and узел.name in множества:
            счёт[узел.name] = счёт.get(узел.name, 0) + sum(
                1 for знак in ast.walk(узел) if isinstance(знак, ast.Assert)
            )
    return tuple((имя, счёт.get(имя, 0)) for имя in имена)


def _closure_boundary_sites_123(дерево: ast.Module) -> tuple[tuple[str, str], ...]:
    """Пары «функция → род значения ключа плашки границы» во всех словарных литералах слоя."""
    пары: list[tuple[str, str]] = []
    for функция in ast.walk(дерево):
        if not isinstance(функция, ast.FunctionDef):
            continue
        for литерал in ast.walk(функция):
            if not isinstance(литерал, ast.Dict):
                continue
            for ключ, значение in zip(литерал.keys, литерал.values, strict=True):
                if not (isinstance(ключ, ast.Constant) and ключ.value == CLOSURE_BOUNDARY_KEY_123):
                    continue
                род = (
                    CLOSURE_BOUNDARY_KIND_EMPTY
                    if isinstance(значение, ast.Constant) and значение.value == ""
                    else CLOSURE_BOUNDARY_KIND_EXPRESSION
                )
                пары.append((функция.name, род))
    return tuple(пары)


def test_пробы_остатка_семейства_G_названы_и_держат_утверждения_123() -> None:
    """Восемь вторых поведенческих проб перечислены именами и держат число высказываний.

    Остаток `ADR-122` п. 8: девять пар семейства `G` краснели только числовым полом
    `MIN_OFFLINE_HALF_TOTAL_ASSERTS_118`, потому что снятая проба оставалась единственным
    поведенческим свидетелем дефекта. Здесь у восьми из девяти появляются вторые пробы, и
    их имена заперты закрытым составом (приём `ADR-120`: имя реестра, а не число, держит
    содержание), а число высказываний внутри них сверяется равенством — оглушённое до
    `assert True` тело (ряды рода `A`) красит и состав, и сумму.
    """
    пары = _closure_probe_facts_123(
        WEB_OFFLINE_CLOSURE_SOURCE_123.read_text(encoding="utf-8"), CLOSE_PROBE_NAMES_123
    )
    assert len(CLOSE_PROBE_NAMES_123) == MIN_CLOSE_PROBE_NAMES_123, (
        f"имён в закрытом перечне проб {len(CLOSE_PROBE_NAMES_123)}, а граница"
        f" {MIN_CLOSE_PROBE_NAMES_123}: усохший или выросший перечень красен, а не мягче"
    )
    потерянные = sorted(имя for имя, высказываний in пары if высказываний == 0)
    assert not потерянные, (
        "проба из перечня отсутствует в оффлайн-половине или переименована (число"
        f" высказываний 0): {потерянные}"
    )
    сумма = sum(высказываний for _, высказываний in пары)
    assert сумма == MIN_CLOSE_PROBE_ASSERTS_123, (
        f"высказываний внутри восьми названных проб {сумма}, а граница"
        f" {MIN_CLOSE_PROBE_ASSERTS_123}: оглушение или снятие утверждения внутри пробы —"
        " то же молчаливое ослабление, что ряды `A`/`N` матрицы `ADR-117`"
    )
    # Синтетическая проба помощника (приём `ADR-105`): без неё ветвь «пробы нет» и счёт
    # высказываний исполняются только на дереве репозитория.
    образец = _closure_probe_facts_123(
        "def test_x():\n    assert 1\n\ndef test_чужое():\n    assert 1\n    assert 2\n",
        ("test_x", "test_нет_такой"),
    )
    assert образец == (("test_x", 1), ("test_нет_такой", 0)), (
        f"помощник счёта проб вернул {образец}: снятый счётчик или снятая ветвь «ноля»"
        " делает потерянную пробу невидимой"
    )


def test_пустой_знак_плашки_границы_заперт_посылкой_ряда_G1557_123() -> None:
    """Единственный писатель плашки границы назван: пустой знак каркаса не имеет значения.

    Ряд `G1557` матрицы `ADR-122` был красен только числовым полом, потому что перенос
    имени ключа `"closure_boundary"` в `_card_base` не меняет ни одной напечатанной
    страницы: непустое значение ключу ставит `backtest_run_page` **после** слияния каркаса
    (`ADR-116` п. 2). Это названная эквивалентность, и её посылка замурована здесь: среди
    словарных литералов слоя ровно два места называют этот ключ — пустая строка в каркасе
    и выражение в странице, — и у пустого знака нет производителя непустого значения.
    Перенос имени в каркасе красит эту проверку, а не молчит.
    """
    пары = _closure_boundary_sites_123(tree(PAGE_LAYER_097))
    assert len(пары) == MIN_CLOSURE_BOUNDARY_SITES_123, (
        f"мест, называющих ключ {CLOSURE_BOUNDARY_KEY_123!r}, в слое {len(пары)}, а посылка"
        f" заперта числом {MIN_CLOSURE_BOUNDARY_SITES_123}: третье место — второй писатель"
        " состояния, которого в оформлении нет, а снятое место — исчезнувшая половина посылки"
    )
    ожидание = (
        (CLOSURE_BOUNDARY_EMPTY_FUNCTION_123, CLOSURE_BOUNDARY_KIND_EMPTY),
        (CLOSURE_BOUNDARY_REWRITE_FUNCTION_123, CLOSURE_BOUNDARY_KIND_EXPRESSION),
    )
    assert пары == ожидание, (
        f"пары «функция → род значения»: {пары}, а посылка ряда `G1557` заперта как"
        f" {ожидание}: пустой знак каркаса перестал быть пустым знаком или непустое значение"
        " переехал в каркас"
    )
    образец = _closure_boundary_sites_123(
        ast.parse(
            'def _card_base():\n    return {"closure_boundary": ""}\n'
            'def backtest_run_page():\n    return {"closure_boundary": текст}\n'
            'def chuzhaya():\n    return {"closure_boundary": ""}\n'
        )
    )
    assert len(образец) == 3, (
        f"помощник мест нашёл {len(образец)} из трёх: счёт мест снят, и исчезновение"
        " половины посылки прошло бы молча"
    )


def _образец_функции_123(код: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    """Синтетическая функция помощника: тело держателя меряется на дереве пробы, а не слоя."""
    первый = ast.parse(код).body[0]
    if not isinstance(первый, ast.FunctionDef | ast.AsyncFunctionDef):
        raise TypeError(f"проба обязана быть функцией верхнего уровня: {код!r}")
    return первый


def _обработчик_123(модуль: ast.Module, имя: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    """Функция слоя страниц, включая `async def`: обработчик закрытия — асинхронный.

    Прежний помощник `_page_function` (`ADR-116`) перебирает только `def` и на этом
    обработчике отказывает; находка названа: второй помощник заведён вместо правки чужого
    блока, потому что проверки `ADR-116`/`ADR-117` считают ровно обычные `def`.
    """
    for узел in модуль.body:
        if isinstance(узел, ast.FunctionDef | ast.AsyncFunctionDef) and узел.name == имя:
            return узел
    raise AssertionError(f"в слое страниц нет функции {имя!r}: {PAGE_LAYER_097}")


def _absent_catalog_guard_123(
    функция: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[str, ...]:
    """Отметки структурной посылки ряда `G1705`: где ветвь и что в ней."""
    ветви = [
        узел
        for узел in ast.walk(функция)
        if isinstance(узел, ast.If) and ast.unparse(узел.test) == ABSENT_CATALOG_TEST_123
    ]
    if len(ветви) != 1:
        return (f"ветвей_{len(ветви)}",)
    ветвь = ветви[0]
    возвраты = [знак for знак in ветвь.body if isinstance(знак, ast.Return)]
    if len(возвраты) != MIN_ABSENT_CATALOG_RETURNS_123:
        return ("ветвь_найдена", f"возвратов_{len(возвраты)}")
    вызовы = [
        узел
        for узел in ast.walk(функция)
        if isinstance(узел, ast.Call) and getattr(узел.func, "id", "") == ABSENT_CATALOG_CALL_123
    ]
    if not вызовы:
        return ("ветвь_найдена", "один_возврат", "носитель_не_зван")
    if min(узел.lineno for узел in вызовы) < возвраты[0].lineno:
        return ("ветвь_найдена", "один_возврат", "носитель_раньше_возврата")
    return ABSENT_CATALOG_VERDICTS_123


def test_ветвь_отсутствия_каталога_возвращает_отказ_до_носителя_123() -> None:
    """Ветвь «каталога прогонов нет» закрывает ряд `G1705` структурно, а не второй пробой.

    Точечный прогон этой подмены (`ADR-123` раздел 5, голова замера назана в оформлении)
    показал: снятое тело ветви `if catalog_dir is None:` не меняет ни статуса, ни отметки —
    отказывает сам носитель тем же словом `close_record_absent`, и вторая поведенческая
    проба на этот дефект **не** работает. Поэтому ряд держит посылку: ветвь обязана вернуть
    отказ до первого обращения к `record_path`. Снятие возврата или перенос ветви за вызов
    красит эту проверку, а не молчит; пограничная ветвь `except RunCatalogSetupError`
    остаётся запасной ровно потому, что первая ветвь стоит до носителя (ряд `P053`).
    """
    функция = _обработчик_123(_page_layer_tree(), ABSENT_CATALOG_FUNCTION_123)
    отметки = _absent_catalog_guard_123(функция)
    assert (
        отметки == ABSENT_CATALOG_VERDICTS_123
    ), f"посылка ряда `G1705` нарушена: {отметки}, а заперта как {ABSENT_CATALOG_VERDICTS_123}"
    образец = _absent_catalog_guard_123(
        _образец_функции_123(
            "def backtest_warning_close_page():\n"
            "    if catalog_dir is None:\n"
            "        return отказ\n"
            "    path = record_path(catalog_dir, run_uid)\n"
        )
    )
    assert образец == ABSENT_CATALOG_VERDICTS_123, (
        f"положительная синтетическая проба помощника дала {образец}: счётчик ветвей или"
        " порядок сравнения позиций сняты, и настоящая посылка перестала измеряться"
    )
    снятая = _absent_catalog_guard_123(
        _образец_функции_123(
            "def backtest_warning_close_page():\n"
            "    if catalog_dir is None:\n"
            "        pass\n"
            "    path = record_path(catalog_dir, run_uid)\n"
        )
    )
    assert (
        снятая != ABSENT_CATALOG_VERDICTS_123
    ), "помощник не заметил снятое тело ветви: держатель ряда пережил бы собственное снятие"
    перенесённая = _absent_catalog_guard_123(
        _образец_функции_123(
            "def backtest_warning_close_page():\n"
            "    path = record_path(catalog_dir, run_uid)\n"
            "    if catalog_dir is None:\n"
            "        return отказ\n"
        )
    )
    assert перенесённая == ("ветвь_найдена", "один_возврат", "носитель_раньше_возврата"), (
        f"перенос ветви за вызов носителя дал {перенесённая}: порядок сравнения позиций снят,"
        " и отказ начал бы зависеть от носителя молча"
    )


def test_границы_оформления_ADR_123_читаются_из_носителя() -> None:
    """Таблица границ `ADR-123` обязана называть те же числа, что держат проверки.

    Приём `ADR-094`/`ADR-118`: без машинной сверки чисел таблица границ — проза. Сбор
    расхождений идёт прежним помощником `_doc_floor_mismatches_118`, у которого есть своя
    проба (`ADR-117`, находка `P867`).
    """
    текст = ADR_123.read_text(encoding="utf-8")
    части = текст.split(ADR_123_FLOOR_SECTION)
    assert len(части) == 2, (
        f"раздел границ {ADR_123_FLOOR_SECTION!r} встречается в оформлении"
        f" {len(части) - 1} раз: строки таблицы читались бы из чужого раздела"
    )
    таблица = части[1].split("\n## ")[0]
    строки = re.findall(r"^\|\s*`([A-Z_0-9]+)`\s*\|\s*(\d+)\s*\|", таблица, re.MULTILINE)
    assert строки, f"в оформлении нет таблицы границ раздела {ADR_123_FLOOR_SECTION!r}"
    названо = {имя: int(число) for имя, число in строки}
    assert len(строки) == MIN_ADR_123_FLOOR_ROWS, (
        f"строк таблицы границ {len(строки)}, а граница {MIN_ADR_123_FLOOR_ROWS}: пол стоит"
        " ровно на замере, поэтому снятая, лишняя или пропущенная строка красит CI"
    )
    снято = sorted(set(FLOOR_FORMS_123) - set(названо))
    assert not снято, f"граница не названа в таблице оформления: {снято}"
    лишнее = sorted(set(названо) - set(FLOOR_FORMS_123))
    assert not лишнее, f"таблица называет границу вне закрытого перечня проверки: {лишнее}"
    разъезды = _doc_floor_mismatches_118(FLOOR_FORMS_123, globals(), названо)
    assert not разъезды, "число оформления разъехалось с числом носителя: " + "; ".join(разъезды)
    assert len(FLOOR_FORMS_123) == MIN_ADR_123_FLOOR_ROWS, (
        f"закрытый перечень таблицы {len(FLOOR_FORMS_123)}, а граница"
        f" {MIN_ADR_123_FLOOR_ROWS}: усохший перечень красен, а не мягче"
    )


def test_границы_ADR_123_перечислены_и_сверяются_равенством() -> None:
    """Границы этого среза перечислены закрытым реестром и сверяются равенством замера.

    Приём `ADR-112`/`ADR-118`: на равенство переводятся ровно те границы, где матрица
    подмен показала зелёное снятие держателя — здесь это обе снятые пробы (числа половин)
    и оба новых числа (`ADR-122` держался только суммой высказываний, а не каждой пробой).
    """
    дерево = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    assert len(EQUALITY_FLOORS_123) == MIN_EQUALITY_FLOORS_123, (
        f"в реестре равенственных границ {len(EQUALITY_FLOORS_123)} при замере"
        f" {MIN_EQUALITY_FLOORS_123}: пол стоит ровно на замере"
    )
    границы = _int_floors_117(дерево)
    вне = sorted(set(EQUALITY_FLOORS_123) - границы)
    assert not вне, f"реестр называет границу, которой нет среди целых констант гейта: {вне}"
    сравнены = _equality_compared_117(дерево)
    мягкие = sorted(set(EQUALITY_FLOORS_123) - сравнены)
    assert not мягкие, (
        "граница перестала сверяться равенством замера (сравнение снято или заменено на"
        f" «не меньше»): {мягкие}"
    )
