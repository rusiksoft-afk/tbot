"""Контракт индикаторного слоя: набор `TZ` §5.2, окна стратегии, закрытые свечи и границы
задачи `T-401` (`REQ-strategy-ta-01`, `AC-market-data-03`, `ADR-056`).

Поведение (числа) держат `tests/unit/test_indicators_reference_values.py` и
`tests/unit/property/test_indicator_invariants.py`. Здесь проверяется то, что разъезжается тихо:

* **набор индикаторов** — скобка `TZ` §5.2 («SMA, EMA, RSI (Уайлдер), MACD, ATR, Bollinger
  Bands») и реестр пакета совпадают в обе стороны: «добавить свой индикатор» и «забыть
  названный» красят CI одинаково;
* **параметры окон** — семь имён из `§5.2` привязаны к семействам в обе стороны, и ни одного
  окна, которого в ТЗ нет (например `sma_period`), пакет не изобретает;
* **адрес пакета** — `packages/indicators`, как названо в ТЗ, и второй копии тех же функций в
  репозитории нет;
* **`REQ-strategy-ta-01` исполняется кодом, а не строкой в докстринге**: отбор сравнивает
  `ts + interval` с `now_utc` и снимает `is_complete = false` (`AC-market-data-03`), а своего
  источника времени в слое нет;
* **чистота слоя**: импорт — только стандартная библиотека и сам пакет; `float` запрещён;
  деление и корень — только через общий `decimal.Context` с одним числом значащих разрядов;
  функций-мутаторов входа нет; ни метрологии, ни журнала, ни базы, ни сети;
* **сверка с серверным `GetTechAnalysis` не изображена сделанной**: в пакете нет ни этого
  имени, ни порога `1e-6`, ни файла «кросс-чека», а чекбокс `T-401` в `tasks/todo.md` не снят;
* **реестр имён интервалов (`§3.7`) в слое не дублируется** — длительность приходит параметром;
* `ADR-056` называет каждое прочтение этого среза (включая честную заметку про несуществующий
  внешний эталон `70.53`), файлы проверок `TZ` §13.1 на месте, подавлений в файлах среза ноль.
"""

from __future__ import annotations

import ast
import operator
import re
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import pytest

import packages.indicators as indicators
from packages.indicators import (
    FAMILY_IMPLEMENTATIONS,
    FAMILY_TZ_SPELLINGS,
    INDICATOR_FAMILIES,
    INDICATOR_FUNCTIONS,
    WINDOW_PARAMS,
    series,
)
from packages.indicators import __all__ as PACKAGE_ALL
from packages.indicators.series import Series
from tests.paths import ROOT

TZ_STRATEGIES: Final = ROOT / "docs" / "tz" / "05-strategies.md"
TZ_MARKET_DATA: Final = ROOT / "docs" / "tz" / "03-tinvest-api-contract.md"
ADR_056: Final = ROOT / "docs" / "adr" / "ADR-056-indicator-layer-and-closed-candle-rule.md"
TODO: Final = ROOT / "tasks" / "todo.md"

PACKAGE: Final = ROOT / "packages" / "indicators"
PACKAGE_NAME: Final = "packages.indicators"

#: Публичные функции трёх «математических» модулей пакета. Список закрыт: `stochastic`,
#: `cci` или `williams_r` в нём оказаться не могут — их `TZ` §5.2 не называет.
PUBLIC_MATH_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "sma",
        "ema",
        "macd",
        "bollinger_bands",
        "rsi",
        "rsi_value",
        "atr",
        "true_range",
    }
)

#: Что возвращает имя математики: выровненный ряд, именованный набор рядов или одно число.
#: Разделение держится контрактом: «три ряда» у `macd` и полос — не три независимых ряда.
SERIES_RESULTS: Final[tuple[str, ...]] = ("sma", "ema", "rsi", "atr")
GROUPED_RESULTS: Final[dict[str, str]] = {"macd": "Macd", "bollinger_bands": "Bands"}
SCALAR_RESULTS: Final[dict[str, str]] = {"rsi_value": "Decimal", "true_range": "Decimal"}

#: Файлы проверок этого среза: подавлений в них ноль, ряды свечей не дублируются.
SLICE_TEST_FILES: Final[tuple[Path, ...]] = (
    ROOT / "tests" / "unit" / "test_indicators_reference_values.py",
    ROOT / "tests" / "unit" / "test_indicators_closed_candles.py",
    ROOT / "tests" / "unit" / "property" / "test_indicator_invariants.py",
    ROOT / "tests" / "contract" / "test_indicators_contract.py",
)

#: Общий генератор эталонных рядов: один носитель чисел на три файла проверок.
ROWS_SUPPORT: Final = ROOT / "tests" / "unit" / "indicator_rows.py"

#: Разрешённые импорты пакета: стандартная библиотека и сам пакет. Расширение списка —
#: это новая зависимость или новая связка со слоем, и то и другое требует решения заказчика.
ALLOWED_IMPORT_ROOTS: Final[frozenset[str]] = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "decimal",
        "itertools",
        "types",
        "typing",
        PACKAGE_NAME,
    }
)

#: Что обязана называть проза `ADR-056`, чтобы прочтения этого среза не пришлось пересобирать
#: по коду: схема разогрева `EMA`, знаменатель дисперсии полос, конвенция `avgLoss = 0`,
#: политика точности, отказ от нормализации к шагу цены, незакрытая свеча, незакрытая половина
#: сверки и честный отказ от выдуманного внешнего эталона.
ADR_MARKS: Final[tuple[str, ...]] = (
    "T-401",
    "REQ-strategy-ta-01",
    "AC-market-data-03",
    "REQ-strategy-engine-03",
    "confirm_on_closed_candle",
    "Уайлдер",
    "ema_fast",
    "bb_dev",
    "atr_period",
    "1/period",
    "avgLoss",
    "ROUND_HALF_EVEN",
    "min_price_increment",
    "GetTechAnalysis",
    "1e-6",
    "70.53",
    "hypothesis",
    "tests/unit/property",
)

#: Имена индикаторных функций, у которых проверяется отсутствие значений по умолчанию.
INDICATOR_CALLABLES: Final[tuple[str, ...]] = (
    "sma",
    "ema",
    "macd",
    "rsi",
    "atr",
    "bollinger_bands",
)


#: Модульные константы пакета — закрытый реестр. Число, которого здесь нет, слоя не касается:
#: окно приходит из конфигурации стратегии (`REQ-strategy-engine-03`), а новое собственное число
#: обязано сначала появиться в `ADR-056` и только потом в коде.
PACKAGE_CONSTANTS: Final[frozenset[str]] = frozenset(
    {
        "__all__",
        "INDICATOR_FAMILIES",
        "FAMILY_TZ_SPELLINGS",
        "WINDOW_PARAMS",
        "FAMILY_IMPLEMENTATIONS",
        "INDICATOR_FUNCTIONS",
        "INDICATOR_PRECISION",
        "INDICATOR_ROUNDING",
        "CALC",
        "ZERO",
        "ONE",
        "HUNDRED",
        "RSI_MIN",
        "RSI_MAX",
    }
)


def module_constants(path: Path) -> list[str]:
    """Имена констант верхнего уровня модуля (аннотированные и обычные присваивания)."""
    tree = module(path)
    names: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names.extend(target.id for target in node.targets if isinstance(target, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.append(node.target.id)
    return names


def package_files() -> list[Path]:
    """Все исходники пакета (без служебных каталогов)."""
    return sorted(path for path in PACKAGE.rglob("*.py") if "__pycache__" not in path.parts)


def module(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def functions(named: frozenset[str]) -> list[tuple[Path, ast.FunctionDef]]:
    """Все определения функций с такими именами во всём пакете."""
    found: list[tuple[Path, ast.FunctionDef]] = []
    for path in package_files():
        for node in ast.walk(module(path)):
            if isinstance(node, ast.FunctionDef) and node.name in named:
                found.append((path, node))
    return found


def tz_text() -> str:
    return TZ_STRATEGIES.read_text(encoding="utf-8")


def tz_indicator_spelling() -> list[str]:
    """Скобка `§5.2`: «SMA, EMA, RSI (Уайлдер), MACD, ATR, Bollinger Bands» — по порядку ТЗ."""
    block = tz_text()
    start = block.index("Набор индикаторов")
    tail = block[start : block.index("опционально", start)]
    listed = tail[tail.index("рядах):") + len("рядах):") : tail.index(";")]
    return [item.strip() for item in listed.replace("\n", " ").split(",") if item.strip()]


def tz_window_params() -> list[str]:
    """Семь имён окон из `§5.2` в порядке ТЗ: `ema_fast`, `ema_slow`, `rsi_period`, `macd`,
    `bb_period`, `bb_dev`, `atr_period`.

    Имена читаются как backtick-блоки, а не нарезкой по запятой: нарезка тихо теряет первое
    имя (оно склеено со словом «окна индикаторов») и рвёт имя через перенос строки — ровно так
    первая версия этого чтения и споткнулась, показав шесть окон вместо семи.
    """
    block = tz_text()
    start = block.index("окна индикаторов")
    window = block[start : block.index(")", start)]
    return re.findall(r"`([a-z_]+)`", window)


def tz_interval_names() -> list[str]:
    """Имена интервалов свечей из `§3.7` — реестр принадлежит `market-data`, не этому пакету."""
    block = TZ_MARKET_DATA.read_text(encoding="utf-8")
    start = block.index("Интервалы свечей:")
    window = block[start : block.index("MONTH`", start) + len("MONTH`")]
    return [item.strip(" `,") for item in window.split(":", 1)[1].split(",") if item.strip(" `,")]


# --- набор и адреса (`TZ` §5.2) ---------------------------------------------------------


def test_адрес_пакета_назван_в_ТЗ_и_второй_копии_индикаторов_нет() -> None:
    """`TZ` §5.2 называет `packages/indicators`; вторая реализация тех же функций — красный.

    Вторая копия (в `packages/strategy_ta/` или в `apps/engine/`) означала бы два набора чисел
    на одном имени: бэктест и бой считали бы по-разному, а `REQ-arch-03` требует один код.
    """
    assert PACKAGE.is_dir(), f"пакет обязан лежать по адресу из ТЗ: {PACKAGE}"
    assert "packages/indicators" in tz_text(), "ТЗ больше не называет этот адрес — правка контракта"
    offenders: list[str] = []
    for path in [*ROOT.glob("packages/**/*.py"), *ROOT.glob("apps/**/*.py")]:
        if "__pycache__" in path.parts or PACKAGE in path.parents:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in INDICATOR_CALLABLES:
                offenders.append(f"{path.relative_to(ROOT)}: def {node.name}")
    assert not offenders, "вторая реализация индикаторов: " + "; ".join(offenders)


def test_набор_индикаторов_из_ТЗ_и_реестр_пакета_совпадают_в_обе_стороны() -> None:
    """Скобка `§5.2` читается из ТЗ: порядок, написание и состав обязаны совпасть с реестром."""
    spelling = tz_indicator_spelling()
    assert len(spelling) == 6, f"из ТЗ прочитано {len(spelling)} позиций: {spelling}"
    assert spelling == list(FAMILY_TZ_SPELLINGS.values()), (
        f"написание семейств разошлось с ТЗ: {spelling} ≠ " f"{list(FAMILY_TZ_SPELLINGS.values())}"
    )
    assert tuple(FAMILY_TZ_SPELLINGS) == INDICATOR_FAMILIES, "ключи и порядок реестра разошлись"
    assert set(FAMILY_IMPLEMENTATIONS) == set(INDICATOR_FAMILIES)
    assert set(FAMILY_TZ_SPELLINGS) == set(INDICATOR_FAMILIES)
    # Четыре позиции ТЗ написаны своими именами, а «Bollinger Bands» — не «BB».
    assert FAMILY_TZ_SPELLINGS["BB"] == "Bollinger Bands"
    assert FAMILY_TZ_SPELLINGS["RSI"] == "RSI (Уайлдер)", "написание ТЗ больше не дословное"


def test_параметры_окон_из_ТЗ_привязаны_к_семействам_в_обе_стороны() -> None:
    """Ни одного лишнего окна, ни одного незакрытого именем ТЗ семейства-потребителя."""
    params = tz_window_params()
    assert len(params) == 7, f"из ТЗ прочитано окон: {params}"
    assert set(params) == set(WINDOW_PARAMS), f"привязка окон разошлась с ТЗ: {params}"
    for family in WINDOW_PARAMS.values():
        assert family in INDICATOR_FAMILIES, f"привязка к неназванному семейству {family}"
    assert "ema_fast" in WINDOW_PARAMS, "быстрого окна MACD в привязке нет"
    assert WINDOW_PARAMS["ema_fast"] == "EMA"
    assert WINDOW_PARAMS["ema_slow"] == "EMA"
    assert WINDOW_PARAMS["bb_dev"] == "BB"
    assert WINDOW_PARAMS["bb_period"] == "BB"
    assert WINDOW_PARAMS["atr_period"] == "ATR"
    assert WINDOW_PARAMS["rsi_period"] == "RSI"
    assert WINDOW_PARAMS["macd"] == "MACD"


def test_окна_которых_в_ТЗ_нет_пакет_не_изобретает() -> None:
    """У `SMA` окна в перечне `§5.2` нет: `SMA` — средняя полос и разогрев `EMA`.

    Своя константа `sma_period` (или `DEFAULT_PERIOD = 14`) стала бы вторым носителем числа,
    независимым от `params` стратегии, а `REQ-strategy-engine-03` требует, чтобы параметр был
    назван конфигурацией, а не подставлен слоем.
    """
    assert "sma_period" not in WINDOW_PARAMS
    invented: list[str] = []
    for path in package_files():
        for node in ast.walk(module(path)):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and (
                        "DEFAULT" in target.id or target.id.endswith(("_PERIOD", "_WINDOW"))
                    ):
                        invented.append(f"{path.relative_to(ROOT)}: {target.id}")
    assert not invented, "в пакете появились константы окон: " + "; ".join(invented)


def test_у_каждого_названного_семейства_есть_реализация_из_пакета() -> None:
    """Каждое семейство ТЗ представлено функцией, а каждый инвентарь относится к семейству."""
    module_objects = {
        name: getattr(__import__(PACKAGE_NAME, fromlist=[name]), name)
        for name in INDICATOR_FUNCTIONS
    }
    for family, implementations in FAMILY_IMPLEMENTATIONS.items():
        assert implementations, f"у семейства {family} нет реализации"
        for name in implementations:
            assert callable(module_objects.get(name)), f"{name} не является функцией пакета"
    for name in INDICATOR_FUNCTIONS:
        families = [
            family
            for family, implementations in FAMILY_IMPLEMENTATIONS.items()
            if name in implementations
        ]
        assert families, f"функция {name} не относится ни к одному названному семейству"


def test_публичные_функции_математики_закрыты_и_не_разъезжаются() -> None:
    """Закрытый перечень публичных функций трёх модулей: седьмой индикатор красит CI."""
    defined: set[str] = set()
    for path in package_files():
        if path.name in {"__init__.py", "series.py"}:
            continue
        for node in module(path).body:
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
                defined.add(node.name)
    assert defined == set(
        PUBLIC_MATH_FUNCTIONS
    ), f"публичные функции математики разошлись: {sorted(defined)}"
    assert set(INDICATOR_FUNCTIONS) <= defined


# --- значения по умолчанию и форма результата -------------------------------------------


def test_у_индикаторов_нет_значений_по_умолчанию_ни_для_окон_ни_для_отклонения() -> None:
    """Числа окон и `bb_dev` приходят параметром: дефолт в слое — второй носитель числа."""
    for path, function in functions(frozenset(INDICATOR_CALLABLES)):
        arguments = function.args
        defaulted = [
            node.arg for node, default in zip(arguments.args, arguments.defaults, strict=False)
        ] + [
            node.arg
            for node, default in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=False)
            if default is not None
        ]
        assert (
            not defaulted
        ), f"{path.relative_to(ROOT)}: у {function.name} значения по умолчанию: {defaulted}"


def test_тип_результата_это_выровненный_ряд_с_None_вместо_разогрева() -> None:
    """`Series` — `tuple[Decimal | None, ...]`: «значения нет» отличается от «значение ноль».

    У `macd` и у полос результата по три ряда, поэтому они возвращают именованные наборы
    полей; каждое поле обязано быть `Series`, иначе «три ряда» превращаются в три независимых
    смещения, а вызывающий слой начнёт их склеивать сам.
    """
    assert Series.__value__ == tuple[Decimal | None, ...]
    for func_name, function in functions(frozenset(SERIES_RESULTS)):
        returns = function.returns
        assert isinstance(returns, ast.Name)
        assert returns.id == "Series", f"{func_name} обязан возвращать `Series`"
    for name, group in GROUPED_RESULTS.items():
        ((_, function),) = functions(frozenset({name}))
        returns = function.returns
        assert isinstance(returns, ast.Name)
        assert returns.id == group, f"{name} обязан возвращать `{group}`"
    groups = {
        node.name: [item for item in node.body if isinstance(item, ast.AnnAssign)]
        for path in package_files()
        for node in module(path).body
        if isinstance(node, ast.ClassDef) and node.name in set(GROUPED_RESULTS.values())
    }
    assert set(groups) == set(GROUPED_RESULTS.values()), f"наборов рядов нет: {sorted(groups)}"
    for name, fields in groups.items():
        assert fields, f"{name} без полей"
        for field in fields:
            assert isinstance(field.annotation, ast.Name)
            assert field.annotation.id == "Series", f"{name}: поле не выровненный ряд"
    for name, scalar in SCALAR_RESULTS.items():
        ((_, function),) = functions(frozenset({name}))
        returns = function.returns
        assert isinstance(returns, ast.Name)
        assert returns.id == scalar, f"{name} обязан возвращать `{scalar}`"


def test_функции_не_мутируют_вход_и_не_тратят_его_как_итератор() -> None:
    """`TZ` §5.2: «чистые функции». Входной список обязан остаться прежним после расчёта."""
    from packages.indicators import atr, bollinger_bands, ema, macd, rsi, sma
    from tests.unit.indicator_rows import reference_candles

    closes = [Decimal(str(value)) for value in range(1, 31)]
    candles = reference_candles(20)
    closes_copy = list(closes)
    candles_copy = list(candles)
    sma(closes, 5)
    ema(closes, 5)
    rsi(closes, 5)
    bollinger_bands(closes, 5, Decimal("2"))
    macd(closes, fast=5, slow=10, signal_period=4)
    atr(candles, 5)
    assert closes == closes_copy, "функция изменила входной ряд"
    assert candles == candles_copy, "функция изменила входной свечной ряд"
    # Повторный вызов на тех же аргументах обязан дать идентичный результат.
    assert sma(closes, 5) == sma(closes, 5)
    assert atr(candles, 5) == atr(candles, 5)


# --- закрытая свеча: `REQ-strategy-ta-01` и `AC-market-data-03` -------------------------


def test_ТЗ_держит_правило_закрытой_свечи_и_оба_основания_названы_в_слое() -> None:
    """Правило и два основания читаются из ТЗ; слой обязан ссылаться на оба."""
    assert "ts + interval ≤ now_utc" in tz_text(), "правило `REQ-strategy-ta-01` исчезло из ТЗ"
    assert "confirm_on_closed_candle" in tz_text(), "параметра закрытой свечи больше нет в ТЗ"
    source = (PACKAGE / "series.py").read_text(encoding="utf-8")
    assert "REQ-strategy-ta-01" in source, "слой больше не называет основание отбора"
    assert "AC-market-data-03" in source, "слой больше не называет проверку незакрытой свечи"
    forms = ("ts + interval_length > now_utc", "add_moments(candle.ts, interval_length)")
    assert any(form in source for form in forms), "правило отбора не записано сравнением времени"


def test_отбор_реализован_сравнением_времени_а_не_строкой_в_докстринге() -> None:
    """`is_closed` обязана сравнивать `ts + interval_length` с `now_utc` и снимать `is_complete`."""
    _, is_closed = next(item for item in functions(frozenset({"is_closed"})))
    comparisons = [node for node in ast.walk(is_closed) if isinstance(node, ast.Compare)]
    shapes = [
        (
            isinstance(node.left, ast.Call)
            and isinstance(node.left.func, ast.Name)
            and node.left.func.id == "add_moments"
            and any(
                isinstance(right, ast.Name) and right.id == "now_utc" for right in node.comparators
            )
        )
        for node in comparisons
    ]
    assert any(shapes), "нет сравнения `ts + interval_length` с `now_utc`"
    attributes = [node.attr for node in ast.walk(is_closed) if isinstance(node, ast.Attribute)]
    assert "is_complete" in attributes, "признак незакрытой свечи не участвует в отборе"
    _, closed_prefix = next(item for item in functions(frozenset({"closed_prefix"})))
    calls = [
        node.func.id
        for node in ast.walk(closed_prefix)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    ]
    assert "is_closed" in calls, "`closed_prefix` не проходит через единственную точку отбора"


def test_у_слоя_нет_источника_времени_кроме_параметра() -> None:
    """Стенных часов в слое быть не может: `now_utc` приходит параметром (`TZ` §5)."""
    offenders: list[str] = []
    for path in package_files():
        tree = module(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(
                alias.name in {"time", "calendar", "zoneinfo"}
                or (alias.name.startswith("packages.") and PACKAGE_NAME not in alias.name)
                for alias in node.names
            ):
                offenders.append(f"{path.relative_to(ROOT)}: import времени/чужого пакета")
            if isinstance(node, ast.Attribute) and node.attr in {"now", "today", "utcnow"}:
                offenders.append(f"{path.relative_to(ROOT)}: {node.attr}()")
    assert not offenders, "в слое появился источник времени: " + "; ".join(offenders)
    assert not hasattr(series, "utc_now"), "слой не обязан знать про «сейчас»"


# --- арифметика, чистость и границы -----------------------------------------------------


def test_в_слое_нет_float_ни_литералом_ни_вызовом() -> None:
    """`TZ` §15: `float` для цен запрещён; тип входа отклонений проверяется явно."""
    offenders: list[str] = []
    for path in package_files():
        for node in ast.walk(module(path)):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: литерал float")
            if isinstance(node, ast.Name) and node.id == "float" and isinstance(node.ctx, ast.Load):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: имя float")
    assert not offenders, "float в слое: " + "; ".join(offenders)


def test_деления_и_корня_мимо_общего_контекста_в_слое_нет() -> None:
    """Операторы `/`, `//`, `%` и `**` в пакете запрещены: деление — только `series.divide`."""
    offenders: list[str] = []
    for path in package_files():
        for node in ast.walk(module(path)):
            if isinstance(node, ast.BinOp) and isinstance(
                node.op, ast.Div | ast.FloorDiv | ast.Mod | ast.Pow
            ):
                offenders.append(
                    f"{path.relative_to(ROOT)}:{node.lineno}: {type(node.op).__name__}"
                )
            if (
                isinstance(node, ast.Attribute)
                and node.attr in {"sqrt", "quantize"}
                and isinstance(node.ctx, ast.Load)
                and path.name != "series.py"
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: {node.attr}")
    assert not offenders, "арифметика мимо общего контекста: " + "; ".join(offenders)
    source = (PACKAGE / "series.py").read_text(encoding="utf-8")
    assert "CALC.divide" in source, "деление мимо общего контекста"
    assert "CALC.sqrt" in source, "корень мимо общего контекста"


def test_число_значащих_разрядов_и_режим_округления_объявлены_один_раз() -> None:
    """Один `Context` на весь слой: иначе одно значение зависело бы от порядка операций."""
    declared: list[tuple[Path, ast.expr | None]] = []
    rounding: list[tuple[Path, ast.expr | None]] = []
    contexts: list[ast.Call] = []
    for path in package_files():
        for node in ast.walk(module(path)):
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign):
                targets, value = [node.target], node.value
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "Context"
            ):
                contexts.append(node)
                continue
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                if target.id == "INDICATOR_PRECISION":
                    declared.append((path, value))
                elif target.id == "INDICATOR_ROUNDING":
                    rounding.append((path, value))
    assert len(declared) == 1, f"число разрядов объявлено {len(declared)} раз(а)"
    assert {path for path, _ in declared} == {
        PACKAGE / "series.py"
    }, "число разрядов объявлено не в общем модуле"
    number = declared[0][1]
    assert isinstance(number, ast.Constant)
    assert number.value == 28, f"норма точности слоя — 28 знаков, объявлено {number.value!r}"
    assert len(rounding) == 1, f"режим округления объявлен {len(rounding)} раз(а)"
    mode = rounding[0][1]
    assert isinstance(mode, ast.Name)
    assert mode.id == "ROUND_HALF_EVEN", f"режим округления не общий: {ast.unparse(mode)}"
    assert len(contexts) == 1, "в пакете второй контекст точности"
    keywords = {keyword.arg for keyword in contexts[0].keywords}
    assert {"prec", "rounding"} <= keywords, "контекст собран не из общих констант"


def test_иерархия_отказов_закрыта_и_отличает_данные_от_параметра() -> None:
    """`IndicatorInputError` и `IndicatorParameterError` — роднёй общему предку, и только."""
    tree = module(PACKAGE / "series.py")
    bases: dict[str, list[str]] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            bases[node.name] = [base.id for base in node.bases if isinstance(base, ast.Name)]
    assert bases["IndicatorError"] == ["ValueError"]
    assert bases["IndicatorInputError"] == ["IndicatorError"]
    assert bases["IndicatorParameterError"] == ["IndicatorError"]


def test_импорты_пакета_замкнуты_стандартной_библиотекой_и_им_же() -> None:
    """Ни базы, ни метрологии, ни журнала, ни библиотеки брокера в этом слое появиться не может."""
    offenders: list[str] = []
    for path in package_files():
        for node in ast.walk(module(path)):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                root = name if name in ALLOWED_IMPORT_ROOTS else name.split(".")[0]
                if root not in ALLOWED_IMPORT_ROOTS and not name.startswith(PACKAGE_NAME):
                    offenders.append(f"{path.relative_to(ROOT)}: {name}")
    assert not offenders, "импорт вне замкнутого списка: " + "; ".join(offenders)


def test_метрик_журнала_и_обращений_к_базе_в_слое_нет() -> None:
    """Ни одного имени `§8.7` и ни одного ряда `§12.2`: у `T-401` рядов реестра нет."""
    offenders: list[str] = []
    needles = ("tbot_", "audit_log", "web_audit_outbox", "metric_catalog", "metrics")
    for path in package_files():
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle == "metrics" and "метрик" in text:
                continue
            if needle in text.replace("метрик", "").replace("метрологии", ""):
                offenders.append(f"{path.relative_to(ROOT)}: {needle}")
    assert not offenders, "в слое появились метрики или журнал: " + "; ".join(offenders)
    catalog = (ROOT / "packages" / "common" / "metric_catalog.py").read_text(encoding="utf-8")
    assert "indicator" not in catalog.lower(), "ряд индикаторов заведён в реестр без основания"


def test_реестр_имён_интервалов_в_пакете_не_дублируется() -> None:
    """`§3.7` (`5SEC … MONTH`) принадлежит `market-data`; здесь длительность приходит параметром."""
    names = tz_interval_names()
    assert {"5MIN", "DAY", "MONTH"} <= set(names), "не удалось прочитать перечень `§3.7`"
    offenders: list[str] = []
    for path in package_files():
        tree = module(path)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value in names
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: {node.value}")
    assert not offenders, "имена интервалов продублированы в слое: " + "; ".join(offenders)
    _, closed_prefix = next(item for item in functions(frozenset({"closed_prefix"})))
    annotations = [
        argument.annotation
        for argument in [*closed_prefix.args.args, *closed_prefix.args.kwonlyargs]
        if isinstance(argument.annotation, ast.Name)
    ]
    assert any(
        node.id == "timedelta" for node in annotations
    ), "`closed_prefix` обязан принимать длительность интервала"


def test_сверка_с_GetTechAnalysis_не_изображена_сделанной() -> None:
    """Вторая половина `T-401` не подменена заглушкой: ни имени, ни порога, ни файла."""
    offenders: list[str] = []
    for path in package_files():
        text = path.read_text(encoding="utf-8")
        for needle in ("GetTechAnalysis", "TechAnalysis", "1e-6", "0.000001"):
            if needle in text:
                offenders.append(f"{path.relative_to(ROOT)}: {needle}")
    assert not offenders, "половина без клиента изображена сделанной: " + "; ".join(offenders)
    assert not list(PACKAGE.glob("*crosscheck*")), "файл сверки с сервером заведён без источника"
    todo = TODO.read_text(encoding="utf-8")
    assert "- [ ] **T-401**" in todo, "чекбокс `T-401` снят при незакрытой половине задачи"
    assert "test_indicator_vs_server_api" in todo, "проверка второй половины пропала из задачи"
    adr = ADR_056.read_text(encoding="utf-8")
    assert "GetTechAnalysis" in adr, "ADR не называет незакрытую половину"
    assert "1e-6" in adr, "ADR не называет порога сверки"


# --- документ и файлы проверок ---------------------------------------------------------


def test_ADR_называет_каждое_прочтение_этого_среЗА() -> None:
    """Прочтения, выбранные срезом, обязаны быть в документе, а не только в коде."""
    adr = ADR_056.read_text(encoding="utf-8")
    missing = [mark for mark in ADR_MARKS if mark not in adr]
    assert not missing, f"`ADR-056` не называет: {missing}"
    assert "packages/indicators" in adr


def test_файлы_проверок_из_ТЗ_и_ADR_на_месте() -> None:
    """`TZ` §13.1: unit — `tests/unit`, property-based — `tests/unit/property`."""
    assert (ROOT / "tests" / "unit" / "test_indicators_reference_values.py").is_file()
    assert (ROOT / "tests" / "unit" / "test_indicators_closed_candles.py").is_file()
    property_dir = ROOT / "tests" / "unit" / "property"
    assert property_dir.is_dir(), "каталога `tests/unit/property` из `§13.1` нет"
    assert (property_dir / "test_indicator_invariants.py").is_file()
    assert (property_dir / "__init__.py").is_file()
    assert (ROOT / "tests" / "contract" / "test_indicators_contract.py").is_file()
    assert ROWS_SUPPORT.is_file(), "общего генератора эталонных рядов нет"
    todo = TODO.read_text(encoding="utf-8")
    assert "test_indicators_reference_values" in todo


def test_ряд_свечей_имеет_одного_носителя_а_файлы_проверок_не_ссылаются_друг_на_друга() -> None:
    """Один генератор рядов и запрет импортов между файлами проверок.

    Если `reference_candles` опишут в двух файлах по-своему, расхождение числа и эталона
    объяснят генератором, а не слоем — и отказ станет нечитаемым. Импорт из конкретного файла
    проверок связывает файлы: правка одного красит другой без причины.
    """
    builders = {
        "reference_candles",
        "rising_candles",
        "falling_candles",
        "sawtooth_candles",
        "candle",
        "stamp",
    }
    offenders: list[str] = []
    for path in SLICE_TEST_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in builders:
                offenders.append(f"{path.relative_to(ROOT)}: def {node.name}")
            if (
                isinstance(node, ast.ImportFrom)
                and node.module is not None
                and node.module.startswith("tests.unit.test_")
            ):
                offenders.append(f"{path.relative_to(ROOT)}: импорт {node.module}")
    assert not offenders, "генераторы рядов разъехались: " + "; ".join(offenders)
    support_tree = ast.parse(ROWS_SUPPORT.read_text(encoding="utf-8"), filename=str(ROWS_SUPPORT))
    defined = {
        node.name
        for node in support_tree.body
        if isinstance(node, ast.FunctionDef) and node.name in builders
    }
    assert defined == builders, f"общий модуль обязан задавать все ряды: {sorted(defined)}"
    for path in SLICE_TEST_FILES:
        text = path.read_text(encoding="utf-8")
        assert (
            "tests.unit.indicator_rows" in text
        ), f"{path.relative_to(ROOT)}: не импортирует общий генератор рядов"


def test_в_файлах_среЗА_нет_подавлений_проверок() -> None:
    """Базовый уровень подавлений — 14 (`AGENTS.md`); файлы этого среза обязаны дать ноль."""
    # Иглы собраны из частей: иначе этот файл ловил бы собственные строки-образцы.
    needles = ("no" + "qa", "nose" + "c", "type:" + " ignore", "pragma: no" + " cover")
    paths = [*package_files(), ROWS_SUPPORT, *SLICE_TEST_FILES]
    offenders: list[str] = []
    for path in paths:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if any(needle in line for needle in needles):
                offenders.append(f"{path.relative_to(ROOT)}:{line_no}")
    assert not offenders, "подавления в файлах среза: " + "; ".join(offenders)


def test_реестры_пакета_неизменяемы_и_полны() -> None:
    """`MappingProxyType`: реестр нельзя дополнить на лету; `__all__` обязано резолвиться."""
    for registry in (FAMILY_TZ_SPELLINGS, WINDOW_PARAMS, FAMILY_IMPLEMENTATIONS):
        assert isinstance(registry, MappingProxyType), "реестр больше не `MappingProxyType`"
        # Запись идёт через `Any`: статический тип реестра дополнения не разрешает вовсе, а
        # проверка обязана доказать, что дополнения нет и в рантайме.
        dynamic: Any = registry
        with pytest.raises(TypeError):
            operator.setitem(dynamic, "новые_значения", "X")
    for name in PACKAGE_ALL:
        assert hasattr(indicators, name), f"в `__all__` нет {name}"


def test_константы_пакета_замкнуты_и_окон_среди_них_нет() -> None:
    """У слоя не появляется собственных чисел: имена констант верхнего уровня закрыты.

    Константа вида `DEFAULT_PERIOD = 14` — это второе число, независимое от `params`
    стратегии; сигнатурной пробой её не взять (у функций значений по умолчанию нет), поэтому
    закрыт и список имён. Отдельно запрещена сама форма имени: константа, названная как окно
    из `§5.2`, означает, что слой присвоил себе параметр конфигурации
    (`REQ-strategy-engine-03`).
    """
    offenders: list[str] = []
    for path in package_files():
        for name in module_constants(path):
            if name not in PACKAGE_CONSTANTS:
                offenders.append(f"{path.relative_to(ROOT)}: новая константа {name}")
            if "PERIOD" in name.upper() or name in WINDOW_PARAMS:
                offenders.append(
                    f"{path.relative_to(ROOT)}: {name} — окно из конфигурации стратегии"
                )
    assert not offenders, "у пакета появились собственные числа: " + "; ".join(offenders)


def test_тип_входа_свечи_проверяется_до_вычислений() -> None:
    """Отказ обязан называть параметр: по нему страница создания стратегии отвечает человеку."""
    from packages.indicators import IndicatorParameterError, sma

    with pytest.raises(IndicatorParameterError) as refusal:
        sma([Decimal(1), Decimal(2)], 0)
    text = str(refusal.value)
    assert "≥ 1" in text, f"отказ не называет условие: {text}"
    assert "period" in text, f"отказ не называет параметр: {text}"
