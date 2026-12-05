"""Контракт модели исполнения бэктеста: таблица `TZ` §11.2, пессимистичные правила `§7.8`,
задача `T-503`, оформление — `ADR-059` (срез `R1`).

Поведение держат `tests/unit/test_backtest_fill_rules.py` и
`tests/unit/test_backtest_forced_exit.py`. Здесь проверяется то, что разъезжается тихо:

* **разделение движка и модели**: `engine.py` и `phases.py` не импортируют `fill_model.py` и не
  объявляют правил (ни функции, ни класса, ни константы с именем правила); `fill_model.py`
  импортирует порт и ошибки — направление зависимости одно (`ADR-057` п. 7, `ADR-059` п. 1);
* **строки таблицы `§11.2` сверяются в обе стороны**: именованные перечни и значения модели обязаны
  совпасть с колонкой Default ячейка за ячейкой, а новая строка в таблице ТЗ красит CI, потому что
  закрытый перечень имён читается из текста;
* **`§7.8` и `§11.2` описывают одно правило, а не два**: написания касания (`low ≤ price` /
  `high ≥ price`), доля участия (`volume × participation_cap`, «по умолчанию 5 %»), запрет
  «больше доступного по объёму свечи» и запрет «исполнения по лучшей цене» читаются из обоих
  разделов и ведут в один код; **второй копии числа `0.05` в исполняемых исходниках нет**;
* **значения, которые ТЗ отдаёт оператору, не имеют значений по умолчанию** (`commission_flat_bps`,
  `commission_min_fee`, `spread_source`, `spread_constant_bps`) и закрытым перечнем полей с
  основанием на каждое; значения по умолчанию у остальных полей равны колонке Default;
* **носителей, которых в репозитории ещё нет, модель не подменяет**: `orderbook`, `raw_prices`,
  `dividends_reinvest = true` и любой `tax`, кроме `off`, обязаны давать отказ, а каждая причина
  отказа называет задачу-носителя (`T-…`) — иначе отказ читается как «просто не делаем»;
* **типы заявок закрыты в обе стороны**: `ORDER_TYPE_PRICE_RULES` + `UNSUPPORTED_ORDER_TYPES`
  равны `packages.strategy_engine.ORDER_TYPES`;
* **`close` модель читает ровно один раз** и только в точке «последняя доступная цена»: условий
  касания и цен обычных исполнений по закрытию модель не строит (`§11.2`, `ADR-057` п. 2);
* **имена проверок, названные ТЗ, существуют** (`test_limit_fill_pessimistic`,
  `test_gap_worse_price`, `test_forced_exit`), файл задачи — `packages/backtest/fill_model.py`;
* **чекбокс `T-503` снят вместе со строкой о непринятых опциях**, `ADR-059` называет прочтения и
  границы, подавлений в файлах среза ноль (база 14).
"""

from __future__ import annotations

import ast
import inspect
import re
from dataclasses import MISSING, fields, is_dataclass
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import pytest

import packages.backtest as backtest
from packages.backtest import (
    BASIS_POINTS,
    COMMISSION_MODEL_COMPONENTS,
    COMMISSION_PER_LOT_FEE,
    CORPORATE_ACTIONS_ADJUSTED_PRICES,
    CORPORATE_ACTIONS_MODES,
    CORPORATE_ACTIONS_RAW_PRICES,
    DEFERRED_CARRIERS,
    DIVIDENDS_REINVEST_DEFAULT,
    FORCED_EXIT_MARKER,
    GAP_RULE_WORSE_PRICE,
    GAP_RULES,
    LIMIT_TOUCH_CONDITIONS,
    MARKET_SLIPPAGE_BPS,
    OPERATOR_ONLY_FIELDS,
    ORDER_TYPE_PRICE_RULES,
    PARTICIPATION_CAP,
    QUEUE_POSITION_PESSIMISTIC,
    QUEUE_POSITIONS,
    SPREAD_SOURCE_CONSTANT_BPS,
    SPREAD_SOURCE_ORDERBOOK,
    SPREAD_SOURCES,
    TAX_AGENT_NOTE,
    TAX_MODES,
    TAX_OFF,
    UNSUPPORTED_ORDER_TYPES,
    FillModel,
    FillModelConfig,
)
from packages.strategy_engine import ORDER_TYPES
from tests.paths import ROOT

TZ_BACKTEST: Final = ROOT / "docs" / "tz" / "11-backtest.md"
TZ_PAPER: Final = ROOT / "docs" / "tz" / "07-order-execution.md"
ADR_059: Final = ROOT / "docs" / "adr" / "ADR-059-backtest-fill-model-pessimistic-rules.md"
ADR_057: Final = (
    ROOT / "docs" / "adr" / "ADR-057-backtest-event-order-and-single-strategy-contract.md"
)
TODO: Final = ROOT / "tasks" / "todo.md"

BACKTEST_PACKAGE: Final = ROOT / "packages" / "backtest"
MODEL_FILE: Final = BACKTEST_PACKAGE / "fill_model.py"
RULE_FREE: Final[tuple[Path, ...]] = (
    BACKTEST_PACKAGE / "engine.py",
    BACKTEST_PACKAGE / "phases.py",
)

FILL_TESTS: Final[tuple[Path, ...]] = (
    ROOT / "tests" / "unit" / "test_backtest_fill_rules.py",
    ROOT / "tests" / "unit" / "test_backtest_forced_exit.py",
)

#: Строки таблицы «Модель исполнения» `§11.2` — закрытый перечень, читаемый из текста ТЗ. Новая
#: строка или снятая строка обязана покрасить CI: модель не вправе молча исполнить или забыть
#: правило, которое появилось (или исчезло) в контракте с заказчиком.
TZ_TABLE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "commission.model",
        "commission.per_lot_fee",
        "corporate_actions",
        "dividends_reinvest",
        "fill_model.gap_rule",
        "fill_model.limit_touch",
        "fill_model.market_slippage_bps",
        "fill_model.participation_cap",
        "fill_model.queue_position",
        "spread.from",
        "tax",
    }
)


# --- разбор текста ТЗ ---------------------------------------------------------------------


def backtest_tz() -> str:
    return TZ_BACKTEST.read_text(encoding="utf-8")


def paper_tz() -> str:
    return TZ_PAPER.read_text(encoding="utf-8")


def tz_fill_model_block() -> str:
    text = backtest_tz()
    start = text.index("### Модель исполнения")
    return text[start : text.index("### Метрики", start)]


def tz_fill_model_rows() -> dict[str, tuple[str, str]]:
    """Строки таблицы `§11.2`: имя параметра → (колонка Default, колонка «Смысл»)."""
    rows: dict[str, tuple[str, str]] = {}
    for line in tz_fill_model_block().splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 3 or not cells[0].startswith("`"):
            continue
        name = cells[0].strip("`")
        rows[name] = (cells[1], cells[2])
    assert rows, "таблица модели исполнения `§11.2` не прочитана"
    return rows


def tz_backticked(cell: str) -> list[str]:
    return re.findall(r"`([^`]+)`", cell)


def tz_paper_rules_block() -> str:
    """Абзац `§7.8` про бумажного исполнителя: он обязан ссылаться на те же правила."""
    text = paper_tz()
    start = text.index("low ≤ price")
    return text[max(0, start - 600) : text.index("REQ-order-executor-", start)]


# --- исходники ---------------------------------------------------------------------------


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


def definitions(path: Path) -> list[str]:
    """Имена функций, классов и констант верхнего уровня исходника."""
    names: list[str] = []
    for node in tree(path).body:
        if isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            names.append(node.name)
        elif isinstance(node, ast.Assign):
            names.extend(target.id for target in node.targets if isinstance(target, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.append(node.target.id)
    return names


# --- разделение движка и модели ----------------------------------------------------------


def test_движок_и_слой_фаз_не_импортируют_модель_исполнения() -> None:
    """Направление зависимости одно: модель знает порт и ошибки движка, движок модель — нет.

    Иначе «правила в движке» можно было бы занести законным импортом: `engine.py` мог бы вызвать
    `fill_model`, и разделение превратилось бы в перестановку файлов.
    """
    for path in RULE_FREE:
        offenders = [name for name in imported_names(path) if "fill_model" in name]
        assert not offenders, f"{path.relative_to(ROOT)} импортирует модель: {offenders}"
    model_imports = imported_names(MODEL_FILE)
    assert any(
        name.endswith("engine") for name in model_imports
    ), "`fill_model.py` не импортирует порт и вердикты движка — значит, он объявляет свои"
    assert any(
        name.endswith("phases") for name in model_imports
    ), "`fill_model.py` не берёт ошибки движка: у него появился бы свой класс отказа"


def test_определений_правил_модели_в_движке_и_слое_фаз_нет() -> None:
    """Ни функции, ни класса, ни константы с именем правила модели в движке быть не может.

    Текстовый запрет имён (`tests/contract/test_backtest_engine_contract.py`) ловит подстроку в
    прозе; эта проба ловит **определение**: `def gap_rule(...)`, `class ParticipationCap`,
    `MARKET_SLIPPAGE = 10` — ровно те формы, в которых правило переезжает в движок.
    """
    forbidden = {
        "FillModel",
        "FillModelConfig",
        "limit_touch",
        "queue_position",
        "participation_cap",
        "market_slippage_bps",
        "gap_rule",
        "commission_model",
        "per_lot_fee",
        "spread_source",
        "corporate_actions",
        "dividends_reinvest",
        "PARTICIPATION_CAP",
        "MARKET_SLIPPAGE_BPS",
        "GAP_RULE",
        "COMMISSION_MODEL",
        "SPREAD_SOURCE",
        "LIMIT_TOUCH",
    }
    offenders: list[str] = []
    for path in RULE_FREE:
        offenders.extend(
            f"{path.relative_to(ROOT)}: {name}" for name in definitions(path) if name in forbidden
        )
    assert not offenders, "определение правила модели в слое без правил: " + ", ".join(offenders)


def test_модель_исполняет_порт_движка_и_не_расширяет_его() -> None:
    """`FillModel` — реализация `ExecutionPort`, а не порт с дополнительными правами.

    Метод порта один (`execute`); публичных методов модели больше, чем требует порт, быть не может:
    очередь заявок, книга позиции и снятие намерений остаются у движка (`ADR-057` п. 8, `ADR-059`
    п. 2).
    """
    protocol = next(
        node
        for node in tree(BACKTEST_PACKAGE / "engine.py").body
        if isinstance(node, ast.ClassDef) and node.name == "ExecutionPort"
    )
    declared = {
        item.name
        for item in protocol.body
        if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    assert declared == {"execute"}, f"порт `ExecutionPort` разросся: {sorted(declared)}"
    model_class = next(
        node
        for node in tree(MODEL_FILE).body
        if isinstance(node, ast.ClassDef) and node.name == "FillModel"
    )
    methods = {node.name for node in model_class.body if isinstance(node, ast.FunctionDef)}
    public = {name for name in methods if not name.startswith("_")}
    assert public == {"execute"}, f"у модели появились публичные методы вне порта: {sorted(public)}"
    closed = {
        "execute",
        "_fill_for",
        "_limit_fill_price",
        "_market_fill_price",
        "_commission",
        "_forced_exit_for",
        "_last_available_price",
        "_require_bar_order",
    }
    assert methods == closed, f"методов модели стало больше или меньше: {methods ^ closed}"
    signature = inspect.signature(FillModel.execute)
    assert list(signature.parameters) == ["self", "request"]
    annotation = signature.parameters["request"].annotation
    assert (
        annotation == "ExecutionRequest"
        or getattr(annotation, "__name__", "") == "ExecutionRequest"
    )


def test_чтение_close_в_модели_ровно_одно_и_только_для_последней_цены() -> None:
    """`close` модель читает один раз — в точке «последняя доступная цена» (`ADR-059` п. 6).

    Условие касания и цены обычных исполнений по закрытию строиться не должны: `§11.2` делает
    `close` текущего бара недоступным для решения, и единственное законное чтение — закрытие
    последней свечи ряда при делистинге. Проба читает дерево разбора, а не текст: ссылка на `close`
    в docstring не красит проверку, а `bar.close` в `_limit_fill_price` — красит.
    """
    module = tree(MODEL_FILE)
    lines = [
        node.lineno
        for node in ast.walk(module)
        if isinstance(node, ast.Attribute) and node.attr == "close"
    ]
    assert len(lines) == 1, f"чтений `close` в модели больше одного: {lines}"
    owners = [
        node.name
        for node in ast.walk(module)
        if isinstance(node, ast.FunctionDef)
        and any(
            isinstance(item, ast.Attribute) and item.attr == "close" and item.lineno == lines[0]
            for item in ast.walk(node)
        )
    ]
    assert owners == [
        "_last_available_price"
    ], f"последняя доступная цена читается не в своей точке: {owners}"


# --- таблица `§11.2` в обе стороны -------------------------------------------------------


def test_строк_таблицы_в_ТЗ_и_имён_модели_поровну() -> None:
    """Закрытый перечень строк таблицы читается из ТЗ: новая строка обязана покрасить CI."""
    rows = tz_fill_model_rows()
    assert set(rows) == set(
        TZ_TABLE_NAMES
    ), f"таблица `§11.2` разошлась с перечнем контракта: {set(rows) ^ set(TZ_TABLE_NAMES)}"
    assert (
        FORCED_EXIT_MARKER in tz_fill_model_block()
    ), "`§11.2` больше не требует пометку `forced_exit`"


def test_значения_колонок_default_совпадают_с_кодом_ячейка_за_ячейкой() -> None:
    """Каждое написание и число из колонки Default живёт в модели, и наоборот.

    Сверка двусторонняя: `SPREAD_SOURCES` обязан равняться перечню из ячейки, а ячейка — перечню.
    Иначе «закрытый перечень» оказывается списком, который кто-то сузил или расширил молча.
    """
    rows = tz_fill_model_rows()

    touch = rows["fill_model.limit_touch"][0]
    assert list(LIMIT_TOUCH_CONDITIONS.values()) == tz_backticked(touch)
    assert list(LIMIT_TOUCH_CONDITIONS) == ["buy", "sell"]
    assert "(buy)" in touch, "сторона покупки в ячейке условия касания не названа"
    assert "(sell)" in touch, "сторона продажи в ячейке условия касания не названа"

    assert (
        [QUEUE_POSITION_PESSIMISTIC]
        == list(QUEUE_POSITIONS)
        == tz_backticked(rows["fill_model.queue_position"][0])
    )

    cap_cell = rows["fill_model.participation_cap"][0]
    assert Decimal(cap_cell.strip()) == PARTICIPATION_CAP
    assert "5%" in rows["fill_model.participation_cap"][1].replace(" ", "")

    slippage_cell = rows["fill_model.market_slippage_bps"][0]
    assert int(slippage_cell.strip()) == MARKET_SLIPPAGE_BPS == 10

    assert (
        tz_backticked(rows["fill_model.gap_rule"][0]) == list(GAP_RULES) == [GAP_RULE_WORSE_PRICE]
    )

    assert list(COMMISSION_MODEL_COMPONENTS) == tz_backticked(rows["commission.model"][0])

    per_lot_cell = rows["commission.per_lot_fee"][0]
    assert Decimal(per_lot_cell.strip()) == COMMISSION_PER_LOT_FEE == 0

    assert tz_backticked(rows["spread.from"][0]) == list(SPREAD_SOURCES)
    assert SPREAD_SOURCE_ORDERBOOK in rows["spread.from"][0]
    assert SPREAD_SOURCE_CONSTANT_BPS in rows["spread.from"][0]

    assert set(tz_backticked(rows["corporate_actions"][0])) == set(CORPORATE_ACTIONS_MODES)
    assert CORPORATE_ACTIONS_ADJUSTED_PRICES in rows["corporate_actions"][0]
    assert CORPORATE_ACTIONS_RAW_PRICES in rows["corporate_actions"][0]

    assert tz_backticked(rows["dividends_reinvest"][0]) == ["false"]
    assert DIVIDENDS_REINVEST_DEFAULT is False

    tax_cell = rows["tax"][0]
    assert tz_backticked(tax_cell) == [TAX_OFF]
    assert list(TAX_MODES) == [TAX_OFF]
    assert TAX_AGENT_NOTE.replace(" ", "") in tax_cell.replace(" ", "")

    assert FORCED_EXIT_MARKER in tz_fill_model_block()

    # Колонка `Default` — это и значения полей конфигурации: константа и поле обязаны
    # совпадать, иначе «прочтение из ТЗ» живёт только в комментарии к константе, а само
    # поле разъезжается молча.
    defaults = {item.name: item.default for item in fields(FillModelConfig)}
    assert defaults["queue_position"] == QUEUE_POSITION_PESSIMISTIC
    assert defaults["participation_cap"] == PARTICIPATION_CAP
    assert defaults["market_slippage_bps"] == MARKET_SLIPPAGE_BPS
    assert defaults["gap_rule"] == GAP_RULE_WORSE_PRICE
    assert defaults["commission_per_lot_fee"] == COMMISSION_PER_LOT_FEE
    assert defaults["corporate_actions"] == CORPORATE_ACTIONS_ADJUSTED_PRICES
    assert defaults["dividends_reinvest"] is DIVIDENDS_REINVEST_DEFAULT
    assert defaults["tax"] == TAX_OFF
    for name in OPERATOR_ONLY_FIELDS:
        assert (
            defaults[name] is MISSING
        ), f"операторское поле `{name}` не обязано иметь значение по умолчанию"


def test_поля_конфигурации_соответствуют_строке_значений_оператора() -> None:
    """Имена полей конфигурации обязаны читаться из таблицы: колонка `Default` — не подпись."""
    rows = tz_fill_model_rows()
    declared = {item.name for item in fields(FillModelConfig)}
    assert "queue_position" in declared
    for name in OPERATOR_ONLY_FIELDS:
        assert name in declared, f"поля `{name}` у конфигурации нет"
        assert OPERATOR_ONLY_FIELDS[name], f"основание оператора для `{name}` не названо"
    dynamic: Any = OPERATOR_ONLY_FIELDS
    with pytest.raises(TypeError):
        dynamic["новое_поле"] = "основание"
    assert isinstance(OPERATOR_ONLY_FIELDS, MappingProxyType)
    assert isinstance(DEFERRED_CARRIERS, MappingProxyType)
    assert rows["commission.model"][1], "ячейка `commission.model` не назвала основание оператора"


def test_значений_по_умолчанию_у_операторских_полей_нет() -> None:
    """Ни одного значения по умолчанию у полей, которые ТЗ отдаёт оператору.

    «Комиссия ноль» по умолчанию была бы учтённой комиссией с нулевым размером, а выбор источника
    спреда — не техническая деталь: `§11.2` называет два значения и не выбирает один.
    """
    parameters = inspect.signature(FillModelConfig).parameters
    defaulted = {
        name
        for name, parameter in parameters.items()
        if parameter.default is not inspect.Parameter.empty
    }
    assert defaulted, "у конфигурации модели не осталось значений по умолчанию вовсе"
    overlap = defaulted & set(OPERATOR_ONLY_FIELDS)
    assert not overlap, f"операторские поля получили значение по умолчанию: {sorted(overlap)}"
    defaults = {name: parameters[name].default for name in defaulted}
    assert defaults == {
        "queue_position": QUEUE_POSITION_PESSIMISTIC,
        "participation_cap": PARTICIPATION_CAP,
        "market_slippage_bps": MARKET_SLIPPAGE_BPS,
        "gap_rule": GAP_RULE_WORSE_PRICE,
        "commission_per_lot_fee": COMMISSION_PER_LOT_FEE,
        "corporate_actions": CORPORATE_ACTIONS_ADJUSTED_PRICES,
        "dividends_reinvest": DIVIDENDS_REINVEST_DEFAULT,
        "tax": TAX_OFF,
    }, f"значения по умолчанию разошлись с колонкой Default: {defaults}"


# --- `§7.8`: одна модель для бэктеста и бумажного исполнителя -----------------------------


def test_правило_касания_из_7_8_и_из_11_2_одно_и_то_же() -> None:
    """`§7.8` («для покупки — `low ≤ price`, для продажи — `high ≥ price`») = `§11.2`.

    Написания сравниваются без пробелов: ТЗ пишет `low ≤ price`, ячейка `§11.2` — `low≤price`. Если
    кто-то разведёт два правила (бэктест один, paper другой), проверка покраснеет: `REQ-arch-03`
    требует один код, а `TZ` §7.8 прямо называет оценку пессимистичной для обоих контуров.
    """
    paper = tz_paper_rules_block().replace(" ", "")
    assert f"дляпокупки—`{LIMIT_TOUCH_CONDITIONS['buy']}`" in paper.replace(" ", "")
    assert f"дляпродажи—`{LIMIT_TOUCH_CONDITIONS['sell']}`" in paper.replace(" ", "")


def test_доля_участия_из_7_8_ведёт_к_одному_числу_в_коде() -> None:
    """`volume × participation_cap` («по умолчанию 5 %») и «максимум 5 % объёма бара» — одно число.

    Второй копии числа `0.05` в исполняемых исходниках (`packages/`, `apps/`) нет: ровно одно
    определение `PARTICIPATION_CAP`. Расхождение двух копий — это ровно тот дефект, при котором
    «5 %» в коде и «5 %» в ТЗ перестают означать одно и то же.
    """
    paper = tz_paper_rules_block()
    assert "volume × participation_cap" in paper, "`§7.8` больше не называет долю участия формулой"
    assert "5%" in paper.replace(" ", ""), "`§7.8` больше не называет долю участия числом"
    assert "объёмбольшедоступногопообъёмусвечи" in paper.replace(" ", "")
    assert "исполненияполучшейцене" in paper.replace(" ", "")
    assert "проскальзываниеспреда" in paper.replace(" ", "") or "спред" in paper

    copies: list[str] = []
    for root in (ROOT / "packages", ROOT / "apps"):
        for path in root.rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            if 'Decimal("0.05")' in text and path != MODEL_FILE:
                copies.append(str(path.relative_to(ROOT)))
    assert not copies, f"вторая копия числа доли участия: {copies}"
    sources = [
        path
        for root in (ROOT / "packages", ROOT / "apps")
        for path in root.rglob("*.py")
        if "__pycache__" not in path.parts
        and re.search(
            r"^PARTICIPATION_CAP\s*:", path.read_text(encoding="utf-8"), flags=re.MULTILINE
        )
    ]
    assert sources == [MODEL_FILE], f"определений доли участия больше одного: {sources}"


# --- носители, которых ещё нет -----------------------------------------------------------


def test_отказ_по_отсутствующему_носителю_называет_задачу_носителя() -> None:
    """Каждая причина отказа по отсутствующему носителю обязана называть задачу (`T-…`).

    Иначе отказ читается как «просто не делаем»: оператор вправе требовать `orderbook` и обязан
    получить объяснение, какой срез принесёт стакан (`T-206`) и манифест (`T-501`). Исключение одно
    и оно названо: `tax` — не отложенный носитель, а граница объёма ТЗ («отдельная оценка налога вне
    объёма»), поэтому вместо номера задачи её обязан держать текст `вне объёма`.
    """
    assert set(DEFERRED_CARRIERS) == {
        SPREAD_SOURCE_ORDERBOOK,
        CORPORATE_ACTIONS_RAW_PRICES,
        "dividends_reinvest",
        "tax",
    }, "перечень отложенных носителей разошёлся"
    for key, reason in DEFERRED_CARRIERS.items():
        assert reason, f"причина отказа по `{key}` пуста"
        if key == "tax":
            assert "вне объёма" in reason, f"граница объёма ТЗ для `{key}` не названа текстом"
            continue
        assert re.search(r"T-\d{3}", reason), f"причина отказа по `{key}` не называет задачу"


def test_типы_заявок_закрыты_в_обе_стороны() -> None:
    """Каждому типу заявок `§2.3` соответствует правило цены или явный отказ.

    Тип без правила — это тихая подмена (заявка исполнена «как-нибудь»), правило без типа — мёртвый
    код. `bestprice` входит в отказ: её цена — цена стакана, а стакана в прогоне нет.
    """
    covered = set(ORDER_TYPE_PRICE_RULES) | set(UNSUPPORTED_ORDER_TYPES)
    assert covered == set(
        ORDER_TYPES
    ), f"тип заявки вне правил модели: {covered ^ set(ORDER_TYPES)}"
    assert set(ORDER_TYPE_PRICE_RULES) == {"limit", "market"}
    for rule in ORDER_TYPE_PRICE_RULES.values():
        assert rule in {
            "fill_model.limit_touch",
            "fill_model.market_slippage_bps",
        }, f"правило `{rule}` не читается из таблицы `§11.2`"


def test_базисные_пункты_определены_один_раз() -> None:
    """Одно определение единицы «б.п.» на всю модель: 1 б.п. = 10⁻⁴.

    Делитель `10000` живёт в одной константе; вторая копия числа — это расхождение между
    «проскальзыванием в б.п.» и «комиссией в б.п.», которое невозможно заметить глазами.
    """
    assert Decimal("10000") == BASIS_POINTS
    offenders = [
        str(path.relative_to(ROOT))
        for path in (BACKTEST_PACKAGE / "engine.py", BACKTEST_PACKAGE / "phases.py")
        if "10000" in path.read_text(encoding="utf-8")
    ]
    assert not offenders, f"делитель базисных пунктов продублирован в слое: {offenders}"


# --- проверки задачи и оформление --------------------------------------------------------


def test_проверки_названные_ТЗ_для_задачи_существуют_по_одному_разу() -> None:
    """Строка «Проверка» задачи `T-503` перечисляет три имени — все три объявлены в тестах."""
    todo = TODO.read_text(encoding="utf-8")
    block = todo[todo.index("- [x] **T-503**") : todo.index("- [x] **T-504**")]
    names = re.findall(r"`(test_[a-z_]+)`", block)
    assert set(names) == {
        "test_limit_fill_pessimistic",
        "test_gap_worse_price",
        "test_forced_exit",
    }, f"`T-503`: перечень проверок задачи изменился: {names}"
    defined: dict[str, list[str]] = {name: [] for name in names}
    for path in (ROOT / "tests").rglob("*.py"):
        for node in ast.walk(tree(path)):
            if isinstance(node, ast.FunctionDef) and node.name in defined:
                defined[node.name].append(str(path.relative_to(ROOT)))
    missing = [name for name, owners in defined.items() if not owners]
    assert not missing, f"проверок, названных ТЗ, нет ни в одном файле: {missing}"
    duplicated = {name: owners for name, owners in defined.items() if len(owners) > 1}
    assert not duplicated, f"одна проверка названа дважды в разных файлах: {duplicated}"


def test_файл_задачи_совпадает_со_строкой_перечня() -> None:
    """Строка «Файлы» задачи `T-503` называет `packages/backtest/fill_model.py` — он существует."""
    todo = TODO.read_text(encoding="utf-8")
    block = todo[todo.index("- [x] **T-503**") : todo.index("- [x] **T-504**")]
    files = re.findall(r"`(packages/[^`]+\.py)`", block)
    assert files == [
        "packages/backtest/fill_model.py"
    ], f"перечень файлов задачи изменился: {files}"
    for name in files:
        assert (ROOT / name).exists(), f"файл задачи `{name}` не найден"


def test_публичная_поверхность_пакета_включает_модель() -> None:
    """`FillModel` и `FillModelConfig` — часть реестра пакета: прогон собирается извне."""
    assert is_dataclass(FillModel)
    assert is_dataclass(FillModelConfig)
    exported = set(backtest.__all__)
    for name in (
        "FillModel",
        "FillModelConfig",
        "FORCED_EXIT_MARKER",
        "ForcedExit",
        "AppliedForcedExit",
    ):
        assert name in exported, f"пакет не экспортирует `{name}`"


def test_ADR_059_называет_прочтения_и_границы_этого_среЗА() -> None:
    """Оформление среза обязано держать прочтения, альтернативы и границы."""
    assert ADR_059.exists(), "оформление среза `T-503` не найдено"
    text = ADR_059.read_text(encoding="utf-8")
    marks = (
        "ADR-059",
        "ADR-057",
        "§11.2",
        "§7.8",
        "limit_touch",
        "queue_position",
        "participation_cap",
        "market_slippage_bps",
        "gap_rule",
        "worse_price",
        "min_fee",
        "per_lot_fee",
        "spread.from",
        "orderbook",
        "raw_prices",
        "dividends_reinvest",
        "forced_exit",
        "last_trading_bar_ts",
        "T-205",
        "T-206",
        "T-501",
        "T-403",
        "T-504",
        "T-402",
        "0008",
        "0009",
    )
    absent = [mark for mark in marks if mark not in text]
    assert not absent, f"ADR-059 не называет: {absent}"
    assert ADR_057.exists()
    assert (
        "fill_model" in ADR_057.read_text(encoding="utf-8")
    ), "`ADR-057` не заменён и не называет модель: разделение движка и модели стало бы цитатой из воздуха"


def test_в_файлах_среза_нет_подавлений_проверок() -> None:
    """Базовый уровень подавлений — 14 (`AGENTS.md`); файлы этого среза обязаны дать ноль."""
    needles = ("no" + "qa", "nose" + "c", "type:" + " ignore", "pragma: no" + " cover")
    paths = [
        MODEL_FILE,
        *RULE_FREE,
        *FILL_TESTS,
        ROOT / "tests" / "contract" / "test_backtest_fill_model_contract.py",
        ROOT / "tests" / "unit" / "backtest_rows.py",
    ]
    offenders: list[str] = []
    for path in paths:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if any(needle in line for needle in needles):
                offenders.append(f"{path.relative_to(ROOT)}:{line_no}")
    assert not offenders, "подавления в файлах среза: " + "; ".join(offenders)
