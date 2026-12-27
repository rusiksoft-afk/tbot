"""Гейт плана поведения сетки в девяти ситуациях `TZ` §5.1 (`ADR-142`, срез `T-404` `R3`).

Носитель — `packages/strategy_grid/rules.py` (оффлайн-слой без писателя): девять функций
по девяти строкам таблицы ситуаций, реестр `GRID_RULE_TZ51_SITUATIONS` сверяется с текстом
ТЗ вторым счётом, события ленты — закрытые отметки (не имена `§8.7`), запреты торгового
статуса и домены токенов — только ссылкой на соседей (`trading_status` `ADR-100`,
реестр `GRID_PARAM_SPECS` `ADR-139`). Гейт держит:

- состав и порядок девяти строк реестра против таблицы §5.1 (второй счёт — разбор ТЗ);
- закрытость отметок ленты, отсутствие новых имён `§8.7`, писатель каждой отметки;
- второе чтение числа минут клиринга и числа повторов из текста ТЗ;
- происхождение имени запрета торгового статуса у соседа и отсутствие выдуманных токенов;
- что флаги без строки параметра (позиция `ADR-139` п. 10) слой не читает из разбора;
- порядок «проверка обращения → дефект данных → вердикт» в каждой функции;
- отсутствие носителя значения, сети, ревизий и подавлений; имена `__all__` двумя счётами;
- размеры оффлайн-половины и число вызовов всех девяти планировщиков;
- границы среза закрытым реестром имён и таблицей оформления в обе стороны.

Живая половина и матрица подмен этого среза не заводятся — названо `ADR-142`.
Помощники разбора borrowются у гейта `ADR-139` (тот же носитель разбора ТЗ), второй
грамматики таблицы срез не заводит.
"""

from __future__ import annotations

import ast
import collections
import re
from pathlib import Path

from packages import strategy_grid as strategy_grid_barrel
from packages.identity.audit import AUDIT_ACTIONS
from packages.instrument_catalog import trading_status as catalog_status
from packages.strategy_grid import params as grid_params
from packages.strategy_grid import rules as grid_rules
from tests.contract.test_strategy_grid_contract import (
    _all_literal,
    _assert_count,
    _compare_count,
    _module_tree,
    _numbers,
    _read,
    _section,
    _split_row,
)

ROOT = Path(__file__).resolve().parents[2]

TZ_GRID_PATH = ROOT / "docs" / "tz" / "05-strategies.md"
RULES_PATH = ROOT / "packages" / "strategy_grid" / "rules.py"
PARAMS_PATH = ROOT / "packages" / "strategy_grid" / "params.py"
UNIT_RULES_PATH = ROOT / "tests" / "unit" / "test_grid_rules.py"
GATE_PATH = Path(__file__)
ADR_PATH = next((ROOT / "docs" / "adr").glob("ADR-142-*.md"))
MIGRATIONS_DIR = ROOT / "migrations" / "versions"

# --- закрытые составы среза -----------------------------------------------------------------

#: корни импорта плана: стандартная библиотека, разбор `§5.1` (`params.py`), сосед
#: торговых статусов (`ADR-100`), сосед лестницы уровней (`ADR-139`) — второго списка нет;
#: носителя значения, базы, журнала и сети в плане нет (приём `ADR-140` п. 1).
GRID142_IMPORT_ROOTS: frozenset[str] = frozenset(
    {
        "__future__",
        "decimal",
        "typing",
        "packages.common.config",
        "packages.instrument_catalog.trading_status",
        "packages.strategy_grid.levels",
        "packages.strategy_grid.params",
    }
)

#: написания, которых в плане нет намеренно: ни базы, ни сети, ни DDL. Собираются из
#: частей, чтобы гейт не находил их в собственном тексте (приём `ADR-139` урока
#: о скане собственного файла).
GRID142_FORBIDDEN_WRITINGS: tuple[str, ...] = (
    ("import ps" + "ycopg"),
    ("import requ" + "ests"),
    ("from packages.stor" + "age import"),
    ("op.create_" + "table"),
    ("create_ta" + "ble"),
    ("Alemb" + "ic"),
)

#: подавления, которых нет в файлах среза; также собираются из частей.
GRID142_SUPPRESSION_WRITINGS: tuple[str, ...] = (
    ("no" + "qa"),
    ("pragma:" + " no cover"),
    ("type:" + " ignore"),
    ("pytest." + "skip("),
    ("x" + "fail"),
    ("assert Tr" + "ue"),
    ("bandit:" + " nosec"),
)

#: имена флагов, объявленные таблицей ситуаций, но не имеющие строки параметра в
#: реестре `§5.1` (`ADR-139` п. 10): значение подаёт вызывающий, слой не читает их
#: из разбора и не выдумывает заводское значение.
GRID142_FLAG_NAMES_WITHOUT_ROW: tuple[str, ...] = (
    "cancel_before_clearing",
    "one_cycle_only",
)

#: имена флагов ситуации рестарта и отказов — тоже поля вызова, не разбор `§5.1`.
GRID142_CALLER_FLAG_NAMES: tuple[str, ...] = (
    "active_levels_present",
    "reconciliation_done",
    "executed_levels_present",
    "price_out_of_range",
    "attempts_used",
    "minutes_to_clearing",
    "crossed_levels",
    "broker_access_lost",
)

_GUARD_FUNCS: frozenset[str] = frozenset({"_require_params", "_require_flag", "_require_count"})
_PLANNER_PREFIX: str = "grid_"
_REFUSE_NAME: str = "_refuse"

#: обязательные отметки оформления (пути, слова о названных остатках, имена держателей);
#: проверяются наличием, а переснимок чисел живёт в таблице границ.
GRID142_DOC_MARKERS: frozenset[str] = frozenset(
    {
        "ADR-142",
        "ADR-139",
        "`TZ` §5.1",
        "T-404",
        "GRID_RULE_TZ51_SITUATIONS",
        "GRID_RULE_EVENT_MARKS",
        "GRID_RULE_REFUSALS",
        "GRID_RULE_VERDICTS",
        "GRID_CLEARING_GUARD_MINUTES",
        "GRID_RULE_REJECTION_REPEATS",
        "GRID_RULE_HALT_NEIGHBOUR_WORDS",
        "GRID_RULE_HALT_TRADING_STATUS_FORBIDDEN",
        "gap_skipped",
        "pause_by_volatility",
        "cycle_closed",
        "TRADING_STATUS_FORBIDDEN",
        "носителя значения",
        "живая половина",
        "матрица подмен",
        "чекбокс `T-404` не снят",
        "подавлений не добавлено",
        "packages/strategy_grid/rules.py",
        "tests/contract/test_grid_rules_contract.py",
        "tests/unit/test_grid_rules.py",
    }
)

# --- границы среза: закрытый реестр имён -----------------------------------------------------

GRID142_RULES_CONSTANTS = 61
GRID142_RULES_WORD_CONSTANTS = 48
GRID142_RULES_PHRASE_CONSTANTS = 1
GRID142_RULES_CONST_KIND_TUPLES = 7
GRID142_RULES_CONST_KIND_ATTRIBUTES = 2
GRID142_RULES_CONST_KIND_NAMES = 1
GRID142_RULES_NUMBER_LITERALS = 4
GRID142_RULES_ALL_NAMES = 70
GRID142_RULES_PUBLIC_NAMES = 70
GRID142_RULES_PLANNER_FUNCS = 9
GRID142_RULES_TZ51_ROWS = 9
GRID142_RULES_REFUSALS = 21
GRID142_RULES_SETUP_REFUSALS = 16
GRID142_RULES_DATA_REFUSALS = 5
GRID142_RULES_VERDICTS = 27
GRID142_RULES_EVENT_MARKS = 3
GRID142_RULES_MARK_WRITERS = 3
GRID142_RULES_RAISES = 10
GRID142_RULES_REFUSE_CALLS = 10
GRID142_RULES_GUARD_RAISES = 4
GRID142_RULES_REFUSE_RAISES = 6
GRID142_RULES_GUARD_DEFS = 3
GRID142_RULES_PARAMS_GUARD_CALLS = 5
GRID142_RULES_FLAG_GUARD_CALLS = 7
GRID142_RULES_COUNT_GUARD_CALLS = 3
GRID142_RULES_CHECKED_READS = 3
GRID142_RULES_DOMAIN_LITERALS = 3
GRID142_RULES_LEVEL_NEIGHBOUR_CALLS = 2
GRID142_RULES_CONTOUR_COMPARES = 1
GRID142_RULES_IMPORT_ROOTS = 7
GRID142_RULES_FORBIDDEN_WRITINGS = 6
GRID142_RULES_SUPPRESSION_WRITINGS = 7
GRID142_TZ51_TABLE_ROWS = 9
GRID142_TZ_CLEARING_MINUTES = 5
GRID142_TZ_REJECTION_REPEATS = 1
GRID142_NEIGHBOUR_WORDS = 2
GRID142_STATUS_TOKENS = 14
GRID142_AUDIT_ACTIONS = 43
GRID142_SPEC_KEYS = 25
GRID142_UNIT_TEST_DEFS = 50
GRID142_UNIT_HELPER_DEFS = 4
GRID142_UNIT_ASSERTS = 89
GRID142_UNIT_COMPARES = 64
GRID142_UNIT_IMPORT_ROOTS = 8
GRID142_UNIT_PLAN_CALLS = 51
GRID142_DOC_MARKERS_FLOOR = 24
GRID142_GATE_CHECKS = 37
GRID142_GATE_ASSERTS = 154
GRID142_GATE_COMPARES = 180
GRID142_GATE_FLOOR_DECLARED = 56
GRID142_GATE_FLOOR_TABLE_ROWS = 56
GRID142_FLAG_WITHOUT_ROW_FLOOR = 2
GRID142_CALLER_FLAG_FLOOR = 8
GRID142_HELPER_FUNCS = 8
GRID142_HELPER_GUARD_PAIRS = 29
GRID142_HELPER_CALL_PAIRS = 10

GATE142_FLOOR_NAMES: tuple[str, ...] = (
    "GRID142_RULES_CONSTANTS",
    "GRID142_RULES_WORD_CONSTANTS",
    "GRID142_RULES_PHRASE_CONSTANTS",
    "GRID142_RULES_CONST_KIND_TUPLES",
    "GRID142_RULES_CONST_KIND_ATTRIBUTES",
    "GRID142_RULES_CONST_KIND_NAMES",
    "GRID142_RULES_NUMBER_LITERALS",
    "GRID142_RULES_ALL_NAMES",
    "GRID142_RULES_PUBLIC_NAMES",
    "GRID142_RULES_PLANNER_FUNCS",
    "GRID142_RULES_TZ51_ROWS",
    "GRID142_RULES_REFUSALS",
    "GRID142_RULES_SETUP_REFUSALS",
    "GRID142_RULES_DATA_REFUSALS",
    "GRID142_RULES_VERDICTS",
    "GRID142_RULES_EVENT_MARKS",
    "GRID142_RULES_MARK_WRITERS",
    "GRID142_RULES_RAISES",
    "GRID142_RULES_REFUSE_CALLS",
    "GRID142_RULES_GUARD_RAISES",
    "GRID142_RULES_REFUSE_RAISES",
    "GRID142_RULES_GUARD_DEFS",
    "GRID142_RULES_PARAMS_GUARD_CALLS",
    "GRID142_RULES_FLAG_GUARD_CALLS",
    "GRID142_RULES_COUNT_GUARD_CALLS",
    "GRID142_RULES_CHECKED_READS",
    "GRID142_RULES_DOMAIN_LITERALS",
    "GRID142_RULES_LEVEL_NEIGHBOUR_CALLS",
    "GRID142_RULES_CONTOUR_COMPARES",
    "GRID142_RULES_IMPORT_ROOTS",
    "GRID142_RULES_FORBIDDEN_WRITINGS",
    "GRID142_RULES_SUPPRESSION_WRITINGS",
    "GRID142_TZ51_TABLE_ROWS",
    "GRID142_TZ_CLEARING_MINUTES",
    "GRID142_TZ_REJECTION_REPEATS",
    "GRID142_NEIGHBOUR_WORDS",
    "GRID142_STATUS_TOKENS",
    "GRID142_AUDIT_ACTIONS",
    "GRID142_SPEC_KEYS",
    "GRID142_UNIT_TEST_DEFS",
    "GRID142_UNIT_HELPER_DEFS",
    "GRID142_UNIT_ASSERTS",
    "GRID142_UNIT_COMPARES",
    "GRID142_UNIT_IMPORT_ROOTS",
    "GRID142_UNIT_PLAN_CALLS",
    "GRID142_DOC_MARKERS_FLOOR",
    "GRID142_GATE_CHECKS",
    "GRID142_GATE_ASSERTS",
    "GRID142_GATE_COMPARES",
    "GRID142_GATE_FLOOR_DECLARED",
    "GRID142_GATE_FLOOR_TABLE_ROWS",
    "GRID142_FLAG_WITHOUT_ROW_FLOOR",
    "GRID142_CALLER_FLAG_FLOOR",
    "GRID142_HELPER_FUNCS",
    "GRID142_HELPER_GUARD_PAIRS",
    "GRID142_HELPER_CALL_PAIRS",
)

#: этот гейт (приём `ADR-111`/АDR-136 связок, находка
#: матрицы подмен `ADR-143`): все помощники разбора, их охранные
#: условия целиком и вызовы служебных имён. Снятий помощник
#: или переписанное условие красны, пока поведение ещё не
#: успело измениться.
GRID142_HELPER_FUNCS_143: tuple[str, ...] = (
    "_upper_constant_nodes",
    "_call_sites",
    "_registry_skip_statements",
    "_name_refs_outside",
    "_tz51_situation_rows",
    "_floor_values",
    "_floor_table_rows",
    "_declared_floor_names",
)

GRID142_HELPER_GUARDS_143: tuple[tuple[str, str], ...] = (
    (
        "_upper_constant_nodes",
        "isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id.isupper() and (node.value is not None)",
    ),
    ("_upper_constant_nodes", "isinstance(node, ast.Assign)"),
    (
        "_upper_constant_nodes",
        "isinstance(target, ast.Name) and target.id.isupper() and (node.value is not None)",
    ),
    ("_call_sites", "isinstance(node, ast.Call) and _call_name(node) == name"),
    ("_call_sites", "literal_first is not None"),
    ("_call_sites", "not lits or lits[0] != literal_first"),
    ("_registry_skip_statements", "isinstance(node, ast.AnnAssign)"),
    ("_registry_skip_statements", "isinstance(node, ast.Assign)"),
    ("_registry_skip_statements", "isinstance(target, ast.Name) and target.id in registry_targets"),
    (
        "_registry_skip_statements",
        "isinstance(target, ast.Name) and target.id.isupper() and isinstance(node, ast.AnnAssign) and (node.value is not None)",
    ),
    ("_name_refs_outside", "id(node) in skip_stmt_ids"),
    (
        "_name_refs_outside",
        "isinstance(any_node, ast.Name) and any_node.id == name and (id(any_node) not in inner)",
    ),
    ("_name_refs_outside", "isinstance(sub, ast.Name) and sub.id == name"),
    ("_tz51_situation_rows", "all((set(cell) <= {'-', ':', ' '} for cell in cells))"),
    ("_tz51_situation_rows", "in_table"),
    ("_tz51_situation_rows", "not stripped.startswith('|')"),
    ("_tz51_situation_rows", "stripped.startswith('| Ситуация |')"),
    ("_floor_values", "isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)"),
    ("_floor_values", "isinstance(node, ast.Assign)"),
    ("_floor_values", "isinstance(target, ast.Name) and target.id in GATE142_FLOOR_NAMES"),
    ("_floor_values", "name in GATE142_FLOOR_NAMES and node.value is not None"),
    ("_floor_table_rows", "len(cells) < 2"),
    ("_floor_table_rows", "name not in GATE142_FLOOR_NAMES"),
    ("_floor_table_rows", "not numbers"),
    ("_floor_table_rows", "not stripped.startswith('| `')"),
    (
        "_declared_floor_names",
        "isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)",
    ),
    ("_declared_floor_names", "isinstance(node, ast.Assign)"),
    (
        "_declared_floor_names",
        "isinstance(node.value, ast.Constant) and isinstance(node.value.value, int)",
    ),
    (
        "_declared_floor_names",
        "isinstance(target, ast.Name) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, int)",
    ),
)

GRID142_HELPER_CALLS_143: tuple[tuple[str, str], ...] = (
    ("_call_sites", "_call_name"),
    ("_call_sites", "_literal_args"),
    ("_tz51_situation_rows", "_read"),
    ("_tz51_situation_rows", "_section"),
    ("_tz51_situation_rows", "_split_row"),
    ("_floor_values", "_module_tree"),
    ("_floor_table_rows", "_numbers"),
    ("_floor_table_rows", "_read"),
    ("_floor_table_rows", "_split_row"),
    ("_declared_floor_names", "_module_tree"),
)

# --- помощники разбора -----------------------------------------------------------------------


def _rules_tree() -> ast.Module:
    return _module_tree(RULES_PATH)


def _upper_constant_nodes(tree: ast.Module) -> list[tuple[str, ast.expr]]:
    pairs: list[tuple[str, ast.expr]] = []
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id.isupper()
            and node.value is not None
        ):
            pairs.append((node.target.id, node.value))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isupper() and node.value is not None:
                    pairs.append((target.id, node.value))
    return pairs


def _function_nodes(tree: ast.Module) -> dict[str, ast.FunctionDef]:
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def _call_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _literal_args(call: ast.Call) -> list[object]:
    return [a.value for a in call.args if isinstance(a, ast.Constant)]


def _call_sites(
    scope: ast.AST, name: str, *, literal_first: object | None = None
) -> list[ast.Call]:
    hits: list[ast.Call] = []
    for node in ast.walk(scope):
        if isinstance(node, ast.Call) and _call_name(node) == name:
            if literal_first is not None:
                lits = _literal_args(node)
                if not lits or lits[0] != literal_first:
                    continue
            hits.append(node)
    return hits


def _registry_skip_statements(tree: ast.Module) -> set[int]:
    """Узлы верхнего уровня, где слово стоит перечнем, а не писателем.

    Объявление самого слова и кортежи реестров (`GRID_RULE_REFUSALS`,
    `GRID_RULE_SETUP_REFUSALS`, `GRID_RULE_DATA_REFUSALS`, `GRID_RULE_VERDICTS`,
    `GRID_RULE_EVENT_MARKS`, `GRID_RULE_TZ51_SITUATIONS`, `__all__`) — это реестр,
    а не автор слова.
    """
    registry_targets = {
        "__all__",
        "GRID_RULE_REFUSALS",
        "GRID_RULE_SETUP_REFUSALS",
        "GRID_RULE_DATA_REFUSALS",
        "GRID_RULE_VERDICTS",
        "GRID_RULE_EVENT_MARKS",
        "GRID_RULE_TZ51_SITUATIONS",
    }
    skip: set[int] = set()
    for node in tree.body:
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id in registry_targets:
                skip.add(id(node))
            if (
                isinstance(target, ast.Name)
                and target.id.isupper()
                and isinstance(node, ast.AnnAssign)
                and node.value is not None
            ):
                skip.add(id(node))
    return skip


def _name_refs_outside(tree: ast.Module, name: str, skip_stmt_ids: set[int]) -> list[ast.Name]:
    inner: set[int] = set()
    for node in tree.body:
        if id(node) in skip_stmt_ids:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id == name:
                    inner.add(id(sub))
    hits: list[ast.Name] = []
    for any_node in ast.walk(tree):
        if isinstance(any_node, ast.Name) and any_node.id == name and id(any_node) not in inner:
            hits.append(any_node)
    return hits


def _code_string_constants(tree: ast.Module) -> list[str]:
    """Строковые литералы исполняемого кода: докстринги модуля, функций и классов сняты."""
    docstring_ids: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", [])
        if (
            isinstance(node, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
            and body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            docstring_ids.add(id(body[0].value))
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in docstring_ids:
                continue
            out.append(node.value)
    return out


def _tz51_situation_rows() -> list[list[str]]:
    """Второй счёт: таблица ситуаций §5.1 разбирается из текста ТЗ, без реестра слоя."""
    section = _section(_read(TZ_GRID_PATH), "## 5.1 ", ("## 5.2 ",))
    rows: list[list[str]] = []
    in_table = False
    for line in section.splitlines():
        stripped = line.strip()
        if stripped.startswith("| Ситуация |"):
            in_table = True
            continue
        if in_table:
            if not stripped.startswith("|"):
                break
            cells = _split_row(stripped)
            if all(set(cell) <= {"-", ":", " "} for cell in cells):
                continue
            rows.append(cells)
    return rows


def _floor_values() -> dict[str, int]:
    gate_tree = _module_tree(GATE_PATH)
    values: dict[str, int] = {}
    for node in gate_tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            if name in GATE142_FLOOR_NAMES and node.value is not None:
                values[name] = int(ast.literal_eval(node.value))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in GATE142_FLOOR_NAMES:
                    values[target.id] = int(ast.literal_eval(node.value))
    assert set(values) == set(GATE142_FLOOR_NAMES), (
        sorted(set(GATE142_FLOOR_NAMES) - set(values)),
        sorted(set(values) - set(GATE142_FLOOR_NAMES)),
    )
    return values


def _floor_table_rows() -> list[tuple[str, int]]:
    doc = _read(ADR_PATH)
    pairs: list[tuple[str, int]] = []
    for line in doc.splitlines():
        stripped = line.strip()
        if not stripped.startswith("| `"):
            continue
        cells = _split_row(stripped)
        if len(cells) < 2:
            continue
        name = cells[0].strip("`")
        if name not in GATE142_FLOOR_NAMES:
            continue
        numbers = _numbers(cells[1].strip())
        if not numbers:
            continue
        pairs.append((name, int(numbers[0])))
    return pairs


def _declared_floor_names() -> set[str]:
    names: set[str] = set()
    for node in _module_tree(GATE_PATH).body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, int):
                names.add(node.target.id)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, int)
                ):
                    names.add(target.id)
    return {name for name in names if name.startswith("GRID142_")}


# --- 1. файлы среза --------------------------------------------------------------------------


def test_файлы_среза_существуют_и_читаются() -> None:
    for path in (RULES_PATH, PARAMS_PATH, UNIT_RULES_PATH, GATE_PATH, ADR_PATH):
        assert path.is_file(), path
        assert _read(path), path


# --- 2. девять строк реестра против таблицы §5.1 ----------------------------------------------


def test_реестр_ситуаций_сверяется_с_таблицей_ТЗ_вторым_счётом() -> None:
    tz_rows = _tz51_situation_rows()
    assert len(tz_rows) == GRID142_TZ51_TABLE_ROWS
    registry = list(grid_rules.GRID_RULE_TZ51_SITUATIONS)
    assert len(registry) == GRID142_RULES_TZ51_ROWS
    tz_situations = [row[0].strip() for row in tz_rows]
    registry_situations = [situation for situation, _, _ in registry]
    # ключ реестра обязан ровно совпасть с клеткой «Ситуация» той же позиции таблицы
    assert registry_situations == tz_situations, (
        registry_situations,
        tz_situations,
    )
    for situation, _planner, marks in registry:
        assert isinstance(marks, tuple)
        assert situation in tz_situations
    assert len(set(tz_situations)) == GRID142_TZ51_TABLE_ROWS


def test_функции_реестра_совпадают_с_публичными_функциями_плана_в_обе_стороны() -> None:
    tree = _rules_tree()
    funcs = _function_nodes(tree)
    public_funcs = {name for name in funcs if not name.startswith("_")}
    registry_funcs = {planner for _, planner, _ in grid_rules.GRID_RULE_TZ51_SITUATIONS}
    assert public_funcs == registry_funcs, sorted(public_funcs ^ registry_funcs)
    assert len(public_funcs) == GRID142_RULES_PLANNER_FUNCS
    assert all(name.startswith(_PLANNER_PREFIX) for name in public_funcs)
    for _, planner, _ in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        assert callable(getattr(grid_rules, planner))
    assert len(registry_funcs) == GRID142_RULES_PLANNER_FUNCS


# --- 3. события ленты -------------------------------------------------------------------------


def test_отметки_ленты_закрыты_и_не_становятся_именами_журнала() -> None:
    marks = tuple(grid_rules.GRID_RULE_EVENT_MARKS)
    assert len(marks) == GRID142_RULES_EVENT_MARKS
    assert set(marks) == {"gap_skipped", "pause_by_volatility", "cycle_closed"}
    assert len(set(marks)) == GRID142_RULES_EVENT_MARKS
    for mark in marks:
        assert "." not in mark
    assert len(AUDIT_ACTIONS) == GRID142_AUDIT_ACTIONS
    for mark in marks:
        assert mark not in AUDIT_ACTIONS
    for _, _, row_marks in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        for mark in row_marks:
            assert mark in marks


def test_каждая_функция_печатает_ровно_отметки_своей_строки_реестра() -> None:
    tree = _rules_tree()
    funcs = _function_nodes(tree)
    writer_total = 0
    for _, planner, row_marks in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        body = funcs[planner]
        printed = {
            node.value
            for node in ast.walk(body)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in grid_rules.GRID_RULE_EVENT_MARKS
        }
        assert printed == set(row_marks), (planner, sorted(printed), sorted(row_marks))
        writer_total += len(row_marks)
    assert writer_total == GRID142_RULES_MARK_WRITERS


def test_отметка_ленты_стоит_в_клетке_ленты_той_же_строки_ТЗ() -> None:
    tz_rows = _tz51_situation_rows()
    by_situation = {row[0].strip(): " ".join(row) for row in tz_rows}
    for situation, _, row_marks in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        cell_text = by_situation[situation]
        for mark in row_marks:
            assert mark in cell_text, (situation, mark)


# --- 4. числа, прочитанные текстом ТЗ ----------------------------------------------------------


def _number_for(text: str, pattern: str) -> int:
    matches = re.findall(pattern, text)
    assert len(matches) == 1, (pattern, matches)
    return int(matches[0])


def test_окно_клиринга_и_число_повторов_сверены_текстом_ТЗ_и_константами() -> None:
    tz_rows = _tz51_situation_rows()
    halt_rows = [row for row in tz_rows if "аукцион" in row[0]]
    assert len(halt_rows) == 1
    halt_cells = " ".join(" ".join(row) for row in halt_rows)
    minutes = _number_for(halt_cells, r"(\d+)\s*мин")
    assert minutes == grid_rules.GRID_CLEARING_GUARD_MINUTES
    assert minutes == GRID142_TZ_CLEARING_MINUTES
    rejected_cells = " ".join(" ".join(row) for row in tz_rows if "REJECTED" in " ".join(row))
    repeats = _number_for(rejected_cells, r"(\d+)\s*повтор")
    assert repeats == grid_rules.GRID_RULE_REJECTION_REPEATS
    assert repeats == GRID142_TZ_REJECTION_REPEATS


def test_числовые_литералы_плана_это_границы_и_охраны_пола() -> None:
    tree = _rules_tree()
    numbers = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ]
    assert len(numbers) == GRID142_RULES_NUMBER_LITERALS
    assert collections.Counter(numbers) == collections.Counter({1: 3, 5: 1})
    const_values = {
        int(value.value)
        for _, value in _upper_constant_nodes(tree)
        if isinstance(value, ast.Constant)
        and isinstance(value.value, int)
        and not isinstance(value.value, bool)
    }
    assert const_values == {
        grid_rules.GRID_CLEARING_GUARD_MINUTES,
        grid_rules.GRID_RULE_REJECTION_REPEATS,
    }


def test_границы_вызываются_именем_а_не_литералом_в_сравнении() -> None:
    tree = _rules_tree()
    skip = _registry_skip_statements(tree)
    for name in ("GRID_CLEARING_GUARD_MINUTES", "GRID_RULE_REJECTION_REPEATS"):
        refs = _name_refs_outside(tree, name, skip)
        assert len(refs) == 1, (name, len(refs))
        compares = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Compare)
            and isinstance(node.comparators[0], ast.Name)
            and node.comparators[0].id == name
        ]
        assert len(compares) == 1, (name, len(compares))


# --- 5. запрет торгового статуса и выдуманные токены ------------------------------------------


def test_имя_запрета_торговли_названо_соседом_а_домен_статусов_не_копируется() -> None:
    assert (
        grid_rules.GRID_RULE_HALT_TRADING_STATUS_FORBIDDEN
        == catalog_status.TRADING_STATUS_FORBIDDEN
    )
    assert grid_rules.GRID_RULE_HALT_TRADING_STATUS_NAME == "trading_status"
    neighbours = tuple(grid_rules.GRID_RULE_HALT_NEIGHBOUR_WORDS)
    assert neighbours == (
        catalog_status.TRADING_STATUS_FORBIDDEN,
        grid_rules.GRID_RULE_HALT_TRADING_STATUS_NAME,
    )
    assert len(neighbours) == GRID142_NEIGHBOUR_WORDS
    assert len(catalog_status.STATUS_TOKENS) == GRID142_STATUS_TOKENS
    tz_rows = _tz51_situation_rows()
    cells = " ".join(" ".join(row) for row in tz_rows)
    for token in catalog_status.STATUS_TOKENS:
        assert token not in cells, token


def test_домены_токенов_выведены_из_реестра_параметров_без_второго_перечня() -> None:
    specs = grid_params.GRID_PARAM_SPECS
    assert len(specs) == GRID142_SPEC_KEYS
    assert tuple(grid_rules.GRID_RULE_RECENTER_MODES) == tuple(specs["recenter_mode"].domain)
    assert tuple(grid_rules.GRID_RULE_STOP_MODES) == tuple(specs["stop_mode"].domain)
    tree = _rules_tree()
    literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value in {"always", "off", "stop_order"}
    ]
    assert len(literals) == GRID142_RULES_DOMAIN_LITERALS
    assert collections.Counter(literals) == collections.Counter(
        {"always": 1, "off": 1, "stop_order": 1}
    )


def test_охрана_внедоменного_значения_делает_оба_слова_читаемыми() -> None:
    tree = _rules_tree()
    funcs = _function_nodes(tree)
    skip = _registry_skip_statements(tree)
    for word, mode_const, planner in (
        ("GRID_RULE_GAP_RECENTER_MODE_UNKNOWN", "GRID_RULE_RECENTER_MODES", "grid_gap_plan"),
        ("GRID_RULE_DRAWDOWN_STOP_MODE_UNKNOWN", "GRID_RULE_STOP_MODES", "grid_drawdown_plan"),
    ):
        body = funcs[planner]
        compares = [
            node
            for node in ast.walk(body)
            if isinstance(node, ast.Compare)
            and any(isinstance(op, ast.NotIn) for op in node.ops)
            and any(isinstance(c, ast.Name) and c.id == mode_const for c in node.comparators)
        ]
        assert len(compares) == 1, (word, len(compares))
        assert len(_name_refs_outside(tree, word, skip)) >= 1


# --- 6. флаги без строки параметра (позиция ADR-139 п. 10) ------------------------------------


def test_флаги_без_строки_параметра_не_читаются_из_разбора() -> None:
    specs = grid_params.GRID_PARAM_SPECS
    for name in GRID142_FLAG_NAMES_WITHOUT_ROW:
        assert name not in specs, name
    tree = _rules_tree()
    funcs = _function_nodes(tree)
    reads: list[str] = []
    for _, planner, _ in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        for node in ast.walk(funcs[planner]):
            if isinstance(node, ast.Call) and _call_name(node) in ("token", "flag"):
                lits = _literal_args(node)
                assert len(lits) == 1
                assert isinstance(lits[0], str)
                reads.append(str(lits[0]))
    assert len(reads) == GRID142_RULES_CHECKED_READS
    for name in reads:
        assert name in specs, name
    for name in GRID142_FLAG_NAMES_WITHOUT_ROW + GRID142_CALLER_FLAG_NAMES:
        assert name not in reads, name


def test_каждый_флаг_плана_охранён_словом_а_не_тихим_значением() -> None:
    tree = _rules_tree()
    # слово передачи флага — именованная константа (аргумент word=), а не литерал
    # в тексте причины: снятие слова красит гейт, а не маскирует отказ
    named = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_name(node) == "_require_flag":
            keywords = {kw.arg for kw in node.keywords}
            assert "word" in keywords, node.lineno
            assert "where" in keywords, node.lineno
            word_kw = next(kw for kw in node.keywords if kw.arg == "word")
            assert isinstance(word_kw.value, ast.Name), node.lineno
            named += 1
    assert named == GRID142_RULES_FLAG_GUARD_CALLS


# --- 7. род отказа, писатели и порядок ---------------------------------------------------------


def test_перечни_отказов_закрыты_не_пересекаются_и_значения_равны_именам() -> None:
    setup = tuple(grid_rules.GRID_RULE_SETUP_REFUSALS)
    data = tuple(grid_rules.GRID_RULE_DATA_REFUSALS)
    refusals = tuple(grid_rules.GRID_RULE_REFUSALS)
    verdicts = tuple(grid_rules.GRID_RULE_VERDICTS)
    assert len(setup) == GRID142_RULES_SETUP_REFUSALS
    assert len(data) == GRID142_RULES_DATA_REFUSALS
    assert len(refusals) == GRID142_RULES_REFUSALS
    assert len(verdicts) == GRID142_RULES_VERDICTS
    assert set(refusals) == set(setup) | set(data)
    assert not (set(setup) & set(data))
    assert len(setup) + len(data) == len(refusals)
    assert not (set(refusals) & set(verdicts))
    for word in refusals + verdicts:
        assert getattr(grid_rules, word) == word, word


def test_у_каждого_слова_отказа_есть_свой_писатель_в_ветви() -> None:
    tree = _rules_tree()
    skip = _registry_skip_statements(tree)
    for word in grid_rules.GRID_RULE_REFUSALS:
        writers = [
            node for node in _name_refs_outside(tree, word, skip) if isinstance(node, ast.Name)
        ]
        assert len(writers) >= 1, word


def test_у_каждого_слова_вердикта_есть_свой_писатель_в_возврате() -> None:
    tree = _rules_tree()
    skip = _registry_skip_statements(tree)
    for word in grid_rules.GRID_RULE_VERDICTS:
        refs = _name_refs_outside(tree, word, skip)
        assert len(refs) >= 1, word


def test_точки_отказа_и_охран_заперты_числами_и_стоят_в_охранных_функциях() -> None:
    tree = _rules_tree()
    funcs = _function_nodes(tree)
    guards = {name for name in funcs if name.startswith("_require_") or name == _REFUSE_NAME}
    assert guards == {_REFUSE_NAME, *_GUARD_FUNCS}
    assert len(_GUARD_FUNCS) == GRID142_RULES_GUARD_DEFS
    raises = [node for node in ast.walk(tree) if isinstance(node, ast.Raise)]
    assert len(raises) == GRID142_RULES_RAISES
    inside_guards = 0
    for guard in guards:
        guard_node = funcs[guard]
        inside_guards += sum(1 for node in ast.walk(guard_node) if isinstance(node, ast.Raise))
    in_guards = {
        id(node)
        for guard in guards
        for node in ast.walk(funcs[guard])
        if isinstance(node, ast.Raise)
    }
    via_refuse = sum(
        1
        for node in raises
        if id(node) not in in_guards
        and isinstance(node.exc, ast.Call)
        and _call_name(node.exc) == _REFUSE_NAME
    )
    assert inside_guards == GRID142_RULES_GUARD_RAISES
    assert via_refuse == GRID142_RULES_REFUSE_RAISES
    assert inside_guards + via_refuse == GRID142_RULES_RAISES
    refuse_calls = _call_sites(tree, _REFUSE_NAME)
    assert len(refuse_calls) == GRID142_RULES_REFUSE_CALLS
    for name, floor in (
        ("_require_params", GRID142_RULES_PARAMS_GUARD_CALLS),
        ("_require_flag", GRID142_RULES_FLAG_GUARD_CALLS),
        ("_require_count", GRID142_RULES_COUNT_GUARD_CALLS),
    ):
        assert len(_call_sites(tree, name)) == floor


def test_порядок_проверка_обращения_отказ_данных_вердикт_в_каждой_функции() -> None:
    tree = _rules_tree()
    funcs = _function_nodes(tree)
    data_words = set(grid_rules.GRID_RULE_DATA_REFUSALS)
    for _, planner, _ in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        body = funcs[planner]
        guard_lines = sorted(
            node.lineno
            for node in ast.walk(body)
            if isinstance(node, ast.Call) and _call_name(node) in _GUARD_FUNCS
        )
        refuse_lines = sorted(
            node.lineno
            for node in ast.walk(body)
            if isinstance(node, ast.Call) and _call_name(node) == _REFUSE_NAME
        )
        assert guard_lines, planner
        for line in refuse_lines:
            assert guard_lines[0] < line, (planner, line)
        data_refuse_lines = [
            node.lineno
            for node in ast.walk(body)
            if isinstance(node, ast.Call)
            and _call_name(node) == _REFUSE_NAME
            and any(isinstance(a, ast.Name) and a.id in data_words for a in node.args)
        ]
        if data_refuse_lines:
            assert guard_lines[0] < min(data_refuse_lines), planner
        returns = [node.lineno for node in ast.walk(body) if isinstance(node, ast.Return)]
        assert returns, planner
        assert guard_lines[0] < min(returns), planner


def test_потеря_доступа_не_переводится_в_пустой_вердикт_до_разделения_контуров() -> None:
    tree = _rules_tree()
    funcs = _function_nodes(tree)
    body = funcs["grid_token_expired_plan"]
    not_lost = [
        node.lineno
        for node in ast.walk(body)
        if isinstance(node, ast.Call)
        and _call_name(node) == _REFUSE_NAME
        and any(
            isinstance(a, ast.Name) and a.id == "GRID_RULE_BROKER_ACCESS_NOT_LOST"
            for a in node.args
        )
    ]
    contour_lines = [
        node.lineno
        for node in ast.walk(body)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "Contour"
    ]
    assert len(contour_lines) == GRID142_RULES_CONTOUR_COMPARES
    assert not_lost
    assert contour_lines
    assert max(not_lost) < min(contour_lines)
    code_strings = [s for s in _code_string_constants(tree) if "Contour" in s]
    assert not code_strings
    for literal in ("production", "sandbox", "paper"):
        assert literal not in _code_string_constants(tree), literal


def test_разделение_контуров_держит_ровно_одно_обращение_к_общему_перечню() -> None:
    tree = _rules_tree()
    contour_names = [
        node for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id == "Contour"
    ]
    funcs = _function_nodes(tree)
    token_func = funcs["grid_token_expired_plan"]
    inside = [
        node
        for node in ast.walk(token_func)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "Contour"
    ]
    assert len(inside) == GRID142_RULES_CONTOUR_COMPARES
    imported = [
        alias
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.name == "Contour"
    ]
    assert len(imported) == 1  # импорт один
    assert len(contour_names) == GRID142_RULES_CONTOUR_COMPARES  # Name рождается только в обращении


# --- 8. состав констант и __all__ --------------------------------------------------------------


def test_константы_верхнего_уровня_разобраны_по_виду_значений() -> None:
    tree = _rules_tree()
    pairs = _upper_constant_nodes(tree)
    assert len(pairs) == GRID142_RULES_CONSTANTS
    kinds = collections.Counter(type(value).__name__ for _, value in pairs)
    assert kinds[ast.Constant.__name__] == 51  # 49 строка + 2 целых
    assert kinds[ast.Tuple.__name__] == GRID142_RULES_CONST_KIND_TUPLES
    assert kinds[ast.Attribute.__name__] == GRID142_RULES_CONST_KIND_ATTRIBUTES
    assert kinds[ast.Name.__name__] == GRID142_RULES_CONST_KIND_NAMES
    words = sum(
        1
        for name, value in pairs
        if isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value == name
    )
    assert words == GRID142_RULES_WORD_CONSTANTS
    phrases = sum(
        1
        for name, value in pairs
        if isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value != name
    )
    assert phrases == GRID142_RULES_PHRASE_CONSTANTS


def test_имена_all_и_публичные_имена_двумя_независимыми_счётами() -> None:
    tree = _rules_tree()
    all_names = _all_literal(tree)
    assert len(all_names) == GRID142_RULES_ALL_NAMES
    assert len(set(all_names)) == GRID142_RULES_ALL_NAMES
    public = {
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.ClassDef) and not node.name.startswith("_")
    }
    for name, _value in _upper_constant_nodes(tree):
        public.add(name)
    assert public == set(all_names), (
        sorted(public - set(all_names)),
        sorted(set(all_names) - public),
    )
    assert len(public) == GRID142_RULES_PUBLIC_NAMES
    assert set(grid_rules.__all__) == set(all_names)


def test_бочка_пакета_разрешает_каждое_имя_плана_тождественно() -> None:
    names = list(grid_rules.__all__)
    assert len(names) == GRID142_RULES_ALL_NAMES
    for name in names:
        assert hasattr(strategy_grid_barrel, name), name
        assert getattr(strategy_grid_barrel, name) is getattr(grid_rules, name), name


# --- 9. плана нет носителя значения, сети и ревизий -------------------------------------------


def test_корни_импортов_закрыты_второго_источника_значения_нет() -> None:
    tree = _rules_tree()
    roots: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            roots |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module)
    assert roots == set(GRID142_IMPORT_ROOTS), sorted(roots)
    assert len(roots) == GRID142_RULES_IMPORT_ROOTS


def test_в_плане_нет_базы_сети_DDL_и_новых_ревизий() -> None:
    source = _read(RULES_PATH)
    assert len(GRID142_FORBIDDEN_WRITINGS) == GRID142_RULES_FORBIDDEN_WRITINGS
    for writing in GRID142_FORBIDDEN_WRITINGS:
        assert writing not in source, writing
    names = sorted(p.name for p in MIGRATIONS_DIR.glob("00*.py"))
    assert names[-1].startswith("0018_")
    assert not any(name.startswith("0019_") for name in names)


def test_в_файлах_среза_нет_подавлений_проверок() -> None:
    assert len(GRID142_SUPPRESSION_WRITINGS) == GRID142_RULES_SUPPRESSION_WRITINGS
    for path in (RULES_PATH, UNIT_RULES_PATH):
        source = _read(path)
        for writing in GRID142_SUPPRESSION_WRITINGS:
            assert writing not in source, (path.name, writing)


# --- 10. оффлайн-половина ----------------------------------------------------------------------


def _unit_tree() -> ast.Module:
    return _module_tree(UNIT_RULES_PATH)


def test_размеры_оффлайн_половины_держатся_полами_на_замер() -> None:
    tree = _unit_tree()
    defs = [
        node.name for node in tree.body if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    test_defs = [name for name in defs if name.startswith("test_")]
    helpers = sorted(name for name in defs if not name.startswith("test_"))
    assert len(test_defs) == GRID142_UNIT_TEST_DEFS
    assert len(helpers) == GRID142_UNIT_HELPER_DEFS
    assert helpers == [
        "_forged_params",
        "_rules_source",
        "_token_params",
        "_volatility_params",
    ]
    assert len(set(test_defs)) == GRID142_UNIT_TEST_DEFS
    assert _assert_count(UNIT_RULES_PATH) == GRID142_UNIT_ASSERTS
    assert _compare_count(UNIT_RULES_PATH) == GRID142_UNIT_COMPARES
    roots: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            roots |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    assert roots == {
        "__future__",
        "collections",
        "decimal",
        "inspect",
        "packages",
        "pytest",
        "tests",
        "typing",
    }
    assert len(roots) == GRID142_UNIT_IMPORT_ROOTS


def test_оффлайн_половина_зовёт_все_девять_планировщиков_полом_суммы() -> None:
    tree = _unit_tree()
    total = 0
    for _, planner, _ in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and _call_name(node) == planner
        ]
        assert len(calls) >= 2, planner
        total += len(calls)
    assert total == GRID142_UNIT_PLAN_CALLS


def test_оффлайн_половина_знает_границу_флага_без_строки_параметра() -> None:
    source = _read(UNIT_RULES_PATH)
    for name in GRID142_FLAG_NAMES_WITHOUT_ROW:
        assert name in source, name


# --- 11. границы среза, документ и самосвидетельство гейта -------------------------------------


def test_границы_объявлены_закрытым_реестром_и_перечислены_один_раз() -> None:
    declared = _declared_floor_names()
    assert declared == set(GATE142_FLOOR_NAMES), sorted(declared ^ set(GATE142_FLOOR_NAMES))
    assert len(GATE142_FLOOR_NAMES) == len(set(GATE142_FLOOR_NAMES))
    assert len(declared) == GRID142_GATE_FLOOR_DECLARED


def test_таблица_границ_оформления_сверяется_с_константами_в_обе_стороны() -> None:
    values = _floor_values()
    rows = _floor_table_rows()
    names = [name for name, _ in rows]
    assert len(names) == len(set(names))
    assert len(rows) == GRID142_GATE_FLOOR_TABLE_ROWS
    assert set(names) == set(GATE142_FLOOR_NAMES), (
        sorted(set(GATE142_FLOOR_NAMES) - set(names)),
        sorted(set(names) - set(GATE142_FLOOR_NAMES)),
    )
    for name, doc_value in rows:
        assert doc_value == values[name], (name, doc_value, values[name])


def test_оформление_называет_обязательные_слова_и_пути() -> None:
    doc = _read(ADR_PATH)
    assert len(GRID142_DOC_MARKERS) == GRID142_DOC_MARKERS_FLOOR
    for marker in GRID142_DOC_MARKERS:
        assert marker in doc, marker


def test_гейт_держит_число_своих_проверок_утверждений_и_сравнений() -> None:
    tree = _module_tree(GATE_PATH)
    checks = [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]
    assert len(checks) == len(set(checks))
    assert len(checks) == GRID142_GATE_CHECKS
    assert _assert_count(GATE_PATH) == GRID142_GATE_ASSERTS
    assert _compare_count(GATE_PATH) == GRID142_GATE_COMPARES


def test_реестры_флагов_получают_второй_счёт_числом_и_без_дублей_143() -> None:
    """Находка матрицы ADR-143: снятый элемент реестра флагов переживал оффлайн.

    Прежние проверки называли каждое имя реестра в теле плана, но не держали ни
    длину реестра, ни отсутствие дублей: снятие имени из кортежа молча сужало
     охват. Число имён — закрытая граница, пары «число ↔ реестр» читаются
    знаком равенства.
    """
    assert len(GRID142_FLAG_NAMES_WITHOUT_ROW) == GRID142_FLAG_WITHOUT_ROW_FLOOR
    assert len(set(GRID142_FLAG_NAMES_WITHOUT_ROW)) == GRID142_FLAG_WITHOUT_ROW_FLOOR
    assert len(GRID142_CALLER_FLAG_NAMES) == GRID142_CALLER_FLAG_FLOOR
    assert len(set(GRID142_CALLER_FLAG_NAMES)) == GRID142_CALLER_FLAG_FLOOR
    assert not set(GRID142_FLAG_NAMES_WITHOUT_ROW) & set(GRID142_CALLER_FLAG_NAMES)


def test_помощники_гейта_держат_тексты_охран_и_вызовы_служебных_имён_143() -> None:
    """Снятый помощник разбора или переписанное его условие красны сразу (ADR-143).

    Приём `ADR-111` (связки «функция ↔ начертание») и `ADR-136` (пары «функция →
    имя слова»): реестр замкнутого состава держит восемь помощников этого гейта,
    мультимножество начертаний их охранных условий и мультимножество вызовов
    служебных (`_`) имён. Тело ветви сканирования рядом с этим рядом не
    измеряется — род `I` назван границей приёма съёмки.
    """
    assert len(GRID142_HELPER_FUNCS_143) == GRID142_HELPER_FUNCS
    assert len(GRID142_HELPER_GUARDS_143) == GRID142_HELPER_GUARD_PAIRS
    assert len(GRID142_HELPER_CALLS_143) == GRID142_HELPER_CALL_PAIRS
    assert (
        len({helper for helper, _ in GRID142_HELPER_GUARDS_143} - set(GRID142_HELPER_FUNCS_143))
        == 0
    )
    assert (
        len({helper for helper, _ in GRID142_HELPER_CALLS_143} - set(GRID142_HELPER_FUNCS_143)) == 0
    )
    tree = _module_tree(GATE_PATH)
    funcs = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    for helper in GRID142_HELPER_FUNCS_143:
        assert helper in funcs, helper
    expected_guards: dict[str, list[str]] = {}
    for helper, text in GRID142_HELPER_GUARDS_143:
        expected_guards.setdefault(helper, []).append(text)
    for helper in GRID142_HELPER_FUNCS_143:
        got = sorted(
            ast.unparse(node.test) for node in ast.walk(funcs[helper]) if isinstance(node, ast.If)
        )
        assert got == sorted(expected_guards.get(helper, [])), (helper, got)
    expected_calls: dict[str, list[str]] = {}
    for helper, callee in GRID142_HELPER_CALLS_143:
        expected_calls.setdefault(helper, []).append(callee)
    for helper in GRID142_HELPER_FUNCS_143:
        got = sorted(
            node.func.id
            for node in ast.walk(funcs[helper])
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id.startswith("_")
        )
        assert got == sorted(expected_calls.get(helper, [])), (helper, got)


def test_счётчики_самого_гейта_заперты_внешним_свидетелем_143() -> None:
    """Держатель «число проверок/утверждений/сравнений гейта» получает свидетеля.

    Прежняя проверка собственных счётцев краснела только своей же половиной —
    снятие её тела или оглушение высказывания зелёными рядами матрицы `ADR-143`
    (роды `N`/`Q`/`Y`). Эта проверка перечисляет те же три equality-сверки
    вторым, независимым обходом дерева того же файла (приём `ADR-138`).
    """
    tree = _module_tree(GATE_PATH)
    checks = [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]
    assert len(checks) == GRID142_GATE_CHECKS
    assert _assert_count(GATE_PATH) == GRID142_GATE_ASSERTS
    assert _compare_count(GATE_PATH) == GRID142_GATE_COMPARES
