"""Контракт среза `T-404` `R1` — пакет `packages/strategy_grid` (`ADR-139`).

Домен — строка таблицы `TZ` §5.1 (`docs/tz/05-strategies.md`), таблица лимитов `§6.5`
и перечень правил `§6.1` (`docs/tz/06-risk-engine.md`), закрытые реестры двух модулей слоя
(`packages/strategy_grid/params.py`, `packages/strategy_grid/levels.py`), бочка пакета
и оформление `docs/adr/ADR-139-*.md`. Гейт не читает базу и не поднимает процессов.

Приёмы: `ADR-100`/`ADR-101` (сверка реестров с текстом ТЗ в обе стороны, два рода отказа),
`ADR-119` (две независимые оценки поверхности `__all__`, бочка = объединение минус закрытый
перечень несомях), `ADR-112` (границы держатся равенством и перечислены реестром),
`ADR-118` (таблица границ оформления читается из констант гейта в обе стороны),
`ADR-105` п. 14 (каждое слово отказа обязано выставляться хотя бы одной ветвью).
"""

from __future__ import annotations

import ast
from decimal import Decimal
from pathlib import Path

from packages.risk_gate.codes import RISK_RULE_BY_CODE
from packages.strategy_grid import levels as grid_levels
from packages.strategy_grid import params as grid_params
from packages.strategy_grid import rules as grid_rules

ROOT = Path(__file__).resolve().parents[2]

TZ_GRID_PATH = ROOT / "docs" / "tz" / "05-strategies.md"
TZ_RISK_PATH = ROOT / "docs" / "tz" / "06-risk-engine.md"
PARAMS_PATH = ROOT / "packages" / "strategy_grid" / "params.py"
LEVELS_PATH = ROOT / "packages" / "strategy_grid" / "levels.py"
BARREL_PATH = ROOT / "packages" / "strategy_grid" / "__init__.py"
GRID_ROWS_PATH = ROOT / "tests" / "unit" / "grid_rows.py"
UNIT_TEST_PATHS = (
    ROOT / "tests" / "unit" / "test_grid_params.py",
    ROOT / "tests" / "unit" / "test_grid_levels.py",
)
GATE_PATH = Path(__file__)

ADR_PATH = next((ROOT / "docs" / "adr").glob("ADR-139-*.md"))

# --- закрытые перечни путей и запрещённых написаний -------------------------------------------

#: Файлы слоя этого среза: носителя значения у среза нет, поэтому проверяются только они.
SLICE_SOURCE_PATHS: tuple[Path, ...] = (PARAMS_PATH, LEVELS_PATH)
#: Файлы оффлайн-половины: два набора проверок и один общий эталон значений.
SLICE_TEST_PATHS: tuple[Path, ...] = (*UNIT_TEST_PATHS, GRID_ROWS_PATH)

#: Разрешённые корни импортов слоя. Второго способа подключиться нет; карточка инструмента
#: приходит подписью (`ADR-100`), а контур — из `packages.common.config` (`ADR-087`).
ALLOWED_IMPORT_ROOTS: dict[str, frozenset[str]] = {
    "params.py": frozenset(
        {
            "__future__",
            "collections.abc",
            "dataclasses",
            "decimal",
            "types",
            "typing",
            "packages.common.config",
        }
    ),
    "levels.py": frozenset(
        {
            "__future__",
            "dataclasses",
            "decimal",
            "typing",
            "packages.instrument_catalog.card",
            "packages.strategy_grid.params",
        }
    ),
}

#: Запрещённые написания в тексте слоя: у слоя нет носителя значения, сети и процессов.
#: Собираются из кусков, чтобы сам гейт не содержал запрещённое написание целиком.
FORBIDDEN_LAYER_MARKS: tuple[str, ...] = (
    "pack" + "ages.stor" + "age",
    "psy" + "copg",
    "sqlalch" + "emy",
    "subpr" + "ocess",
    "soc" + "ket",
    "urlli" + "br",
    "http" + "x",
    "pathl" + "ib",
    "aioh" + "ttp",
    "read_" + "text",
    "wr" + "ite_text",
)

#: Подавления этого среза — ноль; база подавлений проекта — 19 (`ADR-096` поправка 1).
SUPPRESSION_MARKS: tuple[str, ...] = (
    "noq" + "a",
    "pragma:" + " no cover",
    "type:" + " ignore",
    "no" + "sec",
    "pytest.mark.sk" + "ip",
    "xf" + "ail",
)

#: Слова, чьё значение НЕ совпадает с именем (фразы причин и написания источников).
#: Закрытый перечень: состав сверяется проверкой, а не подстрокой.
PHRASE_VALUE_NAMES: frozenset[str] = frozenset(
    {
        "SOURCE_DECLARED",
        "SOURCE_TZ_DEFAULT",
        "SOURCE_DERIVED_DEFAULT",
        "SOURCE_OPERATOR_CONFIG",
        "GRID_REASON_CAPITAL_BELOW_ONE_LOT",
    }
)

# --- границы среза: имена держатся равенством, значения читаются из дерева ----------------------

GRID_TZ_TABLE_ROWS = 24
GRID_ROW_NAMES = 25
GRID_CELL_NAMES = 24
GRID_UNROWED_NAMES = 5
GRID_SPECS_ROWS = 25
GRID_VALUE_KINDS = 4
GRID_VALUE_SOURCES = 4
GRID_RISK_LIMIT_PAIRS = 4
GRID_TZ65_NAME_ALIASES = 1
GRID_RISK_CODE_PAIRS = 8
GRID_HARD_CAPS = 2
GRID_UNMODELED_BOUNDARIES = 9
GRID_PARAM_REFUSALS = 13
GRID_PARAM_SETUP_REFUSALS = 6
GRID_LEVEL_REFUSALS = 28
GRID_LEVEL_SETUP_REFUSALS = 2
GRID_LEVEL_BOUNDARIES = 13
GRID_LEVEL_BOUNDARY_WORDS = 13
GRID_SIDES = 2
GRID_TAKE_PROFIT_MODES = 2
GRID_NORMALIZATION_DIRECTIONS = 2
GRID_PHRASE_VALUES = 5
GRID_BARREL_WITHHELD = 0
GRID_SLICE_SOURCE_FILES = 2
GRID_SLICE_TEST_FILES = 3
MIN_GRID_UNIT_TESTS = 61
MIN_GATE_CHECKS = 28
MIN_GRID_PARAMS_ASSERTS = 64
MIN_GRID_LEVELS_ASSERTS = 85
MIN_GRID_GATE_ASSERTS = 144
MIN_REFUSAL_USAGE_TOTAL = 123
MIN_SLICE_CALL_SITES = 1
GRID_TZ51_ROWS = 24
GRID_TZ61_RULE_ITEMS = 35
GRID_TZ65_TABLE_ROWS = 15
GRID_FORBIDDEN_LAYER_MARKS = 11
GRID_SUPPRESSION_MARKS = 6
GRID_LAYER_IMPORT_NAMES = 22
GRID_LAYER_PUBLIC_NAMES = 97
GRID_PARAMS_UNIT_COMPARISONS = 45
GRID_LEVELS_UNIT_COMPARISONS = 55
GRID_GATE_COMPARISONS = 178
GRID_GATE_FLOOR_TABLE_ROWS = 44
GRID_GATE_FLOOR_DECLARED = 44

#: Написания источников значения — literalный пин: снятие любого из четырёх слов
#: или замена на другое красит гейт, второй словарь источников заведён не был.
SOURCE_WRITINGS: tuple[str, ...] = (
    "declared",
    "tz_default",
    "derived_default",
    "operator_config",
)

#: Реестр имён границ: каждое имя обязано строкой стоять в таблице оформления,
#: и значение строки обязано совпасть со значением этой константы (`ADR-118`).
GATE_FLOOR_NAMES: tuple[str, ...] = (
    "GRID_TZ_TABLE_ROWS",
    "GRID_ROW_NAMES",
    "GRID_CELL_NAMES",
    "GRID_UNROWED_NAMES",
    "GRID_SPECS_ROWS",
    "GRID_VALUE_KINDS",
    "GRID_VALUE_SOURCES",
    "GRID_RISK_LIMIT_PAIRS",
    "GRID_TZ65_NAME_ALIASES",
    "GRID_RISK_CODE_PAIRS",
    "GRID_HARD_CAPS",
    "GRID_UNMODELED_BOUNDARIES",
    "GRID_PARAM_REFUSALS",
    "GRID_PARAM_SETUP_REFUSALS",
    "GRID_LEVEL_REFUSALS",
    "GRID_LEVEL_SETUP_REFUSALS",
    "GRID_LEVEL_BOUNDARIES",
    "GRID_LEVEL_BOUNDARY_WORDS",
    "GRID_SIDES",
    "GRID_TAKE_PROFIT_MODES",
    "GRID_NORMALIZATION_DIRECTIONS",
    "GRID_PHRASE_VALUES",
    "GRID_BARREL_WITHHELD",
    "GRID_SLICE_SOURCE_FILES",
    "GRID_SLICE_TEST_FILES",
    "MIN_GRID_UNIT_TESTS",
    "MIN_GATE_CHECKS",
    "MIN_GRID_PARAMS_ASSERTS",
    "MIN_GRID_LEVELS_ASSERTS",
    "MIN_GRID_GATE_ASSERTS",
    "MIN_REFUSAL_USAGE_TOTAL",
    "MIN_SLICE_CALL_SITES",
    "GRID_TZ51_ROWS",
    "GRID_TZ61_RULE_ITEMS",
    "GRID_TZ65_TABLE_ROWS",
    "GRID_FORBIDDEN_LAYER_MARKS",
    "GRID_SUPPRESSION_MARKS",
    "GRID_LAYER_IMPORT_NAMES",
    "GRID_LAYER_PUBLIC_NAMES",
    "GRID_PARAMS_UNIT_COMPARISONS",
    "GRID_LEVELS_UNIT_COMPARISONS",
    "GRID_GATE_COMPARISONS",
    "GRID_GATE_FLOOR_TABLE_ROWS",
    "GRID_GATE_FLOOR_DECLARED",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _section(text: str, head_prefix: str, stop_prefixes: tuple[str, ...]) -> str:
    start = text.index(head_prefix)
    stop = len(text)
    for prefix in stop_prefixes:
        pos = text.find(prefix, start + len(head_prefix))
        if pos != -1:
            stop = min(stop, pos)
    return text[start:stop]


_ESCAPED_PIPE = "\x1f"


def _split_row(line: str) -> list[str]:
    parts = [part.strip() for part in line.replace("\\|", _ESCAPED_PIPE).split("|")]
    if parts and parts[0] == "":
        parts = parts[1:]
    if parts and parts[-1] == "":
        parts = parts[:-1]
    return [part.replace(_ESCAPED_PIPE, "|") for part in parts]


def _cell_names(cell: str) -> list[str]:
    """Имена строки таблицы: `/` перечисляет имена; часть без `_` — суффикс имени рядом."""
    if "/" not in cell:
        return [cell]
    parts = [part.strip() for part in cell.split("/")]
    names = [parts[0]]
    for part in parts[1:]:
        if "_" in part:
            names.append(part)
        else:
            names.append(parts[0].rsplit("_", 1)[0] + "_" + part)
    return names


def _tz_param_rows() -> list[list[str]]:
    section = _section(_read(TZ_GRID_PATH), "## 5.1 ", ("## 5.2 ",))
    rows: list[list[str]] = []
    in_table = False
    for line in section.splitlines():
        stripped = line.strip()
        if stripped.startswith("| Параметр |"):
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


def _tz_limit_rows() -> dict[str, tuple[str, str]]:
    section = _section(_read(TZ_RISK_PATH), "## 6.5 ", ("\n## 6.6", "\n## 6."))
    table: dict[str, tuple[str, str]] = {}
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("| `"):
            continue
        cells = _split_row(stripped)
        if len(cells) < 3:
            continue
        key = cells[0].strip("`")
        table[key] = (cells[1], cells[2])
    return table


def _tz_rule_items() -> dict[str, str]:
    section = _section(_read(TZ_RISK_PATH), "## 6.1 ", ("## 6.2",))
    items: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    for line in section.splitlines():
        stripped = line.strip()
        marker = None
        if stripped and stripped[0].isdigit() and ". `" in stripped:
            head = stripped.split(" — ")[0]
            if "`R" in head:
                token = head.split("`")[1]
                code = token.split()[0]
                if code.startswith("R") and code[1:].isdigit():
                    marker = code
        if marker is not None:
            if current is not None:
                items[current] = "\n".join(buf)
            current = marker
            buf = [stripped]
        elif current is not None:
            buf.append(stripped)
    if current is not None:
        items[current] = "\n".join(buf)
    return items


def _numbers(cell: str) -> list[str]:
    out: list[str] = []
    token = ""
    for char in cell:
        if char.isdigit() or char == ".":
            token += char
        else:
            if token:
                out.append(token)
                token = ""
    if token:
        out.append(token)
    return out


def _module_tree(path: Path) -> ast.Module:
    return ast.parse(_read(path))


def _assert_count(path: Path) -> int:
    """Число `assert`-утверждений во всём файле — счёт по AST, без чтения тела выборочно."""
    return sum(1 for node in ast.walk(_module_tree(path)) if isinstance(node, ast.Assert))


def _compare_count(path: Path) -> int:
    # число Compare-узлов во всём файле: снятие утверждения или оглушение тела
    # (assert True) снижает счёт; держится equality-полом (ADR-118, приём ADR-136)
    return sum(1 for node in ast.walk(_module_tree(path)) if isinstance(node, ast.Compare))


def _tree_public_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign):
            target = node.target
            if isinstance(target, ast.Name) and not target.id.startswith("_"):
                names.add(target.id)
        elif isinstance(
            node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
        ) and not node.name.startswith("_"):
            names.add(node.name)
    return names


def _tree_import_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _all_literal(tree: ast.Module) -> list[str]:
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    return list(ast.literal_eval(node.value))
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "__all__"
            and node.value is not None
        ):
            return list(ast.literal_eval(node.value))
    raise AssertionError("у модуля нет литерала __all__ верхнего уровня")


def _refusal_word_usages(tree: ast.Module, word: str) -> int:
    """Счёт имён слова отказа вне его объявления и вне литерала `__all__`."""
    skip: set[int] = set()
    for node in tree.body:
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id == word:
                skip.add(id(node))
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets
        ):
            skip.add(id(node.value))
    inner: set[int] = set()
    for node in tree.body:
        if id(node) in skip:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id == word:
                    inner.add(id(sub))
    hits = 0
    for walker_node in ast.walk(tree):
        if (
            isinstance(walker_node, ast.Name)
            and walker_node.id == word
            and id(walker_node) not in inner
        ):
            hits += 1
    return hits


# --- 1. строки таблицы §5.1 против реестра имён -----------------------------------------------


def test_строки_таблицы_параметров_сверяются_с_реестром_в_обе_стороны() -> None:
    rows = _tz_param_rows()
    assert len(rows) == GRID_TZ_TABLE_ROWS
    cells = [row[0].strip("`") for row in rows]
    assert tuple(cells) == grid_params.GRID_TZ_CELL_NAMES
    assert len(grid_params.GRID_TZ_CELL_NAMES) == GRID_CELL_NAMES
    names: list[str] = []
    for cell in cells:
        names.extend(_cell_names(cell))
    assert tuple(names) == grid_params.GRID_TZ_ROW_NAMES
    assert len(names) == GRID_ROW_NAMES
    assert set(grid_params.GRID_PARAM_SPECS) == set(grid_params.GRID_TZ_ROW_NAMES)
    assert len(grid_params.GRID_PARAM_SPECS) == GRID_SPECS_ROWS


def test_числа_дефолта_и_диапазона_из_таблицы_не_переписаны_вторым_экземпляром() -> None:
    specs = grid_params.GRID_PARAM_SPECS
    rows = _tz_param_rows()
    # число строк первой таблицы держит отдельная граница: снятие сбора строк
    # не превращает второй экземпляр сверки в «сверять нечего»
    assert len(rows) == GRID_TZ51_ROWS, len(rows)
    for row in rows:
        name_cell, default_cell, range_cell = row[0].strip("`"), row[1], row[2]
        names = _cell_names(name_cell)
        if len(names) == 2:
            low, high = _numbers(range_cell)[:2]
            assert specs[names[0]].floor == Decimal(low)
            assert specs[names[0]].ceiling == Decimal(high)
            assert specs[names[1]].floor == Decimal(low)
            assert specs[names[1]].ceiling == Decimal(high)
            defaults = _numbers(default_cell)
            assert Decimal(defaults[0]) == Decimal(str(specs[names[0]].default))
            assert Decimal(defaults[1]) == Decimal(str(specs[names[1]].default))
            continue
        spec = specs[name_cell]
        if spec.kind in ("count", "amount"):
            if spec.default_source == grid_params.SOURCE_DERIVED_DEFAULT:
                assert default_cell.startswith("2×")
                assert "base_step_pct" in default_cell
                assert grid_params.GRID_RECENTER_COEFFICIENT == 2
                assert spec.default is None
            elif spec.default_source == grid_params.SOURCE_OPERATOR_CONFIG:
                assert default_cell.strip() == "из конфига"
                assert spec.default is None
            else:
                number = _numbers(default_cell)[0]
                assert Decimal(number) == Decimal(str(spec.default))
            low, high = _numbers(range_cell)[:2]
            assert spec.floor == Decimal(low)
            assert spec.ceiling == Decimal(high)
        elif spec.kind == "flag":
            assert default_cell.strip("`") in ("true", "false")
            assert spec.default is (default_cell.strip("`") == "true")
        elif spec.kind == "domain":
            tokens = list(_split_row_default_cells(default_cell))
            assert tokens[0] == spec.default
            domain_tokens = []
            for part in range_cell.split("|"):
                part = part.strip()
                if part.startswith("`"):
                    # первое закавыченное начертание клетки: сноска вида
                    # "`off` (off только в `paper`)" не добавляет домену лишнего имени
                    domain_tokens.append(part[1:].split("`", 1)[0])
            assert set(domain_tokens) == set(spec.domain)


def _split_row_default_cells(cell: str) -> tuple[str, ...]:
    return tuple(part.strip().strip("`") for part in cell.split("|") if part.strip())


def test_жёсткие_потолки_инварианта_один_держатся_одной_парой_чисел() -> None:
    assert len(grid_params.GRID_HARD_CAPS) == GRID_HARD_CAPS
    specs = grid_params.GRID_PARAM_SPECS
    assert dict(grid_params.GRID_HARD_CAPS) == {
        "levels": specs["levels"].hard_cap,
        "volume_mult": specs["volume_mult"].hard_cap,
    }
    marked_rows = [row for row in _tz_param_rows() if "жёсткий потолок" in row[2]]
    assert {row[0].strip("`") for row in marked_rows} == set(grid_params.GRID_HARD_CAPS)
    for row in marked_rows:
        cap = _numbers(row[2])[-1]
        assert Decimal(cap) == Decimal(str(specs[row[0].strip("`")].hard_cap))
    invariant = _section(_read(TZ_GRID_PATH), "## 5.1 ", ("## 5.2 ",))
    assert "`levels ≤ 6`" in invariant
    assert "`volume_mult ≤ 1.3`" in invariant


def test_имена_без_строки_названы_закрытым_перечнем_и_встречаются_в_тексте() -> None:
    unrowed = grid_params.GRID_UNROWED_NAMES
    assert len(unrowed) == GRID_UNROWED_NAMES
    assert len(set(unrowed)) == GRID_UNROWED_NAMES
    assert set(unrowed).isdisjoint(grid_params.GRID_PARAM_SPECS)
    section = _section(_read(TZ_GRID_PATH), "## 5.1 ", ("## 5.2 ",))
    for name in unrowed:
        assert name in section, name


# --- 2. пары разрешений и кодов правил из таблицы риск-гейта ----------------------------------


def test_пары_разрешений_из_таблицы_шесть_пять_читаются_в_обе_стороны() -> None:
    table = _tz_limit_rows()
    assert len(table) == GRID_TZ65_TABLE_ROWS, len(table)
    pairs = grid_params.GRID_RISK_LIMIT_PAIRS
    assert len(pairs) == GRID_RISK_LIMIT_PAIRS
    covered_keys: set[str] = set()
    for param_name, key, default, floor, ceiling in pairs:
        assert param_name in grid_params.GRID_PARAM_SPECS
        value_cell, range_cell = table[key]
        covered_keys.add(key)
        low, high = _numbers(range_cell)[:2]
        assert (low, high) == (floor, ceiling)
        value = _numbers(value_cell)[0]
        if "потолок" in value_cell:
            # клетка `§6.5` называет только потолок (`grid.levels_max`, `grid.volume_mult_max`):
            # сравнение с дефолтом `§5.1` под ней было бы выдумкой второго числа
            assert Decimal(value) == Decimal(ceiling), key
        else:
            assert Decimal(value) == Decimal(default), key
    for entry in grid_params.GRID_TZ65_NAME_ALIASES:
        assert len(grid_params.GRID_TZ65_NAME_ALIASES) == GRID_TZ65_NAME_ALIASES
        param_name, key, default, floor, ceiling = entry
        assert param_name in grid_params.GRID_PARAM_SPECS
        assert param_name not in table  # расхождение названо: ключ зовёт иначе
        value_cell, range_cell = table[key]
        covered_keys.add(key)
        assert (tuple(_numbers(range_cell)[:2])) == (floor, ceiling)
        assert Decimal(_numbers(value_cell)[0]) == Decimal(default), key
    grid_keys = {key for key in table if key.startswith("grid.")}
    covered_grid = {key for key in covered_keys if key.startswith("grid.")}
    assert grid_keys == covered_grid, (sorted(grid_keys), sorted(covered_grid))
    assert len(covered_grid) == len(
        [p for p in pairs if p[1].startswith("grid.")]
        + [a for a in grid_params.GRID_TZ65_NAME_ALIASES if a[1].startswith("grid.")]
    )
    all_keys = [p[1] for p in pairs] + [a[1] for a in grid_params.GRID_TZ65_NAME_ALIASES]
    assert len(set(all_keys)) == len(all_keys)  # пара на ключ одна


def test_коды_правил_из_перечня_шесть_один_и_реестра_соседа_совпадают() -> None:
    items = _tz_rule_items()
    assert len(items) == GRID_TZ61_RULE_ITEMS  # перечень правил `§6.1` читается целиком
    pairs = grid_params.GRID_RISK_CODE_PAIRS
    assert len(pairs) == GRID_RISK_CODE_PAIRS
    assert len({code for _, code in pairs}) == GRID_RISK_CODE_PAIRS
    alias_target = {e[0]: e[1] for e in grid_params.GRID_TZ65_NAME_ALIASES}
    alias_of = {v: k for k, v in alias_target.items()}
    allowed = set(grid_params.GRID_PARAM_SPECS) | set(grid_params.GRID_UNROWED_NAMES)
    for param_name, code in pairs:
        assert param_name in allowed
        assert code in items, code
        assert code in RISK_RULE_BY_CODE, code
        needle = alias_target.get(param_name, param_name)
        assert needle in items[code], (param_name, code)
    # обратная половина: имя домена сетки, названное пунктом `§6.1`, обязано стоять в паре
    for code, text in sorted(items.items()):
        for name in sorted(allowed | set(alias_of)):
            if name in text:
                param = alias_of.get(name, name)
                assert (param, code) in pairs, (code, name)


# --- 3. закрытые реестры отказов и их выставление ----------------------------------------------


def test_закрытые_перечни_отказов_не_пересекаются_и_совпадают_по_составу() -> None:
    registries = {
        "params": grid_params.GRID_PARAM_REFUSALS,
        "params_setup": grid_params.GRID_SETUP_REFUSALS,
        "levels": grid_levels.GRID_LEVEL_REFUSALS,
        "levels_setup": grid_levels.GRID_LEVEL_SETUP_REFUSALS,
    }
    counts = {
        "params": GRID_PARAM_REFUSALS,
        "params_setup": GRID_PARAM_SETUP_REFUSALS,
        "levels": GRID_LEVEL_REFUSALS,
        "levels_setup": GRID_LEVEL_SETUP_REFUSALS,
    }
    for name, words in registries.items():
        assert len(words) == counts[name], name
        assert len(set(words)) == len(words), name
    flat = [word for words in registries.values() for word in words]
    assert len(flat) == len(set(flat))
    for words in registries.values():
        for word in words:
            value = getattr(grid_params, word, getattr(grid_levels, word, None))
            assert value == word, f"слово {word} названо значением не по имени"


def test_каждое_слово_отказа_выставляется_хотя_бы_одной_ветвью() -> None:
    params_tree = _module_tree(PARAMS_PATH)
    levels_tree = _module_tree(LEVELS_PATH)
    plan = (
        (params_tree, grid_params, grid_params.GRID_PARAM_REFUSALS),
        (params_tree, grid_params, grid_params.GRID_SETUP_REFUSALS),
        (levels_tree, grid_levels, grid_levels.GRID_LEVEL_REFUSALS),
        (levels_tree, grid_levels, grid_levels.GRID_LEVEL_SETUP_REFUSALS),
    )
    for tree, _module, words in plan:
        for word in words:
            usages = _refusal_word_usages(tree, word)
            assert usages >= 1, f"слово {word} не выставляется ни одной ветвью"


# --- 4. рода значений, источники, пары границ уровня -------------------------------------------


def test_рода_значений_и_источники_заперты_одним_перечнем() -> None:
    specs = grid_params.GRID_PARAM_SPECS
    assert len(grid_params.GRID_VALUE_KINDS) == GRID_VALUE_KINDS
    assert {spec.kind for spec in specs.values()} == set(grid_params.GRID_VALUE_KINDS)
    assert len(grid_params.GRID_VALUE_SOURCES) == GRID_VALUE_SOURCES
    used_sources = {spec.default_source for spec in specs.values()}
    declared = used_sources | {grid_params.SOURCE_DECLARED}
    assert declared == set(grid_params.GRID_VALUE_SOURCES)
    for kind in grid_params.GRID_VALUE_KINDS:
        assert any(spec.kind == kind for spec in specs.values())
    # посылка названной эквивалентности (`K0289`): шаг шага не уменьшается —
    # `step_growth` и `volume_mult` заперты полом 1.0, поэтому шаги levels.py
    # неубывающие и «минимальный шаг не первый» на достижимом домене не встречается
    assert specs["step_growth"].floor == __import__("decimal").Decimal("1.0")
    assert specs["volume_mult"].floor == __import__("decimal").Decimal("1.0")


def test_пары_границ_уровней_и_их_слова_совпадают_составом() -> None:
    assert len(grid_levels.GRID_LEVEL_BOUNDARIES) == GRID_LEVEL_BOUNDARIES
    words = grid_levels.GRID_LEVEL_BOUNDARY_WORDS
    assert len(words) == GRID_LEVEL_BOUNDARY_WORDS
    assert tuple(entry[0] for entry in grid_levels.GRID_LEVEL_BOUNDARIES) == words
    for entry in grid_levels.GRID_LEVEL_BOUNDARIES:
        assert len(entry) == 3
        assert entry[0]
        assert entry[1]
        assert entry[2]


def test_домены_соседей_выведены_одной_точкой_реестра() -> None:
    specs = grid_params.GRID_PARAM_SPECS
    assert specs["direction"].domain == grid_levels.GRID_SIDES
    assert len(grid_levels.GRID_SIDES) == GRID_SIDES
    assert specs["take_profit_mode"].domain == grid_levels.GRID_TAKE_PROFIT_MODES
    assert len(grid_levels.GRID_TAKE_PROFIT_MODES) == GRID_TAKE_PROFIT_MODES
    assert len(grid_levels.GRID_NORMALIZATION_DIRECTIONS) == GRID_NORMALIZATION_DIRECTIONS
    assert set(grid_levels.GRID_NORMALIZATION_DIRECTIONS) == {"down", "up"}
    assert specs["pause_rsi_low"].floor == grid_levels.GRID_RSI_FACT_FLOOR
    assert specs["pause_rsi_high"].ceiling == grid_levels.GRID_RSI_FACT_CEILING


def test_направление_нормализации_названо_инвариантом_четыре() -> None:
    section = _section(_read(TZ_GRID_PATH), "## 5.1 ", ("## 5.2 ",))
    assert "покупка — вниз" in section
    assert "продажа — вверх" in section


# --- 5. поверхности модулей двумя счётами и бочка ----------------------------------------------


def test_поверхности_двух_модулей_сверяются_двумя_независимыми_счётами() -> None:
    for path, module in ((PARAMS_PATH, grid_params), (LEVELS_PATH, grid_levels)):
        tree = _module_tree(path)
        literal = _all_literal(tree)
        assert len(literal) == len(set(literal)), path
        assert sorted(literal) == sorted(module.__all__)
        defs = _tree_public_names(tree)
        imports = _tree_import_names(tree)
        assert set(literal) <= defs | imports
        missing = {name for name in defs if name not in literal}
        assert not missing, (path, sorted(missing))
    assert (
        sum(len(_tree_public_names(_module_tree(path))) for path in SLICE_SOURCE_PATHS)
        == GRID_LAYER_PUBLIC_NAMES
    )


def test_бочка_пакета_равна_объединению_модульных_поверхностей() -> None:
    import packages.strategy_grid as barrel

    owners = (grid_params, grid_levels, grid_rules)
    union: set[str] = set()
    for module in owners:
        union |= set(module.__all__)
    barrel_tree = _module_tree(BARREL_PATH)
    literal = _all_literal(barrel_tree)
    withheld = union - set(literal)
    assert len(withheld) == GRID_BARREL_WITHHELD
    assert sorted(literal) == sorted(union)
    assert sorted(barrel.__all__) == sorted(union)
    for name in union:
        (owner,) = [module for module in owners if name in module.__all__]
        assert getattr(barrel, name) is getattr(owner, name), name


def test_значения_слов_совпадают_с_именами_кроме_закрытого_перечня_фраз() -> None:
    phrase_seen: set[str] = set()
    for module in (grid_params, grid_levels):
        for name in dir(module):
            if name.startswith("_"):
                continue
            value = getattr(module, name)
            if not isinstance(value, str):
                continue
            if not (name.startswith("GRID_") or name.startswith("SOURCE_")):
                continue
            if value == name:
                continue
            if name in PHRASE_VALUE_NAMES:
                phrase_seen.add(name)
            else:
                raise AssertionError(f"слово {name} названо значением не по имени")
    assert phrase_seen == set(PHRASE_VALUE_NAMES)
    assert len(PHRASE_VALUE_NAMES) == GRID_PHRASE_VALUES


# --- 6. слой без носителя значения, импорты закрыты, подавлений нет ----------------------------


def test_импорты_слоя_закрыты_перечнем_по_каждому_файлу() -> None:
    for path in SLICE_SOURCE_PATHS:
        tree = _module_tree(path)
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module if node.level == 0 else "." * node.level)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name)
        allowed = ALLOWED_IMPORT_ROOTS[path.name]
        assert roots <= allowed, (path.name, sorted(roots - allowed))
    assert (
        sum(len(_tree_import_names(_module_tree(path))) for path in SLICE_SOURCE_PATHS)
        == GRID_LAYER_IMPORT_NAMES
    )


def test_в_слое_нет_носителя_значения_сети_и_процессов() -> None:
    assert len(FORBIDDEN_LAYER_MARKS) == GRID_FORBIDDEN_LAYER_MARKS
    for path in SLICE_SOURCE_PATHS:
        source = _read(path)
        for mark in FORBIDDEN_LAYER_MARKS:
            assert mark not in source, (path.name, mark)


def test_ревизии_0019_и_отношения_grid_levels_не_заведено() -> None:
    versions = ROOT / "migrations" / "versions"
    assert not list(versions.glob("0019*.py"))
    for path in versions.glob("*.py"):
        assert "grid_levels" not in _read(path)
    assert not (ROOT / "packages" / "storage" / "grid_levels.py").exists()


def test_рода_отказов_одна_базовая_и_два_потомка_без_своего_рода_у_уровней() -> None:
    assert issubclass(grid_params.GridParamsDataError, grid_params.GridParamsError)
    assert issubclass(grid_params.GridParamsSetupError, grid_params.GridParamsError)
    assert grid_levels.__dict__["GridParamsDataError"] is grid_params.GridParamsDataError
    assert grid_levels.__dict__["GridParamsSetupError"] is grid_params.GridParamsSetupError
    tree = _module_tree(LEVELS_PATH)
    classes = {node.name for node in tree.body if isinstance(node, ast.ClassDef)}
    assert classes == {"GridLevel", "GridTable"}


def test_подавлений_в_файлах_среза_нет() -> None:
    files = list(SLICE_SOURCE_PATHS) + list(SLICE_TEST_PATHS) + [GATE_PATH]
    assert len(SLICE_SOURCE_PATHS) == GRID_SLICE_SOURCE_FILES
    assert len(SLICE_TEST_PATHS) == GRID_SLICE_TEST_FILES
    assert len(SUPPRESSION_MARKS) == GRID_SUPPRESSION_MARKS
    for path in files:
        source = _read(path)
        for mark in SUPPRESSION_MARKS:
            assert mark not in source, (path.name, mark)


def test_оффлайн_половина_ведётся_одним_эталоном_значений() -> None:
    rows_tree = _module_tree(GRID_ROWS_PATH)
    assert not any(
        isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
        for node in rows_tree.body
    )
    total = 0
    for path in UNIT_TEST_PATHS:
        source = _read(path)
        assert "tests.unit.grid_rows" in source or "from tests.unit import grid_rows" in source
        tree = _module_tree(path)
        total += sum(
            1
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
        )
    assert total == MIN_GRID_UNIT_TESTS


# --- 7. оформление: таблица границ читается из констант гейта в обе стороны --------------------


def _floor_values() -> dict[str, int]:
    gate_tree = _module_tree(GATE_PATH)
    values: dict[str, int] = {}
    for node in gate_tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            if name in GATE_FLOOR_NAMES and node.value is not None:
                values[name] = int(ast.literal_eval(node.value))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in GATE_FLOOR_NAMES:
                    values[target.id] = int(ast.literal_eval(node.value))
    assert set(values) == set(GATE_FLOOR_NAMES)
    return values


def _floor_table_rows() -> list[tuple[str, int]]:
    # строки таблицы границ оформления: пара «имя → число» без усечения клеток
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
        if name not in GATE_FLOOR_NAMES:
            continue
        body = cells[1].strip()
        numbers = _numbers(body)
        if not numbers:
            continue
        pairs.append((name, int(numbers[0])))
    return pairs


def _declared_floor_names() -> set[str]:
    # имена границ, объявленные целочисленными константами верхнего уровня файла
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
    return {
        name
        for name in names
        if name.isupper() or name.startswith("GRID_") or name.startswith("MIN_")
    }


def test_имена_границ_объявлены_в_файле_гейта_одним_закрытым_составом() -> None:
    declared = _declared_floor_names()
    assert declared == set(GATE_FLOOR_NAMES), (
        sorted(declared - set(GATE_FLOOR_NAMES)),
        sorted(set(GATE_FLOOR_NAMES) - declared),
    )
    assert len(declared) == GRID_GATE_FLOOR_DECLARED


def test_таблица_границ_оформления_держит_число_строк_без_дублей() -> None:
    rows = _floor_table_rows()
    assert len(rows) == GRID_GATE_FLOOR_TABLE_ROWS, len(rows)
    names = [name for name, _ in rows]
    assert len(names) == len(set(names)), sorted(names)
    assert set(names) == set(GATE_FLOOR_NAMES)


def test_границы_держатся_равенством_и_перечислены_закрытым_реестром() -> None:
    values = _floor_values()
    assert len(GATE_FLOOR_NAMES) == len(set(GATE_FLOOR_NAMES))
    assert len(values) == len(GATE_FLOOR_NAMES)
    live_counts = {
        "GRID_TZ_TABLE_ROWS": len(_tz_param_rows()),
        "GRID_ROW_NAMES": len(grid_params.GRID_TZ_ROW_NAMES),
        "GRID_CELL_NAMES": len(grid_params.GRID_TZ_CELL_NAMES),
        "GRID_UNROWED_NAMES": len(grid_params.GRID_UNROWED_NAMES),
        "GRID_SPECS_ROWS": len(grid_params.GRID_PARAM_SPECS),
        "GRID_VALUE_KINDS": len(grid_params.GRID_VALUE_KINDS),
        "GRID_VALUE_SOURCES": len(grid_params.GRID_VALUE_SOURCES),
        "GRID_RISK_LIMIT_PAIRS": len(grid_params.GRID_RISK_LIMIT_PAIRS),
        "GRID_TZ65_NAME_ALIASES": len(grid_params.GRID_TZ65_NAME_ALIASES),
        "GRID_RISK_CODE_PAIRS": len(grid_params.GRID_RISK_CODE_PAIRS),
        "GRID_HARD_CAPS": len(grid_params.GRID_HARD_CAPS),
        "GRID_UNMODELED_BOUNDARIES": len(grid_params.GRID_UNMODELED_BOUNDARIES),
        "GRID_PARAM_REFUSALS": len(grid_params.GRID_PARAM_REFUSALS),
        "GRID_PARAM_SETUP_REFUSALS": len(grid_params.GRID_SETUP_REFUSALS),
        "GRID_LEVEL_REFUSALS": len(grid_levels.GRID_LEVEL_REFUSALS),
        "GRID_LEVEL_SETUP_REFUSALS": len(grid_levels.GRID_LEVEL_SETUP_REFUSALS),
        "GRID_LEVEL_BOUNDARIES": len(grid_levels.GRID_LEVEL_BOUNDARIES),
        "GRID_LEVEL_BOUNDARY_WORDS": len(grid_levels.GRID_LEVEL_BOUNDARY_WORDS),
        "GRID_SIDES": len(grid_levels.GRID_SIDES),
        "GRID_TAKE_PROFIT_MODES": len(grid_levels.GRID_TAKE_PROFIT_MODES),
        "GRID_NORMALIZATION_DIRECTIONS": len(grid_levels.GRID_NORMALIZATION_DIRECTIONS),
        "GRID_PHRASE_VALUES": len(PHRASE_VALUE_NAMES),
        "GRID_BARREL_WITHHELD": 0,
        "GRID_SLICE_SOURCE_FILES": len(SLICE_SOURCE_PATHS),
        "GRID_SLICE_TEST_FILES": len(SLICE_TEST_PATHS),
        "MIN_GRID_UNIT_TESTS": sum(
            1
            for path in UNIT_TEST_PATHS
            for node in _module_tree(path).body
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
        ),
        "MIN_GATE_CHECKS": sum(
            1
            for node in _module_tree(GATE_PATH).body
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
        ),
        "MIN_GRID_PARAMS_ASSERTS": _assert_count(UNIT_TEST_PATHS[0]),
        "MIN_GRID_LEVELS_ASSERTS": _assert_count(UNIT_TEST_PATHS[1]),
        "MIN_GRID_GATE_ASSERTS": _assert_count(GATE_PATH),
        "MIN_REFUSAL_USAGE_TOTAL": sum(
            _refusal_word_usages(_module_tree(PARAMS_PATH), word)
            for word in grid_params.GRID_PARAM_REFUSALS + grid_params.GRID_SETUP_REFUSALS
        )
        + sum(
            _refusal_word_usages(_module_tree(LEVELS_PATH), word)
            for word in grid_levels.GRID_LEVEL_REFUSALS + grid_levels.GRID_LEVEL_SETUP_REFUSALS
        ),
        "MIN_SLICE_CALL_SITES": sum(
            1
            for node in ast.walk(_module_tree(LEVELS_PATH))
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "split_level_slices"
        ),
        "GRID_TZ51_ROWS": len(_tz_param_rows()),
        "GRID_TZ61_RULE_ITEMS": len(_tz_rule_items()),
        "GRID_TZ65_TABLE_ROWS": len(_tz_limit_rows()),
        "GRID_FORBIDDEN_LAYER_MARKS": len(FORBIDDEN_LAYER_MARKS),
        "GRID_SUPPRESSION_MARKS": len(SUPPRESSION_MARKS),
        "GRID_LAYER_IMPORT_NAMES": sum(
            len(_tree_import_names(_module_tree(path))) for path in SLICE_SOURCE_PATHS
        ),
        "GRID_LAYER_PUBLIC_NAMES": sum(
            len(_tree_public_names(_module_tree(path))) for path in SLICE_SOURCE_PATHS
        ),
        "GRID_PARAMS_UNIT_COMPARISONS": _compare_count(UNIT_TEST_PATHS[0]),
        "GRID_LEVELS_UNIT_COMPARISONS": _compare_count(UNIT_TEST_PATHS[1]),
        "GRID_GATE_COMPARISONS": _compare_count(GATE_PATH),
        "GRID_GATE_FLOOR_TABLE_ROWS": len(_floor_table_rows()),
        "GRID_GATE_FLOOR_DECLARED": len(_declared_floor_names()),
    }
    for name, declared in values.items():
        assert live_counts[name] == declared, name


def test_таблица_границ_оформления_сверяется_с_константами_гейта_в_обе_стороны() -> None:
    values = _floor_values()
    pairs = _floor_table_rows()
    assert len(pairs) == GRID_GATE_FLOOR_TABLE_ROWS, len(pairs)
    doc_values = dict(pairs)
    assert set(doc_values) == set(GATE_FLOOR_NAMES), (
        sorted(set(GATE_FLOOR_NAMES) - set(doc_values)),
        sorted(set(doc_values) - set(GATE_FLOOR_NAMES)),
    )
    for name, doc_value in doc_values.items():
        assert values[name] == doc_value, name


def test_оформление_называет_файлы_слоя_и_реестры_среза() -> None:
    doc = _read(ADR_PATH)
    for path in list(SLICE_SOURCE_PATHS) + list(SLICE_TEST_PATHS) + [GATE_PATH]:
        assert str(path.relative_to(ROOT)).replace("\\", "/") in doc, path
    for marker in (
        "GRID_TZ_ROW_NAMES",
        "GRID_UNROWED_NAMES",
        "GRID_RISK_LIMIT_PAIRS",
        "GRID_RISK_CODE_PAIRS",
        "GRID_HARD_CAPS",
        "GRID_UNMODELED_BOUNDARIES",
        "GRID_LEVEL_BOUNDARIES",
        "ADR-139",
    ):
        assert marker in doc, marker


def test_оффлайн_гейт_держит_число_своих_проверок_закрытым_реестром_границ() -> None:
    values = _floor_values()
    assert values["MIN_GATE_CHECKS"] == sum(
        1
        for node in _module_tree(GATE_PATH).body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    )
    # Второй независимый свидетель тех же чисел: снятие самой проверки границ или
    # оглушение её тела красит ЭТУ проверку, и наоборот (`ADR-138`, приём `I20009`).
    assert values["MIN_GRID_UNIT_TESTS"] == sum(
        1
        for path in UNIT_TEST_PATHS
        for node in _module_tree(path).body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    )
    assert values["MIN_GRID_PARAMS_ASSERTS"] == _assert_count(UNIT_TEST_PATHS[0])
    assert values["MIN_GRID_LEVELS_ASSERTS"] == _assert_count(UNIT_TEST_PATHS[1])
    assert values["MIN_GRID_GATE_ASSERTS"] == _assert_count(GATE_PATH)
    assert values["GRID_PARAMS_UNIT_COMPARISONS"] == _compare_count(UNIT_TEST_PATHS[0])
    assert values["GRID_LEVELS_UNIT_COMPARISONS"] == _compare_count(UNIT_TEST_PATHS[1])
    assert values["GRID_GATE_COMPARISONS"] == _compare_count(GATE_PATH)
    assert values["GRID_GATE_FLOOR_DECLARED"] == len(_declared_floor_names())
    assert values["GRID_GATE_FLOOR_TABLE_ROWS"] == len(_floor_table_rows())


def test_написания_источников_значения_заперты_литералами() -> None:
    """Четыре слова источника — литералы гейта: снятие слова или подмена красит проверку.

    Значения `SOURCE_*` не совпадают с именами (они в `PHRASE_VALUE_NAMES`), и прежняя
    сверка «значение = имя» их не касалась — теперь написания pinned отдельно.
    """
    writings = (
        grid_params.SOURCE_DECLARED,
        grid_params.SOURCE_TZ_DEFAULT,
        grid_params.SOURCE_DERIVED_DEFAULT,
        grid_params.SOURCE_OPERATOR_CONFIG,
    )
    assert writings == SOURCE_WRITINGS
    assert len(SOURCE_WRITINGS) == GRID_VALUE_SOURCES
