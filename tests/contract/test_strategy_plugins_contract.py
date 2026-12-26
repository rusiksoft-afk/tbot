"""Контракт слоя реестра плагинов, загрузчика источника и охранного окна импорта
(``packages/strategy_engine/plugins.py``, `ADR-140`, задача `T-402` срез `R3`).

Поведение — допуск, разбор протокола `§5.4`, статическую охрану исходника, окно
`sys.meta_path` и подъём модуля — держит `tests/unit/test_strategy_plugins_layer.py`.
Здесь проверяется то, что разъезжается молча:

* **поверхность модуля сверяется двумя независимыми счётами**: закрытый экспорт и обход
  верхнего уровня дерева; пять непромятых в экспорт имён названы закрытым перечнем (иначе
  снятие имени из `__all__` проходило бы незаметно — находка `ADR-131`);
* **слова отказа образуют один закрытый перечень** и делятся на два рода по основанию; у
  каждого слова есть ветвь-производитель (снятая ветвь красна, а не спрятана декларацией);
* **род неисправности ставит каждое слово дефекта данных**, а свёртка выбирает худшее
  состояние; третьего словаря о том же свойстве нет;
* **запреты статической охраны заперты пояснениями**: корень, атрибут и встроенное имя без
  причины — дефект перечня; четыре корня, названных `TZ §5.4` прямо, обязаны остаться
  названными текстом ТЗ в обе стороны;
* **шесть корней дерева кода** запрещены плагину, кроме названного исключения `tests`:
  разница заперта составом, а не молчанием;
* **носитель не тянет сеть, базу, брокера, журнал и файловые пути**, а охранное окно — один
  класс-искатель, который только отсекает и ничего не загружает;
* **оффлайн-половина считается двумя счётами и не глушится**, живая половина не изображается,
  а границы среза читаются таблицей `ADR-140` в обе стороны без литералов в проверке.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Final

import pytest

from packages.strategy_engine import plugins
from tests.paths import ROOT

PLUGINS_SOURCE: Final = ROOT / "packages" / "strategy_engine" / "plugins.py"
LAYER_TESTS: Final = ROOT / "tests" / "unit" / "test_strategy_plugins_layer.py"
ADR_140: Final = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-140-strategy-plugin-registry-loader-import-guard-and-tz-54-read-gate.md"
)
TZ_05: Final = ROOT / "docs" / "tz" / "05-strategies.md"
TZ_04: Final = ROOT / "docs" / "tz" / "04-data-model.md"
AGENTS: Final = ROOT / "AGENTS.md"

# === FLOOR BEGIN (переснимаются тем же коммитом, что и таблица ADR-141) ==========

MIN_PLUGIN_CMP_ROWS_141: Final = 422
MIN_PLUGIN_BOOL_ROWS_141: Final = 69
MIN_PLUGIN_CONT_ROWS_141: Final = 614
MIN_PLUGIN_CALL_ROWS_141: Final = 888
MIN_PLUGIN_WORD_PIN_ROWS_141: Final = 48
MIN_PLUGIN_FUNC_SHAPE_ROWS_141: Final = 203
MIN_PLUGIN_ASSERT_TEXT_ROWS_141: Final = 333
MIN_PLUGIN_COMPOUND_ROWS_141: Final = 348
MIN_PLUGIN_ADR141_ROWS: Final = 37
MIN_PLUGIN_GATE_CHECKS_141: Final = 36
MIN_PLUGIN_GATE_ASSERTS_141: Final = 150
MIN_PLUGIN_VACUOUS_WITHS_141: Final = 3
MAX_PLUGIN_STUNNED_FOUND_141: Final = 0

# === FLOOR END ====================================================================


# --- границы этого среза ---------------------------------------------------------------

MIN_PLUGIN_ALL_NAMES: Final = 124
MIN_PLUGIN_UNEXPORTED_NAMES: Final = 6
MIN_PLUGIN_ALL_WORDS: Final = 31
MIN_PLUGIN_DATA_WORDS: Final = 18
MIN_PLUGIN_SETUP_WORDS: Final = 13
MIN_PLUGIN_FAULT_WORDS: Final = 18
MIN_PLUGIN_FORBIDDEN_ROOTS: Final = 31
MIN_PLUGIN_FORBIDDEN_MEMBERS: Final = 12
MIN_PLUGIN_FORBIDDEN_BUILTINS: Final = 15
MIN_PLUGIN_TZ_NAMED_ROOTS: Final = 4
MIN_PLUGIN_TZ_KIND_ANCHORS: Final = 3
MIN_PLUGIN_CODE_TREE_ROOTS: Final = 6
MIN_PLUGIN_CODE_ROOTS_UNFORBIDDEN: Final = 1
MIN_PLUGIN_CARRIER_IMPORT_ROOTS: Final = 13
MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS: Final = 11
MIN_PLUGIN_PROTOCOL_MEMBERS: Final = 7
MIN_PLUGIN_STATES: Final = 3
MIN_PLUGIN_CLASSES: Final = 2
MIN_PLUGIN_ADMISSION_VERDICTS: Final = 2
MIN_PLUGIN_FAULT_STATES: Final = 2
MIN_PLUGIN_SOURCE_RAISES: Final = 64
MIN_PLUGIN_SOURCE_FUNCTIONS: Final = 50
MIN_PLUGIN_LAYER_CHECKS: Final = 30
MIN_PLUGIN_LAYER_ASSERTS: Final = 177
MIN_PLUGIN_LAYER_CLASSES: Final = 7
MIN_PLUGIN_LAYER_SOURCE_WRITES: Final = 3
MIN_PLUGIN_TZ_ANCHOR_CASES: Final = 10
MIN_PLUGIN_SOURCE_BANNED_CASES: Final = 42
MIN_PLUGIN_ID_BOUNDARY_CASES: Final = 4
MIN_ADR_140_MARKERS: Final = 8
MAX_PLUGIN_SUPPRESSIONS: Final = 0
MAX_PLUGIN_DYNAMIC_CALLS: Final = 0
MAX_PLUGIN_LIVE_TEST_FILES: Final = 0


#: Имена встроенных функций, чей вызов превращает охрану исходника в обход самой себя.
#: Имена, а не написания со скобкой: `re.compile(` в носителе законен, а вызов самого
#: `compile(` — нет; поэтому охота идёт по именам вызова из дерева, а не по тексту.
DYNAMIC_CALL_NAMES: Final = ("open", "exec", "eval", "compile", "__import__")
MIN_DYNAMIC_CALL_NAMES: Final = 5

#: Тексты ТЗ, которые читает носитель: `TZ §5.3`/`TZ §5.4` — в 05, домен `strategies.kind`
#: со списком `'grid','ta','plugin:<id>'` — в `TZ §4.7`, то есть в 04.
PLUGIN_TZ_CORPUSES: Final = (TZ_05, TZ_04)
MIN_PLUGIN_TZ_CORPUSES: Final = 2

#: Методы искателя охраны: каталог окна передаётся конструктором, отсекает — `find_spec`.
#: Ни `exec_module`, ни `create_module` у искателя не заведено намеренно.
FINDER_METHOD_NAMES: Final = ("__init__", "find_spec")
MIN_PLUGIN_FINDER_METHODS: Final = 2

#: Ровно одна точка, где носитель по-настоящему загружает модуль, — глагол загрузчика после
#: статического разбора и внутри охранного окна. У искателя такой точки нет намеренно.
MIN_PLUGIN_EXEC_MODULE_CALLS: Final = 1

#: Запрещённые атрибуты объекта: закрытый состав (в нём есть и не-dunder имя).
FORBIDDEN_MEMBER_NAMES: Final = (
    "__subclasses__",
    "__globals__",
    "__class__",
    "__bases__",
    "__mro__",
    "__dict__",
    "__code__",
    "__reduce__",
    "__builtins__",
    "__loader__",
    "__spec__",
    "func_globals",
)

#: Рода значений `strategies.kind`, которые слой умеет выдерживать.
PLUGIN_CLASS_VALUES: Final = ("built_in", "plugin")

#: Пары «набор отказов → худшее состояние» для свёртки: состав заперт, а не выбран на глаз.
PLUGIN_PROBE_DRAFT_WORDS: Final = (
    plugins.PLUGIN_ID_UNREGISTERED,
    plugins.PLUGIN_CANDIDATE_MISSING,
)
PLUGIN_PROBE_ERROR_WORDS: Final = (
    plugins.PLUGIN_PROTOCOL_ARITY,
    plugins.PLUGIN_MODULE_FORM,
)
WORST_STATE_PROBES: Final = (
    (PLUGIN_PROBE_DRAFT_WORDS, plugins.PLUGIN_FAULT_STATE_DRAFT),
    (PLUGIN_PROBE_ERROR_WORDS, plugins.PLUGIN_FAULT_STATE_ERROR),
)
MIN_WORST_STATE_PROBES: Final = 2

#: Длина каждого зонда пары «слова → худшее состояние»: второй счёт на снятие элемента.
MIN_PLUGIN_PROBE_WORDS_141: Final = 2

#: Таблица границ `ADR-140`; границы перечислены именами, литералы в кортеже запрещены.
FLOOR_FORMS_140: Final = (
    MIN_PLUGIN_ALL_NAMES,
    MIN_PLUGIN_UNEXPORTED_NAMES,
    MIN_PLUGIN_ALL_WORDS,
    MIN_PLUGIN_DATA_WORDS,
    MIN_PLUGIN_SETUP_WORDS,
    MIN_PLUGIN_FAULT_WORDS,
    MIN_PLUGIN_FORBIDDEN_ROOTS,
    MIN_PLUGIN_FORBIDDEN_MEMBERS,
    MIN_PLUGIN_FORBIDDEN_BUILTINS,
    MIN_PLUGIN_TZ_NAMED_ROOTS,
    MIN_PLUGIN_TZ_KIND_ANCHORS,
    MIN_PLUGIN_CODE_TREE_ROOTS,
    MIN_PLUGIN_CODE_ROOTS_UNFORBIDDEN,
    MIN_PLUGIN_CARRIER_IMPORT_ROOTS,
    MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS,
    MIN_PLUGIN_PROTOCOL_MEMBERS,
    MIN_PLUGIN_STATES,
    MIN_PLUGIN_CLASSES,
    MIN_PLUGIN_ADMISSION_VERDICTS,
    MIN_PLUGIN_FAULT_STATES,
    MIN_PLUGIN_SOURCE_RAISES,
    MIN_PLUGIN_SOURCE_FUNCTIONS,
    MIN_PLUGIN_LAYER_CHECKS,
    MIN_PLUGIN_LAYER_ASSERTS,
    MIN_PLUGIN_LAYER_CLASSES,
    MIN_PLUGIN_LAYER_SOURCE_WRITES,
    MIN_PLUGIN_TZ_ANCHOR_CASES,
    MIN_PLUGIN_SOURCE_BANNED_CASES,
    MIN_PLUGIN_ID_BOUNDARY_CASES,
    MIN_PLUGIN_EXEC_MODULE_CALLS,
    MIN_PLUGIN_FINDER_METHODS,
    MIN_PLUGIN_TZ_CORPUSES,
    MIN_DYNAMIC_CALL_NAMES,
    MIN_WORST_STATE_PROBES,
    MIN_ADR_140_MARKERS,
    MAX_PLUGIN_SUPPRESSIONS,
    MAX_PLUGIN_DYNAMIC_CALLS,
    MAX_PLUGIN_LIVE_TEST_FILES,
    MIN_PLUGIN_CMP_ROWS_141,
    MIN_PLUGIN_BOOL_ROWS_141,
    MIN_PLUGIN_CONT_ROWS_141,
    MIN_PLUGIN_CALL_ROWS_141,
    MIN_PLUGIN_WORD_PIN_ROWS_141,
    MIN_PLUGIN_FUNC_SHAPE_ROWS_141,
    MIN_PLUGIN_ASSERT_TEXT_ROWS_141,
    MIN_PLUGIN_COMPOUND_ROWS_141,
    MIN_PLUGIN_ADR141_ROWS,
    MIN_PLUGIN_GATE_CHECKS_141,
    MIN_PLUGIN_GATE_ASSERTS_141,
    MIN_PLUGIN_VACUOUS_WITHS_141,
    MAX_PLUGIN_STUNNED_FOUND_141,
)

#: Публичные имена верхнего уровня, которые **не** входят в `__all__`. Каждое названо
#: `ADR-140` разделом 5: две границы носителя и два перечня корней не входят в поверхность
#: намеренно, корень драйвера базы — часть закрытого запрета импортов и наружу потребителю
#: не нужен, а глагол списка разрешений остаётся внутренним для окна охраны.
UNEXPORTED_PUBLIC_NAMES: Final = frozenset(
    {
        "MIN_PLUGIN_CARRIER_IMPORT_ROOTS",
        "MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS",
        "PLUGIN_CARRIER_IMPORT_ROOTS",
        "PLUGIN_DB_DRIVER_ROOT",
        "PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS",
        "plugin_guard_allowed_names",
    }
)

#: Основания, которые оформление обязано назвать: прочтения ТЗ и принятые оформления.
ADR_140_MARKER_TOKENS: Final = (
    "`TZ §5.4`",
    "`TZ §5.3`",
    "ADR-091",
    "ADR-095",
    "ADR-139",
    "ADR-087",
    "ADR-058",
    "ADR-098",
)

#: Корни, которых у носителя быть не может: сеть, процесс, база, брокер, журнал, пути.
CARRIER_BANNED_IMPORT_ROOTS: Final = frozenset(
    {
        "socket",
        "http",
        "urllib",
        "requests",
        "grpc",
        "subprocess",
        "psycopg",
        "sqlite3",
        "storage",
        "identity",
        "broker_gateway",
        "order_executor",
        "tempfile",
        "shutil",
        "journal",
    }
)


def _token(*parts: str) -> str:
    """Написание собирается из частей: гейт не находит собственные написания в своём тексте."""
    return "".join(parts)


#: Что считается заглушкой в файлах среза. Каждое написание собрано из частей, иначе контроль
#: находил бы сам себя (находка первого живого прогона этого среза): в прозе и докстрингах
#: этих написаний не называется.
SUPPRESSION_TOKENS: Final = (
    _token("no", "qa"),
    _token("pragma:", " no cover"),
    _token("type:", " ignore"),
    _token("#", " n", "osec"),
    _token("pytest.", "skip"),
    _token("x", "fail"),
    _token("assert", " True"),
)

#: Порядок и роды семи членов протокола `StrategyV1` (`TZ §5.4`).
PROTOCOL_MEMBER_SHAPES: Final = (
    ("name", "attribute", None, 0, None),
    ("params_schema", "attribute", None, 0, None),
    ("validate", "method", "params", 1, None),
    ("on_candles", "method", "batch", 1, None),
    ("on_order_event", "method", "ev", 1, None),
    ("on_position", "method", "ev", 1, None),
    ("decide", "method", "ctx", 1, "list[Action]"),
)

ADR_BOUNDARY_SECTION: Final = "Границы этого среза"
FLOOR_NAME_RE: Final = re.compile(r"[A-Z][A-Z0-9_]{2,}")
TEST_NAME_RE: Final = re.compile(r"`(test_[A-Za-z0-9_а-яёА-ЯЁ]+)`")


# --- чтение исходников, ТЗ и оформления ------------------------------------------------


def plugins_source() -> str:
    return PLUGINS_SOURCE.read_text(encoding="utf-8")


def plugins_tree() -> ast.Module:
    return ast.parse(plugins_source(), filename=str(PLUGINS_SOURCE))


def layer_tree() -> ast.Module:
    return ast.parse(LAYER_TESTS.read_text(encoding="utf-8"), filename=str(LAYER_TESTS))


def top_level_public_names(tree: ast.Module) -> set[str]:
    """Второй счёт поверхности: имена верхнего уровня дерева без ведущего подчёркивания."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            if not node.name.startswith("_"):
                names.add(node.name)
        elif isinstance(node, ast.Assign):
            names |= {
                target.id
                for target in node.targets
                if isinstance(target, ast.Name) and not target.id.startswith("_")
            }
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and not node.target.id.startswith("_")
        ):
            names.add(node.target.id)
    return names


def import_roots(tree: ast.Module) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def gate_floor_names() -> set[str]:
    """Имена границ, перечисленные кортежем `FLOOR_FORMS_140` (AST, без литералов).

    Объявление читается в обеих формах: без аннотации и с `: Final`.
    """
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    for node in tree.body:
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            targets: list[ast.expr] = list(node.targets)
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
            value = node.value
        else:
            continue
        named = any(isinstance(t, ast.Name) and t.id == "FLOOR_FORMS_140" for t in targets)
        if not named:
            continue
        if value is None or not isinstance(value, ast.Tuple):
            raise AssertionError("FLOOR_FORMS_140 обязан быть кортежем")
        names = {element.id for element in value.elts if isinstance(element, ast.Name)}
        if len(names) != len(value.elts):
            raise AssertionError("граница в FLOOR_FORMS_140 записана литералом")
        return names
    raise AssertionError("в этом файле нет кортежа FLOOR_FORMS_140")


def gate_floor_values() -> dict[str, int]:
    return {name: int(globals()[name]) for name in gate_floor_names()}


def layer_floor_value(name: str) -> int:
    """Число этой границы из константы оффлайн-половине (сверка двух держателей)."""
    for node in layer_tree().body:
        if not isinstance(node, ast.Assign | ast.AnnAssign):
            continue
        targets: list[ast.expr] = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id == name:
                value = node.value
                if isinstance(value, ast.Constant) and isinstance(value.value, int):
                    return value.value
    raise AssertionError(f"в оффлайн-половине нет границы `{name}`")


def adr_text() -> str:
    return ADR_140.read_text(encoding="utf-8")


def adr_boundary_section_lines() -> list[str]:
    lines = adr_text().splitlines()
    start: int | None = None
    for number, line in enumerate(lines):
        if line.startswith("## ") and ADR_BOUNDARY_SECTION in line:
            start = number + 1
            break
    if start is None:
        raise AssertionError(f"в оформлении нет раздела `{ADR_BOUNDARY_SECTION}` с таблицей границ")
    for number in range(start, len(lines)):
        if lines[number].startswith("## "):
            return lines[start:number]
    return lines[start:]


def adr_boundary_rows() -> dict[str, int]:
    rows: dict[str, int] = {}
    for line in adr_boundary_section_lines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        name = cells[0].strip("`")
        if not FLOOR_NAME_RE.fullmatch(name):
            continue
        try:
            rows[name] = int(cells[1])
        except ValueError:
            continue
    return rows


def tz_text() -> str:
    """Оба текста ТЗ одним чтением: `§5.3`/`§5.4` и домен `strategies.kind`."""
    return "\n".join(path.read_text(encoding="utf-8") for path in PLUGIN_TZ_CORPUSES)


# --- проверки --------------------------------------------------------------------------


def test_поверхность_модуля_сверяется_двумя_независимыми_счётами() -> None:
    """Закрытый экспорт и обход верхнего уровня дерева сходятся с названным списком."""
    exported = list(plugins.__all__)
    assert len(exported) == MIN_PLUGIN_ALL_NAMES
    assert len(set(exported)) == len(exported), "в `__all__` появились дубли имени"
    public = top_level_public_names(plugins_tree())
    assert public == set(exported) | UNEXPORTED_PUBLIC_NAMES, (
        "поверхность разошлась с деревом: "
        f"в дереве без экспорта {sorted(public - set(exported))}, "
        f"в экспорте без дерева {sorted(set(exported) - public)}"
    )
    assert len(UNEXPORTED_PUBLIC_NAMES) == MIN_PLUGIN_UNEXPORTED_NAMES
    assert not (set(exported) & UNEXPORTED_PUBLIC_NAMES)
    assert exported == sorted(exported), "`__all__` перестал быть отсортированным"
    assert "plugin_import_guard" in exported


def test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты() -> None:
    """Ни одного имени без объявления; классы, глаголы и константы считаются отдельно."""
    missing = [name for name in plugins.__all__ if not hasattr(plugins, name)]
    assert not missing, f"в `__all__` имена без объявления: {missing}"
    classes = [name for name in plugins.__all__ if isinstance(getattr(plugins, name), type)]
    functions = [
        name
        for name in plugins.__all__
        if callable(getattr(plugins, name)) and not isinstance(getattr(plugins, name), type)
    ]
    constants = [
        name
        for name in plugins.__all__
        if not callable(getattr(plugins, name)) and not isinstance(getattr(plugins, name), type)
    ]
    assert len(classes) == 6, f"число классов поверхности переснято молча: {sorted(classes)}"
    assert len(functions) == 31, f"число глаголов поверхности переснято молча: {sorted(functions)}"
    assert len(constants) == 87, f"число констант поверхности переснято молча: {sorted(constants)}"
    assert len(classes) + len(functions) + len(constants) == MIN_PLUGIN_ALL_NAMES


def test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам() -> None:
    """Два рода отказа не пересекаются, а их объединение — ровно закрытый перечень."""
    data, setup, total = (
        set(plugins.PLUGIN_DATA_WORDS),
        set(plugins.PLUGIN_SETUP_WORDS),
        set(plugins.PLUGIN_ALL_WORDS),
    )
    assert len(total) == MIN_PLUGIN_ALL_WORDS == plugins.MIN_PLUGIN_REFUSAL_WORDS
    assert len(data) == MIN_PLUGIN_DATA_WORDS == plugins.MIN_PLUGIN_DATA_WORDS
    assert len(setup) == MIN_PLUGIN_SETUP_WORDS == plugins.MIN_PLUGIN_SETUP_WORDS
    assert not (data & setup), "роды отказа разошлись: одно слово у двух оснований"
    assert total == data | setup, "объединение родов не совпало с закрытым перечнем"
    for word in total:
        assert getattr(plugins, word) == word, f"слово `{word}` разошлось со своим именем"


def test_каждое_слово_произносится_ветвью_а_не_только_объявлено() -> None:
    """Слово, которое не выставляет ни одна ветвь, — дефект перечня (приём `ADR-113`)."""
    source = plugins_source()
    declared_only = [word for word in plugins.PLUGIN_ALL_WORDS if source.count(word) < 2]
    assert not declared_only, f"слова без ветви-производителя: {declared_only}"
    tree = plugins_tree()
    assert sum(1 for node in ast.walk(tree) if isinstance(node, ast.Raise)) == (
        MIN_PLUGIN_SOURCE_RAISES
    )
    assert (
        sum(1 for node in tree.body if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef))
        == MIN_PLUGIN_SOURCE_FUNCTIONS
    )


def test_род_неисправности_ставит_каждое_слово_дефекта_данных() -> None:
    """Каждому слову дефекта данных соответствует ровно одно состояние; третьего словаря нет."""
    mapping = dict(plugins.PLUGIN_FAULT_STATE_BY_WORD)
    assert len(mapping) == MIN_PLUGIN_FAULT_WORDS
    assert set(mapping) == set(plugins.PLUGIN_DATA_WORDS)
    assert set(mapping.values()) == set(plugins.PLUGIN_FAULT_STATES)
    assert len(plugins.PLUGIN_FAULT_STATES) == MIN_PLUGIN_FAULT_STATES
    strict = dict(plugins.PLUGIN_FAULT_STATE_STRICTNESS)
    assert set(strict) == set(plugins.PLUGIN_STATES)
    assert len(plugins.PLUGIN_STATES) == MIN_PLUGIN_STATES
    assert strict["admitted_ok"] < strict["draft"] < strict["error"]


def test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту() -> None:
    """Поведение свёртки: худшее по строгости, пустой набор и чужое слово — отказ."""
    for words, expected in WORST_STATE_PROBES:
        assert plugins.worst_state(words) == expected, (words, expected)
    assert len(WORST_STATE_PROBES) == MIN_WORST_STATE_PROBES
    assert len({plugins.PLUGIN_FAULT_STATE_DRAFT, plugins.PLUGIN_FAULT_STATE_ERROR}) == 2
    mixed = (*PLUGIN_PROBE_DRAFT_WORDS, *PLUGIN_PROBE_ERROR_WORDS)
    assert plugins.worst_state(mixed) == plugins.PLUGIN_FAULT_STATE_ERROR
    assert plugins.worst_state(tuple(reversed(mixed))) == plugins.PLUGIN_FAULT_STATE_ERROR
    with pytest.raises(plugins.PluginSetupError):
        plugins.worst_state(())
    with pytest.raises(plugins.PluginSetupError):
        plugins.worst_state(("не_то_слово",))


def test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются() -> None:
    """Снятие элемента из зонда краснеет: длина каждой пары и непересечение слов."""
    assert len(PLUGIN_PROBE_DRAFT_WORDS) == MIN_PLUGIN_PROBE_WORDS_141
    assert len(PLUGIN_PROBE_ERROR_WORDS) == MIN_PLUGIN_PROBE_WORDS_141
    assert len({*PLUGIN_PROBE_DRAFT_WORDS, *PLUGIN_PROBE_ERROR_WORDS}) == (
        2 * MIN_PLUGIN_PROBE_WORDS_141
    )
    for pair, _expected in WORST_STATE_PROBES:
        assert len(pair) == MIN_PLUGIN_PROBE_WORDS_141
    assert set(PLUGIN_PROBE_DRAFT_WORDS).isdisjoint(PLUGIN_PROBE_ERROR_WORDS)


def test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка() -> None:
    """Дефект данных и ошибочное обращение — разные основания, третьего способа нет."""
    data, setup = plugins.PluginDataError, plugins.PluginSetupError
    assert not issubclass(data, setup)
    assert not issubclass(setup, data)
    assert [base.__name__ for base in data.__bases__] == ["ValueError"]
    assert [base.__name__ for base in setup.__bases__] == ["RuntimeError"]
    assert set(plugins.PLUGIN_CLASSES) == set(PLUGIN_CLASS_VALUES)
    assert len(plugins.PLUGIN_CLASSES) == MIN_PLUGIN_CLASSES
    assert set(plugins.PLUGIN_ADMISSION_VERDICTS) == {"admitted", "not_admitted"}
    assert len(plugins.PLUGIN_ADMISSION_VERDICTS) == MIN_PLUGIN_ADMISSION_VERDICTS


def test_запреты_статической_охраны_заперты_пояснениями() -> None:
    """Корень, атрибут и встроенное имя обязаны называть причину, а не стоять пустотой."""
    roots = dict(plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS)
    members = dict(plugins.PLUGIN_SOURCE_FORBIDDEN_MEMBERS)
    builtins = dict(plugins.PLUGIN_SOURCE_FORBIDDEN_BUILTINS)
    assert len(roots) == MIN_PLUGIN_FORBIDDEN_ROOTS == plugins.MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS
    assert len(members) == MIN_PLUGIN_FORBIDDEN_MEMBERS
    assert len(builtins) == MIN_PLUGIN_FORBIDDEN_BUILTINS
    for table, label in ((roots, "корень"), (members, "атрибут"), (builtins, "имя")):
        for key, reason in table.items():
            assert reason.strip(), f"у запрещённого {label} `{key}` нет причины"
    assert not (set(members) & set(builtins)), "атрибут и встроенное имя записаны дважды"
    assert set(members) == set(
        FORBIDDEN_MEMBER_NAMES
    ), "состав запрещённых атрибутов разъехался относительно закрытого реестра гейта"
    assert len(FORBIDDEN_MEMBER_NAMES) == MIN_PLUGIN_FORBIDDEN_MEMBERS
    for name in ("__subclasses__", "__globals__", "__mro__", "__class__"):
        assert name in members, f"атрибут `{name}` выпал из перечня"
    for name in ("exec", "eval", "open", "__import__", "globals", "getattr"):
        assert name in builtins, f"встроенное имя `{name}` выпало из перечня"


def test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны() -> None:
    """`TZ §5.4` называет четыре модуля прямо: перечень и текст обязаны сойтись."""
    named = set(plugins.PLUGIN_TZ_NAMED_ROOTS)
    assert len(named) == MIN_PLUGIN_TZ_NAMED_ROOTS == plugins.MIN_PLUGIN_TZ_NAMED_ROOTS
    text = tz_text()
    for root in named:
        assert f"`{root}`" in text, f"`TZ §5.4` перестал называть корень `{root}` прямо"
        assert root in plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS
        reason = plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS[root]
        assert reason.startswith(
            plugins.PLUGIN_TZ_NAMED_REASON
        ), f"пояснение корня `{root}` перестало называть прямой запрет ТЗ: {reason}"
    for anchor in plugins.PLUGIN_TZ_KIND_ANCHORS:
        assert anchor in text, f"якорь `§5.3`/`§5.4` `{anchor}` пропал из текста ТЗ"
    assert len(plugins.PLUGIN_TZ_KIND_ANCHORS) == MIN_PLUGIN_TZ_KIND_ANCHORS


def test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением() -> None:
    """Шесть корней дерева кода запрещены плагину, кроме названного `tests`."""
    roots = dict(plugins.PLUGIN_CODE_TREE_ROOTS)
    assert len(roots) == MIN_PLUGIN_CODE_TREE_ROOTS == plugins.MIN_PLUGIN_CODE_TREE_ROOTS
    for key, reason in roots.items():
        assert reason.strip(), f"у корня дерева кода `{key}` нет пояснения"
    difference = set(roots) - set(plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS)
    assert difference == {"tests"}, (
        f"разница корней дерева кода и запрета разошлась: {sorted(difference)} — "
        "исключение `tests` держится только отсутствием проверок в боевом образе"
    )
    assert len(difference) == MIN_PLUGIN_CODE_ROOTS_UNFORBIDDEN
    for key in ("packages", "apps", "migrations", "deploy", "scripts"):
        assert key in roots, f"корень `{key}` выпал из словаря объяснений"
        assert key in plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS, key


def test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка() -> None:
    """Хвост 3…63 и потолок 70 держит сама грамматика, а не проверка длины в слое."""
    cases = (("ab", False), ("abc", True), ("x" * 63, True), ("x" * 64, False))
    assert len(cases) == MIN_PLUGIN_ID_BOUNDARY_CASES
    assert plugins.PLUGIN_ID_TAIL_MIN_CHARS == 3
    assert plugins.PLUGIN_ID_TAIL_MAX_CHARS == 63
    assert plugins.PLUGIN_ID_MAX_CHARS == 70
    assert (
        len(plugins.PLUGIN_ID_PREFIX) + plugins.PLUGIN_ID_TAIL_MAX_CHARS
        == plugins.PLUGIN_ID_MAX_CHARS
    )
    for tail, expected in cases:
        plugin_id = plugins.PLUGIN_ID_PREFIX + tail
        assert plugins.plugin_id_matches_grammar(plugin_id) is expected, tail
        assert (len(plugin_id) <= plugins.PLUGIN_ID_MAX_CHARS) is (tail != "x" * 64), tail
    assert plugins.PLUGIN_ID_PREFIX == "plugin:"


def test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути() -> None:
    """Импорты носителя — закрытый перечень; запрещённых корней и динамических вызовов ноль."""
    roots = import_roots(plugins_tree())
    allowed = set(plugins.PLUGIN_CARRIER_IMPORT_ROOTS)
    assert len(allowed) == MIN_PLUGIN_CARRIER_IMPORT_ROOTS
    assert roots <= allowed, f"у носителя появились импорты вне перечня: {sorted(roots - allowed)}"
    banned = roots & CARRIER_BANNED_IMPORT_ROOTS
    assert not banned, f"носитель тянет запрещённые корни: {sorted(banned)}"
    source = plugins_source()
    called = {
        node.func.id
        for node in ast.walk(plugins_tree())
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    hits = sorted(called & set(DYNAMIC_CALL_NAMES))
    assert not hits, f"в носителе появились вызовы встроенных имён: {hits}"
    assert len(DYNAMIC_CALL_NAMES) == MIN_DYNAMIC_CALL_NAMES
    assert set(DYNAMIC_CALL_NAMES) <= set(plugins.PLUGIN_SOURCE_FORBIDDEN_BUILTINS)
    assert (
        "re.compile(" in source
    ), "единственный законный compile в носителе пропал: текстовая половина сверки мертва"
    assert MAX_PLUGIN_DYNAMIC_CALLS == 0


def test_охранное_окно_один_искатель_который_только_отсекает() -> None:
    """Окно импорта — один класс-искатель без `exec_module`: он не загружает, а отсекает."""
    tree = plugins_tree()
    source = plugins_source()
    finders = [
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef)
        and any(
            isinstance(method, ast.FunctionDef) and method.name == "find_spec"
            for method in node.body
        )
    ]
    assert len(finders) == 1, f"искателей охраны стало {len(finders)}"
    methods = {method.name for method in finders[0].body if isinstance(method, ast.FunctionDef)}
    assert methods == set(
        FINDER_METHOD_NAMES
    ), f"методы искателя охраны разъехались: {sorted(methods)}"
    assert len(FINDER_METHOD_NAMES) == MIN_PLUGIN_FINDER_METHODS
    init_args = [
        arg.arg
        for node in finders[0].body
        if isinstance(node, ast.FunctionDef) and node.name == "__init__"
        for arg in node.args.args
    ]
    assert init_args == [
        "self",
        "source_dir",
    ], f"окно охраны перестаёт передаваться искателю конструктором: {init_args}"
    loader_methods = [
        f"{cls.name}.{method.name}"
        for cls in tree.body
        if isinstance(cls, ast.ClassDef)
        for method in cls.body
        if isinstance(method, ast.FunctionDef) and method.name in ("exec_module", "create_module")
    ]
    assert (
        not loader_methods
    ), f"у класса появилась загрузка модуля — окно охраны перестаёт отсекать: {loader_methods}"
    exec_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "exec_module"
    ]
    assert (
        len(exec_calls) == MIN_PLUGIN_EXEC_MODULE_CALLS
    ), f"точек загрузки модуля в носителе {len(exec_calls)} — ровно один глагол загрузчика"
    assert plugins.PLUGIN_FINDER_MARK in source
    assert "sys.meta_path" in source
    assert "sys.modules" in source
    allowed = set(plugins.PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS)
    forbidden = set(plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS)
    assert len(allowed) == MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS
    assert not (
        allowed & forbidden
    ), f"разрешённые стандартные корни пересеклись с запрещёнными: {sorted(allowed & forbidden)}"


def test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов() -> None:
    """Разбор живого текста ТЗ не отказывает; состав протокола заперт именем, родом и арностью."""
    text = tz_text()
    assert plugins.plugin_tz_anchor_words(text) == ()
    plugins.require_tz_anchors(text)
    members = dict(plugins.PLUGIN_PROTOCOL_MEMBERS)
    assert len(members) == MIN_PLUGIN_PROTOCOL_MEMBERS == plugins.MIN_PLUGIN_PROTOCOL_MEMBERS
    assert tuple(members) == tuple(shape[0] for shape in PROTOCOL_MEMBER_SHAPES)
    for shape in PROTOCOL_MEMBER_SHAPES:
        member = members[shape[0]]
        assert (member.name, member.kind, member.arg, member.arity, member.returns) == shape, shape
    assert plugins.PLUGIN_PROTOCOL_VERSION in text
    assert plugins.PLUGIN_PROTOCOL_RETURN_TZ_MARK in text
    assert set(plugins.PLUGIN_UNCARRIED_KINDS) <= {"grid", "ta"}


def test_оффлайн_половина_считается_двумя_счётами_и_не_глушится() -> None:
    """Число проверок и утверждений оффлайн-половины — держатели, а не проза."""
    tree = layer_tree()
    checks = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]
    assert len(checks) == MIN_PLUGIN_LAYER_CHECKS
    asserts = sum(1 for check in checks for node in ast.walk(check) if isinstance(node, ast.Assert))
    assert asserts == MIN_PLUGIN_LAYER_ASSERTS
    classes = {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}
    assert (
        len(classes) == MIN_PLUGIN_LAYER_CLASSES
    ), f"каркасы кандидатов разошлись: {sorted(classes)}"
    writes = sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "write_text"
    )
    assert writes == MIN_PLUGIN_LAYER_SOURCE_WRITES
    hits = [
        token for token in SUPPRESSION_TOKENS if token in LAYER_TESTS.read_text(encoding="utf-8")
    ]
    assert not hits, f"в оффлайн-половине появились подавления: {hits}"


def test_оффлайн_половина_держит_свои_реестры_пары_и_границы() -> None:
    """Пары «находка ↔ проба» и наборы ожидаемых отказов заперты в оффлайн-половине."""
    tree = layer_tree()
    registries: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            names = []
        registries |= {name for name in names if name.isupper()}
    assert {
        "SOURCE_BANNED",
        "SOURCE_ROOTS",
        "TZ_ANCHOR_CASES",
        "PROTOCOL_MEMBER_NAMES",
    } <= registries, f"реестры оффлайн-половины пропали: {sorted(registries)}"
    assert layer_floor_value("MIN_TZ_ANCHOR_CASES") == MIN_PLUGIN_TZ_ANCHOR_CASES
    assert layer_floor_value("MIN_SOURCE_BANNED_CASES") == MIN_PLUGIN_SOURCE_BANNED_CASES


def test_живая_половина_не_изображается_и_названа_в_оформлении() -> None:
    """Новых живых проверок у среза нет: их отсутствие — названная граница, а не пропуск."""
    live = sorted(path.name for path in (ROOT / "tests" / "integration").glob("*plugin*db*.py"))
    assert not live, f"живая половина появилась без окна и без носителя: {live}"
    assert len(live) == MAX_PLUGIN_LIVE_TEST_FILES
    text = adr_text()
    assert "живая половина" in text
    assert "не заводилась" in text
    for phrase in ("носителя значения", "реестр плагинов живёт в памяти процесса"):
        assert phrase in text, f"оформление перестало называть границу `{phrase}`"


def test_реестр_пакетов_AGENTS_называет_пакет_движка() -> None:
    """Новый модуль не заводит пакет: `packages/strategy_engine` уже назван в реестре."""
    agents = AGENTS.read_text(encoding="utf-8")
    assert "- `packages/strategy_engine`" in agents
    assert (
        "packages/strategy_plugins" not in agents
    ), "каталог кода плагинов превратился в новый пакет: реестр пакетов `ADR-058` этого не допускает"


def test_границы_среза_сверяются_с_таблицей_оформления_без_литералов() -> None:
    """Число каждой границы читается таблицей `ADR-140` в обе стороны."""
    expected = gate_floor_values()
    rows = adr_boundary_rows()
    missing = sorted(set(expected) - set(rows))
    assert not missing, f"строки границ пропали из таблицы оформления: {missing}"
    for name, value in expected.items():
        assert (
            rows[name] == value
        ), f"строка `{name}`: оформление ждёт {rows[name]}, код даёт {value}"
    extra = sorted(set(rows) - set(expected))
    assert not extra, f"строки таблицы границ назвать нечем: {extra}"
    assert len(rows) == len(expected)
    assert len(FLOOR_FORMS_140) == len(expected)


def test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии() -> None:
    """Каждое прочтение ТЗ названо; новая таблица, ревизия и отношение не объявляются."""
    text = adr_text()
    absent = [token for token in ADR_140_MARKER_TOKENS if token not in text]
    assert not absent, f"оформление перестало называть основания: {absent}"
    assert len(ADR_140_MARKER_TOKENS) == MIN_ADR_140_MARKERS
    for forbidden in ("CREATE TABLE", "ревизия `0019`", "Alembic `0019`", "отношение `plugins`"):
        assert forbidden not in text, f"оформление объявило то, чего срез не заводил: {forbidden}"
    assert "голова `0018`" in text
    assert "репер `0017`" in text
    assert "чекбокс `T-402` не снят" in text
    assert MAX_PLUGIN_SUPPRESSIONS == 0
    assert "подавлений не добавлено" in text


def test_оформление_называет_только_существующие_проверки() -> None:
    """Каждое имя проверки в `ADR-140` живёт в оффлайн-половине или в этом гейте."""
    names = {
        node.name
        for node in ast.walk(layer_tree())
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    names |= {
        node.name
        for node in ast.walk(ast.parse(Path(__file__).read_text(encoding="utf-8")))
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }
    claimed = set(TEST_NAME_RE.findall(adr_text()))
    assert claimed, "оформление не называет ни одной проверки"
    unknown = sorted(claimed - names)
    assert not unknown, f"оформление ссылается на несуществующие проверки: {unknown}"


def test_в_файлах_среза_нет_подавлений_проверок() -> None:
    """Ни подавлений, ни пропусков, ни пустых утверждений в трёх файлах среза (база 19 не растёт)."""
    for path in (PLUGINS_SOURCE, LAYER_TESTS, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        hits = [token for token in SUPPRESSION_TOKENS if token in text]
        assert not hits, f"в `{path.name}` появились подавления: {hits}"
    assert MAX_PLUGIN_SUPPRESSIONS == 0


ADR_141: Final = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-141-strategy-plugin-plane-substitution-registries-and-boundary-table-gate.md"
)

REGISTRY_DOMAINS_141: Final = ("layer", "unit", "gate")


def _registry_path_141(which: str) -> Path:
    if which == "layer":
        return PLUGINS_SOURCE
    if which == "unit":
        return LAYER_TESTS
    if which == "gate":
        return Path(__file__)
    raise AssertionError(f"неизвестный домен реестра: {which}")


def _enclosing_func_141(
    tree: ast.Module,
) -> dict[tuple[int, int], str]:
    owner: dict[tuple[int, int], str] = {}
    stack: list[str] = []

    def walk(node: ast.AST) -> None:
        name = "<module>"
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            name = node.name
            stack.append(node.name)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt | ast.expr | ast.pattern | ast.excepthandler):
                owner[(getattr(child, "lineno", 0), getattr(child, "col_offset", 0))] = (
                    stack[-1] if stack else "<module>"
                )
            walk(child)
        if stack and stack[-1] == name:
            stack.pop()

    walk(tree)
    return owner


def _call_name_141(node: ast.Call) -> str:
    target = node.func
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return type(target).__name__


def scan_compare_rows_141() -> list[tuple[str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        owner = _enclosing_func_141(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare):
                key = (node.lineno, node.col_offset)
                rows.append(
                    (
                        domain,
                        owner.get(key, "<module>"),
                        ast.unparse(node.left),
                        "".join(type(op).__name__ for op in node.ops),
                        ast.unparse(node.comparators[0]),
                    )
                )
    rows.sort()
    return rows


def scan_bool_rows_141() -> list[tuple[str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        owner = _enclosing_func_141(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.BoolOp):
                key = (node.lineno, node.col_offset)
                left = node.values[0]
                right = node.values[-1]
                rows.append(
                    (
                        domain,
                        owner.get(key, "<module>"),
                        ast.unparse(left),
                        type(node.op).__name__,
                        ast.unparse(right),
                    )
                )
    rows.sort()
    return rows


def _literal_registry_roots_141(tree: ast.Module) -> set[int]:
    roots: set[int] = set()
    for node in tree.body:
        value: ast.expr | None = None
        if isinstance(node, ast.Assign | ast.AnnAssign):
            value = node.value
        if isinstance(value, ast.Tuple | ast.Set | ast.List | ast.Dict):
            roots.add(id(value))
    return roots


def _walk_141(tree: ast.AST, skip_roots: set[int]) -> Iterator[ast.AST]:
    stack = [tree]
    while stack:
        node = stack.pop()
        if id(node) in skip_roots:
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def scan_container_rows_141() -> list[tuple[str, str, str, int]]:
    rows: list[tuple[str, str, str, int]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        owner = _enclosing_func_141(tree)
        skip = _literal_registry_roots_141(tree) if domain == "gate" else set()
        for node in _walk_141(tree, skip):
            if isinstance(
                node,
                ast.List
                | ast.Tuple
                | ast.Set
                | ast.Dict
                | ast.ListComp
                | ast.SetComp
                | ast.DictComp
                | ast.GeneratorExp,
            ):
                key = (node.lineno, node.col_offset)
                if isinstance(node, ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp):
                    size = len(node.generators)
                elif isinstance(node, ast.Dict):
                    size = len(node.keys)
                else:
                    size = len(node.elts)
                rows.append((domain, owner.get(key, "<module>"), type(node).__name__, size))
    rows.sort()
    return rows


def scan_call_rows_141() -> list[tuple[str, str, str, int]]:
    rows: list[tuple[str, str, str, int]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        owner = _enclosing_func_141(tree)
        counted: dict[tuple[str, str], dict[str, int]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                key = (node.lineno, node.col_offset)
                pair = (domain, owner.get(key, "<module>"))
                per = counted.setdefault(pair, {})
                name = _call_name_141(node)
                per[name] = per.get(name, 0) + 1
        for (dom, func), per in counted.items():
            for name, count in per.items():
                rows.append((dom, func, name, count))
    rows.sort()
    return rows


def scan_word_pins_141() -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        for node in tree.body:
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
                value = node.value
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
                value = node.value
            if value is None or not isinstance(value, ast.Constant):
                continue
            if not isinstance(value.value, str | bytes):
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    rows.append((domain, target.id, repr(value.value)))
    rows.sort()
    return rows


def scan_func_shape_rows_141() -> list[tuple[str, str, int, str, int, str]]:
    rows: list[tuple[str, str, int, str, int, str]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                args = ""
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    parts = [a.arg for a in node.args.posonlyargs]
                    parts += [a.arg for a in node.args.args]
                    if node.args.vararg is not None:
                        parts.append("*" + node.args.vararg.arg)
                    parts += [a.arg for a in node.args.kwonlyargs]
                    if node.args.kwarg is not None:
                        parts.append("**" + node.args.kwarg.arg)
                    args = ",".join(parts)
                kinds = ",".join(type(child).__name__ for child in node.body)
                rows.append(
                    (
                        domain,
                        node.name,
                        len(node.body),
                        kinds,
                        len(node.decorator_list),
                        args,
                    )
                )
    rows.sort()
    return rows


def scan_assert_text_rows_141() -> list[tuple[str, str, int, str]]:
    rows: list[tuple[str, str, int, str]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        owner = _enclosing_func_141(tree)
        seq: dict[tuple[str, str], int] = {}
        nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        nodes.sort(key=lambda n: (n.lineno, n.col_offset))
        for node in nodes:
            key = (node.lineno, node.col_offset)
            pair = (domain, owner.get(key, "<module>"))
            nth = seq.get(pair, 0)
            seq[pair] = nth + 1
            rows.append((domain, pair[1], nth, ast.unparse(node.test)))
    rows.sort()
    return rows


def scan_compound_rows_141() -> list[tuple[str, str, str, int, str]]:
    rows: list[tuple[str, str, str, int, str]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        owner = _enclosing_func_141(tree)
        compound = (
            ast.If,
            ast.For,
            ast.AsyncFor,
            ast.While,
            ast.With,
            ast.AsyncWith,
            ast.Try,
            ast.Match,
        )
        seq: dict[tuple[str, str, str], int] = {}
        nodes = [node for node in ast.walk(tree) if isinstance(node, compound)]
        nodes.sort(key=lambda n: (n.lineno, n.col_offset))
        for node in nodes:
            key = (node.lineno, node.col_offset)
            dom = domain
            func = owner.get(key, "<module>")
            kind = type(node).__name__
            parts: list[str] = []
            for field, value in ast.iter_fields(node):
                if isinstance(value, list):
                    inner = ",".join(
                        type(child).__name__
                        for child in value
                        if isinstance(child, ast.stmt | ast.excepthandler | ast.pattern)
                    )
                    parts.append(field + ":" + inner)
            group = (dom, func, kind)
            nth = seq.get(group, 0)
            seq[group] = nth + 1
            rows.append((dom, func, kind, nth, ";".join(parts)))
    rows.sort()
    return rows


def scan_vacuous_with_rows_141() -> list[tuple[str, str, int]]:
    rows: list[tuple[str, str, int]] = []
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        owner = _enclosing_func_141(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.With | ast.AsyncWith) and all(
                isinstance(child, ast.Pass) for child in node.body
            ):
                key = (node.lineno, node.col_offset)
                rows.append((domain, owner.get(key, "<module>"), node.lineno))
    rows.sort()
    return rows


def scan_stunned_hits_141() -> list[tuple[str, int, str]]:
    needles = (
        _token("assert", " True"),
        _token("assert", " False"),
        _token("pytest", ".skip"),
        _token("pytest", ".xf", "ail"),
        _token("mar", "k.skip"),
        _token("mar", "k.sk", "ip"),
    )
    hits: list[tuple[str, int, str]] = []
    for domain in REGISTRY_DOMAINS_141:
        text = _registry_path_141(domain).read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), start=1):
            for needle in needles:
                if needle in line:
                    hits.append((domain, number, needle))
    return hits


def adr141_boundary_rows() -> dict[str, int]:
    text = ADR_141.read_text(encoding="utf-8")
    marker = "## Границы среза `ADR-141`"
    if marker not in text:
        raise AssertionError("в ADR-141 нет раздела границ")
    section = text.split(marker, 1)[1]
    nxt = section.find("\n## ")
    if nxt != -1:
        section = section[:nxt]
    rows: dict[str, int] = {}
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 2 or not cells[0].startswith("`"):
            continue
        name = cells[0].strip("`")
        if not name or name == "Имя границы":
            continue
        try:
            value = int(cells[1])
        except ValueError:
            continue
        rows[name] = value
    return rows


def declared_number_names_141() -> dict[str, int]:
    found: dict[str, int] = {}
    for domain in REGISTRY_DOMAINS_141:
        tree = ast.parse(
            _registry_path_141(domain).read_text(encoding="utf-8"),
            filename=str(_registry_path_141(domain)),
        )
        for node in tree.body:
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
                value = node.value
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
                value = node.value
            if value is None or not isinstance(value, ast.Constant):
                continue
            if not isinstance(value.value, int | float) or isinstance(value.value, bool):
                continue
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                if domain == "unit" and not target.id.startswith("MIN_"):
                    continue
                if domain == "layer" and target.id.startswith("_"):
                    continue
                if domain == "gate" and not (
                    (target.id.startswith("MIN_") or target.id.startswith("MAX_"))
                    and target.id.endswith("_141")
                ):
                    continue
                number = int(value.value)
                if target.id in found and found[target.id] != number:
                    raise AssertionError(
                        f"имя границы {target.id} встречается дважды с разными числами"
                    )
                found[target.id] = number
    return found


def gate_self_numbers_141() -> tuple[int, int]:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    checks = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]
    asserts = sum(1 for check in checks for node in ast.walk(check) if isinstance(node, ast.Assert))
    return len(checks), asserts


# --- реестры, заполненные текущим деревом -------------------------------------------

PLUGIN_CMP_TEXTS_141: Final[tuple[tuple[str, str, str, str, str], ...]] = (
    ("gate", "_agreement_141", "len(pinned)", "Eq", "len(measured)"),
    ("gate", "_agreement_141", "list(pinned)", "Eq", "measured"),
    ("gate", "_registry_path_141", "which", "Eq", "'gate'"),
    ("gate", "_registry_path_141", "which", "Eq", "'layer'"),
    ("gate", "_registry_path_141", "which", "Eq", "'unit'"),
    ("gate", "_walk_141", "id(node)", "In", "skip_roots"),
    ("gate", "adr141_boundary_rows", "len(cells)", "Lt", "2"),
    ("gate", "adr141_boundary_rows", "marker", "NotIn", "text"),
    ("gate", "adr141_boundary_rows", "name", "Eq", "'Имя границы'"),
    ("gate", "adr141_boundary_rows", "nxt", "NotEq", "-1"),
    ("gate", "adr_boundary_rows", "len(cells)", "Lt", "2"),
    ("gate", "adr_boundary_section_lines", "ADR_BOUNDARY_SECTION", "In", "line"),
    ("gate", "adr_boundary_section_lines", "start", "Is", "None"),
    ("gate", "declared_number_names_141", "domain", "Eq", "'gate'"),
    ("gate", "declared_number_names_141", "domain", "Eq", "'layer'"),
    ("gate", "declared_number_names_141", "domain", "Eq", "'unit'"),
    ("gate", "declared_number_names_141", "found[target.id]", "NotEq", "number"),
    ("gate", "declared_number_names_141", "target.id", "In", "found"),
    ("gate", "declared_number_names_141", "value", "Is", "None"),
    ("gate", "gate_floor_names", "len(names)", "NotEq", "len(value.elts)"),
    ("gate", "gate_floor_names", "t.id", "Eq", "'FLOOR_FORMS_140'"),
    ("gate", "gate_floor_names", "value", "Is", "None"),
    ("gate", "layer_floor_value", "target.id", "Eq", "name"),
    ("gate", "scan_container_rows_141", "domain", "Eq", "'gate'"),
    ("gate", "scan_func_shape_rows_141", "node.args.kwarg", "IsNot", "None"),
    ("gate", "scan_func_shape_rows_141", "node.args.vararg", "IsNot", "None"),
    ("gate", "scan_stunned_hits_141", "needle", "In", "line"),
    ("gate", "scan_word_pins_141", "value", "Is", "None"),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", "MAX_PLUGIN_SUPPRESSIONS", "Eq", "0"),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", "token", "In", "text"),
    (
        "gate",
        "test_вызовы_заперты_множеством_имён_по_функциям",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_CALL_ROWS_141",
    ),
    (
        "gate",
        "test_гейт_держит_свои_числа_проверок_и_утверждений_141",
        "asserts",
        "Eq",
        "MIN_PLUGIN_GATE_ASSERTS_141",
    ),
    (
        "gate",
        "test_гейт_держит_свои_числа_проверок_и_утверждений_141",
        "checks",
        "Eq",
        "MIN_PLUGIN_GATE_CHECKS_141",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "len(cases)",
        "Eq",
        "MIN_PLUGIN_ID_BOUNDARY_CASES",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "len(plugin_id)",
        "LtE",
        "plugins.PLUGIN_ID_MAX_CHARS",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "len(plugin_id) <= plugins.PLUGIN_ID_MAX_CHARS",
        "Is",
        "tail != 'x' * 64",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "len(plugins.PLUGIN_ID_PREFIX) + plugins.PLUGIN_ID_TAIL_MAX_CHARS",
        "Eq",
        "plugins.PLUGIN_ID_MAX_CHARS",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "plugins.PLUGIN_ID_MAX_CHARS",
        "Eq",
        "70",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "plugins.PLUGIN_ID_PREFIX",
        "Eq",
        "'plugin:'",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "plugins.PLUGIN_ID_TAIL_MAX_CHARS",
        "Eq",
        "63",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "plugins.PLUGIN_ID_TAIL_MIN_CHARS",
        "Eq",
        "3",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "plugins.plugin_id_matches_grammar(plugin_id)",
        "Is",
        "expected",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "tail",
        "NotEq",
        "'x' * 64",
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        "len(FLOOR_FORMS_140)",
        "Eq",
        "len(expected)",
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        "len(rows)",
        "Eq",
        "len(expected)",
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        "rows[name]",
        "Eq",
        "value",
    ),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        "'живая половина'",
        "In",
        "text",
    ),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        "'не заводилась'",
        "In",
        "text",
    ),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        "len(live)",
        "Eq",
        "MAX_PLUGIN_LIVE_TEST_FILES",
    ),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", "phrase", "In", "text"),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "len(FORBIDDEN_MEMBER_NAMES)",
        "Eq",
        "MIN_PLUGIN_FORBIDDEN_MEMBERS",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "len(builtins)",
        "Eq",
        "MIN_PLUGIN_FORBIDDEN_BUILTINS",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "len(members)",
        "Eq",
        "MIN_PLUGIN_FORBIDDEN_MEMBERS",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "len(roots)",
        "EqEq",
        "MIN_PLUGIN_FORBIDDEN_ROOTS",
    ),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "name", "In", "builtins"),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "name", "In", "members"),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "set(members)",
        "Eq",
        "set(FORBIDDEN_MEMBER_NAMES)",
    ),
    (
        "gate",
        "test_значения_слов_заперты_реестром_без_литералов_в_проверке",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_WORD_PIN_ROWS_141",
    ),
    (
        "gate",
        "test_имена_границ_гейта_заперты_закрытым_перечнем",
        "len(names)",
        "Eq",
        "len(PLUGIN_FLOOR_NAMES_141)",
    ),
    (
        "gate",
        "test_имена_границ_гейта_заперты_закрытым_перечнем",
        "names",
        "Eq",
        "PLUGIN_FLOOR_NAMES_141",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        "len(classes)",
        "Eq",
        "6",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        "len(classes) + len(functions) + len(constants)",
        "Eq",
        "MIN_PLUGIN_ALL_NAMES",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        "len(constants)",
        "Eq",
        "87",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        "len(functions)",
        "Eq",
        "31",
    ),
    (
        "gate",
        "test_каждое_слово_произносится_ветвью_а_не_только_объявлено",
        "source.count(word)",
        "Lt",
        "2",
    ),
    (
        "gate",
        "test_каждое_слово_произносится_ветвью_а_не_только_объявлено",
        "sum((1 for node in ast.walk(tree) if isinstance(node, ast.Raise)))",
        "Eq",
        "MIN_PLUGIN_SOURCE_RAISES",
    ),
    (
        "gate",
        "test_каждое_слово_произносится_ветвью_а_не_только_объявлено",
        "sum((1 for node in tree.body if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)))",
        "Eq",
        "MIN_PLUGIN_SOURCE_FUNCTIONS",
    ),
    (
        "gate",
        "test_контейнеры_заперты_числом_элементов",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_CONT_ROWS_141",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "difference",
        "Eq",
        "{'tests'}",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "key",
        "In",
        "plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "key",
        "In",
        "roots",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "len(difference)",
        "Eq",
        "MIN_PLUGIN_CODE_ROOTS_UNFORBIDDEN",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "len(roots)",
        "EqEq",
        "MIN_PLUGIN_CODE_TREE_ROOTS",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        "'re.compile('",
        "In",
        "source",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        "MAX_PLUGIN_DYNAMIC_CALLS",
        "Eq",
        "0",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        "len(DYNAMIC_CALL_NAMES)",
        "Eq",
        "MIN_DYNAMIC_CALL_NAMES",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        "len(allowed)",
        "Eq",
        "MIN_PLUGIN_CARRIER_IMPORT_ROOTS",
    ),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "roots", "LtE", "allowed"),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        "set(DYNAMIC_CALL_NAMES)",
        "LtE",
        "set(plugins.PLUGIN_SOURCE_FORBIDDEN_BUILTINS)",
    ),
    (
        "gate",
        "test_оглушённые_сравнения_и_пропуски_находятся_во_всех_доменах",
        "len(hits)",
        "Eq",
        "MAX_PLUGIN_STUNNED_FOUND_141",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "'голова `0018`'",
        "In",
        "text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "'подавлений не добавлено'",
        "In",
        "text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "'репер `0017`'",
        "In",
        "text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "'чекбокс `T-402` не снят'",
        "In",
        "text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "MAX_PLUGIN_SUPPRESSIONS",
        "Eq",
        "0",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "forbidden",
        "NotIn",
        "text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "len(ADR_140_MARKER_TOKENS)",
        "Eq",
        "MIN_ADR_140_MARKERS",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "token",
        "NotIn",
        "text",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        "layer_floor_value('MIN_SOURCE_BANNED_CASES')",
        "Eq",
        "MIN_PLUGIN_SOURCE_BANNED_CASES",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        "layer_floor_value('MIN_TZ_ANCHOR_CASES')",
        "Eq",
        "MIN_PLUGIN_TZ_ANCHOR_CASES",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        "{'SOURCE_BANNED', 'SOURCE_ROOTS', 'TZ_ANCHOR_CASES', 'PROTOCOL_MEMBER_NAMES'}",
        "LtE",
        "registries",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "asserts",
        "Eq",
        "MIN_PLUGIN_LAYER_ASSERTS",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "len(checks)",
        "Eq",
        "MIN_PLUGIN_LAYER_CHECKS",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "len(classes)",
        "Eq",
        "MIN_PLUGIN_LAYER_CLASSES",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "node.func.attr",
        "Eq",
        "'write_text'",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "token",
        "In",
        "LAYER_TESTS.read_text(encoding='utf-8')",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "writes",
        "Eq",
        "MIN_PLUGIN_LAYER_SOURCE_WRITES",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "'sys.meta_path'",
        "In",
        "source",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "'sys.modules'",
        "In",
        "source",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "init_args",
        "Eq",
        "['self', 'source_dir']",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "len(FINDER_METHOD_NAMES)",
        "Eq",
        "MIN_PLUGIN_FINDER_METHODS",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "len(allowed)",
        "Eq",
        "MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "len(exec_calls)",
        "Eq",
        "MIN_PLUGIN_EXEC_MODULE_CALLS",
    ),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "len(finders)", "Eq", "1"),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "method.name",
        "Eq",
        "'find_spec'",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "method.name",
        "In",
        "('exec_module', 'create_module')",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "methods",
        "Eq",
        "set(FINDER_METHOD_NAMES)",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "node.func.attr",
        "Eq",
        "'exec_module'",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "node.name",
        "Eq",
        "'__init__'",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "plugins.PLUGIN_FINDER_MARK",
        "In",
        "source",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        "len(PLUGIN_PROBE_DRAFT_WORDS)",
        "Eq",
        "MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        "len(PLUGIN_PROBE_ERROR_WORDS)",
        "Eq",
        "MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        "len(pair)",
        "Eq",
        "MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        "len({*PLUGIN_PROBE_DRAFT_WORDS, *PLUGIN_PROBE_ERROR_WORDS})",
        "Eq",
        "2 * MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        "'plugin_import_guard'",
        "In",
        "exported",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        "exported",
        "Eq",
        "sorted(exported)",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        "len(UNEXPORTED_PUBLIC_NAMES)",
        "Eq",
        "MIN_PLUGIN_UNEXPORTED_NAMES",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        "len(exported)",
        "Eq",
        "MIN_PLUGIN_ALL_NAMES",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        "len(set(exported))",
        "Eq",
        "len(exported)",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        "public",
        "Eq",
        "set(exported) | UNEXPORTED_PUBLIC_NAMES",
    ),
    (
        "gate",
        "test_пустые_тела_оболочек_узаконены_поимённо",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_VACUOUS_WITHS_141",
    ),
    (
        "gate",
        "test_реестр_пакетов_AGENTS_называет_пакет_движка",
        "'- `packages/strategy_engine`'",
        "In",
        "agents",
    ),
    (
        "gate",
        "test_реестр_пакетов_AGENTS_называет_пакет_движка",
        "'packages/strategy_plugins'",
        "NotIn",
        "agents",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        "len(mapping)",
        "Eq",
        "MIN_PLUGIN_FAULT_WORDS",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        "len(plugins.PLUGIN_FAULT_STATES)",
        "Eq",
        "MIN_PLUGIN_FAULT_STATES",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        "len(plugins.PLUGIN_STATES)",
        "Eq",
        "MIN_PLUGIN_STATES",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        "set(mapping)",
        "Eq",
        "set(plugins.PLUGIN_DATA_WORDS)",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        "set(mapping.values())",
        "Eq",
        "set(plugins.PLUGIN_FAULT_STATES)",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        "set(strict)",
        "Eq",
        "set(plugins.PLUGIN_STATES)",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        "strict['admitted_ok']",
        "LtLt",
        "strict['draft']",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        "[base.__name__ for base in data.__bases__]",
        "Eq",
        "['ValueError']",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        "[base.__name__ for base in setup.__bases__]",
        "Eq",
        "['RuntimeError']",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        "len(plugins.PLUGIN_ADMISSION_VERDICTS)",
        "Eq",
        "MIN_PLUGIN_ADMISSION_VERDICTS",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        "len(plugins.PLUGIN_CLASSES)",
        "Eq",
        "MIN_PLUGIN_CLASSES",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        "set(plugins.PLUGIN_ADMISSION_VERDICTS)",
        "Eq",
        "{'admitted', 'not_admitted'}",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        "set(plugins.PLUGIN_CLASSES)",
        "Eq",
        "set(PLUGIN_CLASS_VALUES)",
    ),
    (
        "gate",
        "test_связки_ветвей_заперты_начертанием",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_BOOL_ROWS_141",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "len(WORST_STATE_PROBES)",
        "Eq",
        "MIN_WORST_STATE_PROBES",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "len({plugins.PLUGIN_FAULT_STATE_DRAFT, plugins.PLUGIN_FAULT_STATE_ERROR})",
        "Eq",
        "2",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "plugins.worst_state(mixed)",
        "Eq",
        "plugins.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "plugins.worst_state(tuple(reversed(mixed)))",
        "Eq",
        "plugins.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "plugins.worst_state(words)",
        "Eq",
        "expected",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        "getattr(plugins, word)",
        "Eq",
        "word",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        "len(data)",
        "EqEq",
        "MIN_PLUGIN_DATA_WORDS",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        "len(setup)",
        "EqEq",
        "MIN_PLUGIN_SETUP_WORDS",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        "len(total)",
        "EqEq",
        "MIN_PLUGIN_ALL_WORDS",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        "total",
        "Eq",
        "data | setup",
    ),
    (
        "gate",
        "test_составные_узлы_заперты_родом_детей",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_COMPOUND_ROWS_141",
    ),
    (
        "gate",
        "test_сравнения_трёх_доменов_заперты_начертанием",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_CMP_ROWS_141",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "(member.name, member.kind, member.arg, member.arity, member.returns)",
        "Eq",
        "shape",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "len(members)",
        "EqEq",
        "MIN_PLUGIN_PROTOCOL_MEMBERS",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "plugins.PLUGIN_PROTOCOL_RETURN_TZ_MARK",
        "In",
        "text",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "plugins.PLUGIN_PROTOCOL_VERSION",
        "In",
        "text",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "plugins.plugin_tz_anchor_words(text)",
        "Eq",
        "()",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "set(plugins.PLUGIN_UNCARRIED_KINDS)",
        "LtE",
        "{'grid', 'ta'}",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "tuple(members)",
        "Eq",
        "tuple((shape[0] for shape in PROTOCOL_MEMBER_SHAPES))",
    ),
    (
        "gate",
        "test_тела_функций_заперты_формой_высказываний",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_FUNC_SHAPE_ROWS_141",
    ),
    (
        "gate",
        "test_утверждения_заперты_начертанием_условия",
        "len(measured)",
        "Eq",
        "MIN_PLUGIN_ASSERT_TEXT_ROWS_141",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "anchor",
        "In",
        "text",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "f'`{root}`'",
        "In",
        "text",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "len(named)",
        "EqEq",
        "MIN_PLUGIN_TZ_NAMED_ROOTS",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "len(plugins.PLUGIN_TZ_KIND_ANCHORS)",
        "Eq",
        "MIN_PLUGIN_TZ_KIND_ANCHORS",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "root",
        "In",
        "plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        "declared[name]",
        "NotEq",
        "value",
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        "len(rows)",
        "Eq",
        "MIN_PLUGIN_ADR141_ROWS",
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        "set(rows)",
        "Eq",
        "set(declared)",
    ),
    ("gate", "walk", "stack[-1]", "Eq", "name"),
    ("layer", "__post_init__", "first", "In", "PLUGIN_CODE_TREE_ROOTS"),
    ("layer", "__post_init__", "self.arg", "Is", "None"),
    ("layer", "__post_init__", "self.arg", "IsNot", "None"),
    ("layer", "__post_init__", "self.arity", "Lt", "1"),
    ("layer", "__post_init__", "self.arity", "NotEq", "0"),
    ("layer", "__post_init__", "self.kind", "Eq", "PLUGIN_MEMBER_ATTRIBUTE"),
    ("layer", "__post_init__", "self.kind", "Eq", "PLUGIN_MEMBER_METHOD"),
    ("layer", "__post_init__", "self.kind", "NotIn", "PLUGIN_MEMBER_KINDS"),
    ("layer", "__post_init__", "self.kind_class", "Eq", "PLUGIN_CLASS_BUILT_IN"),
    ("layer", "__post_init__", "self.kind_class", "Eq", "PLUGIN_CLASS_BUILT_IN"),
    ("layer", "__post_init__", "self.kind_class", "Eq", "PLUGIN_CLASS_PLUGIN"),
    ("layer", "__post_init__", "self.kind_class", "Eq", "PLUGIN_CLASS_PLUGIN"),
    ("layer", "__post_init__", "self.kind_class", "NotIn", "PLUGIN_CLASSES"),
    ("layer", "__post_init__", "self.plugin_id", "Is", "None"),
    ("layer", "__post_init__", "self.plugin_id", "Is", "None"),
    ("layer", "__post_init__", "self.plugin_id", "IsNot", "None"),
    ("layer", "__post_init__", "self.plugin_id", "IsNot", "None"),
    ("layer", "__post_init__", "self.returns", "IsNot", "None"),
    ("layer", "__post_init__", "self.state", "NotEq", "PLUGIN_STATE_ADMITTED"),
    ("layer", "__post_init__", "self.state", "NotEq", "expected"),
    ("layer", "__post_init__", "self.state", "NotIn", "PLUGIN_STATES"),
    ("layer", "__post_init__", "self.verdict", "Eq", "PLUGIN_ADMISSION_ADMITTED"),
    ("layer", "__post_init__", "self.verdict", "NotIn", "PLUGIN_ADMISSION_VERDICTS"),
    ("layer", "_allowed_spec", "spec", "Is", "None"),
    ("layer", "_allowed_spec", "spec.loader", "Is", "None"),
    ("layer", "_ancestor_is_named", "name", "NotEq", "fullname"),
    ("layer", "_ancestor_is_named", "name.split('.')[:len(parts)]", "Eq", "parts"),
    ("layer", "_drop_window_modules", "directory", "IsNot", "None"),
    ("layer", "_drop_window_modules", "name", "Eq", "module_name"),
    ("layer", "_drop_window_modules", "name", "In", "before"),
    ("layer", "_drop_window_modules", "origin", "IsNot", "None"),
    ("layer", "_facts_strategy_kind", "getter", "Is", "None"),
    ("layer", "_forbidden_root_reason", "module_text", "In", "PLUGIN_SOURCE_FORBIDDEN_ROOTS"),
    ("layer", "_imported_roots", "node.module", "Is", "None"),
    ("layer", "_inside_source_dir", "loaded", "IsNot", "None"),
    ("layer", "_inside_source_dir", "origin", "Is", "None"),
    ("layer", "_inside_source_dir", "root_name", "Eq", "fullname"),
    ("layer", "_inside_source_dir", "root_name", "In", "_GUARD_ALLOWED"),
    ("layer", "_member_problems", "arg_names[0]", "NotEq", "member.arg"),
    ("layer", "_member_problems", "arity", "NotEq", "member.arity"),
    ("layer", "_member_problems", "member.kind", "Eq", "PLUGIN_MEMBER_ATTRIBUTE"),
    ("layer", "_member_problems", "observed", "Is", "None"),
    ("layer", "_module_is_named", "module_text", "Eq", "name"),
    ("layer", "_module_is_named", "token", "In", "PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS"),
    (
        "layer",
        "_signature_of",
        "parameter.kind",
        "In",
        "(inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)",
    ),
    ("layer", "_tz_signature_members", "char", "Eq", "'('"),
    ("layer", "_tz_signature_members", "char", "Eq", "')'"),
    ("layer", "_tz_signature_members", "depth", "Eq", "0"),
    ("layer", "_tz_signature_members", "depth", "Eq", "1"),
    ("layer", "_tz_signature_members", "match", "Is", "None"),
    ("layer", "_tz_signature_members", "open_at", "Lt", "0"),
    ("layer", "_tz_signature_members", "start", "Lt", "0"),
    ("layer", "_tz_signature_problems", "expected[name]", "NotEq", "got[name]"),
    ("layer", "admit_plugin", "candidate", "Is", "None"),
    ("layer", "admit_plugin", "candidate", "IsNot", "None"),
    ("layer", "admit_plugin", "candidate", "IsNot", "None"),
    ("layer", "admit_plugin", "candidate", "IsNot", "None"),
    ("layer", "admit_plugin", "declared", "NotEq", "plugin_id"),
    ("layer", "admit_plugin", "entry", "IsNot", "None"),
    ("layer", "admit_plugin", "kind", "In", "PLUGIN_UNCARRIED_KINDS"),
    ("layer", "admit_plugin", "kind_class", "Eq", "PLUGIN_CLASS_BUILT_IN"),
    ("layer", "admit_plugin", "plugin_id", "NotIn", "listed"),
    ("layer", "admit_plugin", "registry", "Is", "None"),
    ("layer", "admit_plugin", "source", "Is", "None"),
    ("layer", "admit_plugin", "source", "IsNot", "None"),
    ("layer", "admit_plugin", "source", "IsNot", "None"),
    ("layer", "find_spec", "fullname", "In", "_GUARD_ALLOWED"),
    ("layer", "find_spec", "reason", "IsNot", "None"),
    ("layer", "load_plugin_module", "module_name", "In", "sys.modules"),
    ("layer", "load_plugin_module", "spec", "Is", "None"),
    ("layer", "load_plugin_module", "spec.loader", "Is", "None"),
    ("layer", "normalize_plugin_registry", "ids.count(pid)", "Gt", "1"),
    ("layer", "normalize_plugin_registry", "len(registry)", "Gt", "PLUGIN_REGISTRY_MAX_ENTRIES"),
    ("layer", "normalize_plugin_registry", "modules.count(name)", "Gt", "1"),
    (
        "layer",
        "plugin_id_matches_grammar",
        "PLUGIN_ID_TAIL_RE.match(value[len(PLUGIN_ID_PREFIX):])",
        "IsNot",
        "None",
    ),
    ("layer", "plugin_import_guard", "finder", "In", "sys.meta_path"),
    ("layer", "plugin_kind_class", "kind", "In", "PLUGIN_BUILT_IN_KINDS"),
    ("layer", "plugin_kind_class", "kind", "In", "PLUGIN_UNCARRIED_KINDS"),
    ("layer", "plugin_protocol_expected", "member.kind", "Eq", "PLUGIN_MEMBER_ATTRIBUTE"),
    ("layer", "plugin_protocol_problems", "candidate", "Is", "None"),
    ("layer", "plugin_protocol_signature", "member.kind", "Eq", "PLUGIN_MEMBER_ATTRIBUTE"),
    ("layer", "plugin_protocol_signature", "read", "Is", "None"),
    ("layer", "plugin_source_problems", "node.attr", "In", "PLUGIN_SOURCE_FORBIDDEN_MEMBERS"),
    ("layer", "plugin_source_problems", "node.id", "In", "PLUGIN_SOURCE_FORBIDDEN_BUILTINS"),
    ("layer", "plugin_source_problems", "node.id", "In", "PLUGIN_SOURCE_FORBIDDEN_ROOTS"),
    ("layer", "plugin_source_problems", "reason", "IsNot", "None"),
    ("layer", "plugin_tz_53_anchor_problems", "PLUGIN_PROTOCOL_RETURN_TZ_MARK", "NotIn", "tz_text"),
    ("layer", "plugin_tz_53_anchor_problems", "anchor", "NotIn", "tz_text"),
    ("layer", "plugin_tz_54_anchor_problems", "f'`{token}'", "NotIn", "tz_text"),
    ("layer", "plugin_tz_54_anchor_problems", "token", "In", "PLUGIN_SOURCE_FORBIDDEN_ROOTS"),
    ("layer", "require_plugin_module_name", "first", "In", "PLUGIN_CODE_TREE_ROOTS"),
    ("layer", "worst_state", "word", "NotIn", "PLUGIN_FAULT_STATE_BY_WORD"),
    ("unit", "_fixture_tz", "old", "In", "text"),
    ("unit", "drop_modules", "name.split('.')[0]", "In", "roots"),
    ("unit", "has_word", "word", "In", "words"),
    ("unit", "member_cut", "len(namespace)", "Eq", "len(PROTOCOL_MEMBER_NAMES) - 1"),
    ("unit", "member_cut", "name", "NotEq", "cut"),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        "P.PLUGIN_ID_TAIL_MAX_CHARS",
        "Eq",
        "63",
    ),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        "P.PLUGIN_ID_TAIL_MIN_CHARS",
        "Eq",
        "3",
    ),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        "P.PLUGIN_ID_TAIL_RE.pattern",
        "Eq",
        "'^[a-z0-9][a-z0-9_-]{2,62}$'",
    ),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        "P.PLUGIN_MODULE_RE.pattern",
        "Eq",
        "'^[a-z_][a-z0-9_]*(?:\\\\.[a-z_][a-z0-9_]*){0,3}$'",
    ),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        "len(ok_cases) + len(bad_cases)",
        "Eq",
        "MIN_PROTOCOL_CASES",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admission.plugin_id",
        "Eq",
        "kind",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admission.state",
        "Eq",
        "state",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admission.verdict",
        "Eq",
        "P.PLUGIN_ADMISSION_NOT_ADMISSION",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admitted.kind_class",
        "Eq",
        "P.PLUGIN_CLASS_PLUGIN",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admitted.plugin_id",
        "Eq",
        "'plugin:good_one'",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admitted.refusals",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admitted.state",
        "Eq",
        "P.PLUGIN_STATE_ADMITTED",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "admitted.verdict",
        "Eq",
        "P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "len(admission.refusals)",
        "Eq",
        "len(set(admission.refusals))",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "len(cases)",
        "Eq",
        "MIN_ADMISSION_CASES",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "P.PLUGIN_SOURCE_FORBIDDEN_IMPORT",
        "In",
        "first",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "P.PLUGIN_SOURCE_FORBIDDEN_IMPORT",
        "In",
        "words_of(refusal.value)",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "P.plugin_refusal_log()",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "P.plugin_refusal_log()",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "P.plugin_refusal_log()",
        "Eq",
        "texts",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "P.plugin_refusal_words()",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "P.plugin_refusal_words()",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "len(texts)",
        "Eq",
        "len(first)",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "'m'",
        "NotIn",
        "sys.modules",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "'m'",
        "NotIn",
        "sys.modules",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "P.PLUGIN_MODULE_PRELOADED",
        "NotIn",
        "P.plugin_refusal_words()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "P.plugin_protocol_words(second)",
        "Eq",
        "words",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "P.plugin_refusal_words()",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "P.plugin_refusal_words()",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "words.count(P.PLUGIN_PROTOCOL_MEMBER_MISSING)",
        "Eq",
        "7",
    ),
    ("unit", "test_закрытый_состав_импортов_носителя", "banned", "NotIn", "roots"),
    (
        "unit",
        "test_закрытый_состав_импортов_носителя",
        "f'packages.{neighbor}'",
        "NotIn",
        "{n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}",
    ),
    ("unit", "test_закрытый_состав_импортов_носителя", "node.level", "Eq", "0"),
    (
        "unit",
        "test_закрытый_состав_импортов_носителя",
        "tuple(sorted(roots))",
        "Eq",
        "SOURCE_ROOTS",
    ),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "token", "In", "detail"),
    (
        "unit",
        "test_запрет_называет_само_написание_и_его_причину",
        "token.split('.')[0]",
        "In",
        "detail",
    ),
    (
        "unit",
        "test_запрет_называет_само_написание_и_его_причину",
        "word",
        "Is",
        "P.PLUGIN_SOURCE_SYNTAX",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        "P.plugin_source_problems('')",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        "P.plugin_source_problems(legal)",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        "P.plugin_source_words(legal)",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        "P.plugin_source_words(source)",
        "Eq",
        "got",
    ),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "got[0]", "Eq", "word"),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        "len(SOURCE_BANNED)",
        "Eq",
        "MIN_SOURCE_BANNED_CASES",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        "len({statement for statement, _ in SOURCE_BANNED})",
        "Eq",
        "len(SOURCE_BANNED)",
    ),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "set(got)", "LtE", "words"),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        "P.require_plugin_module_name('pkg.sub.mod')",
        "Eq",
        "'pkg.sub.mod'",
    ),
    (
        "unit",
        "test_каталог_кода_плагинов_обязан_быть_вне_ядра",
        "P.require_plugin_source_dir(str(outside))",
        "Eq",
        "outside",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        "len(P.PLUGIN_CODE_TREE_ROOTS)",
        "Eq",
        "P.MIN_PLUGIN_CODE_TREE_ROOTS",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        "len(P.PLUGIN_SOURCE_FORBIDDEN_BUILTINS)",
        "Eq",
        "P.MIN_PLUGIN_SOURCE_FORBIDDEN_BUILTINS",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        "len(P.PLUGIN_SOURCE_FORBIDDEN_MEMBERS)",
        "Eq",
        "P.MIN_PLUGIN_SOURCE_FORBIDDEN_MEMBERS",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        "len(P.PLUGIN_SOURCE_FORBIDDEN_ROOTS)",
        "Eq",
        "P.MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        "set(P.PLUGIN_TZ_NAMED_ROOTS)",
        "LtE",
        "set(P.PLUGIN_SOURCE_FORBIDDEN_ROOTS)",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "'cfg'",
        "In",
        "detail",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "'params'",
        "In",
        "detail",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "P.PLUGIN_PROTOCOL_MEMBER_MISSING",
        "NotIn",
        "words",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "words",
        "Eq",
        "(P.PLUGIN_PROTOCOL_ARG_NAME,)",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "words.count(P.PLUGIN_PROTOCOL_ARITY)",
        "Eq",
        "2",
    ),
    (
        "unit",
        "test_несколько_членов_теряются_без_потерь_и_каждый_назван",
        "len(problems)",
        "EqEq",
        "len(words)",
    ),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "member", "In", "named"),
    (
        "unit",
        "test_несколько_членов_теряются_без_потерь_и_каждый_назван",
        "words.count(P.PLUGIN_PROTOCOL_MEMBER_MISSING)",
        "Eq",
        "3",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "getattr(f, 'name', '')",
        "Eq",
        "P.PLUGIN_FINDER_MARK",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "module.VALUE",
        "Eq",
        "1",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "P.PLUGIN_SOURCE_FORBIDDEN_IMPORT",
        "In",
        "words_of(first.value)",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "P.plugin_refusal_words()",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "getattr(f, 'name', '')",
        "Eq",
        "P.PLUGIN_FINDER_MARK",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "getattr(f, 'name', '')",
        "Eq",
        "P.PLUGIN_FINDER_MARK",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "words_of(second.value)",
        "Eq",
        "(P.PLUGIN_SOURCE_FORBIDDEN_IMPORT,)",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        "getattr(f, 'name', '')",
        "Eq",
        "P.PLUGIN_FINDER_MARK",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "admitted.kind_class",
        "Eq",
        "P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "admitted.plugin_id",
        "Is",
        "None",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "admitted.refusals",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "admitted.state",
        "Eq",
        "P.PLUGIN_STATE_ADMITTED",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "admitted.verdict",
        "Eq",
        "P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "with_registry.kind_class",
        "Eq",
        "P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "with_registry.refusals",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "with_registry.verdict",
        "Eq",
        "P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        "len(TZ_ANCHOR_CASES)",
        "Eq",
        "MIN_TZ_ANCHOR_CASES",
    ),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "new", "Eq", "old"),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "old", "In", "_fixture_tz()"),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        "set(words)",
        "LtE",
        "set(P.PLUGIN_ALL_WORDS)",
    ),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "words", "Eq", "()"),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        "{P.PLUGIN_TZ_53_ANCHOR_MISSING, P.PLUGIN_TZ_54_MODULE_DIVERGED, P.PLUGIN_PROTOCOL_MEMBER_DIVERGED, P.PLUGIN_PROTOCOL_ARG_NAME}",
        "LtE",
        "seen_words",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "P.PLUGIN_MEMBER_KINDS",
        "Eq",
        "(P.PLUGIN_MEMBER_ATTRIBUTE, P.PLUGIN_MEMBER_METHOD)",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "P.PLUGIN_PROTOCOL_RETURN_MEMBER",
        "Eq",
        "'decide'",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "P.PLUGIN_PROTOCOL_RETURN_TZ_MARK",
        "Eq",
        "'list[Action]'",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "f':{member}/'",
        "In",
        "spec",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "len(expected_specs)",
        "Eq",
        "len(PROTOCOL_MEMBER_NAMES)",
    ),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "len(hits)", "Eq", "1"),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "len(members)",
        "EqEq",
        "P.MIN_PLUGIN_PROTOCOL_MEMBERS",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "members['decide'].arity",
        "Eq",
        "1",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "members['decide'].kind",
        "Eq",
        "P.PLUGIN_MEMBER_METHOD",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "members['decide'].returns",
        "Eq",
        "'list[Action]'",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "members['name'].kind",
        "Eq",
        "P.PLUGIN_MEMBER_ATTRIBUTE",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "members['name'].returns",
        "Is",
        "None",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "tuple(members)",
        "Eq",
        "PROTOCOL_MEMBER_NAMES",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "tuple(signature)",
        "Eq",
        "PROTOCOL_MEMBER_NAMES",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "{name: member.arg for name, member in members.items()}",
        "Eq",
        "{'name': None, 'params_schema': None, 'validate': 'params', 'on_candles': 'batch', 'on_order_event': 'ev', 'on_position': 'ev', 'decide': 'ctx'}",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        "P.plugin_protocol_problems(candidate)",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        "P.plugin_protocol_problems(type('Other', (Good,), {})())",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        "P.plugin_protocol_words(candidate)",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        "P.require_plugin_protocol(candidate)",
        "Is",
        "candidate",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "len(P.normalize_plugin_registry(exactly))",
        "Eq",
        "P.PLUGIN_REGISTRY_MAX_ENTRIES",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "len(many)",
        "Eq",
        "P.PLUGIN_REGISTRY_MAX_ENTRIES + 1",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "len(tuple(P.plugin_registry_ids(P.normalize_plugin_registry(exactly))))",
        "Eq",
        "P.PLUGIN_REGISTRY_MAX_ENTRIES",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "'strategy_kind'",
        "In",
        "{field.name for field in dataclasses.fields(InstanceFacts)}",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "admission.kind_class",
        "Eq",
        "P.PLUGIN_CLASS_BUILT_IN",
    ),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "admission.refusals", "Eq", "()"),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "admission.state",
        "Eq",
        "P.PLUGIN_STATE_ADMITTED",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "admission.verdict",
        "Eq",
        "P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "grid.kind_class",
        "Eq",
        "P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "grid.refusals",
        "Eq",
        "(P.PLUGIN_ID_UNREGISTERED,)",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "grid.state",
        "Eq",
        "P.PLUGIN_FAULT_STATE_DRAFT",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        "grid.verdict",
        "Eq",
        "P.PLUGIN_ADMISSION_NOT_ADMISSION",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "P.plugin_id_matches_grammar(kind)",
        "Is",
        "False",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "P.plugin_kind_class('plugin:grid_stop')",
        "Eq",
        "P.PLUGIN_CLASS_PLUGIN",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "P.plugin_kind_class('ta')",
        "Eq",
        "P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "frozenset(STRATEGY_KINDS)",
        "Eq",
        "P.PLUGIN_BUILT_IN_KINDS",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "kind",
        "NotIn",
        "P.PLUGIN_BUILT_IN_KINDS",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "len(P.PLUGIN_BUILT_IN_KINDS)",
        "Eq",
        "1",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "len({P.PLUGIN_CLASS_BUILT_IN, P.PLUGIN_CLASS_PLUGIN})",
        "Eq",
        "2",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "set(P.PLUGIN_CLASSES)",
        "Eq",
        "{P.PLUGIN_CLASS_BUILT_IN, P.PLUGIN_CLASS_PLUGIN}",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "P.PLUGIN_ALL_WORDS",
        "Eq",
        "P.PLUGIN_SETUP_WORDS + P.PLUGIN_DATA_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "len(P.PLUGIN_ALL_WORDS)",
        "Eq",
        "P.MIN_PLUGIN_REFUSAL_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "len(P.PLUGIN_DATA_WORDS)",
        "Eq",
        "P.MIN_PLUGIN_DATA_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "len(P.PLUGIN_SETUP_WORDS)",
        "Eq",
        "P.MIN_PLUGIN_SETUP_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "len(set(P.PLUGIN_ALL_WORDS))",
        "Eq",
        "len(P.PLUGIN_ALL_WORDS)",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "word",
        "Eq",
        "word.upper()",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "word",
        "NotIn",
        "P.PLUGIN_FAULT_STATE_BY_WORD",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "P.PLUGIN_PROTOCOL_MEMBER_DIVERGED",
        "NotIn",
        "words",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "P.plugin_protocol_words(candidate)",
        "Eq",
        "words",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "cut",
        "In",
        "' '.join((problem.detail for problem in problems))",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "len(cuts)",
        "Eq",
        "MIN_PROTOCOL_CUT_CASES",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "words",
        "Eq",
        "(P.PLUGIN_PROTOCOL_MEMBER_MISSING,)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "P.PLUGIN_STATE_ADMITTED",
        "NotIn",
        "P.PLUGIN_FAULT_STATES",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "P.worst_state([P.PLUGIN_ID_UNREGISTERED, P.PLUGIN_PROTOCOL_ARITY])",
        "Eq",
        "P.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "P.worst_state([P.PLUGIN_ID_UNREGISTERED])",
        "Eq",
        "P.PLUGIN_FAULT_STATE_DRAFT",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "P.worst_state([P.PLUGIN_PROTOCOL_ARITY, P.PLUGIN_ID_UNREGISTERED])",
        "Eq",
        "P.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "len(P.PLUGIN_FAULT_STATES)",
        "Eq",
        "P.MIN_PLUGIN_FAULT_STATES",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "len(P.PLUGIN_STATES)",
        "Eq",
        "P.MIN_PLUGIN_STATES",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "len(set(строгость.values()))",
        "Eq",
        "len(строгость)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "set(P.PLUGIN_FAULT_STATE_BY_WORD)",
        "Eq",
        "set(P.PLUGIN_DATA_WORDS)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "set(P.PLUGIN_FAULT_STATE_BY_WORD.values())",
        "Eq",
        "set(P.PLUGIN_FAULT_STATES)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "set(строгость)",
        "Eq",
        "set(P.PLUGIN_STATES)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "строгость[P.PLUGIN_STATE_ADMITTED]",
        "Lt",
        "min((строгость[s] for s in P.PLUGIN_FAULT_STATES))",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "P.PLUGIN_PROTOCOL_RETURN_TZ_MARK",
        "In",
        "text",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "P.PLUGIN_PROTOCOL_VERSION",
        "In",
        "text",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "P.plugin_tz_anchor_problems(_fixture_tz())",
        "Eq",
        "()",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "P.plugin_tz_anchor_words(text)",
        "Eq",
        "()",
    ),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "anchor", "In", "text"),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "f'`{root}'",
        "In",
        "text",
    ),
    ("unit", "test_член_есть_но_не_вызываемый", "P.PLUGIN_PROTOCOL_ARITY", "NotIn", "words"),
    (
        "unit",
        "test_член_есть_но_не_вызываемый",
        "P.PLUGIN_PROTOCOL_MEMBER_MISSING",
        "NotIn",
        "words",
    ),
    (
        "unit",
        "test_член_есть_но_не_вызываемый",
        "words.count(P.PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE)",
        "Eq",
        "4",
    ),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "'m'", "NotIn", "sys.modules"),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "module.x", "Eq", "1"),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "P.PLUGIN_PROTOCOL_MEMBER_DIVERGED",
        "In",
        "words",
    ),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "P.PLUGIN_TZ_53_ANCHOR_MISSING",
        "In",
        "words",
    ),
    ("unit", "words_of", "word", "In", "str(exc)"),
)

PLUGIN_BOOL_TEXTS_141: Final[tuple[tuple[str, str, str, str, str], ...]] = (
    ("gate", "adr141_boundary_rows", "len(cells) < 2", "Or", "not cells[0].startswith('`')"),
    ("gate", "adr141_boundary_rows", "not name", "Or", "name == 'Имя границы'"),
    (
        "gate",
        "adr_boundary_section_lines",
        "line.startswith('## ')",
        "And",
        "ADR_BOUNDARY_SECTION in line",
    ),
    (
        "gate",
        "declared_number_names_141",
        "domain == 'gate'",
        "And",
        "not ((target.id.startswith('MIN_') or target.id.startswith('MAX_')) and target.id.endswith('_141'))",
    ),
    ("gate", "declared_number_names_141", "domain == 'layer'", "And", "target.id.startswith('_')"),
    (
        "gate",
        "declared_number_names_141",
        "domain == 'unit'",
        "And",
        "not target.id.startswith('MIN_')",
    ),
    (
        "gate",
        "declared_number_names_141",
        "not isinstance(value.value, int | float)",
        "Or",
        "isinstance(value.value, bool)",
    ),
    (
        "gate",
        "declared_number_names_141",
        "target.id in found",
        "And",
        "found[target.id] != number",
    ),
    (
        "gate",
        "declared_number_names_141",
        "target.id.startswith('MIN_')",
        "Or",
        "target.id.startswith('MAX_')",
    ),
    (
        "gate",
        "declared_number_names_141",
        "target.id.startswith('MIN_') or target.id.startswith('MAX_')",
        "And",
        "target.id.endswith('_141')",
    ),
    (
        "gate",
        "declared_number_names_141",
        "value is None",
        "Or",
        "not isinstance(value, ast.Constant)",
    ),
    ("gate", "gate_floor_names", "isinstance(t, ast.Name)", "And", "t.id == 'FLOOR_FORMS_140'"),
    ("gate", "gate_floor_names", "value is None", "Or", "not isinstance(value, ast.Tuple)"),
    (
        "gate",
        "gate_self_numbers_141",
        "isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)",
        "And",
        "node.name.startswith('test_')",
    ),
    ("gate", "import_roots", "isinstance(node, ast.ImportFrom)", "And", "node.module"),
    ("gate", "layer_floor_value", "isinstance(target, ast.Name)", "And", "target.id == name"),
    (
        "gate",
        "layer_floor_value",
        "isinstance(value, ast.Constant)",
        "And",
        "isinstance(value.value, int)",
    ),
    (
        "gate",
        "scan_vacuous_with_rows_141",
        "isinstance(node, ast.With | ast.AsyncWith)",
        "And",
        "all((isinstance(child, ast.Pass) for child in node.body))",
    ),
    ("gate", "scan_word_pins_141", "value is None", "Or", "not isinstance(value, ast.Constant)"),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        "callable(getattr(plugins, name))",
        "And",
        "not isinstance(getattr(plugins, name), type)",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        "not callable(getattr(plugins, name))",
        "And",
        "not isinstance(getattr(plugins, name), type)",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        "isinstance(node, ast.Call)",
        "And",
        "isinstance(node.func, ast.Name)",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        "isinstance(node, ast.AnnAssign)",
        "And",
        "isinstance(node.target, ast.Name)",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "isinstance(node, ast.Call)",
        "And",
        "node.func.attr == 'write_text'",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        "isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)",
        "And",
        "node.name.startswith('test_')",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "isinstance(method, ast.FunctionDef)",
        "And",
        "method.name == 'find_spec'",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "isinstance(method, ast.FunctionDef)",
        "And",
        "method.name in ('exec_module', 'create_module')",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "isinstance(node, ast.Call)",
        "And",
        "node.func.attr == 'exec_module'",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "isinstance(node, ast.ClassDef)",
        "And",
        "any((isinstance(method, ast.FunctionDef) and method.name == 'find_spec' for method in node.body))",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        "isinstance(node, ast.FunctionDef)",
        "And",
        "node.name == '__init__'",
    ),
    (
        "gate",
        "top_level_public_names",
        "isinstance(node, ast.AnnAssign)",
        "And",
        "not node.target.id.startswith('_')",
    ),
    (
        "gate",
        "top_level_public_names",
        "isinstance(target, ast.Name)",
        "And",
        "not target.id.startswith('_')",
    ),
    ("gate", "walk", "stack", "And", "stack[-1] == name"),
    (
        "layer",
        "__post_init__",
        "not isinstance(self.module_name, str)",
        "Or",
        "not PLUGIN_MODULE_RE.match(self.module_name)",
    ),
    ("layer", "__post_init__", "self.arity != 0", "Or", "self.returns is not None"),
    ("layer", "__post_init__", "self.arity < 1", "Or", "self.arg is None"),
    (
        "layer",
        "__post_init__",
        "self.kind == PLUGIN_MEMBER_ATTRIBUTE",
        "And",
        "self.arity != 0 or self.arg is not None or self.returns is not None",
    ),
    (
        "layer",
        "__post_init__",
        "self.kind == PLUGIN_MEMBER_METHOD",
        "And",
        "self.arity < 1 or self.arg is None",
    ),
    (
        "layer",
        "__post_init__",
        "self.kind_class == PLUGIN_CLASS_BUILT_IN",
        "And",
        "self.plugin_id is not None",
    ),
    (
        "layer",
        "__post_init__",
        "self.kind_class == PLUGIN_CLASS_BUILT_IN",
        "And",
        "self.plugin_id is not None",
    ),
    (
        "layer",
        "__post_init__",
        "self.kind_class == PLUGIN_CLASS_PLUGIN",
        "And",
        "self.plugin_id is None",
    ),
    (
        "layer",
        "__post_init__",
        "self.kind_class == PLUGIN_CLASS_PLUGIN",
        "And",
        "self.plugin_id is None",
    ),
    ("layer", "_allowed_spec", "spec is None", "Or", "spec.loader is None"),
    (
        "layer",
        "_ancestor_is_named",
        "name != fullname",
        "And",
        "name.split('.')[:len(parts)] == parts",
    ),
    ("layer", "_drop_window_modules", "name == module_name", "Or", "inside"),
    ("layer", "_drop_window_modules", "origin is not None", "And", "directory is not None"),
    ("layer", "_imported_roots", "node.module", "Or", "''"),
    ("layer", "_inside_source_dir", "root_name == fullname", "And", "root_name in _GUARD_ALLOWED"),
    (
        "layer",
        "_module_is_named",
        "module_text == name",
        "Or",
        "module_text.startswith(f'{name}.')",
    ),
    ("layer", "admit_plugin", "candidate is None", "And", "source is None"),
    ("layer", "admit_plugin", "candidate is not None", "Or", "source is not None"),
    ("layer", "admit_plugin", "entry is not None", "And", "candidate is not None"),
    ("layer", "admit_plugin", "isinstance(declared, str)", "And", "declared != plugin_id"),
    ("layer", "admit_plugin", "isinstance(kind, str)", "And", "kind in PLUGIN_UNCARRIED_KINDS"),
    ("layer", "find_spec", "fullname in _GUARD_ALLOWED", "Or", "_ancestor_is_named(fullname)"),
    ("layer", "load_plugin_module", "spec is None", "Or", "spec.loader is None"),
    (
        "layer",
        "normalize_plugin_registry",
        "isinstance(registry, str | bytes | Mapping)",
        "Or",
        "not isinstance(registry, Sequence)",
    ),
    (
        "layer",
        "plugin_id_matches_grammar",
        "isinstance(value, str)",
        "And",
        "PLUGIN_ID_TAIL_RE.match(value[len(PLUGIN_ID_PREFIX):]) is not None",
    ),
    ("layer", "plugin_kind_class", "not isinstance(kind, str)", "Or", "not kind"),
    (
        "layer",
        "plugin_protocol_problems",
        "candidate is None",
        "Or",
        "isinstance(candidate, _CANDIDATE_SCALAR_FORMS)",
    ),
    (
        "layer",
        "plugin_source_problems",
        "isinstance(node, ast.Attribute)",
        "And",
        "node.attr in PLUGIN_SOURCE_FORBIDDEN_MEMBERS",
    ),
    (
        "layer",
        "plugin_source_problems",
        "isinstance(node, ast.Name)",
        "And",
        "node.id in PLUGIN_SOURCE_FORBIDDEN_BUILTINS",
    ),
    (
        "layer",
        "plugin_source_problems",
        "isinstance(node, ast.Name)",
        "And",
        "node.id in PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "layer",
        "plugin_source_problems",
        "token",
        "And",
        "not _module_is_named(token, module_text, allowed_module_names)",
    ),
    (
        "layer",
        "require_plugin_module_name",
        "not isinstance(module_name, str)",
        "Or",
        "not PLUGIN_MODULE_RE.match(module_name)",
    ),
    (
        "unit",
        "test_закрытый_состав_импортов_носителя",
        "isinstance(n, ast.ImportFrom)",
        "And",
        "n.module",
    ),
    (
        "unit",
        "test_закрытый_состав_импортов_носителя",
        "isinstance(node, ast.ImportFrom)",
        "And",
        "node.module",
    ),
    (
        "unit",
        "test_запрет_называет_само_написание_и_его_причину",
        "token.split('.')[0] in detail",
        "Or",
        "token in detail",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "value.startswith('(')",
        "And",
        "value.endswith(')')",
    ),
)

PLUGIN_CONT_SHAPES_141: Final[tuple[tuple[str, str, str, int], ...]] = (
    ("gate", "<module>", "Set", 6),
    ("gate", "<module>", "Set", 15),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 2),
    ("gate", "<module>", "Tuple", 3),
    ("gate", "<module>", "Tuple", 3),
    ("gate", "<module>", "Tuple", 4),
    ("gate", "<module>", "Tuple", 4),
    ("gate", "<module>", "Tuple", 4),
    ("gate", "<module>", "Tuple", 5),
    ("gate", "<module>", "Tuple", 5),
    ("gate", "<module>", "Tuple", 5),
    ("gate", "<module>", "Tuple", 6),
    ("gate", "_enclosing_func_141", "Dict", 0),
    ("gate", "_enclosing_func_141", "List", 0),
    ("gate", "_enclosing_func_141", "Tuple", 2),
    ("gate", "_enclosing_func_141", "Tuple", 2),
    ("gate", "_enclosing_func_141", "Tuple", 2),
    ("gate", "_enclosing_func_141", "Tuple", 2),
    ("gate", "_walk_141", "List", 1),
    ("gate", "adr141_boundary_rows", "Dict", 0),
    ("gate", "adr141_boundary_rows", "ListComp", 1),
    ("gate", "adr141_boundary_rows", "Tuple", 2),
    ("gate", "adr141_boundary_rows", "Tuple", 2),
    ("gate", "adr_boundary_rows", "Dict", 0),
    ("gate", "adr_boundary_rows", "ListComp", 1),
    ("gate", "adr_boundary_rows", "Tuple", 2),
    ("gate", "adr_boundary_rows", "Tuple", 2),
    ("gate", "adr_boundary_section_lines", "Tuple", 2),
    ("gate", "declared_number_names_141", "Dict", 0),
    ("gate", "declared_number_names_141", "List", 0),
    ("gate", "declared_number_names_141", "List", 1),
    ("gate", "declared_number_names_141", "Tuple", 2),
    ("gate", "declared_number_names_141", "Tuple", 2),
    ("gate", "gate_floor_names", "GeneratorExp", 1),
    ("gate", "gate_floor_names", "List", 1),
    ("gate", "gate_floor_names", "SetComp", 1),
    ("gate", "gate_floor_values", "DictComp", 1),
    ("gate", "gate_floor_values", "Tuple", 2),
    ("gate", "gate_self_numbers_141", "GeneratorExp", 2),
    ("gate", "gate_self_numbers_141", "ListComp", 1),
    ("gate", "gate_self_numbers_141", "Tuple", 2),
    ("gate", "gate_self_numbers_141", "Tuple", 2),
    ("gate", "import_roots", "GeneratorExp", 1),
    ("gate", "layer_floor_value", "List", 1),
    ("gate", "scan_assert_text_rows_141", "Dict", 0),
    ("gate", "scan_assert_text_rows_141", "List", 0),
    ("gate", "scan_assert_text_rows_141", "ListComp", 1),
    ("gate", "scan_assert_text_rows_141", "Tuple", 2),
    ("gate", "scan_assert_text_rows_141", "Tuple", 2),
    ("gate", "scan_assert_text_rows_141", "Tuple", 2),
    ("gate", "scan_assert_text_rows_141", "Tuple", 2),
    ("gate", "scan_assert_text_rows_141", "Tuple", 2),
    ("gate", "scan_assert_text_rows_141", "Tuple", 4),
    ("gate", "scan_assert_text_rows_141", "Tuple", 4),
    ("gate", "scan_assert_text_rows_141", "Tuple", 4),
    ("gate", "scan_bool_rows_141", "List", 0),
    ("gate", "scan_bool_rows_141", "Tuple", 2),
    ("gate", "scan_bool_rows_141", "Tuple", 5),
    ("gate", "scan_bool_rows_141", "Tuple", 5),
    ("gate", "scan_bool_rows_141", "Tuple", 5),
    ("gate", "scan_call_rows_141", "Dict", 0),
    ("gate", "scan_call_rows_141", "Dict", 0),
    ("gate", "scan_call_rows_141", "List", 0),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 2),
    ("gate", "scan_call_rows_141", "Tuple", 4),
    ("gate", "scan_call_rows_141", "Tuple", 4),
    ("gate", "scan_call_rows_141", "Tuple", 4),
    ("gate", "scan_compare_rows_141", "GeneratorExp", 1),
    ("gate", "scan_compare_rows_141", "List", 0),
    ("gate", "scan_compare_rows_141", "Tuple", 2),
    ("gate", "scan_compare_rows_141", "Tuple", 5),
    ("gate", "scan_compare_rows_141", "Tuple", 5),
    ("gate", "scan_compare_rows_141", "Tuple", 5),
    ("gate", "scan_compound_rows_141", "Dict", 0),
    ("gate", "scan_compound_rows_141", "GeneratorExp", 1),
    ("gate", "scan_compound_rows_141", "List", 0),
    ("gate", "scan_compound_rows_141", "List", 0),
    ("gate", "scan_compound_rows_141", "ListComp", 1),
    ("gate", "scan_compound_rows_141", "Tuple", 2),
    ("gate", "scan_compound_rows_141", "Tuple", 2),
    ("gate", "scan_compound_rows_141", "Tuple", 2),
    ("gate", "scan_compound_rows_141", "Tuple", 2),
    ("gate", "scan_compound_rows_141", "Tuple", 3),
    ("gate", "scan_compound_rows_141", "Tuple", 3),
    ("gate", "scan_compound_rows_141", "Tuple", 5),
    ("gate", "scan_compound_rows_141", "Tuple", 5),
    ("gate", "scan_compound_rows_141", "Tuple", 5),
    ("gate", "scan_compound_rows_141", "Tuple", 8),
    ("gate", "scan_container_rows_141", "List", 0),
    ("gate", "scan_container_rows_141", "Tuple", 2),
    ("gate", "scan_container_rows_141", "Tuple", 4),
    ("gate", "scan_container_rows_141", "Tuple", 4),
    ("gate", "scan_container_rows_141", "Tuple", 4),
    ("gate", "scan_func_shape_rows_141", "GeneratorExp", 1),
    ("gate", "scan_func_shape_rows_141", "List", 0),
    ("gate", "scan_func_shape_rows_141", "ListComp", 1),
    ("gate", "scan_func_shape_rows_141", "ListComp", 1),
    ("gate", "scan_func_shape_rows_141", "ListComp", 1),
    ("gate", "scan_func_shape_rows_141", "Tuple", 6),
    ("gate", "scan_func_shape_rows_141", "Tuple", 6),
    ("gate", "scan_func_shape_rows_141", "Tuple", 6),
    ("gate", "scan_stunned_hits_141", "List", 0),
    ("gate", "scan_stunned_hits_141", "Tuple", 2),
    ("gate", "scan_stunned_hits_141", "Tuple", 3),
    ("gate", "scan_stunned_hits_141", "Tuple", 3),
    ("gate", "scan_stunned_hits_141", "Tuple", 3),
    ("gate", "scan_stunned_hits_141", "Tuple", 6),
    ("gate", "scan_vacuous_with_rows_141", "GeneratorExp", 1),
    ("gate", "scan_vacuous_with_rows_141", "List", 0),
    ("gate", "scan_vacuous_with_rows_141", "Tuple", 2),
    ("gate", "scan_vacuous_with_rows_141", "Tuple", 3),
    ("gate", "scan_vacuous_with_rows_141", "Tuple", 3),
    ("gate", "scan_vacuous_with_rows_141", "Tuple", 3),
    ("gate", "scan_word_pins_141", "List", 0),
    ("gate", "scan_word_pins_141", "List", 0),
    ("gate", "scan_word_pins_141", "List", 1),
    ("gate", "scan_word_pins_141", "Tuple", 3),
    ("gate", "scan_word_pins_141", "Tuple", 3),
    ("gate", "scan_word_pins_141", "Tuple", 3),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", "ListComp", 1),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", "Tuple", 3),
    ("gate", "test_гейт_держит_свои_числа_проверок_и_утверждений_141", "Tuple", 2),
    ("gate", "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка", "Tuple", 2),
    ("gate", "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка", "Tuple", 2),
    ("gate", "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка", "Tuple", 2),
    ("gate", "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка", "Tuple", 2),
    ("gate", "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка", "Tuple", 2),
    ("gate", "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка", "Tuple", 4),
    ("gate", "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов", "Tuple", 2),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", "GeneratorExp", 1),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", "Tuple", 2),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 2),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 2),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 2),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 2),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 2),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 3),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 4),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "Tuple", 6),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "ListComp", 1),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "ListComp", 1),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "ListComp", 1),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "ListComp", 1),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "GeneratorExp", 1),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "GeneratorExp", 1),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "ListComp", 1),
    ("gate", "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением", "Set", 1),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "Tuple",
        2,
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "Tuple",
        5,
    ),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "SetComp", 1),
    ("gate", "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии", "ListComp", 1),
    ("gate", "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии", "Tuple", 4),
    ("gate", "test_оформление_называет_только_существующие_проверки", "SetComp", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "SetComp", 1),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "List", 0),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "List", 1),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "ListComp", 1),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "Set", 4),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "SetComp", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "GeneratorExp", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "GeneratorExp", 2),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "ListComp", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "ListComp", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "SetComp", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "GeneratorExp", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "List", 2),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "ListComp", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "ListComp", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "ListComp", 2),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "ListComp", 2),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "SetComp", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "Tuple", 2),
    ("gate", "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются", "Set", 2),
    ("gate", "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются", "Tuple", 2),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "List", 1),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "List", 1),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "ListComp", 1),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "ListComp", 1),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "Set", 2),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "Tuple", 2),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "Tuple", 2),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "Set", 2),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "Tuple", 0),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "Tuple", 1),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "Tuple", 2),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "Tuple", 2),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "Tuple", 2),
    ("gate", "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам", "Tuple", 3),
    ("gate", "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам", "Tuple", 3),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "GeneratorExp", 1),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "Set", 2),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "Tuple", 0),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "Tuple", 5),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", "ListComp", 1),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", "Tuple", 2),
    ("gate", "top_level_public_names", "SetComp", 1),
    ("gate", "tz_text", "GeneratorExp", 1),
    ("gate", "walk", "Tuple", 2),
    ("layer", "<module>", "Dict", 1),
    ("layer", "<module>", "Dict", 3),
    ("layer", "<module>", "Dict", 6),
    ("layer", "<module>", "Dict", 11),
    ("layer", "<module>", "Dict", 12),
    ("layer", "<module>", "Dict", 13),
    ("layer", "<module>", "Dict", 15),
    ("layer", "<module>", "Dict", 18),
    ("layer", "<module>", "Dict", 31),
    ("layer", "<module>", "DictComp", 1),
    ("layer", "<module>", "GeneratorExp", 1),
    ("layer", "<module>", "List", 0),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 2),
    ("layer", "<module>", "Tuple", 3),
    ("layer", "<module>", "Tuple", 7),
    ("layer", "<module>", "Tuple", 7),
    ("layer", "<module>", "Tuple", 13),
    ("layer", "<module>", "Tuple", 18),
    ("layer", "<module>", "Tuple", 124),
    ("layer", "PluginAdmission", "Tuple", 2),
    ("layer", "_allowed_spec", "Tuple", 2),
    ("layer", "_ancestor_is_named", "GeneratorExp", 1),
    ("layer", "_drop_window_modules", "Tuple", 2),
    ("layer", "_imported_roots", "GeneratorExp", 1),
    ("layer", "_imported_roots", "Tuple", 0),
    ("layer", "_imported_roots", "Tuple", 0),
    ("layer", "_imported_roots", "Tuple", 1),
    ("layer", "_imported_roots", "Tuple", 1),
    ("layer", "_imported_roots", "Tuple", 2),
    ("layer", "_imported_roots", "Tuple", 2),
    ("layer", "_imported_roots", "Tuple", 2),
    ("layer", "_imported_roots", "Tuple", 2),
    ("layer", "_imported_roots", "Tuple", 2),
    ("layer", "_member_problems", "Tuple", 0),
    ("layer", "_member_problems", "Tuple", 0),
    ("layer", "_member_problems", "Tuple", 1),
    ("layer", "_member_problems", "Tuple", 1),
    ("layer", "_member_problems", "Tuple", 1),
    ("layer", "_member_problems", "Tuple", 1),
    ("layer", "_member_problems", "Tuple", 1),
    ("layer", "_member_problems", "Tuple", 1),
    ("layer", "_member_problems", "Tuple", 2),
    ("layer", "_member_problems", "Tuple", 2),
    ("layer", "_module_is_named", "GeneratorExp", 1),
    ("layer", "_signature_of", "List", 0),
    ("layer", "_signature_of", "Tuple", 2),
    ("layer", "_signature_of", "Tuple", 2),
    ("layer", "_signature_of", "Tuple", 2),
    ("layer", "_signature_of", "Tuple", 2),
    ("layer", "_signature_of", "Tuple", 2),
    ("layer", "_statement_texts", "Dict", 0),
    ("layer", "_statement_texts", "Tuple", 2),
    ("layer", "_statement_texts", "Tuple", 2),
    ("layer", "_tz_signature_members", "List", 0),
    ("layer", "_tz_signature_members", "List", 0),
    ("layer", "_tz_signature_members", "Tuple", 2),
    ("layer", "_tz_signature_members", "Tuple", 2),
    ("layer", "_tz_signature_members", "Tuple", 2),
    ("layer", "_tz_signature_members", "Tuple", 2),
    ("layer", "_tz_signature_problems", "DictComp", 1),
    ("layer", "_tz_signature_problems", "GeneratorExp", 1),
    ("layer", "_tz_signature_problems", "List", 0),
    ("layer", "_tz_signature_problems", "Tuple", 2),
    ("layer", "_tz_signature_problems", "Tuple", 2),
    ("layer", "_tz_signature_problems", "Tuple", 2),
    ("layer", "_within", "Tuple", 2),
    ("layer", "admit_plugin", "DictComp", 1),
    ("layer", "admit_plugin", "List", 0),
    ("layer", "admit_plugin", "Tuple", 0),
    ("layer", "admit_plugin", "Tuple", 0),
    ("layer", "admit_plugin", "Tuple", 1),
    ("layer", "admit_plugin", "Tuple", 1),
    ("layer", "load_plugin_module", "GeneratorExp", 1),
    ("layer", "load_plugin_module", "List", 1),
    ("layer", "load_plugin_module", "Tuple", 0),
    ("layer", "load_plugin_module", "Tuple", 2),
    ("layer", "normalize_plugin_registry", "List", 0),
    ("layer", "normalize_plugin_registry", "ListComp", 1),
    ("layer", "normalize_plugin_registry", "ListComp", 1),
    ("layer", "normalize_plugin_registry", "SetComp", 1),
    ("layer", "normalize_plugin_registry", "SetComp", 1),
    ("layer", "normalize_plugin_registry", "Tuple", 2),
    ("layer", "normalize_plugin_registry", "Tuple", 2),
    ("layer", "plugin_guard_allowed_names", "Tuple", 0),
    ("layer", "plugin_guard_allowed_names", "Tuple", 2),
    ("layer", "plugin_protocol_expected", "GeneratorExp", 1),
    ("layer", "plugin_protocol_expected", "Tuple", 2),
    ("layer", "plugin_protocol_problems", "List", 0),
    ("layer", "plugin_protocol_problems", "Tuple", 2),
    ("layer", "plugin_protocol_signature", "Dict", 0),
    ("layer", "plugin_protocol_signature", "Tuple", 2),
    ("layer", "plugin_protocol_signature", "Tuple", 2),
    ("layer", "plugin_protocol_signature", "Tuple", 2),
    ("layer", "plugin_protocol_words", "GeneratorExp", 1),
    ("layer", "plugin_protocol_words", "Tuple", 2),
    ("layer", "plugin_refusal_log", "GeneratorExp", 1),
    ("layer", "plugin_refusal_log", "Tuple", 2),
    ("layer", "plugin_refusal_words", "GeneratorExp", 1),
    ("layer", "plugin_refusal_words", "Tuple", 2),
    ("layer", "plugin_registry_ids", "GeneratorExp", 1),
    ("layer", "plugin_registry_ids", "Tuple", 2),
    ("layer", "plugin_source_problems", "DictComp", 1),
    ("layer", "plugin_source_problems", "List", 0),
    ("layer", "plugin_source_problems", "Tuple", 0),
    ("layer", "plugin_source_problems", "Tuple", 1),
    ("layer", "plugin_source_problems", "Tuple", 2),
    ("layer", "plugin_source_problems", "Tuple", 2),
    ("layer", "plugin_source_problems", "Tuple", 2),
    ("layer", "plugin_source_problems", "Tuple", 2),
    ("layer", "plugin_source_problems", "Tuple", 2),
    ("layer", "plugin_source_words", "GeneratorExp", 1),
    ("layer", "plugin_source_words", "Tuple", 2),
    ("layer", "plugin_tz_53_anchor_problems", "GeneratorExp", 1),
    ("layer", "plugin_tz_53_anchor_problems", "Tuple", 0),
    ("layer", "plugin_tz_53_anchor_problems", "Tuple", 1),
    ("layer", "plugin_tz_53_anchor_problems", "Tuple", 1),
    ("layer", "plugin_tz_53_anchor_problems", "Tuple", 2),
    ("layer", "plugin_tz_53_anchor_words", "GeneratorExp", 1),
    ("layer", "plugin_tz_53_anchor_words", "Tuple", 2),
    ("layer", "plugin_tz_54_anchor_problems", "GeneratorExp", 1),
    ("layer", "plugin_tz_54_anchor_problems", "List", 0),
    ("layer", "plugin_tz_54_anchor_problems", "SetComp", 1),
    ("layer", "plugin_tz_54_anchor_problems", "Tuple", 2),
    ("layer", "plugin_tz_54_anchor_words", "GeneratorExp", 1),
    ("layer", "plugin_tz_54_anchor_words", "Tuple", 2),
    ("layer", "plugin_tz_anchor_problems", "List", 0),
    ("layer", "plugin_tz_anchor_problems", "Tuple", 2),
    ("layer", "plugin_tz_anchor_words", "GeneratorExp", 1),
    ("layer", "plugin_tz_anchor_words", "Tuple", 2),
    ("layer", "worst_state", "GeneratorExp", 1),
    ("layer", "worst_state", "ListComp", 1),
    ("unit", "<module>", "Tuple", 0),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 1),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 2),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 4),
    ("unit", "<module>", "Tuple", 7),
    ("unit", "<module>", "Tuple", 10),
    ("unit", "<module>", "Tuple", 13),
    ("unit", "<module>", "Tuple", 42),
    ("unit", "ArgName", "Dict", 0),
    ("unit", "ArgName", "Tuple", 2),
    ("unit", "Arity", "Dict", 0),
    ("unit", "Arity", "Tuple", 2),
    ("unit", "ArityProbe", "Dict", 0),
    ("unit", "ArityProbe", "Tuple", 2),
    ("unit", "Good", "Dict", 0),
    ("unit", "Good", "Tuple", 2),
    ("unit", "NotCallable", "Dict", 0),
    ("unit", "NotCallable", "Tuple", 2),
    ("unit", "Three", "Dict", 0),
    ("unit", "Three", "Tuple", 2),
    ("unit", "_fixture_tz", "GeneratorExp", 1),
    ("unit", "_fixture_tz", "Tuple", 2),
    ("unit", "admit_case", "Set", 3),
    ("unit", "admit_case", "Tuple", 2),
    ("unit", "decide", "List", 0),
    ("unit", "decide", "List", 0),
    ("unit", "decide", "List", 0),
    ("unit", "decide", "List", 0),
    ("unit", "decide", "List", 0),
    ("unit", "decide", "List", 0),
    ("unit", "member_cut", "DictComp", 1),
    ("unit", "member_cut", "Tuple", 0),
    ("unit", "second_guard", "List", 1),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", "Tuple", 3),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", "Tuple", 9),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 0),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 3),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Dict", 3),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "List", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "List", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 0),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 5),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Tuple", 9),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "Tuple", 0),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "Tuple", 0),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "Tuple", 0),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "Tuple", 0),
    ("unit", "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно", "Tuple", 0),
    ("unit", "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно", "Tuple", 0),
    ("unit", "test_закрытый_состав_импортов_носителя", "GeneratorExp", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "SetComp", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "Tuple", 10),
    ("unit", "test_закрытый_состав_импортов_носителя", "Tuple", 17),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "GeneratorExp", 1),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "Tuple", 2),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "GeneratorExp", 1),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "Set", 4),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "SetComp", 1),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "Tuple", 0),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "Tuple", 0),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "Tuple", 0),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "Tuple", 2),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "Tuple", 2),
    ("unit", "test_кандидат_не_той_формы_отказывается_до_разбора", "Tuple", 3),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "Tuple", 3),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "GeneratorExp", 1),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "Tuple", 2),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "Tuple", 4),
    ("unit", "test_кривая_сигнатура_называется_арностью_или_именем_аргумента", "GeneratorExp", 1),
    ("unit", "test_кривая_сигнатура_называется_арностью_или_именем_аргумента", "Tuple", 1),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "GeneratorExp", 1),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "GeneratorExp", 1),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "Tuple", 2),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "List", 1),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "List", 1),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "ListComp", 1),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "Tuple", 2),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "ListComp", 1),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "ListComp", 1),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "Tuple", 0),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "Tuple", 1),
    ("unit", "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа", "List", 1),
    ("unit", "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа", "ListComp", 1),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Dict", 1),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Dict", 1),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "List", 0),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Tuple", 0),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Tuple", 0),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Tuple", 2),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Tuple", 2),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Tuple", 2),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "Dict", 1),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "Set", 4),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "Tuple", 0),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "Tuple", 4),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "Dict", 7),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "DictComp", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "GeneratorExp", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "ListComp", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "Tuple", 2),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "Tuple", 2),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "Tuple", 2),
    ("unit", "test_протокол_принимает_законного_кандидата", "Dict", 0),
    ("unit", "test_протокол_принимает_законного_кандидата", "Tuple", 0),
    ("unit", "test_протокол_принимает_законного_кандидата", "Tuple", 0),
    ("unit", "test_протокол_принимает_законного_кандидата", "Tuple", 0),
    ("unit", "test_протокол_принимает_законного_кандидата", "Tuple", 1),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "List", 0),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "List", 2),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "List", 2),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "ListComp", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "SetComp", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 0),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 2),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "Tuple", 7),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "Set", 2),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "Set", 2),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "Tuple", 2),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "GeneratorExp", 1),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "GeneratorExp", 1),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "Tuple", 1),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "GeneratorExp", 1),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "List", 0),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "List", 1),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "List", 1),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "List", 2),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "List", 2),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "Tuple", 0),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "Tuple", 0),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Dict", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Dict", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Dict", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 2),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 2),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 2),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 2),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 3),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "Tuple", 3),
    ("unit", "words_of", "GeneratorExp", 1),
    ("unit", "words_of", "Tuple", 2),
)

PLUGIN_CALL_SHAPES_141: Final[tuple[tuple[str, str, str, int], ...]] = (
    ("gate", "<module>", "_token", 7),
    ("gate", "<module>", "compile", 2),
    ("gate", "<module>", "frozenset", 2),
    ("gate", "_agreement_141", "len", 4),
    ("gate", "_agreement_141", "list", 1),
    ("gate", "_call_name_141", "isinstance", 2),
    ("gate", "_call_name_141", "type", 1),
    ("gate", "_enclosing_func_141", "walk", 1),
    ("gate", "_literal_registry_roots_141", "add", 1),
    ("gate", "_literal_registry_roots_141", "id", 1),
    ("gate", "_literal_registry_roots_141", "isinstance", 2),
    ("gate", "_literal_registry_roots_141", "set", 1),
    ("gate", "_registry_path_141", "AssertionError", 1),
    ("gate", "_registry_path_141", "Path", 1),
    ("gate", "_token", "join", 1),
    ("gate", "_walk_141", "extend", 1),
    ("gate", "_walk_141", "id", 1),
    ("gate", "_walk_141", "iter_child_nodes", 1),
    ("gate", "_walk_141", "pop", 1),
    ("gate", "adr141_boundary_rows", "AssertionError", 1),
    ("gate", "adr141_boundary_rows", "find", 1),
    ("gate", "adr141_boundary_rows", "int", 1),
    ("gate", "adr141_boundary_rows", "len", 1),
    ("gate", "adr141_boundary_rows", "read_text", 1),
    ("gate", "adr141_boundary_rows", "split", 2),
    ("gate", "adr141_boundary_rows", "splitlines", 1),
    ("gate", "adr141_boundary_rows", "startswith", 2),
    ("gate", "adr141_boundary_rows", "strip", 4),
    ("gate", "adr_boundary_rows", "adr_boundary_section_lines", 1),
    ("gate", "adr_boundary_rows", "fullmatch", 1),
    ("gate", "adr_boundary_rows", "int", 1),
    ("gate", "adr_boundary_rows", "len", 1),
    ("gate", "adr_boundary_rows", "split", 1),
    ("gate", "adr_boundary_rows", "strip", 4),
    ("gate", "adr_boundary_section_lines", "AssertionError", 1),
    ("gate", "adr_boundary_section_lines", "adr_text", 1),
    ("gate", "adr_boundary_section_lines", "enumerate", 1),
    ("gate", "adr_boundary_section_lines", "len", 1),
    ("gate", "adr_boundary_section_lines", "range", 1),
    ("gate", "adr_boundary_section_lines", "splitlines", 1),
    ("gate", "adr_boundary_section_lines", "startswith", 2),
    ("gate", "adr_text", "read_text", 1),
    ("gate", "declared_number_names_141", "AssertionError", 1),
    ("gate", "declared_number_names_141", "_registry_path_141", 2),
    ("gate", "declared_number_names_141", "endswith", 1),
    ("gate", "declared_number_names_141", "int", 1),
    ("gate", "declared_number_names_141", "isinstance", 6),
    ("gate", "declared_number_names_141", "list", 1),
    ("gate", "declared_number_names_141", "parse", 1),
    ("gate", "declared_number_names_141", "read_text", 1),
    ("gate", "declared_number_names_141", "startswith", 4),
    ("gate", "declared_number_names_141", "str", 1),
    ("gate", "gate_floor_names", "AssertionError", 3),
    ("gate", "gate_floor_names", "Path", 1),
    ("gate", "gate_floor_names", "any", 1),
    ("gate", "gate_floor_names", "isinstance", 5),
    ("gate", "gate_floor_names", "len", 2),
    ("gate", "gate_floor_names", "list", 1),
    ("gate", "gate_floor_names", "parse", 1),
    ("gate", "gate_floor_names", "read_text", 1),
    ("gate", "gate_floor_values", "gate_floor_names", 1),
    ("gate", "gate_floor_values", "globals", 1),
    ("gate", "gate_floor_values", "int", 1),
    ("gate", "gate_self_numbers_141", "Path", 1),
    ("gate", "gate_self_numbers_141", "isinstance", 2),
    ("gate", "gate_self_numbers_141", "len", 1),
    ("gate", "gate_self_numbers_141", "parse", 1),
    ("gate", "gate_self_numbers_141", "read_text", 1),
    ("gate", "gate_self_numbers_141", "startswith", 1),
    ("gate", "gate_self_numbers_141", "sum", 1),
    ("gate", "gate_self_numbers_141", "walk", 1),
    ("gate", "import_roots", "add", 1),
    ("gate", "import_roots", "isinstance", 2),
    ("gate", "import_roots", "set", 1),
    ("gate", "import_roots", "split", 2),
    ("gate", "import_roots", "update", 1),
    ("gate", "import_roots", "walk", 1),
    ("gate", "layer_floor_value", "AssertionError", 1),
    ("gate", "layer_floor_value", "isinstance", 5),
    ("gate", "layer_floor_value", "layer_tree", 1),
    ("gate", "layer_tree", "parse", 1),
    ("gate", "layer_tree", "read_text", 1),
    ("gate", "layer_tree", "str", 1),
    ("gate", "plugins_source", "read_text", 1),
    ("gate", "plugins_tree", "parse", 1),
    ("gate", "plugins_tree", "plugins_source", 1),
    ("gate", "plugins_tree", "str", 1),
    ("gate", "scan_assert_text_rows_141", "_enclosing_func_141", 1),
    ("gate", "scan_assert_text_rows_141", "_registry_path_141", 2),
    ("gate", "scan_assert_text_rows_141", "append", 1),
    ("gate", "scan_assert_text_rows_141", "get", 2),
    ("gate", "scan_assert_text_rows_141", "isinstance", 1),
    ("gate", "scan_assert_text_rows_141", "parse", 1),
    ("gate", "scan_assert_text_rows_141", "read_text", 1),
    ("gate", "scan_assert_text_rows_141", "sort", 2),
    ("gate", "scan_assert_text_rows_141", "str", 1),
    ("gate", "scan_assert_text_rows_141", "unparse", 1),
    ("gate", "scan_assert_text_rows_141", "walk", 1),
    ("gate", "scan_bool_rows_141", "_enclosing_func_141", 1),
    ("gate", "scan_bool_rows_141", "_registry_path_141", 2),
    ("gate", "scan_bool_rows_141", "append", 1),
    ("gate", "scan_bool_rows_141", "get", 1),
    ("gate", "scan_bool_rows_141", "isinstance", 1),
    ("gate", "scan_bool_rows_141", "parse", 1),
    ("gate", "scan_bool_rows_141", "read_text", 1),
    ("gate", "scan_bool_rows_141", "sort", 1),
    ("gate", "scan_bool_rows_141", "str", 1),
    ("gate", "scan_bool_rows_141", "type", 1),
    ("gate", "scan_bool_rows_141", "unparse", 2),
    ("gate", "scan_bool_rows_141", "walk", 1),
    ("gate", "scan_call_rows_141", "_call_name_141", 1),
    ("gate", "scan_call_rows_141", "_enclosing_func_141", 1),
    ("gate", "scan_call_rows_141", "_registry_path_141", 2),
    ("gate", "scan_call_rows_141", "append", 1),
    ("gate", "scan_call_rows_141", "get", 2),
    ("gate", "scan_call_rows_141", "isinstance", 1),
    ("gate", "scan_call_rows_141", "items", 2),
    ("gate", "scan_call_rows_141", "parse", 1),
    ("gate", "scan_call_rows_141", "read_text", 1),
    ("gate", "scan_call_rows_141", "setdefault", 1),
    ("gate", "scan_call_rows_141", "sort", 1),
    ("gate", "scan_call_rows_141", "str", 1),
    ("gate", "scan_call_rows_141", "walk", 1),
    ("gate", "scan_compare_rows_141", "_enclosing_func_141", 1),
    ("gate", "scan_compare_rows_141", "_registry_path_141", 2),
    ("gate", "scan_compare_rows_141", "append", 1),
    ("gate", "scan_compare_rows_141", "get", 1),
    ("gate", "scan_compare_rows_141", "isinstance", 1),
    ("gate", "scan_compare_rows_141", "join", 1),
    ("gate", "scan_compare_rows_141", "parse", 1),
    ("gate", "scan_compare_rows_141", "read_text", 1),
    ("gate", "scan_compare_rows_141", "sort", 1),
    ("gate", "scan_compare_rows_141", "str", 1),
    ("gate", "scan_compare_rows_141", "type", 1),
    ("gate", "scan_compare_rows_141", "unparse", 2),
    ("gate", "scan_compare_rows_141", "walk", 1),
    ("gate", "scan_compound_rows_141", "_enclosing_func_141", 1),
    ("gate", "scan_compound_rows_141", "_registry_path_141", 2),
    ("gate", "scan_compound_rows_141", "append", 2),
    ("gate", "scan_compound_rows_141", "get", 2),
    ("gate", "scan_compound_rows_141", "isinstance", 3),
    ("gate", "scan_compound_rows_141", "iter_fields", 1),
    ("gate", "scan_compound_rows_141", "join", 2),
    ("gate", "scan_compound_rows_141", "parse", 1),
    ("gate", "scan_compound_rows_141", "read_text", 1),
    ("gate", "scan_compound_rows_141", "sort", 2),
    ("gate", "scan_compound_rows_141", "str", 1),
    ("gate", "scan_compound_rows_141", "type", 2),
    ("gate", "scan_compound_rows_141", "walk", 1),
    ("gate", "scan_container_rows_141", "_enclosing_func_141", 1),
    ("gate", "scan_container_rows_141", "_literal_registry_roots_141", 1),
    ("gate", "scan_container_rows_141", "_registry_path_141", 2),
    ("gate", "scan_container_rows_141", "_walk_141", 1),
    ("gate", "scan_container_rows_141", "append", 1),
    ("gate", "scan_container_rows_141", "get", 1),
    ("gate", "scan_container_rows_141", "isinstance", 3),
    ("gate", "scan_container_rows_141", "len", 3),
    ("gate", "scan_container_rows_141", "parse", 1),
    ("gate", "scan_container_rows_141", "read_text", 1),
    ("gate", "scan_container_rows_141", "set", 1),
    ("gate", "scan_container_rows_141", "sort", 1),
    ("gate", "scan_container_rows_141", "str", 1),
    ("gate", "scan_container_rows_141", "type", 1),
    ("gate", "scan_func_shape_rows_141", "_registry_path_141", 2),
    ("gate", "scan_func_shape_rows_141", "append", 3),
    ("gate", "scan_func_shape_rows_141", "isinstance", 2),
    ("gate", "scan_func_shape_rows_141", "join", 2),
    ("gate", "scan_func_shape_rows_141", "len", 2),
    ("gate", "scan_func_shape_rows_141", "parse", 1),
    ("gate", "scan_func_shape_rows_141", "read_text", 1),
    ("gate", "scan_func_shape_rows_141", "sort", 1),
    ("gate", "scan_func_shape_rows_141", "str", 1),
    ("gate", "scan_func_shape_rows_141", "type", 1),
    ("gate", "scan_func_shape_rows_141", "walk", 1),
    ("gate", "scan_stunned_hits_141", "_registry_path_141", 1),
    ("gate", "scan_stunned_hits_141", "_token", 6),
    ("gate", "scan_stunned_hits_141", "append", 1),
    ("gate", "scan_stunned_hits_141", "enumerate", 1),
    ("gate", "scan_stunned_hits_141", "read_text", 1),
    ("gate", "scan_stunned_hits_141", "splitlines", 1),
    ("gate", "scan_vacuous_with_rows_141", "_enclosing_func_141", 1),
    ("gate", "scan_vacuous_with_rows_141", "_registry_path_141", 2),
    ("gate", "scan_vacuous_with_rows_141", "all", 1),
    ("gate", "scan_vacuous_with_rows_141", "append", 1),
    ("gate", "scan_vacuous_with_rows_141", "get", 1),
    ("gate", "scan_vacuous_with_rows_141", "isinstance", 2),
    ("gate", "scan_vacuous_with_rows_141", "parse", 1),
    ("gate", "scan_vacuous_with_rows_141", "read_text", 1),
    ("gate", "scan_vacuous_with_rows_141", "sort", 1),
    ("gate", "scan_vacuous_with_rows_141", "str", 1),
    ("gate", "scan_vacuous_with_rows_141", "walk", 1),
    ("gate", "scan_word_pins_141", "_registry_path_141", 2),
    ("gate", "scan_word_pins_141", "append", 1),
    ("gate", "scan_word_pins_141", "isinstance", 5),
    ("gate", "scan_word_pins_141", "list", 1),
    ("gate", "scan_word_pins_141", "parse", 1),
    ("gate", "scan_word_pins_141", "read_text", 1),
    ("gate", "scan_word_pins_141", "repr", 1),
    ("gate", "scan_word_pins_141", "sort", 1),
    ("gate", "scan_word_pins_141", "str", 1),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", "Path", 1),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", "read_text", 1),
    ("gate", "test_вызовы_заперты_множеством_имён_по_функциям", "_agreement_141", 1),
    ("gate", "test_вызовы_заперты_множеством_имён_по_функциям", "len", 1),
    ("gate", "test_вызовы_заперты_множеством_имён_по_функциям", "list", 1),
    ("gate", "test_вызовы_заперты_множеством_имён_по_функциям", "scan_call_rows_141", 1),
    ("gate", "test_гейт_держит_свои_числа_проверок_и_утверждений_141", "gate_self_numbers_141", 1),
    ("gate", "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка", "len", 3),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "plugin_id_matches_grammar",
        1,
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        "adr_boundary_rows",
        1,
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        "gate_floor_values",
        1,
    ),
    ("gate", "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов", "items", 1),
    ("gate", "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов", "len", 4),
    ("gate", "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов", "set", 4),
    ("gate", "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов", "sorted", 2),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", "adr_text", 1),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", "glob", 1),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", "len", 1),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", "sorted", 1),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "dict", 3),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "items", 1),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "len", 4),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "set", 4),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "strip", 1),
    ("gate", "test_значения_слов_заперты_реестром_без_литералов_в_проверке", "_agreement_141", 1),
    ("gate", "test_значения_слов_заперты_реестром_без_литералов_в_проверке", "len", 1),
    ("gate", "test_значения_слов_заперты_реестром_без_литералов_в_проверке", "list", 1),
    (
        "gate",
        "test_значения_слов_заперты_реестром_без_литералов_в_проверке",
        "scan_word_pins_141",
        1,
    ),
    ("gate", "test_имена_границ_гейта_заперты_закрытым_перечнем", "gate_floor_names", 1),
    ("gate", "test_имена_границ_гейта_заперты_закрытым_перечнем", "len", 2),
    ("gate", "test_имена_границ_гейта_заперты_закрытым_перечнем", "sorted", 1),
    ("gate", "test_имена_границ_гейта_заперты_закрытым_перечнем", "tuple", 1),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "callable", 2),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "getattr", 5),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "hasattr", 1),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "isinstance", 3),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "len", 6),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", "sorted", 3),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "count", 1),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "isinstance", 2),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "plugins_source", 1),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "plugins_tree", 1),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "sum", 2),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", "walk", 1),
    ("gate", "test_контейнеры_заперты_числом_элементов", "_agreement_141", 1),
    ("gate", "test_контейнеры_заперты_числом_элементов", "len", 1),
    ("gate", "test_контейнеры_заперты_числом_элементов", "list", 1),
    ("gate", "test_контейнеры_заперты_числом_элементов", "scan_container_rows_141", 1),
    ("gate", "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением", "dict", 1),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "items",
        1,
    ),
    ("gate", "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением", "len", 2),
    ("gate", "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением", "set", 2),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "sorted",
        1,
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "strip",
        1,
    ),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "import_roots", 1),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "isinstance", 2),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "len", 2),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "plugins_source", 1),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "plugins_tree", 2),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "set", 4),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "sorted", 3),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", "walk", 1),
    ("gate", "test_оглушённые_сравнения_и_пропуски_находятся_во_всех_доменах", "len", 1),
    (
        "gate",
        "test_оглушённые_сравнения_и_пропуски_находятся_во_всех_доменах",
        "scan_stunned_hits_141",
        1,
    ),
    ("gate", "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии", "adr_text", 1),
    ("gate", "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии", "len", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "Path", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "adr_text", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "findall", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "isinstance", 2),
    ("gate", "test_оформление_называет_только_существующие_проверки", "layer_tree", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "parse", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "read_text", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "set", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "sorted", 1),
    ("gate", "test_оформление_называет_только_существующие_проверки", "walk", 2),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "isinstance", 4),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "isupper", 1),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "layer_floor_value", 2),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "layer_tree", 1),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "set", 1),
    ("gate", "test_оффлайн_половина_держит_свои_реестры_пары_и_границы", "sorted", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "isinstance", 5),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "layer_tree", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "len", 2),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "read_text", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "sorted", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "startswith", 1),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "sum", 2),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", "walk", 3),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "any", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "isinstance", 8),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "len", 6),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "plugins_source", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "plugins_tree", 1),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "set", 3),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "sorted", 2),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", "walk", 1),
    ("gate", "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются", "isdisjoint", 1),
    ("gate", "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются", "len", 4),
    ("gate", "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются", "set", 1),
    ("gate", "test_поверхность_модуля_сверяется_двумя_независимыми_счётами", "len", 4),
    ("gate", "test_поверхность_модуля_сверяется_двумя_независимыми_счётами", "list", 1),
    ("gate", "test_поверхность_модуля_сверяется_двумя_независимыми_счётами", "plugins_tree", 1),
    ("gate", "test_поверхность_модуля_сверяется_двумя_независимыми_счётами", "set", 5),
    ("gate", "test_поверхность_модуля_сверяется_двумя_независимыми_счётами", "sorted", 3),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        "top_level_public_names",
        1,
    ),
    ("gate", "test_пустые_тела_оболочек_узаконены_поимённо", "_agreement_141", 1),
    ("gate", "test_пустые_тела_оболочек_узаконены_поимённо", "len", 1),
    ("gate", "test_пустые_тела_оболочек_узаконены_поимённо", "list", 1),
    ("gate", "test_пустые_тела_оболочек_узаконены_поимённо", "scan_vacuous_with_rows_141", 1),
    ("gate", "test_реестр_пакетов_AGENTS_называет_пакет_движка", "read_text", 1),
    ("gate", "test_род_неисправности_ставит_каждое_слово_дефекта_данных", "dict", 2),
    ("gate", "test_род_неисправности_ставит_каждое_слово_дефекта_данных", "len", 3),
    ("gate", "test_род_неисправности_ставит_каждое_слово_дефекта_данных", "set", 6),
    ("gate", "test_род_неисправности_ставит_каждое_слово_дефекта_данных", "values", 1),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "issubclass", 2),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "len", 2),
    ("gate", "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка", "set", 3),
    ("gate", "test_связки_ветвей_заперты_начертанием", "_agreement_141", 1),
    ("gate", "test_связки_ветвей_заперты_начертанием", "len", 1),
    ("gate", "test_связки_ветвей_заперты_начертанием", "list", 1),
    ("gate", "test_связки_ветвей_заперты_начертанием", "scan_bool_rows_141", 1),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "len", 2),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "raises", 2),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "reversed", 1),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "tuple", 1),
    ("gate", "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту", "worst_state", 5),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        "getattr",
        1,
    ),
    ("gate", "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам", "len", 3),
    ("gate", "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам", "set", 3),
    ("gate", "test_составные_узлы_заперты_родом_детей", "_agreement_141", 1),
    ("gate", "test_составные_узлы_заперты_родом_детей", "len", 1),
    ("gate", "test_составные_узлы_заперты_родом_детей", "list", 1),
    ("gate", "test_составные_узлы_заперты_родом_детей", "scan_compound_rows_141", 1),
    ("gate", "test_сравнения_трёх_доменов_заперты_начертанием", "_agreement_141", 1),
    ("gate", "test_сравнения_трёх_доменов_заперты_начертанием", "len", 1),
    ("gate", "test_сравнения_трёх_доменов_заперты_начертанием", "list", 1),
    ("gate", "test_сравнения_трёх_доменов_заперты_начертанием", "scan_compare_rows_141", 1),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "dict", 1),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "len", 1),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "plugin_tz_anchor_words",
        1,
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "require_tz_anchors",
        1,
    ),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "set", 1),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "tuple", 2),
    ("gate", "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов", "tz_text", 1),
    ("gate", "test_тела_функций_заперты_формой_высказываний", "_agreement_141", 1),
    ("gate", "test_тела_функций_заперты_формой_высказываний", "len", 1),
    ("gate", "test_тела_функций_заперты_формой_высказываний", "list", 1),
    ("gate", "test_тела_функций_заперты_формой_высказываний", "scan_func_shape_rows_141", 1),
    ("gate", "test_утверждения_заперты_начертанием_условия", "_agreement_141", 1),
    ("gate", "test_утверждения_заперты_начертанием_условия", "len", 1),
    ("gate", "test_утверждения_заперты_начертанием_условия", "list", 1),
    ("gate", "test_утверждения_заперты_начертанием_условия", "scan_assert_text_rows_141", 1),
    ("gate", "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны", "len", 2),
    ("gate", "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны", "set", 1),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "startswith",
        1,
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "tz_text",
        1,
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        "adr141_boundary_rows",
        1,
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        "declared_number_names_141",
        1,
    ),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", "items", 1),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", "join", 1),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", "len", 1),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", "set", 4),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", "sorted", 1),
    ("gate", "top_level_public_names", "add", 2),
    ("gate", "top_level_public_names", "isinstance", 5),
    ("gate", "top_level_public_names", "set", 1),
    ("gate", "top_level_public_names", "startswith", 3),
    ("gate", "tz_text", "join", 1),
    ("gate", "tz_text", "read_text", 1),
    ("gate", "walk", "append", 1),
    ("gate", "walk", "getattr", 2),
    ("gate", "walk", "isinstance", 2),
    ("gate", "walk", "iter_child_nodes", 1),
    ("gate", "walk", "pop", 1),
    ("gate", "walk", "walk", 1),
    ("layer", "<module>", "MappingProxyType", 10),
    ("layer", "<module>", "_attribute", 2),
    ("layer", "<module>", "_method", 5),
    ("layer", "<module>", "compile", 3),
    ("layer", "<module>", "frozenset", 3),
    ("layer", "<module>", "items", 1),
    ("layer", "<module>", "len", 1),
    ("layer", "<module>", "startswith", 1),
    ("layer", "PluginAdmission", "dataclass", 1),
    ("layer", "PluginEntry", "dataclass", 1),
    ("layer", "PluginMember", "dataclass", 1),
    ("layer", "PluginProblem", "dataclass", 1),
    ("layer", "__post_init__", "PluginDataError", 2),
    ("layer", "__post_init__", "PluginSetupError", 14),
    ("layer", "__post_init__", "isinstance", 1),
    ("layer", "__post_init__", "join", 4),
    ("layer", "__post_init__", "match", 1),
    ("layer", "__post_init__", "plugin_kind_of_id", 1),
    ("layer", "__post_init__", "split", 1),
    ("layer", "__post_init__", "worst_state", 1),
    ("layer", "_allowed_spec", "PluginDataError", 1),
    ("layer", "_allowed_spec", "PluginProblem", 1),
    ("layer", "_allowed_spec", "_note_refusal", 1),
    ("layer", "_allowed_spec", "is_file", 1),
    ("layer", "_allowed_spec", "joinpath", 1),
    ("layer", "_allowed_spec", "spec_from_file_location", 1),
    ("layer", "_allowed_spec", "split", 1),
    ("layer", "_allowed_spec", "with_suffix", 1),
    ("layer", "_ancestor_is_named", "any", 1),
    ("layer", "_ancestor_is_named", "len", 1),
    ("layer", "_ancestor_is_named", "split", 2),
    ("layer", "_attribute", "PluginMember", 1),
    ("layer", "_drop_window_modules", "Path", 1),
    ("layer", "_drop_window_modules", "getattr", 1),
    ("layer", "_drop_window_modules", "list", 1),
    ("layer", "_drop_window_modules", "relative_to", 1),
    ("layer", "_drop_window_modules", "resolve", 1),
    ("layer", "_drop_window_modules", "str", 1),
    ("layer", "_facts_strategy_kind", "PluginDataError", 2),
    ("layer", "_facts_strategy_kind", "getattr", 1),
    ("layer", "_facts_strategy_kind", "isinstance", 1),
    ("layer", "_facts_strategy_kind", "type", 2),
    ("layer", "_forbidden_root_reason", "get", 1),
    ("layer", "_imported_roots", "isinstance", 2),
    ("layer", "_imported_roots", "split", 2),
    ("layer", "_imported_roots", "tuple", 1),
    ("layer", "_inside_source_dir", "Path", 1),
    ("layer", "_inside_source_dir", "_within", 1),
    ("layer", "_inside_source_dir", "get", 1),
    ("layer", "_inside_source_dir", "getattr", 1),
    ("layer", "_inside_source_dir", "split", 1),
    ("layer", "_inside_source_dir", "str", 1),
    ("layer", "_member_problems", "PluginProblem", 6),
    ("layer", "_member_problems", "_signature_of", 1),
    ("layer", "_member_problems", "callable", 2),
    ("layer", "_member_problems", "getattr", 1),
    ("layer", "_member_problems", "hasattr", 1),
    ("layer", "_member_problems", "type", 2),
    ("layer", "_method", "PluginMember", 1),
    ("layer", "_module_is_named", "any", 1),
    ("layer", "_module_is_named", "startswith", 1),
    ("layer", "_note_refusal", "PluginDataError", 1),
    ("layer", "_note_refusal", "append", 1),
    ("layer", "_signature_of", "append", 1),
    ("layer", "_signature_of", "callable", 1),
    ("layer", "_signature_of", "len", 1),
    ("layer", "_signature_of", "list", 1),
    ("layer", "_signature_of", "signature", 1),
    ("layer", "_signature_of", "tuple", 1),
    ("layer", "_signature_of", "values", 1),
    ("layer", "_statement_texts", "id", 1),
    ("layer", "_statement_texts", "isinstance", 1),
    ("layer", "_statement_texts", "unparse", 1),
    ("layer", "_statement_texts", "walk", 2),
    ("layer", "_tz_signature_members", "PluginDataError", 4),
    ("layer", "_tz_signature_members", "append", 2),
    ("layer", "_tz_signature_members", "find", 1),
    ("layer", "_tz_signature_members", "group", 2),
    ("layer", "_tz_signature_members", "join", 1),
    ("layer", "_tz_signature_members", "len", 2),
    ("layer", "_tz_signature_members", "match", 1),
    ("layer", "_tz_signature_members", "range", 1),
    ("layer", "_tz_signature_members", "split", 1),
    ("layer", "_tz_signature_members", "strip", 1),
    ("layer", "_tz_signature_members", "tuple", 1),
    ("layer", "_tz_signature_problems", "PluginProblem", 3),
    ("layer", "_tz_signature_problems", "append", 3),
    ("layer", "_tz_signature_problems", "dict", 1),
    ("layer", "_tz_signature_problems", "set", 6),
    ("layer", "_tz_signature_problems", "sorted", 3),
    ("layer", "_tz_signature_problems", "tuple", 1),
    ("layer", "_tz_signature_problems", "values", 1),
    ("layer", "_within", "relative_to", 1),
    ("layer", "_within", "resolve", 2),
    ("layer", "admit_plugin", "PluginAdmission", 5),
    ("layer", "admit_plugin", "PluginSetupError", 1),
    ("layer", "admit_plugin", "append", 4),
    ("layer", "admit_plugin", "extend", 2),
    ("layer", "admit_plugin", "fromkeys", 1),
    ("layer", "admit_plugin", "get", 1),
    ("layer", "admit_plugin", "getattr", 1),
    ("layer", "admit_plugin", "isinstance", 2),
    ("layer", "admit_plugin", "normalize_plugin_registry", 1),
    ("layer", "admit_plugin", "plugin_kind_class", 1),
    ("layer", "admit_plugin", "plugin_protocol_words", 1),
    ("layer", "admit_plugin", "plugin_source_words", 1),
    ("layer", "admit_plugin", "str", 1),
    ("layer", "admit_plugin", "tuple", 2),
    ("layer", "admit_plugin", "worst_state", 3),
    ("layer", "admit_plugin_from_tape", "_facts_strategy_kind", 1),
    ("layer", "admit_plugin_from_tape", "admit_plugin", 1),
    ("layer", "clear_plugin_refusal_log", "clear", 1),
    ("layer", "find_spec", "PluginProblem", 3),
    ("layer", "find_spec", "_allowed_spec", 1),
    ("layer", "find_spec", "_ancestor_is_named", 1),
    ("layer", "find_spec", "_forbidden_root_reason", 1),
    ("layer", "find_spec", "_inside_source_dir", 1),
    ("layer", "find_spec", "_note_refusal", 3),
    ("layer", "find_spec", "len", 2),
    ("layer", "find_spec", "split", 1),
    ("layer", "load_plugin_module", "PluginDataError", 4),
    ("layer", "load_plugin_module", "_drop_window_modules", 2),
    ("layer", "load_plugin_module", "exec_module", 1),
    ("layer", "load_plugin_module", "extend", 1),
    ("layer", "load_plugin_module", "fromkeys", 1),
    ("layer", "load_plugin_module", "frozenset", 1),
    ("layer", "load_plugin_module", "len", 1),
    ("layer", "load_plugin_module", "module_from_spec", 1),
    ("layer", "load_plugin_module", "normalize_plugin_registry", 1),
    ("layer", "load_plugin_module", "plugin_import_guard", 1),
    ("layer", "load_plugin_module", "plugin_source_file", 1),
    ("layer", "load_plugin_module", "plugin_source_problems", 1),
    ("layer", "load_plugin_module", "read_text", 1),
    ("layer", "load_plugin_module", "require_plugin_module_name", 2),
    ("layer", "load_plugin_module", "require_plugin_source_dir", 1),
    ("layer", "load_plugin_module", "spec_from_file_location", 1),
    ("layer", "load_plugin_module", "tuple", 3),
    ("layer", "normalize_plugin_registry", "PluginDataError", 2),
    ("layer", "normalize_plugin_registry", "PluginEntry", 1),
    ("layer", "normalize_plugin_registry", "PluginSetupError", 5),
    ("layer", "normalize_plugin_registry", "append", 1),
    ("layer", "normalize_plugin_registry", "count", 3),
    ("layer", "normalize_plugin_registry", "enumerate", 1),
    ("layer", "normalize_plugin_registry", "isinstance", 4),
    ("layer", "normalize_plugin_registry", "len", 2),
    ("layer", "normalize_plugin_registry", "sorted", 2),
    ("layer", "normalize_plugin_registry", "str", 2),
    ("layer", "normalize_plugin_registry", "tuple", 1),
    ("layer", "normalize_plugin_registry", "type", 2),
    ("layer", "plugin_guard_allowed_names", "sorted", 1),
    ("layer", "plugin_guard_allowed_names", "tuple", 1),
    ("layer", "plugin_id_matches_grammar", "isinstance", 1),
    ("layer", "plugin_id_matches_grammar", "len", 1),
    ("layer", "plugin_id_matches_grammar", "match", 1),
    ("layer", "plugin_id_matches_grammar", "startswith", 1),
    ("layer", "plugin_import_guard", "PluginSetupError", 1),
    ("layer", "plugin_import_guard", "_PluginGuardFinder", 1),
    ("layer", "plugin_import_guard", "frozenset", 2),
    ("layer", "plugin_import_guard", "insert", 1),
    ("layer", "plugin_import_guard", "remove", 1),
    ("layer", "plugin_import_guard", "require_plugin_module_name", 1),
    ("layer", "plugin_import_guard", "require_plugin_source_dir", 1),
    ("layer", "plugin_kind_class", "PluginDataError", 4),
    ("layer", "plugin_kind_class", "isinstance", 1),
    ("layer", "plugin_kind_class", "join", 1),
    ("layer", "plugin_kind_class", "plugin_id_matches_grammar", 1),
    ("layer", "plugin_kind_class", "sorted", 1),
    ("layer", "plugin_kind_class", "startswith", 1),
    ("layer", "plugin_kind_of_id", "PluginDataError", 1),
    ("layer", "plugin_kind_of_id", "plugin_id_matches_grammar", 1),
    ("layer", "plugin_protocol_expected", "tuple", 1),
    ("layer", "plugin_protocol_expected", "values", 1),
    ("layer", "plugin_protocol_problems", "PluginSetupError", 1),
    ("layer", "plugin_protocol_problems", "_member_problems", 1),
    ("layer", "plugin_protocol_problems", "extend", 1),
    ("layer", "plugin_protocol_problems", "isinstance", 1),
    ("layer", "plugin_protocol_problems", "tuple", 1),
    ("layer", "plugin_protocol_problems", "type", 1),
    ("layer", "plugin_protocol_problems", "values", 1),
    ("layer", "plugin_protocol_signature", "MappingProxyType", 1),
    ("layer", "plugin_protocol_signature", "_signature_of", 1),
    ("layer", "plugin_protocol_signature", "getattr", 1),
    ("layer", "plugin_protocol_signature", "hasattr", 1),
    ("layer", "plugin_protocol_signature", "join", 1),
    ("layer", "plugin_protocol_signature", "values", 1),
    ("layer", "plugin_protocol_words", "plugin_protocol_problems", 1),
    ("layer", "plugin_protocol_words", "tuple", 1),
    ("layer", "plugin_refusal_log", "tuple", 1),
    ("layer", "plugin_refusal_words", "tuple", 1),
    ("layer", "plugin_registry_ids", "normalize_plugin_registry", 1),
    ("layer", "plugin_registry_ids", "tuple", 1),
    ("layer", "plugin_source_file", "PluginDataError", 2),
    ("layer", "plugin_source_file", "PluginSetupError", 1),
    ("layer", "plugin_source_file", "_within", 1),
    ("layer", "plugin_source_file", "is_file", 1),
    ("layer", "plugin_source_file", "isinstance", 1),
    ("layer", "plugin_source_file", "joinpath", 1),
    ("layer", "plugin_source_file", "require_plugin_module_name", 1),
    ("layer", "plugin_source_file", "split", 1),
    ("layer", "plugin_source_file", "type", 1),
    ("layer", "plugin_source_file", "with_suffix", 1),
    ("layer", "plugin_source_problems", "PluginProblem", 6),
    ("layer", "plugin_source_problems", "PluginSetupError", 1),
    ("layer", "plugin_source_problems", "_forbidden_root_reason", 1),
    ("layer", "plugin_source_problems", "_imported_roots", 1),
    ("layer", "plugin_source_problems", "_module_is_named", 1),
    ("layer", "plugin_source_problems", "_statement_texts", 1),
    ("layer", "plugin_source_problems", "append", 5),
    ("layer", "plugin_source_problems", "get", 2),
    ("layer", "plugin_source_problems", "id", 1),
    ("layer", "plugin_source_problems", "isinstance", 4),
    ("layer", "plugin_source_problems", "len", 1),
    ("layer", "plugin_source_problems", "parse", 1),
    ("layer", "plugin_source_problems", "tuple", 1),
    ("layer", "plugin_source_problems", "type", 1),
    ("layer", "plugin_source_problems", "unparse", 3),
    ("layer", "plugin_source_problems", "values", 1),
    ("layer", "plugin_source_problems", "walk", 1),
    ("layer", "plugin_source_words", "plugin_source_problems", 1),
    ("layer", "plugin_source_words", "tuple", 1),
    ("layer", "plugin_tz_53_anchor_problems", "PluginProblem", 2),
    ("layer", "plugin_tz_53_anchor_problems", "PluginSetupError", 1),
    ("layer", "plugin_tz_53_anchor_problems", "isinstance", 1),
    ("layer", "plugin_tz_53_anchor_problems", "join", 1),
    ("layer", "plugin_tz_53_anchor_problems", "len", 1),
    ("layer", "plugin_tz_53_anchor_problems", "tuple", 1),
    ("layer", "plugin_tz_53_anchor_problems", "type", 1),
    ("layer", "plugin_tz_53_anchor_words", "plugin_tz_53_anchor_problems", 1),
    ("layer", "plugin_tz_53_anchor_words", "tuple", 1),
    ("layer", "plugin_tz_54_anchor_problems", "PluginProblem", 2),
    ("layer", "plugin_tz_54_anchor_problems", "PluginSetupError", 1),
    ("layer", "plugin_tz_54_anchor_problems", "append", 2),
    ("layer", "plugin_tz_54_anchor_problems", "findall", 1),
    ("layer", "plugin_tz_54_anchor_problems", "isinstance", 1),
    ("layer", "plugin_tz_54_anchor_problems", "len", 1),
    ("layer", "plugin_tz_54_anchor_problems", "sorted", 2),
    ("layer", "plugin_tz_54_anchor_problems", "tuple", 1),
    ("layer", "plugin_tz_54_anchor_problems", "type", 1),
    ("layer", "plugin_tz_54_anchor_words", "plugin_tz_54_anchor_problems", 1),
    ("layer", "plugin_tz_54_anchor_words", "tuple", 1),
    ("layer", "plugin_tz_anchor_problems", "PluginProblem", 1),
    ("layer", "plugin_tz_anchor_problems", "PluginSetupError", 1),
    ("layer", "plugin_tz_anchor_problems", "_tz_signature_members", 1),
    ("layer", "plugin_tz_anchor_problems", "_tz_signature_problems", 1),
    ("layer", "plugin_tz_anchor_problems", "append", 1),
    ("layer", "plugin_tz_anchor_problems", "extend", 3),
    ("layer", "plugin_tz_anchor_problems", "isinstance", 1),
    ("layer", "plugin_tz_anchor_problems", "plugin_tz_53_anchor_problems", 1),
    ("layer", "plugin_tz_anchor_problems", "plugin_tz_54_anchor_problems", 1),
    ("layer", "plugin_tz_anchor_problems", "str", 1),
    ("layer", "plugin_tz_anchor_problems", "tuple", 1),
    ("layer", "plugin_tz_anchor_problems", "type", 1),
    ("layer", "plugin_tz_anchor_words", "plugin_tz_anchor_problems", 1),
    ("layer", "plugin_tz_anchor_words", "tuple", 1),
    ("layer", "require_plugin_module_name", "PluginDataError", 2),
    ("layer", "require_plugin_module_name", "isinstance", 1),
    ("layer", "require_plugin_module_name", "match", 1),
    ("layer", "require_plugin_module_name", "split", 1),
    ("layer", "require_plugin_protocol", "PluginDataError", 1),
    ("layer", "require_plugin_protocol", "plugin_protocol_problems", 1),
    ("layer", "require_plugin_source_dir", "Path", 2),
    ("layer", "require_plugin_source_dir", "PluginDataError", 3),
    ("layer", "require_plugin_source_dir", "PluginSetupError", 1),
    ("layer", "require_plugin_source_dir", "_within", 1),
    ("layer", "require_plugin_source_dir", "is_absolute", 1),
    ("layer", "require_plugin_source_dir", "is_dir", 1),
    ("layer", "require_plugin_source_dir", "isinstance", 1),
    ("layer", "require_plugin_source_dir", "join", 1),
    ("layer", "require_plugin_source_dir", "resolve", 1),
    ("layer", "require_plugin_source_dir", "sorted", 1),
    ("layer", "require_plugin_source_dir", "type", 1),
    ("layer", "require_tz_anchors", "PluginSetupError", 1),
    ("layer", "require_tz_anchors", "plugin_tz_anchor_problems", 1),
    ("layer", "worst_state", "PluginSetupError", 2),
    ("layer", "worst_state", "max", 1),
    ("unit", "<module>", "sorted", 1),
    ("unit", "NotCallable", "object", 1),
    ("unit", "_fixture_tz", "items", 1),
    ("unit", "_fixture_tz", "join", 1),
    ("unit", "_fixture_tz", "replace", 1),
    ("unit", "_fixture_tz", "sorted", 1),
    ("unit", "_real_tz_text", "Path", 2),
    ("unit", "_real_tz_text", "read_text", 2),
    ("unit", "admit_case", "admit_plugin", 1),
    ("unit", "admit_case", "cast", 1),
    ("unit", "admit_case", "get", 3),
    ("unit", "admit_case", "set", 1),
    ("unit", "admit_case", "sorted", 1),
    ("unit", "drop_modules", "list", 1),
    ("unit", "drop_modules", "split", 1),
    ("unit", "entry", "PluginEntry", 1),
    ("unit", "has_word", "tuple", 1),
    ("unit", "member_cut", "Call", 1),
    ("unit", "member_cut", "getattr", 1),
    ("unit", "member_cut", "len", 2),
    ("unit", "member_cut", "type", 1),
    ("unit", "refusal_log", "clear_plugin_refusal_log", 2),
    ("unit", "second_guard", "plugin_import_guard", 1),
    ("unit", "source_case", "Path", 1),
    ("unit", "source_case", "mkdtemp", 1),
    ("unit", "source_case", "write_text", 1),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", "len", 2),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", "plugin_id_matches_grammar", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "ArityProbe", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "Good", 1),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "SimpleNamespace",
        2,
    ),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "admit_case", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "admit_plugin", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "entry", 2),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "has_word", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "len", 3),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "object", 1),
    ("unit", "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата", "set", 1),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "clear_plugin_refusal_log", 3),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "drop_modules", 1),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "entry", 1),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "len", 2),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "load_plugin_module", 1),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "plugin_refusal_log", 4),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "plugin_refusal_words", 3),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "raises", 1),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "source_case", 1),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "words_of", 1),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "clear_plugin_refusal_log",
        2,
    ),
    ("unit", "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно", "count", 1),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "drop_modules",
        1,
    ),
    ("unit", "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно", "entry", 1),
    ("unit", "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно", "has_word", 1),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "load_plugin_module",
        2,
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "plugin_guard_is_active",
        2,
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "plugin_protocol_words",
        2,
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "plugin_refusal_words",
        3,
    ),
    ("unit", "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно", "raises", 1),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "require_plugin_protocol",
        1,
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "source_case",
        1,
    ),
    ("unit", "test_закрытый_состав_импортов_носителя", "Path", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "add", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "isinstance", 3),
    ("unit", "test_закрытый_состав_импортов_носителя", "parse", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "read_text", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "set", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "sorted", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "split", 2),
    ("unit", "test_закрытый_состав_импортов_носителя", "tuple", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "update", 1),
    ("unit", "test_закрытый_состав_импортов_носителя", "walk", 2),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "has_word", 3),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "join", 1),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "plugin_source_problems", 1),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "plugin_source_words", 3),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "sorted", 1),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "split", 2),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "len", 3),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "plugin_source_problems", 3),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "plugin_source_words", 2),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "set", 1),
    ("unit", "test_источник_разбирается_статически_до_исполнения", "tuple", 1),
    ("unit", "test_источник_снаружи_каталога_и_отсутствующий_источник", "plugin_source_file", 3),
    ("unit", "test_источник_снаружи_каталога_и_отсутствующий_источник", "raises", 5),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        "require_plugin_module_name",
        3,
    ),
    ("unit", "test_источник_снаружи_каталога_и_отсутствующий_источник", "source_case", 1),
    ("unit", "test_кандидат_не_той_формы_отказывается_до_разбора", "raises", 1),
    ("unit", "test_кандидат_не_той_формы_отказывается_до_разбора", "require_plugin_protocol", 1),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "Path", 2),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "raises", 4),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "require_plugin_source_dir", 5),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "resolve", 1),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "source_case", 2),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "str", 1),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "any", 1),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "isinstance", 2),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "items", 1),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "len", 4),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "set", 4),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "startswith", 1),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "values", 1),
    ("unit", "test_кривая_сигнатура_называется_арностью_или_именем_аргумента", "ArgName", 3),
    ("unit", "test_кривая_сигнатура_называется_арностью_или_именем_аргумента", "Arity", 1),
    ("unit", "test_кривая_сигнатура_называется_арностью_или_именем_аргумента", "count", 1),
    ("unit", "test_кривая_сигнатура_называется_арностью_или_именем_аргумента", "join", 1),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "plugin_protocol_problems",
        1,
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "plugin_protocol_words",
        2,
    ),
    ("unit", "test_кривая_сигнатура_называется_арностью_или_именем_аргумента", "raises", 1),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "require_plugin_protocol",
        1,
    ),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "Three", 1),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "count", 1),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "join", 1),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "len", 2),
    (
        "unit",
        "test_несколько_членов_теряются_без_потерь_и_каждый_назван",
        "plugin_protocol_problems",
        1,
    ),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", "tuple", 1),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "drop_modules", 3),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "entry", 3),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "getattr", 1),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "has_word", 1),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "load_plugin_module", 3),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "plugin_guard_is_active",
        2,
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "plugin_import_guard",
        2,
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "plugin_refusal_words",
        1,
    ),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "raises", 4),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "refusal_log", 2),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "source_case", 3),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", "write_text", 2),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "clear_plugin_refusal_log",
        2,
    ),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "drop_modules", 1),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "entry", 2),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "getattr", 2),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "load_plugin_module",
        2,
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "plugin_guard_is_active",
        2,
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "plugin_refusal_words",
        1,
    ),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "raises", 2),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "source_case", 1),
    ("unit", "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки", "words_of", 2),
    ("unit", "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа", "getattr", 1),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        "plugin_guard_is_active",
        3,
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        "plugin_import_guard",
        1,
    ),
    ("unit", "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа", "raises", 1),
    ("unit", "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа", "second_guard", 1),
    ("unit", "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа", "source_case", 1),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "Good", 1),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "admit_case", 1),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "admit_plugin", 2),
    ("unit", "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт", "raises", 1),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "_fixture_tz", 2),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "has_word", 1),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "len", 1),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "plugin_tz_anchor_words", 1),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "raises", 1),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "require_tz_anchors", 2),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "set", 3),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "update", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "Good", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "all", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "endswith", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "items", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "len", 5),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "plugin_protocol_expected",
        1,
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "plugin_protocol_signature",
        1,
    ),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "startswith", 1),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "tuple", 3),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", "values", 1),
    ("unit", "test_протокол_принимает_законного_кандидата", "Call", 1),
    ("unit", "test_протокол_принимает_законного_кандидата", "Good", 1),
    ("unit", "test_протокол_принимает_законного_кандидата", "plugin_protocol_problems", 2),
    ("unit", "test_протокол_принимает_законного_кандидата", "plugin_protocol_words", 1),
    ("unit", "test_протокол_принимает_законного_кандидата", "require_plugin_protocol", 1),
    ("unit", "test_протокол_принимает_законного_кандидата", "type", 1),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "entry", 5),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "len", 3),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "normalize_plugin_registry",
        6,
    ),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "plugin_registry_ids", 1),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "raises", 4),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "range", 1),
    ("unit", "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок", "tuple", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "SimpleNamespace", 9),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "admit_plugin_from_tape", 3),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "fields", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "has_word", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "raises", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "str", 1),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "words_of", 1),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "frozenset", 1),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "items", 1),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "len", 2),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "plugin_id_matches_grammar",
        1,
    ),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "plugin_kind_class", 3),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "raises", 1),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", "set", 3),
    ("unit", "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются", "len", 5),
    ("unit", "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются", "set", 3),
    ("unit", "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются", "startswith", 1),
    ("unit", "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются", "upper", 1),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "join", 1),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "len", 1),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "member_cut", 1),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "plugin_protocol_problems",
        1,
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "plugin_protocol_words",
        1,
    ),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "raises", 1),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "require_plugin_protocol",
        1,
    ),
    ("unit", "test_снятый_член_называется_отсутствующим_а_не_расхождением", "tuple", 1),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "len", 4),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "min", 1),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "raises", 2),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "set", 7),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "values", 2),
    ("unit", "test_состояние_находки_выводится_из_слова_и_упорядочено", "worst_state", 5),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "_fixture_tz", 1),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "_real_tz_text", 1),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "plugin_tz_anchor_problems",
        1,
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "plugin_tz_anchor_words",
        1,
    ),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "require_tz_anchors", 1),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "sorted", 1),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", "startswith", 1),
    ("unit", "test_член_есть_но_не_вызываемый", "NotCallable", 1),
    ("unit", "test_член_есть_но_не_вызываемый", "count", 1),
    ("unit", "test_член_есть_но_не_вызываемый", "plugin_protocol_words", 1),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "Foreign", 1),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "drop_modules", 2),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "entry", 2),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "load_plugin_module", 2),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "raises", 1),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "source_case", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "_fixture_tz", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "cast", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "has_word", 1),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "plugin_tz_anchor_problems",
        1,
    ),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "plugin_tz_anchor_words", 2),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "raises", 2),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "require_tz_anchors", 1),
    ("unit", "test_чужой_текст_и_пустая_сигнатура_отказывают_словом", "str", 1),
    ("unit", "words_of", "str", 1),
    ("unit", "words_of", "tuple", 1),
)

PLUGIN_WORD_PINS_141: Final[tuple[tuple[str, str, str], ...]] = (
    ("gate", "ADR_BOUNDARY_SECTION", "'Границы этого среза'"),
    ("layer", "PLUGIN_ADMISSION_ADMITTED", "'admitted'"),
    ("layer", "PLUGIN_ADMISSION_NOT_ADMISSION", "'not_admitted'"),
    ("layer", "PLUGIN_ARG_CANDIDATE_FORM", "'PLUGIN_ARG_CANDIDATE_FORM'"),
    ("layer", "PLUGIN_ARG_MODULE_FORM", "'PLUGIN_ARG_MODULE_FORM'"),
    ("layer", "PLUGIN_ARG_REGISTRY_FORM", "'PLUGIN_ARG_REGISTRY_FORM'"),
    ("layer", "PLUGIN_ARG_SOURCE_DIR_FORM", "'PLUGIN_ARG_SOURCE_DIR_FORM'"),
    ("layer", "PLUGIN_CANDIDATE_MISSING", "'PLUGIN_CANDIDATE_MISSING'"),
    ("layer", "PLUGIN_CLASS_BUILT_IN", "'built_in'"),
    ("layer", "PLUGIN_CLASS_PLUGIN", "'plugin'"),
    ("layer", "PLUGIN_CODE_TREE_MODULE", "'PLUGIN_CODE_TREE_MODULE'"),
    ("layer", "PLUGIN_FACTS_FORM", "'PLUGIN_FACTS_FORM'"),
    ("layer", "PLUGIN_FAULT_STATE_DRAFT", "'draft'"),
    ("layer", "PLUGIN_FAULT_STATE_ERROR", "'error'"),
    ("layer", "PLUGIN_FINDER_MARK", "'strategy_plugins_import_guard'"),
    ("layer", "PLUGIN_GUARD_REENTRANT", "'PLUGIN_GUARD_REENTRANT'"),
    ("layer", "PLUGIN_ID_PREFIX", "'plugin:'"),
    ("layer", "PLUGIN_ID_UNREGISTERED", "'PLUGIN_ID_UNREGISTERED'"),
    ("layer", "PLUGIN_KIND_FORM", "'PLUGIN_KIND_FORM'"),
    ("layer", "PLUGIN_KIND_ID_DIVERGED", "'PLUGIN_KIND_ID_DIVERGED'"),
    ("layer", "PLUGIN_MEMBER_ATTRIBUTE", "'attribute'"),
    ("layer", "PLUGIN_MEMBER_METHOD", "'method'"),
    ("layer", "PLUGIN_MODULE_FORM", "'PLUGIN_MODULE_FORM'"),
    ("layer", "PLUGIN_MODULE_PRELOADED", "'PLUGIN_MODULE_PRELOADED'"),
    ("layer", "PLUGIN_MODULE_UNLISTED", "'PLUGIN_MODULE_UNLISTED'"),
    ("layer", "PLUGIN_PATH_REFUSED", "'PLUGIN_PATH_REFUSED'"),
    ("layer", "PLUGIN_PROTOCOL_ARG_NAME", "'PLUGIN_PROTOCOL_ARG_NAME'"),
    ("layer", "PLUGIN_PROTOCOL_ARITY", "'PLUGIN_PROTOCOL_ARITY'"),
    ("layer", "PLUGIN_PROTOCOL_ATTRIBUTE_SIGNATURE", "'(атрибут)'"),
    ("layer", "PLUGIN_PROTOCOL_MEMBER_DIVERGED", "'PLUGIN_PROTOCOL_MEMBER_DIVERGED'"),
    ("layer", "PLUGIN_PROTOCOL_MEMBER_MISSING", "'PLUGIN_PROTOCOL_MEMBER_MISSING'"),
    ("layer", "PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE", "'PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE'"),
    ("layer", "PLUGIN_PROTOCOL_RETURN_MEMBER", "'decide'"),
    ("layer", "PLUGIN_PROTOCOL_RETURN_TZ_MARK", "'list[Action]'"),
    ("layer", "PLUGIN_PROTOCOL_VERSION", "'StrategyV1'"),
    ("layer", "PLUGIN_REGISTRY_DUPLICATE_ID", "'PLUGIN_REGISTRY_DUPLICATE_ID'"),
    ("layer", "PLUGIN_REGISTRY_EMPTY", "'PLUGIN_REGISTRY_EMPTY'"),
    ("layer", "PLUGIN_REGISTRY_ENTRY_FORM", "'PLUGIN_REGISTRY_ENTRY_FORM'"),
    ("layer", "PLUGIN_REGISTRY_TOO_MANY", "'PLUGIN_REGISTRY_TOO_MANY'"),
    ("layer", "PLUGIN_SOURCE_FORBIDDEN_BUILTIN", "'PLUGIN_SOURCE_FORBIDDEN_BUILTIN'"),
    ("layer", "PLUGIN_SOURCE_FORBIDDEN_IMPORT", "'PLUGIN_SOURCE_FORBIDDEN_IMPORT'"),
    ("layer", "PLUGIN_SOURCE_FORBIDDEN_MEMBER", "'PLUGIN_SOURCE_FORBIDDEN_MEMBER'"),
    ("layer", "PLUGIN_SOURCE_FORM", "'PLUGIN_SOURCE_FORM'"),
    ("layer", "PLUGIN_SOURCE_SYNTAX", "'PLUGIN_SOURCE_SYNTAX'"),
    ("layer", "PLUGIN_STATE_ADMITTED", "'admitted_ok'"),
    ("layer", "PLUGIN_TZ_53_ANCHOR_MISSING", "'PLUGIN_TZ_53_ANCHOR_MISSING'"),
    ("layer", "PLUGIN_TZ_54_MODULE_DIVERGED", "'PLUGIN_TZ_54_MODULE_DIVERGED'"),
    ("layer", "PLUGIN_TZ_NAMED_REASON", "'ТЗ §5.4 называет запрет прямо'"),
)

PLUGIN_FUNC_SHAPES_141: Final[tuple[tuple[str, str, int, str, int, str], ...]] = (
    ("gate", "_agreement_141", 2, "Assert,Assert", 0, "pinned,measured,what"),
    ("gate", "_call_name_141", 4, "Assign,If,If,Return", 0, "node"),
    ("gate", "_enclosing_func_141", 5, "AnnAssign,AnnAssign,FunctionDef,Expr,Return", 0, "tree"),
    ("gate", "_literal_registry_roots_141", 3, "AnnAssign,For,Return", 0, "tree"),
    ("gate", "_registry_path_141", 4, "If,If,If,Raise", 0, "which"),
    ("gate", "_token", 2, "Expr,Return", 0, "*parts"),
    ("gate", "_walk_141", 2, "Assign,While", 0, "tree,skip_roots"),
    (
        "gate",
        "adr141_boundary_rows",
        9,
        "Assign,Assign,If,Assign,Assign,If,AnnAssign,For,Return",
        0,
        "",
    ),
    ("gate", "adr_boundary_rows", 3, "AnnAssign,For,Return", 0, ""),
    ("gate", "adr_boundary_section_lines", 6, "Assign,AnnAssign,For,If,For,Return", 0, ""),
    ("gate", "adr_text", 1, "Return", 0, ""),
    ("gate", "declared_number_names_141", 3, "AnnAssign,For,Return", 0, ""),
    ("gate", "gate_floor_names", 4, "Expr,Assign,For,Raise", 0, ""),
    ("gate", "gate_floor_values", 1, "Return", 0, ""),
    ("gate", "gate_self_numbers_141", 4, "Assign,Assign,Assign,Return", 0, ""),
    ("gate", "import_roots", 3, "AnnAssign,For,Return", 0, "tree"),
    ("gate", "layer_floor_value", 3, "Expr,For,Raise", 0, "name"),
    ("gate", "layer_tree", 1, "Return", 0, ""),
    ("gate", "plugins_source", 1, "Return", 0, ""),
    ("gate", "plugins_tree", 1, "Return", 0, ""),
    ("gate", "scan_assert_text_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_bool_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_call_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_compare_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_compound_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_container_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_func_shape_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_stunned_hits_141", 4, "Assign,AnnAssign,For,Return", 0, ""),
    ("gate", "scan_vacuous_with_rows_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "scan_word_pins_141", 4, "AnnAssign,For,Expr,Return", 0, ""),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", 3, "Expr,For,Assert", 0, ""),
    ("gate", "test_вызовы_заперты_множеством_имён_по_функциям", 3, "Assign,Assert,Expr", 0, ""),
    (
        "gate",
        "test_гейт_держит_свои_числа_проверок_и_утверждений_141",
        3,
        "Assign,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        9,
        "Expr,Assign,Assert,Assert,Assert,Assert,Assert,For,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        10,
        "Expr,Assign,Assign,Assign,Assert,For,Assign,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        8,
        "Expr,Assign,Assert,Assert,Assign,Assert,Assert,For",
        0,
        "",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        13,
        "Expr,Assign,Assign,Assign,Assert,Assert,Assert,For,Assert,Assert,Assert,For,For",
        0,
        "",
    ),
    (
        "gate",
        "test_значения_слов_заперты_реестром_без_литералов_в_проверке",
        3,
        "Assign,Assert,Expr",
        0,
        "",
    ),
    ("gate", "test_имена_границ_гейта_заперты_закрытым_перечнем", 3, "Assign,Assert,Assert", 0, ""),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        10,
        "Expr,Assign,Assert,Assign,Assign,Assign,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_каждое_слово_произносится_ветвью_а_не_только_объявлено",
        7,
        "Expr,Assign,Assign,Assert,Assign,Assert,Assert",
        0,
        "",
    ),
    ("gate", "test_контейнеры_заперты_числом_элементов", 3, "Assign,Assert,Expr", 0, ""),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        8,
        "Expr,Assign,Assert,For,Assign,Assert,Assert,For",
        0,
        "",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        15,
        "Expr,Assign,Assign,Assert,Assert,Assign,Assert,Assign,Assign,Assign,Assert,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_оглушённые_сравнения_и_пропуски_находятся_во_всех_доменах",
        2,
        "Assign,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        11,
        "Expr,Assign,Assign,Assert,Assert,For,Assert,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_оформление_называет_только_существующие_проверки",
        7,
        "Expr,Assign,AugAssign,Assign,Assert,Assign,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        7,
        "Expr,Assign,AnnAssign,For,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        12,
        "Expr,Assign,Assign,Assert,Assign,Assert,Assign,Assert,Assign,Assert,Assign,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        21,
        "Expr,Assign,Assign,Assign,Assert,Assign,Assert,Assert,Assign,Assert,Assign,Assert,Assign,Assert,Assert,Assert,Assert,Assign,Assign,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        6,
        "Expr,Assert,Assert,Assert,For,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        10,
        "Expr,Assign,Assert,Assert,Assign,Assert,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    ("gate", "test_пустые_тела_оболочек_узаконены_поимённо", 3, "Assign,Assert,Expr", 0, ""),
    (
        "gate",
        "test_реестр_пакетов_AGENTS_называет_пакет_движка",
        4,
        "Expr,Assign,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        10,
        "Expr,Assign,Assert,Assert,Assert,Assert,Assign,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        10,
        "Expr,Assign,Assert,Assert,Assert,Assert,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    ("gate", "test_связки_ветвей_заперты_начертанием", 3, "Assign,Assert,Expr", 0, ""),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        9,
        "Expr,For,Assert,Assert,Assign,Assert,Assert,With,With",
        0,
        "",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        8,
        "Expr,Assign,Assert,Assert,Assert,Assert,Assert,For",
        0,
        "",
    ),
    ("gate", "test_составные_узлы_заперты_родом_детей", 3, "Assign,Assert,Expr", 0, ""),
    ("gate", "test_сравнения_трёх_доменов_заперты_начертанием", 3, "Assign,Assert,Expr", 0, ""),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        11,
        "Expr,Assign,Assert,Expr,Assign,Assert,Assert,For,Assert,Assert,Assert",
        0,
        "",
    ),
    ("gate", "test_тела_функций_заперты_формой_высказываний", 3, "Assign,Assert,Expr", 0, ""),
    ("gate", "test_утверждения_заперты_начертанием_условия", 3, "Assign,Assert,Expr", 0, ""),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        7,
        "Expr,Assign,Assert,Assign,For,For,Assert",
        0,
        "",
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        6,
        "Assign,Assign,Assert,Assert,Assign,Assert",
        0,
        "",
    ),
    ("gate", "top_level_public_names", 4, "Expr,AnnAssign,For,Return", 0, "tree"),
    ("gate", "tz_text", 2, "Expr,Return", 0, ""),
    ("gate", "walk", 4, "Assign,If,For,If", 0, "node"),
    (
        "layer",
        "PluginAdmission",
        7,
        "Expr,AnnAssign,AnnAssign,AnnAssign,AnnAssign,AnnAssign,FunctionDef",
        1,
        "",
    ),
    ("layer", "PluginDataError", 1, "Expr", 0, ""),
    ("layer", "PluginEntry", 4, "Expr,AnnAssign,AnnAssign,FunctionDef", 1, ""),
    (
        "layer",
        "PluginMember",
        7,
        "Expr,AnnAssign,AnnAssign,AnnAssign,AnnAssign,AnnAssign,FunctionDef",
        1,
        "",
    ),
    ("layer", "PluginProblem", 4, "Expr,AnnAssign,AnnAssign,FunctionDef", 1, ""),
    ("layer", "PluginSetupError", 1, "Expr", 0, ""),
    ("layer", "_PluginGuardFinder", 4, "Expr,Assign,FunctionDef,FunctionDef", 0, ""),
    ("layer", "__init__", 2, "Expr,Assign", 0, "self,source_dir"),
    ("layer", "__post_init__", 3, "If,If,If", 0, "self"),
    ("layer", "__post_init__", 4, "Assign,If,Assign,If", 0, "self"),
    ("layer", "__post_init__", 9, "If,If,If,If,If,Assign,If,If,If", 0, "self"),
    ("layer", "__str__", 1, "Return", 0, "self"),
    ("layer", "_allowed_spec", 4, "Expr,Assign,For,Raise", 0, "fullname,source_dir"),
    ("layer", "_ancestor_is_named", 3, "Expr,Assign,Return", 0, "fullname"),
    ("layer", "_attribute", 1, "Return", 0, "name"),
    ("layer", "_drop_window_modules", 3, "Expr,Assign,For", 0, "before,module_name"),
    ("layer", "_facts_strategy_kind", 5, "Expr,Assign,If,If,Return", 0, "facts"),
    ("layer", "_forbidden_root_reason", 4, "Expr,If,If,Return", 0, "token,module_text"),
    ("layer", "_imported_roots", 4, "Expr,If,If,Return", 0, "node"),
    (
        "layer",
        "_inside_source_dir",
        7,
        "Expr,Assign,If,Assign,Assign,If,Return",
        0,
        "fullname,source_dir",
    ),
    (
        "layer",
        "_member_problems",
        10,
        "If,Assign,If,If,Assign,If,Assign,If,If,Return",
        0,
        "candidate,member",
    ),
    ("layer", "_method", 1, "Return", 0, "name,arg,returns"),
    ("layer", "_module_is_named", 3, "Expr,If,Return", 0, "token,module_text,allowed_module_names"),
    ("layer", "_note_refusal", 2, "Expr,Return", 0, "problem"),
    ("layer", "_observed_writing", 1, "Return", 0, "kind,name,tail"),
    ("layer", "_signature_of", 6, "Expr,If,Try,AnnAssign,For,Return", 0, "value"),
    ("layer", "_statement_texts", 4, "Expr,AnnAssign,For,Return", 0, "tree"),
    (
        "layer",
        "_tz_signature_members",
        12,
        "Expr,Assign,If,Assign,If,Assign,AnnAssign,For,AnnAssign,For,If,Return",
        0,
        "tz_text",
    ),
    (
        "layer",
        "_tz_signature_problems",
        11,
        "Expr,Assign,Assign,AnnAssign,Assign,Assign,If,If,Assign,If,Return",
        0,
        "observed",
    ),
    ("layer", "_within", 2, "Try,Return", 0, "candidate,root"),
    (
        "layer",
        "admit_plugin",
        17,
        "Expr,If,Assign,If,Assign,AnnAssign,If,Assign,Assign,If,If,If,If,Assign,If,If,Return",
        0,
        "kind,candidate,registry,source",
    ),
    ("layer", "admit_plugin_from_tape", 2, "Expr,Return", 0, "facts,candidate,registry,source"),
    ("layer", "clear_plugin_refusal_log", 2, "Expr,Expr", 0, ""),
    ("layer", "find_spec", 6, "Assign,Assign,If,If,If,Raise", 0, "self,fullname,path,target"),
    (
        "layer",
        "load_plugin_module",
        14,
        "Expr,Assign,Assign,Assign,Assign,If,Assign,Try,Assign,For,Assign,If,With,Return",
        0,
        "entry,source_dir,allowed_module_names",
    ),
    (
        "layer",
        "normalize_plugin_registry",
        11,
        "Expr,If,If,If,AnnAssign,For,Assign,For,Assign,For,Return",
        0,
        "registry",
    ),
    ("layer", "plugin_guard_allowed_names", 3, "Expr,If,Return", 0, ""),
    ("layer", "plugin_guard_is_active", 2, "Expr,Return", 0, ""),
    ("layer", "plugin_id_matches_grammar", 2, "Expr,Return", 0, "value"),
    (
        "layer",
        "plugin_import_guard",
        11,
        "Expr,Global,If,Assign,For,Assign,Assign,Assign,Assign,Expr,Try",
        1,
        "source_dir,allowed_modules",
    ),
    ("layer", "plugin_kind_class", 6, "Expr,If,If,If,If,Raise", 0, "kind"),
    ("layer", "plugin_kind_of_id", 3, "Expr,If,Return", 0, "plugin_id"),
    ("layer", "plugin_protocol_expected", 2, "Expr,Return", 0, ""),
    ("layer", "plugin_protocol_problems", 5, "Expr,If,AnnAssign,For,Return", 0, "candidate"),
    ("layer", "plugin_protocol_signature", 4, "Expr,AnnAssign,For,Return", 0, "candidate"),
    ("layer", "plugin_protocol_words", 2, "Expr,Return", 0, "candidate"),
    ("layer", "plugin_refusal_log", 2, "Expr,Return", 0, ""),
    ("layer", "plugin_refusal_words", 2, "Expr,Return", 0, ""),
    ("layer", "plugin_registry_ids", 2, "Expr,Return", 0, "registry"),
    (
        "layer",
        "plugin_source_file",
        7,
        "Expr,If,Assign,Assign,If,If,Return",
        0,
        "module_name,source_dir",
    ),
    (
        "layer",
        "plugin_source_problems",
        8,
        "Expr,If,Try,AnnAssign,Assign,For,AnnAssign,Return",
        0,
        "source,allowed_module_names",
    ),
    ("layer", "plugin_source_words", 2, "Expr,Return", 0, "source"),
    ("layer", "plugin_tz_53_anchor_problems", 6, "Expr,If,Assign,If,If,Return", 0, "tz_text"),
    ("layer", "plugin_tz_53_anchor_words", 2, "Expr,Return", 0, "tz_text"),
    (
        "layer",
        "plugin_tz_54_anchor_problems",
        9,
        "Expr,If,AnnAssign,Assign,If,Assign,Assign,If,Return",
        0,
        "tz_text",
    ),
    ("layer", "plugin_tz_54_anchor_words", 2, "Expr,Return", 0, "tz_text"),
    (
        "layer",
        "plugin_tz_anchor_problems",
        7,
        "Expr,If,AnnAssign,Expr,Expr,Try,Return",
        0,
        "tz_text",
    ),
    ("layer", "plugin_tz_anchor_words", 2, "Expr,Return", 0, "tz_text"),
    ("layer", "require_plugin_module_name", 5, "Expr,If,Assign,If,Return", 0, "module_name,where"),
    ("layer", "require_plugin_protocol", 4, "Expr,Assign,If,Return", 0, "candidate"),
    ("layer", "require_plugin_source_dir", 7, "Expr,If,Assign,If,If,If,Return", 0, "source_dir"),
    ("layer", "require_tz_anchors", 3, "Expr,Assign,If", 0, "tz_text"),
    ("layer", "worst_state", 5, "Expr,If,Assign,If,Return", 0, "words"),
    (
        "unit",
        "ArgName",
        7,
        "Assign,AnnAssign,FunctionDef,FunctionDef,FunctionDef,FunctionDef,FunctionDef",
        0,
        "",
    ),
    (
        "unit",
        "Arity",
        7,
        "Assign,AnnAssign,FunctionDef,FunctionDef,FunctionDef,FunctionDef,FunctionDef",
        0,
        "",
    ),
    (
        "unit",
        "ArityProbe",
        8,
        "Expr,Assign,AnnAssign,FunctionDef,FunctionDef,FunctionDef,FunctionDef,FunctionDef",
        0,
        "",
    ),
    ("unit", "Foreign", 2, "Expr,AnnAssign", 0, ""),
    (
        "unit",
        "Good",
        8,
        "Expr,Assign,AnnAssign,FunctionDef,FunctionDef,FunctionDef,FunctionDef,FunctionDef",
        0,
        "",
    ),
    ("unit", "NotCallable", 7, "Assign,AnnAssign,Assign,Assign,Assign,Assign,FunctionDef", 0, ""),
    ("unit", "Three", 4, "Assign,AnnAssign,FunctionDef,FunctionDef", 0, ""),
    ("unit", "_fixture_tz", 4, "Expr,Assign,For,Return", 0, "**changes"),
    ("unit", "_real_tz_text", 1, "Return", 0, ""),
    ("unit", "admit_case", 4, "Expr,Assign,Assert,Return", 0, "kind,kwargs"),
    ("unit", "decide", 1, "Return", 0, "self"),
    ("unit", "decide", 1, "Return", 0, "self,ctx"),
    ("unit", "decide", 1, "Return", 0, "self,ctx"),
    ("unit", "decide", 1, "Return", 0, "self,ctx"),
    ("unit", "decide", 1, "Return", 0, "self,ctx"),
    ("unit", "decide", 1, "Return", 0, "self,ctx"),
    ("unit", "drop_modules", 2, "Expr,For", 0, "*roots"),
    ("unit", "entry", 1, "Return", 0, "plugin_id,module_name"),
    ("unit", "has_word", 1, "Assert", 0, "words,word,where"),
    ("unit", "member_cut", 4, "Expr,Assign,Assert,Return", 0, "cut"),
    ("unit", "on_candles", 1, "Expr", 0, "self,batch"),
    ("unit", "on_candles", 1, "Expr", 0, "self,batch"),
    ("unit", "on_candles", 1, "Expr", 0, "self,batch"),
    ("unit", "on_candles", 1, "Expr", 0, "self,batch"),
    ("unit", "on_candles", 1, "Expr", 0, "self,batch"),
    ("unit", "on_order_event", 1, "Expr", 0, "self,ev"),
    ("unit", "on_order_event", 1, "Expr", 0, "self,ev"),
    ("unit", "on_order_event", 1, "Expr", 0, "self,ev"),
    ("unit", "on_order_event", 1, "Expr", 0, "self,ev,extra"),
    ("unit", "on_position", 1, "Expr", 0, "self,ev"),
    ("unit", "on_position", 1, "Expr", 0, "self,ev"),
    ("unit", "on_position", 1, "Expr", 0, "self,ev"),
    ("unit", "on_position", 1, "Expr", 0, "self,ev"),
    ("unit", "refusal_log", 3, "Expr,Expr,Try", 1, ""),
    ("unit", "second_guard", 1, "With", 0, ""),
    ("unit", "source_case", 4, "Expr,Assign,Expr,Return", 0, "module_name,body"),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        9,
        "Assert,Assert,Assert,Assert,Assign,Assign,For,For,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        11,
        "Assign,Assign,Assign,Assert,Assert,Assert,Assert,Assert,AnnAssign,Assert,For",
        0,
        "",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        6,
        "Assert,Assert,Assign,Expr,Try,Expr",
        0,
        "",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        7,
        "Expr,Assign,Assign,Expr,Try,Assert,Expr",
        0,
        "",
    ),
    (
        "unit",
        "test_закрытый_состав_импортов_носителя",
        7,
        "Expr,Assign,AnnAssign,For,Assert,For,For",
        0,
        "",
    ),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", 4, "For,For,For,For", 0, ""),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        8,
        "Assert,Assert,Assign,For,Assign,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        7,
        "Assign,With,With,With,With,With,Assert",
        0,
        "",
    ),
    ("unit", "test_кандидат_не_той_формы_отказывается_до_разбора", 1, "For", 0, ""),
    (
        "unit",
        "test_каталог_кода_плагинов_обязан_быть_вне_ядра",
        7,
        "Assign,For,With,With,With,Assign,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        9,
        "Assign,Assert,Assert,Assert,Assert,For,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        11,
        "ClassDef,Assign,Assert,Assert,ClassDef,Assign,Assert,Assign,Assert,Assert,With",
        0,
        "",
    ),
    (
        "unit",
        "test_несколько_членов_теряются_без_потерь_и_каждый_назван",
        7,
        "ClassDef,Assign,Assign,Assert,Assign,For,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        17,
        "Assign,With,Expr,Assign,Expr,With,Expr,Assign,Expr,Assign,Assert,Assert,Expr,With,With,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        6,
        "Assign,Expr,Try,Assert,Assert,Expr",
        0,
        "",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        6,
        "Assign,Assert,FunctionDef,With,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        12,
        "AnnAssign,For,Assign,Assert,Assert,Assert,Assign,Assert,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        4,
        "Assert,AnnAssign,For,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        18,
        "Assign,Assert,Assert,Assign,Assert,For,Assert,Assert,Assert,Assert,Assert,Assert,Assert,Assign,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        5,
        "Assign,Assert,Assert,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        9,
        "With,With,With,Assign,Assert,With,Assign,Assert,Assert",
        0,
        "",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        12,
        "Assert,Assign,Assert,Assert,Assert,Assert,Assign,Assert,Assert,Assert,Assert,For",
        0,
        "",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        9,
        "Assert,Assert,Assert,Assert,Assert,Assert,Assert,With,For",
        0,
        "",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        8,
        "Assert,Assert,Assert,Assert,Assert,Assert,For,For",
        0,
        "",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        3,
        "Assign,Assert,For",
        0,
        "",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        14,
        "Assert,Assert,Assert,Assert,Assert,Assign,Assert,Assert,Assert,Assert,Assert,Assert,With,With",
        0,
        "",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        10,
        "Assign,Assert,Expr,For,For,Assert,Assert,Assert,Assign,Assert",
        0,
        "",
    ),
    ("unit", "test_член_есть_но_не_вызываемый", 5, "ClassDef,Assign,Assert,Assert,Assert", 0, ""),
    (
        "unit",
        "test_чужое_имя_в_sys_modules_не_подменяется_молча",
        7,
        "Assign,Assign,Try,Assign,Assert,Assert,Expr",
        0,
        "",
    ),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        5,
        "For,Assign,Assert,Assert,For",
        0,
        "",
    ),
    ("unit", "validate", 1, "Expr", 0, "self,cfg"),
    ("unit", "validate", 1, "Expr", 0, "self,params"),
    ("unit", "validate", 1, "Expr", 0, "self,params"),
    ("unit", "validate", 1, "Expr", 0, "self,params,extra"),
    ("unit", "words_of", 1, "Return", 0, "exc"),
)

PLUGIN_ASSERT_TEXTS_141: Final[tuple[tuple[str, str, int, str], ...]] = (
    ("gate", "_agreement_141", 0, "len(pinned) == len(measured)"),
    ("gate", "_agreement_141", 1, "list(pinned) == measured"),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", 0, "not hits"),
    ("gate", "test_в_файлах_среза_нет_подавлений_проверок", 1, "MAX_PLUGIN_SUPPRESSIONS == 0"),
    (
        "gate",
        "test_вызовы_заперты_множеством_имён_по_функциям",
        0,
        "len(measured) == MIN_PLUGIN_CALL_ROWS_141",
    ),
    (
        "gate",
        "test_гейт_держит_свои_числа_проверок_и_утверждений_141",
        0,
        "checks == MIN_PLUGIN_GATE_CHECKS_141",
    ),
    (
        "gate",
        "test_гейт_держит_свои_числа_проверок_и_утверждений_141",
        1,
        "asserts == MIN_PLUGIN_GATE_ASSERTS_141",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        0,
        "len(cases) == MIN_PLUGIN_ID_BOUNDARY_CASES",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        1,
        "plugins.PLUGIN_ID_TAIL_MIN_CHARS == 3",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        2,
        "plugins.PLUGIN_ID_TAIL_MAX_CHARS == 63",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        3,
        "plugins.PLUGIN_ID_MAX_CHARS == 70",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        4,
        "len(plugins.PLUGIN_ID_PREFIX) + plugins.PLUGIN_ID_TAIL_MAX_CHARS == plugins.PLUGIN_ID_MAX_CHARS",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        5,
        "plugins.plugin_id_matches_grammar(plugin_id) is expected",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        6,
        "(len(plugin_id) <= plugins.PLUGIN_ID_MAX_CHARS) is (tail != 'x' * 64)",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        7,
        "plugins.PLUGIN_ID_PREFIX == 'plugin:'",
    ),
    ("gate", "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов", 0, "not missing"),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        1,
        "rows[name] == value",
    ),
    ("gate", "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов", 2, "not extra"),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        3,
        "len(rows) == len(expected)",
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        4,
        "len(FLOOR_FORMS_140) == len(expected)",
    ),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", 0, "not live"),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        1,
        "len(live) == MAX_PLUGIN_LIVE_TEST_FILES",
    ),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        2,
        "'живая половина' in text",
    ),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        3,
        "'не заводилась' in text",
    ),
    ("gate", "test_живая_половина_не_изображается_и_названа_в_оформлении", 4, "phrase in text"),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        0,
        "len(roots) == MIN_PLUGIN_FORBIDDEN_ROOTS == plugins.MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        1,
        "len(members) == MIN_PLUGIN_FORBIDDEN_MEMBERS",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        2,
        "len(builtins) == MIN_PLUGIN_FORBIDDEN_BUILTINS",
    ),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", 3, "reason.strip()"),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        4,
        "not set(members) & set(builtins)",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        5,
        "set(members) == set(FORBIDDEN_MEMBER_NAMES)",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        6,
        "len(FORBIDDEN_MEMBER_NAMES) == MIN_PLUGIN_FORBIDDEN_MEMBERS",
    ),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", 7, "name in members"),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", 8, "name in builtins"),
    (
        "gate",
        "test_значения_слов_заперты_реестром_без_литералов_в_проверке",
        0,
        "len(measured) == MIN_PLUGIN_WORD_PIN_ROWS_141",
    ),
    (
        "gate",
        "test_имена_границ_гейта_заперты_закрытым_перечнем",
        0,
        "len(names) == len(PLUGIN_FLOOR_NAMES_141)",
    ),
    (
        "gate",
        "test_имена_границ_гейта_заперты_закрытым_перечнем",
        1,
        "names == PLUGIN_FLOOR_NAMES_141",
    ),
    ("gate", "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты", 0, "not missing"),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        1,
        "len(classes) == 6",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        2,
        "len(functions) == 31",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        3,
        "len(constants) == 87",
    ),
    (
        "gate",
        "test_каждое_имя_экспорта_существует_а_разряды_поверхности_заперты",
        4,
        "len(classes) + len(functions) + len(constants) == MIN_PLUGIN_ALL_NAMES",
    ),
    ("gate", "test_каждое_слово_произносится_ветвью_а_не_только_объявлено", 0, "not declared_only"),
    (
        "gate",
        "test_каждое_слово_произносится_ветвью_а_не_только_объявлено",
        1,
        "sum((1 for node in ast.walk(tree) if isinstance(node, ast.Raise))) == MIN_PLUGIN_SOURCE_RAISES",
    ),
    (
        "gate",
        "test_каждое_слово_произносится_ветвью_а_не_только_объявлено",
        2,
        "sum((1 for node in tree.body if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef))) == MIN_PLUGIN_SOURCE_FUNCTIONS",
    ),
    (
        "gate",
        "test_контейнеры_заперты_числом_элементов",
        0,
        "len(measured) == MIN_PLUGIN_CONT_ROWS_141",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        0,
        "len(roots) == MIN_PLUGIN_CODE_TREE_ROOTS == plugins.MIN_PLUGIN_CODE_TREE_ROOTS",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        1,
        "reason.strip()",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        2,
        "difference == {'tests'}",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        3,
        "len(difference) == MIN_PLUGIN_CODE_ROOTS_UNFORBIDDEN",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        4,
        "key in roots",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        5,
        "key in plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        0,
        "len(allowed) == MIN_PLUGIN_CARRIER_IMPORT_ROOTS",
    ),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", 1, "roots <= allowed"),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", 2, "not banned"),
    ("gate", "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути", 3, "not hits"),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        4,
        "len(DYNAMIC_CALL_NAMES) == MIN_DYNAMIC_CALL_NAMES",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        5,
        "set(DYNAMIC_CALL_NAMES) <= set(plugins.PLUGIN_SOURCE_FORBIDDEN_BUILTINS)",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        6,
        "'re.compile(' in source",
    ),
    (
        "gate",
        "test_носитель_не_тянет_сеть_базу_брокера_журнал_и_пути",
        7,
        "MAX_PLUGIN_DYNAMIC_CALLS == 0",
    ),
    (
        "gate",
        "test_оглушённые_сравнения_и_пропуски_находятся_во_всех_доменах",
        0,
        "len(hits) == MAX_PLUGIN_STUNNED_FOUND_141",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        0,
        "not absent",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        1,
        "len(ADR_140_MARKER_TOKENS) == MIN_ADR_140_MARKERS",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        2,
        "forbidden not in text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        3,
        "'голова `0018`' in text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        4,
        "'репер `0017`' in text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        5,
        "'чекбокс `T-402` не снят' in text",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        6,
        "MAX_PLUGIN_SUPPRESSIONS == 0",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        7,
        "'подавлений не добавлено' in text",
    ),
    ("gate", "test_оформление_называет_только_существующие_проверки", 0, "claimed"),
    ("gate", "test_оформление_называет_только_существующие_проверки", 1, "not unknown"),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        0,
        "{'SOURCE_BANNED', 'SOURCE_ROOTS', 'TZ_ANCHOR_CASES', 'PROTOCOL_MEMBER_NAMES'} <= registries",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        1,
        "layer_floor_value('MIN_TZ_ANCHOR_CASES') == MIN_PLUGIN_TZ_ANCHOR_CASES",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        2,
        "layer_floor_value('MIN_SOURCE_BANNED_CASES') == MIN_PLUGIN_SOURCE_BANNED_CASES",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        0,
        "len(checks) == MIN_PLUGIN_LAYER_CHECKS",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        1,
        "asserts == MIN_PLUGIN_LAYER_ASSERTS",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        2,
        "len(classes) == MIN_PLUGIN_LAYER_CLASSES",
    ),
    (
        "gate",
        "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится",
        3,
        "writes == MIN_PLUGIN_LAYER_SOURCE_WRITES",
    ),
    ("gate", "test_оффлайн_половина_считается_двумя_счётами_и_не_глушится", 4, "not hits"),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", 0, "len(finders) == 1"),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        1,
        "methods == set(FINDER_METHOD_NAMES)",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        2,
        "len(FINDER_METHOD_NAMES) == MIN_PLUGIN_FINDER_METHODS",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        3,
        "init_args == ['self', 'source_dir']",
    ),
    ("gate", "test_охранное_окно_один_искатель_который_только_отсекает", 4, "not loader_methods"),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        5,
        "len(exec_calls) == MIN_PLUGIN_EXEC_MODULE_CALLS",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        6,
        "plugins.PLUGIN_FINDER_MARK in source",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        7,
        "'sys.meta_path' in source",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        8,
        "'sys.modules' in source",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        9,
        "len(allowed) == MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS",
    ),
    (
        "gate",
        "test_охранное_окно_один_искатель_который_только_отсекает",
        10,
        "not allowed & forbidden",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        0,
        "len(PLUGIN_PROBE_DRAFT_WORDS) == MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        1,
        "len(PLUGIN_PROBE_ERROR_WORDS) == MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        2,
        "len({*PLUGIN_PROBE_DRAFT_WORDS, *PLUGIN_PROBE_ERROR_WORDS}) == 2 * MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        3,
        "len(pair) == MIN_PLUGIN_PROBE_WORDS_141",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        4,
        "set(PLUGIN_PROBE_DRAFT_WORDS).isdisjoint(PLUGIN_PROBE_ERROR_WORDS)",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        0,
        "len(exported) == MIN_PLUGIN_ALL_NAMES",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        1,
        "len(set(exported)) == len(exported)",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        2,
        "public == set(exported) | UNEXPORTED_PUBLIC_NAMES",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        3,
        "len(UNEXPORTED_PUBLIC_NAMES) == MIN_PLUGIN_UNEXPORTED_NAMES",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        4,
        "not set(exported) & UNEXPORTED_PUBLIC_NAMES",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        5,
        "exported == sorted(exported)",
    ),
    (
        "gate",
        "test_поверхность_модуля_сверяется_двумя_независимыми_счётами",
        6,
        "'plugin_import_guard' in exported",
    ),
    (
        "gate",
        "test_пустые_тела_оболочек_узаконены_поимённо",
        0,
        "len(measured) == MIN_PLUGIN_VACUOUS_WITHS_141",
    ),
    (
        "gate",
        "test_реестр_пакетов_AGENTS_называет_пакет_движка",
        0,
        "'- `packages/strategy_engine`' in agents",
    ),
    (
        "gate",
        "test_реестр_пакетов_AGENTS_называет_пакет_движка",
        1,
        "'packages/strategy_plugins' not in agents",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        0,
        "len(mapping) == MIN_PLUGIN_FAULT_WORDS",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        1,
        "set(mapping) == set(plugins.PLUGIN_DATA_WORDS)",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        2,
        "set(mapping.values()) == set(plugins.PLUGIN_FAULT_STATES)",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        3,
        "len(plugins.PLUGIN_FAULT_STATES) == MIN_PLUGIN_FAULT_STATES",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        4,
        "set(strict) == set(plugins.PLUGIN_STATES)",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        5,
        "len(plugins.PLUGIN_STATES) == MIN_PLUGIN_STATES",
    ),
    (
        "gate",
        "test_род_неисправности_ставит_каждое_слово_дефекта_данных",
        6,
        "strict['admitted_ok'] < strict['draft'] < strict['error']",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        0,
        "not issubclass(data, setup)",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        1,
        "not issubclass(setup, data)",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        2,
        "[base.__name__ for base in data.__bases__] == ['ValueError']",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        3,
        "[base.__name__ for base in setup.__bases__] == ['RuntimeError']",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        4,
        "set(plugins.PLUGIN_CLASSES) == set(PLUGIN_CLASS_VALUES)",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        5,
        "len(plugins.PLUGIN_CLASSES) == MIN_PLUGIN_CLASSES",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        6,
        "set(plugins.PLUGIN_ADMISSION_VERDICTS) == {'admitted', 'not_admitted'}",
    ),
    (
        "gate",
        "test_рода_отказа_различаются_основанием_и_не_имеют_общего_предка",
        7,
        "len(plugins.PLUGIN_ADMISSION_VERDICTS) == MIN_PLUGIN_ADMISSION_VERDICTS",
    ),
    (
        "gate",
        "test_связки_ветвей_заперты_начертанием",
        0,
        "len(measured) == MIN_PLUGIN_BOOL_ROWS_141",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        0,
        "plugins.worst_state(words) == expected",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        1,
        "len(WORST_STATE_PROBES) == MIN_WORST_STATE_PROBES",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        2,
        "len({plugins.PLUGIN_FAULT_STATE_DRAFT, plugins.PLUGIN_FAULT_STATE_ERROR}) == 2",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        3,
        "plugins.worst_state(mixed) == plugins.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        4,
        "plugins.worst_state(tuple(reversed(mixed))) == plugins.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        0,
        "len(total) == MIN_PLUGIN_ALL_WORDS == plugins.MIN_PLUGIN_REFUSAL_WORDS",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        1,
        "len(data) == MIN_PLUGIN_DATA_WORDS == plugins.MIN_PLUGIN_DATA_WORDS",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        2,
        "len(setup) == MIN_PLUGIN_SETUP_WORDS == plugins.MIN_PLUGIN_SETUP_WORDS",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        3,
        "not data & setup",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        4,
        "total == data | setup",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        5,
        "getattr(plugins, word) == word",
    ),
    (
        "gate",
        "test_составные_узлы_заперты_родом_детей",
        0,
        "len(measured) == MIN_PLUGIN_COMPOUND_ROWS_141",
    ),
    (
        "gate",
        "test_сравнения_трёх_доменов_заперты_начертанием",
        0,
        "len(measured) == MIN_PLUGIN_CMP_ROWS_141",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        0,
        "plugins.plugin_tz_anchor_words(text) == ()",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        1,
        "len(members) == MIN_PLUGIN_PROTOCOL_MEMBERS == plugins.MIN_PLUGIN_PROTOCOL_MEMBERS",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        2,
        "tuple(members) == tuple((shape[0] for shape in PROTOCOL_MEMBER_SHAPES))",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        3,
        "(member.name, member.kind, member.arg, member.arity, member.returns) == shape",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        4,
        "plugins.PLUGIN_PROTOCOL_VERSION in text",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        5,
        "plugins.PLUGIN_PROTOCOL_RETURN_TZ_MARK in text",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        6,
        "set(plugins.PLUGIN_UNCARRIED_KINDS) <= {'grid', 'ta'}",
    ),
    (
        "gate",
        "test_тела_функций_заперты_формой_высказываний",
        0,
        "len(measured) == MIN_PLUGIN_FUNC_SHAPE_ROWS_141",
    ),
    (
        "gate",
        "test_утверждения_заперты_начертанием_условия",
        0,
        "len(measured) == MIN_PLUGIN_ASSERT_TEXT_ROWS_141",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        0,
        "len(named) == MIN_PLUGIN_TZ_NAMED_ROOTS == plugins.MIN_PLUGIN_TZ_NAMED_ROOTS",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        1,
        "f'`{root}`' in text",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        2,
        "root in plugins.PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        3,
        "reason.startswith(plugins.PLUGIN_TZ_NAMED_REASON)",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        4,
        "anchor in text",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        5,
        "len(plugins.PLUGIN_TZ_KIND_ANCHORS) == MIN_PLUGIN_TZ_KIND_ANCHORS",
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        0,
        "len(rows) == MIN_PLUGIN_ADR141_ROWS",
    ),
    (
        "gate",
        "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны",
        1,
        "set(rows) == set(declared)",
    ),
    ("gate", "test_числа_границ_заперты_таблицей_оформления_в_обе_стороны", 2, "not mismatches"),
    ("unit", "_fixture_tz", 0, "old in text"),
    ("unit", "admit_case", 0, "not extra"),
    ("unit", "has_word", 0, "word in words"),
    ("unit", "member_cut", 0, "len(namespace) == len(PROTOCOL_MEMBER_NAMES) - 1"),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        0,
        "P.PLUGIN_ID_TAIL_RE.pattern == '^[a-z0-9][a-z0-9_-]{2,62}$'",
    ),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        1,
        "P.PLUGIN_MODULE_RE.pattern == '^[a-z_][a-z0-9_]*(?:\\\\.[a-z_][a-z0-9_]*){0,3}$'",
    ),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", 2, "P.PLUGIN_ID_TAIL_MIN_CHARS == 3"),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", 3, "P.PLUGIN_ID_TAIL_MAX_CHARS == 63"),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        4,
        "P.plugin_id_matches_grammar(value)",
    ),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        5,
        "not P.plugin_id_matches_grammar(value)",
    ),
    (
        "unit",
        "test_грамматика_рода_плагина_и_имени_модуля",
        6,
        "len(ok_cases) + len(bad_cases) == MIN_PROTOCOL_CASES",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        0,
        "admitted.verdict == P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        1,
        "admitted.refusals == ()",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        2,
        "admitted.state == P.PLUGIN_STATE_ADMITTED",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        3,
        "admitted.plugin_id == 'plugin:good_one'",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        4,
        "admitted.kind_class == P.PLUGIN_CLASS_PLUGIN",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        5,
        "len(cases) == MIN_ADMISSION_CASES",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        6,
        "admission.verdict == P.PLUGIN_ADMISSION_NOT_ADMISSION",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        7,
        "admission.state == state",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        8,
        "len(admission.refusals) == len(set(admission.refusals))",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        9,
        "admission.plugin_id == kind",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        0,
        "P.plugin_refusal_words() == ()",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        1,
        "P.plugin_refusal_log() == ()",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        2,
        "P.PLUGIN_SOURCE_FORBIDDEN_IMPORT in first",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        3,
        "P.PLUGIN_SOURCE_FORBIDDEN_IMPORT in words_of(refusal.value)",
    ),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", 4, "len(texts) == len(first)"),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        5,
        "P.plugin_refusal_log() == texts",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        6,
        "P.plugin_refusal_words() == ()",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        7,
        "P.plugin_refusal_log() == ()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        0,
        "'m' not in sys.modules",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        1,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        2,
        "P.plugin_refusal_words() == ()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        3,
        "words.count(P.PLUGIN_PROTOCOL_MEMBER_MISSING) == 7",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        4,
        "'m' not in sys.modules",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        5,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        6,
        "P.PLUGIN_MODULE_PRELOADED not in P.plugin_refusal_words()",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        7,
        "P.plugin_protocol_words(second) == words",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        8,
        "P.plugin_refusal_words() == ()",
    ),
    ("unit", "test_закрытый_состав_импортов_носителя", 0, "tuple(sorted(roots)) == SOURCE_ROOTS"),
    ("unit", "test_закрытый_состав_импортов_носителя", 1, "banned not in roots"),
    (
        "unit",
        "test_закрытый_состав_импортов_носителя",
        2,
        "f'packages.{neighbor}' not in {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}",
    ),
    (
        "unit",
        "test_запрет_называет_само_написание_и_его_причину",
        0,
        "token.split('.')[0] in detail or token in detail",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        0,
        "len(SOURCE_BANNED) == MIN_SOURCE_BANNED_CASES",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        1,
        "len({statement for statement, _ in SOURCE_BANNED}) == len(SOURCE_BANNED)",
    ),
    ("unit", "test_источник_разбирается_статически_до_исполнения", 2, "got"),
    ("unit", "test_источник_разбирается_статически_до_исполнения", 3, "got[0] == word"),
    ("unit", "test_источник_разбирается_статически_до_исполнения", 4, "set(got) <= words"),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        5,
        "P.plugin_source_words(source) == got",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        6,
        "P.plugin_source_problems(legal) == ()",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        7,
        "P.plugin_source_words(legal) == ()",
    ),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        8,
        "P.plugin_source_problems('') == ()",
    ),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        0,
        "P.require_plugin_module_name('pkg.sub.mod') == 'pkg.sub.mod'",
    ),
    (
        "unit",
        "test_каталог_кода_плагинов_обязан_быть_вне_ядра",
        0,
        "P.require_plugin_source_dir(str(outside)) == outside",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        0,
        "len(P.PLUGIN_SOURCE_FORBIDDEN_ROOTS) == P.MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        1,
        "len(P.PLUGIN_SOURCE_FORBIDDEN_BUILTINS) == P.MIN_PLUGIN_SOURCE_FORBIDDEN_BUILTINS",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        2,
        "len(P.PLUGIN_SOURCE_FORBIDDEN_MEMBERS) == P.MIN_PLUGIN_SOURCE_FORBIDDEN_MEMBERS",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        3,
        "len(P.PLUGIN_CODE_TREE_ROOTS) == P.MIN_PLUGIN_CODE_TREE_ROOTS",
    ),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", 4, "isinstance(name, str)"),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", 5, "name"),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", 6, "isinstance(reason, str)"),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", 7, "reason"),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        8,
        "set(P.PLUGIN_TZ_NAMED_ROOTS) <= set(P.PLUGIN_SOURCE_FORBIDDEN_ROOTS)",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        9,
        "not set(P.PLUGIN_CODE_TREE_ROOTS) & set(P.PLUGIN_TZ_NAMED_ROOTS)",
    ),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        10,
        "any((reason.startswith(P.PLUGIN_TZ_NAMED_REASON) for reason in P.PLUGIN_SOURCE_FORBIDDEN_ROOTS.values()))",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        0,
        "words.count(P.PLUGIN_PROTOCOL_ARITY) == 2",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        1,
        "P.PLUGIN_PROTOCOL_MEMBER_MISSING not in words",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        2,
        "words == (P.PLUGIN_PROTOCOL_ARG_NAME,)",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        3,
        "'cfg' in detail",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        4,
        "'params' in detail",
    ),
    (
        "unit",
        "test_несколько_членов_теряются_без_потерь_и_каждый_назван",
        0,
        "words.count(P.PLUGIN_PROTOCOL_MEMBER_MISSING) == 3",
    ),
    ("unit", "test_несколько_членов_теряются_без_потерь_и_каждый_назван", 1, "member in named"),
    (
        "unit",
        "test_несколько_членов_теряются_без_потерь_и_каждый_назван",
        2,
        "len(problems) == len(words) == 3",
    ),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", 0, "module.VALUE == 1"),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        1,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        2,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        3,
        "not [f for f in sys.meta_path if getattr(f, 'name', '') == P.PLUGIN_FINDER_MARK]",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        0,
        "P.PLUGIN_SOURCE_FORBIDDEN_IMPORT in words_of(first.value)",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        1,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        2,
        "not [f for f in sys.meta_path if getattr(f, 'name', '') == P.PLUGIN_FINDER_MARK]",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        3,
        "words_of(second.value) == (P.PLUGIN_SOURCE_FORBIDDEN_IMPORT,)",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        4,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        5,
        "P.plugin_refusal_words() == ()",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        6,
        "not [f for f in sys.meta_path if getattr(f, 'name', '') == P.PLUGIN_FINDER_MARK]",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        0,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        1,
        "P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        2,
        "not P.plugin_guard_is_active()",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        3,
        "not [f for f in sys.meta_path if getattr(f, 'name', '') == P.PLUGIN_FINDER_MARK]",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        0,
        "with_registry.kind_class == P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        1,
        "with_registry.verdict == P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        2,
        "with_registry.refusals == ()",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        3,
        "admitted.verdict == P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        4,
        "admitted.kind_class == P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        5,
        "admitted.plugin_id is None",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        6,
        "admitted.refusals == ()",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        7,
        "admitted.state == P.PLUGIN_STATE_ADMITTED",
    ),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        0,
        "len(TZ_ANCHOR_CASES) == MIN_TZ_ANCHOR_CASES",
    ),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", 1, "old in _fixture_tz()"),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        2,
        "set(words) <= set(P.PLUGIN_ALL_WORDS)",
    ),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", 3, "words == ()"),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", 4, "words"),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        5,
        "{P.PLUGIN_TZ_53_ANCHOR_MISSING, P.PLUGIN_TZ_54_MODULE_DIVERGED, P.PLUGIN_PROTOCOL_MEMBER_DIVERGED, P.PLUGIN_PROTOCOL_ARG_NAME} <= seen_words",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        0,
        "len(members) == P.MIN_PLUGIN_PROTOCOL_MEMBERS == len(PROTOCOL_MEMBER_NAMES)",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        1,
        "tuple(members) == PROTOCOL_MEMBER_NAMES",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        2,
        "len(expected_specs) == len(PROTOCOL_MEMBER_NAMES)",
    ),
    ("unit", "test_протокол_держит_семь_членов_из_текста_пять_четыре", 3, "len(hits) == 1"),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        4,
        "{name: member.arg for name, member in members.items()} == {'name': None, 'params_schema': None, 'validate': 'params', 'on_candles': 'batch', 'on_order_event': 'ev', 'on_position': 'ev', 'decide': 'ctx'}",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        5,
        "P.PLUGIN_MEMBER_KINDS == (P.PLUGIN_MEMBER_ATTRIBUTE, P.PLUGIN_MEMBER_METHOD)",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        6,
        "members['decide'].kind == P.PLUGIN_MEMBER_METHOD",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        7,
        "members['decide'].returns == 'list[Action]'",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        8,
        "members['decide'].arity == 1",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        9,
        "members['name'].kind == P.PLUGIN_MEMBER_ATTRIBUTE",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        10,
        "members['name'].returns is None",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        11,
        "tuple(signature) == PROTOCOL_MEMBER_NAMES",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        12,
        "all((value.startswith('(') and value.endswith(')') for value in signature.values()))",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        13,
        "P.PLUGIN_PROTOCOL_RETURN_MEMBER == 'decide'",
    ),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        14,
        "P.PLUGIN_PROTOCOL_RETURN_TZ_MARK == 'list[Action]'",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        0,
        "P.require_plugin_protocol(candidate) is candidate",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        1,
        "P.plugin_protocol_problems(candidate) == ()",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        2,
        "P.plugin_protocol_words(candidate) == ()",
    ),
    (
        "unit",
        "test_протокол_принимает_законного_кандидата",
        3,
        "P.plugin_protocol_problems(type('Other', (Good,), {})()) == ()",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        0,
        "len(many) == P.PLUGIN_REGISTRY_MAX_ENTRIES + 1",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        1,
        "len(P.normalize_plugin_registry(exactly)) == P.PLUGIN_REGISTRY_MAX_ENTRIES",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        2,
        "len(tuple(P.plugin_registry_ids(P.normalize_plugin_registry(exactly)))) == P.PLUGIN_REGISTRY_MAX_ENTRIES",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        0,
        "'strategy_kind' in {field.name for field in dataclasses.fields(InstanceFacts)}",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        1,
        "admission.kind_class == P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        2,
        "admission.verdict == P.PLUGIN_ADMISSION_ADMITTED",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        3,
        "admission.state == P.PLUGIN_STATE_ADMITTED",
    ),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", 4, "admission.refusals == ()"),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        5,
        "grid.kind_class == P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        6,
        "grid.verdict == P.PLUGIN_ADMISSION_NOT_ADMISSION",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        7,
        "grid.refusals == (P.PLUGIN_ID_UNREGISTERED,)",
    ),
    (
        "unit",
        "test_род_экземпляра_читается_свёрткой_ленты",
        8,
        "grid.state == P.PLUGIN_FAULT_STATE_DRAFT",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        0,
        "frozenset(STRATEGY_KINDS) == P.PLUGIN_BUILT_IN_KINDS",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        1,
        "len(P.PLUGIN_BUILT_IN_KINDS) == 1",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        2,
        "len({P.PLUGIN_CLASS_BUILT_IN, P.PLUGIN_CLASS_PLUGIN}) == 2",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        3,
        "set(P.PLUGIN_CLASSES) == {P.PLUGIN_CLASS_BUILT_IN, P.PLUGIN_CLASS_PLUGIN}",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        4,
        "not set(P.PLUGIN_UNCARRIED_KINDS) & set(P.PLUGIN_BUILT_IN_KINDS)",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        5,
        "P.plugin_kind_class('ta') == P.PLUGIN_CLASS_BUILT_IN",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        6,
        "P.plugin_kind_class('plugin:grid_stop') == P.PLUGIN_CLASS_PLUGIN",
    ),
    ("unit", "test_рода_инструмента_выведены_из_реестра_видов_параметров", 7, "reason"),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        8,
        "kind not in P.PLUGIN_BUILT_IN_KINDS",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        9,
        "P.plugin_id_matches_grammar(kind) is False",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        0,
        "P.PLUGIN_ALL_WORDS == P.PLUGIN_SETUP_WORDS + P.PLUGIN_DATA_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        1,
        "len(set(P.PLUGIN_ALL_WORDS)) == len(P.PLUGIN_ALL_WORDS)",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        2,
        "not set(P.PLUGIN_SETUP_WORDS) & set(P.PLUGIN_DATA_WORDS)",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        3,
        "len(P.PLUGIN_SETUP_WORDS) == P.MIN_PLUGIN_SETUP_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        4,
        "len(P.PLUGIN_DATA_WORDS) == P.MIN_PLUGIN_DATA_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        5,
        "len(P.PLUGIN_ALL_WORDS) == P.MIN_PLUGIN_REFUSAL_WORDS",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        6,
        "word.startswith('PLUGIN_')",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        7,
        "word == word.upper()",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        8,
        "word not in P.PLUGIN_FAULT_STATE_BY_WORD",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        0,
        "len(cuts) == MIN_PROTOCOL_CUT_CASES",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        1,
        "words == (P.PLUGIN_PROTOCOL_MEMBER_MISSING,)",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        2,
        "cut in ' '.join((problem.detail for problem in problems))",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        3,
        "P.PLUGIN_PROTOCOL_MEMBER_DIVERGED not in words",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        4,
        "P.plugin_protocol_words(candidate) == words",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        0,
        "set(P.PLUGIN_FAULT_STATE_BY_WORD) == set(P.PLUGIN_DATA_WORDS)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        1,
        "set(P.PLUGIN_FAULT_STATE_BY_WORD.values()) == set(P.PLUGIN_FAULT_STATES)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        2,
        "len(P.PLUGIN_STATES) == P.MIN_PLUGIN_STATES",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        3,
        "len(P.PLUGIN_FAULT_STATES) == P.MIN_PLUGIN_FAULT_STATES",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        4,
        "P.PLUGIN_STATE_ADMITTED not in P.PLUGIN_FAULT_STATES",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        5,
        "set(строгость) == set(P.PLUGIN_STATES)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        6,
        "строгость[P.PLUGIN_STATE_ADMITTED] < min((строгость[s] for s in P.PLUGIN_FAULT_STATES))",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        7,
        "len(set(строгость.values())) == len(строгость)",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        8,
        "P.worst_state([P.PLUGIN_ID_UNREGISTERED]) == P.PLUGIN_FAULT_STATE_DRAFT",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        9,
        "P.worst_state([P.PLUGIN_ID_UNREGISTERED, P.PLUGIN_PROTOCOL_ARITY]) == P.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        10,
        "P.worst_state([P.PLUGIN_PROTOCOL_ARITY, P.PLUGIN_ID_UNREGISTERED]) == P.PLUGIN_FAULT_STATE_ERROR",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        0,
        "P.plugin_tz_anchor_words(text) == ()",
    ),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", 1, "anchor in text"),
    ("unit", "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы", 2, "f'`{root}' in text"),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        3,
        "P.PLUGIN_PROTOCOL_VERSION in text",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        4,
        "P.PLUGIN_PROTOCOL_RETURN_TZ_MARK in text",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        5,
        "P.plugin_tz_anchor_problems(_fixture_tz()) == ()",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        6,
        "P.PLUGIN_SOURCE_FORBIDDEN_ROOTS[named_root].startswith(P.PLUGIN_TZ_NAMED_REASON)",
    ),
    (
        "unit",
        "test_член_есть_но_не_вызываемый",
        0,
        "words.count(P.PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE) == 4",
    ),
    ("unit", "test_член_есть_но_не_вызываемый", 1, "P.PLUGIN_PROTOCOL_MEMBER_MISSING not in words"),
    ("unit", "test_член_есть_но_не_вызываемый", 2, "P.PLUGIN_PROTOCOL_ARITY not in words"),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", 0, "module.x == 1"),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", 1, "'m' not in sys.modules"),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        0,
        "P.PLUGIN_TZ_53_ANCHOR_MISSING in words",
    ),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        1,
        "P.PLUGIN_PROTOCOL_MEMBER_DIVERGED in words",
    ),
)

PLUGIN_COMPOUND_SHAPES_141: Final[tuple[tuple[str, str, str, int, str], ...]] = (
    ("gate", "_call_name_141", "If", 0, "body:Return;orelse:"),
    ("gate", "_call_name_141", "If", 1, "body:Return;orelse:"),
    ("gate", "_literal_registry_roots_141", "For", 0, "body:AnnAssign,If,If;orelse:"),
    ("gate", "_literal_registry_roots_141", "If", 0, "body:Assign;orelse:"),
    ("gate", "_literal_registry_roots_141", "If", 1, "body:Expr;orelse:"),
    ("gate", "_registry_path_141", "If", 0, "body:Return;orelse:"),
    ("gate", "_registry_path_141", "If", 1, "body:Return;orelse:"),
    ("gate", "_registry_path_141", "If", 2, "body:Return;orelse:"),
    ("gate", "_walk_141", "If", 0, "body:Continue;orelse:"),
    ("gate", "_walk_141", "While", 0, "body:Assign,If,Expr,Expr;orelse:"),
    (
        "gate",
        "adr141_boundary_rows",
        "For",
        0,
        "body:Assign,If,Assign,If,Assign,If,Try,Assign;orelse:",
    ),
    ("gate", "adr141_boundary_rows", "If", 0, "body:Raise;orelse:"),
    ("gate", "adr141_boundary_rows", "If", 1, "body:Assign;orelse:"),
    ("gate", "adr141_boundary_rows", "If", 2, "body:Continue;orelse:"),
    ("gate", "adr141_boundary_rows", "If", 3, "body:Continue;orelse:"),
    ("gate", "adr141_boundary_rows", "If", 4, "body:Continue;orelse:"),
    (
        "gate",
        "adr141_boundary_rows",
        "Try",
        0,
        "body:Assign;handlers:ExceptHandler;orelse:;finalbody:",
    ),
    ("gate", "adr_boundary_rows", "For", 0, "body:Assign,If,Assign,If,Try;orelse:"),
    ("gate", "adr_boundary_rows", "If", 0, "body:Continue;orelse:"),
    ("gate", "adr_boundary_rows", "If", 1, "body:Continue;orelse:"),
    (
        "gate",
        "adr_boundary_rows",
        "Try",
        0,
        "body:Assign;handlers:ExceptHandler;orelse:;finalbody:",
    ),
    ("gate", "adr_boundary_section_lines", "For", 0, "body:If;orelse:"),
    ("gate", "adr_boundary_section_lines", "For", 1, "body:If;orelse:"),
    ("gate", "adr_boundary_section_lines", "If", 0, "body:Assign,Break;orelse:"),
    ("gate", "adr_boundary_section_lines", "If", 1, "body:Raise;orelse:"),
    ("gate", "adr_boundary_section_lines", "If", 2, "body:Return;orelse:"),
    ("gate", "declared_number_names_141", "For", 0, "body:Assign,For;orelse:"),
    (
        "gate",
        "declared_number_names_141",
        "For",
        1,
        "body:AnnAssign,AnnAssign,If,If,If,For;orelse:",
    ),
    ("gate", "declared_number_names_141", "For", 2, "body:If,If,If,If,Assign,If,Assign;orelse:"),
    ("gate", "declared_number_names_141", "If", 0, "body:Assign,Assign;orelse:If"),
    ("gate", "declared_number_names_141", "If", 1, "body:Assign,Assign;orelse:"),
    ("gate", "declared_number_names_141", "If", 2, "body:Continue;orelse:"),
    ("gate", "declared_number_names_141", "If", 3, "body:Continue;orelse:"),
    ("gate", "declared_number_names_141", "If", 4, "body:Continue;orelse:"),
    ("gate", "declared_number_names_141", "If", 5, "body:Continue;orelse:"),
    ("gate", "declared_number_names_141", "If", 6, "body:Continue;orelse:"),
    ("gate", "declared_number_names_141", "If", 7, "body:Continue;orelse:"),
    ("gate", "declared_number_names_141", "If", 8, "body:Raise;orelse:"),
    (
        "gate",
        "gate_floor_names",
        "For",
        0,
        "body:AnnAssign,If,Assign,If,If,Assign,If,Return;orelse:",
    ),
    ("gate", "gate_floor_names", "If", 0, "body:AnnAssign,Assign;orelse:If"),
    ("gate", "gate_floor_names", "If", 1, "body:Assign,Assign;orelse:Continue"),
    ("gate", "gate_floor_names", "If", 2, "body:Continue;orelse:"),
    ("gate", "gate_floor_names", "If", 3, "body:Raise;orelse:"),
    ("gate", "gate_floor_names", "If", 4, "body:Raise;orelse:"),
    ("gate", "import_roots", "For", 0, "body:If;orelse:"),
    ("gate", "import_roots", "If", 0, "body:Expr;orelse:If"),
    ("gate", "import_roots", "If", 1, "body:Expr;orelse:"),
    ("gate", "layer_floor_value", "For", 0, "body:If,AnnAssign,For;orelse:"),
    ("gate", "layer_floor_value", "For", 1, "body:If;orelse:"),
    ("gate", "layer_floor_value", "If", 0, "body:Continue;orelse:"),
    ("gate", "layer_floor_value", "If", 1, "body:Assign,If;orelse:"),
    ("gate", "layer_floor_value", "If", 2, "body:Return;orelse:"),
    (
        "gate",
        "scan_assert_text_rows_141",
        "For",
        0,
        "body:Assign,Assign,AnnAssign,Assign,Expr,For;orelse:",
    ),
    (
        "gate",
        "scan_assert_text_rows_141",
        "For",
        1,
        "body:Assign,Assign,Assign,Assign,Expr;orelse:",
    ),
    ("gate", "scan_bool_rows_141", "For", 0, "body:Assign,Assign,For;orelse:"),
    ("gate", "scan_bool_rows_141", "For", 1, "body:If;orelse:"),
    ("gate", "scan_bool_rows_141", "If", 0, "body:Assign,Assign,Assign,Expr;orelse:"),
    ("gate", "scan_call_rows_141", "For", 0, "body:Assign,Assign,AnnAssign,For,For;orelse:"),
    ("gate", "scan_call_rows_141", "For", 1, "body:If;orelse:"),
    ("gate", "scan_call_rows_141", "For", 2, "body:For;orelse:"),
    ("gate", "scan_call_rows_141", "For", 3, "body:Expr;orelse:"),
    ("gate", "scan_call_rows_141", "If", 0, "body:Assign,Assign,Assign,Assign,Assign;orelse:"),
    ("gate", "scan_compare_rows_141", "For", 0, "body:Assign,Assign,For;orelse:"),
    ("gate", "scan_compare_rows_141", "For", 1, "body:If;orelse:"),
    ("gate", "scan_compare_rows_141", "If", 0, "body:Assign,Expr;orelse:"),
    (
        "gate",
        "scan_compound_rows_141",
        "For",
        0,
        "body:Assign,Assign,Assign,AnnAssign,Assign,Expr,For;orelse:",
    ),
    (
        "gate",
        "scan_compound_rows_141",
        "For",
        1,
        "body:Assign,Assign,Assign,Assign,AnnAssign,For,Assign,Assign,Assign,Expr;orelse:",
    ),
    ("gate", "scan_compound_rows_141", "For", 2, "body:If;orelse:"),
    ("gate", "scan_compound_rows_141", "If", 0, "body:Assign,Expr;orelse:"),
    ("gate", "scan_container_rows_141", "For", 0, "body:Assign,Assign,Assign,For;orelse:"),
    ("gate", "scan_container_rows_141", "For", 1, "body:If;orelse:"),
    ("gate", "scan_container_rows_141", "If", 0, "body:Assign,If,Expr;orelse:"),
    ("gate", "scan_container_rows_141", "If", 1, "body:Assign;orelse:If"),
    ("gate", "scan_container_rows_141", "If", 2, "body:Assign;orelse:Assign"),
    ("gate", "scan_func_shape_rows_141", "For", 0, "body:Assign,For;orelse:"),
    ("gate", "scan_func_shape_rows_141", "For", 1, "body:If;orelse:"),
    ("gate", "scan_func_shape_rows_141", "If", 0, "body:Assign,If,Assign,Expr;orelse:"),
    (
        "gate",
        "scan_func_shape_rows_141",
        "If",
        1,
        "body:Assign,AugAssign,If,AugAssign,If,Assign;orelse:",
    ),
    ("gate", "scan_func_shape_rows_141", "If", 2, "body:Expr;orelse:"),
    ("gate", "scan_func_shape_rows_141", "If", 3, "body:Expr;orelse:"),
    ("gate", "scan_stunned_hits_141", "For", 0, "body:Assign,For;orelse:"),
    ("gate", "scan_stunned_hits_141", "For", 1, "body:For;orelse:"),
    ("gate", "scan_stunned_hits_141", "For", 2, "body:If;orelse:"),
    ("gate", "scan_stunned_hits_141", "If", 0, "body:Expr;orelse:"),
    ("gate", "scan_vacuous_with_rows_141", "For", 0, "body:Assign,Assign,For;orelse:"),
    ("gate", "scan_vacuous_with_rows_141", "For", 1, "body:If;orelse:"),
    ("gate", "scan_vacuous_with_rows_141", "If", 0, "body:Assign,Expr;orelse:"),
    ("gate", "scan_word_pins_141", "For", 0, "body:Assign,For;orelse:"),
    ("gate", "scan_word_pins_141", "For", 1, "body:AnnAssign,AnnAssign,If,If,If,For;orelse:"),
    ("gate", "scan_word_pins_141", "For", 2, "body:If;orelse:"),
    ("gate", "scan_word_pins_141", "If", 0, "body:Assign,Assign;orelse:If"),
    ("gate", "scan_word_pins_141", "If", 1, "body:Assign,Assign;orelse:"),
    ("gate", "scan_word_pins_141", "If", 2, "body:Continue;orelse:"),
    ("gate", "scan_word_pins_141", "If", 3, "body:Continue;orelse:"),
    ("gate", "scan_word_pins_141", "If", 4, "body:Expr;orelse:"),
    (
        "gate",
        "test_в_файлах_среза_нет_подавлений_проверок",
        "For",
        0,
        "body:Assign,Assign,Assert;orelse:",
    ),
    (
        "gate",
        "test_грамматика_рода_плагина_накрывает_границы_хвоста_и_потолка",
        "For",
        0,
        "body:Assign,Assert,Assert;orelse:",
    ),
    (
        "gate",
        "test_границы_среза_сверяются_с_таблицей_оформления_без_литералов",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_живая_половина_не_изображается_и_названа_в_оформлении",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    ("gate", "test_запреты_статической_охраны_заперты_пояснениями", "For", 0, "body:For;orelse:"),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "For",
        1,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "For",
        2,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_запреты_статической_охраны_заперты_пояснениями",
        "For",
        3,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_корни_дерева_кода_и_запрет_плагину_сходятся_с_названным_исключением",
        "For",
        1,
        "body:Assert,Assert;orelse:",
    ),
    (
        "gate",
        "test_оформление_называет_основания_и_не_объявляет_таблицы_ни_ревизии",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        "For",
        0,
        "body:If,AugAssign;orelse:",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        "If",
        0,
        "body:Assign;orelse:If",
    ),
    (
        "gate",
        "test_оффлайн_половина_держит_свои_реестры_пары_и_границы",
        "If",
        1,
        "body:Assign;orelse:Assign",
    ),
    (
        "gate",
        "test_пары_зондов_свёртки_держат_закрытую_длину_и_не_пересекаются",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "gate",
        "test_свёртка_выбирает_худшее_состояние_и_не_теряет_пустоту",
        "With",
        1,
        "items:;body:Expr",
    ),
    (
        "gate",
        "test_слова_отказа_образуют_один_закрытый_перечень_и_разделены_по_родам",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "gate",
        "test_текст_пять_четыре_здоров_а_протокол_состоит_из_семи_членов",
        "For",
        0,
        "body:Assign,Assert;orelse:",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "For",
        0,
        "body:Assert,Assert,Assign,Assert;orelse:",
    ),
    (
        "gate",
        "test_четыре_корня_названные_ТЗ_прямо_остаются_названными_в_обе_стороны",
        "For",
        1,
        "body:Assert;orelse:",
    ),
    ("gate", "top_level_public_names", "For", 0, "body:If;orelse:"),
    ("gate", "top_level_public_names", "If", 0, "body:If;orelse:If"),
    ("gate", "top_level_public_names", "If", 1, "body:Expr;orelse:"),
    ("gate", "top_level_public_names", "If", 2, "body:AugAssign;orelse:If"),
    ("gate", "top_level_public_names", "If", 3, "body:Expr;orelse:"),
    ("gate", "walk", "For", 0, "body:If,Expr;orelse:"),
    ("gate", "walk", "If", 0, "body:Assign,Expr;orelse:"),
    ("gate", "walk", "If", 1, "body:Assign;orelse:"),
    ("gate", "walk", "If", 2, "body:Expr;orelse:"),
    ("layer", "__post_init__", "If", 0, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 1, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 2, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 3, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 4, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 5, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 6, "body:If,If,If,If,Return;orelse:"),
    ("layer", "__post_init__", "If", 7, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 8, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 9, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 10, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 11, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 12, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 13, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 14, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 15, "body:Raise;orelse:"),
    ("layer", "__post_init__", "If", 16, "body:Raise;orelse:"),
    ("layer", "_allowed_spec", "For", 0, "body:If;orelse:"),
    ("layer", "_allowed_spec", "If", 0, "body:Assign,If,Return;orelse:"),
    ("layer", "_allowed_spec", "If", 1, "body:Raise;orelse:"),
    ("layer", "_drop_window_modules", "For", 0, "body:If,Assign,Assign,If,If;orelse:"),
    ("layer", "_drop_window_modules", "If", 0, "body:Continue;orelse:"),
    ("layer", "_drop_window_modules", "If", 1, "body:Try;orelse:"),
    ("layer", "_drop_window_modules", "If", 2, "body:Delete;orelse:"),
    (
        "layer",
        "_drop_window_modules",
        "Try",
        0,
        "body:Expr;handlers:ExceptHandler;orelse:Assign;finalbody:",
    ),
    ("layer", "_facts_strategy_kind", "If", 0, "body:Raise;orelse:"),
    ("layer", "_facts_strategy_kind", "If", 1, "body:Raise;orelse:"),
    ("layer", "_forbidden_root_reason", "If", 0, "body:Return;orelse:"),
    ("layer", "_forbidden_root_reason", "If", 1, "body:Return;orelse:"),
    ("layer", "_imported_roots", "If", 0, "body:Return;orelse:"),
    ("layer", "_imported_roots", "If", 1, "body:If,If,Return;orelse:"),
    ("layer", "_imported_roots", "If", 2, "body:Return;orelse:"),
    ("layer", "_imported_roots", "If", 3, "body:Return;orelse:"),
    ("layer", "_inside_source_dir", "If", 0, "body:Return;orelse:"),
    ("layer", "_inside_source_dir", "If", 1, "body:Return;orelse:"),
    ("layer", "_member_problems", "If", 0, "body:Return;orelse:"),
    ("layer", "_member_problems", "If", 1, "body:If,Return;orelse:"),
    ("layer", "_member_problems", "If", 2, "body:Return;orelse:"),
    ("layer", "_member_problems", "If", 3, "body:Return;orelse:"),
    ("layer", "_member_problems", "If", 4, "body:Return;orelse:"),
    ("layer", "_member_problems", "If", 5, "body:Return;orelse:"),
    ("layer", "_member_problems", "If", 6, "body:Return;orelse:"),
    ("layer", "_module_is_named", "If", 0, "body:Return;orelse:"),
    ("layer", "_signature_of", "For", 0, "body:If,Expr;orelse:"),
    ("layer", "_signature_of", "If", 0, "body:Return;orelse:"),
    ("layer", "_signature_of", "If", 1, "body:Return;orelse:"),
    ("layer", "_signature_of", "Try", 0, "body:Assign;handlers:ExceptHandler;orelse:;finalbody:"),
    ("layer", "_statement_texts", "For", 0, "body:If;orelse:"),
    ("layer", "_statement_texts", "For", 1, "body:Assign;orelse:"),
    ("layer", "_statement_texts", "If", 0, "body:Assign,For;orelse:"),
    ("layer", "_tz_signature_members", "For", 0, "body:Assign,If,Expr;orelse:"),
    ("layer", "_tz_signature_members", "For", 1, "body:Assign,If,Assign,If,Expr;orelse:"),
    ("layer", "_tz_signature_members", "If", 0, "body:Raise;orelse:"),
    ("layer", "_tz_signature_members", "If", 1, "body:Raise;orelse:"),
    ("layer", "_tz_signature_members", "If", 2, "body:AugAssign,If;orelse:If"),
    ("layer", "_tz_signature_members", "If", 3, "body:Continue;orelse:"),
    ("layer", "_tz_signature_members", "If", 4, "body:AugAssign,If;orelse:"),
    ("layer", "_tz_signature_members", "If", 5, "body:Break;orelse:"),
    ("layer", "_tz_signature_members", "If", 6, "body:Continue;orelse:"),
    ("layer", "_tz_signature_members", "If", 7, "body:Raise;orelse:"),
    ("layer", "_tz_signature_members", "If", 8, "body:Raise;orelse:"),
    ("layer", "_tz_signature_problems", "If", 0, "body:Expr;orelse:"),
    ("layer", "_tz_signature_problems", "If", 1, "body:Expr;orelse:"),
    ("layer", "_tz_signature_problems", "If", 2, "body:Expr;orelse:"),
    ("layer", "_within", "Try", 0, "body:Expr;handlers:ExceptHandler;orelse:;finalbody:"),
    ("layer", "admit_plugin", "If", 0, "body:Return;orelse:"),
    ("layer", "admit_plugin", "If", 1, "body:If,Return;orelse:"),
    ("layer", "admit_plugin", "If", 2, "body:Raise;orelse:"),
    ("layer", "admit_plugin", "If", 3, "body:Expr,Return;orelse:"),
    ("layer", "admit_plugin", "If", 4, "body:Expr;orelse:"),
    ("layer", "admit_plugin", "If", 5, "body:Expr;orelse:"),
    ("layer", "admit_plugin", "If", 6, "body:Expr;orelse:"),
    ("layer", "admit_plugin", "If", 7, "body:Expr;orelse:"),
    ("layer", "admit_plugin", "If", 8, "body:Assign,If;orelse:"),
    ("layer", "admit_plugin", "If", 9, "body:Expr;orelse:"),
    ("layer", "admit_plugin", "If", 10, "body:Assign,Return;orelse:"),
    ("layer", "find_spec", "If", 0, "body:Raise;orelse:"),
    ("layer", "find_spec", "If", 1, "body:Return;orelse:"),
    ("layer", "find_spec", "If", 2, "body:Raise;orelse:"),
    ("layer", "load_plugin_module", "For", 0, "body:Expr;orelse:"),
    ("layer", "load_plugin_module", "If", 0, "body:Raise;orelse:"),
    ("layer", "load_plugin_module", "If", 1, "body:Expr,Raise;orelse:"),
    ("layer", "load_plugin_module", "If", 2, "body:Raise;orelse:"),
    (
        "layer",
        "load_plugin_module",
        "Try",
        0,
        "body:Assign;handlers:ExceptHandler;orelse:;finalbody:",
    ),
    (
        "layer",
        "load_plugin_module",
        "Try",
        1,
        "body:Expr;handlers:ExceptHandler;orelse:;finalbody:",
    ),
    (
        "layer",
        "load_plugin_module",
        "With",
        0,
        "items:;body:Assign,If,Assign,Assign,Assign,Try,Expr",
    ),
    ("layer", "normalize_plugin_registry", "For", 0, "body:If,Expr;orelse:"),
    ("layer", "normalize_plugin_registry", "For", 1, "body:Raise;orelse:"),
    ("layer", "normalize_plugin_registry", "For", 2, "body:Raise;orelse:"),
    ("layer", "normalize_plugin_registry", "If", 0, "body:Raise;orelse:"),
    ("layer", "normalize_plugin_registry", "If", 1, "body:Raise;orelse:"),
    ("layer", "normalize_plugin_registry", "If", 2, "body:Raise;orelse:"),
    ("layer", "normalize_plugin_registry", "If", 3, "body:Assign;orelse:If"),
    ("layer", "normalize_plugin_registry", "If", 4, "body:Try;orelse:Raise"),
    (
        "layer",
        "normalize_plugin_registry",
        "Try",
        0,
        "body:Assign;handlers:ExceptHandler;orelse:;finalbody:",
    ),
    ("layer", "plugin_guard_allowed_names", "If", 0, "body:Return;orelse:"),
    ("layer", "plugin_import_guard", "For", 0, "body:Expr;orelse:"),
    ("layer", "plugin_import_guard", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_import_guard", "If", 1, "body:Expr;orelse:"),
    (
        "layer",
        "plugin_import_guard",
        "Try",
        0,
        "body:Expr;handlers:;orelse:;finalbody:If,Assign,Assign,Assign",
    ),
    ("layer", "plugin_kind_class", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_kind_class", "If", 1, "body:If,Return;orelse:"),
    ("layer", "plugin_kind_class", "If", 2, "body:Raise;orelse:"),
    ("layer", "plugin_kind_class", "If", 3, "body:Return;orelse:"),
    ("layer", "plugin_kind_class", "If", 4, "body:Raise;orelse:"),
    ("layer", "plugin_kind_of_id", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_protocol_problems", "For", 0, "body:Expr;orelse:"),
    ("layer", "plugin_protocol_problems", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_protocol_signature", "For", 0, "body:If,If,Assign,If,Assign,Assign;orelse:"),
    ("layer", "plugin_protocol_signature", "If", 0, "body:Assign,Continue;orelse:"),
    ("layer", "plugin_protocol_signature", "If", 1, "body:Assign,Continue;orelse:"),
    ("layer", "plugin_protocol_signature", "If", 2, "body:Assign,Continue;orelse:"),
    ("layer", "plugin_source_file", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_source_file", "If", 1, "body:Raise;orelse:"),
    ("layer", "plugin_source_file", "If", 2, "body:Raise;orelse:"),
    ("layer", "plugin_source_problems", "For", 0, "body:Assign,Assign,For,If,If,If;orelse:"),
    ("layer", "plugin_source_problems", "For", 1, "body:Assign,If,If;orelse:"),
    ("layer", "plugin_source_problems", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_source_problems", "If", 1, "body:Expr,Continue;orelse:"),
    ("layer", "plugin_source_problems", "If", 2, "body:Expr;orelse:"),
    ("layer", "plugin_source_problems", "If", 3, "body:Expr;orelse:"),
    ("layer", "plugin_source_problems", "If", 4, "body:Expr;orelse:"),
    ("layer", "plugin_source_problems", "If", 5, "body:Expr;orelse:"),
    (
        "layer",
        "plugin_source_problems",
        "Try",
        0,
        "body:Assign;handlers:ExceptHandler;orelse:;finalbody:",
    ),
    ("layer", "plugin_tz_53_anchor_problems", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_tz_53_anchor_problems", "If", 1, "body:Return;orelse:"),
    ("layer", "plugin_tz_53_anchor_problems", "If", 2, "body:Return;orelse:"),
    ("layer", "plugin_tz_54_anchor_problems", "If", 0, "body:Raise;orelse:"),
    ("layer", "plugin_tz_54_anchor_problems", "If", 1, "body:Expr;orelse:"),
    ("layer", "plugin_tz_54_anchor_problems", "If", 2, "body:Expr;orelse:"),
    ("layer", "plugin_tz_anchor_problems", "If", 0, "body:Raise;orelse:"),
    (
        "layer",
        "plugin_tz_anchor_problems",
        "Try",
        0,
        "body:Assign;handlers:ExceptHandler;orelse:Expr;finalbody:",
    ),
    ("layer", "require_plugin_module_name", "If", 0, "body:Raise;orelse:"),
    ("layer", "require_plugin_module_name", "If", 1, "body:Raise;orelse:"),
    ("layer", "require_plugin_protocol", "If", 0, "body:Raise;orelse:"),
    ("layer", "require_plugin_source_dir", "If", 0, "body:Raise;orelse:"),
    ("layer", "require_plugin_source_dir", "If", 1, "body:Raise;orelse:"),
    ("layer", "require_plugin_source_dir", "If", 2, "body:Raise;orelse:"),
    ("layer", "require_plugin_source_dir", "If", 3, "body:Raise;orelse:"),
    ("layer", "require_tz_anchors", "If", 0, "body:Raise;orelse:"),
    ("layer", "worst_state", "If", 0, "body:Raise;orelse:"),
    ("layer", "worst_state", "If", 1, "body:Raise;orelse:"),
    ("unit", "_fixture_tz", "For", 0, "body:Assert,Assign;orelse:"),
    ("unit", "drop_modules", "For", 0, "body:If;orelse:"),
    ("unit", "drop_modules", "If", 0, "body:Delete;orelse:"),
    ("unit", "refusal_log", "Try", 0, "body:Expr;handlers:;orelse:;finalbody:Expr"),
    ("unit", "second_guard", "With", 0, "items:;body:Pass"),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", "For", 0, "body:Assert;orelse:"),
    ("unit", "test_грамматика_рода_плагина_и_имени_модуля", "For", 1, "body:Assert;orelse:"),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "For",
        0,
        "body:Assign,Assert,Assert,For,Assert,Assert;orelse:",
    ),
    (
        "unit",
        "test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата",
        "For",
        1,
        "body:Expr;orelse:",
    ),
    (
        "unit",
        "test_журнал_отказов_снимается_и_не_копит_состояние",
        "Try",
        0,
        "body:With,Assign,Assert,Assert,Assign,Assert,Assert,Expr,Assert,Assert;handlers:;orelse:;finalbody:Expr",
    ),
    ("unit", "test_журнал_отказов_снимается_и_не_копит_состояние", "With", 0, "items:;body:Expr"),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "Try",
        0,
        "body:Assign,Assert,Assert,Assert,Assign,Expr,Assert,With,Assign,Assert,Assert,Assert,Assert;handlers:;orelse:;finalbody:Expr",
    ),
    (
        "unit",
        "test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно",
        "With",
        0,
        "items:;body:Expr",
    ),
    ("unit", "test_закрытый_состав_импортов_носителя", "For", 0, "body:If;orelse:"),
    ("unit", "test_закрытый_состав_импортов_носителя", "For", 1, "body:Assert;orelse:"),
    ("unit", "test_закрытый_состав_импортов_носителя", "For", 2, "body:Assert;orelse:"),
    ("unit", "test_закрытый_состав_импортов_носителя", "If", 0, "body:Expr;orelse:If"),
    ("unit", "test_закрытый_состав_импортов_носителя", "If", 1, "body:Expr;orelse:"),
    (
        "unit",
        "test_запрет_называет_само_написание_и_его_причину",
        "For",
        0,
        "body:If,Assign,Assign,Assert;orelse:",
    ),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "For", 1, "body:Expr;orelse:"),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "For", 2, "body:Expr;orelse:"),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "For", 3, "body:Expr;orelse:"),
    ("unit", "test_запрет_называет_само_написание_и_его_причину", "If", 0, "body:Continue;orelse:"),
    (
        "unit",
        "test_источник_разбирается_статически_до_исполнения",
        "For",
        0,
        "body:Assign,Assign,Assign,Assert,Assert,Assert,Assert;orelse:",
    ),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        "With",
        1,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        "With",
        2,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        "With",
        3,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_источник_снаружи_каталога_и_отсутствующий_источник",
        "With",
        4,
        "items:;body:Expr",
    ),
    ("unit", "test_кандидат_не_той_формы_отказывается_до_разбора", "For", 0, "body:With;orelse:"),
    ("unit", "test_кандидат_не_той_формы_отказывается_до_разбора", "With", 0, "items:;body:Expr"),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "For", 0, "body:With;orelse:"),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "With", 0, "items:;body:Expr"),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "With", 1, "items:;body:Expr"),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "With", 2, "items:;body:Expr"),
    ("unit", "test_каталог_кода_плагинов_обязан_быть_вне_ядра", "With", 3, "items:;body:Expr"),
    ("unit", "test_корни_запретов_заперты_числами_и_причинами", "For", 0, "body:For;orelse:"),
    (
        "unit",
        "test_корни_запретов_заперты_числами_и_причинами",
        "For",
        1,
        "body:Assert,Assert,Assert,Assert;orelse:",
    ),
    (
        "unit",
        "test_кривая_сигнатура_называется_арностью_или_именем_аргумента",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_несколько_членов_теряются_без_потерь_и_каждый_назван",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "With",
        0,
        "items:;body:With,Expr",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "With",
        1,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "With",
        2,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "With",
        3,
        "items:;body:Pass",
    ),
    (
        "unit",
        "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка",
        "With",
        4,
        "items:;body:Pass",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "Try",
        0,
        "body:With,Assert,Assert,Assert,With,Assert,Assert;handlers:;orelse:;finalbody:Expr",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки",
        "With",
        1,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        "With",
        0,
        "items:;body:Assert,With",
    ),
    (
        "unit",
        "test_охрана_не_вкладывается_и_возвращает_окно_после_отказа",
        "With",
        1,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "For",
        0,
        "body:With;orelse:",
    ),
    (
        "unit",
        "test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        "For",
        0,
        "body:Assert,Assign,Assign,Assert,If,Expr;orelse:",
    ),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "For", 1, "body:Expr;orelse:"),
    (
        "unit",
        "test_правка_текста_красит_сверку_в_обе_стороны",
        "If",
        0,
        "body:Assert,Expr;orelse:Assert,For,With",
    ),
    ("unit", "test_правка_текста_красит_сверку_в_обе_стороны", "With", 0, "items:;body:Expr"),
    (
        "unit",
        "test_протокол_держит_семь_членов_из_текста_пять_четыре",
        "For",
        0,
        "body:Assign,Assert;orelse:",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "With",
        1,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "With",
        2,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок",
        "With",
        3,
        "items:;body:Expr",
    ),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "For", 0, "body:With,Expr;orelse:"),
    ("unit", "test_род_экземпляра_читается_свёрткой_ленты", "With", 0, "items:;body:Expr"),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "For",
        0,
        "body:Assert,Assert,Assert;orelse:",
    ),
    (
        "unit",
        "test_рода_инструмента_выведены_из_реестра_видов_параметров",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "For",
        0,
        "body:Assert,Assert;orelse:",
    ),
    (
        "unit",
        "test_слова_отказа_разделены_на_два_рода_и_не_пересекаются",
        "For",
        1,
        "body:Assert;orelse:",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "For",
        0,
        "body:Assign,Assign,Assign,Assert,Assert,Assert,Assert,With;orelse:",
    ),
    (
        "unit",
        "test_снятый_член_называется_отсутствующим_а_не_расхождением",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_состояние_находки_выводится_из_слова_и_упорядочено",
        "With",
        1,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "For",
        0,
        "body:Assert;orelse:",
    ),
    (
        "unit",
        "test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы",
        "For",
        1,
        "body:Assert;orelse:",
    ),
    (
        "unit",
        "test_чужое_имя_в_sys_modules_не_подменяется_молча",
        "Try",
        0,
        "body:With;handlers:;orelse:;finalbody:Expr",
    ),
    ("unit", "test_чужое_имя_в_sys_modules_не_подменяется_молча", "With", 0, "items:;body:Expr"),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "For",
        0,
        "body:AnnAssign,With;orelse:",
    ),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "For",
        1,
        "body:Assign,Assign,For,With;orelse:",
    ),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "For",
        2,
        "body:Expr;orelse:",
    ),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "With",
        0,
        "items:;body:Expr",
    ),
    (
        "unit",
        "test_чужой_текст_и_пустая_сигнатура_отказывают_словом",
        "With",
        1,
        "items:;body:Expr",
    ),
)

PLUGIN_VACUOUS_WITHS_141: Final[tuple[tuple[str, str, int], ...]] = (
    ("unit", "second_guard", 616),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", 322),
    ("unit", "test_окно_охраны_импорта_отсекает_модули_вне_явного_списка", 327),
)

PLUGIN_FLOOR_NAMES_141: Final[tuple[str, ...]] = (
    "MAX_PLUGIN_DYNAMIC_CALLS",
    "MAX_PLUGIN_LIVE_TEST_FILES",
    "MAX_PLUGIN_STUNNED_FOUND_141",
    "MAX_PLUGIN_SUPPRESSIONS",
    "MIN_ADR_140_MARKERS",
    "MIN_DYNAMIC_CALL_NAMES",
    "MIN_PLUGIN_ADMISSION_VERDICTS",
    "MIN_PLUGIN_ADR141_ROWS",
    "MIN_PLUGIN_ALL_NAMES",
    "MIN_PLUGIN_ALL_WORDS",
    "MIN_PLUGIN_ASSERT_TEXT_ROWS_141",
    "MIN_PLUGIN_BOOL_ROWS_141",
    "MIN_PLUGIN_CALL_ROWS_141",
    "MIN_PLUGIN_CARRIER_IMPORT_ROOTS",
    "MIN_PLUGIN_CLASSES",
    "MIN_PLUGIN_CMP_ROWS_141",
    "MIN_PLUGIN_CODE_ROOTS_UNFORBIDDEN",
    "MIN_PLUGIN_CODE_TREE_ROOTS",
    "MIN_PLUGIN_COMPOUND_ROWS_141",
    "MIN_PLUGIN_CONT_ROWS_141",
    "MIN_PLUGIN_DATA_WORDS",
    "MIN_PLUGIN_EXEC_MODULE_CALLS",
    "MIN_PLUGIN_FAULT_STATES",
    "MIN_PLUGIN_FAULT_WORDS",
    "MIN_PLUGIN_FINDER_METHODS",
    "MIN_PLUGIN_FORBIDDEN_BUILTINS",
    "MIN_PLUGIN_FORBIDDEN_MEMBERS",
    "MIN_PLUGIN_FORBIDDEN_ROOTS",
    "MIN_PLUGIN_FUNC_SHAPE_ROWS_141",
    "MIN_PLUGIN_GATE_ASSERTS_141",
    "MIN_PLUGIN_GATE_CHECKS_141",
    "MIN_PLUGIN_ID_BOUNDARY_CASES",
    "MIN_PLUGIN_LAYER_ASSERTS",
    "MIN_PLUGIN_LAYER_CHECKS",
    "MIN_PLUGIN_LAYER_CLASSES",
    "MIN_PLUGIN_LAYER_SOURCE_WRITES",
    "MIN_PLUGIN_PROTOCOL_MEMBERS",
    "MIN_PLUGIN_SETUP_WORDS",
    "MIN_PLUGIN_SOURCE_ALLOWED_STDLIB_ROOTS",
    "MIN_PLUGIN_SOURCE_BANNED_CASES",
    "MIN_PLUGIN_SOURCE_FUNCTIONS",
    "MIN_PLUGIN_SOURCE_RAISES",
    "MIN_PLUGIN_STATES",
    "MIN_PLUGIN_TZ_ANCHOR_CASES",
    "MIN_PLUGIN_TZ_CORPUSES",
    "MIN_PLUGIN_TZ_KIND_ANCHORS",
    "MIN_PLUGIN_TZ_NAMED_ROOTS",
    "MIN_PLUGIN_UNEXPORTED_NAMES",
    "MIN_PLUGIN_VACUOUS_WITHS_141",
    "MIN_PLUGIN_WORD_PIN_ROWS_141",
    "MIN_WORST_STATE_PROBES",
)


def _agreement_141(
    pinned: Sequence[object],
    measured: Sequence[object],
    what: str,
) -> None:
    assert len(pinned) == len(
        measured
    ), f"{what}: реестр запилен на {len(pinned)}, дерево даёт {len(measured)}"
    assert list(pinned) == measured, f"{what}: состав реестра разошёлся с деревом"


def test_сравнения_трёх_доменов_заперты_начертанием() -> None:
    measured = scan_compare_rows_141()
    assert len(measured) == MIN_PLUGIN_CMP_ROWS_141
    _agreement_141(PLUGIN_CMP_TEXTS_141, list(measured), "сравнения")


def test_связки_ветвей_заперты_начертанием() -> None:
    measured = scan_bool_rows_141()
    assert len(measured) == MIN_PLUGIN_BOOL_ROWS_141
    _agreement_141(PLUGIN_BOOL_TEXTS_141, list(measured), "связки")


def test_контейнеры_заперты_числом_элементов() -> None:
    measured = scan_container_rows_141()
    assert len(measured) == MIN_PLUGIN_CONT_ROWS_141
    _agreement_141(PLUGIN_CONT_SHAPES_141, list(measured), "контейнеры")


def test_вызовы_заперты_множеством_имён_по_функциям() -> None:
    measured = scan_call_rows_141()
    assert len(measured) == MIN_PLUGIN_CALL_ROWS_141
    _agreement_141(PLUGIN_CALL_SHAPES_141, list(measured), "вызовы")


def test_значения_слов_заперты_реестром_без_литералов_в_проверке() -> None:
    measured = scan_word_pins_141()
    assert len(measured) == MIN_PLUGIN_WORD_PIN_ROWS_141
    _agreement_141(PLUGIN_WORD_PINS_141, list(measured), "словесные значения")


def test_тела_функций_заперты_формой_высказываний() -> None:
    measured = scan_func_shape_rows_141()
    assert len(measured) == MIN_PLUGIN_FUNC_SHAPE_ROWS_141
    _agreement_141(PLUGIN_FUNC_SHAPES_141, list(measured), "тела функций")


def test_утверждения_заперты_начертанием_условия() -> None:
    measured = scan_assert_text_rows_141()
    assert len(measured) == MIN_PLUGIN_ASSERT_TEXT_ROWS_141
    _agreement_141(PLUGIN_ASSERT_TEXTS_141, list(measured), "утверждения")


def test_составные_узлы_заперты_родом_детей() -> None:
    measured = scan_compound_rows_141()
    assert len(measured) == MIN_PLUGIN_COMPOUND_ROWS_141
    _agreement_141(PLUGIN_COMPOUND_SHAPES_141, list(measured), "составные узлы")


def test_пустые_тела_оболочек_узаконены_поимённо() -> None:
    measured = scan_vacuous_with_rows_141()
    assert len(measured) == MIN_PLUGIN_VACUOUS_WITHS_141
    _agreement_141(PLUGIN_VACUOUS_WITHS_141, list(measured), "пустые with")


def test_оглушённые_сравнения_и_пропуски_находятся_во_всех_доменах() -> None:
    hits = scan_stunned_hits_141()
    assert len(hits) == MAX_PLUGIN_STUNNED_FOUND_141, hits


def test_числа_границ_заперты_таблицей_оформления_в_обе_стороны() -> None:
    rows = adr141_boundary_rows()
    declared = declared_number_names_141()
    assert len(rows) == MIN_PLUGIN_ADR141_ROWS
    assert set(rows) == set(declared), "расхождение: " + ", ".join(
        sorted(set(rows) ^ set(declared))
    )
    mismatches = [name for name, value in rows.items() if declared[name] != value]
    assert not mismatches, f"число границы рассогласовано с таблицей: {mismatches}"


def test_имена_границ_гейта_заперты_закрытым_перечнем() -> None:
    names = tuple(sorted(gate_floor_names()))
    assert len(names) == len(PLUGIN_FLOOR_NAMES_141)
    assert names == PLUGIN_FLOOR_NAMES_141


def test_гейт_держит_свои_числа_проверок_и_утверждений_141() -> None:
    checks, asserts = gate_self_numbers_141()
    assert checks == MIN_PLUGIN_GATE_CHECKS_141
    assert asserts == MIN_PLUGIN_GATE_ASSERTS_141
