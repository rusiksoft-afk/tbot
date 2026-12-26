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
MIN_PLUGIN_LAYER_ASSERTS: Final = 176
MIN_PLUGIN_LAYER_CLASSES: Final = 7
MIN_PLUGIN_LAYER_SOURCE_WRITES: Final = 3
MIN_PLUGIN_TZ_ANCHOR_CASES: Final = 8
MIN_PLUGIN_SOURCE_BANNED_CASES: Final = 24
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
