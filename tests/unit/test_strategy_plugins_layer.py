"""Оффлайн-половина реестра плагинов и протокола `StrategyV1` (`TZ` §5.4, `ADR-140`, `T-402` `R3`).

Проверки держат пять границ среза:

1. **Закрытые перечни** — слова отказа, состояния, рода, корни запретов; составы читаются из
   констант носителя в обе стороны, второй копии перечня в проверках нет.
2. **Явный список администратора** — реестр разбирается `normalize_plugin_registry`: дублей,
   лишних и пустых записей нет, окно импорта принимает ровно имена этого списка.
3. **Протокол `§5.4`** — семья и род членов, арности и имена аргументов; «члена нет», «член есть,
   но другой сигнатуры» и «аргумент назван иначе» — три разных слова.
4. **Плагин вне ядра** — статический разбор источника до исполнения и ранняя охрана импорта:
   модули ядра, сеть, файлы, подпроцессы и обходные встроенные функции отказывают до тела.
5. **Род с ленты** — `strategy_kind` свёртки ленты как единственный источник рода: `ta` —
   встроенный, `grid` — незанятый, `plugin:<id>` требует записи в реестре, а допуск измеряется
   именно при свёртке (в момент `create_new_instance` рода плагина носитель ещё не знает).

Живой половины у этого среза нет: экземпляр с родом плагина ещё не поднят исполняющим слоем
(`ADR-091` п. 13), поэтому проверки только оффлайн и ничего заглушкой не подменяют.
"""

from __future__ import annotations

import ast
import dataclasses
import sys
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import ClassVar, Final, cast

import pytest

from packages.strategy_engine import plugins as P
from packages.strategy_engine.lifecycle import InstanceFacts
from packages.strategy_engine.params import STRATEGY_KINDS

PROTOCOL_MEMBER_NAMES: Final[tuple[str, ...]] = (
    "name",
    "params_schema",
    "validate",
    "on_candles",
    "on_order_event",
    "on_position",
    "decide",
)
"""Порядок членов эталонной сигнатуры `StrategyV1(...)` — сверяется с носителем, не дублируется."""

SOURCE_ROOTS: Final[tuple[str, ...]] = (
    "__future__",
    "ast",
    "collections",
    "contextlib",
    "dataclasses",
    "importlib",
    "inspect",
    "packages",
    "pathlib",
    "re",
    "sys",
    "types",
    "typing",
)
"""Корни импортов самого носителя: закрытый состав, второй список в проверках не заводится."""

MIN_SOURCE_BANNED_CASES: Final = 42
MIN_TZ_ANCHOR_CASES: Final = 10
MIN_ADMISSION_CASES: Final = 9
MIN_PROTOCOL_CUT_CASES: Final = 7
MIN_PROTOCOL_CASES: Final = 12


# ─── вспомогательный слой проверок ───────────────────────────────────────────────────────


class Good:
    """Законный плагин: семья и род членов `§5.4` совпадают с ожиданиями слоя."""

    name = "plugin:good_one"
    params_schema: ClassVar[dict[str, str]] = {}

    def validate(self, params: object) -> None: ...
    def on_candles(self, batch: object) -> None: ...
    def on_order_event(self, ev: object) -> None: ...
    def on_position(self, ev: object) -> None: ...
    def decide(self, ctx: object) -> list[object]:
        return []


def member_cut(cut: str) -> object:
    """Кандидат без одного члена: то же тело, один снятый элемент — проба, а не второй протокол."""
    namespace = {name: getattr(Good, name) for name in PROTOCOL_MEMBER_NAMES if name != cut}
    assert len(namespace) == len(PROTOCOL_MEMBER_NAMES) - 1
    return type("Cut", (), namespace)()


def source_case(module_name: str = "m", body: str = "x = 1\n") -> Path:
    """Каталог кода плагинов **вне** дерева репозитория (временный каталог машины)."""
    directory = Path(tempfile.mkdtemp(prefix="tbot-plugin-src-"))
    (directory / f"{module_name}.py").write_text(body, encoding="utf-8")
    return directory


def drop_modules(*roots: str) -> None:
    """Снять загруженные модули проверки: повторный импорт обязан разбираться заново."""
    for name in list(sys.modules):
        if name.split(".")[0] in roots:
            del sys.modules[name]


@contextmanager
def refusal_log() -> Iterator[None]:
    """Чистый журнал отказов на время пробы и снятый после неё."""
    P.clear_plugin_refusal_log()
    try:
        yield
    finally:
        P.clear_plugin_refusal_log()


def entry(plugin_id: str, module_name: str) -> P.PluginEntry:
    return P.PluginEntry(plugin_id=plugin_id, module_name=module_name)


def words_of(exc: BaseException) -> tuple[str, ...]:
    return tuple(word for word in P.PLUGIN_ALL_WORDS if word in str(exc))


def has_word(words: Sequence[str], word: str, *, where: str = "") -> None:
    assert word in words, f"{where}: слова {word} нет среди {tuple(words)}"


# ─── 1. закрытые перечни ─────────────────────────────────────────────────────────────────


def test_слова_отказа_разделены_на_два_рода_и_не_пересекаются() -> None:
    assert P.PLUGIN_ALL_WORDS == P.PLUGIN_SETUP_WORDS + P.PLUGIN_DATA_WORDS
    assert len(set(P.PLUGIN_ALL_WORDS)) == len(P.PLUGIN_ALL_WORDS)
    assert not set(P.PLUGIN_SETUP_WORDS) & set(P.PLUGIN_DATA_WORDS)
    assert len(P.PLUGIN_SETUP_WORDS) == P.MIN_PLUGIN_SETUP_WORDS
    assert len(P.PLUGIN_DATA_WORDS) == P.MIN_PLUGIN_DATA_WORDS
    assert len(P.PLUGIN_ALL_WORDS) == P.MIN_PLUGIN_REFUSAL_WORDS
    for word in P.PLUGIN_ALL_WORDS:
        assert word.startswith("PLUGIN_")
        assert word == word.upper()
    for word in P.PLUGIN_SETUP_WORDS:
        assert word not in P.PLUGIN_FAULT_STATE_BY_WORD, word


def test_состояние_находки_выводится_из_слова_и_упорядочено() -> None:
    assert set(P.PLUGIN_FAULT_STATE_BY_WORD) == set(P.PLUGIN_DATA_WORDS)
    assert set(P.PLUGIN_FAULT_STATE_BY_WORD.values()) == set(P.PLUGIN_FAULT_STATES)
    assert len(P.PLUGIN_STATES) == P.MIN_PLUGIN_STATES
    assert len(P.PLUGIN_FAULT_STATES) == P.MIN_PLUGIN_FAULT_STATES
    assert P.PLUGIN_STATE_ADMITTED not in P.PLUGIN_FAULT_STATES
    строгость = P.PLUGIN_FAULT_STATE_STRICTNESS
    assert set(строгость) == set(P.PLUGIN_STATES)
    assert строгость[P.PLUGIN_STATE_ADMITTED] < min(строгость[s] for s in P.PLUGIN_FAULT_STATES)
    assert len(set(строгость.values())) == len(строгость)
    assert P.worst_state([P.PLUGIN_ID_UNREGISTERED]) == P.PLUGIN_FAULT_STATE_DRAFT
    assert (
        P.worst_state([P.PLUGIN_ID_UNREGISTERED, P.PLUGIN_PROTOCOL_ARITY])
        == P.PLUGIN_FAULT_STATE_ERROR
    )
    assert (
        P.worst_state([P.PLUGIN_PROTOCOL_ARITY, P.PLUGIN_ID_UNREGISTERED])
        == P.PLUGIN_FAULT_STATE_ERROR
    )
    with pytest.raises(P.PluginSetupError, match=P.PLUGIN_KIND_FORM):
        P.worst_state([P.PLUGIN_STATE_ADMITTED])
    with pytest.raises(P.PluginSetupError):
        P.worst_state([])


def test_рода_инструмента_выведены_из_реестра_видов_параметров() -> None:
    # второго перечня встроенных родов нет: слой читает `packages.strategy_engine.params`
    assert frozenset(STRATEGY_KINDS) == P.PLUGIN_BUILT_IN_KINDS
    assert len(P.PLUGIN_BUILT_IN_KINDS) == 1
    assert len({P.PLUGIN_CLASS_BUILT_IN, P.PLUGIN_CLASS_PLUGIN}) == 2
    assert set(P.PLUGIN_CLASSES) == {P.PLUGIN_CLASS_BUILT_IN, P.PLUGIN_CLASS_PLUGIN}
    assert not set(P.PLUGIN_UNCARRIED_KINDS) & set(P.PLUGIN_BUILT_IN_KINDS)
    assert P.plugin_kind_class("ta") == P.PLUGIN_CLASS_BUILT_IN
    assert P.plugin_kind_class("plugin:grid_stop") == P.PLUGIN_CLASS_PLUGIN
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_ID_UNREGISTERED):
        P.plugin_kind_class("grid")
    for kind, reason in P.PLUGIN_UNCARRIED_KINDS.items():
        assert reason
        assert kind not in P.PLUGIN_BUILT_IN_KINDS
        assert P.plugin_id_matches_grammar(kind) is False


def test_грамматика_рода_плагина_и_имени_модуля() -> None:
    assert P.PLUGIN_ID_TAIL_RE.pattern == "^[a-z0-9][a-z0-9_-]{2,62}$"
    assert P.PLUGIN_MODULE_RE.pattern == "^[a-z_][a-z0-9_]*(?:\\.[a-z_][a-z0-9_]*){0,3}$"
    assert P.PLUGIN_ID_TAIL_MIN_CHARS == 3
    assert P.PLUGIN_ID_TAIL_MAX_CHARS == 63
    ok_cases = ("plugin:abc", "plugin:a_b-c", "plugin:" + "z" * P.PLUGIN_ID_TAIL_MAX_CHARS)
    bad_cases = (
        "grid",
        "ta",
        "plugin:",
        "plugin:ab",
        "plugin:" + "z" * (P.PLUGIN_ID_TAIL_MAX_CHARS + 1),
        "plugin:Abc",
        "plugin:_abc",
        "pluginx:abc",
        "PLUGIN:abc",
    )
    for value in ok_cases:
        assert P.plugin_id_matches_grammar(value), value
    for value in bad_cases:
        assert not P.plugin_id_matches_grammar(value), value
    assert len(ok_cases) + len(bad_cases) == MIN_PROTOCOL_CASES


def test_корни_запретов_заперты_числами_и_причинами() -> None:
    tables = (
        P.PLUGIN_SOURCE_FORBIDDEN_ROOTS,
        P.PLUGIN_SOURCE_FORBIDDEN_BUILTINS,
        P.PLUGIN_SOURCE_FORBIDDEN_MEMBERS,
        P.PLUGIN_CODE_TREE_ROOTS,
    )
    assert len(P.PLUGIN_SOURCE_FORBIDDEN_ROOTS) == P.MIN_PLUGIN_SOURCE_FORBIDDEN_ROOTS
    assert len(P.PLUGIN_SOURCE_FORBIDDEN_BUILTINS) == P.MIN_PLUGIN_SOURCE_FORBIDDEN_BUILTINS
    assert len(P.PLUGIN_SOURCE_FORBIDDEN_MEMBERS) == P.MIN_PLUGIN_SOURCE_FORBIDDEN_MEMBERS
    assert len(P.PLUGIN_CODE_TREE_ROOTS) == P.MIN_PLUGIN_CODE_TREE_ROOTS
    for table in tables:
        for name, reason in table.items():
            assert isinstance(name, str)
            assert name
            assert isinstance(reason, str)
            assert reason, name
    assert set(P.PLUGIN_TZ_NAMED_ROOTS) <= set(P.PLUGIN_SOURCE_FORBIDDEN_ROOTS)
    assert not set(P.PLUGIN_CODE_TREE_ROOTS) & set(P.PLUGIN_TZ_NAMED_ROOTS)
    assert any(
        reason.startswith(P.PLUGIN_TZ_NAMED_REASON)
        for reason in P.PLUGIN_SOURCE_FORBIDDEN_ROOTS.values()
    )


def test_закрытый_состав_импортов_носителя() -> None:
    """Носитель не тянет сеть, базу, время, брокера и случайность — корень виден из дерева."""
    tree = ast.parse(Path(P.__file__).read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    assert tuple(sorted(roots)) == SOURCE_ROOTS
    for banned in (
        "socket",
        "http",
        "urllib",
        "requests",
        "grpc",
        "subprocess",
        "sqlite3",
        "psycopg",
        "sqlalchemy",
        "datetime",
        "random",
        "time",
        "asyncio",
        "os",
        "pickle",
        "ctypes",
        "threading",
    ):
        assert banned not in roots, banned
    # Названная граница среза: переносчик поднимает исходник плагина machinery'ем
    # (`spec_from_file_location`) и читает сигнатуры членов (`inspect.signature`), поэтому
    # `importlib` и `inspect` стоят в закрытом составе его импортов. Динамический обход
    # запрещён **исходнику плагина** (`PLUGIN_SOURCE_FORBIDDEN_BUILTINS`, `PLUGIN_SOURCE_*`),
    # а не переносчику: иначе окно охраны пришлось бы выключать ради самого окна.
    for neighbor in (
        "broker_gateway",
        "order_executor",
        "storage",
        "identity",
        "backtest",
        "indicators",
        "market_data",
        "risk_gate",
        "instrument_catalog",
        "credentials",
    ):
        assert f"packages.{neighbor}" not in {
            n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module
        }, neighbor


# ─── 2. явный список администратора ──────────────────────────────────────────────────────


def test_окно_охраны_импорта_отсекает_модули_вне_явного_списка() -> None:
    directory = source_case(body="import wave\n")
    with refusal_log():
        with pytest.raises(P.PluginDataError, match=P.PLUGIN_MODULE_UNLISTED):
            P.load_plugin_module(entry("plugin:guard_one", "m"), source_dir=directory)
        has_word(P.plugin_refusal_words(), P.PLUGIN_MODULE_UNLISTED, where="stdlib")
    drop_modules("m", "wave")

    directory = source_case(body="import sibmod\n")
    (directory / "sibmod.py").write_text("VALUE = 1\n", encoding="utf-8")
    with refusal_log(), pytest.raises(P.PluginDataError, match=P.PLUGIN_MODULE_UNLISTED):
        P.load_plugin_module(entry("plugin:guard_two", "m"), source_dir=directory)
    drop_modules("m", "sibmod")

    directory = source_case(body="import helper\nVALUE = helper.VALUE\n")
    (directory / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
    module = P.load_plugin_module(
        entry("plugin:guard_three", "m"),
        source_dir=directory,
        allowed_module_names=("m", "helper"),
    )
    assert module.VALUE == 1
    assert not P.plugin_guard_is_active()
    drop_modules("m", "helper")

    with (
        pytest.raises(P.PluginDataError, match=P.PLUGIN_CODE_TREE_MODULE),
        P.plugin_import_guard(directory, ["packages.storage"]),
    ):
        pass
    with (
        pytest.raises(P.PluginDataError, match=P.PLUGIN_MODULE_FORM),
        P.plugin_import_guard(directory, ["Bad Name"]),
    ):
        pass
    assert not P.plugin_guard_is_active()
    assert not [f for f in sys.meta_path if getattr(f, "name", "") == P.PLUGIN_FINDER_MARK]


def test_реестр_не_пуст_не_дублируется_и_умещается_в_потолок() -> None:
    with pytest.raises(P.PluginSetupError, match=P.PLUGIN_REGISTRY_EMPTY):
        P.normalize_plugin_registry([])
    with pytest.raises(P.PluginSetupError, match=P.PLUGIN_REGISTRY_DUPLICATE_ID):
        P.normalize_plugin_registry(
            [entry("plugin:dup_one", "m"), entry("plugin:dup_one", "other")]
        )
    with pytest.raises(P.PluginSetupError, match=P.PLUGIN_REGISTRY_DUPLICATE_ID):
        P.normalize_plugin_registry([entry("plugin:dup_a", "same"), entry("plugin:dup_b", "same")])
    many = [
        entry(f"plugin:ident_{index:03d}", f"mod_{index:03d}")
        for index in range(P.PLUGIN_REGISTRY_MAX_ENTRIES + 1)
    ]
    assert len(many) == P.PLUGIN_REGISTRY_MAX_ENTRIES + 1
    with pytest.raises(P.PluginSetupError, match=P.PLUGIN_REGISTRY_TOO_MANY):
        P.normalize_plugin_registry(many)
    exactly = many[: P.PLUGIN_REGISTRY_MAX_ENTRIES]
    assert len(P.normalize_plugin_registry(exactly)) == P.PLUGIN_REGISTRY_MAX_ENTRIES
    assert len(tuple(P.plugin_registry_ids(P.normalize_plugin_registry(exactly)))) == (
        P.PLUGIN_REGISTRY_MAX_ENTRIES
    )


def test_каталог_кода_плагинов_обязан_быть_вне_ядра() -> None:
    inside_repo = Path(P.__file__).resolve().parents[2]
    for candidate in (inside_repo, inside_repo / "packages", inside_repo / "packages/storage"):
        with pytest.raises(P.PluginDataError, match=P.PLUGIN_PATH_REFUSED):
            P.require_plugin_source_dir(candidate)
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_PATH_REFUSED):
        P.require_plugin_source_dir(Path("каталог-относительный"))
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_PATH_REFUSED):
        P.require_plugin_source_dir(source_case() / "нет-такого")
    with pytest.raises(P.PluginSetupError, match=P.PLUGIN_ARG_SOURCE_DIR_FORM):
        P.require_plugin_source_dir(None)
    outside = source_case()
    assert P.require_plugin_source_dir(str(outside)) == outside


# ─── 3. протокол `§5.4`: семья, род, арность, имя аргумента ─────────────────────────────


def test_протокол_держит_семь_членов_из_текста_пять_четыре() -> None:
    members = P.PLUGIN_PROTOCOL_MEMBERS
    assert len(members) == P.MIN_PLUGIN_PROTOCOL_MEMBERS == len(PROTOCOL_MEMBER_NAMES)
    assert tuple(members) == PROTOCOL_MEMBER_NAMES
    expected_specs = P.plugin_protocol_expected()
    assert len(expected_specs) == len(PROTOCOL_MEMBER_NAMES)
    for member in PROTOCOL_MEMBER_NAMES:
        hits = [spec for spec in expected_specs if f":{member}/" in spec]
        assert len(hits) == 1, (member, tuple(expected_specs))
    assert {name: member.arg for name, member in members.items()} == {
        "name": None,
        "params_schema": None,
        "validate": "params",
        "on_candles": "batch",
        "on_order_event": "ev",
        "on_position": "ev",
        "decide": "ctx",
    }
    assert P.PLUGIN_MEMBER_KINDS == (P.PLUGIN_MEMBER_ATTRIBUTE, P.PLUGIN_MEMBER_METHOD)
    assert members["decide"].kind == P.PLUGIN_MEMBER_METHOD
    assert members["decide"].returns == "list[Action]"
    assert members["decide"].arity == 1
    assert members["name"].kind == P.PLUGIN_MEMBER_ATTRIBUTE
    assert members["name"].returns is None
    signature = P.plugin_protocol_signature(Good())
    assert tuple(signature) == PROTOCOL_MEMBER_NAMES
    assert all(value.startswith("(") and value.endswith(")") for value in signature.values())
    assert P.PLUGIN_PROTOCOL_RETURN_MEMBER == "decide"
    assert P.PLUGIN_PROTOCOL_RETURN_TZ_MARK == "list[Action]"


def test_протокол_принимает_законного_кандидата() -> None:
    candidate = Good()
    assert P.require_plugin_protocol(candidate) is candidate
    assert P.plugin_protocol_problems(candidate) == ()
    assert P.plugin_protocol_words(candidate) == ()
    assert P.plugin_protocol_problems(type("Other", (Good,), {})()) == ()


def test_снятый_член_называется_отсутствующим_а_не_расхождением() -> None:
    cuts = PROTOCOL_MEMBER_NAMES
    assert len(cuts) == MIN_PROTOCOL_CUT_CASES
    for cut in cuts:
        candidate = member_cut(cut)
        problems = P.plugin_protocol_problems(candidate)
        words = tuple(problem.word for problem in problems)
        assert words == (P.PLUGIN_PROTOCOL_MEMBER_MISSING,), cut
        assert cut in " ".join(problem.detail for problem in problems), cut
        assert P.PLUGIN_PROTOCOL_MEMBER_DIVERGED not in words, cut
        assert P.plugin_protocol_words(candidate) == words
        with pytest.raises(P.PluginDataError, match=P.PLUGIN_PROTOCOL_MEMBER_MISSING):
            P.require_plugin_protocol(candidate)


def test_кривая_сигнатура_называется_арностью_или_именем_аргумента() -> None:
    class Arity:
        name = "plugin:arity_one"
        params_schema: ClassVar[dict[str, str]] = {}

        def validate(self, params: object, extra: object) -> None: ...
        def on_candles(self, batch: object) -> None: ...
        def on_order_event(self, ev: object) -> None: ...
        def on_position(self, ev: object) -> None: ...
        def decide(self) -> list[object]:
            return []

    words = P.plugin_protocol_words(Arity())
    assert words.count(P.PLUGIN_PROTOCOL_ARITY) == 2
    assert P.PLUGIN_PROTOCOL_MEMBER_MISSING not in words

    class ArgName:
        name = "plugin:argname1"
        params_schema: ClassVar[dict[str, str]] = {}

        def validate(self, cfg: object) -> None: ...
        def on_candles(self, batch: object) -> None: ...
        def on_order_event(self, ev: object) -> None: ...
        def on_position(self, ev: object) -> None: ...
        def decide(self, ctx: object) -> list[object]:
            return []

    words = P.plugin_protocol_words(ArgName())
    assert words == (P.PLUGIN_PROTOCOL_ARG_NAME,)
    detail = " ".join(problem.detail for problem in P.plugin_protocol_problems(ArgName()))
    assert "cfg" in detail
    assert "params" in detail
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_PROTOCOL_ARG_NAME):
        P.require_plugin_protocol(ArgName())


def test_член_есть_но_не_вызываемый() -> None:
    class NotCallable:
        name = "plugin:notcall"
        params_schema: ClassVar[dict[str, str]] = {}
        validate = None
        on_candles = 1
        on_order_event = "текст"
        on_position = object()

        def decide(self, ctx: object) -> list[object]:
            return []

    words = P.plugin_protocol_words(NotCallable())
    assert words.count(P.PLUGIN_PROTOCOL_MEMBER_NOT_CALLABLE) == 4
    assert P.PLUGIN_PROTOCOL_MEMBER_MISSING not in words
    assert P.PLUGIN_PROTOCOL_ARITY not in words


def test_несколько_членов_теряются_без_потерь_и_каждый_назван() -> None:
    class Three:
        name = "plugin:three_ls"
        params_schema: ClassVar[dict[str, str]] = {}

        def on_candles(self, batch: object) -> None: ...
        def decide(self, ctx: object) -> list[object]:
            return []

    problems = P.plugin_protocol_problems(Three())
    words = tuple(problem.word for problem in problems)
    assert words.count(P.PLUGIN_PROTOCOL_MEMBER_MISSING) == 3
    named = " ".join(problem.detail for problem in problems)
    for member in ("validate", "on_position"):
        assert member in named, member
    assert len(problems) == len(words) == 3


def test_кандидат_не_той_формы_отказывается_до_разбора() -> None:
    for value in (None, "текст", 7):
        with pytest.raises(P.PluginSetupError, match=P.PLUGIN_ARG_CANDIDATE_FORM):
            P.require_plugin_protocol(value)


# ─── 4. плагин вне ядра: источник разбирается до исполнения ─────────────────────────────


SOURCE_BANNED: Final[tuple[tuple[str, str], ...]] = (
    ("socket", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("from http import client", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("from storage import candles", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import identity.passwords", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("from broker_gateway import errors", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import order_executor as ex", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import packages.storage.candles", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("from strategy_engine import lifecycle", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("from pathlib import Path", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import subprocess", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import os", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import shutil", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import tempfile", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import importlib", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import ctypes", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import signal", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import threading", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import multiprocessing", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import pickle", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import sqlite3", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import urllib.request", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import grpc", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import requests", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import migrations", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import apps.web.routes", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import scripts.dev", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("import deploy.backup", P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
    ("__import__('os')", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("eval('1 + 1')", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("exec('x = 1')", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("compile('x=1', '<s>', 'exec')", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("open('x.txt', 'w')", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("globals()['x'] = 1", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("getattr(int, '__mro__')", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("setattr(int, 'x', 1)", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("input('код: ')", P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN),
    ("x = int.__subclasses__()", P.PLUGIN_SOURCE_FORBIDDEN_MEMBER),
    ("x = (lambda: 0).__globals__", P.PLUGIN_SOURCE_FORBIDDEN_MEMBER),
    ("x = int.__mro__", P.PLUGIN_SOURCE_FORBIDDEN_MEMBER),
    ("x = int.__dict__", P.PLUGIN_SOURCE_FORBIDDEN_MEMBER),
    ("x = Good().__class__", P.PLUGIN_SOURCE_FORBIDDEN_MEMBER),
    ("def broken(:", P.PLUGIN_SOURCE_SYNTAX),
)
"""Каждое запрещённое написание с ожиданием слова: один перечень, второй копии нет."""


def test_источник_разбирается_статически_до_исполнения() -> None:
    assert len(SOURCE_BANNED) == MIN_SOURCE_BANNED_CASES
    assert len({statement for statement, _ in SOURCE_BANNED}) == len(SOURCE_BANNED)
    words = {
        P.PLUGIN_SOURCE_FORBIDDEN_IMPORT,
        P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN,
        P.PLUGIN_SOURCE_FORBIDDEN_MEMBER,
        P.PLUGIN_SOURCE_SYNTAX,
    }
    for statement, word in SOURCE_BANNED:
        source = f"{statement}\n"
        problems = P.plugin_source_problems(source)
        got = tuple(problem.word for problem in problems)
        assert got, f"{statement}: отказ не назван ни одним словом"
        assert got[0] == word, f"{statement}: ожидалось {word}, получено {got}"
        assert set(got) <= words, statement
        assert P.plugin_source_words(source) == got, statement
    legal = (
        "import json\nfrom decimal import Decimal\n\n\nclass Plugin:\n"
        "    name = 'plugin:legal_ok'\n    params_schema = {}\n\n"
        "    def decide(self, ctx):\n        return []\n"
    )
    assert P.plugin_source_problems(legal) == ()
    assert P.plugin_source_words(legal) == ()
    assert P.plugin_source_problems("") == ()


def test_запрет_называет_само_написание_и_его_причину() -> None:
    for statement, word in SOURCE_BANNED:
        if word is P.PLUGIN_SOURCE_SYNTAX:
            continue
        detail = " ".join(problem.detail for problem in P.plugin_source_problems(f"{statement}\n"))
        token = statement.split()[0]
        assert token.split(".")[0] in detail or token in detail, statement
    for root in sorted(P.PLUGIN_SOURCE_FORBIDDEN_ROOTS):
        has_word(
            P.plugin_source_words(f"import {root}\n"),
            P.PLUGIN_SOURCE_FORBIDDEN_IMPORT,
            where=root,
        )
    for name in P.PLUGIN_SOURCE_FORBIDDEN_BUILTINS:
        has_word(
            P.plugin_source_words(f"{name}('x')\n"), P.PLUGIN_SOURCE_FORBIDDEN_BUILTIN, where=name
        )
    for member in P.PLUGIN_SOURCE_FORBIDDEN_MEMBERS:
        has_word(
            P.plugin_source_words(f"x = int.{member}\n"),
            P.PLUGIN_SOURCE_FORBIDDEN_MEMBER,
            where=member,
        )


def test_охрана_не_вкладывается_и_возвращает_окно_после_отказа() -> None:
    directory = source_case()
    assert not P.plugin_guard_is_active()

    def second_guard() -> None:
        with P.plugin_import_guard(directory, ["m"]):
            pass

    with P.plugin_import_guard(directory, ["m"]):
        assert P.plugin_guard_is_active()
        with pytest.raises(P.PluginSetupError, match=P.PLUGIN_GUARD_REENTRANT):
            second_guard()
    assert not P.plugin_guard_is_active()
    assert not [f for f in sys.meta_path if getattr(f, "name", "") == P.PLUGIN_FINDER_MARK]


def test_загрузка_снимает_поднятый_модуль_а_допуск_отказывает_отдельно() -> None:
    """Поднятый модуль не остаётся в `sys.modules`, а «поднят» неотлично от «допущен»."""
    directory = source_case(
        body=(
            "class P:\n"
            "    name = 'plugin:preloan1'\n"
            "    params_schema = {}\n"
            "    def decide(self, ctx):\n        return []\n"
        )
    )
    plugin_entry = entry("plugin:preloan1", "m")
    P.clear_plugin_refusal_log()
    try:
        module = P.load_plugin_module(plugin_entry, source_dir=directory)
        # окно охраны снимает поднятый код: обычный `import m` вне окна обязан его не найти
        assert "m" not in sys.modules, "поднятый модуль обязан сниматься охранной сеткой"
        assert not P.plugin_guard_is_active()
        assert P.plugin_refusal_words() == (), "успех загрузки не имеет права писать в журнал"
        # названная граница: протокол решает **путь допуска**, а не загрузка; поднятый модуль с
        # неполным протоколом обязан отказывать именно там, всеми семью членами сразу
        words = P.plugin_protocol_words(module)
        has_word(words, P.PLUGIN_PROTOCOL_MEMBER_MISSING, where="кандидат из поднятого модуля")
        assert words.count(P.PLUGIN_PROTOCOL_MEMBER_MISSING) == 7, words
        with pytest.raises(P.PluginDataError, match=P.PLUGIN_PROTOCOL_MEMBER_MISSING):
            P.require_plugin_protocol(module)
        second = P.load_plugin_module(plugin_entry, source_dir=directory)
        assert "m" not in sys.modules
        assert not P.plugin_guard_is_active()
        assert P.PLUGIN_MODULE_PRELOADED not in P.plugin_refusal_words()
        assert P.plugin_protocol_words(second) == words
    finally:
        P.clear_plugin_refusal_log()
    assert P.plugin_refusal_words() == ()
    drop_modules("m")


class Foreign(ModuleType):
    """Чужой объект под именем модуля плагина: значение есть, кода плагина нет."""

    x: str = "чужое значение"


def test_чужое_имя_в_sys_modules_не_подменяется_молча() -> None:
    directory = source_case()
    sys.modules["m"] = Foreign("m")
    try:
        with pytest.raises(P.PluginDataError, match=P.PLUGIN_MODULE_PRELOADED):
            P.load_plugin_module(entry("plugin:preloan2", "m"), source_dir=directory)
    finally:
        drop_modules("m")
    module = P.load_plugin_module(entry("plugin:preloan2", "m"), source_dir=directory)
    assert module.x == 1
    assert "m" not in sys.modules
    drop_modules("m")


def test_источник_снаружи_каталога_и_отсутствующий_источник() -> None:
    directory = source_case()
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_PATH_REFUSED):
        P.plugin_source_file("absent_module", directory)
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_MODULE_FORM):
        P.plugin_source_file("../outside", directory)
    with pytest.raises(P.PluginSetupError, match=P.PLUGIN_ARG_MODULE_FORM):
        P.plugin_source_file(None, directory)
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_MODULE_FORM):
        P.require_plugin_module_name(7)
    with pytest.raises(P.PluginDataError, match=P.PLUGIN_MODULE_FORM):
        P.require_plugin_module_name("a.b.c.d.e")
    assert P.require_plugin_module_name("pkg.sub.mod") == "pkg.sub.mod"


def test_окно_охраны_не_остаётся_в_пути_поиска_после_отказа_загрузки() -> None:
    directory = source_case(body="import os\n")
    P.clear_plugin_refusal_log()
    try:
        with pytest.raises(P.PluginDataError) as first:
            P.load_plugin_module(entry("plugin:guard_four", "m"), source_dir=directory)
        assert P.PLUGIN_SOURCE_FORBIDDEN_IMPORT in words_of(first.value)
        assert not P.plugin_guard_is_active()
        assert not [f for f in sys.meta_path if getattr(f, "name", "") == P.PLUGIN_FINDER_MARK]
        with pytest.raises(P.PluginDataError, match=P.PLUGIN_SOURCE_FORBIDDEN_IMPORT) as second:
            P.load_plugin_module(entry("plugin:guard_five", "m"), source_dir=directory)
        assert words_of(second.value) == (P.PLUGIN_SOURCE_FORBIDDEN_IMPORT,)
        assert not P.plugin_guard_is_active()
    finally:
        P.clear_plugin_refusal_log()
    assert P.plugin_refusal_words() == ()
    assert not [f for f in sys.meta_path if getattr(f, "name", "") == P.PLUGIN_FINDER_MARK]
    drop_modules("m")


def _real_tz_text() -> str:
    return (
        Path("docs/tz/05-strategies.md").read_text(encoding="utf-8")
        + "\n"
        + Path("docs/tz/04-data-model.md").read_text(encoding="utf-8")
    )


def _fixture_tz(**changes: str) -> str:
    """Синтетический текст `§5.4` с теми же токенами: правки точны, а не «первое вхождение»."""
    text = (
        "Род: `grid`, `ta`, `plugin:<id>`, запрещённые модули "
        + " ".join(f"`{root}`" for root in sorted(P.PLUGIN_TZ_NAMED_ROOTS))
        + f". {P.PLUGIN_PROTOCOL_VERSION}(name, params_schema, validate(params), "
        "on_candles(batch), on_order_event(ev), on_position(ev), decide(ctx)) "
        f"-> {P.PLUGIN_PROTOCOL_RETURN_TZ_MARK}."
    )
    for old, new in changes.items():
        assert old in text, old
        text = text.replace(old, new)
    return text


def test_текст_пять_четыре_читается_в_обе_стороны_и_якоря_живы() -> None:
    text = _real_tz_text()
    assert P.plugin_tz_anchor_words(text) == ()
    P.require_tz_anchors(text)
    for anchor in P.PLUGIN_TZ_KIND_ANCHORS:
        assert anchor in text
    for root in P.PLUGIN_TZ_NAMED_ROOTS:
        assert f"`{root}" in text
    assert P.PLUGIN_PROTOCOL_VERSION in text
    assert P.PLUGIN_PROTOCOL_RETURN_TZ_MARK in text
    # второй счёт: тот же разбор на синтетическом тексте даёт тот же состав членов
    assert P.plugin_tz_anchor_problems(_fixture_tz()) == ()
    named_root = sorted(P.PLUGIN_TZ_NAMED_ROOTS)[0]
    assert P.PLUGIN_SOURCE_FORBIDDEN_ROOTS[named_root].startswith(P.PLUGIN_TZ_NAMED_REASON)


TZ_ANCHOR_CASES: Final[tuple[tuple[str, str, str, tuple[str, ...]], ...]] = (
    # контрольный ряд: правка ничего не меняет — эталонный текст разбора здоров, и слов у
    # здорового текста быть не может (иначе дефект самого текста проходил бы молча)
    ("род ta без правки", "Род:", "Род:", ()),
    ("снять ta", "`ta`", "", (P.PLUGIN_TZ_53_ANCHOR_MISSING,)),
    ("снять plugin:<id>", "`plugin:<id>`", "", (P.PLUGIN_TZ_53_ANCHOR_MISSING,)),
    (
        "снять возврат",
        f"-> {P.PLUGIN_PROTOCOL_RETURN_TZ_MARK}",
        "-> список",
        (P.PLUGIN_TZ_53_ANCHOR_MISSING,),
    ),
    (
        "снять названный модуль",
        f"`{sorted(P.PLUGIN_TZ_NAMED_ROOTS)[0]}`",
        "",
        (P.PLUGIN_TZ_54_MODULE_DIVERGED,),
    ),
    (
        "дополнить названный модуль",
        "запрещённые модули",
        "запрещённые модули `psycopg`",
        (P.PLUGIN_TZ_54_MODULE_DIVERGED,),
    ),
    ("снять член сигнатуры", "on_position(ev), ", "", (P.PLUGIN_PROTOCOL_MEMBER_DIVERGED,)),
    (
        "добавить член",
        "decide(ctx)",
        "decide(ctx), on_extra(x)",
        (P.PLUGIN_PROTOCOL_MEMBER_DIVERGED,),
    ),
    (
        "переименовать аргумент",
        "on_candles(batch)",
        "on_candles(rows)",
        (P.PLUGIN_PROTOCOL_ARG_NAME,),
    ),
    (
        "снять сигнатуру целиком",
        P.PLUGIN_PROTOCOL_VERSION,
        f"{P.PLUGIN_PROTOCOL_VERSION}()",
        (P.PLUGIN_PROTOCOL_MEMBER_DIVERGED,),
    ),
)
"""Правки текста `§5.4` и ожидаемые слова: разбор читает текст, а не хранит копию."""


def test_правка_текста_красит_сверку_в_обе_стороны() -> None:
    assert len(TZ_ANCHOR_CASES) == MIN_TZ_ANCHOR_CASES
    seen_words: set[str] = set()
    for label, old, new, expected in TZ_ANCHOR_CASES:
        assert old in _fixture_tz(), f"{label}: якорь правки пропал из эталонного текста"
        text = _fixture_tz(**{old: new})
        words = P.plugin_tz_anchor_words(text)
        assert set(words) <= set(P.PLUGIN_ALL_WORDS), label
        if new == old:
            assert words == (), label
            P.require_tz_anchors(text)
        else:
            assert words, label
            for word in expected:
                has_word(words, word, where=label)
            with pytest.raises(P.PluginSetupError):
                P.require_tz_anchors(text)
        seen_words.update(words)
    assert {
        P.PLUGIN_TZ_53_ANCHOR_MISSING,
        P.PLUGIN_TZ_54_MODULE_DIVERGED,
        P.PLUGIN_PROTOCOL_MEMBER_DIVERGED,
        P.PLUGIN_PROTOCOL_ARG_NAME,
    } <= seen_words


def test_чужой_текст_и_пустая_сигнатура_отказывают_словом() -> None:
    # значения задоменны намеренно: читатель обязан отсечь их словом, а не молчать
    for value in (None, 7, 7.5):
        wrong: str = cast("str", value)
        with pytest.raises(P.PluginSetupError, match=P.PLUGIN_SOURCE_FORM):
            P.plugin_tz_anchor_problems(wrong)
    words = P.plugin_tz_anchor_words("текст без протокола")
    assert P.PLUGIN_TZ_53_ANCHOR_MISSING in words
    assert P.PLUGIN_PROTOCOL_MEMBER_DIVERGED in words
    for changes, expected_words in (
        (
            {P.PLUGIN_PROTOCOL_VERSION: f"{P.PLUGIN_PROTOCOL_VERSION}()"},
            (P.PLUGIN_PROTOCOL_MEMBER_DIVERGED,),
        ),
        # `validate` без аргумента: член назван, а его аргумент пропал — называется
        # отдельным словом об аргументе, а не общим расхождением состава
        ({"validate(params)": "validate"}, (P.PLUGIN_PROTOCOL_ARG_NAME,)),
        ({"on_position(ev), ": ""}, (P.PLUGIN_PROTOCOL_MEMBER_DIVERGED,)),
    ):
        text = _fixture_tz(**changes)
        words = P.plugin_tz_anchor_words(text)
        for expected in expected_words:
            has_word(words, expected, where=str(changes))
        with pytest.raises(P.PluginSetupError):
            P.require_tz_anchors(text)


def test_род_экземпляра_читается_свёрткой_ленты() -> None:
    # второго перечня рода нет: род читается клеткой `strategy_kind` свёртки ленты
    assert "strategy_kind" in {field.name for field in dataclasses.fields(InstanceFacts)}
    admission = P.admit_plugin_from_tape(SimpleNamespace(strategy_kind="ta"))
    assert admission.kind_class == P.PLUGIN_CLASS_BUILT_IN
    assert admission.verdict == P.PLUGIN_ADMISSION_ADMITTED
    assert admission.state == P.PLUGIN_STATE_ADMITTED
    assert admission.refusals == ()
    # `grid` назван ТЗ (§4.7), но не покрыт ни носителем параметров (`ADR-087`), ни
    # записью реестра: это отказ допуска со словом и состоянием домена, а не вердикт плагина
    grid = P.admit_plugin_from_tape(SimpleNamespace(strategy_kind="grid"))
    assert grid.kind_class == P.PLUGIN_CLASS_BUILT_IN
    assert grid.verdict == P.PLUGIN_ADMISSION_NOT_ADMISSION
    assert grid.refusals == (P.PLUGIN_ID_UNREGISTERED,)
    assert grid.state == P.PLUGIN_FAULT_STATE_DRAFT
    for value, word in (
        (SimpleNamespace(strategy_kind="GRID"), P.PLUGIN_KIND_FORM),
        (SimpleNamespace(strategy_kind=""), P.PLUGIN_KIND_FORM),
        (SimpleNamespace(strategy_kind="plugin:"), P.PLUGIN_KIND_FORM),
        (SimpleNamespace(strategy_kind="plugin"), P.PLUGIN_KIND_FORM),
        (SimpleNamespace(strategy_kind="plugin:ab"), P.PLUGIN_KIND_FORM),
        (SimpleNamespace(strategy_kind=7), P.PLUGIN_FACTS_FORM),
        (SimpleNamespace(), P.PLUGIN_FACTS_FORM),
    ):
        with pytest.raises(P.PluginDataError) as raised:
            P.admit_plugin_from_tape(value)
        has_word(words_of(raised.value), word, where=str(value))


def admit_case(kind: str, kwargs: dict[str, object]) -> P.PluginAdmission:
    """Вызов допуска строкой прогона: аргументы названы по имени.

    Россыпь `**` из `dict[str, object]` типизатору не видна, а `registry` сужается `cast`: в
    строках прогона там правда записи `PluginEntry`, а фактическую форму проверяет сам носитель
    (`normalize_plugin_registry`), а не аннотация прогона.
    """
    extra = set(kwargs) - {"candidate", "registry", "source"}
    assert not extra, f"неизвестный аргумент допуска: {sorted(extra)}"
    return P.admit_plugin(
        kind,
        candidate=kwargs.get("candidate"),
        source=kwargs.get("source"),
        registry=cast("Sequence[P.PluginEntry] | None", kwargs.get("registry")),
    )


def test_допуск_рода_плагина_решают_запись_реестра_и_форма_кандидата() -> None:
    good = Good()
    registry = [entry("plugin:good_one", "m")]
    admitted = P.admit_plugin(
        "plugin:good_one", candidate=good, registry=registry, source="x = 1\n"
    )
    assert admitted.verdict == P.PLUGIN_ADMISSION_ADMITTED
    assert admitted.refusals == ()
    assert admitted.state == P.PLUGIN_STATE_ADMITTED
    assert admitted.plugin_id == "plugin:good_one"
    assert admitted.kind_class == P.PLUGIN_CLASS_PLUGIN

    cases: Final[tuple[tuple[str, str, dict[str, object], tuple[str, ...], str], ...]] = (
        (
            "рода с записью, но реестра нет",
            "plugin:good_one",
            {"candidate": good},
            (P.PLUGIN_ID_UNREGISTERED,),
            P.PLUGIN_FAULT_STATE_DRAFT,
        ),
        (
            "ряда реестра нет",
            "plugin:good_one",
            {"registry": [entry("plugin:other_1", "m")]},
            (P.PLUGIN_ID_UNREGISTERED,),
            P.PLUGIN_FAULT_STATE_DRAFT,
        ),
        (
            "кандидата нет",
            "plugin:good_one",
            {"registry": registry},
            (P.PLUGIN_CANDIDATE_MISSING,),
            P.PLUGIN_FAULT_STATE_DRAFT,
        ),
        (
            "кандидат без членов",
            "plugin:good_one",
            {"candidate": object(), "registry": registry},
            (P.PLUGIN_PROTOCOL_MEMBER_MISSING,),
            P.PLUGIN_FAULT_STATE_ERROR,
        ),
        (
            "член другой арности",
            "plugin:good_one",
            {"candidate": ArityProbe(), "registry": registry},
            (P.PLUGIN_PROTOCOL_ARITY,),
            P.PLUGIN_FAULT_STATE_ERROR,
        ),
        (
            "расхождение имени ряда и кандидата",
            "plugin:good_one",
            {"candidate": SimpleNamespace(name="plugin:other_2"), "registry": registry},
            (P.PLUGIN_KIND_ID_DIVERGED,),
            P.PLUGIN_FAULT_STATE_ERROR,
        ),
        (
            "кривой источник",
            "plugin:good_one",
            {"candidate": good, "registry": registry, "source": "import os\n"},
            (P.PLUGIN_SOURCE_FORBIDDEN_IMPORT,),
            P.PLUGIN_FAULT_STATE_ERROR,
        ),
        (
            "реестра нет вовсе",
            "plugin:absent_one",
            {},
            (P.PLUGIN_ID_UNREGISTERED,),
            P.PLUGIN_FAULT_STATE_DRAFT,
        ),
        (
            "одновременно расхождение и запрет",
            "plugin:good_one",
            {
                "candidate": SimpleNamespace(name="plugin:other_3"),
                "registry": registry,
                "source": "import socket\n",
            },
            (P.PLUGIN_KIND_ID_DIVERGED, P.PLUGIN_SOURCE_FORBIDDEN_IMPORT),
            P.PLUGIN_FAULT_STATE_ERROR,
        ),
    )
    assert len(cases) == MIN_ADMISSION_CASES
    for label, kind, kwargs, expected, state in cases:
        admission = admit_case(kind, kwargs)
        assert admission.verdict == P.PLUGIN_ADMISSION_NOT_ADMISSION, label
        assert admission.state == state, label
        for word in expected:
            has_word(admission.refusals, word, where=label)
        assert len(admission.refusals) == len(set(admission.refusals)), label
        assert admission.plugin_id == kind, label


def test_построенный_род_плагином_не_проверяется_и_не_выдаёт_вердикт() -> None:
    probe_cases: Final[tuple[dict[str, object], ...]] = (
        {"candidate": Good()},
        {"source": "x = 1\n"},
    )
    for kwargs in probe_cases:
        with pytest.raises(P.PluginSetupError, match=P.PLUGIN_KIND_ID_DIVERGED):
            admit_case("ta", kwargs)
    # реестр плагинов построенному роду вердикта плагина тоже не выдаёт:
    # допуск остаётся встроенным и без отказов
    with_registry = P.admit_plugin("ta", registry=[])
    assert with_registry.kind_class == P.PLUGIN_CLASS_BUILT_IN
    assert with_registry.verdict == P.PLUGIN_ADMISSION_ADMITTED
    assert with_registry.refusals == ()
    admitted = P.admit_plugin("ta")
    assert admitted.verdict == P.PLUGIN_ADMISSION_ADMITTED
    assert admitted.kind_class == P.PLUGIN_CLASS_BUILT_IN
    assert admitted.plugin_id is None
    assert admitted.refusals == ()
    assert admitted.state == P.PLUGIN_STATE_ADMITTED


class ArityProbe:
    """Тот же род, что `plugin:good_one`, но один член с лишним параметром."""

    name = "plugin:good_one"
    params_schema: ClassVar[dict[str, str]] = {}

    def validate(self, params: object) -> None: ...
    def on_candles(self, batch: object) -> None: ...
    def on_order_event(self, ev: object, extra: object) -> None: ...
    def on_position(self, ev: object) -> None: ...
    def decide(self, ctx: object) -> list[object]:
        return []


def test_журнал_отказов_снимается_и_не_копит_состояние() -> None:
    assert P.plugin_refusal_words() == ()
    assert P.plugin_refusal_log() == ()
    directory = source_case(body="import os\n")
    P.clear_plugin_refusal_log()
    try:
        with pytest.raises(P.PluginDataError) as refusal:
            P.load_plugin_module(entry("plugin:journal1", "m"), source_dir=directory)
        first = P.plugin_refusal_words()
        assert P.PLUGIN_SOURCE_FORBIDDEN_IMPORT in first
        assert P.PLUGIN_SOURCE_FORBIDDEN_IMPORT in words_of(refusal.value)
        texts = P.plugin_refusal_log()
        assert len(texts) == len(first)
        assert P.plugin_refusal_log() == texts
        P.clear_plugin_refusal_log()
        assert P.plugin_refusal_words() == ()
        assert P.plugin_refusal_log() == ()
    finally:
        P.clear_plugin_refusal_log()
    drop_modules("m")
