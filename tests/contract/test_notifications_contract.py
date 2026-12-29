"""Гейт `ADR-144` (`T-408` `R1`): реестр кодов §10.3 читается таблицей ТЗ вторым
счётом в обе стороны, §12.4 сверяется с реестром (три кода вне таблицы — закрытый
перечень, позиция `ADR-039`), пары «текст требования ↔ константа» запирают числа
окна/фактора/времени дайджеста, право снятия держит только средний приоритет,
отсутствие дайджеста называется словом без торгового календаря.

Единственный носитель разбора markdown-таблиц — прежний (`ADR-109`/`ADR-142`):
гейт не заводит вторую грамматику и не читает память — он читает файлы
`docs/tz/` и дерево пакета; оффлайн-пробы (`tests/unit/test_notifications_*.py`)
текст ТЗ не читают — второй счёт здесь держит именно гейт.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

import packages.notifications as barrel
from packages.notifications import backoff as backoff_mod
from packages.notifications import codes as codes_mod
from packages.notifications import dedup as dedup_mod
from packages.notifications import digest as digest_mod
from packages.notifications import policy as policy_mod

ROOT = Path(__file__).resolve().parents[2]
TZ_TELEGRAM = ROOT / "docs" / "tz" / "10-telegram-bot.md"
TZ_OBSERVABILITY = ROOT / "docs" / "tz" / "12-observability-and-ops.md"
ADR_PATH = (
    ROOT
    / "docs"
    / "adr"
    / "ADR-144-notifications-codes-registry-dedup-window-backoff-trim-and-digest-absence-gate.md"
)

# --- границы таблицы раздела 12 оформления `ADR-144` -------------------------

MIN_GATE_CHECKS_144 = 35
MIN_TZ103_ROWS_144 = 14
MIN_TZ103_CODES_144 = 15
MIN_SLICE_FILES_144 = 6
MIN_IMPORT_ROOTS_ALLOWED_144 = 8
MIN_IMPORT_ROOTS_BANNED_144 = 12
MIN_SOURCE_BANNED_STRINGS_144 = 5
MIN_TZ12_ROWS_144 = 13
MIN_TZ12_DISTINCT_CODES_144 = 7
MIN_TZ12_OUTSIDE_NAMES_144 = 3
MIN_AUDIENCE_TOKENS_144 = 5
MIN_AUDIENCE_CELLS_144 = 7
MIN_PRIORITY_CELLS_144 = 5
MIN_PRIORITY_TOKENS_144 = 3
MIN_MARKER_TEXTS_144 = 2
MIN_TEMPLATE_FIELDS_144 = 5
MIN_CHECKUP_PAIRS_144 = 12
MIN_REFUSAL_WORDS_144 = 16
MIN_REFUSAL_PRODUCERS_144 = 16
MIN_MOMENT_WORDS_144 = 3
MIN_LAYER_RAISES_144 = 32
MIN_MODULE_ALL_NAMES_144 = 64
MIN_BARREL_NAMES_144 = 64
MIN_SLICE_TEST_FILES_144 = 6
MIN_OFFLINE_TEST_DEFS_144 = 92
MIN_OFFLINE_ASSERTS_144 = 113
MIN_FLOOR_TABLE_ROWS_144 = 34
MIN_AUDIT_ACTIONS_TOTAL_144 = 43
MIN_BACKOFF_SHIFT_GUARD_BITS_144 = 62
MIN_TZ103_CODE_CELL_144 = 1

MAX_REFUSAL_UNPRODUCED_144 = 0
MAX_BANNED_IMPORT_HITS_144 = 0
MAX_BANNED_STRING_HITS_144 = 0
MAX_PACKAGE_LITERAL_3500_144 = 0

# --- закрытые реестры гейта --------------------------------------------------

MODULE_FILES_144 = ("codes.py", "dedup.py", "policy.py", "backoff.py", "digest.py")

SLICE_TEST_FILES_144 = (
    "tests/unit/test_notifications_codes.py",
    "tests/unit/test_notifications_dedup.py",
    "tests/unit/test_notifications_policy.py",
    "tests/unit/test_notifications_backoff.py",
    "tests/unit/test_notifications_digest.py",
    "tests/contract/test_notifications_contract.py",
)

TZ103_HEADER_144 = ("Код", "Событие", "Кому", "Приоритет")
TZ12_HEADER_144 = ("Условие", "Длительность", "Код")

AUDIENCE_CELLS_144: dict[str, tuple[str, ...]] = {
    "пользователю + админу": ("пользователь", "администратор"),
    "владельцу счёта": ("владелец",),
    "оператору": ("оператор",),
    "оператору + админу": ("оператор", "администратор"),
    "всем затронутым": ("все затронутые",),
    "владельцу + админу": ("владелец", "администратор"),
    "админу": ("администратор",),
}

PRIORITY_CELLS_144: dict[str, tuple[str, ...]] = {
    "высокий": ("высокий",),
    "средний (агрегировать)": ("средний",),
    "критический (дублируется)": ("критический",),
    "средний": ("средний",),
    "средний/высокий": ("высокий", "средний"),
}

AGGREGATABLE_EXPECTED_144 = frozenset({"ORDER_REJECTED"})
DUPLICATED_EXPECTED_144 = frozenset({"ORDER_UNKNOWN"})
DROPPABLE_CODES_EXPECTED_144 = frozenset({"ORDER_REJECTED", "EXEC_LATENCY", "MARKET_EVENT"})

TZ12_OUTSIDE_REGISTRY_144 = ("API_BUDGET_LOW", "CLOCK_SKEW", "DATA_STALE")
R32_PREFIX_144 = "R32"
DIGEST_RULE_FRAGMENT_144 = "отсутствие суточного дайджеста к 20:45 МСК"

CHECKUP_PAIRS_144: tuple[tuple[str, str, str, str, Any], ...] = (
    ("req01", "окно 10 минут", "dedup", "DEDUP_WINDOW_SECONDS", 600),
    ("req01", "агрегация однотипных", "codes", "AGGREGATABLE_CODES", ("ORDER_REJECTED",)),
    ("req02", "торговля продолжается", "policy", "TRADE_CONTINUES", "trade_continues"),
    ("req02", "старые низкоприоритетные", "codes", "DROPPABLE_PRIORITIES", frozenset({"средний"})),
    ("tz101", "экспоненциальным backoff", "backoff", "BACKOFF_FACTOR", 2),
    ("tz103", "20:35", "digest", "DIGEST_TIME_TEXT", "20:35"),
    (
        "tz103",
        "код, время МСК, объект, что произошло, что нужно сделать",
        "codes",
        "TEMPLATE_FIELDS",
        ("код", "время МСК", "объект", "что произошло", "что нужно сделать"),
    ),
    ("tz103", "агрегировать", "codes", "AGGREGATE_MARKER", "агрегировать"),
    ("tz103", "дублируется", "codes", "DUPLICATE_MARKER", "дублируется"),
    ("tz124", "20:45", "digest", "DIGEST_ALERT_TIME_TEXT", "20:45"),
    (
        "tz124",
        DIGEST_RULE_FRAGMENT_144,
        "digest",
        "DIGEST_ALERT_MISSING",
        "missing_alert",
    ),
    (
        "tz103",
        "даже если торговля не велась",
        "digest",
        "DIGEST_VERDICTS",
        ("pending", "sent", "missing_alert"),
    ),
)

REFUSAL_WORDS_144 = (
    "NOTIF_AGGREGATE_CODE_NOT_MARKED",
    "NOTIF_AGGREGATE_COUNT_NOT_POSITIVE",
    "NOTIF_AGGREGATE_EMPTY_COUNTS",
    "NOTIF_AGGREGATE_EMPTY_OBJECT",
    "NOTIF_AGGREGATE_EMPTY_POINTER",
    "NOTIF_AGGREGATE_KEY_FORM",
    "NOTIF_AGGREGATE_TOTAL_MISMATCH",
    "NOTIF_ARG_DAY_NOT_DATE",
    "NOTIF_BACKOFF_ATTEMPT_BELOW_ONE",
    "NOTIF_BACKOFF_BASE_NOT_POSITIVE",
    "NOTIF_BACKOFF_CEILING_BELOW_BASE",
    "NOTIF_DEDUP_KEY_EMPTY",
    "NOTIF_MOMENT_NOT_AWARE",
    "NOTIF_MOMENT_NOT_DATETIME",
    "NOTIF_POLICY_CAPACITY_NEGATIVE",
    "NOTIF_POLICY_EMPTY_REF",
)

REFUSAL_PRODUCERS_144 = (
    ("backoff.py", "next_attempt_delay_seconds", "NOTIF_BACKOFF_ATTEMPT_BELOW_ONE"),
    ("backoff.py", "next_attempt_delay_seconds", "NOTIF_BACKOFF_BASE_NOT_POSITIVE"),
    ("backoff.py", "next_attempt_delay_seconds", "NOTIF_BACKOFF_CEILING_BELOW_BASE"),
    ("codes.py", "require_aware_moment", "NOTIF_MOMENT_NOT_AWARE"),
    ("codes.py", "require_aware_moment", "NOTIF_MOMENT_NOT_DATETIME"),
    ("codes.py", "require_date", "NOTIF_ARG_DAY_NOT_DATE"),
    ("dedup.py", "AggregatedNotice.__post_init__", "NOTIF_AGGREGATE_COUNT_NOT_POSITIVE"),
    ("dedup.py", "AggregatedNotice.__post_init__", "NOTIF_AGGREGATE_EMPTY_COUNTS"),
    ("dedup.py", "AggregatedNotice.__post_init__", "NOTIF_AGGREGATE_EMPTY_OBJECT"),
    ("dedup.py", "AggregatedNotice.__post_init__", "NOTIF_AGGREGATE_EMPTY_POINTER"),
    ("dedup.py", "AggregatedNotice.__post_init__", "NOTIF_AGGREGATE_KEY_FORM"),
    ("dedup.py", "AggregatedNotice.__post_init__", "NOTIF_AGGREGATE_TOTAL_MISMATCH"),
    ("dedup.py", "dedup_verdict", "NOTIF_DEDUP_KEY_EMPTY"),
    ("dedup.py", "require_aggregatable_code", "NOTIF_AGGREGATE_CODE_NOT_MARKED"),
    ("policy.py", "BacklogRow.__post_init__", "NOTIF_POLICY_EMPTY_REF"),
    ("policy.py", "trim_backlog", "NOTIF_POLICY_CAPACITY_NEGATIVE"),
)

MOMENT_WORDS_144 = (
    "NOTIF_MOMENT_NOT_AWARE",
    "NOTIF_MOMENT_NOT_DATETIME",
)
MOMENT_DAY_WORD_144 = "NOTIF_ARG_DAY_NOT_DATE"
AWARE_GUARD_CALLS_144 = {"dedup.py": 2, "policy.py": 1, "digest.py": 4}
DATE_GUARD_CALLS_144 = {"digest.py": 4}

IMPORT_ROOTS_ALLOWED_144 = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "packages.common",
        "packages.notifications",
        "re",
        "types",
    }
)
IMPORT_ROOTS_BANNED_144 = frozenset(
    {
        "alembic",
        "fastapi",
        "flask",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "socket",
        "sqlalchemy",
        "ssl",
        "subprocess",
    }
)

SOURCE_BANNED_STRINGS_144 = (
    "INSERT ",
    "SELECT ",
    "BOT_TOKEN",
    "getUpdates",
    "pg_dump",
)

# --- помощники разбора -------------------------------------------------------


def _package_dir() -> Path:
    return Path(barrel.__file__).parent


def _module_tree(name: str) -> ast.Module:
    path = _package_dir() / name
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _tz_sections() -> dict[str, list[str]]:
    """Разрезы двух документов ТЗ: разделы 10.1/10.3 и 12.4 одним снимком."""
    texts = {
        "telegram": TZ_TELEGRAM.read_text(encoding="utf-8"),
        "observability": TZ_OBSERVABILITY.read_text(encoding="utf-8"),
    }
    sections: dict[str, list[str]] = {}

    def heading_prefix(line: str, level: int) -> str | None:
        marker = "#" * level + " "
        return line[len(marker) :].strip() if line.startswith(marker) else None

    def cut(path: str, level: int, wanted: str) -> list[str]:
        lines = texts[path].splitlines()
        start: int | None = None
        for index, line in enumerate(lines):
            title = heading_prefix(line, level)
            if title is not None and title.startswith(wanted):
                start = index + 1
                break
        if start is None:
            raise AssertionError(f"раздел «{wanted}» (уровень {level}) не найден в {path}")
        collected: list[str] = []
        for line in lines[start:]:
            for next_level in range(1, level + 1):
                if heading_prefix(line, next_level) is not None:
                    return collected
            collected.append(line)
        return collected

    sections["tz103"] = cut("telegram", 2, "10.3")
    sections["tz124"] = cut("observability", 2, "12.4")
    sections["tz101"] = cut("telegram", 2, "10.1")
    for key in ("req01", "req02"):
        marker = f"REQ-notifications-{key[-2:]}"
        lines = sections["tz103"]
        starts = [index for index, line in enumerate(lines) if marker in line]
        if len(starts) != 1:
            raise AssertionError(f"требование «{marker}» встречается {len(starts)} раз")
        index = starts[0]
        paragraph = [lines[index]]
        index += 1
        while index < len(lines) and lines[index].strip():
            paragraph.append(lines[index])
            index += 1
        sections[key] = paragraph
    return sections


def _table_rows(lines: list[str]) -> tuple[tuple[str, ...], list[list[str]]]:
    header: tuple[str, ...] | None = None
    rows: list[list[str]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(re.fullmatch(r":?-{2,}:?", cell) for cell in cells):
            continue
        if header is None:
            header = tuple(cells)
            continue
        rows.append(cells)
    if header is None:
        raise AssertionError("в разделе нет markdown-таблицы")
    return header, rows


def _cell_codes(cell: str) -> tuple[str, ...]:
    """Коды клетки: коды в таблице названы закавыченными, `/` внутри кавычка — два кода."""
    tokens: list[str] = []
    for group in re.findall(r"`([^`]+)`", cell):
        tokens.extend(part.strip() for part in group.split("/") if part.strip())
    return tuple(tokens)


def _module_ast_names(tree: ast.Module) -> dict[str, ast.AST]:
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
    }


def _def_chain_containing(tree: ast.Module, node: ast.AST) -> tuple[str, ...]:
    chain: tuple[str, ...] | None = None

    def walk(current: ast.AST, acc: tuple[str, ...]) -> bool:
        nonlocal chain
        step = acc + (
            (current.name,)
            if isinstance(current, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
            else acc and ()
        )
        if current is node:
            chain = step
            return True
        return any(walk(child, step) for child in ast.iter_child_nodes(current))

    walk(tree, ())
    assert chain is not None
    return chain


def _offline_counts() -> tuple[int, int]:
    defs = 0
    asserts = 0
    for path in SLICE_TEST_FILES_144:
        if path.startswith("tests/unit/"):
            tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
            for top in tree.body:
                if isinstance(top, ast.FunctionDef | ast.AsyncFunctionDef) and top.name.startswith(
                    "test_"
                ):
                    defs += 1
            for every in ast.walk(tree):
                if isinstance(every, ast.Assert):
                    asserts += 1
    return defs, asserts


def _gate_floor_values() -> dict[str, int]:
    return {
        name: value
        for name, value in globals().items()
        if (name.startswith("MIN_") or name.startswith("MAX_")) and name.endswith("_144")
    }


def _gate_declared_floors() -> dict[str, int]:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    declared: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if (
                isinstance(target, ast.Name)
                and (target.id.startswith("MIN_") or target.id.startswith("MAX_"))
                and target.id.endswith("_144")
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, int)
            ):
                declared[target.id] = node.value.value
    return declared


# --- проверки ----------------------------------------------------------------


def test_пакет_существует_и_бочка_равна_объединению_модульных_all() -> None:
    module_names = [
        name
        for module in (codes_mod, dedup_mod, policy_mod, backoff_mod, digest_mod)
        for name in module.__all__
    ]
    assert len(module_names) == len(set(module_names)), "модульные поверхности пересекаются"
    assert len(barrel.__all__) == len(set(barrel.__all__)), "бочка содержит дубли"
    assert set(barrel.__all__) == set(module_names), "бочка расходится с объединением модулей"
    assert len(barrel.__all__) == MIN_BARREL_NAMES_144, (
        f"бочка названа знаком равенства: {MIN_BARREL_NAMES_144}, " f"замер — {len(barrel.__all__)}"
    )
    for module in (codes_mod, dedup_mod, policy_mod, backoff_mod, digest_mod):
        assert len(module.__all__) == len(
            set(module.__all__)
        ), f"{module.__name__}: дубли в __all__"


def test_размеры___all_модулей_сверяются_общим_полом() -> None:
    total = sum(
        len(module.__all__)
        for module in (codes_mod, dedup_mod, policy_mod, backoff_mod, digest_mod)
    )
    assert total == MIN_MODULE_ALL_NAMES_144, (
        f"публичные имена пяти модулей заперты знаком равенства: {MIN_MODULE_ALL_NAMES_144}, "
        f"замер — {total}"
    )
    assert len(MODULE_FILES_144) == MIN_SLICE_FILES_144 - 1, "бочка не входит в перечень модулей"


def test_реестр_кодов_совпадает_с_таблицей_103_в_обе_стороны() -> None:
    sections = _tz_sections()
    header, rows = _table_rows(sections["tz103"])
    assert header == TZ103_HEADER_144, f"шапка таблицы §10.3 переписана: {header}"
    assert len(rows) == MIN_TZ103_ROWS_144, f"строк таблицы §10.3 должно быть {MIN_TZ103_ROWS_144}"
    table_codes: list[str] = []
    for cells in rows:
        table_codes.extend(_cell_codes(cells[0]))
    assert len(table_codes) == len(set(table_codes)), "код назван двумя строками таблицы"
    assert len(table_codes) == MIN_TZ103_CODES_144, (
        f"кодов в §10.3 должно быть {MIN_TZ103_CODES_144} — строка токенов даёт "
        f"{MIN_TZ103_CODE_CELL_144} кода"
    )
    assert (
        tuple(table_codes) == codes_mod.ALERT_CODES
    ), "плоский порядок строк таблицы обязан совпасть с порядком ALERT_CODES"
    assert (
        tuple(codes_mod.ALERT_RULES) == codes_mod.ALERT_CODES
    ), "ключи ALERT_RULES обязаны идти в том же порядке, что реестр"
    for code in table_codes:
        assert code in codes_mod.ALERT_RULES, f"кода таблицы нет в правилах: {code}"
    for code in codes_mod.ALERT_RULES:
        assert code in table_codes, f"код реестра не назван таблицей: {code}"
    rows_by_code = {code: cells for cells in rows for code in _cell_codes(cells[0])}
    assert (
        rows_by_code["TOKEN_EXPIRING"] is rows_by_code["TOKEN_INVALID"]
    ), "строка токенов обязана остаться одной строкой таблицы с двумя кодами"


def test_адресата_сверяются_закрытым_отображением_текста_клетки() -> None:
    _, rows = _table_rows(_tz_sections()["tz103"])
    assert len(AUDIENCE_CELLS_144) == MIN_AUDIENCE_CELLS_144
    used_cells: set[str] = set()
    for cells in rows:
        cell, codes = cells[2], _cell_codes(cells[0])
        assert cell in AUDIENCE_CELLS_144, f"клетка «Кому» вне закрытого отображения: {cell!r}"
        used_cells.add(cell)
        expected = frozenset(AUDIENCE_CELLS_144[cell])
        for code in codes:
            rule = codes_mod.ALERT_RULES[code]
            assert frozenset(rule.audience) == expected, (
                f"адресаты {code}: правило зовёт {sorted(rule.audience)}, "
                f"клетка «{cell}» зовёт {sorted(expected)}"
            )
    assert used_cells == set(
        AUDIENCE_CELLS_144
    ), "закрытое отображение содержит неиспользованную клетку §10.3"
    declared = set(codes_mod.AUDIENCE_TOKENS)
    derived = {token for cell in used_cells for token in AUDIENCE_CELLS_144[cell]}
    assert declared == derived, f"токены адресатов расходятся с клетками: {declared ^ derived}"
    assert len(declared) == MIN_AUDIENCE_TOKENS_144


def test_приоритеты_сверяются_закрытым_отображением_текста_клетки() -> None:
    _, rows = _table_rows(_tz_sections()["tz103"])
    assert len(PRIORITY_CELLS_144) == MIN_PRIORITY_CELLS_144
    used_cells: set[str] = set()
    for cells in rows:
        cell, codes = cells[3], _cell_codes(cells[0])
        assert cell in PRIORITY_CELLS_144, f"клетка «Приоритет» вне закрытого отображения: {cell!r}"
        used_cells.add(cell)
        expected = frozenset(PRIORITY_CELLS_144[cell])
        for code in codes:
            rule = codes_mod.ALERT_RULES[code]
            assert rule.priorities == expected, (
                f"приоритет {code}: правило зовёт {sorted(rule.priorities)}, "
                f"клетка «{cell}» зовёт {sorted(expected)}"
            )
    assert used_cells == set(
        PRIORITY_CELLS_144
    ), "закрытое отображение содержит неиспользованную клетку §10.3"
    declared = set(codes_mod.PRIORITY_TOKENS)
    derived = {token for cell in used_cells for token in PRIORITY_CELLS_144[cell]}
    assert declared == derived, f"токены приоритета расходятся с клетками: {declared ^ derived}"
    assert len(declared) == MIN_PRIORITY_TOKENS_144
    system = codes_mod.ALERT_RULES["SYSTEM"]
    assert system.priorities == frozenset(
        {"средний", "высокий"}
    ), "смешанная клетка «средний/высокий» остаётся одним правилом с двумя токенами"


def test_пометки_правил_выводят_производные_перечни() -> None:
    lines = _tz_sections()["tz103"]
    header, rows = _table_rows(lines)
    assert len(MARKER_TEXTS_144) == MIN_MARKER_TEXTS_144
    flat = "\n".join(lines)
    aggregate, duplicated = MARKER_TEXTS_144
    assert flat.count(aggregate) == 1, f"пометка «{aggregate}» встречается не один раз"
    assert flat.count(duplicated) == 1, f"пометка «{duplicated}» встречается не один раз"
    assert aggregate == codes_mod.AGGREGATE_MARKER
    assert duplicated == codes_mod.DUPLICATE_MARKER
    derived_aggregatable = {
        code
        for cells in rows
        for code in _cell_codes(cells[0])
        if aggregate in cells[header.index("Приоритет")]
    }
    derived_duplicated = {
        code
        for cells in rows
        for code in _cell_codes(cells[0])
        if duplicated in cells[header.index("Приоритет")]
    }
    assert (
        frozenset(codes_mod.AGGREGATABLE_CODES) == derived_aggregatable == AGGREGATABLE_EXPECTED_144
    ), "право агрегации даёт пометка таблицы, а не вызывающий слой"
    assert (
        frozenset(codes_mod.DUPLICATED_CODES) == derived_duplicated == DUPLICATED_EXPECTED_144
    ), "право дублирования даёт пометка таблицы, а не вызывающий слой"


MARKER_TEXTS_144 = (
    "агрегировать",
    "дублируется",
)


def test_право_снятия_держит_только_средний_приоритет() -> None:
    _, rows = _table_rows(_tz_sections()["tz103"])
    assert (
        frozenset({"средний"}) == codes_mod.DROPPABLE_PRIORITIES
    ), "REQ-notifications-02: снимаются только средние — ровно один токен приоритета"
    derived = {
        code
        for cells in rows
        for code in _cell_codes(cells[0])
        if frozenset(PRIORITY_CELLS_144[cells[3]]) == codes_mod.DROPPABLE_PRIORITIES
    }
    assert (
        frozenset(codes_mod.DROPPABLE_CODES) == derived == DROPPABLE_CODES_EXPECTED_144
    ), "право снятия выводится из строк таблицы, а не из выбора автора"
    for code in ("KILL_SWITCH", "TOKEN_INVALID", "ORDER_UNKNOWN", "STRATEGY_BLOCKED"):
        assert code not in codes_mod.DROPPABLE_CODES, f"код {code} не имеет права быть снятым"
    assert (
        policy_mod.TRADE_CONTINUES == "trade_continues"
    ), "отметка «торговля не затронута» — одно слово слоя, не вердикт календаря"


def test_шаблон_сообщения_читается_преамбулой_103() -> None:
    lines = _tz_sections()["tz103"]
    marker = "шаблон: "
    paragraph = [line for line in lines if marker in line]
    assert len(paragraph) == 1, "преамбула шаблона §10.3 названа ровно один раз"
    listed = paragraph[0].split(marker, 1)[1].rstrip("):")
    fields = tuple(part.strip() for part in listed.split(","))
    assert fields == codes_mod.TEMPLATE_FIELDS, (
        f"поля шаблона расходятся с текстом: таблица зовёт {fields}, слой — "
        f"{codes_mod.TEMPLATE_FIELDS}"
    )
    assert len(codes_mod.TEMPLATE_FIELDS) == MIN_TEMPLATE_FIELDS_144


def test_таблица_124_сверяется_с_реестром_в_обе_стороны() -> None:
    lines = _tz_sections()["tz124"]
    header, rows = _table_rows(lines)
    assert header == TZ12_HEADER_144, f"шапка таблицы §12.4 переписана: {header}"
    assert len(rows) == MIN_TZ12_ROWS_144, f"строк таблицы §12.4 должно быть {MIN_TZ12_ROWS_144}"
    inside: set[str] = set()
    outside: set[str] = set()
    clock_cell = ""
    for cells in rows:
        for token in _cell_codes(cells[2]):
            if token == R32_PREFIX_144:
                continue
            if token in codes_mod.ALERT_CODES:
                inside.add(token)
            else:
                outside.add(token)
            if token == "CLOCK_SKEW":
                clock_cell = cells[2]
    assert (
        len(inside) == MIN_TZ12_DISTINCT_CODES_144
    ), f"внутренних кодов §12.4 должно быть {MIN_TZ12_DISTINCT_CODES_144}: {sorted(inside)}"
    assert tuple(sorted(outside)) == TZ12_OUTSIDE_REGISTRY_144, (
        "коды §12.4 вне таблицы §10.3 — закрытый перечень из трёх имён (позиция ADR-039); "
        f"замер — {sorted(outside)}"
    )
    assert len(TZ12_OUTSIDE_REGISTRY_144) == MIN_TZ12_OUTSIDE_NAMES_144
    flat = "\n".join(lines)
    for name in TZ12_OUTSIDE_REGISTRY_144:
        assert name in flat, f"имя вне перечня пропало из текста §12.4: {name}"
    assert (
        f"`{R32_PREFIX_144}/CLOCK_SKEW`" in clock_cell
    ), "префикс R32 обязан стоять в клетке кода CLOCK_SKEW начертанием с обратными кавычками"


def test_правило_об_отсутствии_дайджеста_названо_в_124() -> None:
    rows = _table_rows(_tz_sections()["tz124"])[1]
    hits = [cells for cells in rows if DIGEST_RULE_FRAGMENT_144 in cells[0]]
    assert len(hits) == 1, "правило об отсутствии дайджеста названо ровно одной строкой"
    assert _cell_codes(hits[0][2]) == (
        "SYSTEM",
    ), "отсутствие дайджеста порождает код SYSTEM таблицы §10.3, а не новый код"
    assert digest_mod.DIGEST_ALERT_MISSING in digest_mod.DIGEST_VERDICTS


def test_моментных_слов_ровно_три_и_они_в_перечне_отказов() -> None:
    words = {
        getattr(module, name)
        for module, names in (
            (codes_mod, ("NOTIF_MOMENT_NOT_DATETIME", "NOTIF_MOMENT_NOT_AWARE")),
            (codes_mod, ("NOTIF_ARG_DAY_NOT_DATE",)),
        )
        for name in names
    }
    assert words == set(MOMENT_WORDS_144) | {MOMENT_DAY_WORD_144}
    assert len(words) == MIN_MOMENT_WORDS_144
    assert all(
        getattr(codes_mod, word) == word for word in words
    ), "значение обязано равняться имени"
    union = set(REFUSAL_WORDS_144)
    assert words <= union, "моментное слово обязано входить в закрытый перечень отказов"


def test_порядок_ветвей_часовой_охраны_заперт_реестром_вызовов() -> None:
    tree = _module_tree("codes.py")
    guard = _module_ast_names(tree)["require_aware_moment"]
    raises = [node for node in ast.walk(guard) if isinstance(node, ast.Raise)]
    assert len(raises) == 2, "у часовой охраны ровно две ветви отказа"
    words = []
    for call in raises:
        names = [
            child.id
            for child in ast.walk(call)
            if isinstance(child, ast.Name) and child.id.startswith("NOTIF_")
        ]
        assert len(names) == 1, "ветвь обязана называть ровно одно слово"
        words.append(names[0])
    assert words == [
        "NOTIF_MOMENT_NOT_DATETIME",
        "NOTIF_MOMENT_NOT_AWARE",
    ], "порядок ветвей заперт текстом: «не datetime → нет пояса»"
    aware_calls: dict[str, int] = {}
    date_calls: dict[str, int] = {}
    for name in MODULE_FILES_144:
        module_tree = _module_tree(name)
        for node in ast.walk(module_tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "require_aware_moment":
                    aware_calls[name] = aware_calls.get(name, 0) + 1
                elif node.func.id == "require_date":
                    date_calls[name] = date_calls.get(name, 0) + 1
    assert (
        aware_calls == AWARE_GUARD_CALLS_144
    ), f"вызовы часовой охраны расходятся с реестром: {aware_calls}"
    assert (
        date_calls == DATE_GUARD_CALLS_144
    ), f"вызовы охраны дня расходятся с реестром: {date_calls}"


def test_слова_отказа_двумя_счётами_и_равенство_значений() -> None:
    declared_by_ast: set[str] = set()
    declared_by_module: set[str] = set()
    module_objects = {
        "codes.py": codes_mod,
        "dedup.py": dedup_mod,
        "policy.py": policy_mod,
        "backoff.py": backoff_mod,
        "digest.py": digest_mod,
    }
    for name, module in module_objects.items():
        tree = _module_tree(name)
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id.startswith("NOTIF_")
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                assert (
                    node.value.value == node.targets[0].id
                ), f"{name}: значение константы {node.targets[0].id} не равно имени"
                declared_by_ast.add(node.targets[0].id)
        declared_by_module.update(
            attr
            for attr in dir(module)
            if attr.startswith("NOTIF_")
            and isinstance(getattr(module, attr), str)
            and getattr(module, attr) == attr
        )
    assert (
        declared_by_ast == declared_by_module
    ), f"два счёта отказов расходятся: {declared_by_ast ^ declared_by_module}"
    assert set(REFUSAL_WORDS_144) == declared_by_ast, (
        f"закрытый перечень гейта расходится с деревом: "
        f"{set(REFUSAL_WORDS_144) ^ declared_by_ast}"
    )
    assert len(REFUSAL_WORDS_144) == MIN_REFUSAL_WORDS_144


def test_производители_слов_заперты_закрытым_реестром() -> None:
    found: set[tuple[str, str, str]] = set()
    for name in MODULE_FILES_144:
        tree = _module_tree(name)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Raise) or not isinstance(node.exc, ast.Call):
                continue
            names = {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}
            words = names & set(REFUSAL_WORDS_144)
            if not words:
                continue
            chain = _def_chain_containing(tree, node)
            qualified = ".".join(chain)
            for word in words:
                found.add((name, qualified, word))
    missing = set(REFUSAL_PRODUCERS_144) - found
    phantom = found - set(REFUSAL_PRODUCERS_144)
    assert not phantom, f"пара реестра не найдена в дереве: {sorted(phantom)}"
    tallies = {word: sum(1 for entry in found if entry[2] == word) for word in REFUSAL_WORDS_144}
    assert sum(tallies.values()) == MIN_REFUSAL_PRODUCERS_144, (
        f"пар «производитель \u2192 слово отказа» заперто знаком равенства: "
        f"{MIN_REFUSAL_PRODUCERS_144}, замер — {sum(tallies.values())}"
    )
    unproduced = {word for word, count in tallies.items() if not count}
    assert (
        len(unproduced) == MAX_REFUSAL_UNPRODUCED_144
    ), f"слово отказа не выставляется ни одной ветвью: {sorted(unproduced)}"
    assert not missing, f"производитель слова исчез из дерева: {sorted(missing)}"
    assert len(REFUSAL_PRODUCERS_144) == MIN_REFUSAL_PRODUCERS_144


def test_роды_отказа_ровно_два_и_все_точки_raise_в_них() -> None:
    class_names: set[str] = set()
    raise_sites = 0
    offenders: list[str] = []
    for name in MODULE_FILES_144:
        tree = _module_tree(name)
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and (
                node.name.endswith("Error") and node.name.startswith("Notifications")
            ):
                class_names.add(node.name)
            if isinstance(node, ast.Raise):
                raise_sites += 1
                target = node.exc
                if isinstance(target, ast.Call):
                    target = target.func
                label = ""
                if isinstance(target, ast.Name):
                    label = target.id
                elif isinstance(target, ast.Attribute):
                    label = target.attr
                if label not in {"NotificationsDataError", "NotificationsSetupError"}:
                    offenders.append(f"{name}:{label or 'без имени'}")
    assert class_names == {
        "NotificationsDataError",
        "NotificationsSetupError",
    }, f"родов отказа обязано быть ровно два: {sorted(class_names)}"
    assert not offenders, f"raise вне двух родов: {sorted(offenders)}"
    assert (
        raise_sites == MIN_LAYER_RAISES_144
    ), f"точек raise обязано быть {MIN_LAYER_RAISES_144}, замер — {raise_sites}"


def test_окно_дедупликации_и_вердикты_двумя_счётами() -> None:
    tree = _module_tree("dedup.py")
    literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, int)
    }
    assert literals == {600, 0, 1}, f"числовые литералы окна заперты составом: {sorted(literals)}"
    assert dedup_mod.DEDUP_WINDOW_SECONDS == 600
    seconds = 10 * 60
    assert (
        seconds == dedup_mod.DEDUP_WINDOW_SECONDS
    ), "текст REQ-notifications-01 («окно 10 минут») и константа окна обязаны сойтись"
    verdicts_assign = [
        node
        for node in tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "DEDUP_VERDICTS"
    ]
    assert len(verdicts_assign) == 1, "закрытый перечень вердиктов дедупликации — одна точка"
    verdicts_statement = verdicts_assign[0]
    assert isinstance(
        verdicts_statement.value, ast.Tuple | ast.List | ast.Set
    ), "перечень вердиктов собран литералом-последовательностью"
    elements = verdicts_statement.value.elts
    names = [el.id for el in elements if isinstance(el, ast.Name)]
    assert names == [
        "DEDUP_SUPPRESSED",
        "DEDUP_NEW",
    ], "перечень собран поимённо из двух именованных вердиктов"
    ast_words = tuple(getattr(dedup_mod, name) for name in names)
    assert len(ast_words) == len(dedup_mod.DEDUP_VERDICTS) == 2
    assert ast_words == tuple(
        dedup_mod.DEDUP_VERDICTS
    ), "перечень читается деревом: AST и загруженный модуль обязаны совпасть"
    assert set(ast_words) == {dedup_mod.DEDUP_SUPPRESSED, dedup_mod.DEDUP_NEW}


def test_константы_бэкоффа_заперты_составом_чисел_и_границей_сдвига() -> None:
    tree = _module_tree("backoff.py")
    literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, int)
    }
    expected = {0, 1, backoff_mod.BACKOFF_FACTOR, backoff_mod.BACKOFF_SHIFT_GUARD_BITS}
    assert (
        literals == expected
    ), f"числовые литералы бэкоффа заперты составом: {sorted(literals)} против {sorted(expected)}"
    assert backoff_mod.BACKOFF_FACTOR == 2, "фактор обязан равняться 2 — пара с текстом ниже"
    assert backoff_mod.BACKOFF_SHIFT_GUARD_BITS == MIN_BACKOFF_SHIFT_GUARD_BITS_144
    assert backoff_mod.BACKOFF_SHIFT_GUARD_BITS == 62


def test_числа_дайджеста_разбираются_из_текста_вторым_счётом() -> None:
    tree = _module_tree("digest.py")
    literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    }
    assert literals == {2, 3}, f"числовые литералы дайджеста заперты составом: {sorted(literals)}"
    grammar = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
    parsed_time = grammar.fullmatch(digest_mod.DIGEST_TIME_TEXT)
    parsed_alert = grammar.fullmatch(digest_mod.DIGEST_ALERT_TIME_TEXT)
    assert parsed_time is not None, "написание дайджеста обязано разбираться грамматикой гейта"
    assert parsed_alert is not None, "написание сигнала дайджеста обязано разбираться грамматикой"
    due_hour, due_minute = int(parsed_time.group(1)), int(parsed_time.group(2))
    alert_hour, alert_minute = int(parsed_alert.group(1)), int(parsed_alert.group(2))
    assert (due_hour, due_minute) < (
        alert_hour,
        alert_minute,
    ), "момент сигнала об отсутствии обязан следовать за моментом дайджеста"
    from datetime import date

    day = date(2026, 3, 9)
    due = digest_mod.digest_due_moment(day)
    alert = digest_mod.digest_alert_due_moment(day)
    assert (due.hour, due.minute) == (due_hour, due_minute)
    assert (alert.hour, alert.minute) == (alert_hour, alert_minute)
    assert due.utcoffset() == alert.utcoffset(), "часовой пояс носит общий MSK_TZ (ADR-023)"


def test_пары_текст_требования_константа_запирают_числа_и_слова() -> None:
    assert len(CHECKUP_PAIRS_144) == MIN_CHECKUP_PAIRS_144
    sections = _tz_sections()
    modules = {
        "codes": codes_mod,
        "dedup": dedup_mod,
        "policy": policy_mod,
        "backoff": backoff_mod,
        "digest": digest_mod,
    }
    for source, fragment, module_name, const_name, expected in CHECKUP_PAIRS_144:
        text = "\n".join(sections[source])
        assert fragment in text, f"фрагмент «{fragment}» пропал из раздела «{source}»"
        module = modules[module_name]
        actual = getattr(module, const_name)
        if isinstance(expected, int | str):
            assert actual == expected, (
                f"{module_name}.{const_name}: текст «{fragment}» зовёт {expected!r}, "
                f"слой — {actual!r}"
            )
        else:
            assert tuple(actual) == tuple(expected), (
                f"{module_name}.{const_name}: текст «{fragment}» зовёт {expected!r}, "
                f"слой — {tuple(actual)!r}"
            )


def test_корни_импортов_заперты_двумя_перечнями() -> None:
    actual: set[str] = set()
    banned_hits: list[str] = []
    for name in MODULE_FILES_144:
        tree = _module_tree(name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                raw = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if node.level:
                    module = (
                        "packages.notifications." + module if module else "packages.notifications"
                    )
                raw = [module]
            else:
                continue
            for item in raw:
                parts = item.split(".")
                actual.add(".".join(parts[:2]) if len(parts) >= 2 else parts[0])
                if parts[0] in IMPORT_ROOTS_BANNED_144:
                    banned_hits.append(f"{name}:{item}")
    assert actual == set(
        IMPORT_ROOTS_ALLOWED_144
    ), f"разрешённые корни заперты знаком равенства: {sorted(actual)}"
    assert len(IMPORT_ROOTS_ALLOWED_144) == MIN_IMPORT_ROOTS_ALLOWED_144
    assert len(IMPORT_ROOTS_BANNED_144) == MIN_IMPORT_ROOTS_BANNED_144
    assert len(banned_hits) == MAX_BANNED_IMPORT_HITS_144, f"запрещённый импорт: {banned_hits}"


def test_запрещённые_написания_отсутствуют_вне_документальных_строк() -> None:
    docstring_nodes: set[int] = set()
    literal_3500 = 0
    banned_hits: list[str] = []
    for name in MODULE_FILES_144:
        tree = _module_tree(name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                body = node.body
                if (
                    body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)
                ):
                    docstring_nodes.add(id(body[0].value))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) in docstring_nodes:
                    continue
                for banned in SOURCE_BANNED_STRINGS_144:
                    if banned in node.value:
                        banned_hits.append(f"{name}:{banned.strip()}")
            if isinstance(node, ast.Constant) and node.value == 3500:
                literal_3500 += 1
    assert len(SOURCE_BANNED_STRINGS_144) == MIN_SOURCE_BANNED_STRINGS_144
    assert (
        len(banned_hits) == MAX_BANNED_STRING_HITS_144
    ), f"запрещённое написание вне документальных строк: {sorted(banned_hits)}"
    assert (
        literal_3500 == MAX_PACKAGE_LITERAL_3500_144
    ), "число отсечки 3500 названо текстом §10.1 — в пакете ему не за что становиться числом"


def test_имён_notifications_в_журнале_нет_а_реестр_остаётся_сорок_три() -> None:
    from packages.identity import audit as audit_mod

    assert (
        len(audit_mod.AUDIT_ACTIONS) == MIN_AUDIT_ACTIONS_TOTAL_144
    ), "реестр §8.7 этим срезом не тронут"
    foreign = [name for name in audit_mod.AUDIT_ACTIONS if name.startswith("notifications.")]
    assert foreign == [], f"имя журнала завода срезом T-408 R1: {foreign}"


def test_файлы_проверок_среза_заперты_закрытым_перечнем() -> None:
    assert len(SLICE_TEST_FILES_144) == MIN_SLICE_TEST_FILES_144
    for path in SLICE_TEST_FILES_144:
        assert Path(path).is_file(), f"файл проверок среза исчез: {path}"
    unit_files = [path for path in SLICE_TEST_FILES_144 if path.startswith("tests/unit/")]
    assert len(unit_files) == MIN_SLICE_TEST_FILES_144 - 1


def test_числа_оффлайн_половины_держатся_равенством() -> None:
    defs, asserts = _offline_counts()
    assert defs == MIN_OFFLINE_TEST_DEFS_144, (
        f"проб оффлайн-половины заперто знаком равенства: {MIN_OFFLINE_TEST_DEFS_144}, "
        f"замер — {defs}"
    )
    assert asserts == MIN_OFFLINE_ASSERTS_144, (
        f"утверждений оффлайн-половины заперто знаком равенства: {MIN_OFFLINE_ASSERTS_144}, "
        f"замер — {asserts}"
    )


def test_сигнатура_дайджеста_без_календаря_и_слов_торговли() -> None:
    tree = _module_tree("digest.py")
    verdict_node = _module_ast_names(tree)["digest_verdict"]
    assert isinstance(verdict_node, ast.FunctionDef), "digest_verdict обязана быть функцией"
    arguments = [arg.arg for arg in verdict_node.args.kwonlyargs]
    assert arguments == ["day", "last_sent_at", "now"], f"сигнатура дайджеста заперта: {arguments}"
    assert not verdict_node.args.args, "позиционных параметров у дайджеста нет"
    assert verdict_node.args.kwonlyargs, "только именованные параметры"
    banned_words = ("trading", "session", "calendar")
    hits: list[str] = []
    for name in MODULE_FILES_144:
        source = (_package_dir() / name).read_text(encoding="utf-8").lower()
        hits.extend(word for word in banned_words if word in source)
    assert hits == [], f"слой не спрашивает про торговый календарь: {sorted(set(hits))}"


def test_границы_читаюся_таблицей_оформления_двумя_счётами() -> None:
    gate_values = _gate_floor_values()
    declared = _gate_declared_floors()
    assert set(gate_values) == set(declared), (
        f"границы гейта расходятся с объявлениями дерева: "
        f"{sorted(set(gate_values) ^ set(declared))}"
    )
    assert ADR_PATH.is_file(), f"оформление среза не найдено: {ADR_PATH}"
    adr_text = ADR_PATH.read_text(encoding="utf-8")
    lines = adr_text.splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith("## 12."))
    end = next(
        (index for index in range(start + 1, len(lines)) if lines[index].startswith("## ")),
        len(lines),
    )
    table_rows = [
        row
        for row in _table_rows(lines[start:end])[1]
        if len(row) >= 2 and re.fullmatch(r"(MIN|MAX)_[A-Z0-9_]+_144", row[0].strip("` "))
    ]
    mismatches: list[str] = []
    names: set[str] = set()
    for row in table_rows:
        name = row[0].strip("` ")
        names.add(name)
        if name not in gate_values:
            mismatches.append(f"{name}: граница названа таблицей, но не объявлена гейтом")
            continue
        if not re.fullmatch(r"\d+", row[1].strip()):
            mismatches.append(f"{name}: клетка значения не число: {row[1]!r}")
            continue
        if int(row[1].strip()) != gate_values[name]:
            mismatches.append(f"{name}: таблица зовёт {row[1].strip()}, гейт — {gate_values[name]}")
    unlisted = sorted(set(gate_values) - names)
    assert not unlisted, f"граница гейта не вошла в таблицу границ: {unlisted}"
    assert not mismatches, "; ".join(mismatches)
    assert len(table_rows) == MIN_FLOOR_TABLE_ROWS_144, (
        f"строк таблицы границ заперто знаком равенства: {MIN_FLOOR_TABLE_ROWS_144}, "
        f"замер — {len(table_rows)}"
    )
    assert len(gate_values) == MIN_FLOOR_TABLE_ROWS_144, (
        f"число границ гейта обязано совпасть с числом строк таблицы: "
        f"{len(gate_values)} против {MIN_FLOOR_TABLE_ROWS_144}"
    )


def test_гейт_держит_число_своих_проверок() -> None:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    defs = [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    ]
    assert len(defs) == len(set(defs)) == MIN_GATE_CHECKS_144, (
        f"проверок гейта заперто знаком равенства: {MIN_GATE_CHECKS_144}, "
        f"замер — {len(set(defs))}"
    )


# --- границы и реестры среза `ADR-145` ---------------------------------------
#
# Каждое имя обязано войти в таблицу границ `ADR-145` (закрытый реестр имён ниже),
# и каждое держится знаком равенства. Второй держатель — сам реестр имён: снять
# границу вместе со строкой реестра нельзя, не сломав сумму `len(registry)`.

MIN_GATE_LIVE_ASSERTS_145 = 208
MIN_OFFLINE_LIVE_ASSERTS_145 = 113
OFFLINE_SLICE_FILES_145: tuple[str, ...] = (
    "tests/unit/test_notifications_codes.py",
    "tests/unit/test_notifications_dedup.py",
    "tests/unit/test_notifications_policy.py",
    "tests/unit/test_notifications_backoff.py",
    "tests/unit/test_notifications_digest.py",
)
MIN_OFFLINE_SLICE_FILES_145 = 5
MIN_ASSERT_HOLDER_NAMES_145 = 35
MIN_ASSERT_HOLDER_STATEMENTS_145 = 379
MIN_LIVE_ASSERT_COUNTS_145 = 2
MIN_HOLDER_COUNTS_145 = 2
MIN_VERDICT_WORDS_145 = 5
MIN_VERDICT_PRODUCERS_145 = 5
MAX_VERDICT_UNPRODUCED_145 = 0
MIN_TRIM_GUARD_USES_145 = 1
MIN_SELF_WITNESS_PAIRS_145 = 3
MAX_ASSERT_HOLDER_RENAME_TOKENS_145 = 3
MIN_LIVE_ASSERT_FLOOR_ROWS_145 = 11
MIN_HOLDER_FLOOR_ROWS_145 = 18
MIN_FLOOR_TABLE_CELLS_145 = 3
MIN_FLOOR_REPORT_FIELDS_145 = 3
MIN_FLOOR_DOC_MATCHES_145 = 29
MIN_COMPARE_MATCHINGS_145 = 84
MIN_GATE_FLOOR_VALUES_145 = 29

ASSERT_COUNTER_HELPERS_145 = ("_live_asserts_walk", "_live_asserts_descent")
HOLDER_COUNTER_HELPERS_145 = ("_test_defs_descent", "_iter_descent")
HELPER_REGISTRY_145: tuple[str, ...] = (
    "_bare_word_returns_145",
    "_compare_etalon_divergences_147",
    "_compare_etalon_matchings_147",
    "_compare_writings_descent",
    "_compare_writings_walk",
    "_floor_divergences_147",
    "_floor_doc_rows_147",
    "_floor_matches_147",
    "_floor_report_147",
    "_helper_defs_145",
    "_is_raises_call_145",
    "_iter_descent",
    "_live_asserts_descent",
    "_live_asserts_walk",
    "_live_stmt_map_descent",
    "_live_stmt_map_walk",
    "_offline_live_counts",
    "_offline_raises_descent",
    "_offline_raises_walk",
    "_record_word_flows_145",
    "_test_defs_descent",
)
#: Домен, вне которого помощник счёта не может спрятаться под переименование:
#: имя нового сканирующего помощника обязано попасть в `HELPER_REGISTRY_145`.
HELPER_SCAN_DOMAIN_145: tuple[str, ...] = (
    "_live_asserts_",
    "_test_defs_",
    "_offline_live_",
    "_iter_descent",
    "_helper_defs_",
    "_bare_word_returns_",
    "_record_word_flows_",
    "_offline_raises_",
    "_is_raises_call_",
    "_live_stmt_map_",
    "_compare_writings_",
    "_compare_etalon_",
    "_floor_doc_rows_",
    "_floor_report_",
    "_floor_matches_",
    "_floor_divergences_",
)

DEDUP_VERDICT_WORDS_145 = ("DEDUP_SUPPRESSED", "DEDUP_NEW")
POLICY_VERDICT_WORDS_145 = ("TRIM_KEPT", "TRIM_TRIMMED", "TRIM_OVER_CAP_KEPT")
# Слово вердикта — строка ответа слоя: держится и имя, и его значение. Второго
# перечня значений нет: `*_VERDICTS` носителя собраны из тех же имён.
DEDUP_VERDICT_VALUES_145 = (("DEDUP_SUPPRESSED", "suppressed"), ("DEDUP_NEW", "new"))
POLICY_VERDICT_VALUES_145 = (
    ("TRIM_KEPT", "kept"),
    ("TRIM_TRIMMED", "trimmed"),
    ("TRIM_OVER_CAP_KEPT", "over_cap_kept"),
)
VERDICT_WORD_VALUES_145 = DEDUP_VERDICT_VALUES_145 + POLICY_VERDICT_VALUES_145
VERDICT_MODULES_145 = (
    ("dedup.py", DEDUP_VERDICT_WORDS_145),
    ("policy.py", POLICY_VERDICT_WORDS_145),
)

DEDUP_VERDICT_PRODUCERS_145 = (
    ("dedup.py", "dedup_verdict", "DEDUP_SUPPRESSED"),
    ("dedup.py", "dedup_verdict", "DEDUP_NEW"),
)
POLICY_VERDICT_PRODUCERS_145 = (
    ("policy.py", "trim_backlog", "TRIM_KEPT"),
    ("policy.py", "trim_backlog", "TRIM_TRIMMED"),
    ("policy.py", "trim_backlog", "TRIM_OVER_CAP_KEPT"),
)
VERDICT_PRODUCERS_145 = DEDUP_VERDICT_PRODUCERS_145 + POLICY_VERDICT_PRODUCERS_145
#: Модуль и ветвь, которой дозволено употреблять слова вердиктов: второй ветвью
#: слово появиться не может (реестр производителей сверяется деревом в обе стороны).
VERDICT_FUNCTIONS_145 = (
    ("dedup.py", ("dedup_verdict",)),
    ("policy.py", ("trim_backlog",)),
)

ASSERT_HOLDER_RENAME_TOKENS_145 = ("test_", "_145", "assert")

#: Закрытый реестр проверок-держателей: имя держателя и число операторов верхнего
#: уровня в его теле. Снятие держателя (проверка без высказываний) или оглушение его
#: тела красят и дерево, и этот реестр: «убрать проверку вместе с её держателем»
#: требует правки двух мест, а сумма значений держится знаком равенства.
HOLDING_TESTS_145: tuple[tuple[str, int], ...] = (
    ("test_пакет_существует_и_бочка_равна_объединению_модульных_all", 6),
    ("test_размеры___all_модулей_сверяются_общим_полом", 3),
    ("test_реестр_кодов_совпадает_с_таблицей_103_в_обе_стороны", 14),
    ("test_адресата_сверяются_закрытым_отображением_текста_клетки", 9),
    ("test_приоритеты_сверяются_закрытым_отображением_текста_клетки", 11),
    ("test_пометки_правил_выводят_производные_перечни", 13),
    ("test_право_снятия_держит_только_средний_приоритет", 6),
    ("test_шаблон_сообщения_читается_преамбулой_103", 8),
    ("test_таблица_124_сверяется_с_реестром_в_обе_стороны", 14),
    ("test_правило_об_отсутствии_дайджеста_названо_в_124", 5),
    ("test_моментных_слов_ровно_три_и_они_в_перечне_отказов", 6),
    ("test_порядок_ветвей_часовой_охраны_заперт_реестром_вызовов", 12),
    ("test_слова_отказа_двумя_счётами_и_равенство_значений", 7),
    ("test_производители_слов_заперты_закрытым_реестром", 11),
    ("test_роды_отказа_ровно_два_и_все_точки_raise_в_них", 7),
    ("test_окно_дедупликации_и_вердикты_двумя_счётами", 17),
    ("test_константы_бэкоффа_заперты_составом_чисел_и_границей_сдвига", 7),
    ("test_числа_дайджеста_разбираются_из_текста_вторым_счётом", 18),
    ("test_пары_текст_требования_константа_запирают_числа_и_слова", 4),
    ("test_корни_импортов_заперты_двумя_перечнями", 7),
    ("test_запрещённые_написания_отсутствуют_вне_документальных_строк", 7),
    ("test_имён_notifications_в_журнале_нет_а_реестр_остаётся_сорок_три", 4),
    ("test_файлы_проверок_среза_заперты_закрытым_перечнем", 4),
    ("test_числа_оффлайн_половины_держатся_равенством", 3),
    ("test_сигнатура_дайджеста_без_календаря_и_слов_торговли", 11),
    ("test_границы_читаюся_таблицей_оформления_двумя_счётами", 17),
    ("test_гейт_держит_число_своих_проверок", 3),
    ("test_живые_высказывания_заперты_двумя_независимыми_счётами_145", 24),
    ("test_проверки_без_высказываний_заперты_реестром_имён_и_числом_операторов_145", 23),
    ("test_слова_вердиктов_дедупа_и_трима_заперты_значениями_и_производителями_145", 24),
    ("test_свои_счётчики_гейта_имеют_внешнего_свидетеля_145", 8),
    ("test_таблицы_границ_ADR_145_читаются_из_констант_гейта_в_обе_стороны_145", 22),
    ("test_оффлайн_половины_ведут_число_вызовов_отказа_145", 15),
    ("test_живые_операторы_гейта_заперты_реестром_двумя_счётами_145", 12),
    ("test_начертания_сравнений_счётцев_заперты_эталоном_двумя_счётами_145", 17),
)

OFFLINE_LIVE_FILE_145 = "tests/unit/"

SELF_WITNESS_PAIRS_145 = (
    ("MIN_GATE_CHECKS_144", "test_гейт_держит_число_своих_проверок"),
    ("MIN_OFFLINE_TEST_DEFS_144", "test_числа_оффлайн_половины_держатся_равенством"),
    ("MIN_OFFLINE_ASSERTS_144", "test_числа_оффлайн_половины_держатся_равенством"),
)

#: Закрытый реестр «файл оффлайн-половины → число вызовов отказа». Оглушённое до
#: `assert True` или сведённое к `pass` высказывание пробы не меняло числа проверок и
#: утверждений, поэтому снятая проба отказa проходила молча: держатель — число обращений
#: к глаголу отказа, запертое этим реестром и знаком равенства по сумме.
MIN_OFFLINE_RAISES_145 = 51
MIN_OFFLINE_RAISE_MAP_ROWS_145 = 5
MIN_OFFLINE_RAISE_COUNTS_145 = 2
OFFLINE_RAISE_COUNT_HELPERS_145: tuple[str, ...] = (
    "_offline_raises_walk",
    "_offline_raises_descent",
)
OFFLINE_RAISES_BY_FILE_145: tuple[tuple[str, int], ...] = (
    ("tests/unit/test_notifications_codes.py", 17),
    ("tests/unit/test_notifications_dedup.py", 15),
    ("tests/unit/test_notifications_policy.py", 7),
    ("tests/unit/test_notifications_backoff.py", 7),
    ("tests/unit/test_notifications_digest.py", 5),
)

#: Число мест в каждой функции гейта. Тело, сведённое к `pass` (приём `I20009`
#: `ADR-131`, находка `ADR-136`), снимало и держатель, и его свидетеля: держатель —
#: закрытый реестр функций и их мест плюс сумма, запертая знаком равенства.
MIN_LIVE_STATEMENT_FUNCTIONS_145 = 69
MIN_LIVE_STATEMENTS_TOTAL_145 = 12198
MIN_LIVE_STMT_COUNTS_145 = 2
LIVE_STMT_COUNT_HELPERS_145: tuple[str, ...] = ("_live_stmt_map_walk", "_live_stmt_map_descent")
LIVE_STATEMENTS_BY_FUNCTION_145: tuple[tuple[str, int], ...] = (
    ("_compare_etalon_divergences_147", 60),
    ("_compare_etalon_matchings_147", 36),
    ("_floor_divergences_147", 57),
    ("_floor_doc_rows_147", 151),
    ("_floor_matches_147", 45),
    ("_floor_report_147", 160),
    ("_package_dir", 13),
    ("_module_tree", 37),
    ("_tz_sections", 456),
    ("_table_rows", 169),
    ("_cell_codes", 69),
    ("_module_ast_names", 54),
    ("_def_chain_containing", 150),
    ("_offline_counts", 122),
    ("_gate_floor_values", 52),
    ("_gate_declared_floors", 163),
    ("test_пакет_существует_и_бочка_равна_объединению_модульных_all", 152),
    ("test_размеры___all_модулей_сверяются_общим_полом", 61),
    ("test_реестр_кодов_совпадает_с_таблицей_103_в_обе_стороны", 221),
    ("test_адресата_сверяются_закрытым_отображением_текста_клетки", 219),
    ("test_приоритеты_сверяются_закрытым_отображением_текста_клетки", 240),
    ("test_пометки_правил_выводят_производные_перечни", 207),
    ("test_право_снятия_держит_только_средний_приоритет", 120),
    ("test_шаблон_сообщения_читается_преамбулой_103", 116),
    ("test_таблица_124_сверяется_с_реестром_в_обе_стороны", 232),
    ("test_правило_об_отсутствии_дайджеста_названо_в_124", 76),
    ("test_моментных_слов_ровно_три_и_они_в_перечне_отказов", 105),
    ("test_порядок_ветвей_часовой_охраны_заперт_реестром_вызовов", 287),
    ("test_слова_отказа_двумя_счётами_и_равенство_значений", 288),
    ("test_производители_слов_заперты_закрытым_реестром", 316),
    ("test_роды_отказа_ровно_два_и_все_точки_raise_в_них", 239),
    ("test_окно_дедупликации_и_вердикты_двумя_счётами", 283),
    ("test_константы_бэкоффа_заперты_составом_чисел_и_границей_сдвига", 109),
    ("test_числа_дайджеста_разбираются_из_текста_вторым_счётом", 274),
    ("test_пары_текст_требования_константа_запирают_числа_и_слова", 176),
    ("test_корни_импортов_заперты_двумя_перечнями", 239),
    ("test_запрещённые_написания_отсутствуют_вне_документальных_строк", 281),
    ("test_имён_notifications_в_журнале_нет_а_реестр_остаётся_сорок_три", 48),
    ("test_файлы_проверок_среза_заперты_закрытым_перечнем", 61),
    ("test_числа_оффлайн_половины_держатся_равенством", 44),
    ("test_сигнатура_дайджеста_без_календаря_и_слов_торговли", 161),
    ("test_границы_читаюся_таблицей_оформления_двумя_счётами", 420),
    ("test_гейт_держит_число_своих_проверок", 97),
    ("_is_live_assert", 35),
    ("_live_asserts_walk", 106),
    ("_offline_raises_walk", 62),
    ("_offline_raises_descent", 98),
    ("_is_raises_call_145", 54),
    ("_live_stmt_map_walk", 77),
    ("_live_stmt_map_descent", 94),
    ("_compare_writings_walk", 120),
    ("_compare_writings_descent", 118),
    ("_live_asserts_descent", 140),
    ("_test_defs_descent", 121),
    ("_helper_defs_145", 73),
    ("_call_names", 52),
    ("_offline_live_counts", 156),
    ("test_живые_высказывания_заперты_двумя_независимыми_счётами_145", 534),
    ("test_проверки_без_высказываний_заперты_реестром_имён_и_числом_операторов_145", 593),
    ("_iter_descent", 82),
    ("_bare_word_returns_145", 95),
    ("_record_word_flows_145", 271),
    ("test_слова_вердиктов_дедупа_и_трима_заперты_значениями_и_производителями_145", 690),
    ("test_свои_счётчики_гейта_имеют_внешнего_свидетеля_145", 223),
    ("_floor_declared_145", 165),
    ("test_таблицы_границ_ADR_145_читаются_из_констант_гейта_в_обе_стороны_145", 401),
    ("test_оффлайн_половины_ведут_число_вызовов_отказа_145", 353),
    ("test_живые_операторы_гейта_заперты_реестром_двумя_счётами_145", 337),
    ("test_начертания_сравнений_счётцев_заперты_эталоном_двумя_счётами_145", 282),
)

#: Начертания сравнений проверок-счётцев и четырёх проверок офлайн-плоскости
#: (`ADR-146`: находка волны `146w1` — перестановка операндов `==` в этих
#: проверках не красила ни одну ногу). Снятие сравнения из тела держателя
#: (находка `ADR-136`) не оставляло ни одного свидетеля: эталон начертаний сверяется
#: двумя независимыми счётами и знаком равенства по числу.
MIN_COMPARE_WRITING_TESTS_145 = 10
MIN_COMPARE_WRITINGS_145 = 84
MIN_COMPARE_WRITING_COUNTS_145 = 2
COMPARE_WRITING_HELPERS_145: tuple[str, ...] = (
    "_compare_writings_walk",
    "_compare_writings_descent",
)
COMPARE_WRITING_TESTS_145: tuple[str, ...] = (
    "test_живые_высказывания_заперты_двумя_независимыми_счётами_145",
    "test_оффлайн_половины_ведут_число_вызовов_отказа_145",
    "test_живые_операторы_гейта_заперты_реестром_двумя_счётами_145",
    "test_проверки_без_высказываний_заперты_реестром_имён_и_числом_операторов_145",
    "test_начертания_сравнений_счётцев_заперты_эталоном_двумя_счётами_145",
    "test_пакет_существует_и_бочка_равна_объединению_модульных_all",
    "test_размеры___all_модулей_сверяются_общим_полом",
    "test_реестр_кодов_совпадает_с_таблицей_103_в_обе_стороны",
    "test_адресата_сверяются_закрытым_отображением_текста_клетки",
    "test_приоритеты_сверяются_закрытым_отображением_текста_клетки",
)
COMPARE_WRITING_ETALON_145: tuple[str, ...] = (
    "bodies[name] == planned",
    "cell in AUDIENCE_CELLS_144",
    "cell in PRIORITY_CELLS_144",
    "child.attr == 'walk'",
    "child.attr == 'walk'",
    "child.attr == 'walk'",
    "child.attr == 'walk'",
    "child.attr == 'walk'",
    "child.attr == 'walk'",
    "child.attr == 'walk'",
    "child.id == 'ClassDef'",
    "code in codes_mod.ALERT_RULES",
    "code in table_codes",
    "count == 0",
    "declared == derived",
    "declared == derived",
    "first == dict(OFFLINE_RAISES_BY_FILE_145)",
    "first == registry",
    "first == second",
    "first == second",
    "first == second",
    "first[name] != dict(OFFLINE_RAISES_BY_FILE_145).get(name)",
    "first[name] != registry[name]",
    "first[name] != second[name]",
    "first[name] != second[name]",
    "frozenset(rule.audience) == expected",
    "gate_first == gate_second",
    "header == TZ103_HEADER_144",
    "len(AUDIENCE_CELLS_144) == MIN_AUDIENCE_CELLS_144",
    "len(COMPARE_WRITING_TESTS_145) == MIN_COMPARE_WRITING_TESTS_145",
    "len(MODULE_FILES_144) == MIN_SLICE_FILES_144 - 1",
    "len(OFFLINE_RAISES_BY_FILE_145) == MIN_OFFLINE_RAISE_MAP_ROWS_145",
    "len(PRIORITY_CELLS_144) == MIN_PRIORITY_CELLS_144",
    "len(barrel.__all__) == MIN_BARREL_NAMES_144",
    "len(barrel.__all__) == len(set(barrel.__all__))",
    "len(declared) == MIN_AUDIENCE_TOKENS_144",
    "len(declared) == MIN_PRIORITY_TOKENS_144",
    "len(etalon) == MIN_COMPARE_WRITINGS_145",
    "len(files_first) == MIN_OFFLINE_SLICE_FILES_145",
    "len(gate_first) == MIN_GATE_LIVE_ASSERTS_145",
    "len(module.__all__) == len(set(module.__all__))",
    "len(module_names) == len(set(module_names))",
    "len(names_walk) == MIN_ASSERT_HOLDER_NAMES_145",
    "len(registry) == MIN_LIVE_STATEMENT_FUNCTIONS_145",
    "len(rows) == MIN_TZ103_ROWS_144",
    "len(set(ASSERT_COUNTER_HELPERS_145)) == MIN_LIVE_ASSERT_COUNTS_145",
    "len(set(COMPARE_WRITING_HELPERS_145)) == MIN_COMPARE_WRITING_COUNTS_145",
    "len(set(HOLDER_COUNTER_HELPERS_145)) == MIN_HOLDER_COUNTS_145",
    "len(set(LIVE_STMT_COUNT_HELPERS_145)) == MIN_LIVE_STMT_COUNTS_145",
    "len(set(OFFLINE_RAISE_COUNT_HELPERS_145)) == MIN_OFFLINE_RAISE_COUNTS_145",
    "len(table_codes) == MIN_TZ103_CODES_144",
    "len(table_codes) == len(set(table_codes))",
    "len(token) > 1",
    "len(tokens) == len(set(tokens)) == MAX_ASSERT_HOLDER_RENAME_TOKENS_145",
    "matchings == MIN_COMPARE_MATCHINGS_145",
    "names <= defined",
    "names_walk == names_descent",
    "node.name in names_walk",
    "node.name in names_walk",
    "node.name not in set(HELPER_REGISTRY_145)",
    "rows_by_code['TOKEN_EXPIRING'] is rows_by_code['TOKEN_INVALID']",
    "rule.priorities == expected",
    "set(ASSERT_COUNTER_HELPERS_145) <= inner_calls",
    "set(HOLDER_COUNTER_HELPERS_145) <= set(helpers)",
    "set(barrel.__all__) == set(module_names)",
    "set(helpers) == set(HELPER_REGISTRY_145)",
    "set(registry) == set(names_walk)",
    "sorted(first) == sorted(registry)",
    "statements == MIN_ASSERT_HOLDER_STATEMENTS_145",
    "statements == MIN_LIVE_STATEMENTS_TOTAL_145",
    "sum(registry.values()) == statements",
    "system.priorities == frozenset({'средний', 'высокий'})",
    "token in name",
    "total == MIN_MODULE_ALL_NAMES_144",
    "total == MIN_OFFLINE_RAISES_145",
    "total_first == MIN_OFFLINE_LIVE_ASSERTS_145",
    "total_first == total_second",
    "tuple((name for name, _ in OFFLINE_RAISES_BY_FILE_145)) == OFFLINE_SLICE_FILES_145",
    "tuple(codes_mod.ALERT_RULES) == codes_mod.ALERT_CODES",
    "tuple(files_first) == OFFLINE_SLICE_FILES_145",
    "tuple(files_second) == OFFLINE_SLICE_FILES_145",
    "tuple(table_codes) == codes_mod.ALERT_CODES",
    "used_cells == set(AUDIENCE_CELLS_144)",
    "used_cells == set(PRIORITY_CELLS_144)",
)

LIVE_ASSERT_FLOOR_ROWS_145: tuple[str, ...] = (
    "MIN_GATE_LIVE_ASSERTS_145",
    "MIN_OFFLINE_LIVE_ASSERTS_145",
    "MIN_OFFLINE_SLICE_FILES_145",
    "MIN_LIVE_ASSERT_COUNTS_145",
    "MIN_VERDICT_WORDS_145",
    "MIN_VERDICT_PRODUCERS_145",
    "MAX_VERDICT_UNPRODUCED_145",
    "MIN_TRIM_GUARD_USES_145",
    "MIN_OFFLINE_RAISES_145",
    "MIN_OFFLINE_RAISE_MAP_ROWS_145",
    "MIN_OFFLINE_RAISE_COUNTS_145",
)
HOLDER_FLOOR_ROWS_145: tuple[str, ...] = (
    "MIN_ASSERT_HOLDER_NAMES_145",
    "MIN_ASSERT_HOLDER_STATEMENTS_145",
    "MIN_HOLDER_COUNTS_145",
    "MIN_SELF_WITNESS_PAIRS_145",
    "MAX_ASSERT_HOLDER_RENAME_TOKENS_145",
    "MIN_GATE_FLOOR_VALUES_145",
    "MIN_LIVE_ASSERT_FLOOR_ROWS_145",
    "MIN_HOLDER_FLOOR_ROWS_145",
    "MIN_LIVE_STATEMENT_FUNCTIONS_145",
    "MIN_LIVE_STATEMENTS_TOTAL_145",
    "MIN_LIVE_STMT_COUNTS_145",
    "MIN_COMPARE_WRITING_TESTS_145",
    "MIN_COMPARE_WRITINGS_145",
    "MIN_COMPARE_WRITING_COUNTS_145",
    "MIN_COMPARE_MATCHINGS_145",
    "MIN_FLOOR_TABLE_CELLS_145",
    "MIN_FLOOR_REPORT_FIELDS_145",
    "MIN_FLOOR_DOC_MATCHES_145",
)

ADR_TABLE_NAMES_145 = (
    "docs/adr/ADR-145-notifications-live-assert-holders-verdict-word-values-and-self-witness-gate.md",
)


def _is_live_assert(node: ast.Assert) -> bool:
    """Живое высказывание — выражение с ответом. `assert True` оглушено: ответа у
    него нет, и живой пробой такой ряд не считается."""
    return not (isinstance(node.test, ast.Constant) and node.test.value is True)


def _live_asserts_walk(path: str) -> list[tuple[int, int]]:
    """Первый счёт: обход `ast.walk`, живым считается высказывание не `assert True`."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
    found: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and _is_live_assert(node):
            found.append((node.lineno, node.col_offset))
    return found


def _offline_raises_walk(file_name: str) -> int:
    """Первый счёт: вызовы отказа в файле оффлайн-половины (`ast.walk`)."""
    tree = ast.parse((ROOT / file_name).read_text(encoding="utf-8"), filename=file_name)
    return sum(
        1 for node in ast.walk(tree) if isinstance(node, ast.Call) and _is_raises_call_145(node)
    )


def _offline_raises_descent(file_name: str) -> int:
    """Второй счёт: те же вызовы спуском со стеком; `ast.walk` помощник не зовёт."""
    tree = ast.parse((ROOT / file_name).read_text(encoding="utf-8"), filename=file_name)
    total = 0
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Call) and _is_raises_call_145(node):
            total += 1
        stack.extend(ast.iter_child_nodes(node))
    return total


def _is_raises_call_145(node: ast.Call) -> bool:
    """Вызов отказа: `pytest.raises` или голое `raises` — обе написания одного глагола."""
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr == "raises"
    return isinstance(func, ast.Name) and func.id == "raises"


def _live_stmt_map_walk(path: str) -> dict[str, int]:
    """Первый счёт: «функция → мест в теле» верхнеуровневых объявлений (`ast.walk`)."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
    return {
        node.name: sum(1 for _ in ast.walk(node)) - 1
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }


def _live_stmt_map_descent(path: str) -> dict[str, int]:
    """Второй счёт: те же подсчёты спуском со стеком; `ast.walk` помощник не зовёт."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
    measured: dict[str, int] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        measured[node.name] = len(_iter_descent(node)) - 1
    return measured


def _compare_writings_walk(path: str, holder_names: frozenset[str]) -> list[str]:
    """Первый счёт: начертания сравнений внутри названных проверок (`ast.walk`)."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in holder_names:
            found.extend(
                ast.unparse(child) for child in ast.walk(node) if isinstance(child, ast.Compare)
            )
    return sorted(found)


def _compare_writings_descent(path: str, holder_names: frozenset[str]) -> list[str]:
    """Второй счёт: те же начертания спуском со стеком; `ast.walk` помощник не зовёт."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
    found: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.name not in holder_names:
            continue
        found.extend(
            ast.unparse(child) for child in _iter_descent(node) if isinstance(child, ast.Compare)
        )
    return sorted(found)


def _live_asserts_descent(path: str) -> list[tuple[int, int]]:
    """Второй счёт: итеративный спуск со стеком, `ast.walk` не зовёт."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
    found: list[tuple[int, int]] = []
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Assert) and _is_live_assert(node):
            found.append((node.lineno, node.col_offset))
        for child in ast.iter_child_nodes(node):
            stack.append(child)
    return found


def _test_defs_descent(path: str) -> list[ast.FunctionDef]:
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=path)
    found: list[ast.FunctionDef] = []
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
            found.append(node)
        for child in ast.iter_child_nodes(node):
            stack.append(child)
    return found


def _helper_defs_145() -> dict[str, ast.FunctionDef]:
    """Объявления помощников счёта — один закрытый реестр имён, а не копия перечня."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in set(HELPER_REGISTRY_145)
    }


def _call_names(node: ast.AST) -> set[str]:
    return {
        child.func.id
        for child in ast.walk(node)
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
    }


def _offline_live_counts() -> tuple[int, int, list[str], list[str]]:
    """Счёт оффлайн-половины: оба обхода по закрытому перечню файлов среза. Возвращает
    оба числа и перечень файлов, по которым они считались: перечни обязаны сойтись с
    реестром, иначе «посчитали по другому набору» неотлично от «посчитали»."""
    first: list[tuple[int, int]] = []
    second: list[tuple[int, int]] = []
    files_first: list[str] = []
    files_second: list[str] = []
    for path in SLICE_TEST_FILES_144:
        if not path.startswith(OFFLINE_LIVE_FILE_145):
            continue
        files_first.append(path)
        files_second.append(path)
        first.extend(_live_asserts_walk(path))
        second.extend(_live_asserts_descent(path))
    return len(first), len(second), files_first, files_second


def test_живые_высказывания_заперты_двумя_независимыми_счётами_145() -> None:
    """Ровно одно написание живой пробы, и оно держится двумя независимыми счётами.

    Живое высказывание — `ast.Assert`, у которого проверяемое выражение не литерал
    `True` (оглушённое до `True` утверждение — это отсутствующее утверждение). Второй
    держатель — закрытый реестр имён помощников: снять счёт из тела нельзя, не тронув
    реестр, а сам реестр держится суммой строк таблицы границ.
    """
    helpers = _helper_defs_145()
    assert set(helpers) == set(
        HELPER_REGISTRY_145
    ), f"помощники счёта объявлены в одном месте: {sorted(helpers)}"
    unregistered = sorted(
        node.name
        for node in ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__).body
        if isinstance(node, ast.FunctionDef)
        and node.name.startswith("_")
        and any(node.name.startswith(prefix) for prefix in HELPER_SCAN_DOMAIN_145)
        and node.name not in set(HELPER_REGISTRY_145)
    )
    assert (
        not unregistered
    ), f"помощник счёта вне закрытого перечня (переименование прячет счёт): {unregistered}"
    assert (
        len(set(ASSERT_COUNTER_HELPERS_145)) == MIN_LIVE_ASSERT_COUNTS_145
    ), f"независимых реализаций счёта заперто знаком равенства: {MIN_LIVE_ASSERT_COUNTS_145}"
    walker, descent = helpers[ASSERT_COUNTER_HELPERS_145[0]], helpers[ASSERT_COUNTER_HELPERS_145[1]]
    assert not any(
        isinstance(child, ast.Attribute) and child.attr == "walk"
        for child in ast.iter_child_nodes(descent)
        for _ in (0,)
    ), "второй счёт не вправе звать `ast.walk` — иначе он становится копией первого"
    assert any(
        isinstance(child, ast.Attribute) and child.attr == "walk" for child in ast.walk(walker)
    ), "первый счёт обязан строиться на `ast.walk`, иначе пара счётов теряет основу"
    for helper in (walker, descent):
        marks = [
            child
            for child in ast.walk(helper)
            if isinstance(child, ast.ClassDef)
            or (isinstance(child, ast.Name) and child.id == "ClassDef")
        ]
        assert not marks, (
            f"{helper.name}: «живое» высказывание — только `ast.Assert`, классы и "
            "выражения-литералы в состав живого высказывания не входят"
        )
    calls_gate = _call_names(walker)
    assert not (
        {"_live_asserts_descent", "_offline_live_counts"} & calls_gate
    ), "первый счёт не вправе звать второй или посредника: счётцы обязаны быть независимыми"
    inner_calls = _call_names(helpers["_offline_live_counts"])
    assert set(ASSERT_COUNTER_HELPERS_145) <= inner_calls, (
        "оффлайн-половину считают оба обхода: снятие любого красит этот же контроль: "
        + ", ".join(sorted(inner_calls))
    )
    gate_first = sorted(_live_asserts_walk(__file__))
    gate_second = sorted(_live_asserts_descent(__file__))
    assert (
        gate_first == gate_second
    ), f"счёта живых высказываний самого гейта разошлись: {len(gate_first)} и {len(gate_second)}"
    assert len(gate_first) == MIN_GATE_LIVE_ASSERTS_145, (
        f"живых высказываний гейта заперто знаком равенства: {MIN_GATE_LIVE_ASSERTS_145}, "
        f"замер — {len(gate_first)}"
    )
    total_first, total_second, files_first, files_second = _offline_live_counts()
    assert (
        total_first == total_second
    ), f"счёта живых высказываний оффлайн-половины разошлись: {total_first} и {total_second}"
    assert tuple(files_first) == OFFLINE_SLICE_FILES_145, (
        "оффлайн-половина счёта — закрытый перечень файлов среза: " + ", ".join(files_first)
    )
    assert (
        tuple(files_second) == OFFLINE_SLICE_FILES_145
    ), f"второй счёт обязан идти по тем же файлам: {', '.join(files_second)}"
    assert len(files_first) == MIN_OFFLINE_SLICE_FILES_145, (
        f"файлов оффлайн-половины заперто знаком равенства: {MIN_OFFLINE_SLICE_FILES_145}, "
        f"замер — {len(files_first)}"
    )
    assert total_first == MIN_OFFLINE_LIVE_ASSERTS_145, (
        f"живых высказываний оффлайн-половины заперто знаком равенства: "
        f"{MIN_OFFLINE_LIVE_ASSERTS_145}, замер — {total_first}"
    )


def test_проверки_без_высказываний_заперты_реестром_имён_и_числом_операторов_145() -> None:
    """Каждая проверка гейта содержит высказывание, и её имя названо реестром.

    У проверки без `assert` имена держателей не перечисляются — иначе список
    переживал бы собственное снятие. Проверка обязана быть живым держателем, и
    держателей считают двумя обходами, объявленными в одном месте.
    """
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    top_defs = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    names_walk: dict[str, int] = {
        node.name: sum(isinstance(child, ast.Assert) for child in ast.walk(node))
        for node in top_defs
        if node.name.startswith("test_")
    }
    names_descent: dict[str, int] = {
        node.name: sum(isinstance(child, ast.Assert) for child in _iter_descent(node))
        for node in _test_defs_descent(__file__)
    }
    assert names_walk == names_descent, (
        "два счёта высказываний по проверкам разошлись: "
        + ", ".join(
            f"{name}: {names_walk.get(name)} и {names_descent.get(name)}"
            for name in set(names_walk) ^ set(names_descent)
        )
    )
    helpers = _helper_defs_145()
    assert set(HOLDER_COUNTER_HELPERS_145) <= set(
        helpers
    ), "оба обхода, которыми считаются держатели, обязаны быть объявлены в одном месте"
    assert len(set(HOLDER_COUNTER_HELPERS_145)) == MIN_HOLDER_COUNTS_145, (
        f"независимых реализаций счёта держателей заперто знаком равенства: "
        f"{MIN_HOLDER_COUNTS_145}"
    )
    for helper in HOLDER_COUNTER_HELPERS_145:
        assert not any(
            isinstance(child, ast.Attribute) and child.attr == "walk"
            for child in ast.walk(helpers[helper])
        ), f"{helper} не вправе звать `ast.walk` — иначе второй счёт становится копией первого"
    holders = sorted(name for name, count in names_walk.items() if count == 0)
    assert not holders, f"проверки без высказываний не вправе оставаться без держателей: {holders}"
    assert len(names_walk) == MIN_ASSERT_HOLDER_NAMES_145, (
        f"проверок-держателей заперто знаком равенства: {MIN_ASSERT_HOLDER_NAMES_145}, "
        f"замер — {len(names_walk)}"
    )
    registry = dict(HOLDING_TESTS_145)
    assert set(registry) == set(names_walk), "состав держателей расходятся с деревом: " + ", ".join(
        sorted(set(registry) ^ set(names_walk))
    )
    bodies = {node.name: len(node.body) for node in top_defs if node.name in names_walk}
    for name, planned in registry.items():
        assert bodies[name] == planned, (
            f"операторов верхнего уровня в держателе {name} расходятся с реестром: "
            f"{bodies[name]} против {planned}"
        )
    statements = sum(len(node.body) for node in top_defs if node.name in names_walk)
    assert sum(registry.values()) == statements, (
        f"сумма реестра держателей расходится с деревом: "
        f"{sum(registry.values())} против {statements}"
    )
    assert statements == MIN_ASSERT_HOLDER_STATEMENTS_145, (
        f"операторов верхнего уровня в проверках-держателях заперто знаком равенства: "
        f"{MIN_ASSERT_HOLDER_STATEMENTS_145}, замер — {statements}"
    )
    tokens = [token for token in ASSERT_HOLDER_RENAME_TOKENS_145 if len(token) > 1]
    assert len(tokens) == len(set(tokens)) == MAX_ASSERT_HOLDER_RENAME_TOKENS_145, (
        "переименовать проверку нельзя, не тронув состав держателей: имена держателей "
        "содержат только служебные подстроки перечня"
    )
    for name in names_walk:
        assert any(
            token in name for token in tokens
        ), f"имя держателя {name} названо вне перечня служебных подстрок"


def _iter_descent(node: ast.AST) -> list[ast.AST]:
    seen: list[ast.AST] = []
    stack: list[ast.AST] = [node]
    while stack:
        current = stack.pop()
        seen.append(current)
        for child in ast.iter_child_nodes(current):
            stack.append(child)
    return seen


def _bare_word_returns_145(file_name: str, words: tuple[str, ...]) -> set[str]:
    """Возвраты слова вердикта целиком: `return DEDUP_SUPPRESSED`. Ветвь, вернувшая
    слово, обязана быть названа реестром производителей: сверка одних имён слов в
    тексте модуля снятую ветвь не замечает."""
    out: set[str] = set()
    for node in ast.walk(_module_tree(file_name)):
        if (
            isinstance(node, ast.Return)
            and isinstance(node.value, ast.Name)
            and node.value.id in words
        ):
            out.add(node.value.id)
    return out


def _record_word_flows_145(
    file_name: str, function_names: tuple[str, ...]
) -> tuple[set[str], set[str]]:
    """Как слово вердикта попадает в ответ трима: присваивание локальной переменной
    и `verdict=` замороженного ряда `BacklogTrim` в `return`. Выбор вердикта обязан
    стоять до обращения к записи, а снятая охрана допустимых вердиктов обязана красить
    эти два счёта и число их употреблений, а не только перечни слов."""
    assigned: set[str] = set()
    records: set[str] = set()
    tree = _module_tree(file_name)
    for definition in tree.body:
        if not isinstance(definition, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if definition.name not in function_names:
            continue
        for node in ast.walk(definition):
            if (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Name)
                and node.value.id.startswith("TRIM_")
            ):
                assigned.add(node.value.id)
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
                call_name = (
                    node.value.func.id
                    if isinstance(node.value.func, ast.Name)
                    else getattr(node.value.func, "attr", "")
                )
                if call_name == "BacklogTrim":
                    records.update(
                        keyword.value.id
                        for keyword in node.value.keywords
                        if keyword.arg == "verdict" and isinstance(keyword.value, ast.Name)
                    )
    return assigned, records


def test_слова_вердиктов_дедупа_и_трима_заперты_значениями_и_производителями_145() -> None:
    """Значение слова вердикта равно его имени, и каждое слово возвращает ветвью носителя.

    Слово вердикта — строка ответа, поэтому реестр держит и значение (`value == name`),
    и производителя: имя вне грамматики вердиктов не появляется, а снятое возвращаемое
    имя красит реестр производителей, а не молчит.
    """
    names: list[str] = []
    declared_values = dict(VERDICT_WORD_VALUES_145)
    assert len(declared_values) == len(
        VERDICT_WORD_VALUES_145
    ), "имя слова вердикта обязано встречаться в перечне значений один раз"
    for module_name, words in VERDICT_MODULES_145:
        module = {"dedup.py": dedup_mod, "policy.py": policy_mod}[module_name]
        for word in words:
            value = getattr(module, word)
            assert isinstance(value, str), f"{module_name}: {word} обязано быть строкой"
            assert (
                word in declared_values
            ), f"{module_name}: слово вердикта {word} вне закрытого перечня значений"
            assert value == declared_values[word], (
                f"{module_name}: значение {word} обязано быть {declared_values[word]!r}, "
                f"замер — {value!r}"
            )
            names.append(word)
    assert set(declared_values) == set(names), (
        "перечень значений слов вердиктов разошёлся с составом слов: "
        + ", ".join(sorted(set(declared_values) ^ set(names)))
    )
    assert len(names) == len(set(names)) == MIN_VERDICT_WORDS_145, (
        f"слов вердиктов дедупа и трима заперто знаком равенства: {MIN_VERDICT_WORDS_145}, "
        f"замер — {len(set(names))}"
    )
    uses: set[tuple[str, str, str]] = set()
    all_words = set(DEDUP_VERDICT_WORDS_145 + POLICY_VERDICT_WORDS_145)
    for file_name, function_names in VERDICT_FUNCTIONS_145:
        tree = _module_tree(file_name)
        for definition in tree.body:
            if not isinstance(definition, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if definition.name not in function_names:
                continue
            for child in ast.walk(definition):
                if isinstance(child, ast.Name) and child.id in all_words:
                    uses.add((file_name, definition.name, child.id))
    assert uses == set(VERDICT_PRODUCERS_145), (
        "слово вердикта обязан употреблять названный модуль и названная ветвь носителя: "
        + ", ".join(sorted(".".join(entry) for entry in uses ^ set(VERDICT_PRODUCERS_145)))
    )
    assert len(uses) == MIN_VERDICT_PRODUCERS_145, (
        f"производителей слов вердиктов заперто знаком равенства: {MIN_VERDICT_PRODUCERS_145}, "
        f"замер — {len(uses)}"
    )
    # дедуп произносит слово целиком в `return`; трим выбирает вердикт
    # присваиванием и публикует замороженный ряд `BacklogTrim`, чей `__post_init__`
    # перепроверяет вердикт по `TRIM_VERDICTS`. Второго ответа у слоя нет.
    bare = _bare_word_returns_145("dedup.py", DEDUP_VERDICT_WORDS_145)
    assert bare == set(DEDUP_VERDICT_WORDS_145), (
        "вердикт дедупа обязан возвращаться именем целиком, замер — " + ", ".join(sorted(bare))
    )
    assigned, records = _record_word_flows_145("policy.py", ("trim_backlog",))
    assert assigned == {"TRIM_TRIMMED", "TRIM_OVER_CAP_KEPT"}, (
        "вердикты сброса трим обязан выбирать присваиванием локальной переменной: "
        + ", ".join(sorted(assigned))
    )
    assert records == {"TRIM_KEPT", "verdict"}, (
        "вердикт входит в замороженный ряд двумя названными формами: прямо именем слова "
        "«очередь не переполнена» и выбранной локальной переменной `verdict`; третий "
        "способ — находка: " + ", ".join(sorted(records))
    )
    assert "TRIM_KEPT" in records, (
        "прямая форма вердикта «очередь не переполнена» обязана сохраняться: иначе "
        "единственным путём остаётся переменная, выбранная после подсчёта"
    )
    guards = [
        node
        for node in ast.walk(_module_tree("policy.py"))
        if isinstance(node, ast.Compare)
        and any(
            isinstance(item, ast.Name) and item.id == "TRIM_VERDICTS"
            for item in (node.left, *node.comparators)
        )
    ]
    assert len(guards) == MIN_TRIM_GUARD_USES_145, (
        "перепроверка вердикта замороженным рядом обязана быть одной точкой: "
        f"{len(guards)} против {MIN_TRIM_GUARD_USES_145}"
    )
    tallies = {word: sum(1 for entry in uses if entry[2] == word) for word in all_words}
    assert sum(tallies.values()) == MIN_VERDICT_PRODUCERS_145, (
        f"пар «производитель \u2192 слово вердикта» заперто знаком равенства: "
        f"{MIN_VERDICT_PRODUCERS_145}, замер — {sum(tallies.values())}"
    )
    unproduced = {word for word, count in tallies.items() if not count}
    assert (
        len(unproduced) == MAX_VERDICT_UNPRODUCED_145
    ), f"слово вердикта не употребляется ни одной ветвью: {sorted(unproduced)}"


def test_свои_счётчики_гейта_имеют_внешнего_свидетеля_145() -> None:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    defs_walk = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    ]
    defs_descent = _test_defs_descent(__file__)
    assert sorted(node.name for node in defs_walk) == sorted(
        node.name for node in defs_descent
    ), "счёта проверок гейта разошлись"
    pairs: set[tuple[str, str]] = set()
    for floor in (
        "MIN_GATE_CHECKS_144",
        "MIN_OFFLINE_TEST_DEFS_144",
        "MIN_OFFLINE_ASSERTS_144",
    ):
        for node in defs_walk:
            if any(isinstance(child, ast.Name) and child.id == floor for child in ast.walk(node)):
                pairs.add((floor, node.name))
    assert pairs == set(SELF_WITNESS_PAIRS_145), (
        "у собственного счётчика гейта нет внешнего свидетеля или появился новый: "
        + ", ".join(sorted(".".join(p) for p in pairs ^ set(SELF_WITNESS_PAIRS_145)))
    )
    assert len(SELF_WITNESS_PAIRS_145) == MIN_SELF_WITNESS_PAIRS_145


def _floor_declared_145() -> dict[str, int | str]:
    """Второй счёт границ среза: объявления верхнего уровня из дерева гейта."""
    out: dict[str, int | str] = {}
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    for node in tree.body:
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Constant):
            continue
        value = node.value.value
        if not isinstance(value, int | str) or isinstance(value, bool):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id.endswith("_145"):
                out[target.id] = value
    return out


def _floor_doc_rows_147() -> dict[str, str]:
    """Клетка «значение границы» ищется именованной раскладкой строки таблицы.

    Прежний разбор брал клетки по подстрочным номерам: подмена `row[1]` на `row[2]`
    превращала сверку в `row[2] != row[2]`, расхождение не находилось никогда, а
    контроль оставался формально живым (названные ряды `B0053` и `K0318`, приём
    `ADR-136`). Имя строки обязано совпасть с границей среза, иначе строка в отчёт не
    попадает и красит фантомную половину сверки.
    """
    rows: dict[str, str] = {}
    for path in ADR_TABLE_NAMES_145:
        text = (ROOT / path).read_text(encoding="utf-8")
        for line in text.splitlines():
            if not line.startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) < MIN_FLOOR_TABLE_CELLS_145:
                continue
            name = cells[0].strip("`")
            if not re.fullmatch(r"(?:MIN|MAX)_[A-Z0-9_]+_145", name):
                continue
            assert name not in rows, f"строка границы в таблице оформления дублируется: {name}"
            rows[name] = cells[1]
    return rows


def _floor_report_147(
    gate_values: dict[str, object],
    declared: dict[str, int | str],
    doc_rows: dict[str, str],
    registry: tuple[str, ...],
) -> list[tuple[str, str, str]]:
    """Отчёт по каждой строке таблицы: имя, клетка оформления, константа гейта.

    Третий счёт — `_floor_declared_145` (обход объявлений самого файла): пара
    «namespace против дерева» проверяется до доклада, а не внутри текстового
    сравнения, поэтому перевёрнутый знак фильтра имён не оставляет пустую половину
    незамеченной (приём `ADR-136`).
    """
    report: list[tuple[str, str, str]] = []
    for name in registry:
        gate_value = gate_values[name]
        declared_value = declared[name]
        assert str(declared_value) == str(gate_value), (
            f"граница {name}: дерево объявлений называет {declared_value}, "
            f"namespace гейта — {gate_value}"
        )
        report.append((name, doc_rows[name], str(gate_value)))
    return report


def _floor_matches_147(report: list[tuple[str, str, str]]) -> int:
    """Сколько клеток оформления совпало с константой — положительный второй счёт."""
    return sum(1 for _name, doc_value, gate_value in report if doc_value == gate_value)


def _floor_divergences_147(report: list[tuple[str, str, str]]) -> list[str]:
    """Расхождения называются именованной парой полей, а не числовыми индексами."""
    return [
        f"{name}: оформление называет {doc_value}, гейт — {gate_value}"
        for name, doc_value, gate_value in report
        if doc_value != gate_value
    ]


def test_таблицы_границ_ADR_145_читаются_из_констант_гейта_в_обе_стороны_145() -> None:
    gate_values: dict[str, object] = {
        name: value
        for name, value in globals().items()
        if name.endswith("_145") and isinstance(value, int | str) and not isinstance(value, bool)
    }
    declared = _floor_declared_145()
    assert (
        sorted(gate_values) == sorted(declared)
    ), f"границ среза два счёта видят по-разному: {len(gate_values)} в namespace и {len(declared)} в дереве"
    integers = {name for name, value in gate_values.items() if isinstance(value, int)}
    assert len(integers) == MIN_GATE_FLOOR_VALUES_145, (
        f"целых границ среза в namespace гейта заперто знаком равенства: "
        f"{MIN_GATE_FLOOR_VALUES_145}, замер — {len(integers)}"
    )
    registry = LIVE_ASSERT_FLOOR_ROWS_145 + HOLDER_FLOOR_ROWS_145
    assert (
        len(registry) == len(set(registry))
    ), "составы строк таблицы границ не вправе пересекаться: иначе снятие одного держателя красит только половину"
    assert len(set(registry)) == MIN_LIVE_ASSERT_FLOOR_ROWS_145 + MIN_HOLDER_FLOOR_ROWS_145, (
        f"строк таблицы границ заперто знаком равенства: "
        f"{MIN_LIVE_ASSERT_FLOOR_ROWS_145 + MIN_HOLDER_FLOOR_ROWS_145}"
    )
    for name in registry:
        assert name in gate_values, f"имя границы пропало из гейта: {name}"
        assert name in declared, f"имя границы пропало из дерева гейта: {name}"

    doc_rows = _floor_doc_rows_147()
    unlisted = sorted(set(doc_rows) - set(registry))
    phantom = sorted(set(registry) - set(doc_rows))
    assert not unlisted, f"строка таблицы границ вне закрытого реестра имён: {unlisted}"
    assert not phantom, f"граница реестра не вошла в таблицу оформления: {phantom}"
    assert len(doc_rows) == len(
        registry
    ), f"строк в таблице оформления {len(doc_rows)}, реестр — {len(registry)}"
    report = _floor_report_147(gate_values, declared, doc_rows, registry)
    report_fields = {len(row) for row in report}
    assert report_fields == {MIN_FLOOR_REPORT_FIELDS_145}, (
        "доклад обязан называть три именованные клетки — имя границы, значение оформления "
        f"и значение константы гейта: {sorted(report_fields)}"
    )
    matches = _floor_matches_147(report)
    assert matches == MIN_FLOOR_DOC_MATCHES_145, (
        f"клеток оформления, совпавших с константой гейта, заперто знаком равенства: "
        f"{MIN_FLOOR_DOC_MATCHES_145}, совпало — {matches}"
    )
    divergences = _floor_divergences_147(report)
    assert not divergences, "; ".join(divergences)


def test_оффлайн_половины_ведут_число_вызовов_отказа_145() -> None:
    """Оффлайн-половины ведут закрытый реестр «файл → вызовы отказа» двумя счётами.

    Проба, свёрнутая к `assert True` или к `pass`, не меняет ни числа проверок, ни
    числа утверждений, поэтому снятая проба отказа проходила молча (ряды рода `T`
    точечной съёмки, приём `I20009` `ADR-131`). Держатель — число обращений к глаголу
    отказа в каждом файле оффлайн-половины: снятая проба снижает его, а снятый реестр
    красит гейт знаком равенства.
    """
    assert len(OFFLINE_RAISES_BY_FILE_145) == MIN_OFFLINE_RAISE_MAP_ROWS_145, (
        f"строк реестра «файл → вызовы отказа» заперто знаком равенства: "
        f"{MIN_OFFLINE_RAISE_MAP_ROWS_145}, в реестре — {len(OFFLINE_RAISES_BY_FILE_145)}"
    )
    assert (
        tuple(name for name, _ in OFFLINE_RAISES_BY_FILE_145) == OFFLINE_SLICE_FILES_145
    ), "реестр обязан называть ровно файлы оффлайн-половины закрытого перечня"
    assert len(set(OFFLINE_RAISE_COUNT_HELPERS_145)) == MIN_OFFLINE_RAISE_COUNTS_145, (
        f"независимых реализаций счёта вызовов отказа заперто знаком равенства: "
        f"{MIN_OFFLINE_RAISE_COUNTS_145}"
    )
    walker = _helper_defs_145()[OFFLINE_RAISE_COUNT_HELPERS_145[0]]
    descent = _helper_defs_145()[OFFLINE_RAISE_COUNT_HELPERS_145[1]]
    assert any(
        isinstance(child, ast.Attribute) and child.attr == "walk" for child in ast.walk(walker)
    ), "первый счёт вызовов отказа обязан строиться на `ast.walk`, иначе пара счётов теряет основу"
    assert not (
        {"_offline_raises_descent", "_offline_live_counts"} & _call_names(walker)
    ), "первый счёт не вправе звать второй или посредника: счётцы обязаны быть независимыми"
    assert not any(
        isinstance(child, ast.Attribute) and child.attr == "walk"
        for child in ast.iter_child_nodes(descent)
    ), "второй счёт вызовов отказа не вправе звать `ast.walk` — иначе он становится копией первого"
    first = {name: _offline_raises_walk(name) for name in OFFLINE_SLICE_FILES_145}
    second = {name: _offline_raises_descent(name) for name in OFFLINE_SLICE_FILES_145}
    assert first == second, "два независимых счёта вызовов отказа разошлись: " + "; ".join(
        f"{name}: {first[name]} и {second[name]}" for name in first if first[name] != second[name]
    )
    assert first == dict(OFFLINE_RAISES_BY_FILE_145), (
        "реестр вызовов отказа обязан совпасть с деревом: "
        + "; ".join(
            f"{name}: {first[name]} и {dict(OFFLINE_RAISES_BY_FILE_145).get(name)}"
            for name in first
            if first[name] != dict(OFFLINE_RAISES_BY_FILE_145).get(name)
        )
    )
    total = sum(first.values())
    assert total == MIN_OFFLINE_RAISES_145, (
        f"вызовов отказа в оффлайн-половинах заперто знаком равенства: {MIN_OFFLINE_RAISES_145}, "
        f"замер — {total}"
    )


def test_живые_операторы_гейта_заперты_реестром_двумя_счётами_145() -> None:
    """У каждой функции гейта закрытое число мест в теле: тело нельзя свести к `pass`.

    Помощник, сведённый к `pass`, оставлял держателя зелёным: цикл не исполнялся, а
    красноту держало единственное сравнение (находка `ADR-136` «второй счёт сравнений
    полов», приём `I20009` `ADR-131`). Держатель — число мест в каждой функции гейта,
    запертое реестром и знакомым равенством по обоим счётам и по сумме.
    """
    first = _live_stmt_map_walk(__file__)
    second = _live_stmt_map_descent(__file__)
    assert first == second, "два независимых счёта мест в функциях гейта разошлись: " + "; ".join(
        f"{name}: {first.get(name)} и {second.get(name)}"
        for name in set(first) ^ set(second)
        or {name for name in set(first) & set(second) if first[name] != second[name]}
    )
    assert (
        len(set(LIVE_STMT_COUNT_HELPERS_145)) == MIN_LIVE_STMT_COUNTS_145
    ), f"независимых реализаций счёта мест заперто знаком равенства: {MIN_LIVE_STMT_COUNTS_145}"
    for helper in LIVE_STMT_COUNT_HELPERS_145[1:]:
        assert not any(
            isinstance(child, ast.Attribute) and child.attr == "walk"
            for child in ast.walk(_helper_defs_145()[helper])
        ), f"{helper} не вправе звать `ast.walk` — иначе второй счёт становится копией первого"
    registry = dict(LIVE_STATEMENTS_BY_FUNCTION_145)
    assert len(registry) == MIN_LIVE_STATEMENT_FUNCTIONS_145, (
        f"функций гейта в реестре заперто знаком равенства: {MIN_LIVE_STATEMENT_FUNCTIONS_145}, "
        f"в реестре — {len(registry)}"
    )
    assert sorted(first) == sorted(registry), (
        "состав функций реестра расходится с деревом: "
        + ", ".join(sorted(set(first) ^ set(registry)))
    )
    assert first == registry, (
        "число мест в функциях гейта обязано совпасть с реестром: "
        + "; ".join(
            f"{name}: {first[name]} и {registry[name]}"
            for name in sorted(set(first) & set(registry))
            if first[name] != registry[name]
        )
    )
    statements = sum(first.values())
    assert statements == MIN_LIVE_STATEMENTS_TOTAL_145, (
        f"мест в функциях гейта заперто знаком равенства: {MIN_LIVE_STATEMENTS_TOTAL_145}, "
        f"замер — {statements}"
    )


def _compare_etalon_divergences_147(writings: list[str], etalon: list[str]) -> list[str]:
    """Расхождения эталона с деревом — поимённо, двумя половинами, без единого `^`.

    Прежнее `first == sorted(etalon)` держалось одним знаком внутри измеряемой
    проверки: переведённый в `!=` ряд оставался зелёным (названный ряд `K0274`).
    Расхождение называется словами «вне эталона» и «вне дерева» помощником вне
    измеряемой области, а совпадение мерится вторым положительным счётом
    (приёмы `ADR-137` и `ADR-136`).
    """
    return [f"вне эталона: {writing}" for writing in writings if writing not in etalon] + [
        f"вне дерева: {writing}" for writing in etalon if writing not in writings
    ]


def _compare_etalon_matchings_147(writings: list[str], etalon: list[str]) -> int:
    """Сколько начертаний дерева вошло в эталон — положительный второй счёт."""
    return sum(1 for writing in writings if writing in etalon)


def test_начертания_сравнений_счётцев_заперты_эталоном_двумя_счётами_145() -> None:
    """Сравнения двух счётцев заперты эталоном начертаний: снятое сравнение видно.

    Держатель «смягчённых сравнений нет» оставался зелёным, когда единственное
    сравнение пропадало из его тела, а не меняло знак (находка `ADR-136`). Начертания
    сравнений внутри двух проверок-счётцев сверяются закрытым эталоном двумя
    независимыми счётами, а их число и состав держателей — знаком равенства.
    """
    assert len(COMPARE_WRITING_TESTS_145) == MIN_COMPARE_WRITING_TESTS_145, (
        f"проверок-счётцев с запертыми сравнениями заперто знаком равенства: "
        f"{MIN_COMPARE_WRITING_TESTS_145}, в реестре — {len(COMPARE_WRITING_TESTS_145)}"
    )
    names = frozenset(COMPARE_WRITING_TESTS_145)
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    defined = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    assert names <= defined, "проверка-счётчик названа реестром, но не объявлена: " + ", ".join(
        sorted(names - defined)
    )
    first = _compare_writings_walk(__file__, names)
    second = _compare_writings_descent(__file__, names)
    assert first == second, "два независимых счёта начертаний сравнений разошлись"
    assert len(set(COMPARE_WRITING_HELPERS_145)) == MIN_COMPARE_WRITING_COUNTS_145, (
        f"независимых реализаций счёта начертаний заперто знаком равенства: "
        f"{MIN_COMPARE_WRITING_COUNTS_145}"
    )
    for helper in COMPARE_WRITING_HELPERS_145[1:]:
        assert not any(
            isinstance(child, ast.Attribute) and child.attr == "walk"
            for child in ast.walk(_helper_defs_145()[helper])
        ), f"{helper} не вправе звать `ast.walk` — иначе второй счёт становится копией первого"
    etalon = list(COMPARE_WRITING_ETALON_145)
    assert len(etalon) == MIN_COMPARE_WRITINGS_145, (
        f"начертаний сравнений в эталоне заперто знаком равенства: {MIN_COMPARE_WRITINGS_145}, "
        f"в эталоне — {len(etalon)}"
    )
    divergences = _compare_etalon_divergences_147(first, etalon)
    assert not divergences, "эталон начертаний сравнений обязан совпасть с деревом: " + "; ".join(
        divergences
    )
    matchings = _compare_etalon_matchings_147(first, etalon)
    assert matchings == MIN_COMPARE_MATCHINGS_145, (
        f"начертаний дерева, вошедших в эталон, заперто знаком равенства: "
        f"{MIN_COMPARE_MATCHINGS_145}, совпало — {matchings}"
    )
