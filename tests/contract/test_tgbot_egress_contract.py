"""Гейт `ADR-103`: схема SOCKS-прокси в закреплённом `httpx` и адресная адресация CONNECT.

Проверяется структура носителя, а не сеть: написания схем в слое сборки URL, закрытое
трио измеренной связки в замке поставки, отметки ранбука и имена поведенческих проб.
Основание среза — находка окна 2026-12-15 (`docs/acceptance/t-704-window-2026-12-15-*`):
закреплённый `httpx 0.27.2` отвергает `socks5h` ещё до сетевого обращения.
"""

from __future__ import annotations

import ast
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[2]
CONFIG_PATH = REPO / "packages" / "common" / "config.py"
RUNBOOK_PATH = REPO / "docs" / "runbook" / "telegram-egress-proxy.md"
TRANSPORT_TEST_PATH = REPO / "tests" / "unit" / "test_tgbot_transport.py"
LOCK_PATH = REPO / "requirements.lock"

#: Закрытое трио связки, на которой измерена адресная адресация SOCKS (`ADR-103`).
#: Подъём любой из трёх версий без пересъёмки замера красит CI — проверка обязана
#: пересниматься вместе с замком (`ADR-077`), а не молча переживать смену библиотек.
MEASURED_COMBINATION: tuple[str, ...] = ("httpx==0.27.2", "httpcore==1.0.9", "socksio==1.0.0")

#: Поведенческие половины, заведённые срезом; выпадение любой красит гейт.
PROBE_TEST_NAMES: tuple[str, ...] = (
    "test_схема_прокси_принимается_закреплённым_httpx",
    "test_имя_цели_уходит_прокси_адресом_без_локального_резолва",
)
MIN_TRANSPORT_TESTS = 11

#: Ранбук обязан называть оба написания и основание различия.
RUNBOOK_MARKERS: tuple[str, ...] = ("ADR-103", "socks5h://", "socks5://")

#: Отметка основания в документации точки сборки URL.
DOCSTRING_MARKER = "ADR-103"


def _tree() -> ast.Module:
    return ast.parse(CONFIG_PATH.read_text(encoding="utf-8"))


def _tg_proxy_url_function(tree: ast.Module) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "tg_proxy_url":
            return node
    raise AssertionError("функция tg_proxy_url пропала из носителя")


def test_носитель_строит_только_sock5_и_не_строит_sock5h() -> None:
    """Обе ветви `tg_proxy_url` возвращают `socks5://`; `socks5h://` в носителе сборки — отказ."""
    fn = _tg_proxy_url_function(_tree())
    returns = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
    built_prefixes: list[str] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert (
                "socks5h://" not in node.value
            ), "носитель сборки URL вновь строит socks5h — закрепленный httpx это отвергает"
            if node.value.startswith("socks5://"):
                built_prefixes.append(node.value)
    assert len(returns) == 3, "у tg_proxy_url три возврата: direct и две формы SOCKS"
    assert (
        len(built_prefixes) == 2
    ), "обе ветви SOCKS обязаны собирать f-string с префиксом socks5:// одной константой"


def test_документация_точки_сборки_называет_основание() -> None:
    """Докстрока `tg_proxy_url` обязана называть `ADR-103` — иначе следующая правка
    не найдёт, почему здесь написано без буквы `h`."""
    fn = _tg_proxy_url_function(_tree())
    doc = ast.get_docstring(fn) or ""
    assert DOCSTRING_MARKER in doc


def test_закрытое_трио_измеренной_связки_в_замке_поставки() -> None:
    """Замок обязан держать именно измеренную связку; расхождение красит гейт, и
    поднимать версию можно только вместе с пересъёмкой замера `ADR-103`."""
    lock = LOCK_PATH.read_text(encoding="utf-8")
    for pin in MEASURED_COMBINATION:
        assert pin in lock, f"замок более не содержит пин {pin} — замер связки устарел"


def test_ранбук_называет_оба_написания_и_основание() -> None:
    runbook = RUNBOOK_PATH.read_text(encoding="utf-8")
    for marker in RUNBOOK_MARKERS:
        assert marker in runbook, f"ранбук более не называет {marker}"


def test_поведенческие_пробы_названы_и_не_исчезают() -> None:
    """Обе поведенческие половины среза обязаны оставаться в наборе проверок:
    отказ httpx на чужой схеме и адресная адресация CONNECT."""
    source = TRANSPORT_TEST_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    defined = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    for name in PROBE_TEST_NAMES:
        assert name in defined, f"проверка {name} выпала из набора — половина среза исчезла"
    count = sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
    )
    assert (
        count >= MIN_TRANSPORT_TESTS
    ), f"в файле транспорт probes стало меньше {MIN_TRANSPORT_TESTS} — срез нельзя тихонько урезать"
