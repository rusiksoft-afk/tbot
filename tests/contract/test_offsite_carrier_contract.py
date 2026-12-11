"""Контракт переносчика копий на off-site хранилище (`ADR-085`, хвост `T-702`, `TZ` §14.10).

Почему это контракт, а не юнит-тесты переносчика. Половина правил этого среза существует в виде
отсутствия: переносчик **не** читает ключи, **не** удаляет на хранилище, **не** переносит открытый
сегмент WAL, **не** заводит планировщик и **не** считает имена копий сам. Отсутствие не видно ни
`mypy`, ни прогоном на живом дереве: оно проявляется в тот день, когда кто-то добавит «удобное».
Поэтому здесь два рода проверок:

* разборы дерева разбора модуля — что в его тексте нет имён каталога ключей и каталога секретов,
  что набор кодов возврата замкнут и приходит из `scripts/backup_catalog.py`, что удаление возможно
  только в пробе записи, что грамматики имён копий у модуля своей нет;
* поведенческие пробы на подставных каталогах — что именно отвечает переносчик: тоньше ли покрытие,
  уехал ли открытый сегмент, различает ли он «бокового файла нет», «не читается» и «не
  измерялось», бывает ли зелёным несмонтированное хранилище, мерит ли гейт по одной свежайшей
  копии на класс;
* пробы подъёма копии с хранилища (`--tool retrieve`, раздел 15) — что подъём берёт ровно то же
  поднимаемое множество, что и строка гейта, что четыре счёта подъёма измеряются независимо и
  расходятся на подменённом шифртексте сервера, что без счёта «после перемонтажа» подъём не
  зелёный, и что каталог поднятых копий не может попасть ни в перечень копий носителя, ни на само
  хранилище. Это оффлайн-половина проверки «копию с хранилища можно поднять» (`ADR-085` раздел 14,
  ответ заказчика `check_on_host`); живая половина гоняется на площадке в окне обновления.

Отдельного прогона с настоящим `davfs2` здесь не заведено: раннер CI не поднимает WebDAV, а
предмет проверки — разбор таблицы монтирования и факт записи, а не протокол. Живая половина —
шаги job'а `deploy-check` и приёмка хранилища на площадке (`ADR-085` п. 9,
`docs/runbook/offsite-store.md`); здесь проверяется правило, а не канал.
"""

from __future__ import annotations

import ast
import hashlib
import io
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Final, NoReturn, Protocol, cast

import pytest

from tests.paths import ROOT, load_script

MODULE_PATH: Final = ROOT / "scripts" / "offsite_carrier.py"
POLICY_PATH: Final = ROOT / "scripts" / "deploy_policy.py"
HOST_PATH: Final = ROOT / "scripts" / "deploy_check_host.py"
RUNBOOK_PATH: Final = ROOT / "docs" / "runbook" / "offsite-store.md"
ADR_PATH: Final = ROOT / "docs" / "adr" / "ADR-085-offsite-copy-carrier-and-host-gate-row.md"

#: Грамматика слова строки `offsite_store` в тексте ранбука: обратные кавычки и префикс
#: `OFFSITE_ROW_` (`ADR-085` поправка 1).
OFFSITE_ROW_TOKEN_PATTERN: Final = re.compile(r"`(OFFSITE_ROW_[A-Z_]+)`")


oc = load_script("offsite_carrier")
backup_catalog = load_script("backup_catalog")
wal_catalog = load_script("wal_catalog")

#: Имена, которых в модуле не должно быть ни в каких позициях: каталог ключей, каталог секретов
#: площадки, файл ключа шифрования копий, `kek.json`, файл учётных данных `davfs2` и имена самих
#: значений (`ADR-085` п. 2, ответ заказчика `keys_offline_only`). Слово `davfs2` в объяснениях —
#: не нарушение: модуль объясняет, почему этот файл не читает. Нарушением было бы имя пути.
FORBIDDEN_NAMES: Final[tuple[str, ...]] = (
    "/etc/tbot",
    "/etc/davfs2",
    "kek.json",
    "kek",
    "backup_key",
    "telegram_token",
    "ghcr_token",
    "db_password",
    "secrets",
)

#: Импорт, которого в модуле нет по построению: оболочка, пакет приложения и копирование деревьев
#: (`ADR-029` п. 10, `ADR-033`): переносчик исполняется штатным `python3` хоста и не тянет за
#: собой зависимости приложения, а `shutil` — это второй способ переноса, который расходится с
#: первым (атомарность и замер записанного объёма у него другие).
FORBIDDEN_IMPORTS: Final = frozenset({"subprocess", "shutil", "requests", "urllib"})

#: Слова, которыми обязаны быть названы консервативные ветки «род находки вне перечня»
#: (`ADR-085` поправка 1). Каждое слово встречается в тексте отказа ровно одной ветвью, поэтому
#: снятая ветка красит проверку, а не оставляет мягкий уровень недостижимым молча.
OFFSITE_FALLBACK_WORDS: Final[tuple[str, ...]] = (
    "род находки",
    "исход ноги",
    "вне закрытого перечня",
)

#: Минимум слов строки `offsite_store`, запертых своими именами (`ADR-085` поправка 1).
MIN_OFFSITE_ROW_TOKENS: Final = 7

#: Минимум назначений `blocking = True` в разборе строки: davfs-файл, отсутствие монтажа,
#: отказ записи, вердикт предпосылки, исход ноги предпосылки, вердикт вне перечня родов,
#: исход ноги вне перечня родов (`ADR-085` п. 2.6, поправка 1).
MIN_OFFSITE_BLOCKING_ASSIGNMENTS: Final = 7

#: Закрытый перечень абсолютных литералов переносчика: разделитель пути (имя строится сборкой) и
#: таблица монтирования. Любое новое абсолютное начало — правка этого перечня на виду у ревью:
#: путь чужого каталога, записанный литералом, перестаёт быть случайностью (`ADR-085` п. 2).
#: Два абсолютных начала, которые переносчику разрешены: `/` (сравнение разложений каталогов),
#: `/proc/mounts` (признак монтирования) и два местоположения демона `davfs2` — каталог его
#: pid-файлов и каталог процессов (`ADR-085` поправка 2). Ни одно из них не ведёт к ключам и
#: значениям: проверка запрещённых имён покрывает их так же, как остальные литералы, а
#: использование этих двух держится отдельной проверкой — из них только читают.
ALLOWED_ABSOLUTE_LITERALS: Final = frozenset({"/", "/proc", "/proc/mounts", "/var/run/mount.davfs"})

#: Что вообще считается путём: набор знаков пути без пробелов. Строка объяснения, начинающаяся со
#: слэша, путём не считается — иначе текст отказа нельзя было бы процитировать в проверке.
PATH_LITERAL: Final = re.compile(r"/[A-Za-z0-9._/\-]*")

#: Слова, которыми объяснение обязано назвать границу: запрет, о котором модуль молчит, читается как
#: дозволение. Называются именно эти три понятия — ключи, значения и сам отказ их читать.
BOUNDARY_WORDS: Final[tuple[str, ...]] = ("ключ", "секрет", "не читаются")

NOW: Final = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
MOUNTED: Final = (True, "тестовая точка (rehearsal)")


# ─── служебные построители ─────────────────────────────────────────────────────────────────────


def _tree() -> ast.Module:
    return ast.parse(MODULE_PATH.read_text(encoding="utf-8"))


def _constants(tree: ast.Module) -> list[Any]:
    return [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)]


def _enclosing_functions(tree: ast.Module) -> dict[int, str]:
    """`id(node)` → имя ближайшей внешней функции."""
    owner: dict[int, str] = {}

    def visit(node: ast.AST, current: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef):
                visit(child, child.name)
                continue
            owner[id(child)] = current
            visit(child, current)

    visit(tree, "<module>")
    return owner


def _docstring_nodes(tree: ast.Module) -> set[int]:
    """Узлы текстов объяснений: модуля, класса и каждой функции.

    Разделение нужно проверке границы: имя чужого каталога в коде — это доступ, а имя чужого
    каталога в объяснении — это и есть обязанность модуля сказать, чего он не читает.
    """
    nodes: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef):
            continue
        body = getattr(node, "body", [])
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            nodes.add(id(body[0].value))
    return nodes


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass
class Fixture:
    """Подставной носитель копий и подставное off-site хранилище."""

    root: Path
    carrier: Path
    store: Path

    def category(self, category: str) -> Path:
        return self.carrier / category

    def store_category(self, category: str) -> Path:
        return self.store / category


@pytest.fixture
def fix(tmp_path: Path) -> Fixture:
    return Fixture(root=tmp_path, carrier=tmp_path / "carrier", store=tmp_path / "store")


def add_dump(carrier: Path, name: str, payload: bytes) -> None:
    """Тройка копии дампа по грамматике `scripts/backup_catalog.py`."""
    directory = carrier / backup_catalog.CARRIER_DUMPS
    directory.mkdir(parents=True, exist_ok=True)
    cipher = directory / f"{name}.dump.gpg"
    cipher.write_bytes(payload)
    (directory / f"{name}.dump.sha256").write_text(
        f"{_sha(cipher)}  {cipher.name}\n", encoding="utf-8"
    )
    (directory / f"{name}.dump.meta").write_text('{"meta_version": 1}\n', encoding="utf-8")


def add_base(carrier: Path, name: str, payload: bytes) -> None:
    directory = carrier / backup_catalog.CARRIER_BASES
    directory.mkdir(parents=True, exist_ok=True)
    cipher = directory / f"{name}.base.tar.gpg"
    cipher.write_bytes(payload)
    (directory / f"{name}.base.tar.sha256").write_text(
        f"{_sha(cipher)}  {cipher.name}\n", encoding="utf-8"
    )
    (directory / f"{name}.base.tar.meta").write_text('{"meta_version": 1}\n', encoding="utf-8")


def add_wal(carrier: Path, name: str, payload: bytes) -> None:
    directory = carrier / backup_catalog.CARRIER_WAL
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(payload)


def standard_carrier(carrier: Path) -> None:
    """Носитель, который признают обе программы: дампы трёх классов, основа, шифрованные WAL."""
    add_dump(carrier, "tbot-20261207T070000Z-daily", b"ciph-daily-old" * 40)
    add_dump(carrier, "tbot-20261208T072435Z-daily", b"ciph-daily-new" * 60)
    add_dump(carrier, "tbot-20261208T132320Z-pre-deploy", b"ciph-pre-deploy" * 20)
    add_dump(carrier, "tbot-20261206T030000Z-weekly", b"ciph-weekly" * 30)
    add_base(carrier, "tbot-base-20261208T072719Z-full", b"ciph-base" * 90)
    add_wal(carrier, "000000010000000000000001.gpg", b"wal-segment-one" * 30)
    add_wal(carrier, "000000010000000000000002.gpg", b"wal-segment-two" * 50)
    add_wal(carrier, "00000001.history.gpg", b"history-file")


def _no_remount(_target: Path) -> tuple[bool, str]:
    return False, "тест: перемонтаж не исполняется"


def _fake_remount(_target: Path) -> tuple[bool, str]:
    return True, "тест: перемонтировано"


def transfer_run(fixt: Fixture, mounted: tuple[bool, str] = MOUNTED) -> None:
    """Перенести на подставное хранилище и ничего не возвращать.

    Поля доклада нужны двум проверкам — у них вызов `oc.execute` записан прямо: модуль носителя
    загружен файлом, и его типы из теста не видны, а аннотировать возврат «любым типом» здесь
    нечем.
    """
    oc.execute(
        fixt.carrier,
        fixt.store,
        oc.TOOL_TRANSFER,
        now=NOW,
        mounted=mounted,
        remount=_fake_remount,
    )


def _scans(root: Path) -> dict[str, Any]:
    return {scan.label: scan for scan in oc.scan_side(root)}


def _store_dump_sidecars(fixt: Fixture) -> list[Path]:
    return sorted(fixt.store_category(backup_catalog.CARRIER_DUMPS).glob("*.dump.sha256"))


def _store_dump_ciphers(fixt: Fixture) -> list[Path]:
    return sorted(fixt.store_category(backup_catalog.CARRIER_DUMPS).glob("*.dump.gpg"))


# ─── 1. ключи, значения и чужие каталоги ───────────────────────────────────────────────────────


def test_переносчик_не_содержит_путей_к_ключам_и_секретам() -> None:
    """Ни одного абсолютного пути и ни одного имени чужого каталога в тексте модуля (`ADR-085` п. 2).

    Проверка держится текстом модуля, а не доверием к функции: переносчик обязан оперировать только
    носителями, переданными аргументами. Достаточно одного `Path("/etc/tbot/keys")` в файле — и
    «ключи не читаются» становится строкой комментария, а не свойством программы.

    Имена проверяются по константам **кода**: объяснение границы обязано называть запрещённое,
    иначе читатель не узнает, что именно модуль не читает. Поэтому у проверки есть зеркало —
    требование произнести границу в тексте объяснения, а не только промолчать в коде.
    """
    tree = _tree()
    documented = _docstring_nodes(tree)
    code = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in documented
    ]

    absolute = sorted(
        {value for value in code if value.startswith("/") and PATH_LITERAL.fullmatch(value)}
        - ALLOWED_ABSOLUTE_LITERALS
    )
    assert not absolute, f"литералы путей вне закрытого перечня: {absolute}"

    lowered = [value.lower() for value in code]
    hits = sorted({bad for bad in FORBIDDEN_NAMES for value in lowered if bad in value})
    assert not hits, f"имена чужих каталогов и файлов ключей в коде модуля: {hits}"

    prose = "\n".join(
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) in documented
    ).lower()
    missing = [word for word in BOUNDARY_WORDS if word not in prose]
    assert not missing, (
        "объяснение модуля обязано назвать границу словами — какие носители он не читает; "
        f"молчаливый запрет неотличим от молчаливого дозвола; не названо {missing} (`ADR-085` п. 2)"
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            roots = [(node.module or "").split(".")[0]]
        else:
            continue
        bad = [root for root in roots if root in FORBIDDEN_IMPORTS]
        assert not bad, f"модуль импортирует запрещённое: {bad}"

    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"subprocess", "shutil"}, "имена запрещённых модулей в коде"


# ─── 2. коды возврата и вердикты ───────────────────────────────────────────────────────────────


def test_коды_возврата_приходят_из_модуля_носителя_и_без_единицы() -> None:
    """Набор `{0, 2, 3, 4}` замкнут, и держит его одна программа (`ADR-029` п. 8).

    `1` занят `scripts/audit_verify.py`, пятого кода не заводилось. Объяви переносчик свои числа
    литералами — и правка одного набора не красила бы другой: оператор получил бы «успех» там, где
    инструмент целости назвал бы отказ.
    """
    codes = {oc.EXIT_OK, oc.EXIT_USAGE, oc.EXIT_ALERT, oc.EXIT_UNEXPECTED}
    assert codes == {0, 2, 3, 4}, f"набор кодов разошёлся: {sorted(codes)}"
    assert oc.EXIT_ALERT == backup_catalog.EXIT_ALERT
    assert oc.EXIT_USAGE == backup_catalog.EXIT_USAGE
    assert oc.EXIT_UNEXPECTED == backup_catalog.EXIT_UNEXPECTED
    assert oc.EXIT_OK == backup_catalog.EXIT_OK

    tree = _tree()
    declared: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            value: ast.expr | None = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets = [node.target.id]
            value = node.value
        else:
            continue
        names = [name for name in targets if name.startswith("EXIT_")]
        if not names:
            continue
        declared.extend(names)
        assert isinstance(
            value, ast.Attribute
        ), f"{names}: код возврата обязан приходить из модуля носителя, а не из литерала"
        assert isinstance(value.value, ast.Name), f"{names}: код возврата читается не из модуля"
        assert value.value.id == "backup_catalog", f"{names}: числа объявляет не тот модуль"
    assert set(declared) == {"EXIT_OK", "EXIT_USAGE", "EXIT_ALERT", "EXIT_UNEXPECTED"}, declared

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        direct = isinstance(func, ast.Name) and func.id in {"SystemExit", "exit", "quit"}
        via_sys = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "sys"
            and func.attr == "exit"
        )
        if not (direct or via_sys):
            continue
        args = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
        assert all(arg in codes for arg in args), f"выход с кодом вне набора: {args}"


def test_вердикты_замкнуты_и_произносятся_константами() -> None:
    """Набор вердиктов замкнут, и в коде нет их текстовыми литералами.

    Вердикт — машинная строка: её ищут шаги CI и строка гейта (`OFFSITE_ROW_*` — другой набор тех
    же состояний). Литерал вне собственного объявления означал бы, что переименование вердикта
    молча рассинхронит переносчик и гейт, а репетиция красноты перестанет что-либо значит.
    """
    assert set(oc.OFFSITE_VERDICTS) == {
        "OFFSITE_MISSING",
        "OFFSITE_THINNER",
        "OFFSITE_UNVERIFIED",
        "OFFSITE_WRITE_FAILED",
        "OFFSITE_UNMEASURED",
        "OFFSITE_PLAIN_WAL",
    }
    assert len(oc.OFFSITE_VERDICTS) == len(set(oc.OFFSITE_VERDICTS)) == 6
    assert set(oc.ROW_OUTCOMES) == {
        "совпадает",
        "нет_на_хранилище",
        "запись_не_состоялась",
        "хэш_разошёлся",
        "не_переносится",
    }
    assert len({oc.LEG_NO_SIDECAR, oc.LEG_UNREADABLE, oc.LEG_NOT_MEASURED}) == 3
    assert len({oc.SRC_SIDECAR, oc.SRC_COMPUTED}) == 2

    tree = _tree()
    declared_values = {
        node.value.value
        for node in tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        and str(node.value.value).startswith("OFFSITE_")
    }
    declared_nodes = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Constant)
    }
    strays = sorted(
        {
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in declared_values
            and id(node) not in declared_nodes
        }
    )
    assert not strays, f"вердикт произнесён литералом вне объявления: {strays}"

    used = {
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id.startswith(("OFFSITE_", "ROW_", "LEG_", "SRC_"))
    }
    for token in oc.OFFSITE_VERDICTS:
        name = next(n for n in dir(oc) if n.startswith("OFFSITE_") and getattr(oc, n) == token)
        assert name in used, f"вердикт {token} не произносится константой — он мёртвый"


# ─── 3. удаление ───────────────────────────────────────────────────────────────────────────────


def test_на_хранилище_ничего_не_удаляется_кроме_пробы_записи() -> None:
    """Единственное удаление в модуле — снятие файла пробы (`ADR-085` п. 2).

    Лишние и чужие копии на хранилище докладываются числом, именами и объёмом. Удаление на чужом
    носителе — отдельное решение заказчика: off-site существует ровно для случая «локальный
    носитель погиб вместе с машиной», и молча урезать историю там означает «единственная копия
    стала короче».
    """
    tree = _tree()
    owner = _enclosing_functions(tree)
    removers = [
        (owner.get(id(node), "<module>"), node.func.attr)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"unlink", "remove", "rmdir", "removedirs", "rmtree"}
    ]
    assert removers, "проба обязана снимать свой файл: иначе хранилище замусорено"
    offenders = sorted(
        {where for where, _ in removers if where not in {"write_probe", "write_chunks"}}
    )
    assert not offenders, f"удаление вне пробы записи и уборки временного файла: {offenders}"

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "unlink"
            and owner.get(id(node)) == "write_chunks"
        ):
            target = node.func.value
            assert isinstance(target, ast.Name), "снимается не временный файл записи"
            assert target.id.startswith("tmp"), "снимается не временный файл: копия на хранилище"


# ─── 4. грамматику имён берёт у носителя ───────────────────────────────────────────────────────


def test_грамматику_имён_и_категории_берёт_у_модулей_носителя() -> None:
    """Ни одной собственной грамматики имён копий (`ADR-031`: правило в двух местах расходится).

    Последствие здесь конкретное: расхождение двух грамматики означает «перенесли не ту копию» или
    «назвали лишним файл, который ретенция считает копией».
    """
    assert tuple(oc.STORE_DIRS) == tuple(backup_catalog.CARRIER_DIRS)
    assert {
        wal_catalog.KIND_SEGMENT,
        wal_catalog.KIND_BACKUP,
        wal_catalog.KIND_HISTORY,
        wal_catalog.KIND_HISTORY_BACKUP,
        wal_catalog.KIND_LABEL,
    } <= oc.WAL_TRANSFER_KINDS
    assert wal_catalog.KIND_PLAIN not in oc.WAL_TRANSFER_KINDS
    assert wal_catalog.KIND_TMP not in oc.WAL_TRANSFER_KINDS
    assert wal_catalog.KIND_UNKNOWN not in oc.WAL_TRANSFER_KINDS

    tree = _tree()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(alias.name == "re" for alias in node.names):
            raise AssertionError("переносчик завёл собственный разбор имён (модуль `re`)")
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "re":
            raise AssertionError("переносчик завёл собственный разбор имён (модуль `re`)")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
        ):
            raise AssertionError(f"переносчик зовёт `re.{node.func.attr}`")
    grammars = [
        value
        for value in _constants(tree)
        if isinstance(value, str) and ("[0-9a-f]" in value or "{24}" in value)
    ]
    assert not grammars, f"собственная грамматика имён WAL: {grammars}"


# ─── 5. открытый сегмент WAL и незавершённая запись ───────────────────────────────────────────


def test_открытый_сегмент_WAL_не_уезжает_на_хранилище(fix: Fixture) -> None:
    """`<24 hex>` без `.gpg` — нарушение `ADR-029` п. 3 на локальном носителе.

    Вынести такое на off-site — значит завести долговременную копию открытого журнала на чужом
    носителе, то есть умножить утечку там, где её ожидают меньше. Открытый сегмент докладывается
    вердиктом, но не переносится (`ADR-085` п. 4)."""
    standard_carrier(fix.carrier)
    plain = "000000010000000000000003"
    add_wal(fix.carrier, plain, b"plain-wal-leak")

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert oc.OFFSITE_PLAIN_WAL in census.verdicts, census.findings
    assert any(plain in line for line in census.findings), census.findings

    report = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_TRANSFER,
        now=NOW,
        mounted=MOUNTED,
        remount=_fake_remount,
    )
    assert oc.OFFSITE_PLAIN_WAL in report.verdicts, report.findings
    assert not (
        fix.store_category(backup_catalog.CARRIER_WAL) / plain
    ).exists(), "открытый сегмент перенесён на хранилище"
    assert (
        fix.category(backup_catalog.CARRIER_WAL) / plain
    ).exists(), "переносчик изменил локальный носитель"
    assert report.exit_code == oc.EXIT_ALERT


def test_временный_файл_архиватора_тоже_не_переносится(fix: Fixture) -> None:
    """`.tmp.…` — незавершённая запись архиватора: перенести её значит перенести оборванный сегмент."""
    standard_carrier(fix.carrier)
    tmp_name = ".tmp.000000010000000000000004.AAAAAAAA"
    add_wal(fix.carrier, tmp_name, b"inprogress")

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert any(tmp_name in note for note in census.notes), census.notes
    wal_units = [unit.cipher for unit in _scans(fix.carrier)[backup_catalog.CARRIER_WAL].units]
    assert tmp_name not in wal_units

    transfer_run(fix)
    assert not (fix.store_category(backup_catalog.CARRIER_WAL) / tmp_name).exists()
    assert not list(fix.store_category(backup_catalog.CARRIER_WAL).glob(f"{oc.TMP_PREFIX}*"))


# ─── 6. глубина и лишние копии ─────────────────────────────────────────────────────────────────


def test_покрытие_тоньше_локального_отказывается(fix: Fixture) -> None:
    """Глубина off-site не обязана быть тоньше локальной (`ADR-085` п. 4).

    Переносчик не чинит расписание: отказ обязан называть класс, по которому хранилище короче, —
    именно так выглядит пропущенная неделя ручного переноса (`ADR-003`).
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert oc.OFFSITE_THINNER not in census.verdicts, census.findings
    assert oc.OFFSITE_MISSING not in census.verdicts, census.findings

    victim = next(p for p in _store_dump_ciphers(fix) if f"-{backup_catalog.KIND_DAILY}" in p.name)
    stem = victim.name.removesuffix(".dump.gpg")
    for suffix in (".dump.gpg", ".dump.sha256", ".dump.meta"):
        (victim.parent / f"{stem}{suffix}").unlink()

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert oc.OFFSITE_THINNER in census.verdicts, census.notes
    assert any("daily" in line for line in census.findings), census.findings
    assert oc.OFFSITE_MISSING in census.verdicts, census.findings


def test_лишние_копии_на_хранилище_не_вырезаются(fix: Fixture) -> None:
    """Более глубокая история на хранилище — заметка с именами, а не повод удалять (`ADR-085` п. 4)."""
    standard_carrier(fix.carrier)
    transfer_run(fix)
    extra = "tbot-20261101T030000Z-weekly"
    add_dump(fix.store, extra, b"ciph-store-only" * 25)

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert oc.OFFSITE_MISSING not in census.verdicts, census.findings
    assert oc.OFFSITE_THINNER not in census.verdicts, census.findings
    assert any(extra in note for note in census.notes), census.notes

    transfer_run(fix)
    assert (
        fix.store_category(backup_catalog.CARRIER_DUMPS) / f"{extra}.dump.gpg"
    ).exists(), "переносчик удалил лишнюю копию на хранилище"
    again = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_TRANSFER,
        now=NOW,
        mounted=MOUNTED,
        remount=_fake_remount,
    )
    assert again.written_bytes == 0, "переносчик пишет заново то, что уже на хранилище"


# ─── 7. хэши ───────────────────────────────────────────────────────────────────────────────────


def test_режим_report_отвечает_за_наличие_а_не_за_тот_же_шифртекст(fix: Fixture) -> None:
    """Зелёный `report` не есть доказательство «тот же шифртекст» — и обязан это называть.

    Разделение смыслов принципиально: `report` не читает шифртексты, поэтому его зелёный ответ —
    про наличие и размер. Не назови модуль границу отдельной строкой, и «покрытие полное» читают
    как «копии проверены».
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    victim = _store_dump_ciphers(fix)[0]
    size = victim.stat().st_size
    victim.write_bytes(b"X" * size)  # размер тот же: заметен только хэшем

    report = oc.execute(fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED)
    assert oc.OFFSITE_UNVERIFIED not in report.verdicts, report.findings
    assert any("report" in note and "хэш" in note for note in report.notes), report.notes
    assert report.legs == (), "в отчёте считаются хэши: режим отвечает за наличие и размер"

    verify = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert oc.OFFSITE_UNVERIFIED in verify.verdicts, verify.notes
    assert any(leg.outcome == oc.ROW_HASH_DIFFERS for leg in verify.legs), verify.notes


def test_подмена_бокового_файла_тоже_красная(fix: Fixture) -> None:
    """Шифртекст цел, а `.sha256` на хранилище называет другое значение — сверка отказывает.

    Боковой файл — часть тройки: именно он отделяет «копию дописывали» от «копию перечитали
    неправильно», и на хранилище он переезжает вместе с шифртекстом.
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    verify = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert verify.verdicts == (), verify.findings

    sidecar = _store_dump_sidecars(fix)[0]
    name = sidecar.name.removesuffix(".sha256") + ".gpg"
    sidecar.write_text(f"{'0' * 64}  {name}\n", encoding="utf-8")

    verify = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert oc.OFFSITE_UNVERIFIED in verify.verdicts, verify.notes
    broken = [leg for leg in verify.legs if leg.outcome == oc.ROW_HASH_DIFFERS]
    assert broken, [leg.note for leg in verify.legs]
    assert broken[0].sidecar == "0" * 64, broken[0].note
    assert broken[0].source != broken[0].sidecar, broken[0].note


def test_боковой_файл_с_чужим_именем_не_принимается(fix: Fixture) -> None:
    """Чек-сумма, которая называет другой файл, проверяла бы не ту копию."""
    standard_carrier(fix.carrier)
    transfer_run(fix)
    sidecar = sorted((fix.carrier / backup_catalog.CARRIER_DUMPS).glob("*.dump.sha256"))[0]
    sidecar.write_text(
        "0000000000000000000000000000000000000000000000000000000000000000  chuzhoj.dump.gpg\n",
        encoding="utf-8",
    )

    report = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert any(leg.source == oc.LEG_UNREADABLE for leg in report.legs), [
        (leg.stem, leg.source) for leg in report.legs
    ]
    assert oc.OFFSITE_UNVERIFIED in report.verdicts, report.notes


def test_три_разных_слова_об_отсутствующем_хэше(fix: Fixture) -> None:
    """«Бокового файла нет», «файл не читается» и «не измерялось» — три разных ответа.

    Свести их к одному значению значит позже прочитать отсутствие проверки как отсутствие
    проблемы: у сегментов WAL бокового файла не бывает, отсутствующий на хранилище файл — отказ
    ввода, а `report` хэшей не считает вовсе.
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    local = _scans(fix.carrier)
    store = _scans(fix.store)

    wal_scan = local[backup_catalog.CARRIER_WAL]
    wal_unit = wal_scan.units[0]
    legs = oc.verify_unit(
        wal_unit,
        wal_scan,
        store[backup_catalog.CARRIER_WAL].path,
        remounted_hashes=None,
    )
    assert legs.sidecar == oc.LEG_NO_SIDECAR, legs.note
    assert legs.source_how == oc.SRC_COMPUTED, "у WAL источник обязан вычисляться локально"
    assert legs.outcome == oc.ROW_MATCHED, legs.note

    dumps_scan = local[backup_catalog.CARRIER_DUMPS]
    dump_unit = dumps_scan.units[0]
    (store[backup_catalog.CARRIER_DUMPS].path / dump_unit.sidecar_sha).unlink()
    legs = oc.verify_unit(
        dump_unit,
        dumps_scan,
        store[backup_catalog.CARRIER_DUMPS].path,
        remounted_hashes=None,
    )
    assert legs.sidecar == oc.LEG_UNREADABLE, legs.note
    assert legs.outcome == oc.ROW_HASH_DIFFERS, legs.note

    report = oc.execute(fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED)
    assert report.legs == (), "в отчёте считаются хэши"
    assert legs.remounted == oc.LEG_NOT_MEASURED, legs.note


def test_сирота_без_боковых_файлов_не_переносится_и_не_исчезает_из_доклада(fix: Fixture) -> None:
    """Копия без `.sha256` — брак носителя (`ADR-035`): её нельзя ни проверить, ни сверить.

    Молча пропустить её — значит доложить полное покрытие там, где копии нет.
    """
    standard_carrier(fix.carrier)
    orphan_dir = fix.carrier / backup_catalog.CARRIER_DUMPS
    (orphan_dir / "tbot-20261205T070000Z-daily.dump.gpg").write_bytes(b"orphan" * 30)

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert any("tbot-20261205T070000Z-daily" in note for note in census.notes), census.notes

    transfer_run(fix)
    assert not (
        fix.store_category(backup_catalog.CARRIER_DUMPS) / "tbot-20261205T070000Z-daily.dump.gpg"
    ).exists()


# ─── 8. монтаж ─────────────────────────────────────────────────────────────────────────────────


def test_несмонтированное_хранилище_не_бывает_зелёным_и_перенос_не_пишет(
    fix: Fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """«Off-site не подключён» обязан читаться строкой, а не зелёной пустотой (`ADR-034`).

    Перенос на несмонтированный путь не исполняется вовсе: иначе каталог точки монтирования стал бы
    обычным каталогом на корне, а следующая сверка приняла бы его за хранилище.
    """
    standard_carrier(fix.carrier)
    monkeypatch.setattr(oc, "_mount_lines", lambda: (("proc", "proc"), ("/", "ext4")))
    mounted, note = oc.mount_state(fix.store)
    assert not mounted
    assert "нет записи об этом пути" in note, note

    report = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_TRANSFER,
        now=NOW,
        mounted=(False, note),
        remount=_no_remount,
    )
    assert oc.OFFSITE_UNMEASURED in report.verdicts, report.notes
    assert report.exit_code == oc.EXIT_ALERT
    assert report.written_bytes == 0
    assert not list(fix.store.glob("**/*.gpg")), "запись на несмонтированный путь состоялась"

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=(False, note))
    assert not census.ok
    assert not census.mounted
    assert "нет записи об этом пути" in census.mount_note


def test_заглушка_автомонтирования_не_есть_хранилище(monkeypatch: pytest.MonkeyPatch) -> None:
    """Тип `autofs` у точки — «триггер жив, хранилища нет».

    Точка `/mnt/offsite` существует и тогда, когда `davfs2` не поднят: принять заглушку за
    смонтированный носитель — значит доложить зелёным пустой каталог (`ADR-085` п. 6).
    """

    point = str(Path("/mnt/offsite"))

    def fake_lines() -> tuple[tuple[str, str], ...]:
        return (("proc", "proc"), ("/", "ext4"), (point, "autofs"))

    monkeypatch.setattr(oc, "_mount_lines", fake_lines)
    mounted, note = oc.mount_state(Path(point))
    assert not mounted, "автомонтирование принято за смонтированное хранилище"
    assert "autofs" in note, note

    monkeypatch.setattr(oc, "_mount_lines", lambda: (("proc", "proc"), (point, "fuse.davfs2")))
    mounted, note = oc.mount_state(Path(point))
    assert mounted, note


# ─── 8.1 способ снять монтирование: его ищут, а не предполагают ───────────────────────────────
#
# Живой замер на площадке 2026-12-08: боевой `python3` — 3.14, и в нём `os.umount` нет (функцию
# убрали из модуля `os`). Единожды обращённый `os.umount` означал бы на боевой машине «четвёртая
# нога не исполняется никогда», и этот пробел не показал бы ни один прогон: CI не поднимает
# `davfs2`, а dev-машина — Windows. Поэтому список способов снимается по факту вызова, а пустой
# список — отдельный названный отказ.


def test_на_posix_способ_снять_монтирование_обязан_найтись() -> None:
    """Способ обязан быть именно там, где переносчик исполняется.

    На POSIX это не «как повезёт с версией интерпретатора», а проверяемое свойство: пустой список
    способов здесь означал бы, что сверка «шифртекст на сервере, а не в кэше `davfs2`» не
    исполняется никогда. На Windows список пуст законно — там переносчик не поднимает `davfs2`.
    """
    if os.name != "posix":
        pytest.skip("снятие монтирования существует только на POSIX-машине")
    backends = oc.umount_backends()
    assert backends, "на POSIX-машине не нашлось ни одного способа снять монтирование"
    assert all(callable(item) for item in backends)

    # Список способов не только существует — он вызывается там, где принимается решение.
    tree = _tree()
    callers = [
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    ]
    assert "umount_backends" in callers, "список способов никогда не вызывается из разбора"

    # Живая привязка к libc: она обязана отдавать вызов, иначе предыдущая проверка держится
    # только на осиротевшей функции интерпретатора.
    if getattr(os, "umount", None) is None:
        assert oc.libc_umount2() is not None, (
            "интерпретатор не даёт `os.umount`, и `libc` не даёт `umount2` — четвёртая нога "
            "неисполнима, и это находка, а не норма"
        )


def test_привязка_umount2_из_libc_отказывается_на_несмонтированном_пути() -> None:
    """Биндинг проверяется настоящим вызовом, который ничего не меняет.

    Несуществующий путь даёт `ENOENT` до любых действий с монтированием: иначе проверка выше
    утверждала бы наличие связи, которую никто не исполнял. Ни одно монтирование этой пробой не
    снимается.
    """
    if os.name != "posix":
        pytest.skip("`umount2` существует только в libc POSIX-системы")
    probe = "/tbot-нет-такого-пути-umount2-probe"
    call = oc.libc_umount2()
    assert call is not None
    with pytest.raises(OSError, match=probe) as caught:
        call(probe)
    assert caught.value.errno is not None, "отказ не называет код ошибки libc"


def test_первый_способ_отказывается_пробуется_второй(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отказ одного способа не останавливает перемонтаж: второй пробуется, и порядок видим.

    На площадке `os.umount` может отсутствовать, а `umount2` — отказать на занятой точке. Если бы
    первый отказ прерывал попытку, машина с обоими способами вела бы себя хуже машины с одним.
    """
    calls: list[str] = []

    def first(_target: str) -> None:
        calls.append("первый")
        raise OSError(22, "не является точкой монтирования")

    def second(_target: str) -> None:
        calls.append("второй")

    monkeypatch.setattr(oc, "umount_backends", lambda: (first, second))
    monkeypatch.setattr(oc, "_is_mount_point", lambda _path: True)
    monkeypatch.setattr(oc, "automount_armed", lambda _path: True)
    monkeypatch.setattr(oc, "REMOUNT_PAUSE_SECONDS", 0)
    monkeypatch.setattr(oc, "await_automount", lambda _path: (True, "фикстура: перемонтировано"))

    ok, note = oc.remount_store(Path("/mnt/offsite"))
    assert ok, note
    assert calls == ["первый", "второй"], calls
    assert "фикстура" in note, note


def test_способы_отказывают_сверка_после_перечтения_не_исполняется(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ни один способ не снял монтаж — прогон несовершён, и это называется словами."""

    def failing(_target: str) -> None:
        raise OSError(16, "ресурс занят")

    monkeypatch.setattr(oc, "umount_backends", lambda: (failing,))
    monkeypatch.setattr(oc, "_is_mount_point", lambda _path: True)
    monkeypatch.setattr(oc, "automount_armed", lambda _path: True)
    monkeypatch.setattr(oc, "REMOUNT_TRIES", 2)
    monkeypatch.setattr(oc, "REMOUNT_PAUSE_SECONDS", 0)
    monkeypatch.setattr(oc, "await_automount", lambda _path: (True, "не должен вызываться"))

    ok, note = oc.remount_store(Path("/mnt/offsite"))
    assert not ok
    assert "снять монтаж не удалось" in note, note


def test_ни_одного_способа_прогон_называется_несовершённым(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Машина без способов обязана отказать, а не доложить зелёное отсутствие ноги.

    На Windows это единственное законное состояние; здесь список подменяется, чтобы тот же отказ
    был виден на любой платформе прогона.
    """
    monkeypatch.setattr(oc, "umount_backends", lambda: ())
    monkeypatch.setattr(oc, "_is_mount_point", lambda _path: True)
    monkeypatch.setattr(oc, "automount_armed", lambda _path: True)

    ok, note = oc.remount_store(Path("/mnt/offsite"))
    assert not ok
    assert "ни один способ" in note, note


# ─── 8.2 снятие монтажа безопасно только под automount-триггером ───────────────────────────────
#
# Живой прогон на площадке 2026-12-08: после `--tool transfer` хранилище не вернулось само,
# юниты `mnt-offsite.automount` и `mnt-offsite.mount` перешли в `failed`
# (`mount-start-limit-hit`), а каталог точки выглядел пустым. Причина — цикл ожидания, который
# стучался в точку при каждой проверке: каждый неудачный доступ к autofs-точке — новый запрос
# монтирования. Отсюда два правила: точка обязана состоять под automount-триггером (иначе снятие
# оставляет хранилище недоступным, а монтирование — не дело переносчика), и обращение к точке
# ровно одно.


def test_priznak_automount_chitaetsya_iz_perechnya_monrirovaniya(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Признак берётся из перечня монтирования, а не из существования каталога точки.

    Фикстуры различают три состояния: точка под триггером, точка поднята напрямую и триггер у
    другого пути — плюс нечитаемый перечень. На Linux `/proc/mounts` раннера ничего из этого не
    даёт, поэтому перечень подменяется: проверка относится к правилу, а не к платформе прогона.
    """
    # Путь задан posix-формой: на Windows `Path("/mnt/offsite")` разворачивает разделители,
    # и сравнение со строкой перечня монтирования разошлось бы не по правилу, а по платформе.
    point = PurePosixPath("/mnt/offsite")
    monkeypatch.setattr(
        oc,
        "_mount_lines",
        lambda: (("/mnt/offsite", "autofs"), ("/mnt/offsite", "fuse")),
    )
    assert oc.automount_armed(point) is True

    monkeypatch.setattr(oc, "_mount_lines", lambda: (("/mnt/offsite", "fuse"),))
    assert (
        oc.automount_armed(point) is False
    ), "точка поднята напрямую: снятия монтажа переносчик допускать не должен"

    monkeypatch.setattr(oc, "_mount_lines", lambda: (("/mnt/drugoe", "autofs"),))
    assert oc.automount_armed(point) is False, "триггер другого пути не отвечает за это хранилище"

    def broken() -> tuple[tuple[str, str], ...]:
        raise OSError(2, "перечня нет")

    monkeypatch.setattr(oc, "_mount_lines", broken)
    assert (
        oc.automount_armed(point) is False
    ), "нечитаемый перечень не должен выглядеть разрешением снять монтаж"


def test_bez_automount_triggera_snimayut_ne_snimaya(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Способ есть, точка смонтирована, но триггера нет: монтаж не снимается вовсе.

    Ручной `mount /mnt/offsite` по fstab поднимает точку без autofs-записи — ровно то состояние,
    в котором площадка оказалась после восстановления. Снятие монтажа в нём оставило бы
    хранилище недоступным до ручного вмешательства, а переносчик монтирование не исполняет.
    """
    touched: list[str] = []

    def backend(target: str) -> None:
        touched.append(target)

    monkeypatch.setattr(oc, "umount_backends", lambda: (backend,))
    monkeypatch.setattr(oc, "_is_mount_point", lambda _path: True)
    monkeypatch.setattr(oc, "automount_armed", lambda _path: False)

    ok, note = oc.remount_store(Path("/mnt/offsite"))
    assert not ok
    assert "automount" in note, note
    assert touched == [], "монтаж пытались снять там, где его нечем вернуть"


def test_ozhidanie_ne_stuchitsya_v_tochku_pri_vtoroy_trypke(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ожидание делает одно обращение к точке и дальше читает только перечень.

    Проверяется и текстом разбора (обращение вне цикла, окно щедрое), и поведением: возврат по
    строке перечня и отказ, который называет, чем поднять хранилище. Циклическое обращение к
    точке — дефект живого прогона: он рождает запросы монтирования один за другим.
    """
    body = next(
        node
        for node in ast.walk(_tree())
        if isinstance(node, ast.FunctionDef) and node.name == "await_automount"
    )

    def listdir_calls(node: ast.AST) -> list[ast.Call]:
        return [
            call
            for call in ast.walk(node)
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "os"
            and call.func.attr == "listdir"
        ]

    assert len(listdir_calls(body)) == 1, "обращений к точке должно быть ровно одно"
    in_loops = [
        call
        for loop in ast.walk(body)
        if isinstance(loop, ast.For | ast.While)
        for call in listdir_calls(loop)
    ]
    assert not in_loops, "обращение к точке внутри цикла: каждый проход рождает mount-запрос"
    assert oc.AUTOMOUNT_WAIT_SECONDS >= 60, "окно ожидания короче, чем монтаж davfs2 через TLS"
    assert oc.AUTOMOUNT_POLL_SECONDS >= 0.5, "перечень перечитывается слишком часто"

    answers = iter([(False, "нет"), (False, "нет"), (True, "/mnt/offsite (fuse)")])
    monkeypatch.setattr(oc, "mount_state", lambda _path: next(answers))
    monkeypatch.setattr(oc, "AUTOMOUNT_WAIT_SECONDS", 5)
    monkeypatch.setattr(oc, "AUTOMOUNT_POLL_SECONDS", 0)
    ok, note = oc.await_automount(Path("/mnt/offsite"))
    assert ok, note
    assert "перемонтировано" in note, note

    monkeypatch.setattr(oc, "mount_state", lambda _path: (False, "только autofs"))
    monkeypatch.setattr(oc, "AUTOMOUNT_WAIT_SECONDS", 0)
    monkeypatch.setattr(oc, "AUTOMOUNT_POLL_SECONDS", 0)
    ok, note = oc.await_automount(Path("/mnt/offsite"))
    assert not ok
    assert "не появилось снова" in note, note
    assert "mount" in note, "отказ обязан называть, чем поднять хранилище"


# ─── 9. проба записи ───────────────────────────────────────────────────────────────────────────


def test_проба_записи_пишет_перечитывает_и_снимает_файл(fix: Fixture) -> None:
    """Ёмкость у `davfs2` изнутри не читается (`df` даёт `16E`): «пишет ли» измеримо только
    фактом записи (`ADR-085` п. 5)."""
    standard_carrier(fix.carrier)
    assert oc.PROBE_DIR not in oc.STORE_DIRS, "проба попала бы в перечни копий"
    ok, detail = oc.write_probe(fix.store)
    assert ok, detail
    assert f"записано {oc.PROBE_BYTES} Б" in detail, detail
    assert not list((fix.store / oc.PROBE_DIR).glob("*")), "проба оставила файлы на хранилище"

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert census.probes_left == 0, census.notes


def test_остаток_проб_на_хранилище_называется(fix: Fixture) -> None:
    """Не снятая проба — заметка доклада: зелёная строка не обязана прятать мусор проверки."""
    standard_carrier(fix.carrier)
    leftovers = fix.store / oc.PROBE_DIR
    leftovers.mkdir(parents=True)
    (leftovers / oc.PROBE_NAME_FMT.format(utc="20261208T000000Z")).write_bytes(b"x")
    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert census.probes_left == 1, census.notes
    assert any(oc.PROBE_DIR in note for note in census.notes), census.notes


def test_проба_на_неписущем_хранилище_отказывается(fix: Fixture) -> None:
    """Отказ записи — содержательный ответ строки, а не исключение прогона."""
    blocked = fix.store / "not-a-directory"
    blocked.parent.mkdir(parents=True, exist_ok=True)
    blocked.write_text("это файл, каталог проб здесь не создать\n", encoding="utf-8")
    ok, detail = oc.write_probe(blocked)
    assert not ok, detail
    assert "не создан" in detail, detail


def test_запись_атомарна_и_не_оставляет_временных_имён(fix: Fixture) -> None:
    """Пишем во временное имя и переименовываем: оборванной копии с итоговым именем на хранилище
    быть не должно (`ADR-029` п. 15)."""
    fix.store.mkdir(parents=True, exist_ok=True)
    target = fix.store / "sample.bin"

    written, failure = oc.write_chunks((b"abcd",), target, 999)
    assert written == 4, written
    assert failure is not None, failure
    assert "ожидалось 999" in failure, failure
    assert not [p.name for p in fix.store.glob(f"{oc.TMP_PREFIX}*")], "временное имя осталось"

    written, failure = oc.write_chunks((b"abcd",), target, 4)
    assert failure is None, failure
    assert written == 4, written
    assert target.read_bytes() == b"abcd"


# ─── 10. мера строки гейта ─────────────────────────────────────────────────────────────────────


def test_строка_гейта_мерит_по_одной_свежайшей_копии_на_класс(fix: Fixture) -> None:
    """Строка гейта не обязана читать сотни мегабайт перед каждым деплоем, но обязана отвечать за
    актуальность: по одному объекту на класс и на категорию (`ADR-085` п. 7)."""
    standard_carrier(fix.carrier)
    transfer_run(fix)
    local = oc.scan_side(fix.carrier)
    newest = oc.newest_units(local)
    classes = {(unit.category, unit.kind) for unit in newest}
    assert len(newest) == len(classes), "свежайшая копия обязана быть одна на класс"
    assert len(classes) == 6, sorted(classes)

    daily = next(unit for unit in newest if unit.kind == backup_catalog.KIND_DAILY)
    assert daily.cipher == "tbot-20261208T072435Z-daily.dump.gpg", daily.cipher

    legs = oc.newest_legs(local, oc.scan_side(fix.store))
    assert len(legs) == len(newest)
    assert all(leg.outcome == oc.ROW_MATCHED for leg in legs), [leg.note for leg in legs]
    assert all(
        leg.remounted == oc.LEG_NOT_MEASURED for leg in legs
    ), "гелт монтаж не снимает: нога «после перемонтажа» здесь замерена быть не может"


def test_несовпадение_свежайшей_копии_видится_ногой_гейта(fix: Fixture) -> None:
    """Актуальность проверяется хэшем, а не именем файла: копия с тем же именем, но другим
    содержимым — отказ, а не «двойник есть»."""
    standard_carrier(fix.carrier)
    transfer_run(fix)
    newest_store = _store_dump_ciphers(fix)[-1]
    newest_store.write_bytes(b"replaced-fresh-copy" * 20)

    local = oc.scan_side(fix.carrier)
    legs = oc.newest_legs(local, oc.scan_side(fix.store))
    differs = [leg for leg in legs if leg.outcome != oc.ROW_MATCHED]
    assert differs, [leg.note for leg in legs]
    assert differs[0].kind == backup_catalog.KIND_PRE_DEPLOY, [
        (leg.stem, leg.kind, leg.note) for leg in differs
    ]


# ─── 11. планировщика нет ──────────────────────────────────────────────────────────────────────


def test_планировщика_и_расписания_у_переносчика_нет() -> None:
    """Расписание заводит только заказчик (`ADR-003`): модуль не просыпается сам и ничего не
    настраивает. Проверка текстом: планировщик, добавленный «для удобства», красит CI."""
    tree = _tree()
    identifiers = {node.id.lower() for node in ast.walk(tree) if isinstance(node, ast.Name)}
    identifiers |= {node.attr.lower() for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    identifiers |= {node.arg.lower() for node in ast.walk(tree) if isinstance(node, ast.arg)}
    forbidden = ("cron", "schedule", "timer", "systemctl", "apscheduler", "crontab")
    hits = sorted({word for word in forbidden for name in identifiers if word in name})
    assert not hits, f"в переносчике появился планировщик: {hits}"

    docstring = ast.get_docstring(tree) or ""
    assert "планировщика нет" in docstring, "модуль обязан называть свою границу словами"
    assert "OFFSITE_PLAIN_WAL" in docstring


# ─── 12. coupling с политикой гейта ────────────────────────────────────────────────────────────


def test_строка_гейта_использует_тот_же_разбор_что_и_переносчик() -> None:
    """Политика не пересчитывает покрытие сама: она читает тот же модуль (`ADR-031`).

    Иначе «копии на хранилище есть» для гейта и для переносчика — два разных ответа, и расхождение
    между ними не красит ничего.
    """
    tree = ast.parse(POLICY_PATH.read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "offsite_carrier" in imported, "политика обязана звать модуль переносчика"

    accesses = {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "offsite_carrier"
    }
    assert {"offsite_census", "write_probe", "newest_legs"} <= accesses, accesses

    functions = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    own_scanners = {
        name for name in functions if "offsite" in name.lower() and "scan" in name.lower()
    }
    assert not own_scanners, f"у политики появился собственный сканер хранилища: {own_scanners}"


# ─── 13. уровни находок разделены (поправка 1 к `ADR-085`) ─────────────────────────────────────


def test_уровни_разделены_двумя_константами_а_перечни_родов_тотальны() -> None:
    """Род находки решает уровень, а не одна константа на всё (`ADR-085` поправка 1).

    Решение заказчика от 2026-12-09 (ask `3a0d8e9a-ce08-4670-a5a3-2493e780a5e9`, ответ
    `split_levels`) разделило роды: тонкое покрытие остаётся замечанием (`ADR-003`: расписание
    переносов ручное), а расхождение шифртекста свежайшей копии блокирует — копией с другим
    шифртекстом базу не восстановить (`ADR-029`). Держатся четыре вещи: у каждого рода своя
    константа уровня с названным значением, закрытые перечни родов покрывают словарь вердиктов
    переносчика и исходы его ног целиком без пересечений, у расхождения есть свой токен строки, и
    порядок строгости — константа, а не сравнение строк по месту.
    """
    policy = load_script("deploy_policy")

    assert (
        policy.OFFSITE_COVERAGE_SEVERITY == "warn"
    ), "род тонкого покрытия перестал быть замечанием"
    assert (
        policy.OFFSITE_CIPHER_MISMATCH_SEVERITY == "fatal"
    ), "расхождение шифртекста перестало блокировать: уровень меняет только заказчик"
    assert policy.SEVERITY_STRICTNESS == ("warn", "fatal")

    verdict_groups = (
        policy.OFFSITE_THIN_COVERAGE_VERDICTS,
        policy.OFFSITE_CIPHER_VERDICTS,
        policy.OFFSITE_PRECONDITION_VERDICTS,
    )
    flat_verdicts = [token for group in verdict_groups for token in group]
    assert len(flat_verdicts) == len(
        set(flat_verdicts)
    ), "пересечение родов: у одной находки два разных уровня"
    assert set(flat_verdicts) == set(oc.OFFSITE_VERDICTS) - {oc.OFFSITE_OK}, sorted(flat_verdicts)

    leg_groups = (
        policy.OFFSITE_THIN_COVERAGE_LEGS,
        policy.OFFSITE_CIPHER_LEGS,
        policy.OFFSITE_PRECONDITION_LEGS,
    )
    flat_legs = [token for group in leg_groups for token in group]
    assert len(flat_legs) == len(set(flat_legs)), "пересечение родов ног сверки"
    assert set(flat_legs) == set(oc.ROW_OUTCOMES) - {oc.ROW_MATCHED}, sorted(flat_legs)

    # Расхождение шифртекста названо и словом переносчика, и исход его ноги — одним родом, а не
    # двумя правилами; и у строки гейта есть собственный токен, отличный от слова о покрытии.
    assert oc.OFFSITE_UNVERIFIED in policy.OFFSITE_CIPHER_VERDICTS
    assert oc.ROW_HASH_DIFFERS in policy.OFFSITE_CIPHER_LEGS
    assert policy.OFFSITE_ROW_CIPHER_DIFFERS in policy.OFFSITE_ROW_VERDICTS
    assert policy.OFFSITE_ROW_CIPHER_DIFFERS != policy.OFFSITE_ROW_COVERAGE
    assert len(policy.OFFSITE_ROW_VERDICTS) == len(set(policy.OFFSITE_ROW_VERDICTS))


def test_политика_не_ставит_уровень_литералом_а_зовёт_разбор_строгости() -> None:
    """Уровень берётся из констант родов и `strictest_severity`, а не из строки по месту.

    Литерал `warn` внутри `evaluate_offsite_store` — ровно тот способ, каким уровень понизили бы
    «временно», не трогая констант (`ADR-078` держит уровень одной именованной константой,
    `ADR-085` поправка 1 делала таких констант две). Отказ — находка, а не предупреждение:
    политика, которая печатает уровень сама, расходится с решением заказчика молча.
    """
    tree = ast.parse(POLICY_PATH.read_text(encoding="utf-8"))
    policy = load_script("deploy_policy")
    function = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "evaluate_offsite_store"
    )

    body = list(function.body)
    if isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]

    scanned = ast.Module(body=body, type_ignores=[])
    level_words = {policy.FATAL, policy.WARN}
    literals = {
        node.value
        for node in ast.walk(scanned)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value in level_words
    }
    assert not literals, f"уровень назначен по месту, а не константой рода: {sorted(literals)}"

    names = {node.id for node in ast.walk(function) if isinstance(node, ast.Name)}
    for required in (
        "OFFSITE_COVERAGE_SEVERITY",
        "OFFSITE_CIPHER_MISMATCH_SEVERITY",
        "strictest_severity",
    ):
        assert required in names, f"политика перестала звать {required}"

    # Тот же разбор строгости вызывается и здесь: отказ пустому набору и отказ незнакомому
    # уровню — поведение, а не только AST. Держать его приходится в двух носителях, потому что
    # снятая поведенческая проверка сама по себе CI не красит (`ADR-088` п. 9), а без неё
    # «уровня по умолчанию нет» осталось бы фразой.
    with pytest.raises(ValueError, match="пустой набор уровней"):
        policy.strictest_severity(())
    with pytest.raises(ValueError, match="уровень вне перечня"):
        policy.strictest_severity(("внимание",))
    assert policy.strictest_severity((policy.WARN,)) == policy.WARN
    assert policy.strictest_severity((policy.WARN, policy.FATAL)) == policy.FATAL

    docstring = ast.get_docstring(function) or ""
    for claim in (
        "split_levels",
        "3a0d8e9a-ce08-4670-a5a3-2493e780a5e9",
        "OFFSITE_ROW_CIPHER_DIFFERS",
        "OFFSITE_PLAIN_WAL",
    ):
        assert claim in docstring, f"разбор перестал называть {claim}"


def test_род_вне_перечня_получает_строгость_предпосылки_и_это_названо_словом() -> None:
    """Новый вердикт переносчика не должен получить уровень «по умолчанию» (`ADR-054`).

    Разбор родов закрыт перечнями, и тотальность перечней не помогает, когда перечни *усохли*, а
    словарь переносчика вырос: последний случай обязан попадать в ветку «уровень предпосылки», а не
    в мягкое замечание. Ветка существует две — для вердиктов покрытия и для исходов ног сверки, —
    и каждая названа различимым словом. Контроль держит и слова, и число назначений
    `blocking = True`: снятая ветка меняет число.
    """
    tree = ast.parse(POLICY_PATH.read_text(encoding="utf-8"))
    function = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "evaluate_offsite_store"
    )

    texts = {
        node.value
        for node in ast.walk(function)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    for phrase in OFFSITE_FALLBACK_WORDS:
        assert any(
            phrase in text for text in texts
        ), f"консервативная ветка перестала называть свой отказ словом {phrase!r}"

    assignments = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "blocking" for target in node.targets)
        and isinstance(node.value, ast.Constant)
        and node.value.value is True
    ]
    assert len(assignments) >= MIN_OFFSITE_BLOCKING_ASSIGNMENTS, (
        "консервативных ветвей (или предпосылок, решающих отказ) стало меньше "
        f"{MIN_OFFSITE_BLOCKING_ASSIGNMENTS}: сейчас {len(assignments)} — значит уровень "
        "одного рода находок мог тихо стать мягче"
    )


def test_значения_слов_строки_заперты_своими_именами() -> None:
    """Токен строки обязан совпадать со своим именем: его литералом зовут CI и ранбук.

    Переименовать *значение* токена, оставив имя константы, — самый дёшевый способ рассогласовать
    доклад с разборными словами: политика печатает одно, шаг `deploy-check` и таблица ранбука
    `docs/runbook/offsite-store.md` ищут другое, и расхождение видно только на живом прогоне.
    Проверка держит равенство «имя константы == строковое значение» для всех слов строки
    `offsite_store` (`ADR-085` поправка 1, `ADR-077` держит тот же приём для имён зависимостей).
    """
    tree = ast.parse(POLICY_PATH.read_text(encoding="utf-8"))
    pairs: dict[str, str] = {}
    for node in ast.walk(tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        if not isinstance(target, ast.Name) or not target.id.startswith("OFFSITE_ROW_"):
            continue
        if target.id in {"OFFSITE_ROW", "OFFSITE_ROW_VERDICTS", "OFFSITE_ROW_BOUNDARY"}:
            continue
        if value is None:
            continue
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            pairs[target.id] = value.value

    assert pairs, "в политике не найдено ни одного слова строки `offsite_store`"
    mismatched = {name: value for name, value in pairs.items() if name != value}
    assert not mismatched, "слово строки названо не своим именем: " + ", ".join(
        f"{name} = {value!r}" for name, value in sorted(mismatched.items())
    )
    assert (
        len(pairs) >= MIN_OFFSITE_ROW_TOKENS
    ), f"слов строки должно быть не меньше {MIN_OFFSITE_ROW_TOKENS}"


def test_каждое_слово_строки_названо_таблицей_ранбука() -> None:
    """Оператор читает раздел «Строка гейта готовности»: слова доклада обязаны совпадать.

    Хозяйский вход печатает токены, а человек и `docs/runbook/offsite-store.md` ищут их в таблице
    вердиктов. Если слово появилось в политике и не появилось в таблице (или наоборот), оператор
    видит доклад, которого в инструкциях нет. Проверка сверяет закрытый набор слов строки с
    текстом ранбука в обе стороны (`ADR-078` держит тот же приём для документов гейта).
    """
    policy = load_script("deploy_policy")
    text = RUNBOOK_PATH.read_text(encoding="utf-8")

    missing = [token for token in policy.OFFSITE_ROW_VERDICTS if f"`{token}`" not in text]
    assert not missing, f"ранбук не называет слов строки: {missing}"

    named = set(OFFSITE_ROW_TOKEN_PATTERN.findall(text))
    unknown = sorted(named - set(policy.OFFSITE_ROW_VERDICTS))
    assert not unknown, f"ранбук называет слова, которых в политике нет: {unknown}"


#: Что обязана append-нуть каждая ветвь разбора: род находки → слово строки гейта.
#: Ключ — имя константы рода из политики, значение — имя токена строки (`ADR-085` поправка 1).
OFFSITE_BRANCH_WORDS: Final[tuple[tuple[str, str], ...]] = (
    ("OFFSITE_CIPHER_VERDICTS", "OFFSITE_ROW_CIPHER_DIFFERS"),
    ("OFFSITE_CIPHER_LEGS", "OFFSITE_ROW_CIPHER_DIFFERS"),
    ("OFFSITE_THIN_COVERAGE_VERDICTS", "OFFSITE_ROW_COVERAGE"),
    ("OFFSITE_THIN_COVERAGE_LEGS", "OFFSITE_ROW_COVERAGE"),
    ("OFFSITE_PRECONDITION_VERDICTS", "OFFSITE_PRECONDITION_VERDICT_ROWS"),
    ("OFFSITE_PRECONDITION_LEGS", "OFFSITE_PRECONDITION_LEGS_ROWS"),
)


def test_каждая_ветвь_разбора_называет_слово_своего_рода() -> None:
    """Ветвь рода обязана append-нуть слово своего рода, а не соседнего.

    Тотальность перечней родов отвечает на вопрос «покрыты ли вердикты», но не на вопрос «какое
    слово печатает ветвь»: подмена `OFFSITE_ROW_CIPHER_DIFFERS` на `OFFSITE_ROW_COVERAGE` внутри
    ветви расхождения оставляет и перечень, и уровень в порядке, а оператор теряет различие между
    «копии тоньше плана» и «копия испорчена» (`split_levels`, решение заказчика). Состояние, где
    вердикт переносчика говорит о расхождении, а все ноги сверки зелёные, физически недоступно
    (одна и та же копия), поэтому поведение здесь не помощник — правило держит разбор кода.
    """
    tree = ast.parse(POLICY_PATH.read_text(encoding="utf-8"))
    function = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "evaluate_offsite_store"
    )

    families = {name for name, _ in OFFSITE_BRANCH_WORDS}
    found: dict[str, set[str]] = {}
    for node in ast.walk(function):
        if not isinstance(node, ast.If):
            continue
        tests = {n.id for n in ast.walk(node.test) if isinstance(n, ast.Name)}
        branch_families = tests & families
        if not branch_families:
            continue
        tokens: set[str] = set()
        for statement in node.body:
            for call in ast.walk(statement):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "append"
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id == "tokens"
                    and len(call.args) == 1
                    and (
                        isinstance(call.args[0], ast.Name)
                        or (
                            isinstance(call.args[0], ast.Subscript)
                            and isinstance(call.args[0].value, ast.Name)
                        )
                    )
                ):
                    name = call.args[0]
                    if isinstance(name, ast.Name):
                        tokens.add(name.id)
                    else:
                        assert isinstance(name, ast.Subscript)
                        assert isinstance(name.value, ast.Name)
                        tokens.add(name.value.id)
        for family in branch_families:
            found.setdefault(family, set()).update(tokens)

    expected = dict(OFFSITE_BRANCH_WORDS)
    assert set(found) == families, (
        f"разбор потерял ветви рода: нет {sorted(families - set(found))}, "
        f"лишние {sorted(set(found) - families)}"
    )
    for family, word in expected.items():
        assert found[family] == {word}, (
            f"ветвь рода {family} обязана называть {word}, а называет "
            f"{sorted(found[family])}: род и слово расходятся — оператор перестанет различать "
            "пробел переносов и испорченную копию"
        )


#: Слова уровня в таблице ранбука и константа рода, которая их задаёт (`ADR-085` поправка 1).
#: Строки предпосылок здесь нет: их уровень зависит от контура (`context.failure_severity`),
#: и таблица описывает его словами «в бою», а не одной константой.
OFFSITE_TABLE_LEVELS: Final[tuple[tuple[str, str], ...]] = (
    ("OFFSITE_ROW_COVERAGE", "OFFSITE_COVERAGE_SEVERITY"),
    ("OFFSITE_ROW_CIPHER_DIFFERS", "OFFSITE_CIPHER_MISMATCH_SEVERITY"),
)
#: Как таблица оператора называет уровень.
OFFSITE_TABLE_BLOCK_WORD: Final = "блокирует"
OFFSITE_TABLE_NOTE_WORD: Final = "замечание"


def test_уровень_в_таблице_ранбука_совпадает_с_константой_рода() -> None:
    """Слово «блокирует» в таблице обязано соответствовать уровню рода в политике.

    Оператор выбирает действие по таблице `docs/runbook/offsite-store.md`, а не по константе.
    Если род стал блокирующим (`split_levels`), а в таблице осталось «замечание», инструкция
    отправляет человека откладывать испорченную копию — ровно тот дефект, которого решение
    заказчика и избегало. Слова уровня не проза: они выводятся из `OFFSITE_COVERAGE_SEVERITY`
    и `OFFSITE_CIPHER_MISMATCH_SEVERITY` (`ADR-078` сверяет с документом оператора и числа гейта).
    """
    policy = load_script("deploy_policy")
    text = RUNBOOK_PATH.read_text(encoding="utf-8")

    rows: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("| `OFFSITE_ROW_"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 4:
            raise AssertionError(f"строка таблицы не по форме: {stripped!r}")
        rows[cells[0].strip("`")] = cells[-1]

    for token, constant in OFFSITE_TABLE_LEVELS:
        assert token in rows, f"ранбук не печатает строку таблицы для {token}"
        level = getattr(policy, constant)
        expected = OFFSITE_TABLE_BLOCK_WORD if level == policy.FATAL else OFFSITE_TABLE_NOTE_WORD
        assert rows[token] == expected, (
            f"ранбук называет уровень {token} словом {rows[token]!r}, а константа рода "
            f"{constant} = {level!r} требует {expected!r}"
        )


#: Что обязан называть текст хозяйского входа: решение заказчика, его ask, слово строки гейта и
#: оба уровня родов (`ADR-085` поправка 1). Хозяйский вход — то, что читает человек на площадке,
#: разбирая доклад; если его текст перестаёт называть основание, «уровень решает род» перестаёт
#: быть чем-то, что можно проверить глазами, и следующий редактор вернёт единый `warn` уже по
#: невнимательности, а не по решению.
HOST_DOCSTRING_CLAIMS: Final[tuple[str, ...]] = (
    "split_levels",
    "3a0d8e9a-ce08-4670-a5a3-2493e780a5e9",
    "OFFSITE_ROW_CIPHER_DIFFERS",
    "предпосылка сломана",
    "остаётся замечанием",
    "блокирует",
)


def test_рода_предпосылки_называются_своими_словами_строки() -> None:
    """Отображение «род предпосылки → слово строки» замкнуто и не заимствует слово другого рода.

    Уровень решает род, но оператор читает строку по таблице ранбука, где у каждого слова свой род
    и свой уровень. Если вердикт или нога предпосылки назовётся словом `OFFSITE_ROW_COVERAGE`,
    строка с блокирующим уровнем будет прочитана как «замечание». Поэтому ключи отображений обязаны
    совпасть с перечнями рода (в обе стороны), а значения — лежать внутри слов того же рода.
    """
    policy = load_script("deploy_policy")
    precondition_words = {
        policy.OFFSITE_ROW_NOT_MOUNTED,
        policy.OFFSITE_ROW_NOT_WRITABLE,
        policy.OFFSITE_ROW_UNMEASURED,
    }
    assert set(policy.OFFSITE_PRECONDITION_VERDICT_ROWS) == set(
        policy.OFFSITE_PRECONDITION_VERDICTS
    ), "отображение слов рода предпосылки разошлось с перечнем вердиктов"
    assert set(policy.OFFSITE_PRECONDITION_LEGS_ROWS) == set(
        policy.OFFSITE_PRECONDITION_LEGS
    ), "отображение слов рода предпосылки разошлось с перечнем исходов ног"
    for mapping in (
        policy.OFFSITE_PRECONDITION_VERDICT_ROWS,
        policy.OFFSITE_PRECONDITION_LEGS_ROWS,
    ):
        assert set(mapping.values()) <= precondition_words, mapping
        assert policy.OFFSITE_ROW_COVERAGE not in set(mapping.values()), mapping
        assert policy.OFFSITE_ROW_CIPHER_DIFFERS not in set(mapping.values()), mapping
    assert (
        policy.OFFSITE_UNKNOWN_ROD_ROW_TOKEN in precondition_words
    ), "консервативная ветвь названа словом чужого рода"
    assert (
        policy.OFFSITE_UNKNOWN_ROD_ROW_TOKEN in policy.OFFSITE_ROW_VERDICTS
    ), "консервативная ветвь называет слово вне закрытого перечня слов строки"


def test_текст_хозяйского_входа_называет_основание_разделения_уровней() -> None:
    """Разбор хозяйского входа обязан называть решение заказчика, а не молчать о нём.

    Политика держит уровень константами, и их значения сверяются контрактом; текст у хозяйского
    входа — единственное место, где оператор видит, **почему** одна находка блокирует, а другая
    нет. Снять это основание — значит оставить константы без объяснения: следующий правщик увидит
    две константы уровня и ничто, кроме истории git, не запретит ему свести их к одной. Приём тот
    же, что у текста разбора политики (`ADR-085` поправка 1, `ADR-078` сверяет с документом и
    текстом гейта).
    """
    tree = ast.parse(HOST_PATH.read_text(encoding="utf-8"))
    function = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "check_offsite_store"
    )
    docstring = ast.get_docstring(function) or ""
    assert docstring, "у хозяйского входа не стало текста разбора строки `offsite_store`"

    missing = [claim for claim in HOST_DOCSTRING_CLAIMS if claim not in docstring]
    assert not missing, f"текст хозяйского входа перестал называть: {missing}"


# ─── 14. ряды матрицы подмен, которые остались зелёными без починки ─────────────────────────────


def _symlink_or_skip(link: Path, target: Path) -> None:
    """Создать симлинк или снять проверку: на Windows право на симлинк выдаётся не всякой файловой
    системой, и проверка, построенная на нём, обязана честно объявлять неохваченную половину
    (`ADR-085` п. 12, тот же приём, что у POSIX-скипов про снятие монтирования)."""
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("файловая система не даёт создать симлинк каталога")


def test_локальный_носитель_обязан_существовать_и_не_быть_симлинком(fix: Fixture) -> None:
    """Корень носителя — предпосылка прогона: её отсутствие и есть код `2`, а не вердикт.

    Матрица подмен показала зелёными две ветви: снятый отказ «носителя нет» и снятая ветвь
    «корень — симлинк» (и снятая же проверка `carrier.is_symlink()`): прогон молча уходил в
    разбор пустого дерева и докладывал `OFFSITE_MISSING` там, где спрашивать было не о чём.
    Симлинк-корень опаснее: он переводит переносчик на чужой каталог, а `ADR-005` требует,
    чтобы носитель копий наружу не вёл.
    """
    absent = fix.root / "носителя-здесь-нет"
    with pytest.raises(oc.CatalogError) as got:
        oc.offsite_census(absent, fix.store, now=NOW, mounted=MOUNTED)
    assert got.value.code == oc.EXIT_USAGE, got.value.code
    assert "не существует" in got.value.detail, got.value.detail

    real = fix.root / "настоящий-носитель"
    standard_carrier(real)
    link = fix.root / "носитель-через-симлинк"
    _symlink_or_skip(link, real)
    with pytest.raises(oc.CatalogError) as raised:
        oc.offsite_census(link, fix.store, now=NOW, mounted=MOUNTED)
    assert raised.value.code == oc.EXIT_USAGE, raised.value.detail
    assert "симлинк" in raised.value.detail, raised.value.detail

    fix.store.mkdir(parents=True, exist_ok=True)
    (fix.store / backup_catalog.CARRIER_WAL).symlink_to(fix.root, target_is_directory=True)
    scan = oc.scan_category(backup_catalog.CARRIER_WAL, fix.store)
    assert not scan.present, "категория через симлинк считается доступной"
    assert "симлинк" in scan.reason, scan.reason


def test_копия_без_meta_файла_не_полна_и_не_уезжает_на_хранилище(fix: Fixture) -> None:
    """Тройка копии — это три файла: сиротой считается и копия без `.meta`.

    Прежняя проба брала копию без обоих боковых файлов, и подмена `and` → `or` в правиле
    полноты оставалась зелёной: копия с `.sha256`, но без `.meta` объявлялась полной,
    переносилась на хранилище и сверялась — а `.meta` это носитель класса копии
    (`ADR-029` п. 4), без него хранилище теряет то, что делает копию еженедельной или
    pre-deploy.
    """
    standard_carrier(fix.carrier)
    name = "tbot-20261204T070000Z-daily"
    add_dump(fix.carrier, name, b"ciph-bez-meta" * 25)
    (fix.carrier / backup_catalog.CARRIER_DUMPS / f"{name}.dump.meta").unlink()

    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    row = next((item for item in census.pairings if item.stem == name), None)
    assert row is not None, census.pairings
    assert row.outcome == oc.ROW_REFUSED, census.pairings

    transfer_run(fix)
    store_dumps = fix.store_category(backup_catalog.CARRIER_DUMPS)
    for suffix in (".dump.gpg", ".dump.sha256", ".dump.meta"):
        assert not (store_dumps / f"{name}{suffix}").exists(), f"{suffix} уехал на хранилище"


def test_перенос_снимает_монтаж_без_флага_а_verify_называет_отказ_ноги(fix: Fixture) -> None:
    """Перемонтаж у `transfer` обязателен и не выключается ничем; у `verify` он запрашивается.

     Матрица оставила зелёными три ряды в одной строке `need_remount = tool in
     REMOUNT_FORCED_TOOLS or ask_remount` (подмена `in` → `not in`, `or` → `and`) и снятие
     единственного элемента `REMOUNT_FORCED_TOOLS`: перенос переставал снимать монтаж и
     доказывать, что копия ушла за пределы кэша `davfs2`, а доклад всё равно выглядел бы
    зелёным, потому что ни одна проба не требовала самого факта перемонтажа при
     `--tool transfer` без `--remount`. Отдельно держатся две границы режима `verify`:
     неудачный перемонтаж называется заметкой (вердикт `OFFSITE_UNMEASURED` — цена
     обязательной сверки переноса), а не заданная нога — словом «не измерялась».
    """
    standard_carrier(fix.carrier)
    calls: list[str] = []

    def ok_remount(target: Path) -> tuple[bool, str]:
        calls.append(str(target))
        return True, "тест: перемонтировано"

    report = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_TRANSFER,
        now=NOW,
        mounted=MOUNTED,
        ask_remount=False,
        remount=ok_remount,
    )
    assert calls == [str(fix.store)], "перенос обязан снимать монтаж сам, без всякого флага"
    assert report.remounted is True, report.remount_note
    assert report.exit_code == oc.EXIT_OK, report.verdict_line
    assert report.legs, "после переноса ноги сверки обязаны существовать"
    for leg in report.legs:
        assert leg.remounted not in (oc.LEG_NOT_MEASURED, oc.LEG_UNREADABLE), leg
        assert leg.remounted == _sha(fix.store / leg.category / leg.cipher), leg

    unmounted = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_TRANSFER,
        now=NOW,
        mounted=(False, "тест: точка поднята, но davfs2 не отвечает"),
        ask_remount=False,
        remount=ok_remount,
    )
    assert unmounted.written_bytes == 0, unmounted.written_bytes
    assert oc.OFFSITE_UNMEASURED in unmounted.verdicts, unmounted.verdicts
    assert any(
        "перенос не исполнялся" in finding for finding in unmounted.findings
    ), unmounted.findings

    failed = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_VERIFY,
        now=NOW,
        mounted=MOUNTED,
        ask_remount=True,
        remount=_no_remount,
    )
    assert oc.OFFSITE_UNMEASURED not in failed.verdicts, failed.verdicts
    assert any("перемонтаж" in note for note in failed.notes), failed.notes

    quiet = oc.execute(
        fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    assert all(leg.remounted == oc.LEG_NOT_MEASURED for leg in quiet.legs), quiet.legs
    assert any("не измерялась" in note for note in quiet.notes), quiet.notes


def test_сверка_после_перемонтажа_перечитывает_шифртексты_хранилища() -> None:
    """Четвёртая нога меряется, а не подставляется: её снимает та же `digest_of`.

    Снятый вызов `digest_of()` в `remounted_digests` оставлял CI зелёным: словарь оставался
    пустым, каждая нога становилась `не_читается`, и расхождение пряталось за вердиктом,
    который вызывается и по другой причине. Проба обязана видеть именно совпавшие
    перечитанные значения.
    """
    tree = _tree()
    body = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "remounted_digests"
    ]
    assert body, "у переносчика пропала функция перечитывания хэшей"
    called = {ast.unparse(node.func) for node in ast.walk(body[0]) if isinstance(node, ast.Call)}
    assert "digest_of" in called, sorted(called)


def test_снятие_монтажа_сбрасывает_буферы_а_ожидание_делает_паузу() -> None:
    """Порядок снятия монтажа и темп ожидания возвращения — часть правила, а не деталь.

    Два зелёных ряда матрицы (`sync()` и `time.sleep()` в `remount_store`) и один в
    `await_automount` означали бы: буферы не сброшены перед снятием (нога «после перемонтажа»
    ловит кэш, а не сервер) и опрос перечня в тесном цикле. Второй дефект уже был живым
    инцидентом площадки 2026-12-08: черёда обращений к точке рождала череду запросов
    монтирования, `systemd` обрывал юнит по потолку запусков, и хранилище оставалось
    недоступным до ручного `mount`.
    """
    tree = _tree()
    functions = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    remount = functions["remount_store"]
    calls = [ast.unparse(node) for node in ast.walk(remount) if isinstance(node, ast.Call)]
    assert any(call == "sync()" for call in calls), sorted(calls)
    loops = [
        node
        for node in ast.walk(remount)
        if isinstance(node, ast.For)
        and any(
            ast.unparse(c.func) == "time.sleep" for c in ast.walk(node) if isinstance(c, ast.Call)
        )
    ]
    assert loops, "пауза обязана стоять внутри цикла попыток снятия, а не до и после него"

    await_automount = functions["await_automount"]
    waits = [
        node
        for node in ast.walk(await_automount)
        if isinstance(node, ast.While)
        and any(
            ast.unparse(c.func) == "time.sleep" for c in ast.walk(node) if isinstance(c, ast.Call)
        )
    ]
    assert (
        waits
    ), "перечень монтирования перечитывается с паузой: тесный цикл рождает запросы монтажа"


def test_числа_пробы_и_ожидания_названы_оформлением_и_не_едут() -> None:
    """Границы переносчика живут таблицей `ADR-085` п. 4: сдвиг числа требует правки оформления.

    Девять рядов матрицы (сдвиг `PROBE_BYTES`, `REMOUNT_TRIES`, `REMOUNT_PAUSE_SECONDS`,
    `AUTOMOUNT_WAIT_SECONDS`, `AUTOMOUNT_POLL_SECONDS`, `_EXTRA_NAMES_SHOWN` на единицу)
    оставались зелёными: число свободно уезжало на единицу, оставаясь «в коридоре». Проверка
    сверяет значение константы со значением из той же строки оформления, где оно названо, —
    так правка числа без правки документа красит CI.
    """
    adr = ADR_PATH.read_text(encoding="utf-8")
    numbers: tuple[tuple[str, Any, str], ...] = (
        ("PROBE_BYTES", 4096, "4096"),
        ("REMOUNT_TRIES", 10, "10"),
        ("REMOUNT_PAUSE_SECONDS", 3.0, "3.0"),
        ("AUTOMOUNT_WAIT_SECONDS", 90, "90"),
        ("AUTOMOUNT_POLL_SECONDS", 2.0, "2.0"),
        ("_EXTRA_NAMES_SHOWN", 8, "8"),
    )
    assert oc.PROBE_DIR == "probes", oc.PROBE_DIR
    probe_row = next((line for line in adr.splitlines() if "`PROBE_DIR`" in line), "")
    assert "`probes`" in probe_row, probe_row

    for name, value, spelled in numbers:
        assert getattr(oc, name) == value, f"{name} уехал: {getattr(oc, name)}"
        row = next((line for line in adr.splitlines() if f"`{name}`" in line), "")
        assert row, f"оформление не называет константу `{name}`"
        assert spelled in row, f"оформление обязано назвать {name} = {spelled}: {row}"


def test_запись_сбрасывает_буфер_и_вызывает_fsync_до_перемещения_имени() -> None:
    """Атомарность записи держится порядком вызовов, а не ссылкой на неё в объяснении.

    Матрица зелёными оставила снятие `writer.flush()`, снятие `os.fsync()` и снятие `unlink()`
    в обоих обработчиках отказа. `ADR-085` п. 3 и `ADR-029` п. 15 требуют и сброса (у `davfs2`
    локальный кэш: без сброса «лежит» означает «лежит в кэше»), и временного имени
    (оборванный файл с итоговым именем следующая сверка приняла бы за копию), и снятия
    временного файла при отказе (иначе хранилище зарастает мусором, который грамматика
    носителя читает как незавершённую запись).
    """
    tree = _tree()
    write_chunks = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "write_chunks"
    )
    calls = [ast.unparse(node) for node in ast.walk(write_chunks) if isinstance(node, ast.Call)]
    assert "writer.flush()" in calls, sorted(calls)
    assert any(call.startswith("os.fsync(") for call in calls), sorted(calls)
    assert any(call.startswith("tmp.replace(") for call in calls), sorted(calls)

    def first_line(spelling: str) -> int:
        return min(
            (
                node.lineno
                for node in ast.walk(write_chunks)
                if isinstance(node, ast.Call) and ast.unparse(node).startswith(spelling)
            ),
            default=10**6,
        )

    assert first_line("writer.flush()") < first_line("os.fsync(") < first_line("tmp.replace("), (
        first_line("writer.flush()"),
        first_line("os.fsync("),
        first_line("tmp.replace("),
    )

    unlinks = [
        node
        for node in ast.walk(write_chunks)
        if isinstance(node, ast.Call) and ast.unparse(node.func).endswith(".unlink")
    ]
    assert len(unlinks) >= 2, (
        "временное имя обязано сниматься и при отказе записи, и при отказе перемещения: "
        f"найдено {len(unlinks)}"
    )


def test_слова_об_отсутствующей_ноге_об_источнике_и_вердикты_заперты_значениями() -> None:
    """Слова колонок доклада — закрытые значения, а не тексты внутри ветвей.

    Семь зелёных рядов матрицы (подмена `LEG_NO_SIDECAR`, `LEG_UNREADABLE`, `LEG_NOT_MEASURED`,
    `SRC_SIDECAR`, `SRC_COMPUTED` и `OFFSITE_OK` чужим литералом) показывали дыру того же
    рода, что уже закрыта для слов строки гейта: вердикт и колонки доклада обязаны читаться
    константами, иначе правка слова делает машинный разбор прогона молчаливым, а ранбук
    начинает называть состояние, которого программа не выдаёт.
    """
    words = {
        "LEG_NO_SIDECAR": "нет_бокового_файла",
        "LEG_UNREADABLE": "не_читается",
        "LEG_NOT_MEASURED": "не_измеряется",
        "SRC_SIDECAR": "боковой_файл",
        "SRC_COMPUTED": "вычислено_локально",
    }
    for name, value in words.items():
        assert getattr(oc, name) == value, f"{name} уехал: {getattr(oc, name)}"
    assert len(set(words.values())) == len(words), "слова разных смыслов совпали"

    verdict_words = {
        oc.OFFSITE_OK,
        oc.OFFSITE_MISSING,
        oc.OFFSITE_THINNER,
        oc.OFFSITE_UNVERIFIED,
        oc.OFFSITE_WRITE_FAILED,
        oc.OFFSITE_UNMEASURED,
        oc.OFFSITE_PLAIN_WAL,
    }
    assert verdict_words == {
        "OFFSITE_OK",
        "OFFSITE_MISSING",
        "OFFSITE_THINNER",
        "OFFSITE_UNVERIFIED",
        "OFFSITE_WRITE_FAILED",
        "OFFSITE_UNMEASURED",
        "OFFSITE_PLAIN_WAL",
    }, sorted(verdict_words)

    runbook = RUNBOOK_PATH.read_text(encoding="utf-8")
    named = ("нет_бокового_файла", "не_читается", "не_измеряется")
    absent = [word for word in named if f"`{word}`" not in runbook]
    assert not absent, f"ранбук обязан называть слова колонок доклада: {absent}"


def test_набор_инструментов_замкнут_а_перемонтаж_обязателен_у_transfer() -> None:
    """Инструментов ровно четыре, и держат их значения, а не догадка о выборе.

    Матрица зелёными оставила подмену значений `TOOL_REPORT`/`TOOL_VERIFY`/`TOOL_TRANSFER` и
    удаление любого из трёх элементов `TOOLS`: у программы появляется четвертый режим или
    пропадает нужный, а CLI принимает только то, что записано в `choices`. Пустой
    `REMOUNT_FORCED_TOOLS` — это снятая обязательность перемонтажа у переноса (`ADR-085` п. 3).

    Срезом 2026-12-10 к набору добавлен `retrieve`, а обязательность перемонтажа перешла на оба
    направления: у подъёма четвёртый счёт — единственный, который отличает «прочитали с сервера»
    от «прочитали из кэша `davfs2`». Имя проверки прежнее намеренно: его цитирует датированная
    таблица матрицы `ADR-085` п. 13, и переписывать её под новое имя — это правка замера.
    """
    assert (oc.TOOL_REPORT, oc.TOOL_VERIFY, oc.TOOL_TRANSFER, oc.TOOL_RETRIEVE) == (
        "report",
        "verify",
        "transfer",
        "retrieve",
    )
    assert oc.TOOLS == (
        oc.TOOL_REPORT,
        oc.TOOL_VERIFY,
        oc.TOOL_TRANSFER,
        oc.TOOL_RETRIEVE,
    ), oc.TOOLS
    assert len(oc.TOOLS) == len(set(oc.TOOLS)) == 4, oc.TOOLS
    assert set(oc.REMOUNT_FORCED_TOOLS) == {
        oc.TOOL_TRANSFER,
        oc.TOOL_RETRIEVE,
    }, oc.REMOUNT_FORCED_TOOLS

    parser = oc.build_parser()
    for tool in oc.TOOLS:
        parsed = parser.parse_args(["--tool", tool, "--carrier-dir", "x", "--offsite-dir", "y"])
        assert parsed.tool == tool
        assert parsed.staging_dir is None, "каталог поднятых копий подставлен по умолчанию"
    with pytest.raises(SystemExit):
        parser.parse_args(["--tool", "rehearse", "--carrier-dir", "x", "--offsite-dir", "y"])


def _child_env() -> dict[str, str]:
    """Среду потомка без крюков покрытия: отдельно запущенный процесс измеряет себя сам.

    Шаг `pytest --cov` (job «тесты и покрытие») оставляет в среде потомков и `COVERAGE_*`, и
    `COV_CORE_*`: по второму семейству `pytest-cov` включает в самом потомке собственный
    измеритель, и тот пишет файл **без веток**. Файл без веток рядом с файлом основной сессии
    ломает её сбор: `coverage` отказывает «Can't combine statement coverage data with branch
    data», и job краснеет не из-за находки, а из-за механизма (замер CI `48397435652`). Ответ
    за покрытие держит основная сессия (`source = ["apps", "packages"]`), а прогон переносчика
    как программы измеряет код возврата и текст доклада, а не свои ветки: переносчик —
    `scripts/`, вне источника покрытия по построению.
    """
    drop = ("COVERAGE_", "COV_CORE_", "PYTEST_", "COV_")
    env = {key: value for key, value in os.environ.items() if not key.startswith(drop)}
    env["PYTHONUTF8"] = "1"
    return env


def test_программа_отвечает_кодом_и_последней_строкой_вердикта(fix: Fixture) -> None:
    """Точки входа `run`/`main` исполняются как программа: офлайн их никто не звал.

    Три зелёных ряда матрицы (`argv is None` в `run`, `raise SystemExit(main())`, поиск
    каталога по `label != label` в `print_report`) относились к коду, который проверки не
    вызывают вовсе: шага CI и живой прогон это не отменяет, но офлайн переносчик мог
    перестать запускаться вообще, а CI остался бы зелёным. Проверка зовёт модуль так же, как
    зовёт его шаг `deploy-check`: отдельным процессом штатного интерпретатора. Третья проба
    держит честность самого CLI: на машине без перечня монтирования (`/proc/mounts` нет) он
    обязан докладывать `OFFSITE_UNMEASURED`, а не код 0, даже когда перенос уже исполнен.
    """
    standard_carrier(fix.carrier)
    fix.store.mkdir(parents=True, exist_ok=True)

    def call(carrier: Path, store: Path, tool: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(MODULE_PATH),
                "--tool",
                tool,
                "--carrier-dir",
                str(carrier),
                "--offsite-dir",
                str(store),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=_child_env(),
            cwd=str(fix.root),
            check=False,
        )

    empty = call(fix.carrier, fix.store, oc.TOOL_REPORT)
    assert empty.returncode == oc.EXIT_ALERT, (empty.returncode, empty.stdout, empty.stderr)
    lines = [line for line in empty.stdout.splitlines() if line.strip()]
    assert lines[0].startswith("хранилище\t"), lines[:3]
    assert any(line.startswith("глубина\t") for line in lines), lines
    assert any(line.startswith("пара\t") for line in lines), (
        "копия без двойника обязана печататься строкой `пара`: иначе «нет двойника» "
        "не отличить от «двойник есть» формой строки"
    )
    counts: dict[tuple[str, str], int] = {}
    for line in lines:
        if line.startswith("каталог\t"):
            parts = line.split("\t")
            counts[(parts[1], parts[2])] = int(parts[4])
    for label, expected in {
        scan.label: len(scan.units) for scan in oc.scan_side(fix.carrier)
    }.items():
        assert counts.get((label, "носитель")) == expected, (label, expected, counts)
        assert counts.get((label, "хранилище")) == 0, (label, counts)
    assert lines[-1].startswith("вердикт "), lines[-1]
    assert oc.OFFSITE_MISSING in lines[-1], lines[-1]

    broken = call(fix.root / "носителя-нет", fix.store, oc.TOOL_REPORT)
    assert broken.returncode == oc.EXIT_USAGE, (broken.returncode, broken.stderr)
    assert "отказ:" in broken.stderr, broken.stderr

    transfer_run(fix)
    covered = call(fix.carrier, fix.store, oc.TOOL_REPORT)
    last = covered.stdout.splitlines()[-1]
    assert covered.returncode == oc.EXIT_ALERT, last
    assert oc.OFFSITE_UNMEASURED in last, last
    assert oc.OFFSITE_MISSING not in last, last


def test_доклад_печатает_ноги_а_числа_заметки_согласуются_с_исходами(fix: Fixture) -> None:
    """Форма доклада — машинный разбор: `awk 'END {print}'` достаёт вердикт последней строкой.

    Матрица зелёными оставила подмену поиска каталога по метке в `print_report` (разбор
    напечатался бы отказом) и связку в условии печати строк `пара` (доклад начал бы печатать
    совпавшие копии, и «нет двойника» перестал бы различаться формой строки). Проверка
    печатает доклад целиком и сверяет числа заметки с исходами ног.
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    victim = _store_dump_ciphers(fix)[0]
    victim.write_bytes(victim.read_bytes() + b"tampered")

    report = oc.execute(
        fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    buffer = io.StringIO()
    oc.print_report(report, buffer)
    lines = [line for line in buffer.getvalue().splitlines() if line.strip()]

    assert lines[-1].startswith("вердикт "), lines[-1]
    assert oc.OFFSITE_UNVERIFIED in lines[-1], lines[-1]
    assert sum(1 for line in lines if line.startswith("сверка\t")) == len(report.legs), lines
    assert not any(line.startswith("пара\t") for line in lines), (
        "совпавшие копии печатаются строкой `пара`: отсутствие двойника перестаёт "
        "отличаться формой строки"
    )

    store_counts = {scan.label: len(scan.units) for scan in oc.scan_side(fix.store)}
    rows: dict[tuple[str, str], int] = {}
    for line in lines:
        if line.startswith("каталог\t"):
            parts = line.split("\t")
            rows[(parts[1], parts[2])] = int(parts[4])
    for label, expected in store_counts.items():
        assert rows.get((label, "хранилище")) == expected, (label, expected, rows)

    matched = sum(1 for leg in report.legs if leg.outcome == oc.ROW_MATCHED)
    differs = sum(1 for leg in report.legs if leg.outcome == oc.ROW_HASH_DIFFERS)
    missing = sum(1 for leg in report.legs if leg.outcome == oc.ROW_ABSENT)
    note = next((line for line in lines if "сверка хэшей:" in line), "")
    assert f"подтверждено {matched}, разошлось {differs}, без двойника {missing}" in note, note


def test_момент_доклада_подаётся_извне_и_не_подменяется_часами_процесса(fix: Fixture) -> None:
    """`now` прогона — параметр: доклад обязан хранить поданное значение.

    Подмена `now is not None` на `now is None` делала момент доклада «сейчас» процесса, и
    офлайн это не красило ничего: два прогона одного состояния получали разные отметки, а
    имя пробы и сверка по календарю копий (`ADR-029` п. 4) живут одной меткой UTC.
    """
    standard_carrier(fix.carrier)
    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert census.now == NOW, census.now

    report = oc.execute(fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED)
    assert report.census.now == NOW, report.census.now


def test_проба_записи_не_попадает_в_перечни_копий_а_её_временное_имя_читается_грамматикой(
    fix: Fixture,
) -> None:
    """Каталог проб, форма имени пробы и префикс временного файла заперты.

    Матрица зелёными оставила подмену `PROBE_DIR`, `PROBE_NAME_FMT`, `PROBE_UTC_FMT` и
    `TMP_PREFIX`: проба уезжала в `dumps` и попадала в перечень имён вне грамматики
    (`ADR-029` п. 4), а временное имя переносчика переставало читаться грамматикой носителя
    как незавершённая запись — и тогда остаток полускопированного файла выглядел бы мусором,
    а не признаком оборванной записи.
    """
    assert oc.PROBE_DIR not in oc.STORE_DIRS, "каталог проб стал категорией копий"
    assert oc.PROBE_NAME_FMT == "tbot-gate-probe-{utc}.bin", oc.PROBE_NAME_FMT
    assert oc.PROBE_UTC_FMT == "%Y%m%dT%H%M%SZ", oc.PROBE_UTC_FMT
    assert oc.TMP_PREFIX == ".tmp.", oc.TMP_PREFIX

    standard_carrier(fix.carrier)
    ok, detail = oc.write_probe(fix.store)
    assert ok, detail
    scans = _scans(fix.store)
    for label in oc.STORE_DIRS:
        assert scans[label].units == (), (label, scans[label].units)
        assert scans[label].unknown == (), (label, scans[label].unknown)

    wal_dir = fix.store / backup_catalog.CARRIER_WAL
    wal_dir.mkdir(parents=True, exist_ok=True)
    leftover = f"{oc.TMP_PREFIX}000000010000000000000004.AAAAAAAA"
    (wal_dir / leftover).write_bytes(b"unfinished")
    scan = oc.scan_category(backup_catalog.CARRIER_WAL, fix.store)
    assert scan.tmp_wal == (leftover,), (scan.tmp_wal, scan.unknown)


def test_короткая_форма_отпечатка_не_съедает_слова_об_отсутствующем_значении() -> None:
    """Колонка хэша печатается короткой формой, но только для настоящего отпечатка.

    Зелёный ряд матрицы (`len(value) == 64` → `!= 64`) означал, что короткая форма применяется к
    словам «не_измеряется» и «нет_бокового_файла»: оператор читал бы в колонке обрезанное слово
    вместо названного состояния, а сравнение полных значений при этом оставалось бы верным.
    """
    digest = "a" * 64
    assert oc.short(digest) == digest[:12], oc.short(digest)
    for word in (oc.LEG_NOT_MEASURED, oc.LEG_NO_SIDECAR, oc.LEG_UNREADABLE):
        assert oc.short(word) == word, oc.short(word)


def test_в_report_ног_нет_и_пустую_сводку_ног_не_печатается(fix: Fixture) -> None:
    """Граница режима держится отсутствием ног, а не напечатанным нулём.

    Зелёный ряд матрицы (`tool == TOOL_REPORT or not legs` → `and`) отличался только одним: при
    `verify` по носителю, где все копии — сироты, доклад начинал печатать строку «сверка хэшей:
    подтверждено 0, разошлось 0, без двойника 0». Ноль без проверки неотличим от проверки,
    которая ничего не нашла, — тот же смысл, что у трёх разных слов об отсутствующем хэше.
    """
    orphan = "tbot-20261203T070000Z-daily"
    add_dump(fix.carrier, orphan, b"ciph-sirota" * 20)
    dumps = fix.carrier / backup_catalog.CARRIER_DUMPS
    (dumps / f"{orphan}.dump.sha256").unlink()
    (dumps / f"{orphan}.dump.meta").unlink()

    report = oc.execute(fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED)
    assert report.legs == (), report.legs
    assert not any("сверка хэшей:" in note for note in report.notes), report.notes
    assert any(orphan in note for note in report.notes), report.notes

    verify = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert verify.legs == (), verify.legs
    assert not any("сверка хэшей:" in note for note in verify.notes), verify.notes


def test_заметки_о_чужих_именах_и_о_хвосте_перечня_печатаются_только_по_делу(fix: Fixture) -> None:
    """Заметка про имена вне грамматики не печатается там, где таких имён нет.

    Зелёный ряд матрицы (`scan.present and scan.unknown` → `or`) добавлял докладу строку «имён
    вне грамматики 0 — переносчик их не трогает» к каждому чистому каталогу хранилища: пустое
    замечание рядом с перечнем настоящих находок читается как находка. Второй ряд того же
    участка (`len(extra) <= _EXTRA_NAMES_SHOWN` → `<`) резал перечень лишних копий на единицу
    раньше: хвост «… ещё N» обязан появляться ровно тогда, когда что-то не напечатано.
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    clean = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert not any("вне грамматики" in note for note in clean.notes), clean.notes
    assert not any("ещё " in note for note in clean.notes), clean.notes

    store_dumps = fix.store_category(backup_catalog.CARRIER_DUMPS)
    for index in range(8):
        add_dump(fix.store, f"tbot-202612{10 + index:02d}T090000Z-daily", b"ciph-extra" * 10)
    eight = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    deep = [note for note in eight.notes if "глубже, чем на носителе" in note]
    assert len(deep) == 1, eight.notes
    assert "ещё" not in deep[0], deep[0]
    assert deep[0].count("tbot-") == 8, deep[0]

    add_dump(fix.store, "tbot-20261209T090000Z-daily", b"ciph-extra-ninth" * 10)
    (store_dumps / "совершенно-чужое-имя.bin").write_bytes(b"junk")
    ninth = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    deep9 = [note for note in ninth.notes if "глубже, чем на носителе" in note]
    assert len(deep9) == 1, ninth.notes
    assert "ещё 1" in deep9[0], deep9[0]
    assert any("имён вне грамматики 1" in note for note in ninth.notes), ninth.notes


# ─── 15. оффлайн-половина `check_on_host`: подъём копии с хранилища (`ADR-085` раздел 14) ───────

# Решение заказчика (ask `3a0d8e9a-ce08-4670-a5a3-2493e780a5e9`, ответ `check_on_host`): проверка
# «копию с хранилища можно поднять» заводится отдельно от сверки отпечатков. Причина в том, что
# у этой проверки появился бы собственный способ врать: на WebDAV файл есть, его имя и размер
# подходят, а шифртекст на сервере другой. Локальные отпечатки и `.sha256` самой копии этого не
# видят — видит только сравнение четырёх независимых счётов подъёма.
#
# Живая половина проверки гоняется на площадке в окне обновления (тот же ask, ответ `not_now`:
# окно не назначено), поэтому здесь измеряется правило офлайн: какие счёта считаются, чем
# называется каждый отказ, и куда подъёму писать нельзя.


class PullLegView(Protocol):
    """Ноги подъёма — ровно те поля, которые читает этот файл проверок.

    Модуль носителя загружен файлом (`load_script`), поэтому его класс из теста не виден; протокол
    нужен, чтобы helper подъёма был аннотирован, и описывает он только читаемое — ни одного лишнего
    поля.
    """

    category: str
    stem: str
    cipher: str
    kind: str
    source: str
    source_how: str
    store: str
    staged: str
    after_remount: str
    size_expected: int
    size_staged: int
    outcome: str
    note: str


class ReportView(Protocol):
    """Доклад одного прогона — ровно те поля, которые читает этот файл проверок."""

    tool: str
    remounted: bool
    remount_note: str
    verdicts: tuple[str, ...]
    findings: tuple[str, ...]
    notes: tuple[str, ...]
    pulls: tuple[PullLegView, ...]
    pulled_bytes: int
    pulled_files: int
    staging: Path | None

    @property
    def exit_code(self) -> int: ...

    @property
    def verdict_line(self) -> str: ...


def retrieve_run(
    fixt: Fixture,
    staging: Path,
    mounted: tuple[bool, str] = MOUNTED,
    remount: Callable[[Path], tuple[bool, str]] = _fake_remount,
    mode_gate: Callable[
        [
            Path,
        ],
        ModeFixView,
    ]
    | None = None,
) -> ReportView:
    """Поднять копии в каталог `staging`.

    Возврат приводится к протоколу `cast`ом (тот же приём, что у `cast("Callable…", …)` в других
    контрактах): типы модуля, загруженного файлом, из теста не видны.
    """
    return cast(
        "ReportView",
        oc.execute(
            fixt.carrier,
            fixt.store,
            oc.TOOL_RETRIEVE,
            now=NOW,
            mounted=mounted,
            ask_remount=False,
            remount=remount,
            staging=staging,
            **_mode_gate_kwargs(mode_gate),
        ),
    )


def _prepared(fix: Fixture) -> None:
    """Носитель со стандарными копиями и хранилище, куда эти копии уже перенесены."""
    standard_carrier(fix.carrier)
    transfer_run(fix)


def _staged_ciphers(staging: Path) -> dict[str, Path]:
    return {
        path.name: path for path in staging.rglob("*") if path.is_file() and path.suffix == ".gpg"
    }


def _store_state(fix: Fixture) -> dict[str, str]:
    """Отпечатки всех файлов хранилища: снимок «до» для проверки, что подъём ничего не снимает."""
    state: dict[str, str] = {}
    for path in sorted(fix.store.rglob("*")):
        if path.is_file():
            state[path.relative_to(fix.store).as_posix()] = _sha(path)
    return state


def test_исходы_подъёма_замкнуты_и_не_пересекаются_с_исходами_сверки() -> None:
    """У подъёма свой закрытый набор исходов, и он не склеен с набором сверки.

    Два домена склеить — значит прочитать «сверено» как «поднято»: `совпало` у сверки означает
    «отпечатки сходятся на сервере», а у подъёма — «тот же шифртекст оказался у нас в руках».
    Поэтому значения заперты буквально, пересечение с `ROW_OUTCOMES` запрещено, и каждый исход
    обязан и выставляться, и читаться в модуле: константа, которую никто не выставляет, — это
    дыра, а не закрытый набор.
    """
    assert (
        oc.PULL_MATCHED,
        oc.PULL_ABSENT,
        oc.PULL_WRITE_FAILED,
        oc.PULL_DIFFERS,
        oc.PULL_STALE,
    ) == (
        "поднято_совпало",
        "не_поднимается",
        "не_записывается",
        "поднятое_разошлось",
        "поднято_без_сверки_после_перемонтажа",
    )
    assert set(oc.PULL_OUTCOMES) == {
        oc.PULL_MATCHED,
        oc.PULL_ABSENT,
        oc.PULL_WRITE_FAILED,
        oc.PULL_DIFFERS,
        oc.PULL_STALE,
    }, oc.PULL_OUTCOMES
    assert len(oc.PULL_OUTCOMES) == len(set(oc.PULL_OUTCOMES)) == 5, oc.PULL_OUTCOMES
    overlap = set(oc.PULL_OUTCOMES) & set(oc.ROW_OUTCOMES)
    assert not overlap, f"домены сверки и подъёма склеились: {sorted(overlap)}"

    tree = _tree()
    assigned = {
        sub.id
        for node in ast.walk(tree)
        if isinstance(node, ast.keyword) and node.arg == "outcome"
        for sub in ast.walk(node.value)
        if isinstance(sub, ast.Name)
    }
    read = {
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id.startswith("PULL_")
    }
    for name, token in (
        ("PULL_MATCHED", oc.PULL_MATCHED),
        ("PULL_ABSENT", oc.PULL_ABSENT),
        ("PULL_WRITE_FAILED", oc.PULL_WRITE_FAILED),
        ("PULL_DIFFERS", oc.PULL_DIFFERS),
        ("PULL_STALE", oc.PULL_STALE),
    ):
        assert name in assigned, f"исход {token} никто не выставляет: он недостижим"
        assert name in read, f"исход {token} никто не читает: разбор его теряет"


def test_подъём_берёт_по_одной_свежайшей_копии_класса_и_кладёт_их_как_носитель(
    fix: Fixture,
) -> None:
    """Поднимаемое множество — то же, что у строки гейта, а раскладка — раскладка носителя.

    Второй грамматики отбора быть не должно: «свежайшая копия» не обязана значить разное в двух
    местах одного прогона. Раскладка — каталоги `dumps`/`bases`/`wal` с тройками целиком:
    `deploy/backup/restore-verify.sh` принимает каталог через `TBOT_BACKUP_DIR`, и каталог,
    где у копии нет `.meta`, перестал бы быть входом восстановления. И подъём ничего не стирает:
    ни на хранилище, ни в самом каталоге.
    """
    _prepared(fix)
    before = _store_state(fix)
    wanted = oc.newest_units(oc.scan_side(fix.carrier))
    assert len(wanted) == 6, [(unit.category, unit.kind) for unit in wanted]

    staging = fix.root / "поднятое"
    report = retrieve_run(fix, staging)
    assert report.exit_code == oc.EXIT_OK, report.verdict_line
    assert {(leg.category, leg.kind, leg.stem) for leg in report.pulls} == {
        (unit.category, unit.kind, unit.stem) for unit in wanted
    }, report.pulls

    written = 0
    staged_units = {
        (scan.label, unit.stem): unit for scan in oc.scan_side(staging) for unit in scan.units
    }
    for leg in report.pulls:
        staged = staging / leg.category / leg.cipher
        remote = fix.store / leg.category / leg.cipher
        assert staged.is_file(), staged
        assert staged.read_bytes() == remote.read_bytes(), leg
        assert leg.size_expected == staged.stat().st_size == remote.stat().st_size, leg
        unit = staged_units[(leg.category, leg.stem)]
        assert unit.cipher == leg.cipher, (leg, unit)
        written += sum((staging / leg.category / name).stat().st_size for name in unit.files)
        for name in unit.files:
            assert (staging / leg.category / name).is_file(), name
    assert report.pulled_bytes == written, (report.pulled_bytes, written)
    assert report.pulled_files == sum(len(unit.files) for unit in staged_units.values()), (
        report.pulled_files,
        sorted(staged_units),
    )

    # Поднятый каталог читается грамматикой носителя: имена те же, тройки полные, брака нет.
    for label in oc.STORE_DIRS:
        scan = oc.scan_category(label, staging)
        assert scan.present, (label, scan.reason)
        assert (scan.unknown, scan.tmp_wal) == ((), ()), (label, scan.unknown, scan.tmp_wal)
        expected = sorted(unit.stem for unit in wanted if unit.category == label)
        assert sorted(unit.stem for unit in scan.units) == expected, (label, scan.units)
        assert all(unit.complete for unit in scan.units), (label, scan.units)

    # Хранилище после подъёма не изменилось ни на файл, и поднятое не стирается при повторе.
    sentinel = staging / backup_catalog.CARRIER_DUMPS / "сторож.txt"
    sentinel.write_text("не трогать\n", encoding="utf-8")
    again = retrieve_run(fix, staging)
    assert again.exit_code == oc.EXIT_OK, again.verdict_line
    assert sentinel.is_file(), "повторный подъём снял чужой файл в каталоге поднятых копий"
    assert _store_state(fix) == before, "подъём изменил хранилище: он обязан только читать"
    assert len(_staged_ciphers(staging)) == len(report.pulls), sorted(_staged_ciphers(staging))


def test_четыре_счёта_подъёма_разойдутся_если_на_сервере_другой_шифртекст(
    fix: Fixture,
) -> None:
    """Смысл проверки: файл есть, размер тот же, а шифртекст другой — и это видно только подъёму.

    Локальный `.sha256` носителя, боковой файл самой копии на хранилище и размер — три места,
    которые такое расхождение молча принимают: подменённый шифртекст на сервере остаётся копией
    «нормальной формы». Отчётливость держат четыре независимых счёта: значение из `.sha256`
    носителя, отпечаток прочитанного с хранилища, отпечаток поднятого файла и отпечаток с
    хранилища после перемонтажа. Третий счёт обязан измеряться по поднятому файлу, а не
    копироваться из первого, иначе «подняли» и «положили рядом то же, что ожидали» неразличимы.
    """
    _prepared(fix)
    daily = next(
        unit for unit in oc.newest_units(oc.scan_side(fix.carrier)) if unit.kind == "daily"
    )
    healthy = retrieve_run(fix, fix.root / "поднятое")
    good = next(leg for leg in healthy.pulls if leg.stem == daily.stem)
    assert good.outcome == oc.PULL_MATCHED, good
    assert tuple(
        len(value) for value in (good.source, good.store, good.staged, good.after_remount)
    ) == (64, 64, 64, 64), good
    assert good.source == good.store == good.staged == good.after_remount, good
    sidecar_text = (
        fix.carrier / backup_catalog.CARRIER_DUMPS / f"{daily.stem}.dump.sha256"
    ).read_text(encoding="utf-8")
    assert good.source == sidecar_text.split()[0], good
    assert good.source_how == oc.SRC_SIDECAR, good

    victim = fix.store / backup_catalog.CARRIER_DUMPS / daily.cipher
    payload = victim.read_bytes()
    victim.write_bytes(b"X" + payload[1:])
    assert victim.stat().st_size == len(payload), "подмена обязана сохранять размер"

    bad = retrieve_run(fix, fix.root / "поднятое-2")
    leg = next(item for item in bad.pulls if item.stem == daily.stem)
    assert leg.outcome == oc.PULL_DIFFERS, leg
    assert leg.store == leg.staged == leg.after_remount, leg
    assert leg.source != leg.staged, leg
    staged = fix.root / "поднятое-2" / backup_catalog.CARRIER_DUMPS / daily.cipher
    assert _sha(staged) == leg.store, "третий счёт не измерен по поднятому файлу"

    # Переписанный шифртекст при сохранённом размере не замечает ни один прежний счёт: вердикт
    # вынесен единственно из четырёх счётов подъёма, и других вердиктов у прогона нет.
    assert bad.verdicts == (oc.OFFSITE_UNVERIFIED,), bad.verdict_line
    assert bad.exit_code == oc.EXIT_ALERT, bad.exit_code
    assert any(
        "поднятое с хранилища не равно тому, что лежит на носителе" in finding
        for finding in bad.findings
    ), bad.findings
    summary = next(note for note in bad.notes if "подъём копий:" in note)
    assert "разошлось 1" in summary, summary
    assert "совпало 5" in summary, summary


def test_подъём_без_счёта_после_перемонтажа_не_бывает_зелёным(fix: Fixture) -> None:
    """Перемонтаж у подъёма обязателен и не выключается флагом; без него подъём не доказан.

    `davfs2` читает через локальный кэш: три счёта могут сойтись на кэшированных байтах, и
    «подняли» означало бы «прочитали из кэша этой же машины». Поэтому нога `поднято_без_сверки_после_
    перемонтажа` — не зелёная и не отсутствующая: она называется, и прогон с ней отвечает кодом `3`.
    """
    _prepared(fix)
    calls: list[str] = []

    def ok_remount(target: Path) -> tuple[bool, str]:
        calls.append(str(target))
        return True, "тест: перемонтировано"

    green = retrieve_run(fix, fix.root / "поднятое", remount=ok_remount)
    assert calls == [str(fix.store)], "подъём обязан снимать монтаж сам, без всякого флага"
    assert green.remounted is True, green.remount_note
    assert all(leg.after_remount != oc.LEG_NOT_MEASURED for leg in green.pulls), green.pulls

    calls.clear()

    def failing_remount(target: Path) -> tuple[bool, str]:
        calls.append(str(target))
        return False, "тест: монтаж не сняли"

    stale = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_RETRIEVE,
        now=NOW,
        mounted=MOUNTED,
        ask_remount=False,
        remount=failing_remount,
        staging=fix.root / "поднятое-2",
    )
    assert calls == [str(fix.store)], "попытка снять монтаж обязана делаться и при отказе"
    assert stale.remounted is False, stale.remount_note
    assert stale.pulls, stale.pulls
    assert all(leg.outcome == oc.PULL_STALE for leg in stale.pulls), stale.pulls
    assert all(leg.after_remount == oc.LEG_NOT_MEASURED for leg in stale.pulls), stale.pulls
    assert oc.OFFSITE_UNMEASURED in stale.verdicts, stale.verdict_line
    assert stale.exit_code == oc.EXIT_ALERT, stale.exit_code
    assert "поднято без счёта «после перемонтажа»" in stale.verdict_line, stale.verdict_line


def test_подъём_не_пишет_ни_в_перечень_копий_носителя_ни_на_хранилище(fix: Fixture) -> None:
    """Каталог поднятых копий называет человек, и называет так, чтобы не попасть в перечень копий.

    `backup_catalog`, `--tool copies` (`ADR-035`) и уборка ретенции считают копии в
    `dumps`/`bases`/`wal` локального носителя: поднятая копия, попавшая туда же, выглядела бы
    «глубина больше плана», а при давлении потолка ретенция сняла бы не тот файл. Подъём на само
    хранилище врёт иначе: «подняли» и «лежит там же» — разные утверждения. Оба отказа произносятся
    **до** первой записи: полуподнятый каталог оператор разбирал бы руками.
    """
    _prepared(fix)
    with pytest.raises(oc.CatalogError) as none:
        oc.execute(
            fix.carrier, fix.store, oc.TOOL_RETRIEVE, now=NOW, mounted=MOUNTED, remount=_no_remount
        )
    assert none.value.code == oc.EXIT_USAGE, none.value.detail
    assert "--staging-dir" in none.value.detail, none.value.detail

    inside_carrier = fix.carrier / "поднятое"
    with pytest.raises(oc.CatalogError) as inner:
        oc.execute(
            fix.carrier,
            fix.store,
            oc.TOOL_RETRIEVE,
            now=NOW,
            mounted=MOUNTED,
            remount=_no_remount,
            staging=inside_carrier,
        )
    assert inner.value.code == oc.EXIT_USAGE, inner.value.detail
    assert "носителя" in inner.value.detail, inner.value.detail
    assert not inside_carrier.exists(), "отказ прозвучал после записи"

    with pytest.raises(oc.CatalogError) as on_store:
        oc.check_staging(fix.carrier, fix.store, fix.store / "поднятое")
    assert on_store.value.code == oc.EXIT_USAGE, on_store.value.detail
    assert "хранилища" in on_store.value.detail, on_store.value.detail

    with pytest.raises(oc.CatalogError) as over_carrier:
        oc.check_staging(fix.carrier, fix.store, fix.root)
    assert over_carrier.value.code == oc.EXIT_USAGE, over_carrier.value.detail
    assert "поверх перечня" in over_carrier.value.detail, over_carrier.value.detail

    # Каталог поднятых копий нельзя и создать: отказ произносится до подъёма и называется
    # отдельным кодом, потому что это предпосылка машины, а не отказ оператора в пути.
    file_parent = fix.root / "файл-поднимать-поверх-него-нельзя"
    file_parent.write_text("данные\n", encoding="utf-8")
    with pytest.raises(oc.CatalogError) as uncreatable:
        oc.check_staging(fix.carrier, fix.store, file_parent / "поднятое")
    assert uncreatable.value.code == oc.EXIT_UNEXPECTED, uncreatable.value.detail
    assert "не создан" in uncreatable.value.detail, uncreatable.value.detail

    with pytest.raises(oc.CatalogError) as covered:
        oc.check_staging(fix.carrier, fix.store / "вложенное", fix.store)
    assert covered.value.code == oc.EXIT_USAGE, covered.value.detail
    assert "монтирования" in covered.value.detail, covered.value.detail

    not_a_dir = fix.root / "файл-а-не-каталог"
    not_a_dir.write_text("не каталог\n", encoding="utf-8")
    with pytest.raises(oc.CatalogError) as wrong:
        oc.check_staging(fix.carrier, fix.store, not_a_dir)
    assert wrong.value.code == oc.EXIT_USAGE, wrong.value.detail
    assert "не каталог" in wrong.value.detail, wrong.value.detail

    link = fix.root / "поднятое-через-симлинк"
    _symlink_or_skip(link, fix.carrier)
    with pytest.raises(oc.CatalogError) as symlink:
        oc.check_staging(fix.carrier, fix.store, link)
    assert symlink.value.code == oc.EXIT_USAGE, symlink.value.detail
    assert "симлинк" in symlink.value.detail, symlink.value.detail

    # Каталог, которого нет, создаётся: оператор обязан назвать пустое место.
    created = fix.root / "впервые-созданный" / "глубже"
    resolved = oc.check_staging(fix.carrier, fix.store, created)
    assert created.is_dir(), created
    assert resolved.path == created.resolve(), resolved
    assert resolved.mode.after in oc.STAGING_MODE_PAIR or resolved.mode.finding, resolved.mode


def test_несмонтированное_хранилище_и_пустой_носитель_называются_по_разному(
    fix: Fixture,
) -> None:
    """Две пустые подборки подъёма — две разные находки, и обе не зелёные.

    «Хранилище не отвечает» и «поднимать нечего, потому что на носителе нет полных копий» — разные
    ответы на один пустой перечень ног. Смешав их, программа стала бы врать про перечень копий
    там, где она ничего не читала, и наоборот.
    """
    _prepared(fix)
    unmounted = retrieve_run(
        fix, fix.root / "поднятое", mounted=(False, "тест: davfs2 не отвечает"), remount=_no_remount
    )
    assert unmounted.pulls == (), unmounted.pulls
    assert oc.OFFSITE_UNMEASURED in unmounted.verdicts, unmounted.verdict_line
    assert any(
        "копии не поднимались" in finding for finding in unmounted.findings
    ), unmounted.findings
    assert not any(
        "поднимать оказалось нечего" in finding for finding in unmounted.findings
    ), unmounted.findings

    orphan = "tbot-20261203T070000Z-daily"
    empty = fix.root / "носитель-без-полных-копий"
    add_dump(empty, orphan, b"ciph-sirota" * 20)
    (empty / backup_catalog.CARRIER_DUMPS / f"{orphan}.dump.sha256").unlink()
    (empty / backup_catalog.CARRIER_DUMPS / f"{orphan}.dump.meta").unlink()
    barren = oc.execute(
        empty,
        fix.store,
        oc.TOOL_RETRIEVE,
        now=NOW,
        mounted=MOUNTED,
        ask_remount=False,
        remount=_fake_remount,
        staging=fix.root / "поднятое-2",
    )
    assert barren.pulls == (), barren.pulls
    assert oc.OFFSITE_UNMEASURED in barren.verdicts, barren.verdict_line
    assert any(
        "поднимать оказалось нечего" in finding for finding in barren.findings
    ), barren.findings


def test_строк_подъёма_нет_там_где_подъёма_не_было_а_в_retrieve_они_полные(fix: Fixture) -> None:
    """Граница режима держится отсутствием строк доклада, а не напечатанным нулём.

    Тот же приём, что у трёх разных слов об отсутствующем хэше: ноль без проверки неотличим от
    проверки, которая ничего не нашла. В `report` и `verify` строк `подъём` нет вовсе, а в
    `retrieve` их ровно по одной на свежайшую копию класса, и все четыре счёта в них напечатаны.
    """
    _prepared(fix)
    for tool in (oc.TOOL_REPORT, oc.TOOL_VERIFY, oc.TOOL_TRANSFER):
        other = oc.execute(
            fix.carrier,
            fix.store,
            tool,
            now=NOW,
            mounted=MOUNTED,
            ask_remount=False,
            remount=_fake_remount,
        )
        assert other.pulls == (), (tool, other.pulls)
        assert other.staging is None, (tool, other.staging)
        buffer = io.StringIO()
        oc.print_report(other, buffer)
        rows = [line for line in buffer.getvalue().splitlines() if line.strip()]
        assert not any(line.startswith("подъём\t") for line in rows), (tool, rows)
        assert not any(line.startswith("поднято\t") for line in rows), (tool, rows)

    staging = fix.root / "поднятое"
    report = retrieve_run(fix, staging)
    buffer = io.StringIO()
    oc.print_report(report, buffer)
    rows = [line for line in buffer.getvalue().splitlines() if line.strip()]
    pulled_rows = [line for line in rows if line.startswith("подъём\t")]
    assert len(pulled_rows) == len(report.pulls), (len(pulled_rows), len(report.pulls))
    for line in pulled_rows:
        assert len(line.split("\t")) == 12, line
    summary = [line for line in rows if line.startswith("поднято\t")]
    assert len(summary) == 1, rows
    assert f"байт={report.pulled_bytes}" in summary[0], summary
    assert f"файлов={report.pulled_files}" in summary[0], summary
    assert f"куда={staging}" in summary[0], summary
    assert any("подъём копий:" in line for line in rows), rows
    assert f"совпало {len(report.pulls)}" in next(
        line for line in rows if "подъём копий:" in line
    ), rows
    assert "поднято" in report.verdict_line, report.verdict_line
    assert rows[-1].startswith("вердикт "), rows[-1]


def test_cli_с_retrieve_отвечает_кодом_и_не_пишет_без_каталога_поднятых_копий(
    fix: Fixture,
) -> None:
    """CLI вызывается как программа: три отказа по аргументам и один честный вердикт.

    `--staging-dir` без `--tool retrieve` — оператор мог описаться в инструменте, а молчаливое
    игнорирование прочиталось бы как «копии куда-то легли». `--tool retrieve` без `--staging-dir`
    — код `2` до всякого чтения. И третья проба держит честность на машине без перечня
    монтирования (её и исполняет CI): вердикт `OFFSITE_UNMEASURED`, код `3`, каталог создан, но
    пуст — то есть подъём не исполнился и не прикинулся зелёным.
    """
    _prepared(fix)

    def call(*extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(MODULE_PATH),
                "--carrier-dir",
                str(fix.carrier),
                "--offsite-dir",
                str(fix.store),
                *extra,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=_child_env(),
            cwd=str(fix.root),
            check=False,
        )

    missing = call("--tool", oc.TOOL_RETRIEVE)
    assert missing.returncode == oc.EXIT_USAGE, (missing.returncode, missing.stderr)
    assert "--staging-dir" in missing.stderr, missing.stderr

    surplus = call("--tool", oc.TOOL_REPORT, "--staging-dir", str(fix.root / "поднятое"))
    assert surplus.returncode == oc.EXIT_USAGE, (surplus.returncode, surplus.stderr)
    assert "retrieve" in surplus.stderr, surplus.stderr
    assert not (fix.root / "поднятое").exists(), "отказ прозвучал после записи"

    staging = fix.root / "поднятое-3"
    unmounted = call("--tool", oc.TOOL_RETRIEVE, "--staging-dir", str(staging))
    assert unmounted.returncode == oc.EXIT_ALERT, (unmounted.returncode, unmounted.stdout)
    lines = [line for line in unmounted.stdout.splitlines() if line.strip()]
    assert lines[-1].startswith("вердикт "), lines[-1]
    assert oc.OFFSITE_UNMEASURED in lines[-1], lines[-1]
    assert staging.is_dir(), "каталог поднятых копий обязан быть назван и создан"
    assert not any(line.startswith("подъём\t") for line in lines), lines


def test_подъём_не_монтирует_и_не_расшифровывает_сам_а_уровней_у_него_нет() -> None:
    """Подъём читает и пишет файлы; монтаж ему подаёт вызывающий слой, а уровни — не его дело.

    Второй реализации перемонтажа быть не должно: порядок «снять, дождаться autofs, перечитать
    перечень» заперт за `remount_store`, и у подъёма он тот же, что у переноса. Расшифровки и
    подъёма базы в модуле нет — это `deploy/backup/restore-verify.sh`. И у политик гейта нет
    родов для исходов подъёма: строка `offsite_store` подъём не печатает, а уровни для новой
    строки назначает только заказчик (`ADR-085` поправка 1), поэтому проверка краснеет, если
    кто-то проведёт подъём через гейт без решения заказчика.
    """
    tree = _tree()
    pull_functions = ("pull_units", "check_staging", "_pull_fold", "_fold_pull")
    for name in pull_functions:
        function = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == name
        )
        called = {
            (node.func.id if isinstance(node.func, ast.Name) else node.func.attr)
            for node in ast.walk(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name | ast.Attribute)
        }
        forbidden = {
            "remount_store",
            "umount_backends",
            "libc_umount2",
            "await_automount",
            "_mount_lines",
            "automount_armed",
            "write_probe",
        }
        assert not (called & forbidden), f"{name} сама снимает монтаж: {sorted(called & forbidden)}"
        assert "write_chunks" in called or name != "pull_units", "запись идёт не общим примитивом"

    lowered = MODULE_PATH.read_text(encoding="utf-8").lower()
    for token in ("pg_restore", "pg_dump", "--decrypt", "gpg ", "otp", "passphrase"):
        assert token not in lowered, f"модуль перестал быть только переносчиком байтов: {token}"

    policy_text = POLICY_PATH.read_text(encoding="utf-8")
    assert (
        "PULL_" not in policy_text
    ), "исходы подъёма попали в разбор строки гейта: уровни для них назначает только заказчик"
    policy = load_script("deploy_policy")
    leg_groups = (
        policy.OFFSITE_THIN_COVERAGE_LEGS,
        policy.OFFSITE_CIPHER_LEGS,
        policy.OFFSITE_PRECONDITION_LEGS,
    )
    flat = {token for group in leg_groups for token in group}
    assert not flat & set(oc.PULL_OUTCOMES), "рода подъёма получили уровень без решения заказчика"


def test_пустой_класс_копий_не_вызывает_тревоги_а_отсутствующий_каталог_не_выдумывает_ног(
    fix: Fixture,
) -> None:
    """Пустой класс и отсутствующий каталог: программа называет состояние, а не тревогу.

    Оба случая закрывают по границе, у которой иначе нет наблюдаемой разницы.

    * Класс пуст с обеих сторон (каталог есть, копий нет). Глубина считается парой чисел, и
      «тоньше» обязано означать «на хранилище меньше, чем на носителе, причём на носителе есть
      что терять»: при нуле с обеих сторон тревога была бы выдумана, и именно поэтому в мере
      стоит отдельное условие про ненулевой локальный класс. Сняв его — и пустой класс становится
      `OFFSITE_THINNER`, то есть прогон требует действия там, где ничего не менялось.
    * Каталога класса у носителя нет вовсе. Подъём обязан не выдумывать ног по этому классу и
      не падать: у отсутствующего каталога пустой перечень единиц, поэтому снятый guard ветви
      «каталога нет или метка вне закрытого перечня» наблюдаемо ничего не меняет — это
      названная эквивалентность, и держится она именно этими двумя фактами: `present is False`
      и пустой перечень единиц. Метка категории приходит из самого закрытого перечня
      (`scan_side`), поэтому второй её половины условия в каталоге носителя встретиться не может.
    """
    _prepared(fix)
    for side in (fix.carrier, fix.store):
        for path in sorted((side / backup_catalog.CARRIER_BASES).iterdir()):
            path.unlink()

    empty = oc.execute(fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED)
    assert empty.verdicts == (), empty.verdict_line
    assert oc.OFFSITE_THINNER not in empty.verdicts, empty.verdict_line
    assert empty.exit_code == oc.EXIT_OK, empty.exit_code

    empty_pull = retrieve_run(fix, fix.root / "поднятое")
    assert empty_pull.exit_code == oc.EXIT_OK, empty_pull.verdict_line
    assert {leg.category for leg in empty_pull.pulls} == {
        backup_catalog.CARRIER_DUMPS,
        backup_catalog.CARRIER_WAL,
    }, empty_pull.pulls
    assert not any(leg.kind == "full" for leg in empty_pull.pulls), empty_pull.pulls

    # Теперь каталога bases у носителя нет вовсе: подъём по нему молчит, доклад называет границу.
    (fix.carrier / backup_catalog.CARRIER_BASES).rmdir()
    missing = oc.scan_category(backup_catalog.CARRIER_BASES, fix.carrier)
    assert missing.present is False, missing.reason
    assert missing.units == (), missing.units
    assert [scan.label for scan in oc.scan_side(fix.carrier)] == list(oc.STORE_DIRS), oc.STORE_DIRS

    report = retrieve_run(fix, fix.root / "поднятое-2")
    assert not any(
        leg.category == backup_catalog.CARRIER_BASES for leg in report.pulls
    ), report.pulls
    assert {leg.category for leg in report.pulls} == {
        backup_catalog.CARRIER_DUMPS,
        backup_catalog.CARRIER_WAL,
    }, report.pulls
    assert any("bases" in note and "каталога нет" in note for note in report.notes), report.notes
    assert oc.OFFSITE_THINNER not in report.verdicts, report.verdict_line


def test_свежайшая_копия_класса_выбирается_по_имени_и_порядок_внутри_класса_строгий(
    fix: Fixture,
) -> None:
    """Отбор свежайшей копии пересчитывается вторым счётом, а ничьей внутри класса не бывает.

    Здесь держится база, на которой стоят и подъём, и строка гейта: `newest_units` выбирает
    максимум по `order` внутри одной пары «каталог + класс», и этот максимум обязан быть
    единственным. Проверка пересчитывает победителя вторым независимым счётом — `max` по тому же
    порядку, — и требует, чтобы внутри одного класса порядки не повторялись. Порядок даёт имя
    шифртекста (`ADR-029` п. 4), а имена в каталоге уникальны, поэтому равных порядков у копий
    одного класса не бывает и выбор не зависит от порядка обхода каталога: два подъёма одного и
    того же носителя обязаны поднимать одни и те же файлы.

    Копии **разных** классов, снятые в одну секунду, остаются разными ключами и поднимаются обе:
    это названо отдельной пробой, потому что совпадает у них метка времени, а не порядок.
    """
    _prepared(fix)
    same_instant = "tbot-20261209T060000Z"
    add_dump(fix.carrier, f"{same_instant}-daily", b"ciph-tie-daily" * 12)
    add_dump(fix.carrier, f"{same_instant}-weekly", b"ciph-tie-weekly" * 12)
    transfer_run(fix)

    scans = oc.scan_side(fix.carrier)
    chosen = oc.newest_units(scans)
    assert len(chosen) == 6, [(unit.category, unit.kind) for unit in chosen]
    by_class = {(unit.category, unit.kind): unit for unit in chosen}
    dumps = next(scan for scan in scans if scan.label == backup_catalog.CARRIER_DUMPS)

    # Второй счёт: победитель каждого класса — максимум по тому же порядку, без второго разбора.
    for kind in ("daily", "weekly", "pre-deploy"):
        units = [unit for unit in dumps.units if unit.kind == kind]
        assert by_class[(backup_catalog.CARRIER_DUMPS, kind)] is max(
            units, key=lambda u: u.order
        ), (kind,)
        orders = [unit.order for unit in units]
        assert len(set(orders)) == len(orders), (kind, orders)

    assert (
        by_class[(backup_catalog.CARRIER_DUMPS, "daily")].stem == f"{same_instant}-daily"
    ), by_class
    assert (
        by_class[(backup_catalog.CARRIER_DUMPS, "weekly")].stem == f"{same_instant}-weekly"
    ), by_class
    assert by_class[(backup_catalog.CARRIER_DUMPS, "pre-deploy")].stem == (
        "tbot-20261208T132320Z-pre-deploy"
    ), by_class

    # Одна секунда у двух классов: метка времени совпадает, ключи и порядки — разные.
    daily = by_class[(backup_catalog.CARRIER_DUMPS, "daily")]
    weekly = by_class[(backup_catalog.CARRIER_DUMPS, "weekly")]
    assert daily.when == weekly.when, (daily.when, weekly.when)
    assert daily.order != weekly.order, (daily.order, weekly.order)

    report = retrieve_run(fix, fix.root / "поднятое")
    assert {leg.outcome for leg in report.pulls} == {oc.PULL_MATCHED}, report.pulls
    assert {leg.stem for leg in report.pulls if leg.category == backup_catalog.CARRIER_DUMPS} == {
        f"{same_instant}-daily",
        f"{same_instant}-weekly",
        "tbot-20261208T132320Z-pre-deploy",
    }, report.pulls


#: Результат меры прав каталога подъёма — ровно те поля, которые читает этот файл проверок.
#: Протокол, а не `Any`: мера подаётся переносчику параметром, и её поля должны быть видны
#: проверке типов, иначе подменённая мера осталась бы невидимой до прогона.
class ModeFixView(Protocol):
    path: Path
    before: int | None
    after: int | None
    problem: str
    refusal: str
    finding: str
    note: str


def _mode_gate_kwargs(gate: Callable[[Path], ModeFixView] | None) -> dict[str, object]:
    """Пустой или единственный именованный аргумент: мера прав подаётся только когда она своя."""
    if gate is None:
        return {}
    return {"mode_gate": gate}


def alive_true(_pid: int) -> bool:
    """Живость «жив»: pid подставного счётца назван живым по условию теста."""
    return True


def alive_false(_pid: int) -> bool:
    """Живость «мёртв»."""
    return False


def alive_none(_pid: int) -> None:
    """Живость «не измеряется» — тот же ответ, что у переносчика на Windows-машине."""
    return


# ─── 16. демон `davfs2` этой точки и права каталога поднятых копий (`ADR-085` поправка 2) ────────

#: Измеренная на площадке пара написаний (`ADR-085` раздел 15): точка `/mnt/offsite` после снятия
#: монтирования оставляет pid-файл `mnt-offsite.pid` (живой замер 2026-12-10, дважды). Проверка
#: живёт под POSIX-пропуском: на машине разработчика `Path("/mnt/offsite")` печатает обратные
#: слэши, и сверялась бы грамматика с написанием Windows, а не с написанием площадки.
MEASURED_POINT: Final = "/mnt/offsite"
MEASURED_PID_NAME: Final = "mnt-offsite.pid"

#: Pid, который называют подставные счётцы. Настоящий процесс здесь не упоминается: и живость, и
#: сигнал тесты подают своими функциями, а до живого pid чужой машины переносчик не доходит.
FAKE_PID: Final = 4_242_424

#: Размеры закрытых наборов слов хелпера — таблицей границ раздела 15 оформления, а не молчанием:
#: снятое слово обязано красить проверку, а не смягчать вердикт.
HELPER_SET_SIZES: Final[dict[str, int]] = {
    "HELPER_VERDICTS": 4,
    "HELPER_PIDFILE_COUNTS": 9,
    "HELPER_SCAN_COUNTS": 4,
    "HELPER_OUTCOMES": 7,
    "HELPER_SIGNAL_NAMES": 2,
    "HELPER_SIGNAL_OUTCOMES": 2,
    "HELPER_WAIT_WINDOWS": 2,
}

#: То же про меру прав каталога подъёма: три слова о дефекте, три слова об отказе, одно слово о
#: находке («праву тут не бывать»). Смешать отказ и находку — значит либо запретить подъём на
#: машине, где он исполним, либо потерять находку (`ADR-085` раздел 15).
STAGING_SET_SIZES: Final[dict[str, int]] = {
    "STAGING_MODE_PROBLEMS": 3,
    "STAGING_MODE_REFUSALS": 3,
    "STAGING_MODE_FINDINGS": 1,
}


def _skip_not_posix(why: str) -> None:
    """Пропустить проверку там, где проверяемого свойства нет.

    Признак держится перечнем `POSIX_NAMES` самого модуля, а не строкой в условии теста: то же
    перечисление решает, что `pid_alive` вообще имеет право вызывать сигнал `0`.
    """
    if os.name not in oc.POSIX_NAMES:
        pytest.skip(why)


def _daemon_argv(point: Path) -> tuple[str, ...]:
    """Аргументы запуска демона `davfs2` этой точки — в форме, которую даёт `mount -t davfs`."""
    return ("/sbin/mount.davfs", "https://store.example/tbot", str(point), "-o", "uid=0")


def _proc_dir(root: Path, name: str, argv_by_pid: dict[int, tuple[str, ...]]) -> Path:
    """Подставной каталог процессов: каталог на pid, внутри `cmdline` с нулевыми разделителями."""
    proc = root / name
    proc.mkdir(parents=True, exist_ok=True)
    for pid, argv in argv_by_pid.items():
        entry = proc / str(pid)
        entry.mkdir(parents=True, exist_ok=True)
        blob = b"\0".join(item.encode("utf-8") for item in argv) + b"\0"
        (entry / "cmdline").write_bytes(blob)
    return proc


def _run_dir(root: Path, name: str, point: Path, value: object) -> Path:
    """Подставной каталог pid-файлов: файл под именем, которое предсказывает грамматика модуля."""
    run = root / name
    run.mkdir(parents=True, exist_ok=True)
    (run / oc.davfs_pid_names(point)[0]).write_text(f"{value}\n", encoding="utf-8")
    return run


class Liveness:
    """Живость по перечню pid, с переключением после N-го обращения.

    Порядок обращений задаёт сам переносчик: сначала счётчик pid-файла, затем проверка перед
    сигналом, затем окна ожидания. Переключение по числу обращений — единственный способ показать
    исход «демон завершился сам» без собственного потока и без ожидания на настоящих окнах.
    """

    def __init__(
        self,
        living: tuple[int, ...],
        *,
        flips_after: int | None = None,
        unmeasurable_after: int | None = None,
    ) -> None:
        self.living = set(living)
        self.flips_after = flips_after
        self.unmeasurable_after = unmeasurable_after
        self.calls = 0

    def __call__(self, pid: int) -> bool | None:
        self.calls += 1
        if self.unmeasurable_after is not None and self.calls > self.unmeasurable_after:
            return None
        if self.flips_after is not None and self.calls > self.flips_after:
            return False
        return pid in self.living


class Signaller:
    """Записывает отданные сигналы; по желанию снимает pid с живости или отказывает правами."""

    def __init__(
        self,
        living: set[int],
        *,
        drops: tuple[int, ...] | None = None,
        denied: bool = False,
    ) -> None:
        self.seen: list[tuple[int, int]] = []
        self.living = living
        self.drops = drops
        self.denied = denied

    def __call__(self, pid: int, sig: int) -> None:
        self.seen.append((pid, sig))
        if self.denied:
            raise PermissionError("тест: у переносчика нет права послать сигнал")
        if self.drops is None or sig in self.drops:
            self.living.discard(pid)


def _helper_point(fix: Fixture) -> Path:
    """Точка монтирования на этом носителе: её написание предсказуемо на обеих платформах."""
    point = fix.root / "точка монтирования"
    point.mkdir(parents=True, exist_ok=True)
    return point


def test_имя_pid_файла_выведено_из_написания_точки() -> None:
    """Грамматика имени pid-файла сверяется с измеренной парой площадки.

    Дефект, ради которого заводится проверка: следующий подъём точки отказал потому, что переносчик
    не нашёл демона, а демона надо было искать по имени, которое выводит чужая программа. Если
    грамматика разъедется с написaniem точки, счётцы разойдутся, и переносчик честно откажется
    трогать процесс — то есть находка останется, но перенос снова встанет.
    """
    _skip_not_posix("написание точки у площадки — POSIX: на Windows Path печатает обратные слэши")
    assert oc.davfs_pid_names(Path(MEASURED_POINT)) == (MEASURED_PID_NAME,)
    # Конечный разделитель у написания быть не может: `davfs2` пишет имя по пути без него.
    assert oc.davfs_pid_names(Path(MEASURED_POINT + "/")) == (MEASURED_PID_NAME,)
    assert oc.DAVFS_NAME_SEP == "-"
    assert oc.DAVFS_PID_SUFFIX == ".pid"
    assert oc.DAVFS_HELPER_NAME == "mount.davfs"
    assert oc.DAVFS_RUN_DIR == "/var/run/mount.davfs"


def test_грамматика_имени_pid_файла_предсказывает_попадание_на_этой_машине(
    fix: Fixture,
) -> None:
    """Имя, которое предсказывает модуль, он же и находит: оба конца одного правила.

    Отдельно от POSIX-проверки, чтобы эта машина тоже была покрыта: здесь сверяется не буква
    грамматики, а связка «предсказали имя → нашли файл». Расхождение этих двух концов выглядело бы
    как «pid-файла этой точки нет» — то есть как отсутствие демона там, где он есть.
    """
    point = _helper_point(fix)
    names = oc.davfs_pid_names(point)
    assert names, names
    assert all("/" not in name and name.endswith(oc.DAVFS_PID_SUFFIX) for name in names), names
    run = _run_dir(fix.root, "run-roundtrip", point, FAKE_PID)
    pidfile, pid, hit = oc.pidfile_state(
        point, run, _proc_dir(fix.root, "proc-none", {}), alive=alive_false
    )
    assert pidfile == oc.HELPER_PIDFILE_DEAD, pidfile
    assert pid == FAKE_PID, pid
    assert hit in names, (hit, names)


def test_счётцы_сходятся_и_называют_один_pid(fix: Fixture) -> None:
    """Живой демон, названный обоими счётцами, — единственное состояние, у которого есть pid."""
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-agree", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-agree", {FAKE_PID: _daemon_argv(point)})
    state = oc.helper_state(point, run_dir=run, proc_dir=proc, alive=alive_true)
    assert state.pidfile == oc.HELPER_PIDFILE_LIVES, state.note
    assert state.scan == oc.HELPER_SCAN_FOUND, state.note
    assert state.verdict == oc.HELPER_LIVES, state.note
    assert state.targets == (FAKE_PID,), state.note
    assert state.pidfile_found in state.pidfile_names, state.pidfile_names


def test_счётцы_расходятся_и_сигнала_нет(fix: Fixture) -> None:
    """Живой pid без читаемых аргументов — это расхождение, а не разрешение убить.

    Половина демона: у части версий `davfs2` аргументы запуска стёрты, и привязать процесс к точке
    по ним нельзя. Убить такой процесс по одной записи pid-файла — значит убить по догадке;
    переносчик отказывает и называет счётцы, а несовершённая четвёртая нога остаётся несовершённой.
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-diverge", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-diverge-empty", {})
    state = oc.helper_state(point, run_dir=run, proc_dir=proc, alive=alive_true)
    assert state.pidfile == oc.HELPER_PIDFILE_UNCONFIRMED, state.note
    assert state.verdict == oc.HELPER_UNMEASURED, state.note
    assert state.targets == (), state.note

    living = {FAKE_PID}
    signaller = Signaller(living)
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=alive_true,
        send=signaller,
        grace=0.0,
        windows=(0.0, 0.0),
    )
    assert outcome == oc.HELPER_REFUSED, (outcome, note)
    assert signaller.seen == [], signaller.seen
    assert "не обоими счётцами" in note, note
    assert (run / oc.davfs_pid_names(point)[0]).is_file(), "pid-файл чужой программы не снимается"


def test_чужой_процесс_под_pid_из_файла_не_трогается(fix: Fixture) -> None:
    """Pid переиспользуют: запись может называть совершенно чужой процесс.

    Убить его — хуже, чем не смонтированное хранилище: переносчик исполняется под root и обязан
    назвать чужой процесс, а не прикончить его ради удачной попытки монтирования.
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-foreign", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-foreign", {FAKE_PID: ("/usr/bin/backup", "--rotate")})
    state = oc.helper_state(point, run_dir=run, proc_dir=proc, alive=alive_true)
    assert state.pidfile == oc.HELPER_PIDFILE_FOREIGN, state.note
    assert state.verdict == oc.HELPER_FOREIGN, state.note

    signaller = Signaller({FAKE_PID})
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=alive_true,
        send=signaller,
        grace=0.0,
        windows=(0.0, 0.0),
    )
    assert outcome == oc.HELPER_REFUSED, (outcome, note)
    assert signaller.seen == [], signaller.seen
    assert oc.HELPER_PIDFILE_FOREIGN in note, note
    assert (run / oc.davfs_pid_names(point)[0]).is_file()


def test_демона_нет_и_шаг_не_нужен(fix: Fixture) -> None:
    """Отрицательный ответ обязан быть отрицательным: оба счётца сказали «нет»."""
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-dead", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-dead", {FAKE_PID + 1: ("/sbin/mount.davfs", "/mnt/другая")})
    state = oc.helper_state(point, run_dir=run, proc_dir=proc, alive=alive_false)
    assert state.pidfile == oc.HELPER_PIDFILE_DEAD, state.note
    assert state.scan == oc.HELPER_SCAN_NONE, state.note
    assert state.verdict == oc.HELPER_NONE, state.note

    signaller = Signaller({FAKE_PID})
    outcome, note = oc.finish_davfs_helper(
        point, run_dir=run, proc_dir=proc, alive=alive_false, send=signaller
    )
    assert outcome == oc.HELPER_NOT_NEEDED, (outcome, note)
    assert signaller.seen == [], signaller.seen


def test_каталога_pid_файлов_нет_и_шаг_не_нужен(fix: Fixture) -> None:
    """Нет каталога — не то же самое, что не читается: здесь ответ состоятелен."""
    point = _helper_point(fix)
    missing_run = fix.root / "run-нет-каталога"
    proc = _proc_dir(fix.root, "proc-пусто", {})
    state = oc.helper_state(point, run_dir=missing_run, proc_dir=proc, alive=alive_true)
    assert state.pidfile == oc.HELPER_PIDFILE_NO_DIR, state.note
    assert state.scan == oc.HELPER_SCAN_NONE, state.note
    assert state.verdict == oc.HELPER_NONE, state.note
    outcome, note = oc.finish_davfs_helper(point, run_dir=missing_run, proc_dir=proc)
    assert outcome == oc.HELPER_NOT_NEEDED, (outcome, note)


def test_живость_не_измеряется_и_сигнала_нет(fix: Fixture) -> None:
    """Невнятная живость не превращается в «демон жив» и не превращается в успех.

    На Windows сигнал `0` разрушает процесс, поэтому там живость не меряется вовсе; на POSIX её
    может не дать чужой пользователь. Оба случая — один вердикт «не измерен» и один отказ трогать
    процесс (`ADR-085` раздел 15).
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-unmeasurable", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-unmeasurable", {FAKE_PID: _daemon_argv(point)})
    state = oc.helper_state(point, run_dir=run, proc_dir=proc, alive=alive_none)
    assert state.pidfile == oc.HELPER_PIDFILE_NO_LIVENESS, state.note
    assert state.verdict == oc.HELPER_UNMEASURED, state.note
    signaller = Signaller({FAKE_PID})
    outcome, note = oc.finish_davfs_helper(
        point, run_dir=run, proc_dir=proc, alive=alive_none, send=signaller
    )
    assert outcome == oc.HELPER_REFUSED, (outcome, note)
    assert signaller.seen == [], signaller.seen


def test_pid_файл_не_разобран_и_сигнала_нет(fix: Fixture) -> None:
    """Пустое или испорченное содержимое pid-файла — отказ измерить, а не «демона нет»."""
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-мусор", point, "не число")
    proc = _proc_dir(fix.root, "proc-мусор", {})
    state = oc.helper_state(point, run_dir=run, proc_dir=proc, alive=alive_true)
    assert state.pidfile == oc.HELPER_PIDFILE_UNPARSED, state.note
    assert state.verdict == oc.HELPER_UNMEASURED, state.note
    signaller = Signaller({FAKE_PID})
    outcome, note = oc.finish_davfs_helper(
        point, run_dir=run, proc_dir=proc, alive=alive_true, send=signaller
    )
    assert outcome == oc.HELPER_REFUSED, (outcome, note)
    assert signaller.seen == [], signaller.seen


def test_пересечение_счётцев_пусто_и_сигнала_нет(fix: Fixture) -> None:
    """Решение о сигнале даёт пересечение ответов, а не объединение.

    Ветвь защитная: на живом дереве оба счётца обязаны назвать один pid, иначе вердикт не «жив».
    Она заведена ровно потому, что «жив» и «его pid» — два разных утверждения, и разойдись они при
    правке правила, сигнал ушёл бы процессу, который второй счёт не называл.
    """
    point = _helper_point(fix)
    state = oc.HelperCounts(
        point=str(point),
        pidfile_names=(MEASURED_PID_NAME,),
        pidfile_found=MEASURED_PID_NAME,
        pidfile=oc.HELPER_PIDFILE_LIVES,
        pid=FAKE_PID,
        scan=oc.HELPER_SCAN_FOUND,
        scan_pids=(FAKE_PID + 1,),
        verdict=oc.HELPER_LIVES,
        note="тест: счётцы назвали разные pid",
    )
    assert state.targets == (), state.targets
    signaller = Signaller({FAKE_PID, FAKE_PID + 1})
    outcome, note = oc.finish_davfs_helper(
        point, state=state, alive=alive_true, send=signaller, steps=(1,), grace=0.0
    )
    assert outcome == oc.HELPER_REFUSED, (outcome, note)
    assert signaller.seen == [], signaller.seen
    assert "пересечение" in note, note


def test_демон_завершается_сам_без_сигналов(fix: Fixture) -> None:
    """Часть версий `davfs2` снимает демон сама: будить его сигналами незачем.

    Проверка держится порядком обращений за живостью, а не сном: сигнал не должен быть отдан ни
    один, иначе «завершился сам» было бы тем же, что «завершён SIGTERM».
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-exited", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-exited", {FAKE_PID: _daemon_argv(point)})
    signaller = Signaller({FAKE_PID})
    liveness = Liveness((FAKE_PID,), flips_after=2)
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=liveness,
        send=signaller,
        grace=1.0,
        windows=(0.0, 0.0),
    )
    assert outcome == oc.HELPER_EXITED, (outcome, note)
    assert signaller.seen == [], signaller.seen


def test_SIGTERM_завершает_демона_когда_сам_он_не_уходит(fix: Fixture) -> None:
    """Первый сигнал — мягкий, и его исход называется отдельно.

    Без этой пробы исход «завершён SIGTERM» был бы обещанием: на замере он не появлялся бы, а
    значит переносчик мог бы всю жизнь ходить в SIGKILL и называть это мягким завершением.
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-term", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-term", {FAKE_PID: _daemon_argv(point)})
    living = {FAKE_PID}
    signaller = Signaller(living)
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=lambda pid: pid in living,
        send=signaller,
        steps=tuple(oc.shutdown_signals()[:1]),
        grace=0.0,
        windows=(0.0, 0.0),
    )
    assert outcome == oc.HELPER_TERMINATED, (outcome, note)
    assert signaller.seen == [(FAKE_PID, oc.shutdown_signals()[0])], signaller.seen


def test_второй_сигнал_приходит_когда_первый_не_сработал(fix: Fixture) -> None:
    """Порядок строгости соблюдается: жёсткий сигнал — только после мягкого и его окна.

    Проверка POSIX-половинчатая: интерпретатор Windows даёт только `SIGTERM`, и второй шаг там не
    существует ни в каком исполнении. Это не смягчение правила: именно перечень сигналов, которые
    отдаёт этот интерпретатор, определяет, сколько шагов у переносчика есть (`ADR-085` раздел 15).
    """
    _skip_not_posix("этот интерпретатор даёт один сигнал завершения: второго шага нет")
    steps = oc.shutdown_signals()
    assert len(steps) >= 2, steps
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-kill", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-kill", {FAKE_PID: _daemon_argv(point)})
    living = {FAKE_PID}
    signaller = Signaller(living, drops=steps[1:])
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=lambda pid: pid in living,
        send=signaller,
        steps=steps,
        grace=0.0,
        windows=tuple(0.0 for _ in steps),
    )
    assert outcome == oc.HELPER_KILLED, (outcome, note)
    assert signaller.seen == [(FAKE_PID, sig) for sig in steps], signaller.seen


def test_окна_кончаются_и_переносчик_не_ждёт_вечно(fix: Fixture) -> None:
    """Демон, которого не убивает даже SIGKILL, не должен держать переносчик вечно.

    Потолок ожидания — часть правила, а не настройка: без него прогон висел бы на битом демоне, а
    оператор не получил бы ни строки доклада, ни подсказки (`docs/runbook/offsite-store.md §6`).
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-stuck", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-stuck", {FAKE_PID: _daemon_argv(point)})
    # Ни один отданный сигнал не снимает pid с живости: демон переживает всю очередь.
    living = {FAKE_PID}
    signaller = Signaller(living, drops=())
    started = time.monotonic()
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=lambda pid: pid in living,
        send=signaller,
        steps=tuple(oc.shutdown_signals()),
        grace=0.0,
        windows=tuple(0.0 for _ in oc.shutdown_signals()),
    )
    spent = time.monotonic() - started
    assert outcome == oc.HELPER_STUCK, (outcome, note)
    assert spent < 2.0, f"переносчик ждал дольше объявленных окон: {spent:.2f} с"
    assert str(FAKE_PID) in note, note
    assert (run / oc.davfs_pid_names(point)[0]).is_file(), "pid-файл не снимается переносчиком"
    assert len(signaller.seen) == len(oc.shutdown_signals()), signaller.seen


def test_сигнал_запрещён_правами_и_это_не_успех(fix: Fixture) -> None:
    """Переносчик не имеет права становиться привилегированной программой.

    Если послать сигнал мешает `EPERM`, правильный ответ — отказ с pid, а не «всё хорошо»: иначе
    доклад сказал бы, что демон завершён там, где его даже не трогали.
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-denied", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-denied", {FAKE_PID: _daemon_argv(point)})
    signaller = Signaller({FAKE_PID}, denied=True)
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=alive_true,
        send=signaller,
        steps=tuple(oc.shutdown_signals()),
        grace=0.0,
        windows=tuple(0.0 for _ in oc.shutdown_signals()),
    )
    assert outcome == oc.HELPER_DENIED, (outcome, note)
    assert str(FAKE_PID) in note, note


def test_интерпретатор_без_сигналов_называет_отказ(fix: Fixture) -> None:
    """Если способов завершить нет, исход не смягчается: «нечего послать» — отказ."""
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-носигнала", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-носигнала", {FAKE_PID: _daemon_argv(point)})
    signaller = Signaller({FAKE_PID})
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=alive_true,
        send=signaller,
        steps=(),
        grace=0.0,
        windows=(0.0, 0.0),
    )
    assert outcome == oc.HELPER_REFUSED, (outcome, note)
    assert signaller.seen == [], signaller.seen
    assert "ни одного сигнала" in note, note


def test_сигналы_берутся_у_интерпретатора_а_не_выдумываются() -> None:
    """Числа сигналов не переписываются: порядок строгости держится перечнем имён.

    Прямой литерал `9` или `15` в коде значил бы, что переносчик знает сигналы конкретной платформы
    лучше самого `signal`. Проверка сверяет числа с именами и требует, чтобы мягкий шаг шёл первым,
    а исходов сигнала было ровно по одному на каждый шаг.
    """
    names = oc.HELPER_SIGNAL_NAMES
    assert names == ("SIGTERM", "SIGKILL")
    steps = oc.shutdown_signals()
    available = [name for name in names if hasattr(signal, name)]
    assert steps == tuple(int(getattr(signal, name)) for name in available), steps
    assert [signal.Signals(value).name for value in steps] == available, steps
    # Число шагов меньше перечня имён — это свойство платформы, а не потерянный шаг: переносчик
    # не имеет права выдумывать сигнал, которого у интерпретатора нет.
    assert len(steps) <= len(names), (steps, names)
    assert oc.HELPER_SIGNAL_OUTCOMES[0] == oc.HELPER_TERMINATED
    assert oc.HELPER_SIGNAL_OUTCOMES[-1] == oc.HELPER_KILLED
    assert len(oc.HELPER_WAIT_WINDOWS) == len(names)
    assert oc.HELPER_GRACE_SECONDS < oc.HELPER_TERM_WAIT_SECONDS
    assert oc.HELPER_POLL_SECONDS < oc.HELPER_GRACE_SECONDS


def test_живость_мерится_только_там_где_сигнал_0_безвреден() -> None:
    """На Windows `os.kill(pid, 0)` убивает процесс: там живость не измеряется вовсе.

    Тот же приём, что у `umount_backends`: проверка идёт по факту доступности способа, а не по
    ожиданию. Здесь цена ошибки обратная — «дознаться, жив ли» стало бы «убить».
    """
    if os.name in oc.POSIX_NAMES:
        assert oc.pid_alive(os.getpid()) is True
    else:
        assert oc.pid_alive(os.getpid()) is None
        assert oc.pid_alive(FAKE_PID) is None
    assert oc.pid_alive(0) is False
    assert oc.pid_alive(-1) is False


def test_закрытые_наборы_слов_хелпера_считаются_и_выставляются() -> None:
    """Размеры наборов — границами оформления, и каждое слово обязано быть достижимым.

    Слово, объявленное и не выставляемая ни одной ветвью, — это дыра, а не закрытый набор: читатель
    таблицы видит четыре состояния и не видит, что одного из них больше не существует.
    """
    for name, size in HELPER_SET_SIZES.items():
        value = getattr(oc, name)
        assert len(value) == size, f"{name}: размер {len(value)}, ожидание {size}"
    assert len(set(oc.HELPER_VERDICTS) & set(oc.HELPER_OUTCOMES)) == 0
    assert len(set(oc.HELPER_PIDFILE_COUNTS) & set(oc.HELPER_SCAN_COUNTS)) == 0
    assert len(set(oc.HELPER_OUTCOMES) & {oc.HELPER_LIVES, oc.HELPER_NONE}) == 0
    for name, size in STAGING_SET_SIZES.items():
        assert len(getattr(oc, name)) == size, name

    tree = _tree()
    loads: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loads[node.id] = loads.get(node.id, 0) + 1
    members = [getattr(oc, set_name) for set_name in (*HELPER_SET_SIZES, *STAGING_SET_SIZES)]
    names = [
        constant
        for set_name, members_of_set in zip(
            (*HELPER_SET_SIZES, *STAGING_SET_SIZES), members, strict=True
        )
        for constant in _member_names(members_of_set)
    ]
    unused = [name for name in names if loads.get(name, 0) < 2]
    assert not unused, f"слова объявлены, но не выставляются ни одной ветвью: {unused}"


def _member_names(values: tuple[str, ...]) -> tuple[str, ...]:
    """Имена констант, которыми собран этот закрытый набор (по присваиваниям модуля)."""
    tree = _tree()
    by_value: dict[str, str] = {}
    for node in ast.walk(tree):
        value: ast.expr | None = None
        target: ast.expr | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target = node.target
            value = node.value
        else:
            continue
        if (
            isinstance(target, ast.Name)
            and isinstance(value, ast.Constant)
            and isinstance(value.value, str)
        ):
            by_value.setdefault(value.value, target.id)
    return tuple(by_value[value] for value in values if value in by_value)


def test_завершение_демона_стоит_между_снятием_монтажа_и_спуском_автомонтажа() -> None:
    """Порядок внутри `remount_store`: снять монтаж, завершить демона, потом спускать монтирование.

    Смысл порядка измерен на площадке: демона оставило снятие монтирования, а спусковое обращение к
    точке поднимает её заново. Поставь завершение после спуска — находка останется, но вторая нога
    подъёма по-прежнему будет отказывать, и правка ничего не исправит.
    """
    fn = next(
        node
        for node in ast.walk(_tree())
        if isinstance(node, ast.FunctionDef) and node.name == "remount_store"
    )
    order: dict[str, int] = {}
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr
        else:
            continue
        if name in {"backend", "finish_davfs_helper", "await_automount"}:
            order[name] = min(order.get(name, node.lineno), node.lineno)
    assert set(order) == {"backend", "finish_davfs_helper", "await_automount"}, order
    assert order["backend"] < order["finish_davfs_helper"] < order["await_automount"], order

    source = MODULE_PATH.read_text(encoding="utf-8").splitlines()
    body = "\n".join(source[fn.lineno - 1 : fn.end_lineno])
    assert "демон davfs2" in body, "строка перемонтажа не называет исход завершения демона"
    assert "finish_davfs_helper(point)" in body, "перемонтаж не получает исход из хелпера"


def test_норма_прав_названа_парой_чисел_и_сверена_с_границей_хозяина() -> None:
    """Норма прав каталога поднятых копий живёт одним числом у двух держателей.

    Хозяйский `deploy/backup/restore-verify.sh` отвергает каталог, права которого шире `750`. Если
    переносчик приведёт каталог к другому числу, четвёртый счёт подъёма будет доказан для каталога,
    который следующий хозяйский прогон не примет: доказательство настоящее, но бесполезное.
    """
    assert oc.STAGING_MODE_PAIR == (0o700, 0o750)
    assert oc.STAGING_DIR_MODE in oc.STAGING_MODE_PAIR
    assert max(oc.STAGING_MODE_PAIR) == oc.STAGING_DIR_MODE
    assert oc.mode_pair_text() == "700/750"

    host = (ROOT / "deploy" / "backup" / "restore-verify.sh").read_text(encoding="utf-8")
    bound = re.search(r'\$perms" -gt (\d+)', host)
    assert bound, "хозяйский вход перестал называть границу прав каталога копий"
    # Хозяйский вход пишет права восьмеричной записью (`stat -c %a`), поэтому сравнивается
    # написание числа, а не его значение: `750` в скрипте и `0o750` в коде — одна норма.
    assert int(bound.group(1)) == int(f"{max(oc.STAGING_MODE_PAIR):o}"), (
        f"хозяйская граница {bound.group(1)}, а переносчик приводит к " f"{oc.STAGING_DIR_MODE:o}"
    )
    assert f"норма {oc.mode_pair_text()}" in host, "хозяйский вход называет норму другими числами"


def _mode_fix(
    directory: Path,
    *,
    before: int | None = 0o755,
    after: int | None = 0o750,
    problem: str = "",
    refusal: str = "",
    finding: str = "",
    note: str = "тест",
) -> ModeFixView:
    return cast(
        "ModeFixView",
        oc.ModeFix(
            path=directory,
            before=before,
            after=after,
            problem=problem,
            refusal=refusal,
            finding=finding,
            note=note,
        ),
    )


def test_отказ_меры_прав_происходит_до_первой_записанной_копии(fix: Fixture) -> None:
    """Подъём не оставляет на диске каталог, который отвергает хозяйский вход.

    Дефект среза: подъём писал копии, а следующий `restore-verify.sh` отказывал на правах
    каталога (живой замер площадки 2026-12-10: каталог стоял в `755`). Отказ по правам обязан
    звучать до записи, иначе на диске лежит шифртекст, который нечем проверить, а доклад уже
    напечатал «поднято».
    """
    _prepared(fix)
    staging = fix.root / "поднятое-отказ"
    store_before = _store_state(fix)

    def refusing(directory: Path) -> ModeFixView:
        return _mode_fix(
            directory,
            before=0o755,
            after=0o751,
            problem=oc.STAGING_MODE_WORLD,
            refusal=oc.STAGING_MODE_PARTIAL,
            note=f"тест: у {directory.name} после выставления 750 получилось 751",
        )

    with pytest.raises(oc.CatalogError) as raised:
        oc.execute(
            fix.carrier,
            fix.store,
            oc.TOOL_RETRIEVE,
            now=NOW,
            mounted=MOUNTED,
            ask_remount=False,
            remount=_fake_remount,
            staging=staging,
            mode_gate=refusing,
        )
    assert raised.value.code == oc.EXIT_UNEXPECTED, raised.value.detail
    assert oc.mode_pair_text() in raised.value.detail, raised.value.detail
    assert oc.STAGING_MODE_PARTIAL in raised.value.detail, raised.value.detail
    assert not any(staging.rglob("*.gpg")), "отказ по правам не имел права записать ни одной копии"
    assert not (
        staging / backup_catalog.CARRIER_DUMPS
    ).exists(), "каталоги классов не создаются до готовности прав"
    assert _store_state(fix) == store_before, "отказ по правам не трогает хранилище"


def test_находка_о_правах_не_отменяет_подъём_и_печатается_в_докладе(fix: Fixture) -> None:
    """Там, где POSIX-бита прав нет, подъём исполним: находка называется, а не молчится.

    Превратить эту ветвь в отказ означало бы запретить подъём на машине, где четыре счёта подъёма
    исполнимы и полезны; превратить в молчание — потерять находку, из-за которой следующий
    хозяйский прогон откажет. Доклад обязан напечатать её словом и числом прав.
    """
    _prepared(fix)
    staging = fix.root / "поднятое-находка"

    def unmeasurable(directory: Path) -> ModeFixView:
        directory.mkdir(parents=True, exist_ok=True)
        return _mode_fix(
            directory,
            before=0o755,
            after=0o755,
            problem=oc.STAGING_MODE_WORLD,
            finding=oc.STAGING_MODE_UNSUPPORTED,
            note=f"тест: {directory.name} стоит в 755, выставить 750 здесь нельзя",
        )

    report = retrieve_run(fix, staging, mode_gate=unmeasurable)
    assert {leg.outcome for leg in report.pulls} == {oc.PULL_MATCHED}, report.pulls
    named = [item for item in report.findings if oc.STAGING_MODE_UNSUPPORTED in item]
    assert named, report.findings
    assert any("755" in item for item in named), named
    assert not any(oc.STAGING_MODE_PARTIAL in item for item in report.findings), report.findings


def test_заметка_об_исправленных_правах_печатается_а_о_нетронутых_нет(
    fix: Fixture,
) -> None:
    """«Было 755, приведено к 750» печатается; каталог, которого не трогали, заметки не имеет.

    Переносчик меняет права на созданном им каталоге — оператор обязан это увидеть. И наоборот:
    заметки о каждом нетронутом каталоге забивали бы доклад на повторном прогоне, а своё свойство
    пара держит отказом, а не строкой.
    """
    labels = (
        backup_catalog.CARRIER_DUMPS,
        backup_catalog.CARRIER_BASES,
        backup_catalog.CARRIER_WAL,
    )

    def fixed(directory: Path) -> ModeFixView:
        directory.mkdir(parents=True, exist_ok=True)
        untouched = directory.name == backup_catalog.CARRIER_BASES
        if untouched:
            return _mode_fix(directory, before=0o700, after=0o700, note="тест: из пары — не меняем")
        return _mode_fix(
            directory,
            before=0o755,
            after=0o750,
            problem=oc.STAGING_MODE_WORLD,
            note=f"тест: у {directory.name} было 755, приведено к 750",
        )

    modes = oc.prepare_staging_dirs(fix.root / "поднятое-заметки", labels, mode_gate=fixed)
    assert len(modes.notes) == 3, modes.notes
    assert all("приведено к 750" in item for item in modes.notes), modes.notes
    assert not any(backup_catalog.CARRIER_BASES in item for item in modes.notes), modes.notes
    assert modes.findings == (), modes.findings


def test_состояния_меры_прав_различаются_словами_и_не_пересекаются(
    tmp_path: Path,
) -> None:
    """Три слова о правах — три разных ответа, и каждый достижим отдельной ветвью.

    Свести «права не из пары», «переносчик не смог их выставить» и «здесь праву не бывать» к одному
    слову — значит потерять и дыру по `ADR-005`, и действие человека, и границу платформы. Каждый
    отказ проверяется подставной мерой: на живой POSIX-машине эти три отказа не собираются, а
    решение таблицы должно быть измеримо офлайн.
    """
    labels = (backup_catalog.CARRIER_DUMPS,)
    for refusal in oc.STAGING_MODE_REFUSALS:

        def gate(directory: Path, _word: str = refusal) -> ModeFixView:
            return _mode_fix(directory, refusal=_word, note=f"тест: {_word}")

        with pytest.raises(oc.CatalogError) as raised:
            oc.prepare_staging_dirs(tmp_path / f"поднятое-{refusal}", labels, mode_gate=gate)
        assert refusal in raised.value.detail, raised.value.detail

    assert set(oc.STAGING_MODE_REFUSALS).isdisjoint(oc.STAGING_MODE_FINDINGS)
    assert set(oc.STAGING_MODE_REFUSALS).isdisjoint(oc.STAGING_MODE_PROBLEMS)
    assert set(oc.STAGING_MODE_FINDINGS).isdisjoint(oc.STAGING_MODE_PROBLEMS)
    assert oc.mode_problem_word(0o755) == oc.STAGING_MODE_WORLD
    assert oc.mode_problem_word(0o777) == oc.STAGING_MODE_WORLD
    assert oc.mode_problem_word(0o770) == oc.STAGING_MODE_GROUP
    assert oc.mode_problem_word(0o751) == oc.STAGING_MODE_WORLD
    assert oc.mode_problem_word(0o500) == oc.STAGING_MODE_OTHER


def test_на_posix_носителе_созданный_каталог_не_читается_посторонними(tmp_path: Path) -> None:
    """Свойство, из-за которого вообще заводилась правка: у созданного каталога нет мировых бит.

    `mkdir(mode=750)` печатает `755` под штатной `umask` — ровно тот каталог, который отвергает
    хозяйский вход. Проверка идёт по факту бит, а не по ожиданию: она обязана пройти и под
    `umask 077`, и под `umask 022`.
    """
    _skip_not_posix("POSIX-бита прав каталога на этом носителе нет")
    target = tmp_path / "поднятое"
    fix = oc.ensure_dir_mode(target)
    assert fix.refusal == "", fix.note
    assert fix.finding == "", fix.note
    assert fix.after in oc.STAGING_MODE_PAIR, fix.note
    assert target.stat().st_mode & 0o007 == 0, oct(target.stat().st_mode)


def test_на_posix_носителе_мера_прав_меняет_биты_и_сохраняет_700(tmp_path: Path) -> None:
    """Мера меняет то, что обязана менять, и не трогает то, что оператор выбрал сам.

    `700` сводить к `750` нельзя: это выдать группе доступ, которого не просили. А `755`, `770` и
    `777` — это дыра по `ADR-005` про шифртексты копий, и она называется словом до исправления.
    """
    _skip_not_posix("POSIX-бита прав каталога на этом носителе нет")
    for before, expected_problem in (
        (0o755, oc.STAGING_MODE_WORLD),
        (0o777, oc.STAGING_MODE_WORLD),
        (0o770, oc.STAGING_MODE_GROUP),
    ):
        target = tmp_path / f"каталог-{before:o}"
        target.mkdir(parents=True, exist_ok=True)
        target.chmod(before)
        fix = oc.ensure_dir_mode(target)
        assert fix.problem == expected_problem, (oct(before), fix.note)
        assert fix.after == oc.STAGING_DIR_MODE, fix.note
        assert fix.refusal == "", fix.note
        assert fix.finding == "", fix.note
        assert target.stat().st_mode & 0o777 == oc.STAGING_DIR_MODE, fix.note

    for kept in oc.STAGING_MODE_PAIR:
        target = tmp_path / f"каталог-из-пары-{kept:o}"
        target.mkdir(parents=True, exist_ok=True)
        target.chmod(kept)
        fix = oc.ensure_dir_mode(target)
        assert fix.problem == "", fix.note
        assert fix.refusal == "", fix.note
        assert fix.finding == "", fix.note
        assert fix.after == kept, fix.note
        assert target.stat().st_mode & 0o777 == kept, fix.note
        assert f"права {kept:o}" in fix.note, fix.note


def test_подъём_на_этом_носителе_называет_права_или_находку(fix: Fixture) -> None:
    """Либо настоящие права из пары, либо находка — третьего доклад не даёт.

    Проверка кроссплатформенная: на POSIX-носителе (job CI) заметки называют исправленные права, на
    машине без POSIX-бита находка называет причину, по которой `restore-verify.sh` этот каталог не
    примет. Молчание в обоих случаях означало бы «всё хорошо» там, где прав никто не мерил.
    """
    _prepared(fix)
    staging = fix.root / "поднятое-носитель"
    report = retrieve_run(fix, staging)
    assert {leg.outcome for leg in report.pulls} == {oc.PULL_MATCHED}, report.pulls
    mentions = [item for item in report.notes if "приведено к" in item]
    findings = [item for item in report.findings if oc.STAGING_MODE_UNSUPPORTED in item]
    if os.name in oc.POSIX_NAMES:
        assert mentions, report.notes
        assert findings == [], report.findings
    else:
        assert findings, report.findings
        assert mentions == [], report.notes


def test_поправка_2_названа_оформлением_и_ранбуком() -> None:
    """Основание правки и порядок действий обязаны быть в документах, а не только в коде.

    Живой замер 2026-12-10 (дважды в одном окне обновления): снятие монтирования переживает
    `mount.davfs` с pid-файлом, следующий подъём отказывает ещё до переноса, а каталог подъёма
    стоит в `755` и не принимается хозяйским прогоном. Следующая сессия обязана найти это словами:
    иначе правка выглядит чужой прихотью агента, а восстановление точки — догадкой.
    """
    adr = ADR_PATH.read_text(encoding="utf-8")
    runbook = RUNBOOK_PATH.read_text(encoding="utf-8")
    for text, label in ((adr, "оформление"), (runbook, "ранбук")):
        assert "mount.davfs" in text, f"{label} не называет программу демона"
        assert oc.DAVFS_RUN_DIR in text, f"{label} не называет каталог pid-файлов"
        assert MEASURED_PID_NAME in text, f"{label} не называет измеренное имя pid-файла"
        assert "2026-12-10" in text, f"{label} не называет дату замера"
        assert "found PID file" in text, f"{label} не приводит отказ монтирования"
        assert oc.mode_pair_text() in text, f"{label} не называет норму прав каталога"
        assert oc.STAGING_MODE_UNSUPPORTED in text, f"{label} не называет слово находки о правах"
        assert (
            "restore-verify.sh" in text
        ), f"{label} не называет хозяйский вход, который права меряет"
    assert "SIGTERM" in adr, "оформление не называет мягкий сигнал"
    assert "SIGKILL" in adr, "оформление не называет жёсткий сигнал"
    assert "не обоими счётцами" in adr, "оформление не называет правило двух счётов"
    assert "umount" in runbook, "ранбук не называет способ снять монтирование"
    assert "mount /mnt/offsite" in runbook, "ранбук не называет порядок восстановления точки"


# ─── 18. находки пересъёмки матрицы подмен исходного кода ─────────────────────────────────────
#
# Матрица подмен исходного кода носителя переснята после поправки 2 (`ADR-085` раздел 15 и
# п. 14). Зелёная строка матрицы — не дефект сама по себе: она обязана быть названа либо базой
# измерения, либо законным значением внутри объявленного интервала, либо снятым контролем.
# Ниже заведены проверки, которые закрывают те зелёные строки, где основанием было «контроля не
# было»: каждая из них правит поведение, которое переносчик называет словами (`ADR-085` раздел 15,
# `docs/runbook/offsite-store.md` §6 и §10), но не измерлял.

#: Пары «ответ первого счёта + ответ второго счёта → слово меры». Таблица держит и согласованные
#: ответы, и расхождение: свести два разных случая к одному слову — значит оставить следующую
#: попытку на догадке об имени pid-файла.
HELPER_PAIR_VERDICTS: Final = (
    (oc.HELPER_PIDFILE_LIVES, oc.HELPER_SCAN_FOUND, oc.HELPER_LIVES),
    (oc.HELPER_PIDFILE_LIVES, oc.HELPER_SCAN_NONE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_LIVES, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_LIVES, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_DEAD, oc.HELPER_SCAN_FOUND, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_DEAD, oc.HELPER_SCAN_NONE, oc.HELPER_NONE),
    (oc.HELPER_PIDFILE_DEAD, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_DEAD, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_ABSENT, oc.HELPER_SCAN_FOUND, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_ABSENT, oc.HELPER_SCAN_NONE, oc.HELPER_NONE),
    (oc.HELPER_PIDFILE_ABSENT, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_ABSENT, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_NO_DIR, oc.HELPER_SCAN_FOUND, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_NO_DIR, oc.HELPER_SCAN_NONE, oc.HELPER_NONE),
    (oc.HELPER_PIDFILE_NO_DIR, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_NO_DIR, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNPARSED, oc.HELPER_SCAN_FOUND, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNPARSED, oc.HELPER_SCAN_NONE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNPARSED, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNPARSED, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNREADABLE, oc.HELPER_SCAN_FOUND, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNREADABLE, oc.HELPER_SCAN_NONE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNREADABLE, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNREADABLE, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_FOREIGN, oc.HELPER_SCAN_FOUND, oc.HELPER_FOREIGN),
    (oc.HELPER_PIDFILE_FOREIGN, oc.HELPER_SCAN_NONE, oc.HELPER_FOREIGN),
    (oc.HELPER_PIDFILE_FOREIGN, oc.HELPER_SCAN_NO_DIR, oc.HELPER_FOREIGN),
    (oc.HELPER_PIDFILE_FOREIGN, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_FOREIGN),
    (oc.HELPER_PIDFILE_UNCONFIRMED, oc.HELPER_SCAN_FOUND, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNCONFIRMED, oc.HELPER_SCAN_NONE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNCONFIRMED, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_UNCONFIRMED, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_NO_LIVENESS, oc.HELPER_SCAN_FOUND, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_NO_LIVENESS, oc.HELPER_SCAN_NONE, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_NO_LIVENESS, oc.HELPER_SCAN_NO_DIR, oc.HELPER_UNMEASURED),
    (oc.HELPER_PIDFILE_NO_LIVENESS, oc.HELPER_SCAN_UNREADABLE, oc.HELPER_UNMEASURED),
)


def test_слова_счётцев_демона_и_меры_прав_заперты_значениями() -> None:
    """Значения слов, которыми переносчик отвечает про демона и про права, названы числом.

    Закрытые перечни держат состав, но не значения: подменить слово на имя самого перечня или на
    слово соседнего рода — значит переписать доклад, оставив перечни зелёными. Формулировки
    держит ранбук (`docs/runbook/offsite-store.md` §6, §10), поэтому проверка сверяет ровно эти
    строки, а не выдумывает новые.
    """
    assert oc.HELPER_PIDFILE_LIVES == "pid-файл: демон жив"
    assert oc.HELPER_PIDFILE_NO_LIVENESS == "живость процесса не измеряется"
    assert oc.HELPER_PIDFILE_UNCONFIRMED == "pid жив, но аргументы процесса не читаются"
    assert oc.HELPER_SCAN_FOUND == "перечень процессов: демон найден"
    assert oc.HELPER_SCAN_NONE == "перечень процессов: демона нет"
    assert oc.HELPER_SCAN_NO_DIR == "каталога процессов нет"
    assert oc.HELPER_SCAN_UNREADABLE == "перечень процессов не читается"
    assert oc.HELPER_UNMEASURED == "демон не измерен"
    assert oc.HELPER_FOREIGN == "демон не наш"
    assert oc.HELPER_NONE == "демона нет"
    assert oc.HELPER_STUCK == "демон пережил SIGKILL"
    assert oc.HELPER_DENIED == "сигнал запрещён правами"
    assert oc.STAGING_MODE_UNSUPPORTED == "этот носитель не выставляет POSIX-бит прав каталога"
    assert oc.STAGING_MODE_PARTIAL == "права изменены, но остались вне пары 700/750"
    assert oc.STAGING_MODE_OTHER == "режим каталога вне пары 700/750"
    assert oc.POSIX_NAMES == ("posix",)
    assert max(oc.STAGING_MODE_PAIR) == oc.STAGING_DIR_MODE
    windows = oc.HELPER_WAIT_WINDOWS
    assert windows == (oc.HELPER_TERM_WAIT_SECONDS, oc.HELPER_KILL_WAIT_SECONDS), windows


def test_пересечение_двух_счётов_демона_называется_слово_меры() -> None:
    """Правило «обоими счётами или ничем» — таблица, а не рассуждение по месту вызова.

    Слово `демон не измерен` дают несколько разных причин, и подмена любого условия (`==` на `!=`,
    `and` на `or`) меняла смысл строки, оставаясь внутри закрытого перечня. Отдельная строка —
    чужой процесс при нечитаемом перечне: там ответ первого счёта сильнее, и это правило, а не
    случайность. Незнакомое слово любого счёта обязано давать «не измерено», а не «демона нет».
    """
    for pidfile, scan, expected in HELPER_PAIR_VERDICTS:
        assert oc.helper_verdict(pidfile, scan) == expected, (pidfile, scan)
    assert oc.helper_verdict("вне_закрытого_перечня", oc.HELPER_SCAN_NONE) == oc.HELPER_UNMEASURED
    assert oc.helper_verdict(oc.HELPER_PIDFILE_FOREIGN, "вне_закрытого_перечня") == (
        oc.HELPER_UNMEASURED
    )
    assert len(HELPER_PAIR_VERDICTS) == len(oc.HELPER_PIDFILE_COUNTS) * len(oc.HELPER_SCAN_COUNTS)
    assert {(item[0], item[1]) for item in HELPER_PAIR_VERDICTS} == {
        (pidfile, scan) for pidfile in oc.HELPER_PIDFILE_COUNTS for scan in oc.HELPER_SCAN_COUNTS
    }


def _proc_argv(root: Path, pid: str, argv: tuple[str, ...]) -> None:
    """Кладёт подставной `/proc/<pid>/cmdline` с нулевыми разделителями."""
    entry = root / pid
    entry.mkdir(parents=True, exist_ok=True)
    payload = b"\0".join(word.encode("utf-8") for word in argv) + b"\0"
    with (entry / "cmdline").open("wb") as stream:
        stream.write(payload)


def _tmp_point(tmp_path: Path) -> Path:
    """Точка монтирования внутри каталога прогона: её написание читает и модуль, и тест."""
    point = tmp_path / "точка монтирования"
    point.mkdir(parents=True, exist_ok=True)
    return point


def _empty_proc(tmp_path: Path) -> Path:
    """Пустой перечень процессов: каталог есть, записей в нём нет."""
    proc = tmp_path / "proc-пусто"
    proc.mkdir(parents=True, exist_ok=True)
    return proc


class ProcListingFails(Path):
    """Каталог процессов, перечисление которого отказывает.

    На этой машине нельзя легально отнять у каталога право списка, а проверяемое свойство —
    реакция переносчика на `OSError` из перечисления: тот же исход, что даёт отказ `readdir` на
    настоящем `/proc`. Отказ подаётся тем же способом, которым его даёт файловая система.
    """

    def iterdir(self) -> NoReturn:
        raise PermissionError(13, "перечень процессов не читается", str(self))


def _helper_pair(
    tmp_path: Path,
    *,
    point_name: str = "точка монтирования",
    argv: tuple[str, ...] | None = ("/sbin/mount.davfs", "-o", "uid=0", "-o", "gid=999"),
    pidfile_text: str | None = f"{FAKE_PID}\n",
    proc_pid: int = FAKE_PID,
) -> tuple[Path, Path, Path]:
    """Точка, каталог pid-файлов и каталог процессов, где демон назван обоими счётами.

    Точка лежит внутри каталога прогона: `davfs2` выводит имя pid-файла из написания точки, а на
    Windows `Path` печатает обратные слэши, поэтому написание «/mnt/offsite» уводило бы pid-файл за
    пределы прогона. Оба счёта собираются из файлов, а не подаются словами: иначе проверка держала
    бы разбор, но не связь разбора с pid-файлом и перечнем процессов.
    """
    point = tmp_path / point_name
    point.mkdir(parents=True, exist_ok=True)
    run_dir = tmp_path / "run" / "mount.davfs"
    run_dir.mkdir(parents=True, exist_ok=True)
    if pidfile_text is not None:
        for name in oc.davfs_pid_names(point):
            (run_dir / name).write_text(pidfile_text, encoding="utf-8")
            break
    proc_dir = tmp_path / "proc"
    proc_dir.mkdir(parents=True, exist_ok=True)
    if argv is not None:
        entry = proc_dir / str(proc_pid)
        entry.mkdir(parents=True, exist_ok=True)
        blob = b"\0".join(word.encode("utf-8") for word in (*argv, str(point))) + b"\0"
        (entry / "cmdline").write_bytes(blob)
    return point, run_dir, proc_dir


def test_состояние_демона_собирается_из_двух_счётов_и_называет_оба(
    tmp_path: Path,
) -> None:
    """Заметка состояния называет pid из файла, pid из перечня, имя файла и оба ответа.

    Восстановление после живого инцидента (`docs/runbook/offsite-store.md` §6) идёт по этой
    строке: по ней человек видит, какое имя вывела грамматика и какой pid назвал перечень. Потеря
    любого из четырёх фрагментов — доклад, по которому ничего не восстановить.
    """
    point, run_dir, proc_dir = _helper_pair(tmp_path)
    state = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=lambda _pid: True)
    assert state.point == str(point), state
    assert state.verdict == oc.HELPER_LIVES, state.note
    assert state.targets == (FAKE_PID,), state
    assert state.pidfile == oc.HELPER_PIDFILE_LIVES, state.note
    assert state.scan == oc.HELPER_SCAN_FOUND, state.note
    assert state.pid == FAKE_PID, state
    assert state.scan_pids == (FAKE_PID,), state
    assert f"pid-файл называет pid {FAKE_PID}" in state.note, state.note
    assert f"перечень называет {FAKE_PID}" in state.note, state.note
    assert "имя pid-файла: " + oc.davfs_pid_names(point)[0] in state.note, state.note
    assert state.pidfile_names == oc.davfs_pid_names(point), state
    assert "счётцы разошлись" not in state.note, state.note


def test_расхождение_двух_счётов_демона_называется_в_обе_стороны(tmp_path: Path) -> None:
    """«Pid-файл жив, а перечень его не видит» и «перечень видит, а pid-файл молчит» — две фразы.

    Обе находки — про грамматику имени pid-файла, и за одним вердиктом они прячутся. Различить их
    обязан текст: ранбук §6 для первой требует проверить написание точки, для второй — искать
    демона, чьё имя файла никто не выводил. Третья проба обязана доказать, что при согласованных
    ответах фразы расхождения нет вовсе.
    """
    point, run_dir, proc_dir = _helper_pair(tmp_path)
    (proc_dir / "прочие-имена").mkdir(exist_ok=True)

    left = oc.helper_state(
        point, run_dir=run_dir, proc_dir=tmp_path / "нет-такого-каталога", alive=lambda _p: True
    )
    assert left.verdict == oc.HELPER_UNMEASURED, left.note
    assert oc.HELPER_PIDFILE_UNCONFIRMED in left.note, left.note
    assert "перечень назвал демона" not in left.note, left.note

    other = tmp_path / "proc2"
    _proc_argv(other, "707", ("/usr/sbin/mount.davfs", str(point)))
    right = oc.helper_state(
        point, run_dir=tmp_path / "run" / "пусто", proc_dir=other, alive=lambda _p: True
    )
    assert right.pidfile == oc.HELPER_PIDFILE_NO_DIR, right.note
    assert right.verdict == oc.HELPER_UNMEASURED, right.note
    assert "перечень назвал демона" in right.note, right.note
    assert "707" in right.note, right.note
    assert "pid-файл назвал процесс живым" not in right.note, right.note

    both = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=lambda _p: True)
    assert both.verdict == oc.HELPER_LIVES, both.note
    assert "счётцы разошлись" not in both.note, both.note


def test_несуществующий_каталог_pid_файлов_перечисляет_имена_которые_искал(
    tmp_path: Path,
) -> None:
    """Имена, выведенные грамматикой, печатаются и тогда, когда pid-файла нет.

    Именно по этому перечислению человек проверяет написание точки: снять его — значит оставить
    находку без объяснения, какое имя переносчик искал.
    """
    point, _run_dir, proc_dir = _helper_pair(tmp_path, pidfile_text=None)
    state = oc.helper_state(
        point, run_dir=tmp_path / "нет-каталога", proc_dir=proc_dir, alive=lambda _p: True
    )
    assert state.pidfile == oc.HELPER_PIDFILE_NO_DIR, state.note
    assert oc.HELPER_PIDFILE_NO_DIR in state.note, state.note


def test_нечитаемый_и_неразобранный_pid_файл_называются_своими_словами(
    tmp_path: Path,
) -> None:
    """«Не читается» и «не разобран» — два отказа, и оба с именем найденного файла.

    Свести их к одному слову — значит не различить сбой чтения и чужой формат, а найденное имя
    файла нужно человеку в обоих случаях.
    """
    point, run_dir, proc_dir = _helper_pair(tmp_path, pidfile_text="не число\n")
    unparsed = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=lambda _p: True)
    assert unparsed.pidfile == oc.HELPER_PIDFILE_UNPARSED, unparsed.note
    assert unparsed.pid is None, unparsed
    assert oc.davfs_pid_names(point)[0] in unparsed.note, unparsed.note

    binary = run_dir / oc.davfs_pid_names(point)[0]
    with binary.open("wb") as stream:
        stream.write(b"\xff\xfe\x00\x01")
    unreadable = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=lambda _p: True)
    assert unreadable.pidfile == oc.HELPER_PIDFILE_UNREADABLE, unreadable.note
    assert oc.davfs_pid_names(point)[0] in unreadable.note, unreadable.note


def test_граница_положительного_pid_измерена_на_нуле_и_на_единице(tmp_path: Path) -> None:
    """Pid обязан быть положительным: граница измерена на двух значениях сразу.

    Сдвиг границы на единицу лишает разбора первого процесса машины (`pid 1`), а её снятие
    превращает нулевой pid в процесс, которому можно послать сигнал. Нулевой pid к тому же
    законное значение аргумента (`0` означает «процесс не назван»), поэтому проверка идёт и
    отпечатком аргументов, и перечнем найденных процессов.
    """
    point = _tmp_point(tmp_path)
    proc_dir = tmp_path / "proc-граница"
    proc_dir.mkdir()
    for pid in ("0", "1"):
        _proc_argv(proc_dir, pid, ("/usr/sbin/mount.davfs", str(point)))
    assert oc.proc_cmdline(0, proc_dir) is None
    assert oc.proc_cmdline(1, proc_dir) is not None
    scan, found = oc.helper_scan(point, proc_dir)
    assert scan == oc.HELPER_SCAN_FOUND, (scan, found)
    assert found == (1,), found
    assert oc.pid_alive(0) is False, "нулевой pid — не процесс"


def test_каталог_процессов_отказывается_двумя_словами_а_нечисловые_имена_пропускаются(
    tmp_path: Path,
) -> None:
    """Нет каталога процессов и не перечислить его — два разных ответа второго счёта.

    Оба ответа — «измерить нечем», но первый значит «здесь вообще нет перечня процессов» (не та
    платформа), а второй — «перечень есть, но прочитать его не удалось». Свести их к одному —
    значит потерять находку про живую машину. Нечисловые имена (`self`, `stat`) обязаны
    пропускаться: иначе разбор падает на живой машине там, где демон есть.
    """
    point, _run, _proc = _helper_pair(tmp_path)
    assert oc.helper_scan(point, tmp_path / "нет-каталога") == (oc.HELPER_SCAN_NO_DIR, ())

    as_file = tmp_path / "proc-файлом"
    as_file.write_text("не каталог", encoding="utf-8")
    assert oc.helper_scan(point, as_file) == (oc.HELPER_SCAN_NO_DIR, ())
    unreadable_proc = tmp_path / "proc-без-права-списка"
    unreadable_proc.mkdir()
    assert oc.helper_scan(point, ProcListingFails(str(unreadable_proc))) == (
        oc.HELPER_SCAN_UNREADABLE,
        (),
    )

    mixed = tmp_path / "proc-смешанный"
    (mixed / "self").mkdir(parents=True)
    (mixed / "статистика").mkdir(parents=True)
    _proc_argv(mixed, "313", ("/usr/sbin/mount.davfs", str(point)))
    scan, found = oc.helper_scan(point, mixed)
    assert (scan, found) == (oc.HELPER_SCAN_FOUND, (313,)), (scan, found)


def test_имя_программы_и_точка_требуются_обоими_признаками(tmp_path: Path) -> None:
    """Второй счёт требует и имя программы, и точку аргументом: подстроки недостаточно.

    Процесс, у которого `/mnt/offsite/secret` попал внутрь аргумента, завершать нельзя — иначе
    второй счёт начнёт ловить чужие процессы, и пересечение счётов приведёт к чужому pid.
    """
    point = _tmp_point(tmp_path)
    good = tmp_path / "g"
    _proc_argv(good, "11", ("/usr/sbin/mount.davfs", str(point)))
    assert oc.helper_scan(point, good) == (oc.HELPER_SCAN_FOUND, (11,))

    substring = tmp_path / "s"
    _proc_argv(substring, "12", ("/usr/bin/rsync", str(point) + "/secret"))
    assert oc.helper_scan(point, substring) == (oc.HELPER_SCAN_NONE, ())

    foreign_program = tmp_path / "f"
    _proc_argv(foreign_program, "13", ("/usr/sbin/other.davfs", str(point)))
    assert oc.helper_scan(point, foreign_program) == (oc.HELPER_SCAN_NONE, ())
    assert oc.helper_scan(point, tmp_path / "порожняя-папка-не-существует") == (
        oc.HELPER_SCAN_NO_DIR,
        (),
    )


def test_окно_ожидания_поллит_цикл_дискретно_шагом_опроса(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Пауза цикла — `HELPER_POLL_SECONDS`, а число пауз следует из окна.

    Проверка идёт на подставных часах: `time` модуля заменяется объектом, у которого `monotonic()`
    ничего не прибавляет сама, а время двигает только `sleep()`. Граница окна измеряется числом
    обращений, а не стенным временем: иначе подмена шага опроса или перехода сравнения с предельной
    отметкой оставались бы невидимыми, а проверка зависла бы или ждала лишнее.
    """

    class FakeTime:
        def __init__(self) -> None:
            self.now = 1000.0
            self.sleeps: list[float] = []

        def monotonic(self) -> float:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.sleeps.append(seconds)
            self.now += seconds

    window = 5.0
    first = FakeTime()
    monkeypatch.setattr(oc, "time", first)
    assert oc.wait_for_exit((4242,), window, lambda _pid: True) is False
    assert set(first.sleeps) == {oc.HELPER_POLL_SECONDS}, first.sleeps
    assert len(first.sleeps) == int(window // oc.HELPER_POLL_SECONDS), first.sleeps
    assert first.now - 1000.0 <= window + oc.HELPER_POLL_SECONDS, first.now

    second = FakeTime()
    monkeypatch.setattr(oc, "time", second)
    assert oc.wait_for_exit((4242,), 30.0, lambda _pid: False) is True
    assert oc.wait_for_exit((4242,), 30.0, lambda _pid: None) is False
    assert second.sleeps == [], "завершившийся или неизмеряемый процесс ждать не должен"
    assert oc.wait_for_exit((), 0.0, lambda _pid: True) is True


def test_ступени_завершения_демона_называют_каждый_из_семи_исходов(tmp_path: Path) -> None:
    """Порядок ступеней и каждый исход закрытого набора достижимы отдельным прогоном.

    Промежуток естественного завершения, первый сигнал и окно, второй сигнал и окно, переживший
    демон, отказ по правам, отказ из-за неизмеряемой живости и отказ из-за отсутствия сигналов —
    семь разных ответов. Соседние по смыслу из них нельзя свести к одному слову: «окно кончилось»
    неотлично от «завершили сами», а отказ по правам неотличим от успеха, если исходы не
    названы. Лишний шаг сигнала получает последнее окно и резервное слово: наборы разной длины —
    состояние, которое обязано переживаться, а не тонуть в индексе.
    """
    point, run_dir, proc_dir = _helper_pair(tmp_path)
    state = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=alive_true)
    assert state.verdict == oc.HELPER_LIVES, state.note
    # Номера шагов подаёт проверка: `steps` и `send` свои, живому процессу сигнал не идёт.
    term, kill = 1101, 1102
    first_real = oc.shutdown_signals()[0]

    class ExitsOnTerm:
        def __init__(self) -> None:
            self.sent: list[int] = []

        def alive(self, _pid: int) -> bool:
            return not self.sent

        def send(self, _pid: int, sig: int) -> None:
            self.sent.append(sig)

    gentle = ExitsOnTerm()
    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=gentle.alive,
        send=gentle.send,
        grace=0.001,
        windows=(0.5, 0.5),
    )
    assert outcome == oc.HELPER_TERMINATED, note
    assert gentle.sent == [first_real], gentle.sent

    stuck: list[int] = []
    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: True,
        send=lambda _pid, sig: stuck.append(sig),
        grace=0.001,
        windows=(0.001, 0.001),
        steps=(term, kill),
    )
    assert outcome == oc.HELPER_STUCK, note
    assert stuck == [term, kill], stuck
    assert str(FAKE_PID) in note, note

    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: True,
        send=lambda _pid, _sig: None,
        steps=(term, kill, term),
        grace=0.001,
        windows=(0.001, 0.001),
    )
    assert outcome == oc.HELPER_STUCK, note
    assert oc.HELPER_STUCK in note, note
    assert "окна" in note, note

    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: True,
        send=lambda _pid, _sig: None,
        steps=(term,),
        grace=0.001,
        windows=(0.001, 0.001),
    )
    assert outcome == oc.HELPER_STUCK, note

    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: True,
        send=lambda _pid, _sig: None,
        steps=(),
        grace=0.001,
        windows=(0.001, 0.001),
    )
    assert outcome == oc.HELPER_REFUSED, note
    assert "не даёт ни одного сигнала" in note, note

    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: True,
        send=lambda _pid, _sig: None,
        steps=(term, kill),
        grace=0.001,
        windows=(0.001,),
    )
    assert outcome == oc.HELPER_STUCK, note

    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: True,
        send=lambda _pid, _sig: None,
        steps=(term, kill),
        grace=0.001,
        windows=(0.001, 0.001),
    )
    assert outcome == oc.HELPER_STUCK, note

    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: True,
        send=lambda _pid, _sig: (_ for _ in ()).throw(
            PermissionError(1, "operation not permitted")
        ),
        grace=0.001,
        windows=(0.001, 0.001),
    )
    assert outcome == oc.HELPER_DENIED, note
    assert "4242" in note, note

    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=lambda _pid: None,
        send=lambda _pid, _sig: None,
        grace=0.001,
        windows=(0.001, 0.001),
    )
    assert outcome == oc.HELPER_REFUSED, note
    assert "не измеряется" in note, note

    nobody = oc.helper_state(
        point, run_dir=tmp_path / "не-каталог", proc_dir=proc_dir, alive=lambda _p: True
    )
    assert nobody.verdict == oc.HELPER_UNMEASURED, nobody.note
    outcome, note = oc.finish_davfs_helper(point, state=nobody, grace=0.001)
    assert outcome == oc.HELPER_REFUSED, note
    assert "не обоими счётцами" in note, note

    silent = oc.helper_state(
        point,
        run_dir=run_dir,
        proc_dir=_empty_proc(tmp_path),
        alive=lambda _p: False,
    )
    assert silent.verdict == oc.HELPER_NONE, silent.note
    outcome, note = oc.finish_davfs_helper(point, state=silent, grace=0.001)
    assert outcome == oc.HELPER_NOT_NEEDED, note


def test_чужой_процесс_под_pid_файлом_называется_отказом_без_сигнала(tmp_path: Path) -> None:
    """Pid переиспользуются: чужой процесс под записью — отказ, а не кандидат на завершение.

    Разбор обязан остановиться до пересечения счётцев: у чужого процесса argv другой, и второй
    счёт его не подтвердит. Отдельная ценность проверки в том, что сигнал не посылается вообще.
    """
    point, run_dir, proc_dir = _helper_pair(
        tmp_path, argv=("C:\\Windows\\System32\\svchost.exe", "-k", "NetworkService")
    )
    state = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=lambda _p: True)
    assert state.pidfile == oc.HELPER_PIDFILE_FOREIGN, state.note
    assert state.verdict == oc.HELPER_FOREIGN, state.note

    sent: list[tuple[int, int]] = []
    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        send=lambda pid, sig: sent.append((pid, sig)),
        grace=0.001,
        windows=(0.001, 0.001),
    )
    assert outcome == oc.HELPER_REFUSED, note
    assert sent == [], sent
    assert "не стирает" in note, note


def test_сигналы_берутся_у_интерпретатора_а_исходы_сопоставлены_позиционно(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Порядок сигналов снимается по факту вызова у интерпретатора, а не переписывается руками.

    Список сигналов обязан быть равным тому, что отдаёт сам интерпретатор по закрытым именам: на
    машине, где второй ступени нет, переносчик обязан идти ровно одной ступенью и назвать это
    словом исхода первой ступени, а не обещать `SIGKILL`. Проверка подменяет сам способ снятия
    сигналов: так видно, что разбор читает ответ интерпретатора, а не держит числа у себя.
    """
    point, run_dir, proc_dir = _helper_pair(tmp_path)
    state = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=alive_true)
    available = tuple(
        int(getattr(signal, name)) for name in oc.HELPER_SIGNAL_NAMES if hasattr(signal, name)
    )
    assert oc.shutdown_signals() == available, oc.shutdown_signals()
    assert available, "интерпретатор без сигналов — не боевая площадка"
    assert len(oc.HELPER_SIGNAL_OUTCOMES) == len(oc.HELPER_SIGNAL_NAMES)
    assert oc.HELPER_SIGNAL_OUTCOMES == (oc.HELPER_TERMINATED, oc.HELPER_KILLED)

    class ExitsOnFirst:
        def __init__(self) -> None:
            self.sent: list[int] = []

        def alive(self, _pid: int) -> bool:
            return not self.sent

        def send(self, _pid: int, sig: int) -> None:
            self.sent.append(sig)

    one_step = ExitsOnFirst()
    monkeypatch.setattr(oc, "shutdown_signals", lambda: available[:1])
    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=one_step.alive,
        send=one_step.send,
        grace=0.001,
        windows=(0.5, 0.5),
    )
    assert one_step.sent == [available[0]], one_step.sent
    assert outcome == oc.HELPER_TERMINATED, note
    assert oc.HELPER_TERMINATED in note, note

    empty = ExitsOnFirst()
    monkeypatch.setattr(oc, "shutdown_signals", lambda: ())
    outcome, note = oc.finish_davfs_helper(
        point,
        state=state,
        alive=empty.alive,
        send=empty.send,
        grace=0.001,
        windows=(0.5, 0.5),
    )
    assert outcome == oc.HELPER_REFUSED, note
    assert "не даёт ни одного сигнала" in note, note
    # Возврат настоящих сигналов снимает `monkeypatch`: это делает фикстура, а не assert.


def test_окна_ступени_и_шаг_опроса_держат_отношения_из_оформления() -> None:
    """Отношения между окнами и шагом опроса измеримы: порядок строгости не перепутан.

    Промежуток естественного завершения короче первого окна, второе окно не длиннее первого, а шаг
    опроса короче любого окна — иначе цикл не сделал бы ни одной проверки внутри окна. Слова
    исходов и состояний не пересекаются между собой: одно слово не может описывать два рода.
    """
    assert oc.HELPER_GRACE_SECONDS < oc.HELPER_TERM_WAIT_SECONDS
    assert oc.HELPER_KILL_WAIT_SECONDS <= oc.HELPER_TERM_WAIT_SECONDS
    assert oc.HELPER_POLL_SECONDS < oc.HELPER_KILL_WAIT_SECONDS
    assert len(oc.HELPER_WAIT_WINDOWS) == len(oc.HELPER_SIGNAL_NAMES)
    assert len(oc.HELPER_SIGNAL_OUTCOMES) == len(oc.HELPER_WAIT_WINDOWS)
    assert set(oc.HELPER_PIDFILE_COUNTS).isdisjoint(oc.HELPER_SCAN_COUNTS)
    assert set(oc.HELPER_VERDICTS).isdisjoint(oc.HELPER_SIGNAL_OUTCOMES)
    assert set(oc.HELPER_OUTCOMES) >= set(oc.HELPER_SIGNAL_OUTCOMES) | {
        oc.HELPER_NOT_NEEDED,
        oc.HELPER_EXITED,
        oc.HELPER_STUCK,
        oc.HELPER_DENIED,
        oc.HELPER_REFUSED,
    }
    assert set(oc.STAGING_MODE_PROBLEMS).isdisjoint(oc.STAGING_MODE_REFUSALS)
    assert set(oc.STAGING_MODE_FINDINGS).isdisjoint(oc.STAGING_MODE_REFUSALS)


def test_подъём_называет_четыре_счёта_и_пять_чисел_сводки_в_строках_доклада(
    fix: Fixture,
) -> None:
    """Строка `подъём` печатает четыре коротких счёта и пару размеров, а не прочерк и не `None`.

    Смысл проверки (`ADR-085` раздел 14) в четырёх независимых счётах: свернуть их в «совпало»
    или напечатать прочерком — значит вернуть проверку к состоянию, где усечение и подмена
    шифртекста не видны. Короткая форма (12 знаков) пересчитывается в проверке независимо: если
    короткое значение подставлено не из того счёта, строка доклада теряет смысл, а вердикт
    остаётся зелёным.
    """
    _prepared(fix)
    staging = fix.root / "поднятое-доклад"
    report = retrieve_run(fix, staging)
    assert report.exit_code == oc.EXIT_OK, report.verdict_line
    assert report.pulls, report.pulls
    assert report.staging == staging, report.staging

    buffer = io.StringIO()
    oc.print_report(report, buffer)
    lines = buffer.getvalue().splitlines()
    rows = [line.split("\t") for line in lines if line.startswith("подъём\t")]
    assert len(rows) == len(report.pulls), lines
    for cells, leg in zip(rows, report.pulls, strict=True):
        assert cells[1] == leg.category, cells
        assert cells[2] == leg.stem, cells
        assert cells[4] == leg.outcome, cells
        assert cells[5] == leg.source_how, cells
        for index, value in zip(
            range(6, 10),
            (leg.source, leg.store, leg.staged, leg.after_remount),
            strict=True,
        ):
            assert cells[index] == (value[:12] if len(value) == 64 else value), (cells, value)
        assert cells[10] == str(leg.size_expected), cells
        assert cells[11] == str(leg.size_staged), cells
        assert all(len(value) == 64 for value in (leg.source, leg.store, leg.staged)), leg.note
        assert leg.source == leg.staged, leg.note
        assert leg.after_remount == leg.store, leg.note
    summary = [line for line in lines if line.startswith("поднято\t")]
    assert summary, lines
    assert f"байт={report.pulled_bytes}" in summary[0], summary
    assert f"файлов={report.pulled_files}" in summary[0], summary
    assert report.pulled_files > 0, report.pulled_files
    assert report.pulled_bytes > 0, report.pulled_bytes
    note = next((line for line in lines if "подъём копий:" in line), "")
    assert f"совпало {len(report.pulls)}, разошлось 0, не поднимается 0" in note, note
    assert "не записывается 0, без четвёртого счёта 0" in note, note
    assert not any("None" in line for line in lines), lines


def test_исходы_подъёма_называются_своими_строками_находок_и_заметок(fix: Fixture) -> None:
    """Четыре неисправных состояния подъёма называются четырьмя разными строками находок.

    «Не поднимается», «не записывается», «поднятое разошлось» и «поднято без четвёртого счёта» —
    четыре разных действия человека (`docs/runbook/offsite-store.md §10`). Проверка собирает их
    по очереди и читает именно находку и вердикт, а не только код возврата: подмена одной ветви
    другой оставила бы вердикт зелёным в трёх случаях из четырёх.
    """
    _prepared(fix)
    missing = _store_dump_ciphers(fix)[0]
    missing.unlink()
    report = retrieve_run(fix, fix.root / "поднятое-нет-двойника")
    assert oc.PULL_ABSENT in {leg.outcome for leg in report.pulls}, report.pulls
    assert any("поднимать нечего" in item for item in report.findings), report.findings
    assert oc.OFFSITE_MISSING in report.verdicts, report.verdict_line
    assert "на хранилище нет" in next(
        leg.note for leg in report.pulls if leg.outcome == oc.PULL_ABSENT
    ), report.pulls

    _prepared(fix)
    staging = fix.root / "поднятое-не-записывается"
    for cipher in _store_dump_ciphers(fix):
        (staging / backup_catalog.CARRIER_DUMPS / cipher.name).mkdir(parents=True, exist_ok=True)
    report = retrieve_run(fix, staging)
    assert oc.PULL_WRITE_FAILED in {leg.outcome for leg in report.pulls}, report.pulls
    assert any(
        "поднятое не записалось в каталог поднятых копий" in item for item in report.findings
    ), report.findings
    assert oc.OFFSITE_WRITE_FAILED in report.verdicts, report.verdict_line

    _prepared(fix)
    victim = _store_dump_ciphers(fix)[0]
    with victim.open("ab") as stream:
        stream.write(b"\0")
    report = retrieve_run(fix, fix.root / "поднятое-разошлось")
    differs = [leg for leg in report.pulls if leg.outcome == oc.PULL_DIFFERS]
    assert differs, [leg.outcome for leg in report.pulls]
    leg = differs[0]
    assert len(leg.store) == 64, leg.note
    assert len(leg.source) == 64, leg.note
    assert leg.store != leg.source, leg.note
    assert "четыре счёта подъёма разошлись" in leg.note, leg.note
    for name, value in (
        ("носитель", leg.source),
        ("хранилище", leg.store),
        ("поднятое", leg.staged),
        ("после перемонтажа", leg.after_remount),
    ):
        assert f"{name}={value[:12]}" in leg.note, (leg.note, name, value)
    assert any(
        "поднятое с хранилища не равно тому, что лежит на носителе" in item
        for item in report.findings
    ), report.findings
    assert oc.OFFSITE_UNVERIFIED in report.verdicts, report.verdict_line
    assert f"{leg.category}/{leg.stem}" in "\n".join(report.findings), report.findings

    _prepared(fix)
    report = retrieve_run(fix, fix.root / "поднятое-без-перемонтажа", remount=_no_remount)
    assert report.remounted is False, report.remount_note
    assert {leg.outcome for leg in report.pulls} == {oc.PULL_STALE}, report.pulls
    for leg in report.pulls:
        assert leg.after_remount == oc.LEG_NOT_MEASURED, leg.note
        assert "счёт «после перемонтажа» не измерен" in leg.note, leg.note
    assert any(
        "поднято без счёта «после перемонтажа»" in item for item in report.findings
    ), report.findings
    assert oc.OFFSITE_UNMEASURED in report.verdicts, report.verdict_line


def test_подъём_теряет_счёт_после_перемонтажа_если_копия_исчезла_с_хранилища(
    fix: Fixture,
) -> None:
    """Четвёртый счёт не выдумывается: исчезнувшую после чтения копию переносчик называет словами.

    Перемонтаж есть, а прочитать нечего — нога обязана назаться нечитаемой, а подъём распасться в
    «разошлось» с заметкой о неизмеренном счёте. Подмена «пропущенная копия даёт пустое значение»
    превратила бы отсутствующее значение в ещё один отпечаток.
    """

    def drop_and_remount(target: Path) -> tuple[bool, str]:
        for path in sorted(target.rglob("*.dump.gpg")):
            path.unlink()
        return True, "тест: перемонтировано, копии исчезли"

    _prepared(fix)
    report = retrieve_run(fix, fix.root / "поднятое-исчезло", remount=drop_and_remount)
    assert report.remounted is True, report.remount_note
    differs = [leg for leg in report.pulls if leg.outcome == oc.PULL_DIFFERS]
    assert differs, [leg.outcome for leg in report.pulls]
    for leg in differs:
        assert "не все четыре счёта подъёма измерены" in leg.note, leg.note
        assert "после перемонтажа" in leg.note, leg.note
    assert oc.OFFSITE_UNVERIFIED in report.verdicts, report.verdict_line


def test_строка_сверки_печатает_четыре_коротких_счёта_и_слово_об_отсутствии(
    fix: Fixture,
) -> None:
    """Нога сверки различает «на хранилище нет» и «не читается» — и словом, и клеткой доклада.

    Отсутствующий файл и файл, который не удалось прочитать, — два разных ответа хранилища:
    первый чинит перенос, второй — сам сервер. Строка `сверка` печатает короткую форму каждого
    счёта; проверке принадлежит независимый пересчёт короткой формы.
    """
    _prepared(fix)
    _store_dump_ciphers(fix)[0].unlink()
    report = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_VERIFY,
        now=NOW,
        mounted=MOUNTED,
        remount=_fake_remount,
    )
    absent = [leg for leg in report.legs if leg.outcome == oc.ROW_ABSENT]
    assert absent, [leg.outcome for leg in report.legs]
    leg = absent[0]
    assert leg.source != leg.reread, leg.note
    assert oc.OFFSITE_MISSING in report.verdicts, report.verdict_line
    assert any(
        "после переноса на хранилище нет" in item for item in report.findings
    ), report.findings

    buffer = io.StringIO()
    oc.print_report(report, buffer)
    rows = [
        line.split("\t") for line in buffer.getvalue().splitlines() if line.startswith("сверка\t")
    ]
    assert len(rows) == len(report.legs), rows
    for cells, item in zip(rows, report.legs, strict=True):
        for index, value in enumerate((item.source, item.sidecar, item.reread, item.remounted), 6):
            assert cells[index] == (value[:12] if len(value) == 64 else value), (cells, value)
    absent_cells = [cells for cells in rows if cells[4] == oc.ROW_ABSENT]
    assert absent_cells, rows
    leg_words = {
        value
        for name, value in vars(oc).items()
        if name.startswith("LEG_") and isinstance(value, str)
    }
    assert leg_words, "у переносчика нет слов об отсутствии ноги"
    assert absent_cells[0][8] in leg_words, absent_cells[0]
    assert len(absent_cells[0][8]) != 64, absent_cells[0]


def test_сверка_подтверждается_и_расхождение_называется_находкой_с_именем_копии(
    fix: Fixture,
) -> None:
    """Подтверждённая сверка не имеет находок, а расхождение названо копией и его исход.

    Найденная находка обязана называть категорию и выпуск: без них строка «сверка не подтвердилась»
    не отвечает на вопрос, какую копию разбирать. Проверка печатает обе половины — подтверждённую и
    расходящуюся, — потому что зелёная половина тоже обязана быть измерена (иначе молчание
    неотлично от «ноги не считались»).
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    clean = oc.execute(
        fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED, remount=_fake_remount
    )
    assert clean.exit_code == oc.EXIT_OK, clean.verdict_line
    assert clean.legs, "без ног сверки её граница неизмерима"
    assert all(leg.outcome == oc.ROW_MATCHED for leg in clean.legs), [
        leg.note for leg in clean.legs
    ]
    assert not any(
        word in item
        for item in clean.findings
        for word in ("сверка хэшей не подтвердилась", "после переноса на хранилище нет")
    ), clean.findings

    victim = _store_dump_ciphers(fix)[0]
    victim.write_bytes(victim.read_bytes() + b"tampered")
    broken = oc.execute(
        fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED, remount=_fake_remount
    )
    differs = [leg for leg in broken.legs if leg.outcome == oc.ROW_HASH_DIFFERS]
    assert differs, [leg.outcome for leg in broken.legs]
    named = [item for item in broken.findings if "сверка хэшей не подтвердилась" in item]
    assert named, broken.findings
    assert f"{differs[0].category}/{differs[0].stem}" in named[0], named[0]


def test_нарушенная_пара_размеров_называется_исходом_записи_а_не_совпадением(
    fix: Fixture,
) -> None:
    """Размер копии на хранилище не совпал с локальным — это исход `запись не состоялась`.

    Усечение на полпути (`davfs2` оборвал соединение) иначе выглядело бы копией, которую просто
    не сверяли: вердикт `запись не состоялась` держится и строкой находки, и вердиктом прогона.
    """
    _prepared(fix)
    victim = _store_dump_ciphers(fix)[0]
    with victim.open("ab") as stream:
        stream.write(b"\0")
    report = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_fake_remount
    )
    assert any(row.outcome == oc.ROW_WRITE_FAILED for row in report.census.pairings), [
        (row.outcome, row.note) for row in report.census.pairings
    ]
    assert oc.OFFSITE_WRITE_FAILED in report.verdicts, report.verdict_line
    assert any("размер" in item for item in report.findings), report.findings
    broken = next(row for row in report.census.pairings if row.outcome == oc.ROW_WRITE_FAILED)
    assert broken.store_size != broken.local_size, broken


def test_тонкое_покрытие_называется_классом_видом_и_двумя_числами(fix: Fixture) -> None:
    """Глубина off-site тоньше плана называется категорией, видом и обоими числами.

    Наблюдение (`ADR-034`) уже умеет называть ярусы; здесь держится то же слово на переносчике:
    «тоньше» обязано говорить, где именно не хватает копий, иначе ответ неотличим от «копий нет
    вообще». Проверка сравнивает два прогона: полный комплект и комплект без одного выпуска.
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    full = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    assert oc.OFFSITE_THINNER not in full.verdicts, full.verdict_line

    for path in sorted(fix.store_category(backup_catalog.CARRIER_BASES).glob("*")):
        path.unlink()
    thin = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    assert oc.OFFSITE_THINNER in thin.verdicts, thin.verdict_line
    named = [item for item in thin.findings if backup_catalog.CARRIER_BASES in item]
    assert named, thin.findings
    numbers = [
        depth for depth in full.census.depths if depth.category == backup_catalog.CARRIER_BASES
    ]
    assert numbers, full.census.depths
    assert any(f"{depth.local}" in item for item in named for depth in numbers), named


def test_мера_прав_печатает_измеренное_число_и_норму_пары_a_отказ_называет_каталог(
    fix: Fixture, tmp_path: Path
) -> None:
    """Находка о правах называет измеренные права и норму `700/750`; отказ — путь и категорию.

    Норма живёт одной величиной у двух держателей (переносчик и `deploy/backup/restore-verify.sh`),
    и обе половины обязаны печатать одни и те же числа: иначе оператор видит «вне пары», но не
    видит, к чему приводить каталог руками. Число прав берётся из независимого замера теста, а не
    из строки переносчика: так видна подмена маски, которой права снимаются.
    """
    _prepared(fix)
    assert oc.mode_pair_text() == "700/750"
    staging = fix.root / "поднятое-права"

    def unmeasurable(directory: Path) -> ModeFixView:
        directory.mkdir(parents=True, exist_ok=True)
        return _mode_fix(
            directory,
            before=0o755,
            after=0o755,
            problem=oc.STAGING_MODE_WORLD,
            finding=oc.STAGING_MODE_UNSUPPORTED,
            note="тест: у " + directory.name + " было 755, здесь 750 не выставить",
        )

    report = retrieve_run(fix, staging, mode_gate=unmeasurable)
    assert report.exit_code == oc.EXIT_OK, report.verdict_line
    assert any(oc.STAGING_MODE_UNSUPPORTED in item for item in report.findings), report.findings
    assert any("750 не выставить" in item for item in report.findings), report.findings

    directory = tmp_path / "замер-права"
    directory.mkdir()
    fixed = oc.ensure_dir_mode(directory)
    measured = directory.stat().st_mode & 0o777
    assert fixed.refusal == "", fixed.note
    assert format(measured, "o") in fixed.note, (fixed.note, oct(measured))
    if fixed.finding == oc.STAGING_MODE_UNSUPPORTED:
        assert "700/750" in fixed.note, fixed.note
        assert measured not in oc.STAGING_MODE_PAIR, oct(measured)
    else:
        assert measured in oc.STAGING_MODE_PAIR, oct(measured)

    labels = (backup_catalog.CARRIER_DUMPS,)

    def partial(directory: Path) -> ModeFixView:
        return _mode_fix(
            directory,
            before=0o755,
            after=0o757,
            problem=oc.STAGING_MODE_WORLD,
            refusal=oc.STAGING_MODE_PARTIAL,
            note="тест: после выставления получилось 757",
        )

    with pytest.raises(oc.CatalogError) as raised:
        oc.prepare_staging_dirs(tmp_path / "поднятое-частично", labels, mode_gate=partial)
    detail = raised.value.detail
    assert oc.STAGING_MODE_PARTIAL in detail, detail
    assert "700/750" in detail, detail
    assert "получилось 757" in detail, detail
    assert "restore-verify.sh" in detail, detail


def test_заметки_и_находки_меры_прав_доходят_до_доклада_a_отказ_останавливает_подъём(
    fix: Fixture,
) -> None:
    """Все три ответа меры прав доходят до человека, а отказ не оставляет половинчатого подъёма.

    Теряя заметку, переносчик перестаёт отвечать за сделанное (он меняет права созданного им
    каталога); теряя находку — теряет границу платформы; теряя отказ — пишет шифртекст в каталог,
    который хозяйский вход не примет.
    """
    _prepared(fix)
    staging = fix.root / "поднятое-заметки"

    def noted(directory: Path) -> ModeFixView:
        directory.mkdir(parents=True, exist_ok=True)
        return _mode_fix(
            directory,
            before=0o755,
            after=0o750,
            problem=oc.STAGING_MODE_WORLD,
            finding=oc.STAGING_MODE_UNSUPPORTED,
            note=f"тест: у {directory.name} было 755, приведено к 750",
        )

    report = retrieve_run(fix, staging, mode_gate=noted)
    assert any("приведено к 750" in item for item in report.findings), report.findings
    assert any(oc.STAGING_MODE_UNSUPPORTED in item for item in report.findings), report.findings

    def refusal_gate(directory: Path) -> ModeFixView:
        return _mode_fix(
            directory, refusal=oc.STAGING_MODE_UNSET, note="тест: выставить права не удалось"
        )

    store_before = _store_state(fix)
    with pytest.raises(backup_catalog.CatalogError) as raised:
        retrieve_run(fix, fix.root / "поднятое-отказ", mode_gate=refusal_gate)
    assert raised.value.code == oc.EXIT_UNEXPECTED, raised.value.detail
    assert oc.STAGING_MODE_UNSET in raised.value.detail, raised.value.detail
    assert "700/750" in raised.value.detail, raised.value.detail
    assert _store_state(fix) == store_before, "отказ по правам не трогает хранилище"


def test_предпосылки_носителя_пустой_перечень_классов_и_корень_файлом_отказывают(
    fix: Fixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ни одного каталога носителя — сломанная предпосылка, а не «копий нет, всё хорошо».

    Пустой перечень классов означает, что переносчик ничего не измерял. Отдельно проверяется, что
    пустой класс остаётся законным состоянием носителя: отказывать на нём нельзя, иначе пустой
    каталог WAL выглядел бы поломкой. Третья проба — корень носителя, оказавшийся файлом: у пути
    есть `is_file()`, и пустой обход такого «каталога» дал бы зелёный ответ.
    """
    monkeypatch.setattr(oc, "STORE_DIRS", ())
    with pytest.raises(oc.CatalogError) as raised:
        oc.check_staging(fix.carrier, fix.store, fix.root / "поднятое-пусто")
    assert "ни одного каталога" in raised.value.detail, raised.value.detail
    assert raised.value.code == oc.EXIT_UNEXPECTED, raised.value.detail

    standard_carrier(fix.carrier)
    for label in oc.STORE_DIRS:
        for path in (fix.carrier / label).glob("*"):
            if path.is_file():
                path.unlink()
    scanned = oc.scan_side(fix.carrier)
    assert all(scan.present for scan in scanned), [(scan.label, scan.reason) for scan in scanned]
    assert all(not scan.units for scan in scanned), scanned
    empty = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    assert not any("ни одного каталога" in item for item in empty.findings), empty.findings

    broken = fix.root / "носитель-файлом"
    broken.write_text("это не каталог", encoding="utf-8")
    with pytest.raises(oc.CatalogError) as raised:
        oc.check_side(broken, fix.store, now=NOW, mounted=MOUNTED)
    assert "не каталог" in raised.value.detail, raised.value.detail
    assert "симлинк или не каталог" in raised.value.detail, raised.value.detail
    missing = fix.root / "носителя-нет"
    with pytest.raises(oc.CatalogError) as raised:
        oc.check_side(missing, fix.store, now=NOW, mounted=MOUNTED)
    assert "не существует" in raised.value.detail, raised.value.detail


def test_чужие_имена_в_каталоге_WAL_и_отказ_обхода_называются_своими_словами(
    fix: Fixture,
) -> None:
    """Имена вне грамматики докладываются, а причина отказа обхода — текст системной ошибки.

    Для WAL молчание опаснее, чем для дампов: чужое имя может означать и испорченный архив, и
    нешифрованный файл. Второе: у отказа предпосылки есть `detail`, у системной ошибки его нет —
    подмена разбора причины падает здесь `AttributeError`, а молчание превращает поломанный
    каталог в «копий нет».
    """
    standard_carrier(fix.carrier)
    (fix.carrier / backup_catalog.CARRIER_WAL / "не-сегмент-вовсе").write_text(
        "чужое имя", encoding="utf-8"
    )
    scanned = oc.scan_side(fix.carrier)
    wal = next(item for item in scanned if item.label == backup_catalog.CARRIER_WAL)
    assert wal.unknown, [(item.label, item.unknown) for item in scanned]
    assert any("не-сегмент-вовсе" in item for item in wal.unknown), wal.unknown

    store_wal = fix.store / backup_catalog.CARRIER_WAL
    store_wal.mkdir(parents=True, exist_ok=True)
    (store_wal / "чужое-имя-на-хранилище").write_bytes(b"z")
    report = oc.execute(
        fix.carrier, fix.store, oc.TOOL_TRANSFER, now=NOW, mounted=MOUNTED, remount=_fake_remount
    )
    assert any("имён вне грамматики 1" in item for item in report.notes), report.notes
    assert (
        store_wal / "чужое-имя-на-хранилище"
    ).exists(), "чужие имена на хранилище не удаляются (`ADR-085` п. 4)"
    wal_path = fix.carrier / backup_catalog.CARRIER_WAL
    for path in wal_path.glob("*"):
        path.unlink()
    wal_path.rmdir()
    wal_path.write_text("это не каталог", encoding="utf-8")
    broken = oc.scan_category(backup_catalog.CARRIER_WAL, fix.carrier)
    assert not broken.present, broken
    assert broken.reason.strip(), broken.reason
    assert "причина неизвестна" not in broken.reason, broken.reason


def test_отсутствующий_двойник_на_хранилище_называется_своим_словом(fix: Fixture) -> None:
    """Единица без двойника и единица с неполным двойником — два разных ответа сверки.

    Перечни файлов строит грамматика носителя, а файлы ищет хранилище. Разойтись они могут по-
    разному: на хранилище нет ни одного файла копии, или нет только бокового файла. Оба состояния
    дают исход «на хранилище нет», но разные заметки и разные действия человека; свести их к одной
    фразе — значит потерять находку про оборванный перенос.
    """
    _prepared(fix)
    whole = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    assert all(row.outcome == oc.ROW_MATCHED for row in whole.census.pairings), [
        (row.outcome, row.note) for row in whole.census.pairings
    ]

    store_bases = fix.store_category(backup_catalog.CARRIER_BASES)
    victims = sorted(store_bases.iterdir())
    assert victims, "подготовленное хранилище без основ"
    for path in victims:
        if path.is_file():
            path.unlink()
    empty = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    absent = [row for row in empty.census.pairings if row.outcome == oc.ROW_ABSENT]
    assert len(absent) == 1, [(row.outcome, row.note) for row in empty.census.pairings]
    assert "ни одного файла этой копии" in absent[0].note, absent[0].note
    assert absent[0].store_size == 0, absent[0]
    assert any("нет off-site двойника" in item for item in empty.findings), empty.findings
    assert oc.OFFSITE_MISSING in empty.verdicts, empty.verdict_line

    _prepared(fix)
    cipher = sorted(fix.store_category(backup_catalog.CARRIER_DUMPS).rglob("*.dump.gpg"))[0]
    payload = cipher.read_bytes()
    cipher.write_bytes(payload[:-1])
    partial = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    halves = [row for row in partial.census.pairings if row.outcome == oc.ROW_WRITE_FAILED]
    assert len(halves) == 1, [(row.outcome, row.note) for row in partial.census.pairings]
    assert "размер на хранилище" in halves[0].note, halves[0].note
    assert "ни одного файла этой копии" not in halves[0].note, halves[0].note
    assert halves[0].store_size == halves[0].local_size - 1, halves[0]
    assert partial.exit_code == oc.EXIT_ALERT, partial.verdict_line


def test_перенос_при_несостоявшейся_записи_называется_вердиктом_числами_и_заметкой(
    fix: Fixture,
) -> None:
    """Сбой записи на хранилище — вердикт, находка с именем копии и заметка о перенесённом.

    Отказ записи и успех обязан различаться и вердиктом, и числом байт: заметка о перенесённой
    копии — единственный ответ на вопрос «сколько уехало», а находка — единственный ответ на
    вопрос «какая копия не легла».
    """
    standard_carrier(fix.carrier)
    store_dumps = fix.store_category(backup_catalog.CARRIER_DUMPS)
    store_dumps.mkdir(parents=True, exist_ok=True)
    first = sorted((fix.carrier / backup_catalog.CARRIER_DUMPS).glob("*.dump.gpg"))[0]
    (store_dumps / first.name).mkdir(parents=True, exist_ok=True)

    report = oc.execute(
        fix.carrier, fix.store, oc.TOOL_TRANSFER, now=NOW, mounted=MOUNTED, remount=_fake_remount
    )
    assert oc.OFFSITE_WRITE_FAILED in report.verdicts, report.verdict_line
    assert any(
        "запись на хранилище не состоялась" in item for item in report.findings
    ), report.findings
    assert first.name in "\n".join(report.findings), report.findings
    assert report.exit_code == oc.EXIT_ALERT, report.verdict_line
    assert any("перенесено" in item or "перенесена" in item for item in report.notes), report.notes
    assert report.written_bytes < report.expected_bytes, (
        report.written_bytes,
        report.expected_bytes,
    )


def test_несостоявшийся_перемонтаж_у_переноса_называется_отказом_замера(fix: Fixture) -> None:
    """У переноса нога «после перемонтажа» обязательна: несостоявшийся перемонтаж — отказ замера.

    `davfs2` пишет через локальный кэш, поэтому без снятия монтажа нельзя отличить «записано на
    сервер» от «записано в кэш». Молчаливый ноль здесь означал бы, что копия уехала за пределы
    машины, — этого переносчик доказать не может.
    """
    standard_carrier(fix.carrier)
    report = oc.execute(
        fix.carrier, fix.store, oc.TOOL_TRANSFER, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    assert report.remounted is False, report.remount_note
    assert oc.OFFSITE_UNMEASURED in report.verdicts, report.verdict_line
    assert any(
        "сверка после перемонтажа не исполнена" in item for item in report.findings
    ), report.findings
    assert report.exit_code == oc.EXIT_ALERT, report.verdict_line
    assert "код 3" in report.verdict_line, report.verdict_line

    full = oc.execute(
        fix.carrier, fix.store, oc.TOOL_TRANSFER, now=NOW, mounted=MOUNTED, remount=_fake_remount
    )
    assert full.remounted is True, full.remount_note
    assert oc.OFFSITE_UNMEASURED not in full.verdicts, full.verdict_line


def test_несмонтированное_хранилище_при_подъёме_называется_отказом_замера_с_путём(
    fix: Fixture,
) -> None:
    """Подъём без смонтированного хранилища — находка с путём, а не пустой каталог поднятого.

    Иначе пустой каталог подъёма выглядел бы как «копий на хранилище нет», и следующая попытка
    `restore-verify` отказала бы без объяснения. Пустой носитель при смонтированном хранилище
    называется другой строкой: «поднимать нечего» — это про носитель, а не про монтаж.
    """
    standard_carrier(fix.carrier)
    report = retrieve_run(
        fix, fix.root / "поднятое-без-монтажа", mounted=(False, "не смонтировано")
    )
    assert oc.OFFSITE_UNMEASURED in report.verdicts, report.verdict_line
    assert report.exit_code == oc.EXIT_ALERT, report.verdict_line
    assert "код 3" in report.verdict_line, report.verdict_line
    assert any("копии не поднимались" in item for item in report.findings), report.findings
    assert any(str(fix.store) in item for item in report.findings), report.findings
    assert report.pulls == (), report.pulls

    for label in oc.STORE_DIRS:
        for path in (fix.carrier / label).glob("*"):
            if path.is_file():
                path.unlink()
    empty = retrieve_run(fix, fix.root / "поднятое-пустой-носитель")
    assert any("поднимать оказалось нечего" in item for item in empty.findings), empty.findings
    assert oc.OFFSITE_UNMEASURED in empty.verdicts, empty.verdict_line
    assert not any("копии не поднимались" in item for item in empty.findings), empty.findings


def test_границы_каталога_поднятых_копий_называются_разными_словами(fix: Fixture) -> None:
    """Пять запретов на каталог подъёма называются пятью разными причинами отказа.

    Проверка держит слова, а не только коды: оператор обязан понять, какой именно путь он назвал
    не туда. Отдельная проба — что заметка о том, что подъём не сверяет `.meta` и не расшифровывает
    копию, печатается в докладе подъёма: без неё граница между этой проверкой и `restore-verify.sh`
    исчезает.
    """
    _prepared(fix)
    cases = [
        (fix.carrier / "поднятое", "внутри локального носителя"),
        (fix.store / "поднятое", "внутри хранилища"),
    ]
    for staging, expected in cases:
        with pytest.raises(oc.CatalogError) as raised:
            oc.check_staging(fix.carrier, fix.store, staging)
        assert expected in raised.value.detail, raised.value.detail
        assert raised.value.code == oc.EXIT_USAGE, raised.value.detail
    with pytest.raises(oc.CatalogError) as raised:
        oc.check_staging(fix.carrier, fix.store, None)
    assert "staging-dir" in raised.value.detail, raised.value.detail

    report = retrieve_run(fix, fix.root / "поднятое-граница")
    assert any("restore-verify.sh" in item for item in report.notes), report.notes
    assert any(".meta" in item for item in report.notes), report.notes


def test_каждый_отказ_главного_входа_называется_своим_кодом_и_своим_текстом(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Штатный отказ, отказ переносчика и системная ошибка — три разных ответа входа.

    Разница между ними — коды возврата гейта (`ADR-085` п. 4): у отказа предпосылки код `2`,
    у неожиданного сбоя — `4`. Смешать их — значит потерять и «разбирается человек», и
    «переносчик не смог измерить». Системный сбой вне разбора каталогов офлайн не собирается,
    поэтому проверка подменяет тело прогона: вход обязан отреагировать на тип исключения, а не на
    текст. Отдельно держится форма самого отказа: `str(OffsiteError)` обязан быть прочитан деталями,
    иначе печать входа напечатала бы пустую строку.
    """
    carrier = tmp_path / "носитель"
    store = tmp_path / "хранилище"
    assert oc.CatalogError(oc.EXIT_ALERT, "детали").code == oc.EXIT_ALERT
    assert oc.CatalogError(oc.EXIT_ALERT, "детали").detail == "детали"
    assert str(oc.OffsiteError(oc.EXIT_ALERT, "свой отказ")) == "свой отказ"

    code = oc.run(["--carrier-dir", str(carrier), "--offsite-dir", str(store), "--tool", "report"])
    captured = capsys.readouterr()
    assert code == oc.EXIT_USAGE, (code, captured.err)
    assert captured.err.startswith("отказ: "), captured.err

    for raiser, expected in (
        (
            lambda **_k: (_ for _ in ()).throw(oc.OffsiteError(oc.EXIT_ALERT, "свой отказ")),
            oc.EXIT_ALERT,
        ),
        (
            lambda **_k: (_ for _ in ()).throw(PermissionError(13, "сбой монтирования")),
            oc.EXIT_UNEXPECTED,
        ),
    ):
        monkeypatch.setattr(oc, "execute", raiser)
        code = oc.run(
            ["--carrier-dir", str(carrier), "--offsite-dir", str(store), "--tool", "verify"]
        )
        captured = capsys.readouterr()
        assert code == expected, (expected, captured.err)
        assert captured.err.startswith("отказ: "), captured.err

    code = oc.run(
        [
            "--carrier-dir",
            str(carrier),
            "--offsite-dir",
            str(store),
            "--tool",
            "report",
            "--staging-dir",
            str(tmp_path / "лишнее"),
        ]
    )
    captured = capsys.readouterr()
    assert code == oc.EXIT_USAGE, (code, captured.err)
    assert "staging-dir" in captured.err, captured.err


def test_проба_записи_на_хранилище_называет_перечитанный_отпечаток(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проба записи сверяет перечитанное значение и называет оба отпечатка коротко.

    Хранилище, которое приняло запись, но перечитало её иначе, — ровно тот случай, из-за которого
    у переносчика четыре счёта. Проба обязана это увидеть; подмена сравнения или снятие отпечатка
    перечитанного оставили бы пробу зелёной на недоступном для чтения хранилище.
    """
    store = tmp_path / "хранилище"
    store.mkdir()
    ok, note = oc.write_probe(store)
    assert ok is True, note
    probe_dir = store / oc.PROBE_DIR
    assert not probe_dir.exists() or not list(probe_dir.iterdir()), (
        "проба обязана снять за собой свой файл",
        sorted(item.name for item in probe_dir.iterdir()),
    )
    assert "не удалось" not in note, note

    monkeypatch.setattr(oc, "digest_of", lambda _path: "0" * 64)
    ok, note = oc.write_probe(store)
    assert ok is False, note
    assert "000000000000" in note, note


class CountsView(Protocol):
    """Взгляд на `HelperCounts` из теста: пересечение счётцев и слова двух счётов."""

    pid: int | None
    scan_pids: tuple[int, ...]
    verdict: str
    targets: tuple[int, ...]


def test_пересечение_счётцев_демона_не_даёт_сигнала_на_противоречивой_паре() -> None:
    """Pid, который назван только одним счётцем, в пересечение не попадает.

    Пересечение — свойство замкнутого набора пар: при вердикте `демон жив` pid-файл обязан назвать
    живой процесс, а перечень — того же pid. Заодно проверка держит сторож против противоречивой
    пары (например «pid-файл не читался, а pid всё равно подставлен»): сигнал по такой паре
    пошёл бы процессу, который ни один счётец демоном этой точки не назвал.
    """

    def counts(**changes: object) -> CountsView:
        fields: dict[str, object] = {
            "point": "/mnt/offsite",
            "pidfile_names": oc.davfs_pid_names(Path("/mnt/offsite")),
            "pidfile_found": "mnt-offsite.pid",
            "pidfile": oc.HELPER_PIDFILE_LIVES,
            "pid": FAKE_PID,
            "scan": oc.HELPER_SCAN_FOUND,
            "scan_pids": (FAKE_PID,),
            "verdict": oc.HELPER_LIVES,
            "note": "тест",
        }
        fields.update(changes)
        return cast("CountsView", oc.HelperCounts(**fields))

    agree = counts()
    assert agree.targets == (FAKE_PID,), agree
    for word in (oc.HELPER_PIDFILE_UNREADABLE, oc.HELPER_PIDFILE_ABSENT, oc.HELPER_PIDFILE_DEAD):
        pair = counts(pidfile=word)
        assert pair.verdict == oc.HELPER_LIVES, (word, pair.verdict)
        assert pair.targets == (), (word, pair.targets)
    missing = counts(pid=None)
    assert missing.targets == (), missing
    other = counts(scan_pids=(FAKE_PID + 1,))
    assert other.targets == (), other
    for word in (oc.HELPER_NONE, oc.HELPER_FOREIGN, oc.HELPER_UNMEASURED):
        dead = counts(verdict=word)
        assert dead.targets == (), (word, dead.targets)


def test_написания_точки_держат_развёрнутый_путь_а_имена_pid_файлов_выведены_из_них(
    tmp_path: Path,
) -> None:
    """Относительное написание точки обязано породить и развёрнутый путь, и имя pid-файла.

    Утилита монтирования получает развёрнутый путь, а оператор — относительный: разбор читает
    аргументы запуска, поэтому список написаний обязан покрывать оба. Снятый развёрнутый путь
    означал бы, что живой демон, названный абсолютным путём, не найден ни одним счётцем, а вердикт
    это скрыл бы. Имена pid-файла выводятся из того же набора — второй копией грамматики переносчик
    обзавестись не может.
    """
    point = tmp_path / "точка монтирования"
    point.mkdir()
    relative = Path("точка-относительная")
    spellings = oc.point_spellings(relative)
    assert len(spellings) == 2, spellings
    assert str(relative) in spellings, spellings
    assert str(point) in oc.point_spellings(point), point
    assert oc.point_spellings(Path(str(point) + "/")) == oc.point_spellings(
        point
    ), "конечный разделитель"
    names = oc.davfs_pid_names(relative)
    assert names, names
    assert all(oc.DAVFS_PID_SUFFIX in word and "/" not in word for word in names), names
    for word in names:
        assert word not in oc.point_spellings(relative), names
    if os.name in oc.POSIX_NAMES:
        assert oc.davfs_pid_names(Path("/")) == (), "корень не имеет pid-файла"
    else:
        assert oc.davfs_pid_names(Path(os.sep)) != (), "написание корня этой машины отлично от «/»"


def test_несмонтированный_путь_отказывается_снимать_монтаж_и_называет_путь(
    tmp_path: Path,
) -> None:
    """Снимать монтаж с несмонтированного пути нельзя: ответ — отказ и названный путь.

    `_is_mount_point` — тот же признак, что у проверки признака автомонтажа: подмена его на «смонти-
    ровано» отправила бы переносчик снимать монтаж там, где ничего не смонтировано, и нога «после
    перемонтажа» осталась бы зелёной при несостоявшемся перемонтаже.
    """
    elsewhere = tmp_path / "не-точка-монтирования"
    elsewhere.mkdir()
    ok, note = oc.remount_store(elsewhere)
    assert ok is False, note
    assert "снимать нечего" in note, note
    assert "точкой монтирования" in note, note


def test_подъём_готовит_каталоги_только_тех_классов_которые_что_то_дают(fix: Fixture) -> None:
    """Ни каталога подъёма для пустого класса, ни каталога для отсутствующего каталога носителя.

    Права каталога подъёма требует `restore-verify.sh`, и переносчик выставляет их на тех уровнях,
    куда реально пишет. Лишний каталог — это обещание: «здесь будет поднятая копия», которого пустой
    класс или отсутствующий каталог носителя не дают. Отсутствие каталога носителя и пустой класс —
    разные состояния: первое называется заметкой об отказе обхода, второе — тишиной в переносе.
    """
    standard_carrier(fix.carrier)
    (fix.carrier / backup_catalog.CARRIER_WAL / "000000010000000000000001.gpg").unlink()
    for path in sorted((fix.carrier / backup_catalog.CARRIER_WAL).iterdir()):
        path.unlink()
    (fix.carrier / backup_catalog.CARRIER_WAL).rmdir()
    for path in (fix.carrier / backup_catalog.CARRIER_BASES).iterdir():
        path.unlink()
    add_base(fix.carrier, "tbot-base-20261208T072719Z-full", b"ciph-base" * 90)
    bases = fix.carrier / backup_catalog.CARRIER_BASES
    (bases / "tbot-base-20261208T072719Z-full.base.tar.meta").unlink()
    transfer_run(fix)

    staging = fix.root / "поднятое-каталоги"
    report = retrieve_run(fix, staging)
    assert report.exit_code == oc.EXIT_ALERT, report.verdict_line
    assert report.pulls, report.pulls
    assert all(leg.outcome == oc.PULL_MATCHED for leg in report.pulls), [
        (leg.category, leg.stem, leg.outcome, leg.note) for leg in report.pulls
    ]
    assert (staging / backup_catalog.CARRIER_DUMPS).is_dir(), report.staging
    assert not (staging / backup_catalog.CARRIER_WAL).exists(), sorted(staging.iterdir())
    assert not (staging / backup_catalog.CARRIER_BASES).exists(), sorted(staging.iterdir())
    assert {leg.category for leg in report.pulls} == {backup_catalog.CARRIER_DUMPS}, [
        (leg.category, leg.stem, leg.outcome) for leg in report.pulls
    ]
    assert any(
        backup_catalog.CARRIER_WAL in item and "по нему сверки нет" in item for item in report.notes
    ), report.notes
    assert any("нет боковых файлов" in item for item in report.notes), report.notes
    assert any("в перенос не идут" in item for item in report.notes), report.notes


def test_симлинки_несмонтированное_хранилище_и_чужие_имена_называются_в_сводке(
    fix: Fixture,
) -> None:
    """Три находки сводки называют путь и число: симлинки, несмонтированное хранилище, имена.

    Симлинк внутри перечня копий — это дыра в `ADR-005` (копия может смотреть куда угодно), и ответ
    переносчика обязан называть каталог и число, потому что он их ни переносит, ни удаляет.
    Несмонтированное хранилище — отказ замера с названным путём: «покрытия нет» без пути неотлично
    от «покрытия нет нигде». Имён вне грамматики на хранилище переносчик не трогает — и обязан
    сказать, где именно он их увидел.
    """
    standard_carrier(fix.carrier)
    link = fix.carrier / backup_catalog.CARRIER_DUMPS / "чужая-копия-ссылка.gpg"
    _symlink_or_skip(link, fix.carrier / backup_catalog.CARRIER_DUMPS / "не-существует.gpg")
    unmounted = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_REPORT,
        now=NOW,
        mounted=(False, "тест: точка не смонтирована"),
        remount=_no_remount,
    )
    assert oc.OFFSITE_UNMEASURED in unmounted.verdicts, unmounted.verdict_line
    named_store = [item for item in unmounted.findings if "покрытие не измерялось" in item]
    assert named_store, unmounted.findings
    assert str(fix.store) in named_store[0], named_store
    assert unmounted.exit_code != oc.EXIT_OK, unmounted.verdict_line

    transfer_run(fix)
    stranger = fix.store_category(backup_catalog.CARRIER_DUMPS) / "не-копия-вовсе.txt"
    stranger.write_text("чужое имя", encoding="utf-8")
    report = oc.execute(
        fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED, remount=_no_remount
    )
    named = [item for item in report.notes if "имён вне грамматики" in item]
    assert named, report.notes
    assert str(fix.store_category(backup_catalog.CARRIER_DUMPS)) in named[0], named[0]
    assert "1" in named[0], named[0]
    if link.is_symlink():
        local_links = [item for item in report.notes if "не переносятся и не удаляются" in item]
        assert local_links, report.notes
        assert "симлинков 1" in local_links[0], local_links[0]


def test_строка_вердикта_называет_каждый_вердикт_и_каждую_находку_одной_строкой(
    fix: Fixture,
) -> None:
    """Последняя строка доклада — одна строка: все вердикты и все находки.

    Хозяйский вход гейта и шаг CI читают именно последнюю строку: если из неё пропадает склейка
    вердиктов или склейка находок, находка перестаёт быть видимой для человека, который чинит
    хранилище, а код возврата остаётся прежним.
    """
    _prepared(fix)
    victim = _store_dump_ciphers(fix)[0]
    victim.write_bytes(victim.read_bytes() + b"tampered")
    report = oc.execute(
        fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED, remount=_fake_remount
    )
    assert report.verdicts, report.verdict_line
    assert report.findings, report.verdict_line
    line = report.verdict_line
    assert line, line
    assert line.splitlines() == [line], line
    assert "None" not in line, line
    assert "[" not in line, line
    for word in report.verdicts:
        assert word in line, (word, line)
    for item in report.findings:
        assert item[:24] in line, (item[:24], line)
    assert line.count("; ") >= len(report.findings) - 1, line


def test_печатный_доклад_режима_держит_каждую_клетку_и_сводку_двумя_счётами(
    fix: Fixture,
) -> None:
    """Напечатанный доклад читается целиком: клетка не может быть `None`, сводка обязана совпасть
    с таблицей.

    У печатных строк нет второго носителя — `short(...)`, `"; ".join(...)`, `mode_pair_text()`
    печатают ровно те знаки, которые видит человек в терминале, а суммы сводки печатаются отдельно
    от таблиц. Матрица подмен исходного кода показала, что снятый вызов такой склейки проходит
    зелёным: текст доклада менялся, код и вердикт оставались. Поэтому проверка сравнивает две
    независимые печати одного прогона: число строк таблицы и число в строке сводки, а каждую
    клетку таблицы требует непустой.

    Порядок тоже носит значение: вердикт обязан оставаться последней строкой (`awk
    `END {print}` — способ достать вердикт, не разбирая таблиц), а строка подъёма обязана называть
    каталог и два счёта объёма одним числом.
    """
    _prepared(fix)
    staging = fix.root / "поднятое-доклад"
    reports = {
        oc.TOOL_REPORT: cast(
            "ReportView",
            oc.execute(
                fix.carrier,
                fix.store,
                oc.TOOL_REPORT,
                now=NOW,
                mounted=MOUNTED,
                remount=_no_remount,
            ),
        ),
        oc.TOOL_VERIFY: cast(
            "ReportView",
            oc.execute(
                fix.carrier,
                fix.store,
                oc.TOOL_VERIFY,
                now=NOW,
                mounted=MOUNTED,
                remount=_fake_remount,
            ),
        ),
        oc.TOOL_RETRIEVE: retrieve_run(fix, staging),
    }
    rendered: dict[str, str] = {}
    for tool, report in reports.items():
        buffer = io.StringIO()
        oc.print_report(report, buffer)
        text = buffer.getvalue()
        rendered[tool] = text
        lines = text.splitlines()
        assert lines, tool
        assert "None" not in text, (tool, [line for line in lines if "None" in line])
        assert lines[0].startswith("хранилище\t"), lines[0]
        assert str(fix.store) in lines[0], lines[0]
        assert len([line for line in lines if line.startswith("каталог\t")]) == 6, lines
        assert [line for line in lines if line.startswith("глубина\t")], lines
        assert lines[-1].startswith("вердикт "), lines[-1]

    verify_lines = [
        line for line in rendered[oc.TOOL_VERIFY].splitlines() if line.startswith("сверка\t")
    ]
    assert verify_lines, rendered[oc.TOOL_VERIFY]
    for line in verify_lines:
        cells = line.split("\t")
        assert len(cells) == 10, cells
        assert cells[5] in (oc.SRC_SIDECAR, oc.SRC_COMPUTED), cells
        assert all(cells[index] for index in (6, 7, 8, 9)), cells
        assert cells[6] == cells[8], cells
    verified = sum(1 for line in verify_lines if line.split("\t")[4] == oc.ROW_MATCHED)
    leg_summary = [
        line for line in rendered[oc.TOOL_VERIFY].splitlines() if "сверка хэшей:" in line
    ]
    assert len(leg_summary) == 1, rendered[oc.TOOL_VERIFY].splitlines()
    assert f"подтверждено {verified}" in leg_summary[0], (leg_summary[0], verify_lines)

    pull_lines = [
        line for line in rendered[oc.TOOL_RETRIEVE].splitlines() if line.startswith("подъём\t")
    ]
    assert pull_lines, rendered[oc.TOOL_RETRIEVE]
    for line in pull_lines:
        cells = line.split("\t")
        assert len(cells) == 12, cells
        assert all(cells[index] for index in range(6, 12)), cells
        assert cells[6] == cells[7] == cells[8] == cells[9], cells
        assert cells[10] == cells[11], cells
    pulled = sum(1 for line in pull_lines if line.split("\t")[4] == oc.PULL_MATCHED)
    pull_summary = [
        line for line in rendered[oc.TOOL_RETRIEVE].splitlines() if "подъём копий:" in line
    ]
    assert len(pull_summary) == 1, rendered[oc.TOOL_RETRIEVE].splitlines()
    assert f"совпало {pulled}" in pull_summary[0], (pull_summary[0], pull_lines)

    staging_lines = [
        line for line in rendered[oc.TOOL_RETRIEVE].splitlines() if line.startswith("поднято\t")
    ]
    assert len(staging_lines) == 1, rendered[oc.TOOL_RETRIEVE].splitlines()
    report = reports[oc.TOOL_RETRIEVE]
    assert f"байт={report.pulled_bytes}" in staging_lines[0], staging_lines[0]
    assert f"файлов={report.pulled_files}" in staging_lines[0], staging_lines[0]
    assert str(staging) in staging_lines[0], staging_lines[0]
    assert pulled == report.pulled_files - _pull_sidecar_count(staging), (
        pulled,
        report.pulled_files,
    )


def _pull_sidecar_count(staging: Path) -> int:
    """Сколько боковых файлов легло в каталог подъёма: строка подъёма — про шифртекст, а файлы —
    про тройку целиком, поэтому два счёта различаются ровно на число боковых файлов."""
    return sum(
        1
        for path in staging.rglob("*")
        if path.is_file() and (path.suffix == ".sha256" or path.name.endswith(".meta"))
    )


def test_окна_ожидания_демона_считают_шаги_и_не_выходят_за_перечень_сигналов(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Границы окон и длина перечня сигналов — измеряемые величины, а не слова в комментарии.

    Три вещи, которые матрица подмен оставляла зелёными: снятая пауза между проверками живости
    (цикл превращается в плотное ожидание без шага), снятый шаг опроса на нулевом окне и третий
    сигнал, для которого закрытый перечень исходов не называет слова. Каждый ряд закрывается
    числом: сколько раз переносчик спросил о живости и сколько раз поспал.
    """
    point, run_dir, proc_dir = _helper_pair(tmp_path)
    state = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=lambda _pid: True)
    assert state.verdict == oc.HELPER_LIVES, state.note

    woken: list[float] = []
    monkeypatch.setattr(oc.time, "sleep", lambda seconds: woken.append(seconds))

    def alive_forever(_pid: int) -> bool | None:
        return True

    assert not oc.wait_for_exit((FAKE_PID,), 0.0, alive=alive_forever), "нулевое окно"
    assert woken == [], "нулевое окно не имеет права делать шаг опроса"

    woken.clear()
    lived = iter([True, True, False])

    def dying(_pid: int) -> bool | None:
        return next(lived, False)

    assert oc.wait_for_exit((FAKE_PID,), 30.0, alive=dying), "демон обязан дождаться завершения"
    assert woken == [oc.HELPER_POLL_SECONDS, oc.HELPER_POLL_SECONDS], (
        "пауза между проверками живости обязана быть названным шагом",
        woken,
    )

    sent: list[tuple[int, int]] = []

    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run_dir,
        proc_dir=proc_dir,
        alive=alive_forever,
        send=lambda pid, sig: sent.append((pid, sig)),
        steps=(1, 2, 3),
        grace=0.0,
        windows=(0.0, 0.0),
        state=state,
    )
    assert outcome == oc.HELPER_STUCK, note
    assert [pid_sig[1] for pid_sig in sent] == [1, 2, 3], sent
    assert oc.HELPER_STUCK in note, note
    tail = note.split(oc.HELPER_STUCK)[-1]
    for name in oc.HELPER_SIGNAL_NAMES:
        assert name not in tail, (name, tail)
    for phrase in oc.HELPER_SIGNAL_OUTCOMES:
        assert phrase not in note, (phrase, note)
    assert "кончились" in note, note
    assert str(FAKE_PID) in note, note

    # Тот же демон, но умерший после третьего шага: исход для третьего шага обязан
    # остаться `HELPER_STUCK`, а не вытащить третий элемент закрытого перечня исходов.
    sent2: list[tuple[int, int]] = []

    def dies_after_three(_pid: int) -> bool | None:
        return len(sent2) < 3

    outcome2, note2 = oc.finish_davfs_helper(
        point,
        run_dir=run_dir,
        proc_dir=proc_dir,
        alive=dies_after_three,
        send=lambda pid, sig: sent2.append((pid, sig)),
        steps=(1, 2, 3),
        grace=0.0,
        windows=(0.0, 0.0),
        state=state,
    )
    assert outcome2 == oc.HELPER_STUCK, note2
    assert [pid_sig[1] for pid_sig in sent2] == [1, 2, 3], sent2
    assert oc.HELPER_STUCK in note2, note2


def test_расхождение_счётцев_демона_называет_перечень_и_отсутствие_pid_файла(
    tmp_path: Path,
) -> None:
    """Заметка обязана назвать оба счёта, когда они разошлись.

    Порядок строгости (`ADR-085` раздел 15) живёт не только в вердикте, но и в строке, по которой
    человек разбирается с `davfs2`: «перечень назвал демона, а pid-файл под именем, которое вывела
    грамматика, его не нашёл» — это находка про грамматику имени pid-файла, и лечится она ровно по
    названным pid и написанию точки. Подмена знака или связки в условии превращает находку в
    молчаливое «демона нет» или в сигнал вслепую.

    Обратная сторона (`pid-файл назвал живого демона, а перечень его не назвал`) offline не
    собирается: перечни читаются из одного и того же каталога, и расхождение даёт только права
    на `/proc` живой площадки. Это названный остаток матрицы, а не закрытая проверка.
    """
    point, run_dir, proc_dir = _helper_pair(tmp_path, pidfile_text=None)
    assert list(run_dir.iterdir()) == [], "pid-файла этой точки в прогоне быть не должно"
    state = oc.helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=lambda _pid: True)
    assert state.verdict == oc.HELPER_UNMEASURED, state.note
    assert "разош" in state.note, state.note
    assert oc.HELPER_SCAN_FOUND in state.note, state.note
    assert oc.HELPER_PIDFILE_ABSENT in state.note, state.note
    assert str(FAKE_PID) in state.note, state.note
    # Точка названа именем её pid-файла (грамматика `davfs2` печатает написание точки через
    # дефисы), поэтому проверимый офлайн кусок — последний компонент пути точки, а не путь:
    # на POSIX-прогоне CI путь в заметке целиком не встречается.
    assert point.name in state.note, state.note
    # Пересечение счётов пустое: сигнала вслепую не будет, даже когда перечень назвал демона.
    assert state.targets == (), state.targets
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run_dir,
        proc_dir=proc_dir,
        alive=lambda _pid: True,
        send=lambda _pid, _sig: None,
        grace=0.0,
        state=state,
    )
    assert outcome == oc.HELPER_REFUSED, note
    assert oc.HELPER_REFUSED in note, note
    assert "не обоими счётцами" in note, note


def test_покрытие_тоньше_измеряется_границей_чисел_а_не_словами() -> None:
    """Граница «хранилище тоньше» измерена таблицей, а не словами о ней.

    Ровное покрытие — не находка, а пустой каталог носителя не обязан ничего доказывать: при
    `local = 0` переносчик не имеет права сказать «тоньше», иначе пустой носитель сделает прогон
    красным по хранилищу, где лежать и нечего. Таблица покрывает обе границы: 0/0, 0/n, n/n, n/n−1.
    """
    cases = (
        (0, 0, False),
        (0, 3, False),
        (1, 0, True),
        (3, 3, False),
        (3, 2, True),
        (3, 4, False),
    )
    for local, store, expected in cases:
        depth = oc.Depth(category="dumps", kind="daily", local=local, store=store)
        assert depth.thinner is expected, (local, store)


def test_разбор_перечня_монтирования_держит_границу_полей_и_раскодирует_пробел(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Строка перечня монтирования разбирается по полям, и граница полей измерима.

    Точка монтирования вправе содержать пробел или табуляцию — ядро пишет их как `\040` и `\011`.
    Снятая раскодировка означает, что точка с пробелом в имени перестаёт быть найденной:
    `mount_state` отвечает «не смонтировано» про смонтированный носитель, а `automount_armed` не
    видит триггер и снятие монтажа становится опасным (точка не поднимется сама). Сдвинутая граница
    числа полей либо роняет разбор на короткой строке, либо выбрасывает строку из трёх полей.
    Офлайн это измеряется только подменным перечнем: путь вынесен в `MOUNTS_PATH` ровно ради этой
    проверки, а живое значение не менялось.
    """
    assert oc.MOUNTS_PATH == "/proc/mounts", "путь перечня обязан остаться боевым значением"
    point_space = str(Path("/mnt/точка хранилища"))
    point_three = str(Path("/mnt/ровно-три-поля"))
    point_tab = str(Path("/mnt/таб\tточка"))
    listing = "\n".join(
        [
            "sysfs /sys sysfs rw 0 0",
            "короткая-строка только-две-части",
            f"dev {point_space.replace(' ', chr(92) + '040')} fuse.davfs2 rw",
            f"dev {point_three} fuse",
            f"dev {point_tab.replace(chr(9), chr(92) + '011')} autofs rw",
        ]
    )
    listing_path = tmp_path / "mounts"
    listing_path.write_text(listing + "\n", encoding="utf-8")
    monkeypatch.setattr(oc, "MOUNTS_PATH", str(listing_path))

    mounted, note = oc.mount_state(Path(point_space))
    assert mounted, note
    assert "fuse.davfs2" in note, note
    mounted, note = oc.mount_state(Path(point_three))
    assert mounted, "строка из трёх полей обязана разбираться: тип — третье поле"
    mounted, note = oc.mount_state(Path(point_tab))
    assert not mounted, note
    assert "autofs" in note, note
    assert oc.automount_armed(Path(point_tab)), "триггер точки с табуляцией в имени не найден"
    assert not oc.automount_armed(Path(point_space)), note
    mounted, note = oc.mount_state(Path("только-две-части"))
    assert not mounted, note
    assert "нет записи" in note, note


def test_ожидание_автомонтирования_делает_одно_обращение_и_держит_границу_окна(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Окно ожидания — измеряемое число, а не обещание: один шаг, одно обращение, один отказ.

    Живой прогон площадки 2026-08-12… (упоминание — `docs/runbook/offsite-store.md` §6): черёда
    обращений к autofs-точке рождает черёду mount-запросов, `systemd` обрывает юнит по потолку
    запусков, и несмонтированная точка выглядит пустым каталогом. Поэтому у ожидания три
    измеряемых свойства: в точку стучатся ровно один раз, пауза равна названному шагу, а на
    границе окна переносчик отказывает и не делает ни одного лишнего обращения.
    """
    point = tmp_path / "хранилище"
    ticks = iter([0.0, 5.0, float(oc.AUTOMOUNT_WAIT_SECONDS)])
    monkeypatch.setattr(oc.time, "monotonic", lambda: next(ticks, 10_000.0))
    sleeps: list[float] = []
    monkeypatch.setattr(oc.time, "sleep", lambda seconds: sleeps.append(seconds))
    touches: list[str] = []
    monkeypatch.setattr(oc.os, "listdir", lambda path: touches.append(str(path)))
    answers = iter([(False, "в перечне нет записи об этом пути"), (True, "/mnt/offsite (fuse)")])
    monkeypatch.setattr(oc, "mount_state", lambda _path: next(answers, (True, "поднялось")))

    ok, note = oc.await_automount(point)
    assert ok is False, note
    assert touches == [str(point)], "обращение к точке обязано быть ровно одно — спусковой крючок"
    assert sleeps == [oc.AUTOMOUNT_POLL_SECONDS], sleeps
    assert "перемонтировано" not in note, note
    assert "повторных обращений к точке переносчик не делает" in note, note
    assert "reset-failed" in note, note


def test_каталоги_классов_готовятся_только_для_классов_откуда_что_то_поднимают(
    tmp_path: Path,
) -> None:
    """Мера прав применяется ровно к тем каталогам, куда лягут копии.

    `prepare_staging_dirs` вызывается до первой записанной пары, и перечень каталогов — часть
    меры: каталог класса, откуда не поднимается ни одной полной свежайшей копии, создавать
    нечем, а пустой каталог внутри корня подъёма хозяйский `restore-verify.sh` всё равно меряет
    правами. Класс вне перечня носителя (`probes`) не обязан существовать на корне подъёма вовсе.
    Сбор проверяется записью вызовов меры, а не словами о перечне.
    """
    carrier = tmp_path / "носитель"
    store = tmp_path / "хранилище"
    for root in (carrier, store):
        (root / backup_catalog.CARRIER_DUMPS).mkdir(parents=True)
        (root / backup_catalog.CARRIER_BASES).mkdir(parents=True)
        (root / backup_catalog.CARRIER_WAL).mkdir(parents=True)

    def unit(category: str, name: str, *, complete: bool) -> object:
        return oc.Unit(
            category=category,
            stem=name.removesuffix(".dump.gpg"),
            kind="daily",
            cipher=name,
            cipher_size=4,
            sidecar_sha=f"{name}.sha256" if complete else None,
            meta=f"{name}.meta" if complete else None,
            when=None,
            order=name,
        )

    dumps_label = backup_catalog.CARRIER_DUMPS
    bases_label = backup_catalog.CARRIER_BASES
    wal_label = backup_catalog.CARRIER_WAL
    old = unit(dumps_label, "tbot-20261201T000000Z-daily.dump.gpg", complete=True)
    fresh = unit(dumps_label, "tbot-20261209T000000Z-daily.dump.gpg", complete=False)
    wal_name = "00000001000000000000000F.gpg"
    (carrier / wal_label / wal_name).write_bytes(b"wal-1")
    (store / wal_label / wal_name).write_bytes(b"wal-1")
    wal_unit = oc.Unit(
        category=wal_label,
        stem=wal_name,
        kind=wal_label,
        cipher=wal_name,
        cipher_size=5,
        sidecar_sha=None,
        meta=None,
        when=None,
        order=wal_name,
    )
    alien_unit = unit("probes", "probe.dump.gpg", complete=True)

    def scan(root: Path, label: str, present: bool, units: tuple[object, ...]) -> object:
        return oc.CatScan(
            label=label,
            path=root / label,
            present=present,
            reason="" if present else "каталога нет",
            units=units,
            unknown=(),
            links=(),
            plain_wal=(),
            tmp_wal=(),
        )

    local = [
        scan(carrier, dumps_label, True, (old, fresh)),
        scan(carrier, bases_label, False, ()),
        scan(carrier, wal_label, True, (wal_unit,)),
        scan(carrier, "probes", True, (alien_unit,)),
    ]
    remote = [
        scan(store, dumps_label, True, ()),
        scan(store, bases_label, True, ()),
        scan(store, wal_label, True, (wal_unit,)),
        scan(store, "probes", True, ()),
    ]
    staging = tmp_path / "поднятое"
    touched: list[str] = []

    def gate(directory: Path) -> ModeFixView:
        touched.append(str(directory))
        return _mode_fix(directory, before=0o750, after=0o750, problem="", note="права из пары")

    legs, pulled_bytes, pulled_files, modes = oc.pull_units(local, remote, staging, mode_gate=gate)
    assert touched == [str(staging), str(staging / wal_label)], touched
    assert (
        str(staging / dumps_label) not in touched
    ), "из `dumps` не поднимается ни одной полной свежайшей копии"
    assert str(staging / bases_label) not in touched, "отсутствующий каталог носителя не создаётся"
    assert "probes" not in [Path(item).name for item in touched], touched
    assert modes.notes == (), modes.notes
    assert modes.findings == (), modes.findings
    assert pulled_files == 1, pulled_files
    assert pulled_bytes == 5, pulled_bytes
    matched = [leg.category for leg in legs if leg.outcome == oc.PULL_MATCHED]
    assert matched == [wal_label], legs


def test_слова_колонок_и_двух_счётов_демона_заперты_значениями() -> None:
    """Каждое слово доклада называется значением, а не только входит в закрытый перечень.

    Перечни (`HELPER_PIDFILE_COUNTS`, `HELPER_SCAN_COUNTS`, `HELPER_VERDICTS`, `HELPER_OUTCOMES`)
    держат состав, но не привязку слова к его смыслу: поменяв местами напечатания «процесс мёртв» и
    «pid-файла этой точки нет», автор оставляет перечень зелёным, а разбор и ранбук §6 начинают
    лечить не то: «процесс мёртв» — это повод ничего не делать, «pid-файла нет» — повод проверить
    грамматику имени. Поэтому здесь каждая отметка сверяется со своим написанием, и ровно один раз.
    """
    table: dict[str, str] = {
        "LEG_NO_SIDECAR": "нет_бокового_файла",
        "LEG_UNREADABLE": "не_читается",
        "LEG_NOT_MEASURED": "не_измеряется",
        "SRC_SIDECAR": "боковой_файл",
        "SRC_COMPUTED": "вычислено_локально",
        "HELPER_PIDFILE_LIVES": "pid-файл: демон жив",
        "HELPER_PIDFILE_DEAD": "pid-файл: процесс мёртв",
        "HELPER_PIDFILE_ABSENT": "pid-файла этой точки нет",
        "HELPER_PIDFILE_NO_DIR": "каталога pid-файлов нет",
        "HELPER_PIDFILE_UNPARSED": "pid-файл не разобран",
        "HELPER_PIDFILE_UNREADABLE": "pid-файл не читается",
        "HELPER_PIDFILE_FOREIGN": "pid-файл называет процесс, не привязанный к этой точке",
        "HELPER_PIDFILE_UNCONFIRMED": "pid жив, но аргументы процесса не читаются",
        "HELPER_PIDFILE_NO_LIVENESS": "живость процесса не измеряется",
        "HELPER_SCAN_FOUND": "перечень процессов: демон найден",
        "HELPER_SCAN_NONE": "перечень процессов: демона нет",
        "HELPER_SCAN_NO_DIR": "каталога процессов нет",
        "HELPER_SCAN_UNREADABLE": "перечень процессов не читается",
        "HELPER_NONE": "демона нет",
        "HELPER_LIVES": "демон жив",
        "HELPER_FOREIGN": "демон не наш",
        "HELPER_UNMEASURED": "демон не измерен",
        "HELPER_NOT_NEEDED": "завершать нечего",
        "HELPER_EXITED": "демон завершился сам",
        "HELPER_TERMINATED": "демон завершён SIGTERM",
        "HELPER_KILLED": "демон завершён SIGKILL",
        "HELPER_STUCK": "демон пережил SIGKILL",
        "HELPER_DENIED": "сигнал запрещён правами",
        "HELPER_REFUSED": "завершать отказано",
    }
    for name, value in table.items():
        assert getattr(oc, name) == value, name
    assert len({*table.values()}) == len(table), "написания слов обязаны различаться"
    assert set(oc.HELPER_PIDFILE_COUNTS) == {
        getattr(oc, name) for name in table if name.startswith("HELPER_PIDFILE_")
    }, oc.HELPER_PIDFILE_COUNTS
    assert set(oc.HELPER_SCAN_COUNTS) == {
        getattr(oc, name) for name in table if name.startswith("HELPER_SCAN_")
    }, oc.HELPER_SCAN_COUNTS
    assert set(oc.HELPER_VERDICTS) == {
        getattr(oc, name)
        for name in table
        if name in {"HELPER_NONE", "HELPER_LIVES", "HELPER_FOREIGN", "HELPER_UNMEASURED"}
    }, oc.HELPER_VERDICTS
    assert set(oc.HELPER_OUTCOMES) == {
        getattr(oc, name)
        for name in table
        if name
        in {
            "HELPER_NOT_NEEDED",
            "HELPER_EXITED",
            "HELPER_TERMINATED",
            "HELPER_KILLED",
            "HELPER_STUCK",
            "HELPER_DENIED",
            "HELPER_REFUSED",
        }
    }, oc.HELPER_OUTCOMES


def test_мера_прав_называет_род_находки_границей_битов() -> None:
    """Каким словом плохи права каталога, решает маска битов, а не порядок строк в коде.

    `775` — это в первую очередь чтение наружу (`ADR-005`), `770` — группа, которой не должно быть
    у поднятых копий, `700` — уже из пары, но не та пара, которую ждёт хозяйский вход. Сдвинутая
    маска (например `0o070` → `0o071`) не меняет исхода прогона, но меняет слово, и оператор
    читает «другая причина» вместо «группа имеет доступ».
    """
    cases: tuple[tuple[int, str], ...] = (
        (0o755, oc.STAGING_MODE_WORLD),
        (0o777, oc.STAGING_MODE_WORLD),
        (0o007, oc.STAGING_MODE_WORLD),
        (0o770, oc.STAGING_MODE_GROUP),
        (0o070, oc.STAGING_MODE_GROUP),
        (0o775, oc.STAGING_MODE_WORLD),
        (0o700, oc.STAGING_MODE_OTHER),
        (0o750, oc.STAGING_MODE_OTHER),
        (0o760, oc.STAGING_MODE_OTHER),
        (0o707, oc.STAGING_MODE_WORLD),
    )
    for mode, expected in cases:
        assert oc.mode_problem_word(mode) == expected, oct(mode)


def test_живость_pid_называет_границу_значений() -> None:
    """Граница «этого pid не существует» измерена, а не унаследована от системы.

    `pid_alive` отвечает на три вопроса: `False` — процесса нет (в том числе числа вне домена pid),
    `True` — процесс есть, но он не наш (это `PermissionError`), `None` — живость не измеряется
    этим интерпретатором. Сдвинув границу `pid <= 0` на `pid <= 1`, переносчик объявил бы `init`
    мёртвым процессом, и ступень завершения демона отказалась бы от сигнала по живому процессу —
    молча, без слова об отказе.
    """
    assert oc.pid_alive(0) is False, "нулевой pid — не процесс"
    assert oc.pid_alive(-1) is False, "отрицательный pid — не процесс"
    assert oc.pid_alive(1) in (None, True), "первый процесс жив или не измерим, но не мёртв"
    assert oc.pid_alive(FAKE_PID) in (None, False, True), "ограничение диапазона не сломано"


def _catscan(
    root: Path,
    label: str,
    *,
    present: bool = True,
    reason: str = "",
    units: tuple[object, ...] = (),
    unknown: tuple[str, ...] = (),
    links: tuple[str, ...] = (),
    plain_wal: tuple[str, ...] = (),
    tmp_wal: tuple[str, ...] = (),
) -> object:
    """Подставной снимок одного каталога одной стороны: перечень строится без живой ФС.

    Снимки нужны **сборке**, а не разбору: разбор каталога проверяется своими пробами, а здесь
    проверяется, какие строки и числа выносит сводка из уже готовых сторон. Ручные снимки свободны
    от POSIX-предпосылок (симлинк, открытый сегмент), поэтому строки доклада измеримы офлайн на
    любом раннере.
    """
    return oc.CatScan(
        label=label,
        path=root / label,
        present=present,
        reason=reason,
        units=units,
        unknown=unknown,
        links=links,
        plain_wal=plain_wal,
        tmp_wal=tmp_wal,
    )


class ModeFixLike(Protocol):
    """Форма результата меры прав каталога: те же поля, что у `ModeFix` переносчика.

    Модуль переносчика загружается динамически (`load_script`), поэтому его класс нельзя назвать
    в аннотации напрямую. Протокол держит форму: внедрённая мера обязана вернуть объект с этими
    полями, и подмена поля местами в тесте красит разбор типов, а не молчит.
    """

    path: Path
    before: int | None
    after: int | None
    problem: str
    refusal: str
    finding: str
    note: str


def _unit(
    category: str, name: str, *, kind: str = "daily", size: int = 7, cipher: bool = True
) -> object:
    return oc.Unit(
        category=category,
        stem=name.removesuffix(".dump.gpg"),
        kind=kind,
        cipher=name,
        cipher_size=size,
        sidecar_sha=f"{name}.sha256" if cipher else None,
        meta=f"{name}.meta" if cipher else None,
        when=None,
        order=name,
    )


def test_сводка_называет_числа_покрытия_лишние_имена_симлинки_и_забытые_пробы(
    tmp_path: Path,
) -> None:
    """Каждая строка сводки держится своим вызовом: снятая строка красит проверку.

    Сводка — это то, что оператор читает в докладе: почему хранилище тоньше, каких копий не хватает,
    сколько симлинков и имён вне грамматики переносчик не тронул, сколько проб забыто в каталоге
    проб. Снятый `append` такой строки не меняет ни кода возврата, ни вердикта, и остаётся зелёным,
    а оператор теряет ровно ту половину доклада, ради которой доклад и печатают.
    """
    carrier = tmp_path / "носитель"
    store = tmp_path / "хранилище"
    dumps = backup_catalog.CARRIER_DUMPS
    bases = backup_catalog.CARRIER_BASES
    wal = backup_catalog.CARRIER_WAL
    probes = store / oc.PROBE_DIR
    probes.mkdir(parents=True)
    (probes / "tbot-probe-20261210T070000Z").write_bytes(b"probe")
    (probes / "вторая-проба").write_bytes(b"probe")

    local = (
        _catscan(
            carrier,
            dumps,
            units=tuple(_unit(dumps, f"tbot-2026120{i}T000000Z-daily.dump.gpg") for i in (1, 2, 3)),
        ),
        _catscan(
            carrier,
            bases,
            units=(
                _unit(bases, "tbot-20261201T000000Z-weekly.dump.gpg", kind="weekly"),
                _unit(bases, "tbot-20261208T000000Z-weekly.dump.gpg", kind="weekly"),
            ),
        ),
        _catscan(
            carrier,
            wal,
            units=(_unit(wal, "00000001000000000000000A.gpg", kind=wal, cipher=False),),
            unknown=("непохожее-имя",),
            links=("ссылка-на-сегмент",),
            plain_wal=("0000000100000000000000FF",),
            tmp_wal=("0000000100000000000000E0.gpg.tmp.4242",),
        ),
    )
    remote = (
        _catscan(
            store,
            dumps,
            units=tuple(
                _unit(dumps, f"tbot-202612{i}1T000000Z-daily.dump.gpg") for i in (1, 2, 3, 4, 5)
            ),
            unknown=("чужое-имя.txt",),
            links=("ссылка",),
        ),
        _catscan(
            store,
            bases,
            units=(_unit(bases, "tbot-20261101T000000Z-weekly.dump.gpg", kind="weekly"),),
        ),
        _catscan(
            store,
            wal,
            units=(_unit(wal, "00000001000000000000000A.gpg", kind=wal, cipher=False),),
        ),
    )

    census = oc.assemble_census(
        carrier=carrier,
        store=store,
        now=NOW,
        mounted=MOUNTED,
        local=local,
        store_scan=remote,
    )

    findings = "\n".join(census.findings)
    notes = "\n".join(census.notes)
    assert oc.OFFSITE_THINNER in census.verdicts, census.verdicts
    assert "off-site тоньше локального: bases/weekly" in findings, findings
    assert "на носителе 2, на хранилище 1" in findings, findings
    assert oc.OFFSITE_MISSING in census.verdicts, census.verdicts
    assert "нет off-site двойника: dumps/" in findings, findings
    assert oc.OFFSITE_PLAIN_WAL in census.verdicts, census.verdicts
    assert "открытые сегменты WAL без .gpg: 0000000100000000000000FF" in findings, findings
    assert "незавершённая запись архиватора" in notes, notes
    assert "0000000100000000000000E0.gpg.tmp.4242" in notes, notes
    assert f"{(carrier / wal).name}" in notes or str(carrier / wal) in notes, notes
    assert "имён вне грамматики 1" in notes, notes
    assert "симлинков 1 — они не переносятся" in notes, notes
    assert "симлинков 1 — на хранилище они не переносятся" in notes, notes
    assert "на хранилище копий глубже, чем на носителе: 6 (" in notes, notes
    assert "удаление на off-site не исполняется" in notes, notes
    assert f"в каталоге {oc.PROBE_DIR} осталось проб гейта: 2" in notes, notes
    order = [token for token in oc.OFFSITE_VERDICTS if token in set(census.verdicts)]
    assert list(census.verdicts) == order, census.verdicts
    assert census.probes_left == 2, census.probes_left


def test_ноги_сверки_различают_отсутствие_копии_отсутствие_боковика_и_неизмеренный_счёт(
    tmp_path: Path,
) -> None:
    """Три «не совпало» на хранилище называются разными словами и разными исходами.

    Нет шифртекста, нет бокового файла, и счёт «после перемонтажа» не собран — три разных ответа
    оператору: докачать копию, разобраться с боковым файлом, перепроверить хранилище после
    перемонтажа. Снятая `is_file()` или снятый `get(...)` превращают их в зелёное «совпадает» либо
    в одно общее слово, и матрица подмен это ловит только при условии, что значения ног названы
    отдельными проверками.
    """
    carrier = tmp_path / "носитель"
    store = tmp_path / "хранилище"
    dumps = backup_catalog.CARRIER_DUMPS
    (carrier / dumps).mkdir(parents=True)
    (store / dumps).mkdir(parents=True)
    name = "tbot-20261209T070000Z-daily.dump.gpg"
    payload = b"cipher-copy-bytes"
    digest = hashlib.sha256(payload).hexdigest()
    (carrier / dumps / name).write_bytes(payload)
    (carrier / dumps / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
    (carrier / dumps / f"{name}.meta").write_text("{}\n", encoding="utf-8")
    unit = _unit(dumps, name)

    local_cat = _catscan(carrier, dumps, units=(unit,))

    # Хранилище: шифртекст есть, бокового файла нет.
    (store / dumps / name).write_bytes(payload)
    legs = oc.verify_unit(unit, local_cat, store / dumps, remounted_hashes={name: digest})
    assert legs.sidecar == oc.LEG_UNREADABLE, legs
    assert legs.outcome == oc.ROW_HASH_DIFFERS, legs
    assert "не читается" in legs.note, legs

    # Хранилища нет вовсе: исход называется отсутствием копии, а не расхождением.
    (store / dumps / name).unlink()
    legs = oc.verify_unit(unit, local_cat, store / dumps, remounted_hashes={name: digest})
    assert legs.outcome == oc.ROW_ABSENT, legs
    assert name in legs.note, legs

    # Все три счёта совпали, а четвёртый не собран: сверка не зелёная.
    (store / dumps / name).write_bytes(payload)
    (store / dumps / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
    legs = oc.verify_unit(unit, local_cat, store / dumps, remounted_hashes={})
    assert legs.remounted == oc.LEG_UNREADABLE, legs
    assert legs.outcome == oc.ROW_HASH_DIFFERS, legs
    assert legs.outcome != oc.ROW_MATCHED, legs

    # Четвёртый счёт собран — и только тогда сверка зелёная.
    legs = oc.verify_unit(unit, local_cat, store / dumps, remounted_hashes={name: digest})
    assert legs.outcome == oc.ROW_MATCHED, legs
    assert legs.note == "", legs
    assert legs.source_how == oc.SRC_SIDECAR, legs

    # Режим `report` (счёта нет вовсе) — нога «не измеряется», а не пустая строка.
    legs = oc.verify_unit(unit, local_cat, store / dumps, remounted_hashes=None)
    assert legs.remounted == oc.LEG_NOT_MEASURED, legs


def test_хэши_после_перемонтажа_не_подставляют_значение_вместо_ключа(tmp_path: Path) -> None:
    """Несчитываемый файл — отсутствие ключа, а не нулевое или подставленное значение.

    Разбор ноги читает отсутствие ключа как `не_читается`; если вместо этого в словарь попадёт
    что-то вычисленное по чужому содержимому, «нет значения» и «значение есть» станут неразличимы,
    а это ровно тот случай, когда четвёртая нога выдаёт зелёное по несуществующему файлу.
    """
    store = tmp_path / "хранилище"
    dumps = backup_catalog.CARRIER_DUMPS
    (store / dumps).mkdir(parents=True)
    present = "tbot-20261209T070000Z-daily.dump.gpg"
    missing = "tbot-20261208T000000Z-daily.dump.gpg"
    payload = b"cipher-payload"
    (store / dumps / present).write_bytes(payload)
    scan = _catscan(store, dumps, units=(_unit(dumps, present), _unit(dumps, missing)))
    digests = oc.remounted_digests((scan,))
    assert set(digests) == {present}, digests
    assert digests[present] == hashlib.sha256(payload).hexdigest(), digests
    assert missing not in digests, digests
    assert oc.remounted_digests(()) == {}, "пустой перечень не обязан ничего читать"


def test_перенос_называет_источник_который_не_читается_отдельным_отказом(
    tmp_path: Path,
) -> None:
    """Отказ прочесть источник — это отказ переноса, названный парой «каталог/имя».

    Переносчик обязан назвать, *что именно* он не смог прочитать, и не записать ничего лишнего:
    молчаливый пропуск копии означает, что хранилище осталось тоньше, а доклад это «не заметил».
    Снимается ровно один вызов `append` в этом разборе — и строка отказа исчезает из доклада.
    """
    carrier = tmp_path / "носитель"
    store = tmp_path / "хранилище"
    dumps = backup_catalog.CARRIER_DUMPS
    (store / dumps).mkdir(parents=True)
    name = "tbot-20261209T070000Z-daily.dump.gpg"
    unit = _unit(dumps, name, size=11)
    stem = name.removesuffix(".dump.gpg")
    local = (_catscan(carrier, dumps, units=(unit,)),)
    remote = (_catscan(store, dumps, units=()),)
    pairing = oc.Pairing(
        category=dumps,
        stem=stem,
        kind="daily",
        outcome=oc.ROW_ABSENT,
        local_size=11,
        store_size=0,
        note="",
    )
    written, expected, notes, failures = oc.transfer_units(local, remote, (pairing,))
    assert written == 0, written
    assert expected == 0, expected
    assert any("источник не читается" in item for item in failures), failures
    assert any(name in item and dumps in item for item in failures), failures
    assert not any((store / dumps).rglob(f"{name}*")), "отказ источника ничего не пишет"


def test_перечитанная_проба_другого_содержимого_называется_короткой_формой(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Сервер вернул другие байты: доклад называет обе короткие формы и не печатает полные.

    Полный отпечаток в докладе — лишний шум в публичном журнале (`ADR-019`), а сравнение при этом
    идёт по полным значениям. Снятая `short(...)` превращает строку в два 64-значных хэша, и
    оператору неотличимо, что именно перепутано; снятая же ветвь отказа вообще молчала бы о
    перечитанном другом содержимом.
    """
    store = tmp_path / "хранилище"
    (store / oc.PROBE_DIR).mkdir(parents=True)
    real = oc.digest_of

    def other(path: Path) -> str:
        return "0" * 64 if path.parent.name == oc.PROBE_DIR else real(path)

    monkeypatch.setattr(oc, "digest_of", other)
    ok, detail = oc.write_probe(store)
    assert ok is False, detail
    assert "перечитана другой" in detail, detail
    assert "0" * 12 in detail, detail
    # Ожидание — короткий отпечаток того, что переносчик записал (PROBE_BYTES — число нулей),
    # и граница короткой формы названа литералом: свёрнутая short() красит проверку, а не ожидание.
    expected = hashlib.sha256(bytes(oc.PROBE_BYTES)).hexdigest()
    assert expected[:12] in detail, detail
    assert "0" * 64 not in detail, detail
    assert len([item for item in detail.split() if len(item) == 64]) == 0, detail
    leftovers = list((store / oc.PROBE_DIR).iterdir())
    for item in leftovers:
        item.unlink()


def test_расхождение_счётцев_называется_отдельно_и_молчит_когда_счётцы_сходятся(
    fix: Fixture,
) -> None:
    """Заметка о расхождении появляется ровно тогда, когда счётцы разошлись.

    Оба счётца — pid-файл этой точки и перечень процессов — обязаны сходиться, иначе сигнала нет.
    Пока оба сказали «нет» или оба назвали одного и того же демона, заметки о расхождении быть не
    должно: оператор, увидевший её в штатном случае, станет искать демона там, где его нет. Если же
    демон назван одним счётцем, молчание хуже: следующая попытка монтирования откажет текстом
    монтирования `found PID file`, а доклад о нём промолчит.
    """
    point = _helper_point(fix)

    agree_run = _run_dir(fix.root, "run-note-agree", point, FAKE_PID)
    agree_proc = _proc_dir(fix.root, "proc-note-agree", {FAKE_PID: _daemon_argv(point)})
    state = oc.helper_state(point, run_dir=agree_run, proc_dir=agree_proc, alive=alive_true)
    assert state.verdict == oc.HELPER_LIVES, state.note
    assert "разошлись" not in state.note, state.note
    assert oc.HELPER_PIDFILE_LIVES in state.note, state.note
    assert oc.HELPER_SCAN_FOUND in state.note, state.note
    assert str(FAKE_PID) in state.note, state.note

    for name in oc.davfs_pid_names(point):
        Path(name).unlink(missing_ok=True)
    dead_run = fix.root / "run-note-dead"
    dead_run.mkdir(parents=True)
    dead_proc = _proc_dir(fix.root, "proc-note-dead", {})
    state = oc.helper_state(point, run_dir=dead_run, proc_dir=dead_proc, alive=alive_false)
    assert state.pidfile == oc.HELPER_PIDFILE_ABSENT, state.note
    assert state.scan == oc.HELPER_SCAN_NONE, state.note
    assert state.verdict == oc.HELPER_NONE, state.note
    assert "разошлись" not in state.note, state.note

    empty_run = fix.root / "run-note-absent"
    empty_run.mkdir(parents=True)
    state = oc.helper_state(point, run_dir=empty_run, proc_dir=agree_proc, alive=alive_true)
    assert state.pidfile == oc.HELPER_PIDFILE_ABSENT, state.note
    assert state.scan == oc.HELPER_SCAN_FOUND, state.note
    assert state.verdict == oc.HELPER_UNMEASURED, state.note
    assert "счётцы разошлись" in state.note, state.note
    assert oc.HELPER_PIDFILE_ABSENT in state.note, state.note
    assert str(FAKE_PID) in state.note, state.note

    no_dir = oc.helper_state(
        point,
        run_dir=fix.root / "run-note-нет-каталога",
        proc_dir=_proc_dir(fix.root, "proc-note-пусто", {}),
        alive=alive_true,
    )
    assert no_dir.verdict == oc.HELPER_NONE, no_dir.note
    assert "разошлись" not in no_dir.note, no_dir.note


def test_слова_вердиктов_исходов_и_меры_прав_заперты_значениями() -> None:
    """Вердикты, исходы копии, исходы подъёма и слова меры прав закреплены написанием.

    Закрытые перечни держат состав, но не привязку слова к смыслу: `OFFSITE_MISSING` с написанием
    `OFFSITE_THINNER` остаётся элементом перечня, а разбор строки гейта (`deploy_policy`) и таблица
    ранбука начинают лечить не то. Тот же приём, что с словами двух счётов демона.
    """
    table: dict[str, str] = {
        "OFFSITE_OK": "OFFSITE_OK",
        "OFFSITE_MISSING": "OFFSITE_MISSING",
        "OFFSITE_THINNER": "OFFSITE_THINNER",
        "OFFSITE_UNVERIFIED": "OFFSITE_UNVERIFIED",
        "OFFSITE_WRITE_FAILED": "OFFSITE_WRITE_FAILED",
        "OFFSITE_UNMEASURED": "OFFSITE_UNMEASURED",
        "OFFSITE_PLAIN_WAL": "OFFSITE_PLAIN_WAL",
        "ROW_MATCHED": "совпадает",
        "ROW_ABSENT": "нет_на_хранилище",
        "ROW_WRITE_FAILED": "запись_не_состоялась",
        "ROW_HASH_DIFFERS": "хэш_разошёлся",
        "ROW_REFUSED": "не_переносится",
        "PULL_MATCHED": "поднято_совпало",
        "PULL_ABSENT": "не_поднимается",
        "PULL_WRITE_FAILED": "не_записывается",
        "PULL_DIFFERS": "поднятое_разошлось",
        "PULL_STALE": "поднято_без_сверки_после_перемонтажа",
        "STAGING_MODE_WORLD": "посторонние читают каталог поднятых копий",
        "STAGING_MODE_GROUP": "группа пишет в каталог поднятых копий",
        "STAGING_MODE_OTHER": "режим каталога вне пары 700/750",
        "STAGING_MODE_UNSET": "режим каталога поднятых копий не выставлен",
        "STAGING_MODE_UNREADABLE": "права каталога поднятых копий не прочитаны",
        "STAGING_MODE_PARTIAL": "права изменены, но остались вне пары 700/750",
        "STAGING_MODE_UNSUPPORTED": "этот носитель не выставляет POSIX-бит прав каталога",
    }
    for name, value in table.items():
        assert getattr(oc, name) == value, name
    assert len({*table.values()}) == len(table), "написания обязаны различаться"
    assert set(oc.OFFSITE_VERDICTS) == {
        getattr(oc, name) for name in table if name.startswith("OFFSITE_") and name != "OFFSITE_OK"
    }, oc.OFFSITE_VERDICTS
    assert set(oc.ROW_OUTCOMES) == {
        getattr(oc, name) for name in table if name.startswith("ROW_")
    }, oc.ROW_OUTCOMES
    assert set(oc.PULL_OUTCOMES) == {
        getattr(oc, name) for name in table if name.startswith("PULL_")
    }, oc.PULL_OUTCOMES
    assert set(oc.STAGING_MODE_PROBLEMS) == {
        getattr(oc, name)
        for name in table
        if name in {"STAGING_MODE_WORLD", "STAGING_MODE_GROUP", "STAGING_MODE_OTHER"}
    }, oc.STAGING_MODE_PROBLEMS
    assert set(oc.STAGING_MODE_REFUSALS) == {
        getattr(oc, name)
        for name in table
        if name
        in {
            "STAGING_MODE_UNSET",
            "STAGING_MODE_UNREADABLE",
            "STAGING_MODE_PARTIAL",
        }
    }, oc.STAGING_MODE_REFUSALS


# ─── 17. находки матрицы подмен: тексты доклада, складывание исходов, шаг ожидания ──────────────


def test_сверка_называет_копию_без_двойника_своим_текстом_а_не_одним_вердиктом(
    fix: Fixture,
) -> None:
    """Отдельная находка про каждую копию, у которой нет двойника на хранилище.

    Вердикт `OFFSITE_MISSING` в этом прогоне даёт и сводка покрытия, поэтому снятый текст находки
    не меняет ни кода возврата, ни набора вердиктов: оператор теряет ровно то, *какая* копия не
    легла, и чинит не то. Тот же текст держит сводку счётов в замечании: «подтверждено / разошлось /
    без двойника» — числа, по которым виден масштаб.
    """
    standard_carrier(fix.carrier)
    for label in backup_catalog.CARRIER_DIRS:
        (fix.store / label).mkdir(parents=True, exist_ok=True)
    report = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    text = "\n".join(report.findings)
    assert "после переноса на хранилище нет: " in text, text
    assert f"{backup_catalog.CARRIER_DUMPS}/" in text, text
    assert oc.OFFSITE_MISSING in report.verdicts, report.verdicts
    note = "\n".join(report.notes)
    assert "сверка хэшей: подтверждено 0, разошлось 0, без двойника " in note, note


def test_складывание_подъёма_называет_нечего_поднимать_и_сводку_четырёх_счетов(
    fix: Fixture,
) -> None:
    """Исходы подъёма складываются в находку и в сводку чисел, а не молчат.

    Пустое перечисление «поднимать нечего» было бы неотличимо от «всё поднялось», а сводка
    «совпало / разошлось / не поднимается / не записывается / без четвёртого счёта» — это те самые
    четыре счёта раздела 14, собранные в одну строку доклада.
    """
    standard_carrier(fix.carrier)
    shutil.copytree(fix.carrier, fix.store)
    side = (
        fix.store_category(backup_catalog.CARRIER_DUMPS) / "tbot-20261208T072435Z-daily.dump.meta"
    )
    side.unlink()
    report = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_RETRIEVE,
        now=NOW,
        mounted=MOUNTED,
        remount=_fake_remount,
        staging=fix.root / "поднятое-складывание",
    )
    text = "\n".join(report.findings)
    assert "поднимать нечего: " in text, text
    assert "на хранилище нет: " in text, text
    assert oc.OFFSITE_MISSING in report.verdicts, report.verdicts
    note = "\n".join(report.notes)
    assert "подъём копий: совпало " in note, note
    assert "не поднимается 1" in note, note


def test_печать_доклада_печатает_строку_переноса_с_тремя_числами(fix: Fixture) -> None:
    """Строка объёмов — машинно разборимая таблица, а не украшение.

    `ADR-085` обещает оператору `awk 'END {print}'` для вердикта и разбор по табуляции для
    чисел. Снятая строка объёмов лишает прогоновый журнал половины полей: сколько байт ушло,
    сколько ожидалось и исполнен ли перемонтаж.
    """
    standard_carrier(fix.carrier)
    for label in backup_catalog.CARRIER_DIRS:
        (fix.store / label).mkdir(parents=True, exist_ok=True)
    report = oc.execute(fix.carrier, fix.store, oc.TOOL_REPORT, now=NOW, mounted=MOUNTED)
    out = io.StringIO()
    oc.print_report(report, out)
    lines = out.getvalue().splitlines()
    transfer = [item for item in lines if item.split("\t")[0].endswith("перенос")]
    assert len(transfer) == 1, lines
    row = transfer[0].split("\t")
    assert row[1:] == [
        report.tool,
        f"записано={report.written_bytes}",
        f"ожидалось={report.expected_bytes}",
        f"перемонтировано={int(report.remounted)}",
    ], row
    assert lines[-1].endswith(report.verdict_line), lines[-1]
    assert lines[-1].startswith("вердикт ") or " вердикт " in lines[-1], lines[-1]


def test_строка_вердикта_склеивает_вердикты_и_находки_одним_разделителем(
    fix: Fixture,
) -> None:
    """Вердикт и находки склеены именно теми разделителями, что разбирает оператор.

    Вердикты через пробел, находки через точку с запятой: разбор строки `deploy_policy` и
    `awk`-выборка держатся этой формы. Снятая `join` печатает `None` вместо перечня, и строка
    перестаёт называть, *что именно* не так.
    """
    standard_carrier(fix.carrier)
    report = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert report.verdicts, report.verdicts
    assert report.findings, report.findings
    line = report.verdict_line
    assert line.startswith("вердикт "), line
    assert " ".join(report.verdicts) in line, line
    assert "; ".join(report.findings) in line, line
    assert f"; код {oc.EXIT_ALERT}" in line, line


def test_слово_дефекта_прав_называет_каждый_режим_своим_словом() -> None:
    """`775` — это в первую очередь чтение наружу, а `770` — запись группы.

    Порядок проверок в этом разборе решает строгость, а не косметику, и маски битов держат этот
    порядок. Сдвинутая маска читает группу как «режим вне пары», и оператор по слову находки не
    понимает, какую дыру он закрыл (`ADR-005`).
    """
    table: dict[int, str] = {
        0o755: oc.STAGING_MODE_WORLD,
        0o777: oc.STAGING_MODE_WORLD,
        0o705: oc.STAGING_MODE_WORLD,
        0o007: oc.STAGING_MODE_WORLD,
        0o770: oc.STAGING_MODE_GROUP,
        0o070: oc.STAGING_MODE_GROUP,
        0o700: oc.STAGING_MODE_OTHER,
        0o750: oc.STAGING_MODE_OTHER,
        0o760: oc.STAGING_MODE_OTHER,
        0o000: oc.STAGING_MODE_OTHER,
        0o500: oc.STAGING_MODE_OTHER,
    }
    for mode, word in table.items():
        assert oc.mode_problem_word(mode) == word, oct(mode)
    assert set(oc.STAGING_MODE_PROBLEMS) == set(table.values()), oc.STAGING_MODE_PROBLEMS


def test_каталог_подъёма_не_создаётся_и_отказ_назван_ногой_подъёма(fix: Fixture) -> None:
    """Отказ создать каталог классов — это исход ноги, а не молчаливый пропуск.

    Разбор вызывает меру прав через внедрённый `mode_gate`, поэтому проверка идёт без POSIX-бита
    прав: подставная мера говорит «прав нет и находки нет», а настоящий `mkdir` отказывает там,
    где родителем лежит файл. Нога обязана назвать отказ и не должна выглядеть поднятой.
    """
    standard_carrier(fix.carrier)
    shutil.copytree(fix.carrier, fix.store)
    blocker = fix.root / "блокатор"
    blocker.write_text("это файл, а не каталог", encoding="utf-8")
    staging = blocker / "поднятое"

    def quiet(path: Path) -> ModeFixLike:
        return cast(
            "ModeFixLike",
            oc.ModeFix(
                path=path,
                before=None,
                after=None,
                problem="",
                refusal="",
                finding="",
                note="",
            ),
        )

    legs, pulled_bytes, pulled_files, modes = oc.pull_units(
        oc.scan_side(fix.carrier),
        oc.scan_side(fix.store),
        staging,
        mode_gate=quiet,
    )
    assert legs, "поднимать есть что: тройки на хранилище лежат полные"
    assert all(leg.outcome == oc.PULL_WRITE_FAILED for leg in legs), [
        (leg.category, leg.stem, leg.outcome, leg.note) for leg in legs
    ]
    assert any("не создан" in str(leg.note) for leg in legs), [leg.note for leg in legs]
    assert any(staging.name in str(leg.note) for leg in legs), [leg.note for leg in legs]
    assert pulled_bytes == 0, pulled_bytes
    assert pulled_files == 0, pulled_files
    assert all(leg.size_staged == 0 for leg in legs), [leg.size_staged for leg in legs]


def test_находка_меры_прав_называется_в_находках_подготовки_каталога(fix: Fixture) -> None:
    """Каждый уровень каталога подъёма назван своей находкой, а не одним общим словом.

    Верхний каталог и каталоги классов — четыре разных решения человека: находка обязана назвать
    уровень и заметку меры. Снятый `append` оставляет вердикт прежним и лишает доклад ровно той
    половины, ради которой меру прав и заводили (`ADR-085` раздел 15).
    """

    def gate(path: Path) -> ModeFixLike:
        return cast(
            "ModeFixLike",
            oc.ModeFix(
                path=path,
                before=None,
                after=None,
                problem="",
                refusal="",
                finding=oc.STAGING_MODE_UNSUPPORTED,
                note=f"{path}: носитель не выставляет битов",
            ),
        )

    modes = oc.prepare_staging_dirs(
        fix.root / "поднятое-находки", backup_catalog.CARRIER_DIRS, mode_gate=gate
    )
    assert len(modes.findings) == len(backup_catalog.CARRIER_DIRS) + 1, modes.findings
    assert all(oc.STAGING_MODE_UNSUPPORTED in item for item in modes.findings), modes.findings
    assert all("носитель не выставляет битов" in item for item in modes.findings), modes.findings
    assert modes.notes == (), modes.notes


def test_несостоявшийся_перенос_и_несостоявшийся_подъём_названы_вердиктом_и_текстом(
    fix: Fixture,
) -> None:
    """Несмонтированная точка — не зелёный ответ: отказ переноса и отказа подъёма различимы.

    Оба режима обязаны назвать границу словами («перенос не исполнялся», «копии не поднимались») и
    добавлять вердикт «замер не состоялся». Снятый `verdicts.add` превращает недоступное хранилище
    в покрытие, а снятая находка — в молчание о причине.
    """
    standard_carrier(fix.carrier)
    unmounted = (False, "точки монтирования нет")

    def finding_gate(path: Path) -> ModeFixLike:
        return cast(
            "ModeFixLike",
            oc.ModeFix(
                path=path,
                before=None,
                after=None,
                problem="",
                refusal="",
                finding=oc.STAGING_MODE_UNSUPPORTED,
                note="проверка каталога поднятых копий",
            ),
        )

    transfer = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_TRANSFER,
        now=NOW,
        mounted=unmounted,
        remount=_no_remount,
    )
    assert oc.OFFSITE_UNMEASURED in transfer.verdicts, transfer.verdicts
    assert any("перенос не исполнялся" in item for item in transfer.findings), transfer.findings

    retrieve = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_RETRIEVE,
        now=NOW,
        mounted=unmounted,
        remount=_no_remount,
        staging=fix.root / "поднятое-несмонтировано",
        mode_gate=finding_gate,
    )
    assert oc.OFFSITE_UNMEASURED in retrieve.verdicts, retrieve.verdicts
    assert any("копии не поднимались" in item for item in retrieve.findings), retrieve.findings
    assert any(
        oc.STAGING_MODE_UNSUPPORTED in item and "проверка каталога поднятых копий" in item
        for item in retrieve.findings
    ), retrieve.findings


def test_доклад_называет_заметки_и_находки_меры_прав_обоих_уровней(fix: Fixture) -> None:
    """Заметки и находки подготовки каталога доходят до доклада, а не теряются в ноге.

    Разные уровни каталога подъёма дают разные роды: где-то права исправлены (заметка), где-то
    битов нет (находка). Снятый `extend` оставляет вердикт и код прежними, а человек в докладе не
    видит ни того, что права привели, ни того, что приводить было нечем.
    """
    standard_carrier(fix.carrier)
    shutil.copytree(fix.carrier, fix.store)

    def gate(path: Path) -> ModeFixLike:
        if path == fix.root / "поднято-уровни":
            return cast(
                "ModeFixLike",
                oc.ModeFix(
                    path=path,
                    before=0o755,
                    after=oc.STAGING_DIR_MODE,
                    problem=oc.STAGING_MODE_WORLD,
                    refusal="",
                    finding="",
                    note="права верхнего каталога приведены к норме",
                ),
            )
        return cast(
            "ModeFixLike",
            oc.ModeFix(
                path=path,
                before=None,
                after=None,
                problem="",
                refusal="",
                finding=oc.STAGING_MODE_UNSUPPORTED,
                note="битов прав у этого каталога носитель не выставляет",
            ),
        )

    report = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_RETRIEVE,
        now=NOW,
        mounted=MOUNTED,
        remount=_fake_remount,
        staging=fix.root / "поднято-уровни",
        mode_gate=gate,
    )
    notes = "\n".join(report.notes)
    findings = "\n".join(report.findings)
    assert "права верхнего каталога приведены к норме" in notes, notes
    assert "битов прав у этого каталога носитель не выставляет" in findings, findings
    assert report.pulls, report.pulls


def test_окно_ожидания_делает_шаг_опроса_а_не_крутится_без_паузы(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ожидание завершения спрашивает живость с паузой, а не крутится без сна.

    Цикл без паузы выжигает процессор под root и рождает череду обращений к `/proc` — ровно
    тот режим, из-за которого `systemd` уже обрывал юнит монтирования по потолку запусков
    (`ADR-085` п. 2.6, живой замер площадки 2026-12-08). Шаг паузы читается из константы, а не
    переписывается на месте.
    """
    calls: list[float] = []

    def record(seconds: float) -> None:
        calls.append(seconds)

    monkeypatch.setattr(oc.time, "sleep", record)
    assert oc.wait_for_exit((FAKE_PID,), 0.05, alive=alive_true) is False
    assert calls, "окно ожидания не сделало ни одного шага опроса"
    assert calls[0] == oc.HELPER_POLL_SECONDS, calls


def test_демон_завершился_между_окнами_ожидания_и_это_названо(fix: Fixture) -> None:
    """Процесс умер между окнами — это исход «завершился сам», а не «пережил сигнал».

    Разбор перечня живых pid после окна — единственный шаг, который отличает «демон умер, пока мы
    ждали» от «демон жив, окно кончилось». Снятая проверка живости оставляет второй исход и
    заставляет оператора разбирать демона, которого уже нет.
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-between", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-between", {FAKE_PID: _daemon_argv(point)})
    liveness = Liveness((FAKE_PID,), flips_after=4)
    signaller = Signaller({FAKE_PID})
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=liveness,
        send=signaller,
        grace=0.0,
        windows=(0.0, 0.0),
    )
    assert outcome == oc.HELPER_EXITED, (outcome, note)
    assert "между окнами" in note, note
    assert signaller.seen, "ни одного сигнала не было отдано"


def test_переживший_сигнал_демон_назван_своими_pid(fix: Fixture) -> None:
    """В отказе «демон пережил сигнал» перечислены pid, которые остались живыми.

    Оператор обязан понять, кого именно разбирать: без списка pid отказ превращается в
    «что-то не завершилось», а pid-файл переносчик не стирает. Снятая склейка печатает `None`.
    """
    point = _helper_point(fix)
    run = _run_dir(fix.root, "run-stuck", point, FAKE_PID)
    proc = _proc_dir(fix.root, "proc-stuck", {FAKE_PID: _daemon_argv(point)})
    signaller = Signaller({FAKE_PID})
    outcome, note = oc.finish_davfs_helper(
        point,
        run_dir=run,
        proc_dir=proc,
        alive=alive_true,
        send=signaller,
        grace=0.0,
        windows=(0.0, 0.0),
    )
    assert outcome == oc.HELPER_STUCK, (outcome, note)
    assert f"живые pid {FAKE_PID}" in note, note
    assert oc.HELPER_STUCK in note, note
    assert (run / oc.davfs_pid_names(point)[0]).is_file(), "pid-файл не стирается"


def test_расхождение_счётцев_называет_перечисленный_процесс(fix: Fixture) -> None:
    """Заметка о расхождении называет pid из перечня процессов, а не общее слово.

    Разошлись счётцы — значит имя pid-файла и аргументы запуска разошлись: человеку нужны конкретные
    pid, иначе он будет гадать, какой демон оставил точку занятой. Снятая склейка перечня печатает
    `None` вместо pid.
    """
    point = _helper_point(fix)
    run = fix.root / "run-diverge-note"
    run.mkdir(parents=True)
    proc = _proc_dir(fix.root, "proc-diverge-note", {FAKE_PID: _daemon_argv(point)})
    state = oc.helper_state(point, run_dir=run, proc_dir=proc, alive=alive_true)
    assert "счётцы разошлись" in state.note, state.note
    assert f"перечень назвал демона {FAKE_PID}" in state.note, state.note


# ─── 18. находки пересъёмки матрицы: пары копий, строка вердикта, слово дефекта меры ─────────────


def test_строка_вердикта_сходится_с_перечнем_вердиктов_и_находок_до_знака(fix: Fixture) -> None:
    """Строка вердикта — склейка перечней, и сверяется она целиком, а не подстрокой.

    Один вердикт и одна находка — вырожденный случай: подмена склейки печатает `None`, но слово
    вердикта всё равно остаётся в тексте находки, и проверка по подстроке этого не видит. Здесь
    доклад собран так, что вердиктов и находок минимум по два, и строка сверяется equality —
    снятая склейка красит проверку, а не оставляет оператору «вердикт None».
    """
    standard_carrier(fix.carrier)
    for label in backup_catalog.CARRIER_DIRS:
        (fix.store / label).mkdir(parents=True, exist_ok=True)
    report = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert len(report.verdicts) >= 2, report.verdicts
    assert len(report.findings) >= 2, report.findings
    head = "вердикт " + " ".join(report.verdicts) + ": " + "; ".join(report.findings)
    assert head in report.verdict_line, report.verdict_line
    assert "None" not in report.verdict_line, report.verdict_line
    assert report.verdict_line.endswith(f"; код {oc.EXIT_ALERT}"), report.verdict_line


def test_пара_копий_называет_каждое_из_пяти_состояний_пары(tmp_path: Path) -> None:
    """Пара «носитель <-> хранилище» различает пять состояний и называет каждое своим словом.

    Переносчик решает по этой паре, что поднимать, и доклад по ней же объясняет, почему копия
    считается отсутствующей: «на хранилище нет ни одного файла этой копии», «на хранилище нет
    `.sha256`, `.meta»» и «размер на хранилище 9, ожидался 11» — это разные решения человека.
    Снятая ветвь `is_file()` превращает неполную копию в совпавшую, снятый `append` убирает
    строку из доклада: обе подмены остаются зелёными, если сводка не сверена построчно.

    Стороны подаются подставными снимками: ветвь «перечень сняли, а файла уже нет» достижима
    только между снятием перечня и сборкой пары, поэтому живой прогон её не показывает, а
    переносчик обязан называть и её.
    """
    dumps = backup_catalog.CARRIER_DUMPS
    carrier = tmp_path / "носитель"
    store = tmp_path / "хранилище"
    store_dumps = store / dumps
    store_dumps.mkdir(parents=True)

    whole = "tbot-20261209T070000Z-daily.dump.gpg"
    sidecarless = "tbot-20261208T070000Z-daily.dump.gpg"
    oversize = "tbot-20261207T070000Z-daily.dump.gpg"
    nowhere = "tbot-20261206T030000Z-weekly.dump.gpg"
    barecopy = "tbot-20261205T070000Z-daily.dump.gpg"

    for name in (whole, sidecarless, oversize):
        (store_dumps / name).write_bytes(b"x" * 11)
    for name in (whole, oversize):
        (store_dumps / f"{name}.sha256").write_text(f"{'0' * 64}  {name}\n", encoding="utf-8")
        (store_dumps / f"{name}.meta").write_text('{"meta_version": 1}\n', encoding="utf-8")
    (store_dumps / f"{oversize}.dump.gpg").write_bytes(b"x" * 9)

    census = oc.assemble_census(
        carrier=carrier,
        store=store,
        now=NOW,
        mounted=MOUNTED,
        local=(
            _catscan(
                carrier,
                dumps,
                units=(
                    _unit(dumps, whole, size=11),
                    _unit(dumps, sidecarless, size=11),
                    _unit(dumps, oversize, size=11),
                    _unit(dumps, nowhere, kind="weekly", size=11),
                    _unit(dumps, barecopy, size=11, cipher=False),
                ),
            ),
            _catscan(carrier, backup_catalog.CARRIER_BASES),
            _catscan(carrier, backup_catalog.CARRIER_WAL),
        ),
        store_scan=(
            _catscan(
                store,
                dumps,
                units=(
                    _unit(dumps, whole, size=11),
                    # снимок хранилища называет тройку целиком, а боковиков на диске нет:
                    # перечень сняли раньше, чем файл исчез
                    _unit(dumps, sidecarless, size=11),
                    _unit(dumps, oversize, size=9),
                ),
            ),
            _catscan(store, backup_catalog.CARRIER_BASES),
            _catscan(store, backup_catalog.CARRIER_WAL),
        ),
    )
    rows = {row.stem: row for row in census.pairings}
    assert len(rows) == 5, rows

    steady = rows[whole.removesuffix(".dump.gpg")]
    assert steady.outcome == oc.ROW_MATCHED, steady
    assert steady.note == "", steady
    assert steady.store_size == 11, steady

    gone = rows[sidecarless.removesuffix(".dump.gpg")]
    assert gone.outcome == oc.ROW_ABSENT, gone
    assert "на хранилище нет " in gone.note, gone
    assert f"{sidecarless}.sha256" in gone.note, gone
    assert f"{sidecarless}.meta" in gone.note, gone

    wrong = rows[oversize.removesuffix(".dump.gpg")]
    assert wrong.outcome == oc.ROW_WRITE_FAILED, wrong
    assert "размер на хранилище 9, ожидался 11" in wrong.note, wrong

    absent = rows[nowhere.removesuffix(".dump.gpg")]
    assert absent.outcome == oc.ROW_ABSENT, absent
    assert "ни одного файла этой копии" in absent.note, absent

    # Копия без боковиков на носителе — отдельный отказ, а не «на хранилище нет двойника».
    bare = rows[barecopy.removesuffix(".dump.gpg")]
    assert bare.outcome == oc.ROW_REFUSED, bare
    assert "нет боковых файлов" in bare.note, bare
    assert bare.store_size == 0, bare


def _carrier_exposes_posix_bits(tmp_path: Path) -> bool:
    """Выставляет ли этот носитель POSIX-бит прав каталога (замер, а не догадка о платформе).

    Переносчик выбирает ветвь по факту вызова, поэтому и проверка обязана различать носители по
    факту: `chmod`, который ничего не меняет, — это свойство носителя, а не свойство ОС.
    """
    probe = tmp_path / "проба-битов-права"
    probe.mkdir(parents=True, exist_ok=True)
    probe.chmod(0o750)
    return bool(oc.dir_mode(probe) == 0o750)


def test_мера_прав_приводит_каталог_к_границе_пары_там_где_биты_прав_выставляются(
    tmp_path: Path,
) -> None:
    """Там, где биты прав существуют, мера обязана **привести** каталог к границе пары.

    Каталог, созданный переносчиком под `umask` печати, шире нормы (`755`/`775`), и именно его
    отвергает `preflight` хозяйского прогона. Слово дефекта, старое и новое число печатаются в
    одной строке: оператор по ней видит, что переносчик менял права на созданном им каталоге.
    """
    if not _carrier_exposes_posix_bits(tmp_path):
        pytest.skip(
            "этот носитель не выставляет POSIX-бит прав: ветвь «приведено» здесь не измерима"
        )
    target = tmp_path / "поднятые-копии-приведение"
    fix = oc.ensure_dir_mode(target)
    assert fix.refusal == "", fix
    assert fix.finding == "", fix
    assert fix.problem == oc.STAGING_MODE_WORLD, fix
    assert fix.after == oc.STAGING_DIR_MODE, fix
    assert fix.before is not None, fix
    assert fix.before not in oc.STAGING_MODE_PAIR, fix
    assert f"приведено к {oc.STAGING_DIR_MODE:o}" in fix.note, fix.note
    assert str(target) in fix.note, fix.note


def test_мера_прав_называет_носитель_без_битов_прав_и_границу_которую_там_не_выставить(
    tmp_path: Path,
) -> None:
    """Где битов прав нет, находка обязана назвать и причину, и границу, которую не выставить.

    На таком носителе `chmod` не отказывает и ничего не меняет: подъём продолжается, а
    `restore-verify.sh` этот каталог отвергнет. Молчание потеряло бы находку, отказ запретил бы
    доказуемую офлайн-половину, поэтому слова дефекта и числа пары печатаются в одной строке.
    """
    if _carrier_exposes_posix_bits(tmp_path):
        pytest.skip("на носителе с POSIX-битами прав ветвь «chmod ничего не изменил» не достижима")
    target = tmp_path / "поднятые-копии-мера"
    fix = oc.ensure_dir_mode(target)
    assert fix.refusal == "", fix
    assert fix.finding == oc.STAGING_MODE_UNSUPPORTED, fix
    assert fix.problem in oc.STAGING_MODE_PROBLEMS, fix
    assert fix.problem != "", fix.problem
    assert f"{oc.STAGING_DIR_MODE:o}" in fix.note, fix.note
    assert "не изменил" in fix.note, fix.note
    assert oc.mode_pair_text() in fix.note, fix.note
    assert "restore-verify.sh" in fix.note, fix.note
    assert fix.after == fix.before, fix


def test_глубина_покрытия_не_называет_тоньше_там_где_на_носителе_ничего_нет() -> None:
    """«Тоньше» требует локальной копии: пустая сторона носителя не делает хранилище тоньше.

    Граница `local > 0` отделяет «хранилище тоньше» от «лишние копии на хранилище» — у этих двух
    состояний разные решения человека и разные вердикты. Ослабление до `>=` читает отсутствующий
    класс как замечание о покрытии, и доклад начинает требовать переноса того, чего нет.
    """
    empty = oc.Depth(category=backup_catalog.CARRIER_BASES, kind="weekly", local=0, store=2)
    assert empty.thinner is False, empty
    thin = oc.Depth(category=backup_catalog.CARRIER_BASES, kind="weekly", local=2, store=1)
    assert thin.thinner is True, thin
    equal = oc.Depth(category=backup_catalog.CARRIER_BASES, kind="weekly", local=2, store=2)
    assert equal.thinner is False, equal


def test_свежайшая_копия_при_равных_именах_остаётся_первой_из_перечня() -> None:
    """Ничья по имени не меняется от порядка перечня: выбирается первая из уже отсортированной пары.

    Имя копии несёт метку UTC, поэтому равные имена — это дубль, а не «одинаковый час». Ослабление
    сравнения (`>` → `>=`) переносит выбор на второй элемент: класс остаётся тем же, число прогонов
    то же, а поднимаются другие байты — расхождение видно только по отпечатку поднятого.
    """
    dumps = backup_catalog.CARRIER_DUMPS
    name = "tbot-20261209T070000Z-daily.dump.gpg"
    first = _unit(dumps, name)
    second = _unit(dumps, name)
    picked = oc.newest_units((_catscan(Path("носитель"), dumps, units=(first, second)),))
    assert len(picked) == 1, picked
    assert picked[0] is first, "при равных именах обязан оставаться первый элемент перечня"


def test_отказ_меры_прав_называется_в_докладе_до_всякого_подъёма(fix: Fixture) -> None:
    """Отказ меры прав верхнего каталога слышен в докладе, а не только в коде возврата.

    Подъём при несмонтированном хранилище не доходит до подготовки каталогов, но каталог поднятых
    копий человек назвал аргументом, и его права измеряются до всякого чтения хранилища: строка
    обязана назвать каталог и причину. Снятый `append` оставляет вердикт прежним и лишает доклада
    ровно той строки, по которой понятно, какой каталог править.
    """
    standard_carrier(fix.carrier)

    def refusal_gate(path: Path) -> ModeFixLike:
        return cast(
            "ModeFixLike",
            oc.ModeFix(
                path=path,
                before=None,
                after=None,
                problem="",
                refusal=oc.STAGING_MODE_UNREADABLE,
                finding="",
                note="права каталога не прочитаны (проверка разбора доклада)",
            ),
        )

    staging = fix.root / "поднято-отказ-меры"
    report = oc.execute(
        fix.carrier,
        fix.store,
        oc.TOOL_RETRIEVE,
        now=NOW,
        mounted=(False, "точки монтирования нет"),
        remount=_no_remount,
        staging=staging,
        mode_gate=refusal_gate,
    )
    assert any(
        "права каталога поднятых копий" in item and "проверка разбора доклада" in item
        for item in report.findings
    ), report.findings
    assert str(staging) in "\n".join(report.findings), report.findings
    assert oc.OFFSITE_UNMEASURED in report.verdicts, report.verdicts


# ─── 19. находка матрицы X348: чужой класс отказа обхода категории ───────────────────────────────


def test_чужой_класс_отказа_обхода_категории_называется_своим_текстом(
    fix: Fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Причина отказа обхода категории берётся по-разному для двух классов отказа.

    У `CatalogError` причина — поле `detail`, у всего остального — `str(error)`. Подмена
    `isinstance(error, CatalogError)` на `True` (ряд `X348`) молчала: штатные прогоны подают
    только `CatalogError`, а `OSError` в этой ветви рождается на отказе чтения каталога, которого
    на машине разработчика правами не получить (POSIX-бита прав нет, `chmod` ничего не меняет).
    Поэтому отказ подаёт подставный сканер категории — тот же приём `monkeypatch`, что у перечня
    монтирования. Снять ветвь теперь нельзя: у `OSError` поля `detail` нет, и разбор падает вместо
    того, чтобы назвать причину текстом отказа.
    """
    standard_carrier(fix.carrier)

    def refuse(_path: Path) -> NoReturn:
        raise OSError("каталог категории не читается")

    monkeypatch.setattr(backup_catalog, "scan_bases", refuse)
    scan = oc.scan_category(backup_catalog.CARRIER_BASES, fix.carrier)
    assert not scan.present, scan
    assert (scan.units, scan.unknown, scan.links) == ((), (), ()), scan
    assert "каталог не прочитан" in scan.reason, scan.reason
    assert "каталог категории не читается" in scan.reason, scan.reason


def test_строка_сводки_покрытия_сходится_с_перечнем_вердиктов_и_находок_целиком(
    fix: Fixture,
) -> None:
    """Сводка покрытия печатает свою строку, и её склейки сверяются equality, а не подстрокой.

    Хозяйский вход гейта кладёт `census.verdict_line` в `detail` строки `offsite_store`
    (`scripts/deploy_policy.py`), то есть человек в докладе гейта читает именно строку сводки, а не
    строку прогона. У сводки своя грамматика, и снятые склейки вердиктов или находок (ряды `X420`
    и `X421`) молчали: строка прогона сверена своей проверкой, а строка сводки — нет. Здесь
    вердиктов минимум два и находок минимум три, и вся строка сверяется целиком: префикс
    «вердикт» на месте, склейки сняты — отказ, а не «вердикт None».
    """
    standard_carrier(fix.carrier)
    for label in backup_catalog.CARRIER_DIRS:
        (fix.store / label).mkdir(parents=True, exist_ok=True)
    census = oc.offsite_census(fix.carrier, fix.store, now=NOW, mounted=MOUNTED)
    assert len(census.verdicts) >= 2, census.verdicts
    assert len(census.findings) >= 3, census.findings
    assert census.verdict_line == (
        "вердикт "
        + " ".join(census.verdicts)
        + ": "
        + "; ".join(census.findings)
        + f"; код {oc.EXIT_ALERT}"
    ), census.verdict_line
    assert "None" not in census.verdict_line, census.verdict_line


# ─── 20. названный остаток раздела 16 матрицы: ряды `X554` и `X626` (`ADR-085` п. 16.5) ────────


class _VanishingCopy(Path):
    """Снимок каталога хранилища, где файл есть в перечне, но перестал читаться.

    Гонка «сняли перечень — файла уже нет» на измеренных прогонах не исполняется никогда: между
    ответом `is_file()` и замером размера файл исчезает только сам, поэтому строка отказа
    (ряд `X554`) оставалась зелёной. Снимок отвечает ровно на те два вопроса, которые задаёт
    подъём: «файл есть?» — да, «сколько он весит?» — отказ. Отказ подаётся тем же способом, каким
    его даёт файловая система; ни `open`, ни остальные методы не подменяются — до чтения дела
    доходить не должно, и проверка обязана видеть, что копия не поднята.
    """

    def is_file(self) -> bool:
        return True

    def stat(self, *, follow_symlinks: bool = True) -> NoReturn:
        raise OSError("копия исчезла между перечнем и замером размера")


def test_размер_копии_на_хранилище_переставший_читаться_называется_отказом_ноги(
    fix: Fixture,
) -> None:
    """Нечитаемый размер копии — это исход конкретной копии, а не «на хранилище нет».

    Три исхода обязаны различаться и после гонки: «копии нет» чинит перенос, «копию не записать» —
    предпосылку подъёма (`ADR-085` поправка 1: род находки у неё другой), а молчание превращает
    неполный подъём в зелёный ответ. Подъём обязан назвать каждую копию такого каталога, не
    оставить огрызков в каталоге поднятых копий и поднять остальные каталоги: отказ касается
    копии, а не прогона.
    """
    standard_carrier(fix.carrier)
    shutil.copytree(fix.carrier, fix.store)
    dumps = backup_catalog.CARRIER_DUMPS
    local = oc.scan_side(fix.carrier)
    store = tuple(
        replace(scan, path=_VanishingCopy(scan.path)) if scan.label == dumps else scan
        for scan in oc.scan_side(fix.store)
    )
    chosen = oc.newest_units(local)
    stuck = [unit for unit in chosen if unit.category == dumps]
    carried = [unit for unit in chosen if unit.category != dumps]
    assert (len(stuck), len(carried)) == (3, 3), [(unit.category, unit.kind) for unit in chosen]

    staging = fix.root / "поднятое"

    def quiet(directory: Path) -> ModeFixView:
        return _mode_fix(directory, before=0o750, after=0o750, problem="", note="права из пары")

    legs, pulled_bytes, pulled_files, _modes = oc.pull_units(local, store, staging, mode_gate=quiet)

    broken = [leg for leg in legs if leg.category == dumps]
    assert len(broken) == len(stuck), [leg.stem for leg in broken]
    for leg in broken:
        assert leg.outcome == oc.PULL_WRITE_FAILED, (leg.stem, leg.outcome, leg.note)
        assert "размер на хранилище не читается" in leg.note, leg.note
        assert leg.cipher in leg.note, leg.note
        assert "копия исчезла между перечнем и замером размера" in leg.note, leg.note
        assert leg.size_staged == 0, leg
        assert leg.staged == oc.LEG_UNREADABLE, leg
    assert not any(leg.outcome == oc.PULL_ABSENT for leg in broken), [leg.note for leg in broken]

    staged = staging / dumps
    assert not staged.exists() or not list(
        staged.iterdir()
    ), "копия с нечитаемым размером оставила в каталоге поднятых копий огрызок"

    others = [leg for leg in legs if leg.category != dumps]
    assert len(others) == len(carried), [(leg.category, leg.outcome) for leg in others]
    assert all(leg.outcome == oc.PULL_MATCHED for leg in others), [
        (leg.category, leg.outcome, leg.note) for leg in others
    ]
    assert pulled_files == sum(len(unit.files) for unit in carried), pulled_files
    assert pulled_bytes == sum(
        (fix.carrier / unit.category / name).stat().st_size
        for unit in carried
        for name in unit.files
    ), pulled_bytes


def test_отсутствующая_копия_при_нормальной_глубине_называется_обоими_счётами(
    fix: Fixture,
) -> None:
    """Нога «на хранилище нет» бывает и тогда, когда глубина по классам в норме.

    Прежние прогоны с отсутствующей копией делали хранилище тоньше, и там находка называлась
    сразу двумя вердиктами — `OFFSITE_MISSING` и `OFFSITE_THINNER`. Здесь хранилище глубже ровно
    на одну чужую копию того же класса: `OFFSITE_THINNER` отсутствует, а отсутствующая копия
    названа и сводкой покрытия, и разбором ног сверки — двумя разными формулировками, и обязана
    остаться в каждой из них. Замечание о лишней копии печатается именем: иначе «глубже на одну»
    неотличимо от чужой копии чужой площадки.
    """
    standard_carrier(fix.carrier)
    transfer_run(fix)
    dumps = backup_catalog.CARRIER_DUMPS
    gone = "tbot-20261207T070000Z-daily"
    spare = "tbot-20261205T030000Z-daily"
    for suffix in (".dump.gpg", ".dump.sha256", ".dump.meta"):
        (fix.store / dumps / f"{gone}{suffix}").unlink()
    add_dump(fix.store, spare, b"ciph-daily-old" * 40)

    report = oc.execute(fix.carrier, fix.store, oc.TOOL_VERIFY, now=NOW, mounted=MOUNTED)
    assert report.verdicts == (oc.OFFSITE_MISSING,), report.verdict_line
    assert not any(depth.thinner for depth in report.census.depths), report.census.depths
    assert len(report.legs) == 8, [(leg.category, leg.stem) for leg in report.legs]
    absent = [leg for leg in report.legs if leg.outcome == oc.ROW_ABSENT]
    assert [leg.stem for leg in absent] == [gone], [(leg.stem, leg.outcome) for leg in report.legs]

    text = "\n".join(report.findings)
    assert f"нет off-site двойника: {dumps}/{gone}" in text, report.findings
    assert f"после переноса на хранилище нет: {dumps}/{gone}" in text, report.findings
    note = next(item for item in report.notes if item.startswith("сверка хэшей:"))
    assert note == "сверка хэшей: подтверждено 7, разошлось 0, без двойника 1", note
    deeper = next(item for item in report.notes if "глубже, чем на носителе" in item)
    assert spare in deeper, deeper


def test_вердикт_об_отсутствующей_копии_выставляют_три_названных_производителя() -> None:
    """У вердикта `OFFSITE_MISSING` три независимых места в модуле, и снятие одного красит.

    Сводка покрытия, разбор ног сверки и разбор подъёма смотрят на один прогон, поэтому внутри
    `execute` снятие одного счёта вердикта не меняет ничего: остальные два выставляют тот же
    вердикт по тому же состоянию. Именно поэтому рядом с поведенческими пробами стоит состав
    производителей: свести вердикт к одному месту нельзя, потому что у `report` ног сверки нет
    вовсе, а сводка покрытия не отвечает за то, что копию можно поднять (`ADR-085` п. 7,
    раздел 14).
    """
    tree = _tree()
    owner = _enclosing_functions(tree)
    places: dict[str, int] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr not in {"add", "append"} or len(node.args) != 1:
            continue
        argument = node.args[0]
        if isinstance(argument, ast.Name) and argument.id == "OFFSITE_MISSING":
            name = owner[id(node)]
            places[name] = places.get(name, 0) + 1
    assert places == {"assemble_census": 1, "_fold_legs": 1, "_fold_pull": 1}, places
