"""Контракт офлайн-переносчика KEK (`scripts/kek_carrier.py`, `ADR-096`).

Половина правил этого среза существует в виде отсутствия: у вызова `gpg --decrypt` **нет**
`--output`, модуль **не** удаляет чужих файлов, `verify` **не** знает ни фразы, ни `gpg`, фраза
**не** попадает в argv, каталог копии **не** может лежать внутри клона, каталога ключей,
каталога секретов или носителя копий базы. Отсутствие не видно ни `mypy`, ни зелёным прогоном:
оно проявляется в тот день, когда кто-то добавит «удобное». Поэтому здесь три рода проверок:

* разборы дерева разбора модуля: закрытые перечни инструментов, вердиктов, слов отказа и кодов;
  запрет `--output`; единственность `--passphrase-file`; порядок «затирание → снятие агента →
  снятие каталога»; `GpgKit(None, …)` в `copy`/`lift` и запрет `mkdtemp` внутри этих функций
  (измеренный предел длины пути сокета `gpg-agent`, `ADR-096` п. 8); отсутствие `rmtree` вне
  `dispose` и `os.remove` — где угодно;
* поведенческие пробы на вручную собранной тройке и подменных каталогах: три независимых счёта
  шифртекста и то, какими словами расходятся пары; семь отказов выходного каталога; порядок
  «свёрка до расшифровки» в `lift`; таблица «вердикт → код»; неутечка значений ключей;
* honesty-пробы документов: таблица отказов каталога ранбука §3 сверяется с константами в обе
  стороны, раздел 6 ранбука называет все вердикты, а `ADR-096` обязан называть оба измеренных
  числа пути сокета (107/117), `S.gpg-agent`, `EXDEV`, путь модуля и путь ранбука — оформление
  не имеет права молчать о найденной физике.

Живая половина (копия на площадке) — действие оператора с фразой заказчика (`ADR-096` п. 10):
её здесь нет намеренно, и задача на неё не заводится. Поведенческая половина с настоящим `gpg` —
`tests/unit/test_kek_carrier.py`.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import pathlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.paths import ROOT, load_script

MODULE_PATH: Final = ROOT / "scripts" / "kek_carrier.py"
RUNBOOK_PATH: Final = ROOT / "docs" / "runbook" / "kek-offsite-copy.md"
ADR_PATH: Final = ROOT / "docs" / "adr" / "ADR-096-kek-offline-copy-carrier-and-lift-check-gate.md"

kc = load_script("kek_carrier")
backup_catalog = load_script("backup_catalog")
deploy_policy = load_script("deploy_policy")

TREE: Final = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
SOURCE: Final = MODULE_PATH.read_text(encoding="utf-8")

STAMP: Final = "kek-20260101T000000Z"

#: Значение-секрет, которое обязано не появляться ни в выводе, ни в текстах отказов.
SENTINEL: Final = "СЕНТИНЕЛ-ЗНАЧЕНИЕ-КЛЮЧА"


# ─── helpers ────────────────────────────────────────────────────────────────────────────────


def run_main(args: list[str]) -> tuple[int, str]:
    stream = io.StringIO()
    code = kc.main(args, report=stream)
    return code, stream.getvalue()


def feed(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def func(name: str) -> ast.FunctionDef:
    for node in ast.walk(TREE):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"функция {name} не найдена в дереве разбора модуля")


def classdef(name: str) -> ast.ClassDef:
    for node in ast.walk(TREE):
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"класс {name} не найден в дереве разбора модуля")


def call_names(node: ast.AST) -> set[str]:
    """Имена вызываемого: простые имена и имена атрибутов (последние — как есть)."""
    found: set[str] = set()
    for call in ast.walk(node):
        if not isinstance(call, ast.Call):
            continue
        target = call.func
        if isinstance(target, ast.Name):
            found.add(target.id)
        elif isinstance(target, ast.Attribute):
            found.add(target.attr)
    return found


def string_constants(node: ast.AST) -> list[str]:
    return [
        item.value
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    ]


def call_sites(node: ast.AST, name: str) -> list[ast.Call]:
    """Вызовы `name` (простое имя или атрибут) внутри узла с позициями — для сверки порядка."""
    sites: list[ast.Call] = []
    for call in ast.walk(node):
        if not isinstance(call, ast.Call):
            continue
        target = call.func
        if (isinstance(target, ast.Name) and target.id == name) or (
            isinstance(target, ast.Attribute) and target.attr == name
        ):
            sites.append(call)
    return sorted(sites, key=lambda call: (call.lineno, call.col_offset))


def enclosing_func_of(tree: ast.Module, target: ast.AST) -> str | None:
    """Имя внешней функции данного узла (или None — на уровне модуля)."""

    def visit(node: ast.AST, current: str | None) -> str | None:
        if node is target:
            return current
        if isinstance(node, ast.FunctionDef):
            current = node.name
        for child in ast.iter_child_nodes(node):
            result = visit(child, current)
            if result is not None:
                return result
        return None

    return visit(tree, None)


def make_triplet(
    directory: Path,
    stamp: str = STAMP,
    payload: bytes = b"cipher-only-bytes-not-a-key",
) -> dict[str, object]:
    """Тройка без `gpg`: шифртекст — произвольные байты, спутники — честные относительно них.

    Не подделка, а свойство: `verify` по построению не знает ни фразы, ни формата шифртекста,
    и проверяет только согласованность трёх счётов.
    """
    cipher = directory / f"{stamp}{kc.CIPHER_SUFFIX}"
    cipher.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    (directory / f"{stamp}{kc.SHA_SUFFIX}").write_text(
        f"{digest}  {stamp}{kc.CIPHER_SUFFIX}\n", encoding="utf-8", newline="\n"
    )
    manifest: dict[str, object] = {
        "meta_version": kc.META_VERSION,
        "artifact": f"{stamp}{kc.CIPHER_SUFFIX}",
        "created_utc": "2026-01-01T00:00:00Z",
        "source_path": "/etc/tbot/keys/kek.json",
        "source_bytes": 37,
        "source_sha256": "a" * 64,
        "cipher_bytes": len(payload),
        "cipher_sha256": digest,
        "gpg_cipher_algo": kc.GPG_CIPHER_ALGO,
        "gpg_version": "gpg (GnuPG) 2.4.9",
        "key_format_version": 1,
        "key_active_version": 1,
        "key_versions": [1],
    }
    (directory / f"{stamp}{kc.META_SUFFIX}").write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def carrier_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "carrier"
    directory.mkdir(parents=True)
    return directory


# ─── закрытые перечни: инструменты, коды, вердикты, слова ───────────────────────────────────


def test_инструменты_заперты_и_парсер_не_принимает_позиционных_аргументов() -> None:
    assert kc.TOOLS == ("copy", "verify", "lift")
    assert set(kc.REFUSAL_VERDICT_BY_TOOL) == set(kc.TOOLS)
    assert set(kc.REFUSAL_VERDICT_BY_TOOL.values()) <= set(kc.ALL_VERDICTS)
    parser = func("build_parser")
    for call in ast.walk(parser):
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "add_argument"
        ):
            for arg in call.args:
                assert isinstance(
                    arg, ast.Constant
                ), "у программы нет позиционных аргументов: каждый флаг — именованный"
                assert str(arg.value).startswith(
                    "--"
                ), "у программы нет позиционных аргументов: каждый флаг — именованный"


def test_коды_возврата_общий_закрытый_набор_и_нового_поколения_нет() -> None:
    assert (kc.EXIT_OK, kc.EXIT_USAGE, kc.EXIT_ALERT, kc.EXIT_UNEXPECTED) == (0, 2, 3, 4)
    # те же объекты, что у программ носителей копий: второго набора кодов у репозитория нет
    for name in ("EXIT_OK", "EXIT_USAGE", "EXIT_ALERT", "EXIT_UNEXPECTED"):
        assert getattr(kc, name) is getattr(backup_catalog, name)
    own = [
        target.id
        for node in TREE.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name) and target.id.startswith("EXIT_")
    ]
    assert own == [], "модуль не определяет собственных кодов возврата"


def test_перечни_вердиктов_не_пересекаются_а_объединение_полное() -> None:
    assert kc.COPY_VERDICTS == ("KEK_COPY_OK", "KEK_COPY_REFUSED", "KEK_COPY_UNMEASURED")
    assert kc.VERIFY_VERDICTS == (
        "KEK_TRIPLET_OK",
        "KEK_TRIPLET_BROKEN",
        "KEK_TRIPLET_UNMEASURED",
    )
    assert kc.LIFT_VERDICTS == (
        "KEK_LIFT_MATCHED",
        "KEK_LIFT_DIFFERS",
        "KEK_LIFT_REFUSED",
        "KEK_LIFT_UNMEASURED",
    )
    combined = [*kc.COPY_VERDICTS, *kc.VERIFY_VERDICTS, *kc.LIFT_VERDICTS]
    assert tuple(combined) == kc.ALL_VERDICTS
    assert len(set(combined)) == len(combined), "вердикты разных инструментов не пересекаются"
    # «копия не создана», «свёрка не исполнена» и «поднятие не исполнено» — разные утверждения
    assert len({kc.KEK_COPY_UNMEASURED, kc.KEK_TRIPLET_UNMEASURED, kc.KEK_LIFT_UNMEASURED}) == 3


def test_каждое_слово_отказа_используется_а_не_только_объявлено() -> None:
    word_groups = {
        "DIR": kc.DIR_REFUSAL_WORDS,
        "SRC": kc.SRC_REFUSAL_WORDS,
        "PHRASE": kc.PHRASE_REFUSAL_WORDS,
    }
    seen: set[str] = set()
    for group in word_groups.values():
        seen.update(group)
    assert len(seen) == sum(
        len(group) for group in word_groups.values()
    ), "перечни слов отказа не пересекаются"
    constant_names: dict[str, str] = {}
    for stmt in TREE.body:
        targets: list[ast.Name] = []
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign):
            targets = [t for t in stmt.targets if isinstance(t, ast.Name)]
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            targets = [stmt.target]
            value = stmt.value
        if (
            value is not None
            and isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value in seen
        ):
            for target in targets:
                constant_names[target.id] = value.value
    assert len(constant_names) >= len(seen)
    assert (
        set(constant_names.values()) == seen
    ), "каждому слову перечня соответствует именная константа"
    loads: dict[str, int] = {}
    for node in ast.walk(TREE):
        if isinstance(node, ast.Name):
            loads[node.id] = loads.get(node.id, 0) + 1
    for name, word in constant_names.items():
        assert (
            loads.get(name, 0) >= 1
        ), f"константа {name} ({word}) объявлена и не применяется — снятая ветвь отказа молчит"


def test_подписи_отказа_фразы_замкнуты_и_нижнего_регистра_не_теряют() -> None:
    assert kc.PHRASE_FAILURE_MARKS == ("bad passphrase", "missing passphrase", "bad session key")
    assert kc.stderr_is_phrase_failure("gpg: BAD PASSPHRASE supplied") is True
    assert (
        kc.stderr_is_phrase_failure("can't connect to the gpg-agent: General error") is False
    ), "несостоявшийся агент неотличим от отказа фразы — а действия оператора разные"
    assert kc.stderr_is_phrase_failure("") is False


# ─── вызов `gpg`: ни одного абсолютного пути, ни `--output`, фраза только файлом ─────────────


def test_у_расшифрования_нет_вывода_в_файл_и_фраза_только_файлом() -> None:
    argv_strings = {
        element.value
        for node in ast.walk(TREE)
        if isinstance(node, ast.List)
        for element in node.elts
        if isinstance(element, ast.Constant) and isinstance(element.value, str)
    }
    assert (
        "--output" not in argv_strings
    ), "ни в одной сборке argv нет вывода в файл: открытый поток течёт только трубой"
    flags = {value for value in argv_strings if value.startswith("--passphrase")}
    assert flags == {
        "--passphrase-file"
    }, "значение фразы не имеет права появляться в argv: только --passphrase-file"
    assert string_constants(func("decrypt_outcome")).count("--decrypt") == 1


def test_в_argv_дочернего_процесса_нет_ни_одного_абсолютного_пути(tmp_path: Path) -> None:
    kit = kc.GpgKit(tmp_path, "gpg", "фраза пробы")
    try:
        command = kit.base_command()
        assert command[1:] == [
            "--batch",
            "--no-tty",
            "--lock-never",
            "--homedir",
            ".",
            "--pinentry-mode",
            "loopback",
            "--passphrase-file",
            "phrase",
        ], (
            "набор флагов один на copy и lift; относительные `--homedir .` и имя файла фразы — "
            "измеренная совместимость с msys-сборкой gpg (ADR-096 п. 8)"
        )
        for element in command:
            assert not Path(element).is_absolute()
            assert "\\" not in element
            assert not re.match(r"^[A-Za-z]:", element)
    finally:
        kit.dispose()


def test_файл_фразы_создан_исключением_с_режимом_и_затёрт_до_снятия(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kit = kc.GpgKit(tmp_path, "gpg", "фраза пробы")
    try:
        assert kit.phrase_file.read_bytes() == "фраза пробы".encode(), (
            "байты файла фразы без завершающего перевода строки — идентичность байтов "
            "часть круговой сверки"
        )
        names: set[str | None] = set()
        modes: set[object] = set()
        opened = [
            call
            for call in ast.walk(classdef("GpgKit"))
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "open"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "os"
        ]
        assert opened, "файл фразы создаётся os.open"
        for call in opened:
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr == "open"
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id == "os"
            ):
                names.update(getattr(argument, "attr", None) for argument in ast.walk(call.args[1]))
                modes.update(
                    argument.value
                    for argument in ast.walk(call)
                    if isinstance(argument, ast.Constant) and argument.value == 0o600
                )
        assert opened, "файл фразы создаётся os.open"
        assert {"O_WRONLY", "O_CREAT", "O_EXCL"} <= names
        assert modes, "режим 0600 — литералом в месте создания"

        real_unlink = pathlib.Path.unlink
        seen: dict[str, bytes] = {}

        def spy(self: pathlib.Path, missing_ok: bool = False) -> None:
            seen[str(self)] = self.read_bytes()
            real_unlink(self, missing_ok=missing_ok)

        monkeypatch.setattr(pathlib.Path, "unlink", spy)
        kit.shred_phrase()
        content = seen[str(kit.phrase_file)]
        assert content != b"", "порядка «затирание до снятия» без нарушения порядка не видно"
        assert content == b"\0" * len(
            content
        ), "порядка «затирание до снятия» без нарушения порядка не видно"
        assert not kit.phrase_file.exists()
    finally:
        kit.dispose()


def test_порядок_утилизации_прогона_сначала_фраза_потом_агент_потом_каталог() -> None:
    body = func("dispose").body
    order = [
        attr
        for statement in body
        for attr in (
            [
                call.func.attr
                for call in ast.walk(statement)
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
            ]
        )
        if attr in {"shred_phrase", "_kill_agent", "rmtree"}
    ]
    assert order == ["shred_phrase", "_kill_agent", "rmtree"], (
        "агент обязан быть снят до удаления домашнего каталога: после rmtree снимать "
        "нечем — путь homedir потерян (ADR-096 п. 8)"
    )
    killer = func("_kill_agent")
    assert "which" in call_names(
        killer
    ), "путь gpgconf ищется по факту наличия, а не по имени бинарника"
    waits = [
        call
        for call in ast.walk(killer)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "wait"
    ]
    assert waits, "ожидание обязано быть, а не висеть"
    keywords = {kw.arg for wait in waits for kw in wait.keywords}
    assert "timeout" in keywords, "ожидание агента ограничено потолком GPG_WAIT_SECONDS"
    assert isinstance(kc.GPG_WAIT_SECONDS, float)
    assert kc.GPG_WAIT_SECONDS > 0


# ─── два места записи: короткий temp для gpg и `.part` в каталоге носителя ──────────────────


def test_домашний_каталог_гпг_в_системном_temp_а_не_внутри_носителя() -> None:
    # находка среза (ADR-096 п. 8): сокет S.gpg-agent внутри homedir, предел длины пути
    # ~108 знаков; вложенный temp внутри каталога копии выходил за него (замеры 107/117)
    for name in ("run_copy", "run_lift"):
        node = func(name)
        kits = [
            call
            for call in ast.walk(node)
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "GpgKit"
        ]
        assert kits, f"{name} обязан заводить GpgKit"
        for call in kits:
            assert isinstance(
                call.args[0], ast.Constant
            ), f"{name}: домашний каталог gpg заводится в системном temp (первый аргумент None)"
            assert (
                call.args[0].value is None
            ), f"{name}: домашний каталог gpg заводится в системном temp (первый аргумент None)"
        assert not call_sites(node, "mkdtemp"), (
            f"{name}: временный каталог внутри каталога носителя вернёт красноту CI — "
            "длину пути сокета агента этот носитель не гарантирует"
        )
    init = next(
        node
        for node in classdef("GpgKit").body
        if isinstance(node, ast.FunctionDef) and node.name == "__init__"
    )
    annotations = {arg.arg: arg.annotation for arg in init.args.args if arg.arg == "parent"}
    annotation = annotations["parent"]
    assert annotation is not None
    optional = isinstance(annotation, ast.Subscript) or (
        isinstance(annotation, ast.BinOp)
        and isinstance(annotation.right, ast.Constant)
        and annotation.right.value is None
    )
    assert optional, "parent обязан быть опциональным: по умолчанию — системный temp"


def test_файлы_копии_пишутся_в_каталог_носителя_парой_part_и_replace() -> None:
    copy = func("run_copy")
    assert ".part" in string_constants(copy), (
        "публикация тройки — временное имя в том же каталоге: межраздельное переименование "
        "в системный temp отказало бы EXDEV на площадке (ADR-096 п. 8)"
    )
    assert call_sites(copy, "replace"), "перенос в финальное имя — os.replace того же каталога"
    for name in ("write_bytes_atomic", "write_text_atomic"):
        assert call_sites(func(name), "replace"), f"{name} обязан публиковать переименованием"
    assert any(
        kw.arg == "newline"
        for call in ast.walk(func("write_text_atomic"))
        if isinstance(call, ast.Call)
        for kw in call.keywords
    ), "спутники пишутся newline='\\n' — иначе байты сверки расходятся по платформам (ADR-089)"


# ─── ничего лишнего не удаляется ─────────────────────────────────────────────────────────────


def test_удаление_только_объявленное() -> None:
    rmtree_sites = [
        (node, enclosing_func_of(TREE, node))
        for node in ast.walk(TREE)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "rmtree"
    ]
    assert (
        rmtree_sites
    ), "снятие каталогов — только GpgKit.dispose над собственным временным каталогом"
    assert all(
        where == "dispose" for _, where in rmtree_sites
    ), "снятие каталогов — только GpgKit.dispose над собственным временным каталогом"
    unlink_sites = {
        where
        for node, where in (
            (node, enclosing_func_of(TREE, node))
            for node in ast.walk(TREE)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "unlink"
        )
    }
    assert unlink_sites <= {"shred_phrase", "run_copy"}, (
        "снятие файлов — только файл фразы и собственные .part прогона; чужие имена "
        "не удаляются (приём ADR-085)"
    )
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "remove"
        for node in ast.walk(TREE)
    ), "os.remove у модуля нет"


# ─── verify: три независимых счёта и закрытая грамматика спутников ──────────────────────────


def test_verify_не_умеет_ни_фразы_ни_гпг_вовсе() -> None:
    for name in ("verify_one", "run_verify"):
        forbidden = {
            "read_phrase",
            "_read_phrase_line",
            "GpgKit",
            "decrypt_outcome",
            "gpg_binary",
            "gpg_version",
            "Popen",
            "run",
        } & call_names(func(name))
        assert not forbidden, f"{name} не должен касаться фразы и дочерних процессов: {forbidden}"


def test_три_счёта_шифртекста_расходятся_названными_парами(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    verdict, detail = kc.verify_one(directory, STAMP)
    assert verdict == kc.KEK_TRIPLET_OK, detail

    # счёт 1: сам файл против чек-суммы
    (directory / f"{STAMP}{kc.CIPHER_SUFFIX}").write_bytes(b"swapped-cipher-bytes")
    verdict, detail = kc.verify_one(directory, STAMP)
    assert verdict == kc.KEK_TRIPLET_BROKEN
    assert kc.SHA_DIFFERS in detail, "подмена файла обязаны покраснить в обоих записанных счётах"
    assert (
        kc.META_CIPHER_SHA_DIFFERS in detail
    ), "подмена файла обязаны покраснить в обоих записанных счётах"

    # счёт 2: чек-сумма сама по себе
    make_triplet(directory)
    (directory / f"{STAMP}{kc.SHA_SUFFIX}").write_text(
        f"{'0' * 64}  {STAMP}{kc.CIPHER_SUFFIX}\n", encoding="utf-8", newline="\n"
    )
    verdict, detail = kc.verify_one(directory, STAMP)
    assert detail.count(kc.SHA_DIFFERS) == 1
    assert kc.META_CIPHER_SHA_DIFFERS not in detail

    # счёт 3: манифест сам по себе
    make_triplet(directory)
    meta = directory / f"{STAMP}{kc.META_SUFFIX}"
    manifest = json.loads(meta.read_text(encoding="utf-8"))
    manifest["cipher_sha256"] = "0" * 64
    meta.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    verdict, detail = kc.verify_one(directory, STAMP)
    assert kc.META_CIPHER_SHA_DIFFERS in detail
    assert kc.SHA_DIFFERS not in detail

    # размер из манифеста против фактического
    make_triplet(directory)
    meta = directory / f"{STAMP}{kc.META_SUFFIX}"
    manifest = json.loads(meta.read_text(encoding="utf-8"))
    manifest["cipher_bytes"] = int(manifest["cipher_bytes"]) + 1
    meta.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    verdict, detail = kc.verify_one(directory, STAMP)
    assert kc.META_BYTES_DIFFERS in detail

    # имя artifact из манифеста против файла
    make_triplet(directory)
    meta = directory / f"{STAMP}{kc.META_SUFFIX}"
    manifest = json.loads(meta.read_text(encoding="utf-8"))
    manifest["artifact"] = "kek-20991231T235959Z.gpg"
    meta.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    verdict, detail = kc.verify_one(directory, STAMP)
    assert kc.META_ARTIFACT_DIFFERS in detail


def test_спутники_разбираются_по_закрытой_грамматике(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}{kc.SHA_SUFFIX}").unlink()
    verdict, detail = kc.verify_one(directory, STAMP)
    assert (
        verdict == kc.KEK_TRIPLET_BROKEN
    ), "у красноты неполного набора своё слово, а не UNMEASURED"
    assert kc.COMPANION_MISSING in detail, "у красноты неполного набора своё слово, а не UNMEASURED"

    make_triplet(directory)
    (directory / f"{STAMP}{kc.SHA_SUFFIX}").write_text(
        "0" * 64 + " " + f"{STAMP}.gpg\n",
        encoding="utf-8",
        newline="\n",
    )
    verdict, detail = kc.verify_one(directory, STAMP)
    assert kc.SHA_FORM_BROKEN in detail, "строка с одним пробелом не совместима с sha256sum -c"

    for mutation, expectation in (
        ("extra_key", kc.META_FORM_BROKEN),
        ("missing_key", kc.META_FORM_BROKEN),
        ("bad_version", kc.META_FORM_BROKEN),
        ("bool_size", kc.META_FORM_BROKEN),
        ("bad_hex", kc.META_FORM_BROKEN),
        ("bool_versions", kc.META_FORM_BROKEN),
    ):
        directory = carrier_dir(tmp_path / mutation)
        manifest = make_triplet(directory)
        meta = directory / f"{STAMP}{kc.META_SUFFIX}"
        if mutation == "extra_key":
            manifest["хитрость"] = True
        elif mutation == "missing_key":
            del manifest["cipher_sha256"]
        elif mutation == "bad_version":
            manifest["meta_version"] = "kek-copy/0"
        elif mutation == "bool_size":
            manifest["source_bytes"] = True
        elif mutation == "bad_hex":
            manifest["source_sha256"] = "ZZ"
        elif mutation == "bool_versions":
            manifest["key_versions"] = [True]
        meta.write_text(
            json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        verdict, detail = kc.verify_one(directory, STAMP)
        assert verdict == kc.KEK_TRIPLET_BROKEN, mutation
        assert expectation in detail, mutation


def test_манифест_держит_закрытый_набор_из_тринадцати_ключей() -> None:
    assert kc.META_KEYS == (
        "meta_version",
        "artifact",
        "created_utc",
        "source_path",
        "source_bytes",
        "source_sha256",
        "cipher_bytes",
        "cipher_sha256",
        "gpg_cipher_algo",
        "gpg_version",
        "key_format_version",
        "key_active_version",
        "key_versions",
    )
    assert kc.META_VERSION == "kek-copy/1"
    assert kc.SOURCE_MAX_BYTES == 1_048_576
    assert kc.PHRASE_MAX_CHARS == 256
    assert kc.GPG_CIPHER_ALGO == "AES256"


# ─── грамматика имени и каталог копий ───────────────────────────────────────────────────────


def test_грамматика_метки_и_несуществующая_дата_отказывают_без_исключения(
    tmp_path: Path,
) -> None:
    assert kc.parse_stamp("kek-20261213T055154Z") == datetime(2026, 12, 13, 5, 51, 54, tzinfo=UTC)
    for broken in (
        "kek-2026-01",
        "kek-20261213T05515Z",
        "kek-20261213t055154Z",
        "kek20261213T055154Z",
        "kek-20261313T055154Z",  # месяц 13: форма цифр пройдена, календарной даты нет
        "kek-20261213T256154Z",
    ):
        assert kc.parse_stamp(broken) is None, broken
    directory = carrier_dir(tmp_path)
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory), "--name", broken])
    assert code == kc.EXIT_USAGE
    assert kc.NAME_FORM_BROKEN in text


def test_неполная_тройка_видно_а_чужие_имена_только_докладываются(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    (directory / f"{STAMP}{kc.CIPHER_SUFFIX}").write_bytes(b"x")
    (directory / "README.txt").write_text("чужое", encoding="utf-8")
    stamps, foreign = kc.discover_stamps(directory)
    assert stamps == [STAMP], "неполная тройка не исчезает молча"
    assert foreign == ["README.txt"]
    assert sorted(item.name for item in directory.iterdir()) == [
        "README.txt",
        f"{STAMP}{kc.CIPHER_SUFFIX}",
    ], "счётчик каталога ничего не трогает"


# ─── выходной каталог: семь слов достижимы, оба документа сверяются ──────────────────────────


def test_семь_отказов_каталога_достижимы_и_названы_своим_словом(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path / "out"
    cases: list[tuple[str, Path, bool, list[tuple[str, Path]]]] = [
        (kc.DIR_NOT_CREATED, tmp_path / "нет-такого", False, []),
        (kc.DIR_NOT_DIRECTORY, tmp_path / "файл", True, []),
        (kc.DIR_INSIDE_CLONE, ROOT / "deploy", True, []),
        (kc.DIR_INSIDE_KEYS, tmp_path / "keys", True, [("KEK_KEYS_DIR", tmp_path / "keys")]),
        (
            kc.DIR_INSIDE_SECRETS,
            tmp_path / "secrets",
            True,
            [("PRODUCTION_SECRETS_DIR", tmp_path / "secrets")],
        ),
        (
            kc.DIR_OVER_COPY_CARRIER,
            tmp_path / "carrier-inside",
            True,
            [("PRODUCTION_BACKUP_CARRIER_DIR", tmp_path / "carrier-inside")],
        ),
    ]
    (tmp_path / "файл").write_text("x", encoding="utf-8")
    for _, target, must_exist, _ in cases:
        if must_exist and not target.exists():
            target.mkdir()
    for word, target, must_exist, patches in cases:
        assert target.exists() == must_exist, f"подмена пути для {word} не соответствует случаю"
        for attribute, value in patches:
            monkeypatch.setattr(deploy_policy, attribute, value)
        code, text = run_main(["--tool", "verify", "--out-dir", str(target)])
        assert code == kc.EXIT_USAGE, (word, text)
        assert word in text, (word, text)
        others = [other for other in kc.DIR_REFUSAL_WORDS if other != word and other in text]
        assert not others, f"случай {word} назван чужими словами: {others}"

    real = tmp_path / "настоящий"
    real.mkdir()
    link = tmp_path / "ссылка"
    try:
        link.symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("на этой машине создание симлинков каталога требует отдельных прав")
    code, text = run_main(["--tool", "verify", "--out-dir", str(link)])
    assert code == kc.EXIT_USAGE
    assert kc.DIR_IS_SYMLINK in text
    assert len(kc.DIR_REFUSAL_WORDS) == 7


def test_таблица_ранбука_сверяется_с_константами_в_обе_стороны() -> None:
    runbook = RUNBOOK_PATH.read_text(encoding="utf-8")
    section = runbook.split("## 3.", 1)[1].split("## 4.", 1)[0]
    listed: list[str] = []
    for line in section.splitlines():
        stripped = line.strip()
        if stripped.startswith("| `"):
            token = stripped.split("`")[1]
            listed.append(token)
    assert listed == list(
        kc.DIR_REFUSAL_WORDS
    ), "ранбук §3 и закрытый перечень отказов обязаны сходиться составом и порядком"
    section6 = runbook.split("## 6.", 1)[1].split("## 7.", 1)[0]
    tokens = set(re.findall(r"`(KEK_[A-Z_]+)`", section6))
    assert (
        set(kc.ALL_VERDICTS) <= tokens
    ), f"раздел вердиктов ранбука не называет: {set(kc.ALL_VERDICTS) - tokens}"


def test_оформление_обязано_называть_найденную_физику() -> None:
    adr = ADR_PATH.read_text(encoding="utf-8")
    for marker in (
        "S.gpg-agent",
        "107",
        "117",
        "EXDEV",
        "scripts/kek_carrier.py",
        "docs/runbook/kek-offsite-copy.md",
        "GPG_WAIT_SECONDS",
        "keys_offline_only",
        "ADR-041",
        "ADR-085",
    ):
        assert marker in adr, f"ADR-096 не называет {marker!r} — оформление молчит о найденном"


# ─── инструменты: порядок слов и таблица «вердикт → код» ────────────────────────────────────


def test_lift_сверка_обязательно_до_фразы_и_до_расшифрования(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lift = func("run_lift")
    verify = call_sites(lift, "verify_one")
    phrase = call_sites(lift, "read_phrase")
    decrypt = call_sites(lift, "decrypt_outcome")
    assert verify
    assert phrase
    assert decrypt
    assert verify[0].lineno < phrase[0].lineno < decrypt[0].lineno, (
        "слова «носитель испорчен» и «фраза не та» — разные действия оператора: "
        "свёрка предшествует и фразе, и расшифрованию"
    )
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}{kc.META_SUFFIX}").write_text("{", encoding="utf-8")
    feed(
        monkeypatch, "\n"
    )  # пустая фраза: если бы фраза читалась до свёрки, краснота назвала бы её
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert code == kc.EXIT_ALERT
    assert kc.LIFT_NOT_VERIFIED in text
    assert kc.PHRASE_EMPTY not in text
    assert kc.PHRASE_TOO_LONG not in text


def test_фраза_предшествует_поиску_гпг_и_отделы_кодов_заперты(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)

    feed(monkeypatch, "\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert (
        code == kc.EXIT_USAGE
    ), "пустая фраза отказывает до поиска gpg: отказ по вводу оператора не зависит от окружения"
    assert (
        kc.PHRASE_EMPTY in text
    ), "пустая фраза отказывает до поиска gpg: отказ по вводу оператора не зависит от окружения"

    feed(monkeypatch, "фраза пробы\n")
    monkeypatch.setattr(kc, "gpg_binary", lambda: None)
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert code == kc.EXIT_UNEXPECTED
    assert kc.GPG_MISSING in text
    assert kc.KEK_LIFT_UNMEASURED in text

    empty = tmp_path / "пусто-каталог"
    empty.mkdir()
    code, text = run_main(["--tool", "verify", "--out-dir", str(empty)])
    assert code == kc.EXIT_USAGE
    assert kc.KEK_TRIPLET_UNMEASURED in text

    directory = carrier_dir(tmp_path / "битая")
    make_triplet(directory)
    (directory / f"{STAMP}{kc.SHA_SUFFIX}").write_text("мусор\n", encoding="utf-8", newline="\n")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == kc.EXIT_ALERT
    assert kc.KEK_TRIPLET_BROKEN in text

    def _иностранный_вердикт(*_args: object, **_kwargs: object) -> tuple[str, int]:
        return "НЕТ-ТАКОГО-ВЕРДИКТА", kc.EXIT_OK

    monkeypatch.setattr(kc, "run_verify", _иностранный_вердикт)
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == kc.EXIT_UNEXPECTED, "вердикт вне перечня не становится зелёным молча"
    assert "вне закрытого перечня" in text, "вердикт вне перечня не становится зелёным молча"


def test_копия_отказывает_на_битом_документе_и_не_печатает_значений(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    source = tmp_path / "kek.json"
    source.write_text(
        json.dumps(
            {
                "format_version": 1,
                "active_version": 1,
                "keys": [{"version": "не-число", "key": SENTINEL}],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    source.chmod(0o600)
    code, text = run_main(
        [
            "--tool",
            "copy",
            "--out-dir",
            str(directory),
            "--kek-file",
            str(source),
            "--expect-owner",
            "any",
        ]
    )
    assert code == kc.EXIT_ALERT
    assert kc.SRC_DOCUMENT_BROKEN in text
    assert SENTINEL not in text, "текст отказа не имеет права печатать содержимое keys[]"

    parsed = kc.parse_key_document(
        json.dumps(
            {
                "format_version": 1,
                "active_version": 2,
                "keys": [{"version": 1, "key": SENTINEL}, {"version": 2, "key": SENTINEL}],
            },
            ensure_ascii=False,
        ).encode("utf-8")
    )
    assert parsed == (1, 2, [1, 2])
    assert SENTINEL not in repr(parsed)


# ─── границы, измеренные на самой границе ────────────────────────────────────────────────────


def test_граница_источника_мерится_на_самой_границе(tmp_path: Path) -> None:
    base = {"format_version": 1, "active_version": 1, "keys": [{"version": 1, "key": "QUFB"}]}
    exact = json.dumps(base, ensure_ascii=False).encode("utf-8")
    exact += b" " * (kc.SOURCE_MAX_BYTES - len(exact))
    assert len(exact) == kc.SOURCE_MAX_BYTES
    path = tmp_path / "ровно.json"
    path.write_bytes(exact)
    assert len(kc.read_source(path)) == kc.SOURCE_MAX_BYTES

    over = tmp_path / "перебор.json"
    over.write_bytes(exact + b" ")
    with pytest.raises(kc.CarrierRefusal) as caught:
        kc.read_source(over)
    assert caught.value.word == kc.SRC_TOO_LARGE
    assert str(kc.SOURCE_MAX_BYTES) in caught.value.detail


def test_сравнение_длины_фразы_одна_точка_и_строго_больше() -> None:
    comparisons = [
        node
        for node in ast.walk(TREE)
        if isinstance(node, ast.Compare)
        and any(
            isinstance(operand, ast.Name) and operand.id == "PHRASE_MAX_CHARS"
            for operand in node.comparators
        )
    ]
    assert len(comparisons) == 1, "второй точки сравнения длины фразы быть не должно"
    assert isinstance(comparisons[0].ops[0], ast.Gt), "на самой границе фраза законна"
    line_reader = func("_read_phrase_line")
    empty = [
        node
        for node in ast.walk(line_reader)
        if isinstance(node, ast.Compare)
        and any(
            isinstance(operand, ast.Constant) and operand.value == ""
            for operand in [node.left, *node.comparators]
        )
    ]
    assert empty, "пустая строка — одно слово, длинная — другое: порядок ветвей часть правила"
    assert (
        empty[0].lineno < comparisons[0].lineno
    ), "пустая строка — одно слово, длинная — другое: порядок ветвей часть правила"
