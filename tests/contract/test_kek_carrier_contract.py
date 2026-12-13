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


# ─── закрытия находок матрицы подмен `ADR-096` R2: маркеры ветвей, счётчики, argv ─────────────


def _normalized(expr: ast.expr) -> str:
    """Одинаковое начертание разбираемого условия: скобки из unparse убраны намеренно.

    `ast.unparse` расставляет лишние скобки по версиезависимым правилам; сравнение идёт по
    начертанию без скобок, чтобы один и тот же носитель не давал расхождения на разных
    интерпретаторах (CI Linux и dev-машина).
    """
    return ast.unparse(expr).replace("(", "").replace(")", "")


EXPRESSIONS: Final = {_normalized(node) for node in ast.walk(TREE) if isinstance(node, ast.expr)}


def _normalized_mark(mark: str) -> str:
    """Маркер пишется со скобками для читаемости, а сверяется в той же норме, что и дерево."""
    return mark.replace("(", "").replace(")", "")


#: Условия ветвей носителя, которые гейт обязан видеть разобранными: снятие или ослабление
#: любого из них красит голову, даже если поведенческая проба на подменённом дереве остаётся
#: зелёной. Каждая строка — одно условие одной ветви; закрытый перечень запечатан числом.
BRANCH_MARKS_096: Final[tuple[str, ...]] = (
    "not isinstance(format_version, int) or isinstance(format_version, bool) or not isinstance(active_version, int) or isinstance(active_version, bool) or not isinstance(keys, list) or not keys",
    "not isinstance(entry, dict) or not isinstance(entry.get('version'), int) or isinstance(entry.get('version'), bool)",
    "not isinstance(data['artifact'], str) or not isinstance(data['source_path'], str)",
    "not isinstance(data[key], int) or isinstance(data[key], bool) or cast(int, data[key]) < 0",
    "not isinstance(data[key], str) or not DIGEST_RE.match(cast(str, data[key]))",
    "not isinstance(versions, list) or not all(isinstance(item, int) and not isinstance(item, bool) for item in versions)",
    "not isinstance(data, dict)",
    "missing or extra",
    "data['meta_version'] != META_VERSION",
    "item.name.startswith(TEMP_PREFIX)",
    "not item.is_file()",
    "base and parse_stamp(base) is not None",
    "not directory.exists()",
    "directory.is_symlink()",
    "not directory.is_dir()",
    "resolved == clone_root or clone_root in resolved.parents",
    "resolved == keys_dir or keys_dir in resolved.parents",
    "resolved == secrets_dir or secrets_dir in resolved.parents",
    "resolved == carrier or carrier in resolved.parents",
    "path.stat().st_size > SOURCE_MAX_BYTES",
    "process.stdout is None or process.stderr is None or process.stdin is None",
    "gpgconf is None",
    "len(stamps) > 1",
    "cipher_count == 0",
    "roundtrip.lifted is None or roundtrip.lifted[0] != source_hex or roundtrip.lifted[1] != len(data)",
    "os.name == 'posix'",
    "outcome.lifted is None",
    "outcome.lifted[0] != str(manifest['source_sha256'])",
    "outcome.lifted[1] != int(cast(int, manifest['source_bytes']))",
    "any(path.exists() for path in final_paths)",
    "path.exists()",
    "encryption.returncode != 0",
    "cipher_bytes == b''",
    "published_verdict != KEK_TRIPLET_OK",
    "verify_verdict != KEK_TRIPLET_OK",
    "binary is None",
    "code != 0",
    "len(lines) != 1",
    "raw == ''",
    "line == ''",
    "len(line) > PHRASE_MAX_CHARS",
    "first != second",
    "sys.stdin.isatty()",
    "verdict not in ALL_VERDICTS",
    "refusal.word in DIR_REFUSAL_WORDS + PHRASE_REFUSAL_WORDS + NAME_FORM_BROKEN,",
    "tool == TOOL_COPY",
    "line.strip()[:300]",
    "parse_stamp(name) is None",
    "name not in stamps",
    "not stamps",
    "name is not None",
    "args.expect_owner is not None",
    "sys.exit(main())",
)
MIN_BRANCH_MARKS_096: Final = 53


def test_ветви_носителя_заперты_разобранными_маркерами() -> None:
    """Снятая или ослабленная ветвь красит CI даже без поведенческой пробы на ней."""
    missing = [
        _normalized_mark(mark)
        for mark in BRANCH_MARKS_096
        if _normalized_mark(mark) not in EXPRESSIONS
    ]
    assert not missing, f"условия ветвей пропали из дерева: {missing}"
    assert (
        len(BRANCH_MARKS_096) == MIN_BRANCH_MARKS_096
    ), "закрытый перечень маркеров ветвей: число заперто; новый маркер — вместе с числом"


def _itog_writes(function_name: str) -> list[ast.Call]:
    node = func(function_name)
    return [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "write"
        and call.args
        and "ИТОГ " in ast.unparse(call.args[0])
    ]


def test_итоговых_строк_ровно_столько_сколько_ветвей_и_ни_одной_вне_своих_функций() -> None:
    """Каждая ветвь обязана печатать свою строку `ИТОГ`; снятая строка — красная голова."""
    counts = {
        name: len(_itog_writes(name)) for name in ("run_copy", "run_verify", "run_lift", "main")
    }
    assert counts == {"run_copy": 14, "run_verify": 4, "run_lift": 10, "main": 2}, counts
    stray: list[str] = []
    for call in ast.walk(TREE):
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "write"
            and call.args
            and "ИТОГ " in ast.unparse(call.args[0])
            and enclosing_func_of(TREE, call) not in ("run_copy", "run_verify", "run_lift", "main")
        ):
            stray.append(ast.unparse(call)[:60])
    assert not stray, f"строка `ИТОГ` вне четырёх инструментов: {stray}"


#: Значения слов и вердиктов — литералы, а не имена констант: подмена значения константы
#: на другое запертое значениеLeave перечни согласованными и поведенческие строки зелёными.
WORD_VALUES_096: Final[dict[str, str]] = {
    # вердикты
    "KEK_COPY_OK": "KEK_COPY_OK",
    "KEK_COPY_REFUSED": "KEK_COPY_REFUSED",
    "KEK_COPY_UNMEASURED": "KEK_COPY_UNMEASURED",
    "KEK_TRIPLET_OK": "KEK_TRIPLET_OK",
    "KEK_TRIPLET_BROKEN": "KEK_TRIPLET_BROKEN",
    "KEK_TRIPLET_UNMEASURED": "KEK_TRIPLET_UNMEASURED",
    "KEK_LIFT_MATCHED": "KEK_LIFT_MATCHED",
    "KEK_LIFT_DIFFERS": "KEK_LIFT_DIFFERS",
    "KEK_LIFT_REFUSED": "KEK_LIFT_REFUSED",
    "KEK_LIFT_UNMEASURED": "KEK_LIFT_UNMEASURED",
    # каталог
    "DIR_NOT_CREATED": "каталог_не_создан",
    "DIR_NOT_DIRECTORY": "не_каталог",
    "DIR_IS_SYMLINK": "симлинк_каталога",
    "DIR_INSIDE_CLONE": "внутри_клона",
    "DIR_INSIDE_KEYS": "внутри_каталога_ключей",
    "DIR_INSIDE_SECRETS": "внутри_каталога_секретов",
    "DIR_OVER_COPY_CARRIER": "поверх_перечня_копий",
    # источник
    "SRC_UNREADABLE": "источник_не_читается",
    "SRC_DOCUMENT_BROKEN": "документ_источника_не_разбирается",
    "SRC_TOO_LARGE": "источник_больше_границы",
    "SRC_KEK_DEFECT": "права_источника_с_дефектом",
    # фраза
    "PHRASE_EMPTY": "фраза_пуста",
    "PHRASE_TOO_LONG": "фраза_длиннее_границы",
    "PHRASE_MISMATCH": "фразы_не_совпали",
    "PHRASE_STDIN_UNREADABLE": "stdin_не_читается",
    # переносчик
    "GPG_MISSING": "gpg_не_найден",
    "COPY_EXISTS": "копия_с_таким_именем_уже_есть",
    "ENCRYPT_FAILED": "шифрование_не_состоялось",
    "CIPHER_EMPTY": "шифртекст_пуст",
    "ROUNDTRIP_DIFFERS": "круговая_сверка_разошлась",
    "PUBLISH_FAILED": "публикация_не_состоялась",
    "PUBLISH_NOT_MATCHED": "опубликованная_копия_не_сверилась",
    # сверка и читатели
    "NAME_FORM_BROKEN": "имя_не_по_грамматике",
    "COMPANION_MISSING": "сопутствующий_файл_отсутствует",
    "COMPANION_UNREADABLE": "сопутствующий_файл_не_читается",
    "CIPHER_UNREADABLE": "шифртекст_не_читается",
    "SHA_FORM_BROKEN": "чек_сумма_не_по_форме",
    "SHA_DIFFERS": "чек_сумма_разошлась",
    "META_UNREADABLE": "манифест_не_читается",
    "META_FORM_BROKEN": "манифест_не_разбирается",
    "META_CIPHER_SHA_DIFFERS": "отпечаток_манифеста_с_файлом_разошёлся",
    "META_BYTES_DIFFERS": "размер_манифеста_с_файлом_разошёлся",
    "META_ARTIFACT_DIFFERS": "имя_из_манифеста_с_файлом_разошлось",
    # поднятие
    "LIFT_NOT_NAMED": "поднятие_не_названо",
    "LIFT_NOT_VERIFIED": "копия_не_сверена",
    "LIFT_PHRASE_REJECTED": "фраза_отклонена",
    "LIFT_DECRYPT_FAILED": "расшифрование_не_состоялось",
    "LIFT_DIGEST_DIFFERS": "отпечаток_поднятия_разошёлся",
    "LIFT_SIZE_DIFFERS": "размер_поднятия_разошёлся",
    # форма манифеста
    "META_VERSION": "kek-copy/1",
}


def test_значения_слов_вердиктов_и_форма_манифеста_заперты_литералами() -> None:
    """Подмена значения константы другим запертым значением красна: таблица полна."""
    values: list[str] = []
    for name, value in WORD_VALUES_096.items():
        assert getattr(kc, name) == value, name
        values.append(value)
    assert len(set(values)) == len(values), "значения слов обязаны быть попарно различны"
    for group in (
        kc.COPY_VERDICTS,
        kc.VERIFY_VERDICTS,
        kc.LIFT_VERDICTS,
        kc.DIR_REFUSAL_WORDS,
        kc.SRC_REFUSAL_WORDS,
        kc.PHRASE_REFUSAL_WORDS,
    ):
        for value in group:
            assert value in values, f"слово {value!r} вне таблицы запертых значений"


def test_перечни_слов_каталога_источника_и_фразы_свёрнуты_литеральными_кортежами() -> None:
    assert kc.DIR_REFUSAL_WORDS == (
        "каталог_не_создан",
        "не_каталог",
        "симлинк_каталога",
        "внутри_клона",
        "внутри_каталога_ключей",
        "внутри_каталога_секретов",
        "поверх_перечня_копий",
    )
    assert kc.SRC_REFUSAL_WORDS == (
        "источник_не_читается",
        "документ_источника_не_разбирается",
        "источник_больше_границы",
        "права_источника_с_дефектом",
    )
    assert kc.PHRASE_REFUSAL_WORDS == (
        "фраза_пуста",
        "фраза_длиннее_границы",
        "фразы_не_совпали",
        "stdin_не_читается",
    )


def test_числа_носителя_заперты_литералами_объявлений() -> None:
    wanted = {"GPG_WAIT_SECONDS": 15.0, "HASH_CHUNK_BYTES": 65536}
    found: dict[str, object] = {}
    for node in ast.walk(TREE):
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id in wanted
            and isinstance(node.value, ast.Constant)
        ):
            found[node.target.id] = node.value.value
    assert found == wanted, (
        "числа ожидания gpg и размера чанка хэша — литералы объявления; "
        "выведенное или сдвинутое число красит голову"
    )


def _subprocess_calls(attribute: str, keyword: str | None = None) -> list[ast.Call]:
    out: list[ast.Call] = []
    for node in ast.walk(TREE):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == attribute
            and node.args
            and isinstance(node.args[0], ast.List | ast.Tuple)
            and (keyword is None or any(k.arg == keyword for k in node.keywords))
        ):
            out.append(node)
    return out


def argv_elts(call: ast.Call) -> list[ast.expr]:
    """Список аргументов команды дочернего процесса с сужением типа в одном месте."""
    argv = call.args[0]
    assert isinstance(argv, ast.List | ast.Tuple)
    return list(argv.elts)


def test_наборы_аргументов_гпг_заперты_целиком_а_не_подстрокой() -> None:
    """У утилизации и шифрования — запертый argv: снятый флаг красен, даже когда gpg проходит."""
    encrypt = _subprocess_calls("run", keyword="input")
    assert len(encrypt) == 1, "шифрование — единственный вызов с каналом stdin"
    argv = argv_elts(encrypt[0])
    assert isinstance(argv[0], ast.Starred), "прежний набор флагов — единственный источник"
    assert [ast.unparse(item) for item in argv[1:]] == [
        "'--symmetric'",
        "f'--cipher-algo={GPG_CIPHER_ALGO}'",
        "'-'",
    ]

    version_calls = [
        call
        for call in _subprocess_calls("run")
        if [ast.unparse(e) for e in argv_elts(call)][-1] == "'--version'"
    ]
    assert len(version_calls) == 1

    decrypt = _subprocess_calls("Popen", keyword="stdin")
    assert len(decrypt) == 1
    assert [ast.unparse(e) for e in argv_elts(decrypt[0])] == [
        "*kit.base_command()",
        "'--decrypt'",
    ]
    kill = [
        call
        for call in _subprocess_calls("Popen")
        if ast.unparse(argv_elts(call)[-1]) == "'gpg-agent'"
    ]
    assert len(kill) == 1
    assert [ast.unparse(e) for e in argv_elts(kill[0])] == [
        "gpgconf",
        "'--homedir'",
        "'.'",
        "'--kill'",
        "'gpg-agent'",
    ], "утилитарный вызов обязан называть, кого именно он снимает"


def test_базовый_набор_флагов_гпг_замкнут_по_составу_и_порядку() -> None:
    node = func("base_command")
    lists = [n for n in ast.walk(node) if isinstance(n, ast.List)]
    assert len(lists) == 1, "один закрытый список флагов на обе операции"
    assert [ast.unparse(e) for e in lists[0].elts] == [
        "self.binary",
        "'--batch'",
        "'--no-tty'",
        "'--lock-never'",
        "'--homedir'",
        "'.'",
        "'--pinentry-mode'",
        "'loopback'",
        "'--passphrase-file'",
        "self.phrase_file.name",
    ]


#: Слова, которые отчёт обязан печатать вызовом `write` именно этим именем: подмена слова
#: в строке отчёта (подстановка соседнего запертого слова) остаётся зелёной по поведению,
#: но краснеет здесь — у отчёта оператора слова различимы.
REPORT_WORDS_096: Final[tuple[str, ...]] = (
    "GPG_MISSING",
    "COPY_EXISTS",
    "ENCRYPT_FAILED",
    "CIPHER_EMPTY",
    "ROUNDTRIP_DIFFERS",
    "PUBLISH_FAILED",
    "PUBLISH_NOT_MATCHED",
    "LIFT_NOT_NAMED",
    "LIFT_NOT_VERIFIED",
    "LIFT_PHRASE_REJECTED",
    "LIFT_DECRYPT_FAILED",
    "LIFT_NOT_MATCHED_PLACEHOLDER",
)


def test_слова_отчёта_пишутся_в_отчёт_по_имени_а_не_прозой() -> None:
    writes = [
        call
        for call in ast.walk(TREE)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "write"
    ]
    for name in REPORT_WORDS_096[:-1]:
        assert any(
            any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(call)) for call in writes
        ), f"слово {name} обязано печататься в отчёт в явном виде"
    for name in ("LIFT_DIGEST_DIFFERS", "LIFT_SIZE_DIFFERS"):
        appends = [
            call
            for call in ast.walk(TREE)
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "append"
            and any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(call))
        ]
        assert appends, f"находка поднятия {name} обязано выставляться в ленту находок явно"


#: Контрольные вызовы носителя: снятие самого вызова не меняет наблюдаемого поведения
#: на машине прогонщика (долговечность записи, каналы процессов, режим файла, место вызова
#: стража каталога), и только реестр вызовов делает снятие видимым. Приём — тот же, что
#: `DATASET_GUARD_CALLS` у `ADR-089` и стеки аргументов gpg выше. Каждая пара —
#: (функция, вызов как написан); закрытый перечень запечатан числом.
CALL_MARKS_096: Final[tuple[tuple[str, str], ...]] = (
    ("shred_phrase", "handle.flush()"),
    ("shred_phrase", "os.fsync(handle.fileno())"),
    ("write_bytes_atomic", "handle.flush()"),
    ("write_bytes_atomic", "os.fsync(handle.fileno())"),
    ("write_text_atomic", "handle.flush()"),
    ("write_text_atomic", "os.fsync(handle.fileno())"),
    ("decrypt_outcome", "process.stdin.close()"),
    ("decrypt_outcome", "process.stdout.close()"),
    ("run_copy", "check_out_dir(directory)"),
    ("run_verify", "check_out_dir(directory)"),
    ("run_lift", "check_out_dir(directory)"),
    # число режима опубликованного шифртекста — часть маркера: `0o600` в десятичной
    # норме `ast.unparse` — это 384, и сдвиг `0o600 → 0o644` (ряд `N010`) выносит вызов
    # из перечня: мировое чтение красит голову даже на машине без POSIX-бита прав
    ("run_copy", "final_paths[0].chmod(384)"),
)
MIN_CALL_MARKS_096: Final = 12


def test_контролируемые_вызовы_стоят_в_своих_функциях() -> None:
    """Снятый или переписанный вызов контроля красен без поведенческой пробы."""
    missing: list[str] = []
    for function_name, mark in CALL_MARKS_096:
        node = func(function_name)
        printed = [ast.unparse(n) for n in ast.walk(node) if isinstance(n, ast.Call)]
        if mark not in printed:
            missing.append(f"{function_name}: {mark}")
    assert not missing, f"контрольные вызовы пропали или переписаны: {missing}"
    assert (
        len(CALL_MARKS_096) == MIN_CALL_MARKS_096
    ), "закрытый перечень контролируемых вызовов: число заперто; новый вызов — вместе с числом"


def test_сообщение_исключения_строится_запертым_выражением() -> None:
    """Отчёт печатает `refusal.word`, поэтому снятое сообщение видно только здесь (ряд `X002`)."""
    cls = next(
        node
        for node in ast.walk(TREE)
        if isinstance(node, ast.ClassDef) and node.name == "CarrierRefusal"
    )
    init = next(
        node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "__init__"
    )
    printed = [
        ast.unparse(node)
        for node in ast.walk(init)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "__init__"
    ]
    assert printed == ["super().__init__(word if not detail else f'{word}: {detail}')"], printed
