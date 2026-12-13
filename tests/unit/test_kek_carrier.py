"""Носитель поведения офлайн-переносчика KEK (`scripts/kek_carrier.py`, `ADR-096`).

Файл отвечает за поведенческую половину: круговые прогоны `copy → verify → lift` на настоящем
`gpg`, подмены состояния носителя (шифртекст, манифест, чек-сумма, спутники) и то, чем именно
отвечает программа словами из закрытых перечней. Структурная половина (закрытые перечни,
запрет `--output`, порядок «затирание до снятия», коды) —
`tests/contract/test_kek_carrier_contract.py`.

Половина проб не требует `gpg`: свёрка тройки и её отказы читаются на вручную собранной тройке —
и это не экономия, а свойство: `verify` по построению не знает ни фразы, ни `gpg`. Границы длины
фразы и размера источника мерятся **на самой границе** (значение `±1` от неё), иначе граница
осталась бы описанием.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.paths import ROOT, load_script

kc = load_script("kek_carrier")
backup_catalog = load_script("backup_catalog")
deploy_policy = load_script("deploy_policy")

EXIT_OK: Final = backup_catalog.EXIT_OK
EXIT_ALERT: Final = backup_catalog.EXIT_ALERT
EXIT_UNEXPECTED: Final = backup_catalog.EXIT_UNEXPECTED
EXIT_USAGE: Final = backup_catalog.EXIT_USAGE

GPG_AVAILABLE: Final = shutil.which("gpg") is not None
needs_gpg = pytest.mark.skipif(
    not GPG_AVAILABLE,
    reason="половина с настоящим gpg: в этом окружении gpg не найден (на runner CI он есть)",
)

TEST_PHRASE: Final = "тестовая фраза проверки"
TEST_WRONG_PHRASE: Final = "другая фраза прохода"
STAMP: Final = "kek-20260101T010203Z"
FAKE_PAYLOAD: Final = b"plain-kek-payload"


def run_main(args: list[str]) -> tuple[int, str]:
    stream = io.StringIO()
    code = kc.main(args, report=stream)
    return code, stream.getvalue()


def feed(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    """Подставной stdin: не терминал, значит чтение — строками канала (тот же путь, что в CI)."""
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def make_source(tmp_path: Path) -> Path:
    source = tmp_path / "kek.json"
    source.write_text(
        json.dumps(
            {
                "format_version": 1,
                "active_version": 2,
                "keys": [
                    {"version": 1, "kid": "kid-aaaa", "key": "QUFBQQ=="},
                    {"version": 2, "kid": "kid-bbbb", "key": "QlVCQg=="},
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    # Linux: норма `ADR-041` запрещает мировые биты на файле ключей; на Windows
    # chmod — no-op, и разбор политик там сам объявляет замер неизмеримым.
    source.chmod(0o600)
    return source


def carrier_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "carrier"
    directory.mkdir()
    return directory


def copy_triplet(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str, Path]:
    directory = carrier_dir(tmp_path)
    source = make_source(tmp_path)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    assert code == EXIT_OK, text
    names = [item.name for item in directory.iterdir()]
    stamp = next(name[: len(STAMP)] for name in names if name.startswith("kek-"))
    return directory, stamp, source


def make_triplet(
    directory: Path,
    *,
    payload: bytes = FAKE_PAYLOAD,
    stamp: str = STAMP,
    manifest_patch: dict[str, object] | None = None,
    sha_hex: str | None = None,
) -> None:
    """Вручную собранная тройка: свёрка и её отказы читаются без `gpg` и без фразы."""
    cipher = directory / f"{stamp}.gpg"
    cipher.write_bytes(payload)
    payload_hex = hashlib.sha256(payload).hexdigest()
    (directory / f"{stamp}.sha256").write_text(
        f"{sha_hex or payload_hex}  {cipher.name}\n",
        encoding="utf-8",
        newline="\n",
    )
    manifest: dict[str, object] = {
        "meta_version": kc.META_VERSION,
        "artifact": cipher.name,
        "created_utc": "2026-01-01T01:02:03Z",
        "source_path": "/etc/tbot/keys/kek.json",
        "source_bytes": len(payload),
        "source_sha256": payload_hex,
        "cipher_bytes": len(payload),
        "cipher_sha256": payload_hex,
        "gpg_cipher_algo": kc.GPG_CIPHER_ALGO,
        "gpg_version": "gpg (проверочный)",
        "key_format_version": 1,
        "key_active_version": 1,
        "key_versions": [1],
    }
    if manifest_patch:
        manifest.update(manifest_patch)
    (directory / f"{stamp}.meta").write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


# ─── круговой прогон на настоящем gpg ─────────────────────────────────────────────────────────


@needs_gpg
def test_копия_создана_свёрена_и_поднята_одной_фразой(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, stamp, _ = copy_triplet(tmp_path, monkeypatch)
    names = sorted(item.name for item in directory.iterdir())
    assert names == [f"{stamp}.gpg", f"{stamp}.meta", f"{stamp}.sha256"]

    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK, text
    assert kc.KEK_TRIPLET_OK in text

    feed(monkeypatch, f"{TEST_PHRASE}\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", stamp])
    assert code == EXIT_OK, text
    assert kc.KEK_LIFT_MATCHED in text
    assert "открытый файл нигде не записан" in text
    assert TEST_PHRASE not in text

    manifest = json.loads((directory / f"{stamp}.meta").read_text(encoding="utf-8"))
    assert manifest["gpg_cipher_algo"] == "AES256"
    assert manifest["key_versions"] == [1, 2]
    assert manifest["key_active_version"] == 2
    cipher_bytes = (directory / f"{stamp}.gpg").read_bytes()
    assert manifest["cipher_bytes"] == len(cipher_bytes)
    assert manifest["cipher_sha256"] == hashlib.sha256(cipher_bytes).hexdigest()
    sha_line = (directory / f"{stamp}.sha256").read_bytes().decode("utf-8")
    assert re.fullmatch(
        rf"[0-9a-f]{{64}}  {re.escape(f'{stamp}.gpg')}\n", sha_line
    ), "чек-сумма обязана читаться утилитой sha256sum: форма `<hex64><два пробела><имя>`"


@needs_gpg
def test_на_носителе_нет_открытого_ключевого_материала(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, _, _ = copy_triplet(tmp_path, monkeypatch)
    for item in directory.iterdir():
        payload = item.read_bytes()
        for marker in (b"QUFBQQ==", b"QlVCQg==", b"kid-aaaa"):
            assert marker not in payload, f"{item.name}: открытый ключевой материал на носителе"


@needs_gpg
def test_фраза_отклонена_отличается_от_несостоявшегося_расшифрования(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, stamp, _ = copy_triplet(tmp_path, monkeypatch)
    feed(monkeypatch, f"{TEST_WRONG_PHRASE}\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", stamp])
    assert code == EXIT_ALERT
    assert kc.KEK_LIFT_REFUSED in text
    assert kc.LIFT_PHRASE_REJECTED in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_REFUSED}; код 3" in text
    assert TEST_WRONG_PHRASE not in text
    assert TEST_PHRASE not in text


@needs_gpg
def test_мусорный_шифртекст_называется_несостоявшимся_расшифрованием(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)  # целостная тройка, но «шифртекст» — не OpenPGP-поток
    feed(monkeypatch, f"{TEST_PHRASE}\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert code == EXIT_UNEXPECTED, text
    assert kc.KEK_LIFT_UNMEASURED in text
    assert kc.LIFT_DECRYPT_FAILED in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_UNMEASURED}; код 4" in text
    assert kc.LIFT_PHRASE_REJECTED not in text


@needs_gpg
def test_временный_каталог_прогона_не_оставляет_файлов_после_копии(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # домашний каталог `gpg` живёт в системном временном каталоге (сокет агента
    # внутри него — замер предела пути в оформлении среза), поэтому следим и за
    # ним: каждый заведённый `mkdtemp` обязан быть снят к концу прогона
    created: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def spy(
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | None = None,
    ) -> str:
        path = Path(real_mkdtemp(suffix=suffix, prefix=prefix, dir=dir))
        created.append(path)
        return str(path)

    monkeypatch.setattr(tempfile, "mkdtemp", spy)
    directory, _, _ = copy_triplet(tmp_path, monkeypatch)
    assert created, "прогон не заводил временный домашний каталог gpg"
    assert all(not path.exists() for path in created)
    leftovers = [item.name for item in directory.iterdir() if item.name.startswith(kc.TEMP_PREFIX)]
    assert leftovers == []
    parts = [item.name for item in directory.iterdir() if item.name.endswith(".part")]
    assert parts == []


@needs_gpg
def test_дубликат_метки_отказывает_и_не_оставляет_второго_комплекта(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, stamp, source = copy_triplet(tmp_path, monkeypatch)
    fixed = datetime.strptime(stamp[len("kek-") :], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    monkeypatch.setattr(kc, "now_utc", lambda: fixed)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    assert code == EXIT_ALERT
    assert kc.COPY_EXISTS in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}; код 3" in text
    assert len(list(directory.iterdir())) == 3


@needs_gpg
def test_фразы_при_создании_не_совпали_и_шифрования_не_было(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    source = make_source(tmp_path)
    feed(monkeypatch, "длинная фраза проверки\nдругая фраза проверки\n")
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
    assert code == EXIT_USAGE
    assert kc.PHRASE_MISMATCH in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}; код 2" in text
    assert list(directory.iterdir()) == []
    assert "длинная фраза" not in text


@needs_gpg
def test_закрытый_канал_назван_несостоявшимся_чтением(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    source = make_source(tmp_path)
    feed(monkeypatch, "")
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
    assert code == EXIT_USAGE
    assert kc.PHRASE_STDIN_UNREADABLE in text


# ─── свёрка: три независимых счёта шифртекста ─────────────────────────────────────────────────


def test_подмена_шифртекста_вскрывается_всеми_тремя_счетами(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}.gpg").write_bytes(FAKE_PAYLOAD + b"\x00")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.KEK_TRIPLET_BROKEN in text
    assert kc.SHA_DIFFERS in text  # счёт 1: чек-сумма против файла
    assert kc.META_CIPHER_SHA_DIFFERS in text  # счёт 2: манифест против файла
    assert kc.META_BYTES_DIFFERS in text  # пара размеров тоже разошлась


def test_подмена_отпечатка_в_чек_сумме_называется_только_первым_счетом(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory, sha_hex="0" * 64)
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.SHA_DIFFERS in text
    assert kc.META_CIPHER_SHA_DIFFERS not in text
    assert kc.META_BYTES_DIFFERS not in text


def test_подмена_отпечатка_в_манифесте_называется_вторым_счетом(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory, manifest_patch={"cipher_sha256": "f" * 64})
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.META_CIPHER_SHA_DIFFERS in text
    assert kc.SHA_DIFFERS not in text


def test_подмена_размера_в_манифесте_названа_размером(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory, manifest_patch={"cipher_bytes": len(FAKE_PAYLOAD) + 5})
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.META_BYTES_DIFFERS in text
    assert kc.META_CIPHER_SHA_DIFFERS not in text


def test_имя_из_манифеста_обязано_совпасть_с_именем_файла(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory, manifest_patch={"artifact": "kek-19990101T000000Z.gpg"})
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.META_ARTIFACT_DIFFERS in text


@pytest.mark.parametrize(
    ("patch", "expect_fragment"),
    [
        ({"meta_version": "kek-copy/0"}, "meta_version"),
        ({"extra_key": 1}, "лишние"),
        ({"cipher_sha256": "zz"}, "hex64"),
    ],
    ids=["прежняя_схема", "лишний_ключ", "отпечаток_не_по_грамматике"],
)
def test_манифест_вне_закрытой_формы_отказывает(
    tmp_path: Path, patch: dict[str, object], expect_fragment: str
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory, manifest_patch=patch)
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.META_FORM_BROKEN in text
    assert expect_fragment in text


def test_чек_сумма_не_по_форме_названа_формой(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}.sha256").write_text(
        f"{hashlib.sha256(FAKE_PAYLOAD).hexdigest()} x {STAMP}.gpg\n", encoding="utf-8"
    )
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.SHA_FORM_BROKEN in text


def test_отсутствующий_спутник_назван_красным_вердиктом_a_метка_осталась_в_перечне(
    tmp_path: Path,
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}.sha256").unlink()
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.COMPANION_MISSING in text
    assert f"ИТОГ verify: {kc.KEK_TRIPLET_BROKEN}; копий: 1" in text
    assert "копий: 1" in text, "неполная тройка не исчезает из перечня молча"


def test_пустой_каталог_докладывается_несостоявшимся_замером(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_USAGE
    assert kc.KEK_TRIPLET_UNMEASURED in text
    assert f"ИТОГ verify: {kc.KEK_TRIPLET_UNMEASURED}; копий: 0; код 2" in text
    assert "нет ни одной копии по грамматике" in text


def test_чужие_имена_докладываются_и_не_трогаются(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / "evil.txt").write_bytes(b"foreign-name")
    (directory / "kek-bad-name.gpg").write_bytes(b"not-a-stamp")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK
    assert "чужих имён в каталоге 2" in text
    assert f"ИТОГ verify: {kc.KEK_TRIPLET_OK}; копий: 1; код 0" in text
    assert (directory / "evil.txt").read_bytes() == b"foreign-name"
    assert (directory / "kek-bad-name.gpg").is_file()


def test_многоточие_чужих_имён_мерится_на_ровном_пределе_пяти(tmp_path: Path) -> None:
    """Граница `…` списка — строгое `> 5`: на пяти именах многоточия быть не должно.

    Ряд `K058` матрицы подмен переводил сравнение на `>=`; проба с шестью именами
    этого не видела (многоточие оставалось законным), и ровно поэтому заведена
    проба на самой границе — пять имён без `…` и шесть с `…`.
    """
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    for index in range(5):
        (directory / f"чужое-{index}.bin").write_bytes(b"x")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK
    assert "чужих имён в каталоге 5 (" in text
    assert " …" not in text

    (directory / "чужое-5.bin").write_bytes(b"x")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK
    assert "чужих имён в каталоге 6 (" in text
    assert " …)" in text


def test_каталог_с_временным_именем_не_считается_чужим_именем(tmp_path: Path) -> None:
    """Снятие `continue` по временному префиксу (ряд `P001`) выдало бы этот каталог как чужое имя."""
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{kc.TEMP_PREFIX}ostalos").mkdir()
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK
    assert "чужих имён" not in text
    assert f"ИТОГ verify: {kc.KEK_TRIPLET_OK}; копий: 1; код 0" in text


def test_текст_исключения_несёт_слово_и_детали() -> None:
    """Отказ обязан называть слово и детали в тексте (ряд `X002`: снятый `super().__init__`).

    Отчёт оператора печатает `refusal.word`, поэтому снятое сообщение остаётся невидимым
    для CLI-проб; текст исключения — второй носитель тех же слов.
    """
    plain = kc.CarrierRefusal(kc.DIR_NOT_CREATED)
    assert str(plain) == kc.DIR_NOT_CREATED
    detailed = kc.CarrierRefusal(kc.CIPHER_UNREADABLE, "kek-x.gpg: PermissionError")
    assert str(detailed) == f"{kc.CIPHER_UNREADABLE}: kek-x.gpg: PermissionError"
    assert detailed.word == kc.CIPHER_UNREADABLE


def test_гет_терминал_читает_фразу_и_называет_несостоявшееся_чтение(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ветвь терминала (`R001`): `getpass` отказывает — отказ называется словом канала.

    Без пробы снятый `raise` в ветви `getpass` уходил в `UnboundLocalError`, а домен
    не-терминала (CI, прогон с каналом) эту ветвь не видит вовсе.
    """

    class _Tty:
        def isatty(self) -> bool:
            return True

    def _boom(_prompt: str) -> str:
        raise EOFError

    source = make_source(tmp_path)
    directory = carrier_dir(tmp_path)
    monkeypatch.setattr("sys.stdin", _Tty())
    monkeypatch.setattr("getpass.getpass", _boom)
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
    assert code == EXIT_USAGE
    assert kc.PHRASE_STDIN_UNREADABLE in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}" in text


def test_пустой_файл_чек_суммы_назван_формой_со_счетом_строк(tmp_path: Path) -> None:
    """Ноль строк в `sha256` — форма с числом строк (ряд `R019`: снятый `raise`)."""
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}.sha256").write_text("", encoding="utf-8")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.SHA_FORM_BROKEN in text
    assert "строк 0, нужна одна" in text


def test_каталог_вместо_манифеста_назван_несостоявшимся_чтением(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Манифест, который не читается (ряд `R024`), называется чтением, а не формой.

    Подставный читатель — тот же приём, что `_VanishingCopy` у `ADR-085`: на машине без
    POSIX-бита прав нечитаемый файл недостижим, а ветвь `OSError` обязана быть измерена.
    """
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    real_read_text = Path.read_text

    def _fake_read_text(self: Path, encoding: str | None = None, errors: str | None = None) -> str:
        if self.name.endswith(".meta"):
            raise PermissionError
        return real_read_text(self, encoding=encoding, errors=errors)

    monkeypatch.setattr(Path, "read_text", _fake_read_text)
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.META_UNREADABLE in text
    assert f"ИТОГ verify: {kc.KEK_TRIPLET_BROKEN}" in text


def test_битый_json_манифеста_назван_формой_разборки(tmp_path: Path) -> None:
    """Манифест, который не разбирается как JSON, называется формой, а не чтением."""
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}.meta").write_text("{не json", encoding="utf-8", newline="\n")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.META_FORM_BROKEN in text
    assert f"ИТОГ verify: {kc.KEK_TRIPLET_BROKEN}" in text


def test_манифест_не_отображение_назван_этим_словом(tmp_path: Path) -> None:
    """Ряд `R024`: снятый отказ «манифест — не отображение» не прячется соседней ветвью.

    Без этой пробы снятый `raise` превращал отказ в ветвь `не хватает […]`: слово то же,
    а название дефекта — другое, и свёрка отвечала бы на другой вопрос.
    """
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}.meta").write_text("[]", encoding="utf-8", newline="\n")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert "манифест — не отображение" in text
    assert "не хватает" not in text


# ─── поднятие: порядок «свёрка до расшифровки» и различимость отказов ─────────────────────────


def test_поднятие_отказывается_над_несвёренной_копией_до_какой_либо_фразы(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory, sha_hex="0" * 64)
    monkeypatch.setattr(kc, "gpg_binary", lambda: None)  # даже без gpg отказ — про свёрку
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert code == EXIT_ALERT
    assert kc.LIFT_NOT_VERIFIED in text
    assert kc.KEK_LIFT_REFUSED in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_REFUSED}; код 3" in text
    assert kc.KEK_LIFT_UNMEASURED not in text, "отказ свёрки неотличим от отсутствующего gpg"


@needs_gpg
def test_пустая_фраза_отказывает_словом_границы(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    feed(monkeypatch, "\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert code == EXIT_USAGE
    assert kc.PHRASE_EMPTY in text
    assert kc.KEK_LIFT_REFUSED in text


def test_граница_длины_фразы_мерится_на_самой_границе(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    monkeypatch.setattr(kc, "gpg_binary", lambda: None)
    boundary = "д" * kc.PHRASE_MAX_CHARS

    feed(monkeypatch, boundary + "\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert kc.PHRASE_TOO_LONG not in text, "фраза ровно на границе обязана пройти проверку длины"
    assert code == EXIT_UNEXPECTED  # дальше — честное «gpg не найден», а не выдуманная фраза

    feed(monkeypatch, boundary + "д \n")  # хвостовой пробел не даст снять перегнос strip'ом
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", STAMP])
    assert code == EXIT_USAGE
    assert kc.PHRASE_TOO_LONG in text


def test_несколько_копий_без_имени_требуют_назвать_копию(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    make_triplet(directory, stamp="kek-20260102T030405Z")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory)])
    assert code == EXIT_USAGE
    assert kc.LIFT_NOT_NAMED in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_REFUSED}; копий: 2; код 2" in text


def test_имя_не_по_грамматике_и_неизвестное_имя_названы_разными_словами(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", "kek-2026-01"])
    assert code == EXIT_USAGE
    # точная строка отказа, а не «слово где-то в выводе»: каталог `tmp_path` печатает имя
    # теста в сообщениях, и «слово в тексте» само себя удовлетворяло — на этом выжил
    # снятый `raise` (ряд `R034` матрицы подмен `ADR-096` `R2`)
    assert f"kek-copy: {kc.NAME_FORM_BROKEN}: имя 'kek-2026-01'" in text

    code, text = run_main(
        ["--tool", "verify", "--out-dir", str(directory), "--name", "kek-20990101T000000Z"]
    )
    assert code == EXIT_USAGE
    assert kc.KEK_TRIPLET_UNMEASURED in text
    assert "не по грамматике копии" not in text
    # названная копия без тройки обязана быть названа отдельной строкой отчёта:
    # без неё снятый `write` (ряд `X092`) прятал находку, оставляя зелёным только `ИТОГ`
    assert f"kek-copy kek-20990101T000000Z: полного набора имён в {directory} нет" in text


# ─── каталог: закрытый перечень отказов ───────────────────────────────────────────────────────


def test_каталога_нет_отказ_до_чтения(tmp_path: Path) -> None:
    code, text = run_main(["--tool", "verify", "--out-dir", str(tmp_path / "нет-такого")])
    assert code == EXIT_USAGE
    assert kc.DIR_NOT_CREATED in text


def test_путь_не_каталог_отказывает(tmp_path: Path) -> None:
    a_file = tmp_path / "файл"
    a_file.write_text("x", encoding="utf-8")
    code, text = run_main(["--tool", "verify", "--out-dir", str(a_file)])
    assert code == EXIT_USAGE
    assert kc.DIR_NOT_DIRECTORY in text


def test_каталог_внутри_клона_отказывает(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    code, text = run_main(
        ["--tool", "copy", "--out-dir", str(ROOT / "deploy"), "--kek-file", str(source)]
    )
    assert code == EXIT_USAGE
    assert kc.DIR_INSIDE_CLONE in text
    assert kc.DIR_INSIDE_KEYS not in text


def test_симлинк_каталога_отказывает(tmp_path: Path) -> None:
    real = tmp_path / "настоящий"
    real.mkdir()
    link = tmp_path / "ссылка"
    try:
        link.symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("симлинки каталога недоступны в этом окружении (Windows без привилегий)")
    code, text = run_main(["--tool", "verify", "--out-dir", str(link)])
    assert code == EXIT_USAGE
    assert kc.DIR_IS_SYMLINK in text


# ─── источник: границы и формы ────────────────────────────────────────────────────────────────


def test_источник_выше_границы_отказывает_а_ровный_потолок_ее_проходит(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    source = tmp_path / "kek.json"

    source.write_bytes(b"x" * (kc.SOURCE_MAX_BYTES + 1))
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
    assert code == EXIT_ALERT
    assert kc.SRC_TOO_LARGE in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}; код 3" in text
    assert kc.SRC_DOCUMENT_BROKEN not in text, "граница обязана сработать раньше разбора формы"

    base_obj = {
        "format_version": 1,
        "active_version": 1,
        "keys": [{"version": 1}],
        "pad": "",
    }
    pad_chars = kc.SOURCE_MAX_BYTES - len(json.dumps(base_obj, ensure_ascii=False).encode("utf-8"))
    base_obj["pad"] = "P" * pad_chars
    boundary_bytes = json.dumps(base_obj, ensure_ascii=False).encode("utf-8")
    assert len(boundary_bytes) == kc.SOURCE_MAX_BYTES
    source.write_bytes(boundary_bytes)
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
    assert kc.SRC_TOO_LARGE not in text, "ровно на границе размер не обязан отказывать"


def test_нечитаемый_json_источника_назван_формой(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    source = tmp_path / "kek.json"
    source.write_text("это не json", encoding="utf-8")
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
    assert code == EXIT_ALERT
    assert kc.SRC_DOCUMENT_BROKEN in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}; код 3" in text


def test_нечитаемый_каталог_вместо_источника_назван_чтением(tmp_path: Path) -> None:
    a_directory = tmp_path / "каталог-вместо-файла"
    a_directory.mkdir()
    with pytest.raises(kc.CarrierRefusal) as caught:
        kc.read_source(a_directory)
    assert caught.value.word == kc.SRC_UNREADABLE
    assert kc.SRC_UNREADABLE in str(caught.value), "ошибка обязана нести слово и деталь"


def test_дефект_прав_источника_назван_и_отсылает_к_эталоном_починки(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    source = make_source(tmp_path)

    gate_verdict: Any = deploy_policy.GateVerdict

    def broken_verdict(_context: object) -> object:
        return gate_verdict(ok=False, detail="KEK_MODE: мировые биты", failure_severity="fatal")

    monkeypatch.setattr(deploy_policy, "evaluate_kek_file", broken_verdict)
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
    assert code == EXIT_ALERT
    assert kc.SRC_KEK_DEFECT in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}; код 3" in text
    assert "keys_setup.py --remed" in text, "отказ обязан называть эталонный инструмент починки"
    assert list(directory.iterdir()) == [], "до чтения источника каталог копии не трогается"


# ─── грамматика метки и перечней ──────────────────────────────────────────────────────────────


def test_метка_копии_округляется_через_грамматику() -> None:
    moment = datetime(2026, 12, 13, 21, 22, 23, tzinfo=UTC)
    stamp = kc.format_stamp(moment)
    assert stamp == "kek-20261213T212223Z"
    assert kc.parse_stamp(stamp) == moment
    for bad in ("kek-2026-12-13", "kek-20261213T212223", "kek-202612132122Z", "kek-.gpg"):
        assert kc.parse_stamp(bad) is None, bad


def test_грамматика_спутников_закрыта() -> None:
    paths = kc.triplet_paths(Path("каталог-пробы"), "kek-20261213T212223Z")
    assert [path.name for path in paths] == [
        "kek-20261213T212223Z.gpg",
        "kek-20261213T212223Z.sha256",
        "kek-20261213T212223Z.meta",
    ]


def test_неполная_тройка_остаётся_в_перечне_копий(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    (directory / f"{STAMP}.gpg").write_bytes(b"cipher-only")
    stamps, foreign = kc.discover_stamps(directory)
    assert stamps == [STAMP]
    assert foreign == []


# ─── файл фразы: жизнь и снятие ───────────────────────────────────────────────────────────────


def test_файл_фразы_создан_и_снят_вместе_с_домашним_каталогом(tmp_path: Path) -> None:
    parent = tmp_path / "run"
    parent.mkdir()
    kit = kc.GpgKit(parent, "gpg", TEST_PHRASE)
    assert kit.phrase_file.is_file()
    assert kit.phrase_file.read_text(encoding="utf-8") == TEST_PHRASE
    home = kit.home
    kit.dispose()
    assert not home.exists()
    assert not kit.phrase_file.exists()


def test_базовая_команда_несёт_закрытый_набор_флагов_без_абсолютных_путей(tmp_path: Path) -> None:
    parent = tmp_path / "run"
    parent.mkdir()
    kit = kc.GpgKit(parent, "gpg", TEST_PHRASE)
    try:
        command = kit.base_command()
    finally:
        kit.dispose()
    for flag in ("--batch", "--no-tty", "--lock-never", "--pinentry-mode", "--passphrase-file"):
        assert flag in command
    assert command.count("--passphrase-file") == 1
    assert "--passphrase" not in command
    assert command[command.index("--homedir") + 1] == "."
    assert command[command.index("--passphrase-file") + 1] == kit.phrase_file.name
    assert not any(str(parent) in part for part in command), "абсолютных путей в argv gpg нет"


def test_коды_возвратов_сценариев_внутри_закрытого_набора(tmp_path: Path) -> None:
    allowed = {EXIT_OK, EXIT_USAGE, EXIT_ALERT, EXIT_UNEXPECTED}
    directory = carrier_dir(tmp_path)
    codes = [run_main(["--tool", "verify", "--out-dir", str(directory)])[0]]
    make_triplet(directory)
    codes.append(run_main(["--tool", "verify", "--out-dir", str(directory)])[0])
    codes.append(run_main(["--tool", "verify", "--out-dir", str(tmp_path / "нет")])[0])
    assert set(codes) <= allowed


# ─── закрытия находок матрицы подмен `ADR-096` R2: отказчики читателей ───────────────────────


def test_все_читатели_отказывают_своим_словом_а_не_полумолчанием(tmp_path: Path) -> None:
    """Каждый читатель носителя обязан бросить `KekCarrierError` со своим словом.

    Снятый `raise` превращал читателя в функцию без возврата: вызывающий код валил
    `TypeError`/`NameError` вместо названного отказа (ряды `R013`…`R034` матрицы).
    """
    a_directory = tmp_path / "каталог"
    a_directory.mkdir()
    broken = tmp_path / "broken.meta"
    broken.write_text("{ это не json", encoding="utf-8")
    two_lines = tmp_path / "two.sha256"
    two_lines.write_text("0" * 64 + "  a.gpg\n" + "1" * 64 + "  b.gpg\n", encoding="utf-8")

    cases: list[tuple[Any, str]] = [
        (lambda: kc.read_source(a_directory), kc.SRC_UNREADABLE),
        (lambda: kc.read_file_bytes(a_directory), kc.CIPHER_UNREADABLE),
        (lambda: kc.hash_file(a_directory), kc.CIPHER_UNREADABLE),
        (lambda: kc.parse_sha_sidecar(a_directory), kc.COMPANION_UNREADABLE),
        (lambda: kc.parse_sha_sidecar(two_lines), kc.SHA_FORM_BROKEN),
        (lambda: kc.read_manifest(a_directory), kc.META_UNREADABLE),
        (lambda: kc.read_manifest(broken), kc.META_FORM_BROKEN),
        (lambda: kc.parse_key_document(b"[]"), kc.SRC_DOCUMENT_BROKEN),
        (lambda: kc.parse_key_document(b'{"format_version": 1}'), kc.SRC_DOCUMENT_BROKEN),
        (
            lambda: kc.parse_key_document(
                b'{"format_version": 1, "active_version": 1, "keys": []}'
            ),
            kc.SRC_DOCUMENT_BROKEN,
        ),
        (
            lambda: kc.parse_key_document(
                b'{"format_version": 1, "active_version": 1, "keys": [{"kid": "x"}]}'
            ),
            kc.SRC_DOCUMENT_BROKEN,
        ),
    ]
    for action, word in cases:
        with pytest.raises(kc.CarrierRefusal) as caught:
            action()
        assert caught.value.word == word, word


def test_манифест_с_ненулевыми_полями_типа_отказывает_a_нули_законны(
    tmp_path: Path,
) -> None:
    """Граница «целое ≥ 0» меряется на нуле: снятое сравнение молча приняло бы `-1`."""
    directory = carrier_dir(tmp_path)
    make_triplet(directory, manifest_patch={"source_bytes": 0, "cipher_bytes": 0})
    data = kc.read_manifest(directory / f"{STAMP}.meta")
    assert data["cipher_bytes"] == 0, "ноль — законное значение границы «≥ 0»"

    make_triplet(directory, manifest_patch={"cipher_bytes": -1})
    with pytest.raises(kc.CarrierRefusal) as caught:
        kc.read_manifest(directory / f"{STAMP}.meta")
    assert caught.value.word == kc.META_FORM_BROKEN

    make_triplet(directory, manifest_patch={"artifact": None})
    with pytest.raises(kc.CarrierRefusal) as caught:
        kc.read_manifest(directory / f"{STAMP}.meta")
    assert caught.value.word == kc.META_FORM_BROKEN


def test_канал_без_строки_фразы_назван_каналом_а_не_пустой_фразой(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    feed(monkeypatch, "")
    with pytest.raises(kc.CarrierRefusal) as caught:
        kc.read_phrase(confirm=False)
    assert caught.value.word == kc.PHRASE_STDIN_UNREADABLE
    assert kc.PHRASE_EMPTY not in str(caught.value)


# ─── закрытия матрицы: грамматики и границы на самой границе ──────────────────────────────────


def test_грамматика_метки_не_покрывает_хвост_за_концом_метки() -> None:
    assert kc.parse_stamp("kek-20261213T212223Zx") is None
    assert kc.parse_stamp("kek-20261213T212223Z x") is None


def test_хвост_после_имени_в_чек_сумме_отказывает_формой(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / f"{STAMP}.sha256").write_text(
        f"{hashlib.sha256(FAKE_PAYLOAD).hexdigest()}  {STAMP}.gpg extra\n", encoding="utf-8"
    )
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_ALERT
    assert kc.SHA_FORM_BROKEN in text


def test_заметка_ошибки_гпг_срезана_ровно_по_границе_в_отчёте(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Граница среза заметки (300 знаков) измеряется строкой отчёта, а не приватным именем."""
    long_note = ("з" * 400 + "\nвторая строка").encode("utf-8")
    fake_gpg_runner(monkeypatch, returncode=2, stderr=long_note)
    _, text, _ = run_copy_probe(tmp_path / "note", monkeypatch)
    assert "з" * 300 in text
    assert "з" * 301 not in text, "срез заметки — измеренная граница 300, а не проза"
    assert "вторая строка" not in text, "в отчёт входит только первая непустая строка stderr"


def test_шесть_чужих_имён_показаны_пятерыми_с_многоточием(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    for index in range(1, 7):
        (directory / f"foreign-{index}").write_bytes(b"x")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK
    assert "(foreign-1, foreign-2, foreign-3, foreign-4, foreign-5 …)" in text
    assert "чужих имён в каталоге 6" in text


def test_каталог_внутри_носителя_докладывается_как_чужое_имя(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / "папка-чужая").mkdir()
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK
    assert "чужих имён в каталоге 1" in text
    assert "папка-чужая" in text


def test_каталог_с_именем_копии_не_становится_копией(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    (directory / f"{STAMP}.gpg").mkdir()
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_USAGE
    assert "копий: 0" in text, "каталог с именем копии не обязан становиться неполной тройкой"
    assert kc.KEK_TRIPLET_BROKEN not in text, "каталог не читается файлом тройки"


def test_поднятие_ровно_одной_копии_без_имени_не_требует_назвать(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    feed(monkeypatch, f"{TEST_PHRASE}\n")
    monkeypatch.setattr(kc, "gpg_binary", lambda: None)
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory)])
    assert code == EXIT_UNEXPECTED, text
    assert f"ИТОГ lift: {kc.KEK_LIFT_UNMEASURED}; код 4" in text
    assert kc.LIFT_NOT_NAMED not in text, "одна копия в каталоге — поднятие законно без --name"


# ─── закрытия матрицы: отчётные строки ветвей `copy`/`lift`/`verify` ─────────────────────────


def test_находка_политики_докладывается_до_чтения_источника(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    source = tmp_path / "kek.json"
    source.write_text("это не json", encoding="utf-8")
    source.chmod(0o600)

    verdict_type: Any = deploy_policy.GateVerdict

    def unmeasured_ok(_context: object) -> object:
        return verdict_type(
            ok=True,
            detail=f"{deploy_policy.KEK_UNMEASURED}: проба без POSIX-битов",
            failure_severity="warn",
        )

    monkeypatch.setattr(deploy_policy, "evaluate_kek_file", unmeasured_ok)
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
    assert code == EXIT_ALERT
    assert "находка: KEK_UNMEASURED: проба без POSIX-битов" in text
    assert kc.SRC_DOCUMENT_BROKEN in text


def test_gpg_не_найден_назван_строкой_и_итогом(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    source = make_source(tmp_path)
    monkeypatch.setattr(kc, "gpg_binary", lambda: None)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    assert code == EXIT_UNEXPECTED
    assert kc.GPG_MISSING in text
    assert "штатный gpg не найден" in text
    assert f"ИТОГ copy: {kc.KEK_COPY_UNMEASURED}; код 4" in text


def fake_gpg_runner(
    monkeypatch: pytest.MonkeyPatch,
    *,
    cipher: bytes = b"CIPHER-PROBE",
    returncode: int = 0,
    stderr: bytes = "gpg: ошибка пробы".encode(),
) -> None:
    """Перехват `subprocess.run`: шифрование и версия отвечают подставными потоками."""

    def run_fake(command: list[str], **_kwargs: object) -> object:
        if "--symmetric" in command:
            return subprocess.CompletedProcess(
                command,
                returncode,
                stdout=cipher if returncode == 0 else b"",
                stderr=stderr,
            )
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0, stdout=b"gpg 2.4.9-probe", stderr=b"")
        raise AssertionError(f"несанкционированный subprocess.run: {command}")

    monkeypatch.setattr(kc.subprocess, "run", run_fake)
    monkeypatch.setattr(kc, "gpg_binary", lambda: "gpg")


def fake_roundtrip(
    monkeypatch: pytest.MonkeyPatch,
    *,
    lifted: tuple[str, int] | None,
) -> None:
    def fake(_kit: object, _cipher_bytes: bytes) -> object:
        return kc.DecryptOutcome(lifted=lifted, stderr_text="")

    monkeypatch.setattr(kc, "decrypt_outcome", fake)


def run_copy_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, fixed_now: bool = False
) -> tuple[int, str, Path]:
    if fixed_now:
        fixed = datetime(2026, 1, 1, 1, 2, 3, tzinfo=UTC)
        monkeypatch.setattr(kc, "now_utc", lambda: fixed)
    tmp_path.mkdir(parents=True, exist_ok=True)
    # на POSIX mkdir под штатной umask печатает 755, а страж каталога
    # требует ровно 700 (прецедент замера ADR-085 про mktemp); на Windows no-op
    tmp_path.chmod(0o700)
    directory = carrier_dir(tmp_path)
    source = make_source(tmp_path)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    return code, text, directory


def test_шифрование_вернуло_код_ошибки_или_пустой_шифртекст(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_gpg_runner(monkeypatch, returncode=2)
    code, text, _ = run_copy_probe(tmp_path / "a", monkeypatch)
    assert code == EXIT_UNEXPECTED
    assert f"{kc.ENCRYPT_FAILED}: gpg код 2" in text
    assert "gpg: ошибка пробы" in text
    assert f"ИТОГ copy: {kc.KEK_COPY_UNMEASURED}; код 4" in text

    fake_gpg_runner(monkeypatch, returncode=0, cipher=b"")
    code, text, _ = run_copy_probe(tmp_path / "b", monkeypatch)
    assert code == EXIT_UNEXPECTED
    assert "вернул пустой шифртекст при коде 0" in text
    assert f"ИТОГ copy: {kc.KEK_COPY_UNMEASURED}; код 4" in text


@pytest.mark.parametrize(
    "lifted",
    [None, ("0" * 64, 17), (hashlib.sha256(b"x").hexdigest(), 999)],
    ids=["поднятия_нет", "отпечаток_чужой", "размер_чужой"],
)
def test_круговая_сверка_отказывается_до_публикации_всеми_тремя_расхождениями(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lifted: tuple[str, int] | None
) -> None:
    fake_gpg_runner(monkeypatch)
    fake_roundtrip(monkeypatch, lifted=lifted)
    parent = tmp_path / "rt"
    parent.mkdir()
    parent.chmod(0o700)
    code, text, directory = run_copy_probe(parent, monkeypatch)
    assert code == EXIT_UNEXPECTED
    assert kc.ROUNDTRIP_DIFFERS in text
    assert f"ИТОГ copy: {kc.KEK_COPY_UNMEASURED}; код 4" in text
    assert list(directory.iterdir()) == [], "отказ не оставляет огрызков"


def test_полная_копия_на_подставном_гпг_печатает_все_строки_по_порядку(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cipher_probe = b"CIPHER-PROBE"
    fake_gpg_runner(monkeypatch, cipher=cipher_probe)
    source_slot: list[Path] = []

    def fake(_kit: object, cipher_bytes: bytes) -> object:
        assert cipher_bytes == cipher_probe, "круговая сверка читает шифртекст с диска"
        data = source_slot[0].read_bytes()
        return kc.DecryptOutcome(
            lifted=(hashlib.sha256(data).hexdigest(), len(data)), stderr_text=""
        )

    monkeypatch.setattr(kc, "decrypt_outcome", fake)
    parent = tmp_path / "ok"
    parent.mkdir()
    parent.chmod(0o700)
    directory = carrier_dir(parent)
    source = make_source(parent)
    source_slot.append(source)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    assert code == EXIT_OK, text
    names = sorted(item.name for item in directory.iterdir())
    stamp = next(n[: -len(".gpg")] for n in names if n.endswith(".gpg"))
    assert f"{stamp}.gpg" in names
    assert f"{stamp}.sha256" in names
    assert f"{stamp}.meta" in names
    assert f"{kc.KEK_COPY_OK}: {stamp}.gpg ({len(cipher_probe)} байт)" in text
    assert "алгоритм AES256" in text
    assert "gpg 2.4.9-probe" in text
    assert "документ KEK: формат 1, активная версия 2, версии ключей [1, 2]" in text
    assert "копий в каталоге теперь 1; чужих имён 0" in text
    assert f"ИТОГ copy: {kc.KEK_COPY_OK}; код 0" in text
    assert TEST_PHRASE not in text
    assert [n for n in names if n.startswith(kc.TEMP_PREFIX)] == []
    if kc.posix_bits_exposed():
        assert (
            (directory / f"{stamp}.gpg").stat().st_mode & 0o777 == 0o600
        ), "на POSIX-носителе шифртекст обязан быть 600 (замер только на POSIX)"


def test_сбой_публикации_назван_числом_перенесённого_и_не_оставляет_огрызков(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_gpg_runner(monkeypatch)
    source_slot: list[Path] = []

    def fake(_kit: object, _cipher_bytes: bytes) -> object:
        data = source_slot[0].read_bytes()
        return kc.DecryptOutcome(
            lifted=(hashlib.sha256(data).hexdigest(), len(data)), stderr_text=""
        )

    monkeypatch.setattr(kc, "decrypt_outcome", fake)

    real_replace = Path.replace

    def refusing_replace(self: Path, target: Path) -> Path:
        if str(target).endswith(".part"):
            return real_replace(self, target)
        raise PermissionError(13, "проба: перенос запрещён")

    monkeypatch.setattr(Path, "replace", refusing_replace)

    parent = tmp_path / "pub"
    parent.mkdir()
    parent.chmod(0o700)
    directory = carrier_dir(parent)
    source = make_source(parent)
    source_slot.append(source)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    assert code == EXIT_UNEXPECTED
    assert f"{kc.PUBLISH_FAILED}: PermissionError; перенесено файлов: 0 из 3" in text
    assert f"ИТОГ copy: {kc.KEK_COPY_UNMEASURED}; код 4" in text
    assert [n.name for n in directory.iterdir()] == [], "несостоявшаяся публикация снимает .part"


def test_файл_копии_появился_во_время_прогона_назван_отдельно(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed = datetime(2026, 1, 1, 1, 2, 3, tzinfo=UTC)
    monkeypatch.setattr(kc, "now_utc", lambda: fixed)
    fake_gpg_runner(monkeypatch)
    directory_parent = tmp_path / "race"
    directory_parent.mkdir()
    directory_parent.chmod(0o700)
    directory = carrier_dir(directory_parent)
    source = make_source(directory_parent)
    stamp = kc.format_stamp(fixed)

    def plant_then_ok(_kit: object, _cipher_bytes: bytes) -> object:
        (directory / f"{stamp}.gpg").write_bytes("чужой-файл".encode())
        return kc.DecryptOutcome(
            lifted=(hashlib.sha256(source.read_bytes()).hexdigest(), source.stat().st_size),
            stderr_text="",
        )

    monkeypatch.setattr(kc, "decrypt_outcome", plant_then_ok)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    assert code == EXIT_ALERT
    assert "появилось во время прогона" in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}; код 3" in text


def test_свёрка_с_финального_места_отказывает_после_переноса(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_gpg_runner(monkeypatch)
    source_payload: list[Path] = []

    def fake_final(_kit: object, _cipher_bytes: bytes) -> object:
        source = source_payload[0]
        return kc.DecryptOutcome(
            lifted=(hashlib.sha256(source.read_bytes()).hexdigest(), source.stat().st_size),
            stderr_text="",
        )

    monkeypatch.setattr(kc, "decrypt_outcome", fake_final)
    monkeypatch.setattr(
        kc, "verify_one", lambda _directory, _stamp: (kc.KEK_TRIPLET_UNMEASURED, "проба сверки")
    )
    directory_parent = tmp_path / "postverify"
    directory_parent.mkdir()
    directory_parent.chmod(0o700)
    directory = carrier_dir(directory_parent)
    source = make_source(directory_parent)
    source_payload.append(source)
    feed(monkeypatch, f"{TEST_PHRASE}\n{TEST_PHRASE}\n")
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
    assert code == EXIT_ALERT
    assert "тройка перенесена, но сверить её с финального места не удалось: проба сверки" in text
    assert f"ИТОГ copy: {kc.KEK_COPY_REFUSED}; код 3" in text


def test_поднятая_копия_не_найдена_и_пустой_каталог_lift_названы_строками(
    tmp_path: Path,
) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    code, text = run_main(
        ["--tool", "lift", "--out-dir", str(directory), "--name", "kek-20990101T000000Z"]
    )
    assert code == EXIT_USAGE
    assert "копии 'kek-20990101T000000Z' нет" in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_UNMEASURED}; названная копия не найдена; код 2" in text

    empty_dir = tmp_path / "пусто-для-lift"
    empty_dir.mkdir()
    code, text = run_main(["--tool", "lift", "--out-dir", str(empty_dir)])
    assert code == EXIT_USAGE
    assert "нет ни одной копии по грамматике" in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_UNMEASURED}; копий: 0; код 2" in text


def test_отказ_каталога_у_copy_ведёт_себя_как_отказ_у_verify(tmp_path: Path) -> None:
    a_file = tmp_path / "файл-вместо-каталога"
    a_file.write_text("x", encoding="utf-8")
    code, text = run_main(["--tool", "lift", "--out-dir", str(a_file), "--name", STAMP])
    assert code == EXIT_USAGE
    assert kc.DIR_NOT_DIRECTORY in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_REFUSED}; код 2" in text


def test_выход_программы_обязан_быть_кодом_процесса(tmp_path: Path) -> None:
    """`sys.exit(main())` — единственная точка выхода; без неё код функции теряется."""
    directory = carrier_dir(tmp_path)
    env = {name: value for name, value in os.environ.items() if not name.startswith("TBOT_")}
    env["PYTHONUTF8"] = "1"
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "kek_carrier.py"),
            "--tool",
            "verify",
            "--out-dir",
            str(directory),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=120,
        check=False,
    )
    assert completed.returncode == EXIT_USAGE, completed.stdout + completed.stderr


def test_утилизация_без_гпгконфа_не_падает(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    parent = tmp_path / "run"
    parent.mkdir()
    kit = kc.GpgKit(parent, "gpg", TEST_PHRASE)
    monkeypatch.setattr(kc.shutil, "which", lambda *_args, **_kwargs: None)
    kit.dispose()
    assert not kit.home.exists()


@needs_gpg
def test_расхождения_поднятого_названы_своими_словами_в_ленте_находок(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory, stamp, _ = copy_triplet(tmp_path, monkeypatch)
    meta_path = directory / f"{stamp}.meta"
    manifest = json.loads(meta_path.read_text(encoding="utf-8"))
    manifest["source_sha256"] = "0" * 64
    meta_path.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    feed(monkeypatch, f"{TEST_PHRASE}\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", stamp])
    assert code == EXIT_ALERT
    assert kc.LIFT_DIGEST_DIFFERS in text
    assert kc.LIFT_SIZE_DIFFERS not in text
    assert f"ИТОГ lift: {kc.KEK_LIFT_DIFFERS}; код 3" in text

    manifest = json.loads(meta_path.read_text(encoding="utf-8"))
    manifest["source_sha256"] = hashlib.sha256(
        (directory / f"{stamp}.meta").read_bytes()
    ).hexdigest()  # неважно: сверку поднятого держит размер
    manifest["source_bytes"] = manifest["source_bytes"] + 7
    meta_path.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    # отпечаток в манифесте теперь тоже чужой — обе находки сразу
    feed(monkeypatch, f"{TEST_PHRASE}\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", stamp])
    assert code == EXIT_ALERT
    assert kc.LIFT_SIZE_DIFFERS in text
    assert "; ".join([kc.LIFT_DIGEST_DIFFERS, kc.LIFT_SIZE_DIFFERS]) in text


@needs_gpg
def test_поднятие_печатает_итог_и_снимает_временный_прогон(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def spy(
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | None = None,
    ) -> str:
        path = Path(real_mkdtemp(suffix=suffix, prefix=prefix, dir=dir))
        created.append(path)
        return str(path)

    monkeypatch.setattr(tempfile, "mkdtemp", spy)
    directory, stamp, _ = copy_triplet(tmp_path, monkeypatch)
    created.clear()
    feed(monkeypatch, f"{TEST_PHRASE}\n")
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", stamp])
    assert code == EXIT_OK, text
    assert f"ИТОГ lift: {kc.KEK_LIFT_MATCHED}; код 0" in text
    assert created, "поднятие не заводило временный домашний каталог gpg"
    unlifted = [path for path in created if path.exists()]
    assert unlifted == [], "поднятие обязано снять прогон целиком"
