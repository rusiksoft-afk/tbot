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
import re
import shutil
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
    assert "копий: 1" in text, "неполная тройка не исчезает из перечня молча"


def test_пустой_каталог_докладывается_несостоявшимся_замером(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_USAGE
    assert kc.KEK_TRIPLET_UNMEASURED in text


def test_чужие_имена_докладываются_и_не_трогаются(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    (directory / "evil.txt").write_bytes(b"foreign-name")
    (directory / "kek-bad-name.gpg").write_bytes(b"not-a-stamp")
    code, text = run_main(["--tool", "verify", "--out-dir", str(directory)])
    assert code == EXIT_OK
    assert "чужих имён в каталоге 2" in text
    assert (directory / "evil.txt").read_bytes() == b"foreign-name"
    assert (directory / "kek-bad-name.gpg").is_file()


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


def test_имя_не_по_грамматике_и_неизвестное_имя_названы_разными_словами(tmp_path: Path) -> None:
    directory = carrier_dir(tmp_path)
    make_triplet(directory)
    code, text = run_main(["--tool", "lift", "--out-dir", str(directory), "--name", "kek-2026-01"])
    assert code == EXIT_USAGE
    assert kc.NAME_FORM_BROKEN in text

    code, text = run_main(
        ["--tool", "verify", "--out-dir", str(directory), "--name", "kek-20990101T000000Z"]
    )
    assert code == EXIT_USAGE
    assert kc.KEK_TRIPLET_UNMEASURED in text
    assert "не по грамматике копии" not in text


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


def test_дефект_прав_источника_назван_и_отсылает_к_эталоном_починки(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = carrier_dir(tmp_path)
    source = make_source(tmp_path)

    gate_verdict: Any = deploy_policy.GateVerdict

    def broken_verdict(_context: object) -> object:
        return gate_verdict(
            ok=False, detail="KEK_MODE: мировые биты", failure_severity="fatal"
        )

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
