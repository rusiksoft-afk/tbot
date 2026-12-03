"""Права файла ключей KEK: разбор `deploy_policy.evaluate_kek_file` и оба входа гейта.

Задача `T-719` (`ADR-041`, `TZ` §8.4, `ADR-014` п. 5). До неё права `kek.json` не сверял ни один
вход: файл вне каталога секретов, его заводит отдельный инструмент, а список вне зоны хозяйского
входа называл это отдельным пунктом. Цена такого пробела — не «строка в чек-листе», а нерабочие
привязки TOTP у всех учётных записей: их секреты зашифрованы этим ключом, второго экземпляра нет.

Отдельный файл, а не соседство с `test_deploy_check_secrets.py`, у этого набора одна причина:
у файла ключей свой инструмент, свой каталог и своя норма прав. Смешать их — значит потом чинить
«файл секрета» правкой в тесте файла ключей, как это уже случалось с каталогами на площадке.

Половинки с правами исполняются только на POSIX: на dev-машине (Windows) POSIX-бита нет, и ровно
поэтому ветка «прав не видно» обязана быть отдельным токеном, а Linux-прогон — обязательной
половиной приёмки (`ADR-033`, тот же смысл, что у шага job'а `deploy-check`).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from packages.common.config import Contour, Settings
from tests.paths import SCRIPTS, load_script

deploy_policy = load_script("deploy_policy")
deploy_check = load_script("deploy_check")
deploy_check_host = load_script("deploy_check_host")

POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="права и владелец файлов — только POSIX")

# Поддельный KEK: это не ключ, а маркер. Он нужен ровно для одной проверки — что в выводе гейта
# нет ни значения, ни его частей (`TZ` §8.4 «красное» правило, публичный репозиторий `ADR-019`).
KEK_MARKER = "QUJDREVGb2lrMjM0NTY3ODkwYWJjZGVmZ2hpamts"  # 44 символа base64, «не настоящий»


@pytest.fixture
def keys_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "keys"
    directory.mkdir()
    return directory


def _kek_file(
    directory: Path,
    *,
    mode: int = 0o640,
    dir_mode: int = 0o700,
    payload: bytes | None = None,
) -> Path:
    """Каталог и файл в эталонной форме инструмента (`0700` каталог, `0640` файл)."""
    directory.chmod(dir_mode)
    path = directory / str(deploy_policy.KEK_FILE_NAME)
    path.write_bytes(payload if payload is not None else KEK_MARKER.encode("utf-8"))
    path.chmod(mode)
    return path


def _context(directory: Path, contour: Contour = Contour.PRODUCTION) -> object:
    """Контекст разбора без pydantic-настроек: ровно в таком виде его получает хозяйский вход."""
    return deploy_policy.GateContext(
        contour=contour.value, kek_file=directory / deploy_policy.KEK_FILE_NAME
    )


# ─── реестр: одно место, а не третья копия правил ─────────────────────────────────────────


def test_числа_реестра_не_разъезжаются_внутри_политики() -> None:
    """Внутри одного модуля читатель файлового секрета и читатель файла ключей — одно число.

    Числа прав у файла ключей живут в трёх местах по разным причинам: инструмент их ставит,
    приложение задаёт предел (шире нормы — `ADR-014` п. 5), гейт требует норму инструмента.
    Равенство с инструментом, пределом приложения и путями из compose сверяет контракт
    `tests/contract/test_vps_artifacts.py` — там у этих чисел есть второй свидетель (`USER` из
    `deploy/Dockerfile`). Здесь остаётся ровно то, что видно только внутри реестра: два каталога
    `/etc/tbot` не имеют права получать разную группу читателя, иначе починка прав одного каталога
    не чинила бы другой (урок `ADR-031`: вход требовал `600 root:root` от файлов, которые compose
    читает группой процесса, и расхождение молчало до первого живого прогона).
    """
    assert deploy_policy.KEK_OWNER_GID == deploy_policy.SECRET_GID_APP, (
        "внутри одного модуля gid читателя строкового секрета и gid читателя файла ключей не "
        "имеют права быть двумя разными числами"
    )
    assert deploy_policy.KEK_OWNER_UID == 0, (
        "владелец файла ключей перестал быть хозяйским: правку каталога ключей должен уметь "
        "делать только root, как и каталогом секретов"
    )
    assert deploy_policy.KEK_DIR_MODE == 0o700, (
        "норма каталога ключей разъехалась внутри реестра: `docs/runbook/kek-keys.md §4` держит "
        "её как контракт площадки (замер 2026-11-22), а не как пожелание"
    )
    assert (
        deploy_policy.KEK_FILE_PATH.parent == deploy_policy.KEK_KEYS_DIR
    ), "каталог ключей вычисляется не из пути файла: у пробы и у доклада разные каталоги"


def test_наборы_токенов_замкнуты_и_читаются_из_политики() -> None:
    """Каждый вердикт имеет имя; свободный текст доклада контракт не различает."""
    verdicts = deploy_policy.KEK_VERDICTS
    assert isinstance(verdicts, tuple)
    assert len(set(verdicts)) == len(verdicts) >= 7, f"токены не различимы: {verdicts}"
    assert verdicts[0] == deploy_policy.KEK_OK, "положительный токен обязан быть первым в порядке"
    source = (SCRIPTS / "deploy_policy.py").read_text(encoding="utf-8")
    for token in verdicts:
        assert f'"{token}"' in source, f"токен {token} объявлен, но не используется в разборе"
    # Токены не должны быть подстроками друг друга: CI сверяет их вхождением в строку доклада.
    for token in verdicts:
        others = [other for other in verdicts if other != token and token in other]
        assert not others, f"{token} является подстрокой {others}: вердикты неразличимы"


def test_оба_входа_докладывают_права_ключа_одной_строкой() -> None:
    """И полный гейт, и хозяйский вход обязаны иметь строку `kek_file` — и только один разбор."""
    for name in ("deploy_check.py", "deploy_check_host.py"):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "check_kek_file(" in text, f"{name}: строки права файла ключей нет"
        assert (
            "evaluate_kek_file" in text
        ), f"{name}: разбор не делегирован общему модулю политик — это копия правил (ADR-031)"
        # Третьего набора чисел у входа нет: режимы берутся из реестра, а не из литерала.
        for literal in ("0o640", "0o700", "0o600"):
            assert literal not in text, f"{name}: у входа появился свой литерал прав {literal}"
        assert (
            "/etc/tbot/keys" not in text
        ), f"{name}: путь каталога ключей повторён у входа, а не взят из реестра"
    # У строки нет пропуска: «мы не смотрели на ключ» неотличимо от «ключ в порядке».
    host = (SCRIPTS / "deploy_check_host.py").read_text(encoding="utf-8")
    assert "--skip-kek" not in host, "у строки файла ключей появился флаг пропуска"
    assert '"--kek-file"' in host, "у хозяйского входа нет пути файла ключей"


# ─── положительная и отрицательная половины разбора (POSIX) ───────────────────────────────


@POSIX_ONLY
def test_эталонный_набор_инструмента_принимается_и_называет_метаданные(
    keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Файл и каталог в форме `keys_setup.py` — зелёный вердикт с длиной и режимом.

    Владелец замазан: прогоны тестов идут не от root, а пара `root:gid 10001` на живой площадке
    проверяется тем же кодом (`kek_ownership_ok` — точка подмены, та же форма, что у
    `secret_ownership_ok`).
    """
    monkeypatch.setattr(deploy_policy, "kek_ownership_ok", lambda _info: True)
    _kek_file(keys_dir)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert verdict.ok, verdict.detail
    assert deploy_policy.KEK_OK in verdict.detail
    for marker in (deploy_policy.KEK_FILE_NAME, oct(deploy_policy.KEK_FILE_MODE), "байт"):
        assert marker in verdict.detail, f"доклад не называет {marker!r}: {verdict.detail}"
    assert KEK_MARKER not in verdict.detail, "в докладе появилось значение файла ключей"


@POSIX_ONLY
def test_режим_644_отказывается_именно_как_дефект_прав(
    keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Мировые биты на файле ключей — отказ, и отказ с текстом про режим, а не «что-то не так».

    `0644` проходит и предел приложения, и «файл существует»: это ровно тот дефект, который
    `ADR-014` п. 5 запрещает, — ключ читают все учётные записи машины.
    """
    monkeypatch.setattr(deploy_policy, "kek_ownership_ok", lambda _info: True)
    _kek_file(keys_dir, mode=0o644)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert not verdict.ok
    assert verdict.detail.startswith(deploy_policy.KEK_MODE)
    assert "мировые биты запрещены" in verdict.detail
    assert verdict.failure_severity == deploy_policy.FATAL


@POSIX_ONLY
def test_режим_600_в_бою_отказывается_как_отклонение_от_нормы_инструмента(
    keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Половина, из-за которой файл ключей вообще стоит мерять на площадке.

    `0600` — не «шире нормы», а уже: предел приложения его пропускает (`KEK_FILE_MODE_MAX`
    разрешает любые биты до `0640`), а процесс состава под gid 10001 ключ прочитать не может
    (`ADR-005`: ровно тот дефект, что был с `db_url` 2026-11-20, когда диагностика была зелёной).
    Владелец здесь замазан намеренно: краснеть должен ровно режим, иначе отказ нельзя отнести
    на конкретное правило.
    """
    monkeypatch.setattr(deploy_policy, "kek_ownership_ok", lambda _info: True)
    _kek_file(keys_dir, mode=0o600)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert not verdict.ok
    assert verdict.detail.startswith(deploy_policy.KEK_MODE), verdict.detail
    assert (
        f"права 0o600, нужно {oct(deploy_policy.KEK_FILE_MODE)}" in verdict.detail
    ), f"отказ не называет пару «что нашли и что нужно»: {verdict.detail}"
    assert "--remed" in verdict.detail, (
        "отказ не говорит, как его чинят без смены значения: у ключа перезапись равносильна "
        "потере всех привязок"
    )


@POSIX_ONLY
def test_чужой_владелец_отказывается_только_в_боевом_контюре(
    keys_dir: Path,
) -> None:
    """Пара `root:gid 10001` требуется в бою; на машине тестов владелец другой — и это замечание.

    Без root файл ключей заводится штатно (`keys_setup.py --expect-owner any` — тот же прогон,
    что в CI job'а `compose-smoke`), поэтому красное «не тот владелец» вне боя означало бы
    отказ, который ничему не помогает и потому будет обходиться.
    """
    _kek_file(keys_dir)
    info = (keys_dir / str(deploy_policy.KEK_FILE_NAME)).stat()
    if (info.st_uid, info.st_gid) == (
        int(deploy_policy.KEK_OWNER_UID),
        int(deploy_policy.KEK_OWNER_GID),
    ):
        pytest.skip(
            "прогон уже идёт с нормой площадки: чужого владельца для сравнения нет "
            "(на CI это раннер не от root, на живой ВМ норму мерит другой прогон)"
        )
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir, Contour.PRODUCTION))
    assert not verdict.ok
    assert deploy_policy.KEK_OWNER in verdict.detail.split(":", 1)[0], verdict.detail
    assert verdict.failure_severity == deploy_policy.FATAL

    outside = deploy_policy.evaluate_kek_file(_context(keys_dir, Contour.PAPER))
    assert outside.ok, outside.detail


@POSIX_ONLY
def test_вне_боевого_контюра_точные_режимы_и_владелец_не_требуются(
    keys_dir: Path,
) -> None:
    """Dev-стенд заводит файл без root (`--expect-owner any`) — и не обязан краснеть.

    Вне боя отказ остаётся замечанием (`failure_severity == warn`), потому что красное «не тот
    владелец» на машине, где владелец другой по устройству, — это отказ, который ничему не
    помогает и потому будет обходиться.
    """
    _kek_file(keys_dir, mode=0o600)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir, Contour.PAPER))
    assert verdict.ok, verdict.detail
    assert deploy_policy.KEK_OK in verdict.detail


@POSIX_ONLY
def test_мировые_биты_отклоняются_и_вне_боевого_контюра(
    keys_dir: Path,
) -> None:
    """«Вне боя не спрашиваем» не распространяется на доступ «всем»: он красен в любом контуре."""
    _kek_file(keys_dir, mode=0o644)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir, Contour.SANDBOX))
    assert not verdict.ok
    assert deploy_policy.KEK_MODE in verdict.detail
    # Вне боя уровень — замечание: на площадке это блокирует, на стенде — наводит на мысль.
    assert verdict.failure_severity == deploy_policy.WARN


@POSIX_ONLY
def test_пустой_файл_ключа_не_зелёный(keys_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Пустой файл — не «ключ с нулевой длиной», а «связку не прочитать»."""
    monkeypatch.setattr(deploy_policy, "kek_ownership_ok", lambda _info: True)
    _kek_file(keys_dir, payload=b"")
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert not verdict.ok
    assert verdict.detail.startswith(deploy_policy.KEK_MISSING)
    assert "пуст" in verdict.detail


@POSIX_ONLY
def test_отсутствующий_каталог_и_отсутствующий_файл_называются_по_разному(
    tmp_path: Path,
) -> None:
    """Отказ обязан называть, чего именно нет: «ключа нет» и «каталога нет» чинятся по-разному."""
    absent = tmp_path / "нет-такого-каталога"
    verdict = deploy_policy.evaluate_kek_file(_context(absent, Contour.PRODUCTION))
    assert not verdict.ok
    assert verdict.detail.startswith(deploy_policy.KEK_MISSING)
    assert "не найден" in verdict.detail
    assert (
        "keys_setup" in verdict.detail
    ), f"отказ не называет инструмент, который заводит каталог: {verdict.detail}"

    empty_dir = tmp_path / "keys-bez-fayla"
    empty_dir.mkdir()
    empty_dir.chmod(0o700)
    second = deploy_policy.evaluate_kek_file(_context(empty_dir, Contour.PRODUCTION))
    assert not second.ok
    assert second.detail.startswith(deploy_policy.KEK_MISSING)
    assert deploy_policy.KEK_FILE_NAME in second.detail


@POSIX_ONLY
def test_режим_каталога_вне_нормы_это_отдельный_токен(
    keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`0755` вместо `0700`: имена файлов ключей видны чужим учётным записям.

    Инструмент называет это предупреждением, гейт — находкой (`ADR-041`): норма каталога
    зафиксирована `docs/runbook/kek-keys.md §4` как контракт площадки.
    """
    monkeypatch.setattr(deploy_policy, "kek_ownership_ok", lambda _info: True)
    _kek_file(keys_dir, dir_mode=0o755)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert not verdict.ok
    assert verdict.detail.startswith(deploy_policy.KEK_DIR)
    assert oct(deploy_policy.KEK_DIR_MODE) in verdict.detail


@POSIX_ONLY
def test_лишнее_имя_в_каталоге_ключа_называется_лишним(
    keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Каталог ключей замкнут, как каталог секретов: второй ключ — не «запасной экземпляр»."""
    monkeypatch.setattr(deploy_policy, "kek_ownership_ok", lambda _info: True)
    _kek_file(keys_dir)
    leftover = keys_dir / ".kek.json.tmp.4242"
    leftover.write_bytes(b"x")
    leftover.chmod(0o600)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert not verdict.ok
    assert deploy_policy.KEK_EXTRA in verdict.detail
    assert (
        leftover.name in verdict.detail
    ), f"лишнее имя не названо в отказе — чинить будет нечего: {verdict.detail}"

    # Вне боя лишние имена не проверяются: там каталог стенда собирают другие инструменты.
    outside = deploy_policy.evaluate_kek_file(_context(keys_dir, Contour.SANDBOX))
    assert outside.ok, outside.detail


@POSIX_ONLY
def test_несколько_находок_не_сливаются_в_один_текст(
    keys_dir: Path,
) -> None:
    """Порядок токенов детерминирован: два отказа в одном докладе читаются машиной."""
    _kek_file(keys_dir, mode=0o644, dir_mode=0o755)
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert not verdict.ok
    head = verdict.detail.split(":", 1)[0]
    tokens = [token for token in head.split("; ") if token]
    assert tokens == [
        token for token in deploy_policy.KEK_VERDICTS if token in tokens
    ], f"токены идут в произвольном порядке: {tokens}"
    assert deploy_policy.KEK_DIR in tokens
    assert deploy_policy.KEK_MODE in tokens


@POSIX_ONLY
def test_оба_входа_отдают_одинаковый_вердикт_о_правах_ключа(
    keys_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Полный гейт и хозяйский вход обязаны краснеть и зеленеть одинаково.

    `ADR-031` вырос из расхождения именно такого вида: один вход требовал `600 root:root` от
    файлов, которые compose читает группой процесса, и молчание длилось ровно до первого живого
    прогона.
    """
    monkeypatch.setattr(deploy_policy, "kek_ownership_ok", lambda _info: True)
    path = _kek_file(keys_dir, mode=0o644)
    context = _context(keys_dir)
    host_line = deploy_check_host.check_kek_file(context)
    assert host_line.name == "kek_file"
    assert not host_line.ok

    settings = Settings(
        contour=Contour.PRODUCTION,
        confirm_production=True,
        instance_name="test",
        secrets_dir=keys_dir.parent / "secrets",
        kek_file=path,
    )
    full_line = deploy_check.check_kek_file(settings)
    assert full_line.name == "kek_file"
    assert not full_line.ok
    assert (
        full_line.detail == host_line.detail
    ), "два входа говорят о правах ключа разное — копия политики вернулась (ADR-031)"
    assert full_line.severity == deploy_check.FATAL
    assert host_line.severity == deploy_check_host.FATAL


def test_на_платформе_без_posix_права_не_изображаются_зелёными(
    keys_dir: Path,
) -> None:
    """На Windows POSIX-бита нет: вердикт обязан называть отсутствие замера токеном."""
    if os.name == "posix":
        pytest.skip("на POSIX эта ветка не исполняется; она проверяется на dev-машине")
    verdict = deploy_policy.evaluate_kek_file(_context(keys_dir))
    assert verdict.ok
    assert verdict.note_severity == deploy_policy.WARN
    assert deploy_policy.KEK_UNMEASURED in verdict.detail
