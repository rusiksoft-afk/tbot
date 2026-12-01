"""Проверки хозяйского входа гейта `scripts/deploy_check_host.py` (`ADR-033`, задача `T-718`).

Повод у этих тестов конкретный и измеренный: `scripts/deploy_check.py` на хозяйской машине
площадки не исполняется (`ModuleNotFoundError: No module named 'packages'`, замер 2026-12-01),
то есть пункт чек-листа `TZ` §4 «права файлов секретов, форма DSN, digest» был бумагой. Второй
вход обязан (а) не требовать зависимостей приложения, (б) не врать про то, чего он не видит:
именно поэтому здесь проверяются и вердикты, и список «вне зоны видимости», и то, что зелёная
пустая строка не выдаётся за проверку.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest

from tests.paths import load_script

deploy_check_host = load_script("deploy_check_host")
deploy_policy = load_script("deploy_policy")

POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="права и владелец файлов — только POSIX")


def _fill(directory: Path, values: dict[str, str], mode: int = 0o600) -> None:
    for name, value in values.items():
        path = directory / name
        path.write_bytes(value.encode("utf-8"))
        if os.name == "posix":
            path.chmod(mode)


@pytest.fixture
def secrets_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "secrets"
    directory.mkdir()
    return directory


def test_контур_по_умолчанию_боевой_а_не_песочница(monkeypatch: pytest.MonkeyPatch) -> None:
    """Иначе на живой площадке гейт молча перестал бы требовать точные режимы прав.

    `Settings.contour` по умолчанию — `sandbox`, и хозяйский вход это значение унаследовать не
    вправе: у него нет `Settings`, а строгость разбора секретов зависит именно от контура
    (`ADR-031` п. 2).
    """
    monkeypatch.delenv("TBOT_CONTOUR", raising=False)
    monkeypatch.delenv("TBOT_CONFIRM_PRODUCTION", raising=False)
    contour, confirmed = deploy_check_host.contour_from_environment(None)
    assert contour == "production"
    assert confirmed is False

    monkeypatch.setenv("TBOT_CONTOUR", "paper")
    monkeypatch.setenv("TBOT_CONFIRM_PRODUCTION", "yes")
    assert deploy_check_host.contour_from_environment(None) == ("paper", True)

    monkeypatch.setenv("TBOT_CONTOUR", "  ")
    monkeypatch.setenv("TBOT_CONFIRM_PRODUCTION", "false")
    contour, confirmed = deploy_check_host.contour_from_environment(None)
    assert contour == "production", "пустое значение контура не имеет права быть песочцей"
    assert confirmed is False

    # Флаг команды важнее окружения: прогон на CI-раннере и стенде задаётся явно.
    assert deploy_check_host.contour_from_environment("sandbox")[0] == "sandbox"


def test_боевой_контур_без_подтверждения_блокируется() -> None:
    """То же правило, что у `check_contour` в `deploy_check.py` (TZ §2.4)."""
    result, severity = deploy_check_host.check_contour("production", False)
    assert not result.ok
    assert severity == deploy_check_host.FATAL
    assert "TBOT_CONFIRM_PRODUCTION" in result.detail

    result, _ = deploy_check_host.check_contour("production", True)
    assert result.ok, result.detail


def test_вне_боевого_контура_гейт_говорит_что_права_он_не_проверяет() -> None:
    result, severity = deploy_check_host.check_contour("paper", False)
    assert result.ok
    assert severity == deploy_check_host.WARN
    assert "точные режимы прав" in result.detail


def test_опечатка_в_контуре_это_отказ_а_не_замечание() -> None:
    result, severity = deploy_check_host.check_contour("produkshn", True)
    assert not result.ok
    assert severity == deploy_check_host.FATAL
    assert "вне грамматики" in result.detail


def test_база_объявлена_вне_зоны_и_называет_где_она_проверяется() -> None:
    """Строка обязана существовать: отсутствующая строка неотличима от «проверено и хорошо».

    Проверка не имеет права притворяться зелёной: у базы нет опубликованного порта
    (`deploy/compose.prod.yaml`, п. 2 шапки), а `psycopg` на хосте нет.
    """
    result = deploy_check_host.check_database_out_of_scope()
    assert result.ok
    assert result.severity == deploy_check_host.WARN
    assert "pg_isready" in result.detail
    assert "compose.prod.yaml" in result.detail
    assert "psycopg" in result.detail
    reasons = dict(deploy_check_host.OUT_OF_SCOPE)
    assert "database" in reasons


def test_список_вне_зоны_покрывает_известные_разрывы() -> None:
    """Ни один из этих разрывов не закрыт хозяйским прогоном — и вывод обязан это говорить.

    `secret_readability_in_container` закрывает проба job'а `compose-smoke` (`ADR-032`),
    `perimeter_certificate` — отдельная задача `T-716`, `kek_file` не сверяет ни один гейт.
    """
    names = {name for name, _reason in deploy_check_host.OUT_OF_SCOPE}
    assert names == {
        "database",
        "secret_readability_in_container",
        "kek_file",
        "ca_root_expiry",
        "perimeter_certificate",
        "container_states",
    }
    for _name, reason in deploy_check_host.OUT_OF_SCOPE:
        assert reason.strip(), "список вне зоны не вправе быть пустыми ярлыками"


def test_артефакт_корня_в_клоне_принимается_по_закреплённому_якорю() -> None:
    result = deploy_check_host.check_ca_artifact()
    assert result.ok, result.detail
    assert "ca_policy" in result.detail


def test_отсутствующий_артефакт_корня_называется_артефактом(tmp_path: Path) -> None:
    result = deploy_check_host.check_ca_artifact(tmp_path / "нет-такого.pem")
    assert not result.ok
    assert result.name == "ca_artifact"
    assert result.severity == deploy_check_host.FATAL


def test_отсутствующая_связка_доверия_отказывается_отдельной_строкой(tmp_path: Path) -> None:
    """Связка дистрибутива — то, чего полный гейт из контейнера не видит вовсе."""
    result = deploy_check_host.check_ca_trust_store(tmp_path / "ca-certificates.crt")
    assert not result.ok
    assert "не найдена" in result.detail


def test_чужая_связка_доверия_называет_пропущенный_шаг(tmp_path: Path) -> None:
    """Связка есть, но закреплённого корня в ней нет: оператор не выполнил `update-ca-certificates`."""
    bundle = tmp_path / "ca-certificates.crt"
    bundle.write_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    result = deploy_check_host.check_ca_trust_store(bundle)
    assert not result.ok
    assert "update-ca-certificates" in result.detail
    assert result.severity == deploy_check_host.FATAL


def test_канал_telegram_отказывается_если_socks_не_слушает(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise ConnectionRefusedError("нет слушателя")

    monkeypatch.setattr(socket, "create_connection", refuse)
    result = deploy_check_host.check_telegram_path("127.0.0.1", 10800, deploy_check_host.FATAL)
    assert not result.ok
    assert result.severity == deploy_check_host.FATAL
    assert "tbot-tunnel" in result.detail


def test_канал_telegram_принимает_отвечающий_socks(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Socket:
        def __enter__(self) -> _Socket:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(socket, "create_connection", lambda *_a, **_k: _Socket())
    result = deploy_check_host.check_telegram_path("127.0.0.1", 10800, deploy_check_host.FATAL)
    assert result.ok, result.detail
    assert "из контейнера" in result.detail


@POSIX_ONLY
def test_эталонный_каталог_проходит_а_600_root_root_отказывается(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Половинка того же контроля, что исполняется в CI: разбор общий с `deploy_check.py`.

    Владелец замазан: в CI тесты идут не от root. Половину «600 root:root обязан отказывать»
    держит этот же тест на Linux-раннере — на Windows ветки с правами пропускаются, и именно
    поэтому CI-шаг с настоящим каталогом существует (`ADR-033`, «Проверки»).
    """
    monkeypatch.setattr(deploy_policy, "secret_ownership_ok", lambda _s, _n=None: True)
    values = {
        "db_password": "a" * 32,
        "db_url": "postgresql+psycopg://tbot:" + "a" * 32 + "@postgres:5432/tbot",
        "telegram_token": "123456789:AAHabcdefghij_klmnopqrstuvwxy012345",
        "telegram_socks_pass": "ci-stand-tunnel-password",
        "ghcr_token": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        "backup_key": "b" * 64,
    }
    _fill(secrets_dir, values, mode=0o640)
    (secrets_dir / "ghcr_token").chmod(0o600)
    context = deploy_policy.GateContext(contour="production", secrets_dir=secrets_dir)
    files, shapes = deploy_check_host.check_secret_verdicts(context)
    assert files.ok, files.detail
    assert shapes.ok, shapes.detail

    (secrets_dir / "db_password").chmod(0o600)
    files, shapes = deploy_check_host.check_secret_verdicts(context)
    assert not files.ok
    assert "db_password: права 0o600, нужно 0o640" in files.detail
    assert files.severity == deploy_check_host.FATAL
    assert shapes.ok, "права сломаны — форма значений остаётся верной"


def test_форма_значений_не_выдаёт_пустоту_за_проверку(secrets_dir: Path) -> None:
    """Зелёная строка «соответствует» при нулевом числе прочитанных файлов — это зелёная фальшь.

    Причина обычно в другом каталоге (`--secrets-dir`) или в отсутствии root: вывод обязан
    называть и то, и другое, и оставаться замечанием, а не отказом.
    """
    context = deploy_policy.GateContext(contour="production", secrets_dir=secrets_dir)
    verdict = deploy_policy.evaluate_secret_shapes(context)
    assert verdict.ok
    assert verdict.note_severity == deploy_policy.WARN
    assert "не прочитано ни одного файла" in verdict.detail
    # Тот же API, что и в POSIX-ветке с правами: уровень вердикта несёт `severity` (объект
    # `CheckResult`), а не `failure_severity` (это поле объекта разбора `SecretVerdict`). Строка
    # исполняется и на dev-машине, но сверяет именно форму API: на Windows права не считаются, и
    # там уровень — замечание, а не отказ. Опечатка в имени поля стоит красным прогоном CI
    # (замер `46642925295`: POSIX-ветка с правами её не сторожит).
    files, shapes = deploy_check_host.check_secret_verdicts(context)
    assert hasattr(files, "severity")
    assert not hasattr(files, "failure_severity")
    assert hasattr(shapes, "severity")


def test_пропуск_живых_точек_брокера_и_канала_отмечен_замечанием(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`--skip-broker` и `--skip-telegram` не имеют права выглядеть как «проверено»."""
    deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            "deploy/secrets",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    lines = {item["name"]: item for item in payload["checks"]}
    for name in ("broker_tls", "telegram_path"):
        assert lines[name]["ok"] is True
        assert lines[name]["severity"] == "warn"
        assert "пропущена" in lines[name]["detail"]


def test_вывод_json_содержит_имя_гейта_контур_и_список_вне_зоны(
    capsys: pytest.CaptureFixture[str], secrets_dir: Path
) -> None:
    code = deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "production",
            "--secrets-dir",
            str(secrets_dir),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["gate"] == "deploy_check_host"
    assert payload["contour"] == "production"
    assert payload["production_confirmed"] is False
    # На машине без подтверждения, chronyd и SOCKS гейт обязан отказать, а не «готово».
    assert code == 1
    assert payload["passed"] is False
    names = {item["name"] for item in payload["checks"]}
    assert {
        "secret_files",
        "secret_shapes",
        "ca_artifact",
        "ca_trust_store",
        "telegram_path",
        "chronyd",
        "chrony_enabled",
        "clock_offset",
        "resources",
        "database",
    } <= names
    assert {item["name"] for item in payload["out_of_scope"]} == {
        name for name, _reason in deploy_check_host.OUT_OF_SCOPE
    }


def test_текстовый_вывод_перечисляет_вне_зоны(capsys: pytest.CaptureFixture[str]) -> None:
    deploy_check_host.main(
        [
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            "deploy/secrets",
        ]
    )
    out = capsys.readouterr().out
    assert "вне зоны видимости этого входа" in out
    assert "pg_isready" in out
    assert "T-716" in out


def test_смещение_часов_без_снимка_это_замечание_а_не_готово(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Часы на площадке меряет `chronyc tracking`; без снимка гейт обязан это признать.

    Хозяйский вход не запускает дочерних процессов (тот же приём, что у
    `scripts/prod_bootstrap_check.py`), поэтому он не может сам вызвать `chronyc` — и не имеет
    права изображать замер косвенными признаками.
    """
    deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            "deploy/secrets",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    line = {item["name"]: item for item in payload["checks"]}["clock_offset"]
    assert line["ok"] is True
    assert line["severity"] == "warn"
    assert "chronyc tracking" in line["detail"]
