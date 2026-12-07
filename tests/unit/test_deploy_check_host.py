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
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import mkdtemp
from typing import Protocol

import pytest

from tests.paths import ROOT, load_script

backup_catalog = load_script("backup_catalog")
update_window = load_script("update_window")
ca_policy = load_script("ca_policy")
deploy_check_host = load_script("deploy_check_host")
deploy_policy = load_script("deploy_policy")
tls_trust_probe = load_script("tls_trust_probe")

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
    `kek_document_shape` — формат документа ключей, его разбирают `keys_setup --check` и
    приложение, а права файла ключей с `ADR-041` (`T-719`) закрыты строкой `kek_file` и вне зоны
    больше не значатся: прежний пункт `kek_file` был честным ровно до этого среза («ни один гейт
    его права не сверяет»), и оставлять его в списке было бы враньём в противоположную сторону.
    `copy_schedule` — не закрыто по решению контракта:
    планировщик копий-основ заводит только заказчик (`ADR-003`), порога «копия устарела» не
    задавано (`ADR-034`), поэтому строка `backup_copies` называет возраст числом, но на возраст не
    жалуется (`ADR-035`). `perimeter_external_path` — вторая половина того же разговора после
    `ADR-036`: срок листа, который раздаёт этой машине её же прокси, вход мерит строкой
    `perimeter_cert`, а DNS, группу безопасности и `ufw` — нет, и обязан назвать это списком.
    `control_registry_live_schema` — граница строки `control_registry` (`ADR-078`): у входа нет
    драйвера базы и нет опубликованного порта, поэтому отношение за отношением он спросить не
    может, а сверяет реестр клона с головой схемы, записанной последней копией.
    """
    names = {name for name, _reason in deploy_check_host.OUT_OF_SCOPE}
    assert names == {
        "database",
        "secret_readability_in_container",
        "kek_document_shape",
        "ca_root_expiry",
        "perimeter_external_path",
        "container_states",
        "copy_schedule",
        "control_registry_live_schema",
    }, (
        "список вне зоны закрыт: `kek_file` из него убран вместе с правом сверять права файла "
        "ключей (ADR-041), а вместо него назван разрыв, который остался, — формат документа"
    )
    for _name, reason in deploy_check_host.OUT_OF_SCOPE:
        assert reason.strip(), "список вне зоны не вправе быть пустыми ярлыками"

    # Замена обязана объяснять читателю, что про файл ключей спросили: иначе пункт со словом
    # `kek` в списке вне зоны читают как «про ключ ничего не смотрели».
    kek_reason = dict(deploy_check_host.OUT_OF_SCOPE)["kek_document_shape"]
    for marker in ("kek_file", "ADR-041", "keys_setup"):
        assert marker in kek_reason, (
            f"в причине вне зоны нет {marker!r}: читатель списка не поймёт, что права файла "
            "ключей меряются строкой `kek_file`, а не разбирается только формат"
        )

    reason = dict(deploy_check_host.OUT_OF_SCOPE)["perimeter_external_path"]
    assert "perimeter_cert" in reason, (
        "причина вне зоны не говорит, что именно вход всё-таки мерит: читатель списка решит, "
        "что про периметр не спрашивают вовсе"
    )
    assert "ADR-036" in reason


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
        "kek_file",
        "ca_artifact",
        "ca_trust_store",
        "telegram_path",
        "chronyd",
        "chrony_enabled",
        "clock_offset",
        "resources",
        "database",
        "backup_copies",
        "perimeter_cert",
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
    assert "perimeter_external_path" in out, "наружный путь периметра не назван вне зоны"
    assert "ADR-036" in out, "срок листа периметра закрыт срезом — вывод обязан это показывать"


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


# ─── строка `backup_copies`: состав копий докладывает вход, который видит носитель (`ADR-035`) ─
#
# Причина, по которой эти тесты вообще нужны: глубина отката равна возрасту старейшей копии-основы
# (`ADR-029` п. 35), копии и ретенция ручные (`ADR-003`), а процесса `jobs` на носителе быть не
# может (нет права читать каталог копий — `TZ` §14.10, `ADR-005`). Значит остаётся хозяйский вход,
# и у него проверяются три вещи: уровень вердикта по контуру, неразличимость «не мерили» и «копий
# нет», и то, что у строки нет способа пропуская.

CARRIER_MOMENT = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def _carrier(
    root: Path,
    *,
    kinds: dict[str, int] | None = None,
    bases: int | None = None,
    skip: tuple[str, ...] = (),
) -> Path:
    """Собрать носитель так, как его заводит хозяйственный порядок (`ADR-002` п. 1).

    Имена и манифесты строятся функциями самого `scripts/backup_catalog.py`: тест, собранный
    собственными литералами имён, проверял бы удобную ему грамматику, а не ту, что даёт
    инструментарий целости (`ADR-029` п. 26).
    """
    depth = dict(backup_catalog.KEEP_BY_KIND) if kinds is None else kinds
    keep = backup_catalog.BASE_KEEP_DEFAULT if bases is None else bases
    for label in backup_catalog.CARRIER_DIRS:
        if label in skip:
            continue
        (root / label).mkdir(parents=True, exist_ok=True)
    for kind, count in depth.items():
        for age in range(count):
            name = backup_catalog.new_name(kind, CARRIER_MOMENT - timedelta(days=age + 1))
            (root / "dumps" / name.dump_file).write_bytes(b"c" * 32)
            (root / "dumps" / name.sha_file).write_text(
                f"{'0' * 64}  *{name.dump_file}\n", encoding="utf-8"
            )
            (root / "dumps" / name.meta_file).write_text('{"meta_version": 1}\n', encoding="utf-8")
    for age in range(keep):
        name = backup_catalog.BaseName.new(CARRIER_MOMENT - timedelta(days=age + 1))
        cipher = root / "bases" / name.base_file
        cipher.write_bytes(b"b" * 32)
        (root / "bases" / name.sha_file).write_text(
            f"{backup_catalog.sha256_of_file(cipher)}  *{name.base_file}\n", encoding="utf-8"
        )
        meta: dict[str, object] = dict.fromkeys(backup_catalog.BASE_META_KEYS, 1)
        meta["meta_version"] = backup_catalog.META_VERSION
        meta["base_file"] = name.base_file
        meta["cipher_sha256"] = backup_catalog.sha256_of_file(cipher)
        meta["plain_sha256"] = "0" * 64
        meta["start_wal_file"] = f"{0x100 * (keep - age):024X}"
        meta["stop_wal_file"] = f"{0x900:024X}"
        backup_catalog.write_meta(
            root / "bases" / name.meta_file, meta, backup_catalog.BASE_META_KEYS
        )
    if "wal" not in skip:
        (root / "wal" / f"{0x100:024X}.gpg").write_bytes(b"w" * 16)
    return root


def _copies_context(carrier: Path, contour: str = "production") -> object:
    return deploy_policy.GateContext(
        contour=contour, secrets_dir=carrier.parent / "secrets", backup_carrier_dir=carrier
    )


def test_контрактный_набор_копий_принимается_и_называет_границу_и_глубину(tmp_path: Path) -> None:
    """Зелёная строка обязана быть читаемой: счёт, граница архива WAL и глубина отката.

    Строка «COPIES_OK» без чисел не отличалась бы от строки «копий ровно столько, сколько надо»,
    сказанной вслепую. Глубина отката — то, ради чего строка заведена: восстанавливать можно
    только до самой старшей копии-основы, которую оставляет ретенция.
    """
    carrier = _carrier(tmp_path / "carrier")
    result = deploy_check_host.check_backup_copies(_copies_context(carrier))
    assert result.name == "backup_copies"
    assert result.ok is True
    assert "COPIES_OK" in result.detail
    assert "глубина отката" in result.detail
    assert "000000000000000000000100" in result.detail, "нижняя граница архива WAL не названа"


def test_неполный_набор_копий_это_замечание_на_боевом_контуре(tmp_path: Path) -> None:
    """Нет еженедельных копий — вердикт отдельный, и на бою он не блокирует.

    Расписание копий заводит только заказчик (`ADR-003`), а преддеплойный дамп снимается порядком
    деплоя после гейта (`TZ` §14.10): блокирующий отказ означал бы, что гейт требует порога,
    которого в контракте нет. При этом молчать он не вправе.
    """
    carrier = _carrier(tmp_path / "carrier", kinds={"daily": 3, "weekly": 0, "pre-deploy": 3})
    result = deploy_check_host.check_backup_copies(_copies_context(carrier))
    assert result.ok is False
    assert result.severity == deploy_check_host.WARN
    assert "COPIES_INCOMPLETE" in result.detail
    assert "weekly" in result.detail, "не назван именно недостающий класс"


def test_разобранный_носитель_блокирует_и_называет_что_пропало(tmp_path: Path) -> None:
    """Каталога `wal` нет — это поломка площадки, а не вариант состава копий.

    Три каталога заводит хозяйственный порядок (`ADR-002` п. 1), поэтому их отсутствие — отказ
    боевого контура. Причина обязана называть имя каталога: «сводка не собралась» без имени
    отправляет оператора искать не там.
    """
    carrier = _carrier(tmp_path / "carrier", skip=("wal",))
    result = deploy_check_host.check_backup_copies(_copies_context(carrier))
    assert result.ok is False
    assert result.severity == deploy_check_host.FATAL
    assert "COPIES_UNMEASURED" in result.detail
    assert "wal" in result.detail


def test_носителя_нет_вовсе_и_это_отказ_а_не_пустой_список(tmp_path: Path) -> None:
    """Пути нет — строка обязана сказать, что состав не измерялся.

    Молчаливая зелёная строка на несуществующем пути была бы тем же дефектом, что «проверено всё»
    при непроверяемой проверке: отличить «копий нет» от «смотреть некуда» можно только словами.
    """
    missing = tmp_path / "нет-такого-носителя"
    result = deploy_check_host.check_backup_copies(_copies_context(missing))
    assert result.ok is False
    assert result.severity == deploy_check_host.FATAL
    assert "не измерялся" in result.detail


def test_вне_боя_отказ_носителя_становится_замечанием(tmp_path: Path) -> None:
    """Строгость берётся из контура, а не из строки: на dev-машине носителя нет по определению.

    Иначе хозяйский вход в песочце краснел бы по причине, которая к площадке отношения не имеет,
    и оператор перестал бы отличать «здесь носителя не бывает» от «на площадке копии пропали».
    """
    carrier = _carrier(tmp_path / "carrier", skip=("wal",))
    result = deploy_check_host.check_backup_copies(_copies_context(carrier, contour="sandbox"))
    assert result.ok is False
    assert result.severity == deploy_check_host.WARN
    assert "COPIES_UNMEASURED" in result.detail


def test_строка_состава_копий_есть_даже_при_двух_пропусках(
    capsys: pytest.CaptureFixture[str], secrets_dir: Path, tmp_path: Path
) -> None:
    """У строки нет пропуска: живые точки брокера и SOCKS пропускаемы, а носитель — нет.

    Оба пропуска существуют ровно для того, чтобы вход исполнялся там, где этих служб нет. Состав
    копий читается файловой системой: сослаться на «службы недоступны» для него нельзя, и
    disappearance строки из вывода неотличима от «копий нет».
    """
    carrier = _carrier(tmp_path / "carrier")
    deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            str(secrets_dir),
            "--carrier-dir",
            str(carrier),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    rows = {item["name"]: item for item in payload["checks"]}
    assert "backup_copies" in rows, "строка пропала из вывода при пропусках"
    assert rows["backup_copies"]["ok"] is True
    assert rows["backup_copies"]["severity"] == deploy_check_host.FATAL


def test_без_carrier_dir_гейт_мерит_путь_политики(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """На площадке каталог не передают: значение по умолчанию обязано быть путём политики.

    Ровно тот класс ошибки, что с каталогом секретов и портом SOCKS (`ADR-033`): путь, повторённый
    без привязки к оригиналу, расходится с хозяйскими скриптами, и гейт начинает мерить пустоту,
    докладывая о ней как о составе копий. Проверка подменяет саму константу политики — так
    видно, что у входа нет собственного литерала пути.
    """
    carrier = _carrier(tmp_path / "carrier")
    monkeypatch.setattr(deploy_policy, "PRODUCTION_BACKUP_CARRIER_DIR", carrier)
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            str(secrets),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    row = {item["name"]: item for item in payload["checks"]}["backup_copies"]
    assert row["ok"] is True, f"носитель политики не измерен: {row['detail'][:200]}"
    assert "COPIES_OK" in row["detail"]


# ─── Срок сертификата TLS-периметра (`ADR-036`, `T-716`) ───────────────────────────────────
#
# Датой эти проверки не торгуются: `notAfter` подставляется строкой в формате TLS, а сравнение
# идёт с `now`, переданным в разбор (`TZ`/постановка `T-716` требуют проверять срабатывание на
# подставной дате, а не ждать реального истечения листа). Ответы пробы строит сам конструктор
# `tls_trust_probe.Outcome`: тест обязан проходить через те же имена ярусов, что печатает живой
# прогон, иначе «что видит проба» и «что решает гейт» разъедутся незамеченными.


def _ssl_time(moment: datetime) -> str:
    """Строка срока в формате TLS-клиента: «Feb 18 15:36:29 2027 GMT»."""
    return moment.astimezone(UTC).strftime("%b %d %H:%M:%S %Y GMT")


def _perimeter_outcome(verdict: str, not_after: datetime | None) -> object:
    raw = _ssl_time(not_after) if not_after is not None else None
    expiry = ca_policy.evaluate_expiry(raw)
    return tls_trust_probe.Outcome(
        verdict,
        "127.0.0.1",
        443,
        "служебное рукопожатие",
        None,
        raw,
        10,
        expiry.verdict,
        expiry.days_left,
    )


def _perimeter_probe(verdict: str, not_after: datetime | None) -> Callable[..., object]:
    """Подставное рукопожатие: ответ пробы задают аргументы, а не сеть и не дата машины."""

    def fake(*_args: object, **_kwargs: object) -> object:
        return _perimeter_outcome(verdict, not_after)

    return fake


def _perimeter_context(contour: str = "production") -> object:
    return deploy_policy.GateContext(contour=contour)


def test_лист_с_запасом_принимается_и_называет_остаток() -> None:
    """Зелёная строка обязана быть числом: «срок в норме» без остатка неотличимо от догадки."""
    moment = datetime.now(UTC) + timedelta(days=45)
    result = deploy_check_host.check_perimeter_certificate(
        _perimeter_context(),
        "127.0.0.1",
        443,
        "tbot.rusiksoft.ru",
        probe=_perimeter_probe(tls_trust_probe.VERIFIED, moment),
    )
    assert result.name == "perimeter_cert"
    assert result.ok is True
    assert ca_policy.EXPIRY_OK in result.detail
    assert "4" in result.detail, "остаток в сутках не назван числом"
    assert "tbot.rusiksoft.ru" in result.detail, "SNI пробы не назван: непонятно, чей лист мерился"


def test_остаток_меньше_порога_это_замечание_а_не_отказ_деплоя() -> None:
    """Порог `TZ` §12.4 ниже самостоятельного перевыпуска Let's Encrypt — значит лист ещё жив.

    Блокировать деплой на этом остатке означало бы завести запрет, которого в контракте нет
    (тот же смысл, что у `COPIES_INCOMPLETE` в `ADR-035`): сигнал обязан прозвучать, а не
    остановить работу. Ровно поэтому у яруса отдельный токен и отдельный уровень.
    """
    moment = datetime.now(UTC) + timedelta(days=2)
    result = deploy_check_host.check_perimeter_certificate(
        _perimeter_context(),
        "127.0.0.1",
        443,
        "tbot.rusiksoft.ru",
        probe=_perimeter_probe(tls_trust_probe.VERIFIED, moment),
    )
    assert result.ok is False
    assert result.severity == deploy_check_host.WARN
    assert ca_policy.EXPIRY_SOON in result.detail


def test_граница_порога_считается_от_полного_суток_вниз() -> None:
    """13.9 суток — это ещё не 14: округление вверх молча проглотило бы сутки порога.

    Порог `TZ` §12.4 сформулирован как «меньше 14 суток», поэтому ярус обязан появиться и на
    остатке 13 суток 20 часов. Проверка строится на значении, которое при округлении «до
    ближайшего» дало бы 14 и прошло бы зелёным.
    """
    moment = datetime.now(UTC) + timedelta(days=ca_policy.MIN_LEAF_DAYS_LEFT - 1, hours=20)
    result = deploy_check_host.check_perimeter_certificate(
        _perimeter_context(),
        "127.0.0.1",
        443,
        "tbot.rusiksoft.ru",
        probe=_perimeter_probe(tls_trust_probe.VERIFIED, moment),
    )
    assert result.ok is False, f"остаток у порога принят зелёным: {result.detail}"
    assert ca_policy.EXPIRY_SOON in result.detail


def test_истёкший_лист_блокирует_боевой_контур() -> None:
    """Мёртвый HTTPS на периметре — не замечание о сертификате, а нерабочая панель.

    Поднимать новую версию поверх мёртвого периметра — значит закрепить отказ; повторный выпуск
    к тому же упирается в лимит Let's Encrypt (`AGENTS.md`), поэтому «само перевыпустится» здесь
    не компенсирующий механизм.
    """
    moment = datetime.now(UTC) - timedelta(days=1)
    result = deploy_check_host.check_perimeter_certificate(
        _perimeter_context(),
        "127.0.0.1",
        443,
        "tbot.rusiksoft.ru",
        probe=_perimeter_probe(tls_trust_probe.VERIFIED, moment),
    )
    assert result.ok is False
    assert result.severity == deploy_check_host.FATAL
    assert ca_policy.EXPIRY_EXPIRED in result.detail


def test_цепочка_вне_доверия_это_отказ_а_не_замечание_о_сроке() -> None:
    """`unverified` — про доверие, а не про срок: подмена под него ярус потеряла бы дефект.

    Именно этот исход браузер показывает как `NET::ERR_CERT_…` (подмена листа или отсутствие
    корня в связке), и превратить его в «срок не разобран» значило бы отправить оператора
    проверять календарь вместо цепочки.
    """
    result = deploy_check_host.check_perimeter_certificate(
        _perimeter_context(),
        "127.0.0.1",
        443,
        "tbot.rusiksoft.ru",
        probe=_perimeter_probe(tls_trust_probe.UNVERIFIED, None),
    )
    assert result.ok is False
    assert result.severity == deploy_check_host.FATAL
    assert tls_trust_probe.UNVERIFIED in result.detail
    assert "доверие" in result.detail


def test_периметр_не_отвечает_и_это_отказ_с_отдельным_смыслом() -> None:
    """Нет рукопожатия — нет и ответа о сроке; зелёной строки здесь быть не может.

    На самой ВМ это означает, что край не опубликован (или контейнер `caddy` не поднят), и перед
    деплоем об этом надо сказать, а не промолчать: публикация 443 — то, что проверяет приёмка
    `docs/acceptance/tls-edge.md`.
    """
    result = deploy_check_host.check_perimeter_certificate(
        _perimeter_context(),
        "127.0.0.1",
        443,
        "tbot.rusiksoft.ru",
        probe=_perimeter_probe(tls_trust_probe.UNREACHABLE, None),
    )
    assert result.ok is False
    assert result.severity == deploy_check_host.FATAL
    assert tls_trust_probe.UNREACHABLE in result.detail
    assert ca_policy.EXPIRY_UNKNOWN in result.detail


def test_вне_боя_отказ_периметра_становится_замечанием() -> None:
    """Строгость берётся из контура: на dev-машине и в CI своего периметра нет по определению."""
    moment = datetime.now(UTC) - timedelta(days=1)
    result = deploy_check_host.check_perimeter_certificate(
        _perimeter_context(contour="sandbox"),
        "127.0.0.1",
        443,
        "tbot.rusiksoft.ru",
        probe=_perimeter_probe(tls_trust_probe.VERIFIED, moment),
    )
    assert result.ok is False
    assert result.severity == deploy_check_host.WARN


def test_значение_по_умолчанию_мерит_публикацию_а_не_угадку(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    secrets_dir: Path,
) -> None:
    """Без `--perimeter-*` вход мерит адрес и имя из политики — своего литерала у него нет.

    Тот же класс расхождения, что с каталогом секретов и путём носителя (`ADR-033`): значение,
    повторённое без привязки к оригиналу, однажды расходится с Caddyfile, и гейт начинает мерить
    имя, которое наружу не отдаётся.
    """
    monkeypatch.setattr(deploy_policy, "PERIMETER_PROBE_HOST", "127.0.0.1")
    monkeypatch.setattr(deploy_policy, "PERIMETER_HOSTNAME", "perimeter.example.test")
    monkeypatch.setattr(deploy_policy, "PERIMETER_PORT", 4443)
    seen: list[tuple[object, object, object]] = []

    def fake(*args: object, **kwargs: object) -> object:
        seen.append((args[0], args[1], kwargs.get("sni")))
        return _perimeter_outcome(tls_trust_probe.VERIFIED, datetime.now(UTC) + timedelta(days=45))

    monkeypatch.setattr(deploy_check_host.tls_trust_probe, "probe", fake)
    deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            str(secrets_dir),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    row = {item["name"]: item for item in payload["checks"]}["perimeter_cert"]
    assert seen == [("127.0.0.1", 4443, "perimeter.example.test")]
    assert row["ok"] is True, f"политика не измерена: {row['detail'][:200]}"
    assert ca_policy.EXPIRY_OK in row["detail"]


def test_строка_периметра_есть_даже_при_двух_пропусках(
    capsys: pytest.CaptureFixture[str], secrets_dir: Path
) -> None:
    """Пропуски живут ради живых служб; рукопожатие со своим краем пропускать нечем.

    Смысл тот же, что у `backup_copies` (`ADR-035`): отсутствие строки в выводе неотличимо от
    «с периметром всё хорошо», поэтому флага `--skip-perimeter` у входа нет.
    """
    deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            str(secrets_dir),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    rows = {item["name"]: item for item in payload["checks"]}
    assert "perimeter_cert" in rows, "строка пропала из вывода при пропусках"
    assert tls_trust_probe.UNREACHABLE in rows["perimeter_cert"]["detail"]


def test_замечание_о_сроке_не_красит_набор_блокирующих_строк(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    secrets_dir: Path,
    tmp_path: Path,
) -> None:
    """Сравнение всего прогона: ярус `EXPIRY_SOON` обязан остаться вне блокирующих.

    Уровень решается не в тесте, а в политике, и потерять «не блокирует» проще всего именно там.
    Сравниваются множества блокирующих строк двух прогонов, отличающихся только остатком срока
    листа, — тот же приём, что у контроля `ADR-035` в CI.
    """
    monkeypatch.setenv("TBOT_CONFIRM_PRODUCTION", "true")
    carrier = _carrier(tmp_path / "carrier")

    def run(not_after: datetime) -> set[str]:
        def fake(*_args: object, **_kwargs: object) -> object:
            return _perimeter_outcome(tls_trust_probe.VERIFIED, not_after)

        monkeypatch.setattr(deploy_check_host.tls_trust_probe, "probe", fake)
        deploy_check_host.main(
            [
                "--json",
                "--skip-broker",
                "--skip-telegram",
                "--contour",
                "production",
                "--secrets-dir",
                str(secrets_dir),
                "--carrier-dir",
                str(carrier),
            ]
        )
        payload = json.loads(capsys.readouterr().out)
        return {
            item["name"]
            for item in payload["checks"]
            if item["ok"] is not True and item["severity"] == deploy_check_host.FATAL
        }

    healthy = run(datetime.now(UTC) + timedelta(days=45))
    expiring = run(datetime.now(UTC) + timedelta(days=2))
    assert healthy == expiring, (
        "набор блокирующих строк изменился от остатка срока листа: "
        + ", ".join(sorted(healthy ^ expiring))
    )


# ─── строка `control_registry`: реестр контрольных значений против схемы копии (`ADR-078`) ───
#
# Причина у этих тестов измеренная: между «клон обновлён до головы» и «миграции применены»
# pre-deploy-копия отказывает, потому что `backup.sh` читает реестр контрольных значений новой
# головы против живой базы старой (замер 2026-12-04, окно ревизии `0008`: код `1`,
# `relation "credentials" does not exist`, протокол
# `docs/acceptance/t-108-window-2026-12-04-schema-0008.md §4`). Порядок «миграции → копия»
# записан словами в `docs/runbook/deploy.md §2` п. 3, и без машинного контроля оператор узнавал
# о расхождении из отказа копии. Проверяются четыре вещи: предмет строки (реестр против головы
# схемы, записанной копией), неразличимость всех пяти исходов, уровень `warn` на боевом контуре
# (значение заказчика от 2026-12-07, ask `1f659ffe-0968-44bd-8193-b119a51c03b3`, выбор `gate_row`)
# и то, что граница «живую схему этот вход не видит» стоит в каждом исходе.

REGISTRY_FILE = ROOT / "deploy" / "backup" / "control_queries.toml"
REVISIONS_DIR = ROOT / "migrations" / "versions"


def _registry_values() -> dict[str, str]:
    """Контрольные значения так, как их пишет `backup.sh`: имена из реестра, значения-заглушки."""
    return {query.name: "1" for query in backup_catalog.load_registry(REGISTRY_FILE)}


def _registry_carrier(
    root: Path,
    *,
    head: str | None,
    names: dict[str, str] | None = None,
    kinds: tuple[str, ...] = ("daily",),
) -> Path:
    """Носитель с манифестом копии, который называет контрольные значения (`ADR-029`, `ADR-078`).

    Манифест строится `build_meta`/`write_meta` самого инструмента целости: тест, написавший
    собственный JSON, проверял бы удобную ему форму, а не ту, что у копии с площадки.
    """
    values = dict(_registry_values() if names is None else names)
    # `alembic_head` — имя из самого реестра (`hard`-страховка структуры), поэтому копия без
    # головы схемы обязана не дописывать поле, а терять его: иначе подмена подделывает копию,
    # которой `backup.sh` снять нечем.
    values.pop(backup_catalog.CONTROL_HEAD_KEY, None)
    if head is not None:
        values[backup_catalog.CONTROL_HEAD_KEY] = head
    for label in backup_catalog.CARRIER_DIRS:
        (root / label).mkdir(parents=True, exist_ok=True)
    for index, kind in enumerate(kinds):
        name = backup_catalog.new_name(kind, CARRIER_MOMENT - timedelta(days=index + 1))
        cipher = root / "dumps" / name.dump_file
        cipher.write_bytes(b"c" * 64)
        digest = backup_catalog.sha256_of_file(cipher)
        (root / "dumps" / name.sha_file).write_text(
            f"{digest}  *{name.dump_file}\n", encoding="utf-8"
        )
        bc = backup_catalog
        bc.write_meta(
            root / "dumps" / name.meta_file,
            bc.build_meta(
                name=name,
                plain_bytes=64,
                cipher_bytes=64,
                cipher_sha256=digest,
                plain_sha256=digest,
                pg_version="unit",
                gpg_version="unit",
                control=values,
                notes="unit carrier",
            ),
        )
    return root


class _Row(Protocol):
    """Форма записи вывода хозяйского входа: `deploy_check_host.CheckResult`."""

    name: str
    ok: bool
    severity: str
    detail: str


def _registry_context(carrier: Path, contour: str = "production") -> object:
    return deploy_policy.GateContext(
        contour=contour,
        secrets_dir=carrier.parent / "secrets",
        backup_carrier_dir=carrier,
    )


def _clone_head() -> str:
    chain, problems = update_window.read_revision_chain(REVISIONS_DIR)
    assert not problems, problems
    head = chain.head
    assert isinstance(head, str), head
    return head


def _registry_row(carrier: Path, *, contour: str = "production") -> _Row:
    row: _Row = deploy_check_host.check_control_registry(
        _registry_context(carrier, contour),
        REGISTRY_FILE,
        REVISIONS_DIR,
    )
    return row


def test_пара_клон_и_копия_сходится_и_строка_называет_свою_границу() -> None:
    """Зелёный исход обязан называть обе головы и то, что живую схему вход не видит.

    Без второй фразы зелёная строка читается как «реестр сверен с живой базой», а это обещание
    другого контроля: у хозяйского входа нет драйвера базы, и прямого запроса здесь быть не может
    (`ADR-033`).
    """
    carrier = _registry_carrier(Path(mkdtemp(prefix="registry-")), head=_clone_head())
    result = _registry_row(carrier)
    assert result.name == "control_registry"
    assert result.ok, result.detail
    assert result.detail.startswith(deploy_policy.REGISTRY_MATCHED), result.detail
    assert _clone_head() in result.detail, f"голова цепочки клона не названа: {result.detail}"
    assert "живую схему" in result.detail, result.detail
    assert "backup.sh" in result.detail, result.detail


def test_схема_по_копии_отстаёт_и_это_названо_причиной_отказа_копии() -> None:
    """Ровно тот дефект, из-за которого окно обновления теряло копию (`ADR-029`, `ADR-078`).

    Реестр клона знает отношение, которого в базе ещё нет, и `backup.sh` поднимет
    `relation … does not exist` с кодом `1` (замер 2026-12-04). Строка обязана назвать обе головы,
    порядок «миграции → копия» и возможность снять копию клоном версии пина.
    """
    head = _clone_head()
    previous = next(
        rev for rev in update_window.read_revision_chain(REVISIONS_DIR)[0].revisions if rev != head
    )
    carrier = _registry_carrier(Path(mkdtemp(prefix="registry-")), head=previous)
    result = _registry_row(carrier)
    assert not result.ok
    assert result.detail.startswith(deploy_policy.REGISTRY_SCHEMA_BEHIND), result.detail
    assert f"клон: {head}" in result.detail, result.detail
    assert f"копии: {previous}" in result.detail, result.detail
    for marker in ("relation", "docs/runbook/deploy.md §2", "версии пина", "живую схему"):
        assert marker in result.detail, f"в отказе нет {marker}: причина нечитаема\n{result.detail}"


def test_голова_копии_вне_набора_ревизий_клона_это_отдельный_вердикт() -> None:
    """Откат клона назад или чужой набор на носителе — другое лечение, чем отстающая схема.

    Проверяемую пару держит `ADR-035`: такую копию нельзя проверить из головы, и
    `restore-verify.sh` даёт `COPY_UNUSABLE` с кодом `3`. Смешать её с отстающей схемой
    означало бы совет «примените миграции» там, где их применять нечем.
    """
    carrier = _registry_carrier(Path(mkdtemp(prefix="registry-")), head="9999")
    result = _registry_row(carrier)
    assert not result.ok
    assert result.detail.startswith(deploy_policy.REGISTRY_SCHEMA_FOREIGN), result.detail
    assert "COPY_UNUSABLE" in result.detail, result.detail
    assert "9999" in result.detail, result.detail


def test_перечень_величин_разошёлся_при_совпавшей_голове() -> None:
    """Совпадение голов не закрывает вопрос: реестр правился и без новой ревизии.

    Правка закрытого перечня контрольных значений — правка политики приёмки дампа (`TZ` §15.5),
    она оформляется записью в `tasks/todo.md` (правило держит
    `tests/contract/test_backup_artifacts.py`), поэтому отказ обязан называть расхождение
    поимённо и оба множества.
    """
    values = _registry_values()
    values.pop("users_count", None)
    values["rehearsal_value_outside_registry"] = "1"
    carrier = _registry_carrier(Path(mkdtemp(prefix="registry-")), head=_clone_head(), names=values)
    result = _registry_row(carrier)
    assert not result.ok
    assert result.detail.startswith(deploy_policy.REGISTRY_NAMES_DIFFER), result.detail
    assert "rehearsal_value_outside_registry" in result.detail, result.detail
    assert "tasks/todo.md" in result.detail, result.detail


def test_копия_без_головы_и_копия_без_control_отказывают_разными_причинами() -> None:
    """«Не измерялось» обязано называть причину: отказа без причины достаточно, чтобы потерять строку.

    Тот же смысл, что у `COPIES_UNMEASURED` (`ADR-035`) и `ARCHIVE_PARTIAL` (`ADR-034`).
    Разбор обязан различать манифест без раздела контрольных значений и манифест, где нет
    конкретно головы схемы: первое означает копию старее грамма реестра, второе — копию, снятую
    без поля, и лечить их нужно по-разному.
    """
    no_head = _registry_carrier(Path(mkdtemp(prefix="registry-")), head=None)
    row_head = _registry_row(no_head)
    assert not row_head.ok
    assert row_head.detail.startswith(deploy_policy.REGISTRY_UNMEASURED), row_head.detail
    assert backup_catalog.CONTROL_HEAD_KEY in row_head.detail, row_head.detail

    carrier = _registry_carrier(Path(mkdtemp(prefix="registry-")), head=_clone_head())
    newest = backup_catalog.newest_dump_control(carrier)
    assert newest.ok, newest.reasons
    assert newest.control is not None
    meta = carrier / "dumps" / backup_catalog.parse_dump_name(newest.control.copy).meta_file
    payload = json.loads(meta.read_text(encoding="utf-8"))
    payload.pop("control")
    meta.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    row_control = _registry_row(carrier)
    assert not row_control.ok
    assert row_control.detail.startswith(deploy_policy.REGISTRY_UNMEASURED), row_control.detail
    assert (
        row_control.detail != row_head.detail
    ), "две разные причины свалились в один текст: оператор не поймёт, какую копию перечитать"
    for detail in (row_head.detail, row_control.detail):
        assert "живую схему" in detail, detail


def test_носитель_без_дампов_и_носитель_без_копий_отказывают_разными_причинами() -> None:
    """Отказ «носителя нет» обязан отличаться от замечания «копий мало» (`ADR-029` п. 35)."""
    empty = Path(mkdtemp(prefix="carrier-empty-"))
    row_missing = _registry_row(empty)
    assert not row_missing.ok
    assert row_missing.detail.startswith(deploy_policy.REGISTRY_UNMEASURED), row_missing.detail
    assert "dumps" in row_missing.detail, row_missing.detail

    empty.mkdir(parents=True, exist_ok=True)
    (empty / "dumps").mkdir()
    (empty / "bases").mkdir()
    (empty / "wal").mkdir()
    row_none = _registry_row(empty)
    assert not row_none.ok
    assert (
        row_none.detail != row_missing.detail
    ), f"«каталога нет» и «копий нет» доложены одним текстом: {row_none.detail}"


def test_расхождение_реестра_не_красит_бой_а_зелёная_строка_остаётся_фатальной_по_умолчанию() -> (
    None
):
    """Уровень расхождения — замечание и на боевом контуре: так решил заказчик (`ADR-078`).

    Остальные строки входа на бою красят окно, и это их право. Новая строка приехала в клон
    раньше, чем обкатана на реальных окнах, поэтому её расхождение не имеет права менять код
    прогона. Проверка держит оба уровня: `warn` у расхождения и неизменность уровня остальных
    строк при том же носителе.
    """
    carrier = _registry_carrier(Path(mkdtemp(prefix="registry-")), head="0007")
    behind = _registry_row(carrier, contour="production")
    assert behind.severity == deploy_policy.WARN, behind.detail
    assert behind.severity == deploy_check_host.WARN, (
        "уровень расхождения пришёл не из политики: её правка перестанет быть оформлением "
        "решения заказчика"
    )
    sandbox = _registry_row(carrier, contour="sandbox")
    assert sandbox.severity == deploy_policy.WARN, sandbox.detail


def test_строка_не_исчезает_при_обоих_пропусках_и_без_флага(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Отсутствие строки неотличимо от «проверено и хорошо» (`ADR-035`, `ADR-036`, `ADR-078`)."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    _fill(
        secrets, {"db_password": "p" * 24, "db_url": "postgresql+psycopg://a:b@127.0.0.1:5432/tbot"}
    )
    carrier = _registry_carrier(tmp_path / "carrier", head=_clone_head())
    code = deploy_check_host.main(
        [
            "--json",
            "--skip-broker",
            "--skip-telegram",
            "--contour",
            "sandbox",
            "--secrets-dir",
            str(secrets),
            "--carrier-dir",
            str(carrier),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    rows = {item["name"]: item for item in payload["checks"]}
    assert "control_registry" in rows, "строка пропала из вывода при пропусках"
    assert rows["control_registry"]["ok"] is True, rows["control_registry"]
    # Уровень у зелёной строки — тот же, что у остальных строк входа (`ADR-035`): он описывает
    # силу отказа, а не исход. Расхождение той же строки на том же носителе докладывается `warn`
    # — это проверяет предыдущий тест.
    assert rows["control_registry"]["severity"] == deploy_check_host.FATAL
    listed = {item["name"] for item in payload["out_of_scope"]}
    assert "control_registry_live_schema" in listed, "граница строки пропала из списка вне зоны"
    assert code in (1, 3, 4), code


def test_свежей_копией_считается_копия_с_самой_свежей_меткой_в_имени() -> None:
    """Голова схемы берётся из последней копии, а не из любой (`ADR-029`: возраст — по метке имени).

    Иначе прогон ретенции, который переставил копии, или копия, снятая в другом окне, дали бы
    строке голову не той схемы, против которой снята текущая копия: «пара согласована» зависела бы
    от порядка обхода каталога.
    """
    carrier = _registry_carrier(
        Path(mkdtemp(prefix="registry-")),
        head=_clone_head(),
        kinds=("daily", "weekly", "pre-deploy"),
    )
    assert _registry_row(carrier).ok, _registry_row(carrier).detail

    newest = backup_catalog.newest_dump_control(carrier)
    assert newest.ok, newest.reasons
    assert newest.control is not None
    meta = carrier / "dumps" / backup_catalog.parse_dump_name(newest.control.copy).meta_file
    payload = json.loads(meta.read_text(encoding="utf-8"))
    payload["control"][backup_catalog.CONTROL_HEAD_KEY] = "0007"
    meta.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    row = _registry_row(carrier)
    assert not row.ok, row.detail
    assert row.detail.startswith(deploy_policy.REGISTRY_SCHEMA_BEHIND), row.detail


def test_развилка_или_осиротевшая_ревизия_в_клоне_отдельный_отказ_замера() -> None:
    """Без головы цепочки сравнивать нечем: молчание было бы зелёной строкой (`ADR-078`).

    Тот же класс контроля, что у пустого перечня названных номеров в `ADR-071` и у пустой головы
    в `ADR-040`: «дерево не смотрело» обязано отличаться от «дерево не нашло».
    """
    broken = Path(mkdtemp(prefix="revisions-"))
    for name, parent in (("0001", None), ("0002", "0001"), ("0003", "0001")):
        (broken / f"{name}_x.py").write_text(
            f'revision = "{name}"\n'
            + (f'down_revision = "{parent}"\n' if parent else "down_revision = None\n"),
            encoding="utf-8",
        )
    carrier = _registry_carrier(Path(mkdtemp(prefix="registry-")), head="0003")
    row = deploy_check_host.check_control_registry(
        _registry_context(carrier), REGISTRY_FILE, broken
    )
    assert not row.ok
    assert row.detail.startswith(deploy_policy.REGISTRY_UNMEASURED), row.detail
    assert "развилка" in row.detail, row.detail
    assert "живую схему" in row.detail, row.detail

    missing = broken.parent / "no-such-revisions"
    row_missing = deploy_check_host.check_control_registry(
        _registry_context(carrier), REGISTRY_FILE, missing
    )
    assert not row_missing.ok, row_missing.detail
    assert "не найден" in row_missing.detail, row_missing.detail
