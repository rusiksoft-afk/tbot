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

import pytest

from tests.paths import load_script

backup_catalog = load_script("backup_catalog")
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
