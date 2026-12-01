"""Проверки секретов в `scripts/deploy_check.py`: имена файлов, права и **форма** значений.

Два повода для отдельных тестов, оба — из реальных замеров (не из предположений):

1. Зелёный `--check` скрипта ввода секретов на площадке 2026-11-20 не означал готовность: файлы
   были с правильными режимами, но значения оказались не по назначению — `db_url` из 11 цифр без
   схемы, `ghcr_token` из 11 символов (не PAT; обмен в `ghcr.io/token` ответил `401`),
   `db_password` 154 байта с пробелами, `telegram_token` не создан
   (`docs/acceptance/tls-edge.md §2.2`, строка 6). Presence-проверка этого не видит, а последствия
   наступают на деплое: `pull` не авторизуется, `migrate` не подключается.
2. `check_secret_files` искал на хосте имена **конфигурации** (`tg_bot_token`,
   `tg_socks_password`), тогда как хостовые файлы названы по `deploy/compose.prod.yaml`
   (`telegram_token`, `telegram_socks_pass`) → красный вывод при полностью готовой площадке
   (`docs/runbook/stand-deploy.md §8`).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from packages.common.config import Contour, Settings
from tests.paths import SCRIPTS, load_script

deploy_check = load_script("deploy_check")
# Разбор секретов живёт в общем модуле политик (`ADR-033`), поэтому и подмены, и чистые
# проверки логики имён идут по нему: править атрибут `deploy_check` — значит править обёртку.
deploy_policy = load_script("deploy_policy")

POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="права и владелец файлов — только POSIX")

# Значения-маркеры: они участвуют и в проверке «вывод не содержит значения».
DB_PASSWORD = "Kx7RandomPass-1234"
DB_URL = f"postgresql+psycopg://tbot:{DB_PASSWORD}@postgres:5432/tbot"
TG_TOKEN = "1234567890:AAHabcdefghij_klmnopqrstuvwxy012345"
assert len(TG_TOKEN.split(":", 1)[1]) == 35, "хвост токена ровно 35 символа"
SOCKS_PASS = "sockspass-9182"
GHCR_TOKEN = "github_pat_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
# Машиногенерируемое значение ключа копий: длина ровно 64 символа, как у генератора скрипта.
BACKUP_KEY = "k" * 64

# Подпись реального инцидента.
BAD_DB_URL = "79135791350"
BAD_TOKEN = "79135791350"
BAD_PASSWORD = "moy rabochiy parol bazy, " + "x" * 120

HOST_SET = {
    "db_password": DB_PASSWORD,
    "db_url": DB_URL,
    "telegram_token": TG_TOKEN,
    "telegram_socks_pass": SOCKS_PASS,
    "ghcr_token": GHCR_TOKEN,
    "backup_key": BACKUP_KEY,
}

DEV_SET = {
    "db_password": DB_PASSWORD,
    "db_url": DB_URL,
    "tg_bot_token": TG_TOKEN,
    "tg_socks_password": SOCKS_PASS,
}


def _context(directory: Path, contour: Contour = Contour.SANDBOX) -> object:
    """Контекст разбора секретов: контур + каталог, без pydantic-настроек.

    Именно в таком виде его получает и хозяйский вход `deploy_check_host.py`: проверка
    не имеет права зависеть от `Settings`, иначе второй вход останется без разбора.
    """
    return deploy_policy.GateContext(contour=contour.value, secrets_dir=directory)


def _settings(directory: Path, contour: Contour = Contour.SANDBOX) -> Settings:
    return Settings(
        secrets_dir=directory,
        contour=contour,
        instance_name="test",
        confirm_production=contour is Contour.PRODUCTION,
    )


@pytest.fixture
def secrets_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "secrets"
    directory.mkdir()
    return directory


def _fill(directory: Path, values: dict[str, str], mode: int | None = None) -> None:
    """Файлы секретов в эталонной форме: режим берётся из политики имени, а не «везде 600».

    Прежнее «везде 600» в этих тестах маскировало расхождение гейта с ADR-005: набор, который
    на площадке правильный (640 root:gid 10001, у ключа копий gid 999), гейт считал плохим.
    """
    for name, value in values.items():
        path = directory / name
        path.write_bytes(value.encode("utf-8"))
        if os.name == "posix":
            path.chmod(mode if mode is not None else deploy_check.secret_file_policy(name)[0])


def test_слоты_знают_обе_пары_имён() -> None:
    """Логика выбора имён проверяется без файловой системы — она и на Windows, и на площадке."""
    keys = {slot.key for slot in deploy_policy.SECRET_SLOTS}
    assert keys == {
        "db_password",
        "db_url",
        "telegram_token",
        "telegram_socks_pass",
        "ghcr_token",
        "backup_key",
    }
    by_key = {slot.key: slot for slot in deploy_policy.SECRET_SLOTS}
    assert by_key["telegram_token"].names == ("telegram_token", "tg_bot_token")
    assert by_key["telegram_socks_pass"].names == ("telegram_socks_pass", "tg_socks_password")

    prod_dir, sandbox_dir = Path("/etc/tbot/secrets"), Path("deploy/secrets")
    prod = _context(prod_dir, Contour.PRODUCTION)
    sandbox = _context(sandbox_dir, Contour.SANDBOX)
    # Боевой контур требует хостовые имена и ghcr_token; для песочцы они необязательны.
    assert deploy_policy.slot_required(by_key["ghcr_token"], prod)
    assert not deploy_policy.slot_required(by_key["ghcr_token"], sandbox)
    assert deploy_policy.slot_required(by_key["telegram_token"], prod)
    # …а в не-боевом контуре достаточно любого имени слота — оно и есть в DEV_SET.
    assert any((sandbox_dir / name).name in DEV_SET for name in by_key["telegram_token"].names)

    # Выбор имён по контуру — чистая логика без файловой системы. Проверяется здесь, а не в
    # POSIX-ветках, потому что на dev-машине те пропускаются, а дефект выбора имени всплыл
    # только в CI (раннер не root, файлы конфигурации закрыли собой «файла нет»).
    assert deploy_policy.slot_names(by_key["telegram_token"], prod) == ("telegram_token",)
    assert deploy_policy.slot_names(by_key["telegram_socks_pass"], prod) == ("telegram_socks_pass",)
    assert deploy_policy.slot_names(by_key["telegram_token"], sandbox) == (
        "telegram_token",
        "tg_bot_token",
    )
    assert deploy_policy.slot_foreign_names(by_key["telegram_token"], prod) == ("tg_bot_token",)
    assert deploy_policy.slot_foreign_names(by_key["telegram_socks_pass"], prod) == (
        "tg_socks_password",
    )
    assert deploy_policy.slot_foreign_names(by_key["telegram_token"], sandbox) == ()
    # Имена, которые различаются в двух парах, — только telegram_*: у db_* имена совпадают.
    for key in ("db_password", "db_url"):
        assert deploy_policy.slot_names(by_key[key], prod) == by_key[key].names
        assert deploy_policy.slot_foreign_names(by_key[key], prod) == ()


@POSIX_ONLY
def test_боевой_контур_требует_хостовые_имена_а_не_имена_конфигурации(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Имена лежат в каталоге площадки, а не внутри контейнера (`compose.prod.yaml`).

    Владелец замазан намеренно: тест про имена. Без подмены на Linux-раннере (uid 1001)
    первой претензией к `tg_bot_token` становился владелец, и проверка молчала о том, что
    файлового имени не хватает вовсе — так этот тест и падал в прогоне 44746558946.
    """
    monkeypatch.setattr(deploy_policy, "secret_ownership_ok", lambda _s, _n=None: True)
    _fill(secrets_dir, DEV_SET)
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert not result.ok
    assert "telegram_token: файла нет" in result.detail
    assert "telegram_socks_pass: файла нет" in result.detail
    assert "ghcr_token: файла нет" in result.detail
    assert result.severity == deploy_check.FATAL


@POSIX_ONLY
def test_лишнее_имя_контейнера_в_бою_называется_лишним_а_не_готовностью(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """«Файла нет» и «есть файл с чужим именем» — разные претензии, и подсказка обязана это показывать.

    Иначе вывод зовёт создать `tg_bot_token` в `/etc/tbot/secrets`, чего состав не прочитает
    (`docs/runbook/stand-deploy.md §8`).
    """
    monkeypatch.setattr(deploy_policy, "secret_ownership_ok", lambda _s, _n=None: True)
    _fill(secrets_dir, DEV_SET)
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert not result.ok
    assert "tg_bot_token: файл с именем контейнера" in result.detail
    assert "tg_socks_password: файл с именем контейнера" in result.detail
    assert "telegram_token: файла нет (имя этого контура: telegram_token)" in result.detail
    assert "telegram_token, tg_bot_token" not in result.detail
    assert result.severity == deploy_check.FATAL


@POSIX_ONLY
def test_имена_конфигурации_принимаются_вне_боевого_контура(secrets_dir: Path) -> None:
    _fill(secrets_dir, DEV_SET)
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.SANDBOX))
    assert result.ok, result.detail


@POSIX_ONLY
def test_хостовые_имена_боевого_контура_проходят(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Владелец проверяется отдельно
    (`test_владелец_файла_секрета_корень_а_группа_читателя_зависит_от_имени`): в CI тесты идут
    не от root и создать файлы с владельцем root не могут.
    """
    monkeypatch.setattr(deploy_policy, "secret_ownership_ok", lambda _s, _n=None: True)
    _fill(secrets_dir, HOST_SET)
    settings = _settings(secrets_dir, Contour.PRODUCTION)
    files = deploy_check.check_secret_files(settings)
    shapes = deploy_check.check_secret_shapes(settings)
    assert files.ok, files.detail
    assert shapes.ok, shapes.detail


def test_форма_значений_проверяется_без_вывода_значения(secrets_dir: Path) -> None:
    """Именно то, что случилось на площадке: файлы правильные, значения — нет."""
    _fill(
        secrets_dir,
        {"db_password": BAD_PASSWORD, "db_url": BAD_DB_URL, "ghcr_token": BAD_TOKEN},
    )
    result = deploy_check.check_secret_shapes(_settings(secrets_dir, Contour.PRODUCTION))

    assert not result.ok
    assert "не по форме" in result.detail
    for name in ("db_password", "db_url", "ghcr_token"):
        assert name in result.detail
    assert f"{len(BAD_PASSWORD.encode('utf-8'))} байт" in result.detail
    for value in (BAD_PASSWORD, BAD_DB_URL, BAD_TOKEN, DB_PASSWORD, DB_URL, GHCR_TOKEN, TG_TOKEN):
        assert value not in result.detail, f"вывод содержит значение: {name}"
    assert result.severity == deploy_check.FATAL


def test_эталонные_значения_проходят_по_форме(secrets_dir: Path) -> None:
    _fill(secrets_dir, HOST_SET)
    result = deploy_check.check_secret_shapes(_settings(secrets_dir, Contour.PRODUCTION))
    assert result.ok, result.detail


def test_dev_стенд_не_спотыкается_про_форму(secrets_dir: Path) -> None:
    """Dev-значения (`deploy/README.md §2`) обязаны проходить: проверка не должна мешать стенду."""
    _fill(secrets_dir, DEV_SET)
    dev_url = "postgresql://tbot:dev-db-password@postgres:5432/tbot"
    (secrets_dir / "db_url").write_bytes(dev_url.encode("utf-8"))
    (secrets_dir / "db_password").write_bytes(b"dev-db-password")
    result = deploy_check.check_secret_shapes(_settings(secrets_dir, Contour.SANDBOX))
    assert result.ok, result.detail


def test_форма_в_торговом_контуре_это_замечание_а_не_блокировка(secrets_dir: Path) -> None:
    _fill(secrets_dir, {"db_url": BAD_DB_URL, "db_password": DB_PASSWORD})
    result = deploy_check.check_secret_shapes(_settings(secrets_dir, Contour.PAPER))
    assert not result.ok
    assert result.severity == deploy_check.WARN


def test_в_песочце_форма_не_проверяется_и_это_видно_в_выводе(secrets_dir: Path) -> None:
    _fill(secrets_dir, {"db_url": BAD_DB_URL})
    result = deploy_check.check_secret_shapes(_settings(secrets_dir, Contour.SANDBOX))
    assert result.ok
    assert result.severity == deploy_check.WARN
    assert "песочц" in result.detail


@POSIX_ONLY
def test_пустой_файл_это_отдельная_проблема(secrets_dir: Path) -> None:
    _fill(secrets_dir, {"db_url": DB_URL})
    (secrets_dir / "db_password").write_bytes(b"")
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert not result.ok
    assert "db_password: пустой файл" in result.detail


@POSIX_ONLY
def test_мировые_биты_отклоняются_у_любого_имени(secrets_dir: Path) -> None:
    _fill(secrets_dir, HOST_SET)
    (secrets_dir / "db_url").chmod(0o644)
    (secrets_dir / "backup_key").chmod(0o644)
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert not result.ok
    assert "db_url: права 0o644, мировые биты запрещены" in result.detail
    assert "backup_key: права 0o644, мировые биты запрещены" in result.detail


@POSIX_ONLY
def test_режим_600_на_смонтированном_секрете_отклоняется_в_бою(secrets_dir: Path) -> None:
    """600 на смонтированном составу секрете — отказ контейнера, а не «безопаснее».

    Читатель — группа процесса: gid 10001 у приложений и gid 999 у базы. При 600 контейнер
    получает Permission denied; поэтому норма ADR-005 требует 640 с группой читателя.
    """
    _fill(secrets_dir, HOST_SET, mode=0o600)
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert not result.ok
    assert "db_url: права 0o600, нужно 0o640 (root:gid 10001)" in result.detail
    assert "backup_key: права 0o600, нужно 0o640 (root:gid 999)" in result.detail


@POSIX_ONLY
def test_эталонная_форма_площадки_проходит_гейт(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ровно тот набор, который даёт deploy/vps/secrets-setup.sh после среза R2c.

    До правки гейта 2026-12-01 `make deploy-check` на площадке отказывал этому набору
    («нужно 600», «нужен root:root») при полностью исправных файлах и рабочем резервном контуре.
    Владелец замазан намеренно: в CI тесты идут не от root и создавать root-файлы не могут.
    """
    monkeypatch.setattr(deploy_policy, "secret_ownership_ok", lambda _s, _n=None: True)
    _fill(secrets_dir, HOST_SET)
    (secrets_dir / "telegram_socks_user").write_bytes(b"tbot")
    (secrets_dir / "telegram_socks_user").chmod(0o600)
    settings = _settings(secrets_dir, Contour.PRODUCTION)
    files = deploy_check.check_secret_files(settings)
    assert files.ok, files.detail
    assert "backup_key" in files.detail


@POSIX_ONLY
def test_лишнее_имя_в_каталоге_секретов_называется_отдельно(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Лишний файл — признак того, что для имени не оговорена политика (или его быть не должно)."""
    monkeypatch.setattr(deploy_policy, "secret_ownership_ok", lambda _s, _n=None: True)
    _fill(secrets_dir, HOST_SET)
    (secrets_dir / "db_url_owner").write_bytes(DB_URL.encode("utf-8"))
    (secrets_dir / "db_url_owner").chmod(0o600)
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert not result.ok
    assert "db_url_owner: имя не в реестре политик секретов" in result.detail


def test_на_windows_проверка_прав_не_притворяется_зелёной(secrets_dir: Path) -> None:
    if os.name == "posix":
        pytest.skip("проверка прав на POSIX выполняется по-настоящему")
    result = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert result.ok
    assert result.severity == deploy_check.WARN
    assert "POSIX" in result.detail


def test_обе_проверки_включены_в_чеклист_скрипта() -> None:
    """Иначе одна из них тихо выпадет из `make deploy-check` и из CI-джоба."""
    text = (SCRIPTS / "deploy_check.py").read_text(encoding="utf-8")
    assert "check_secret_files(settings)," in text
    assert "check_secret_shapes(settings)," in text


def test_владелец_файла_секрета_корень_а_группа_читателя_зависит_от_имени() -> None:
    """Чистая проверка предиката владельца: без файловой системы и без прав root.

    `ADR-005`: у смонтированного составу файла группа — gid процесса-читателя. Поэтому для
    `db_password` верен root:gid 10001, а root:root — ошибка (контейнер такой файл не прочитает);
    для ключа копий верен root:gid 999 и неправилен root:gid 10001. У хостовых файлов группа не
    значима.
    """
    from types import SimpleNamespace

    def st(uid: int, gid: int) -> SimpleNamespace:
        return SimpleNamespace(st_uid=uid, st_gid=gid)

    assert deploy_check.secret_ownership_ok(st(0, 0), "ghcr_token")
    assert not deploy_check.secret_ownership_ok(st(0, 10001), "ghcr_token")
    assert deploy_check.secret_ownership_ok(st(0, 10001), "db_password")
    assert not deploy_check.secret_ownership_ok(st(0, 0), "db_password")
    assert deploy_check.secret_ownership_ok(st(0, 999), "backup_key")
    assert not deploy_check.secret_ownership_ok(st(0, 10001), "backup_key")
    assert not deploy_check.secret_ownership_ok(st(1001, 0), "db_url")


def test_эталонные_режимы_не_противоречат_запрету_мировых_бит() -> None:
    """Инвариант, который не проверяется POSIX-ветками на dev-машине.

    Замер CI 2026-12-01: проверка «мировые биты» брала маску `0o077`, то есть путала
    групповое чтение смонтированного секрета с доступом наружу, и эталонный набор площадки
    (640) оказывался «плохим» — на Windows эти ветки пропускаются, поэтому инвариант
    проверяется арифметикой маски, а не файловой системой.
    """
    for name, (mode, _gid) in deploy_check.SECRET_POLICIES.items():
        assert not mode & 0o007, f"{name}: режим {oct(mode)} даёт доступ наружу"
        assert not mode & 0o7000, f"{name}: режим {oct(mode)} содержит специальные биты"
    # Групповое чтение смонтированного секрета — это и есть механизм чтения контейнером.
    assert deploy_check.SECRET_POLICIES["db_password"][0] & 0o070
    assert deploy_check.SECRET_POLICIES["backup_key"][0] & 0o070


def test_реестр_политик_гейта_совпадает_с_нормой_правок() -> None:
    """Реестр политик гейта — та же норма, что у скрипта ввода секретов и у состава.

    Иначе `make deploy-check` на площадке отказывает правильно настроенным файлам (замер
    2026-12-01: гейт требовал 600 root:root от всех файлов, включая ключ копий с 640 gid 999).
    """
    assert deploy_check.secret_file_policy("db_password") == (0o640, 10001)
    assert deploy_check.secret_file_policy("db_url") == (0o640, 10001)
    assert deploy_check.secret_file_policy("telegram_token") == (0o640, 10001)
    assert deploy_check.secret_file_policy("telegram_socks_pass") == (0o640, 10001)
    assert deploy_check.secret_file_policy("backup_key") == (0o640, 999)
    assert deploy_check.secret_file_policy("ghcr_token") == (0o600, 0)
    assert deploy_check.secret_file_policy("telegram_socks_user") == (0o600, 0)
    # Незарегистрированное имя получает самый строгий режим и отдельную претензию в проверке.
    assert deploy_check.secret_file_policy("db_url_owner") == (0o600, 0)
    assert "db_url_owner" not in deploy_check.SECRET_POLICIES
    for slot in deploy_check.SECRET_SLOTS:
        for name in slot.names:
            assert name in deploy_check.SECRET_POLICIES, "имя слота без политики: " + name


@POSIX_ONLY
def test_чужой_владелец_отклоняется_только_в_боевом_контуре(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Тот же набор файлов: в боевом контуре владелец значим, на стенде — нет."""
    monkeypatch.setattr(deploy_policy, "secret_ownership_ok", lambda _s, _n=None: False)
    _fill(secrets_dir, HOST_SET)

    prod = deploy_check.check_secret_files(_settings(secrets_dir, Contour.PRODUCTION))
    assert not prod.ok
    assert "нужно root:gid 10001" in prod.detail
    assert "нужно root:gid 999" in prod.detail

    стенд = deploy_check.check_secret_files(_settings(secrets_dir, Contour.SANDBOX))
    assert стенд.ok, стенд.detail


def test_имена_секретов_боевого_состава_покрыты_политикой_гейта() -> None:
    """Список файлов состава и реестр политик гейта не вправе разъезжаться.

    Прочитать ADR-005 и ADR-029 п. 19 несложно, а вот заметить, что `make deploy-check` отказывает
    правильно настроенному файлу, можно только на площадке (замер 2026-12-01). Поэтому связь
    «имя из compose.prod.yaml -> политика гейта» проверяется текстом обоих файлов.
    """
    from tests.paths import COMPOSE_PROD, load_compose_yaml

    model = load_compose_yaml(COMPOSE_PROD)
    secrets = model.get("secrets") or {}
    assert secrets, "в боевом составе не осталось файловых секретов"
    for spec in secrets.values():
        source = spec if isinstance(spec, str) else spec["file"]
        if not source.startswith("/etc/tbot/secrets/"):
            # Файл ключей (`/etc/tbot/keys/kek.json`) живёт вне каталога секретов, его права
            # проверяет `prod_compose_check` (путь) и `keys_setup.py` (содержимое).
            continue
        name = Path(source).name
        assert name in deploy_check.SECRET_POLICIES, "имя состава без политики гейта: " + name
        _mode, gid = deploy_check.secret_file_policy(name)
        expected_gid = 999 if name == "backup_key" else 10001
        assert expected_gid != 0, "смонтированный секрет не вправе быть root:root"
        assert gid == expected_gid, f"{name}: группа-читатель {gid}, ожидалось {expected_gid}"
