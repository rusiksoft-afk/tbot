"""Офлайн-проверка `scripts/prod_compose_check.py` — анализа **разобранного** боевого состава (T-712, T-713).

Живого `docker compose config` на dev-машине нет (Docker не установлен), поэтому тесты работают
на модельных словарях в формате `config --format json`. Снимок собран по фактическим значениям
двух compose-файлов (`deploy/compose.yaml` + `deploy/compose.prod.yaml`): сети, лимиты, секреты и
состав публикаций взяты оттуда, как их увидит compose после слияния overlay.

Смысл проверок — отловить то, чего не видно в YAML-контракте
(`tests/integration/test_compose_prod_contract.py`): как файлы слились. Именно слияние способно
принести лишнюю публикацию порта, сеть с egress у базы, оставшуюся сборку или унаследованный из
якоря лимит памяти.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.paths import COMPOSE_PROD, SCRIPTS, load_compose_yaml, load_script

check = load_script("prod_compose_check")

MIB = 1024**2
WEB_DIGEST_IMAGE = "ghcr.io/rusiksoft-afk/tbot-web@sha256:" + "a" * 64
CADDY_DIGEST_IMAGE = "caddy@sha256:" + "c" * 64
POSTGRES_DIGEST_IMAGE = "postgres@sha256:" + "d" * 64
# Значения эталона WAL-архивации (`ADR-029` пп. 19–21, 35, срез `R2c`). Они нарочно переписаны
# литералами, а не взяты из `prod_compose_check`: иначе правка ожидания в модуле и в тесте
# проходила бы молча, а ровно этот класс дефекта («проверка есть, но она проверяет то же, что и
# ошибка») и стоит ловить.
ARCHIVE_SCRIPT_TARGET = "/etc/postgresql/wal-archive-command.sh"
ARCHIVE_HOST_DIR = "/var/backups/tbot/wal"


def _secret(name: str) -> dict[str, Any]:
    """Секрет сервиса в том виде, в каком его отдаёт compose v2 (объект с `source`)."""
    return {"source": name, "target": name, "uid": 0, "gid": 0, "mode": 256}


def _top_secret(name: str, host_path: str) -> dict[str, Any]:
    """Секрет верхнего уровня разобранного состава: имя монтирования и путь на хосте.

    Поле `file` здесь не украшение: compose отдаёт его в разборе (в YAML-выводе `config` рядом
    с `name` лежит `file: /etc/tbot/secrets/db_password`), и именно по нему проверяется
    политика путей. Без него проверять путь нечем — и тест обязан это видеть.
    """
    return {"name": f"tbot_{name}", "file": host_path}


def _port(target: int, published: str, protocol: str = "tcp") -> dict[str, Any]:
    return {"mode": "ingress", "target": target, "published": published, "protocol": protocol}


def _service(
    name: str,
    image: str,
    networks: dict[str, Any],
    *,
    ports: list[Any] | None = None,
    secrets: list[Any] | None = None,
    mem: int | None = None,
    cpus: float | None = None,
    restart: str = "always",
    read_only: bool = True,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "name": f"tbot-{name}",
        "image": image,
        "networks": networks,
        "restart": restart,
        "read_only": read_only,
    }
    if mem is not None:
        spec["mem_limit"] = mem
    if cpus is not None:
        spec["cpus"] = cpus
    if ports:
        spec["ports"] = ports
    if secrets:
        spec["secrets"] = secrets
    if extra:
        spec.update(extra)
    return spec


def _model() -> dict[str, Any]:
    """Снимок разбора боевого состава: сеть, лимиты и секреты — из фактических compose-файлов.

    Значения памяти/CPU соответствуют `deploy/compose.prod.yaml` (площадка 2 vCPU / 3.8 ГиБ,
    OQ-11), сети — слиянию базового файла и overlay: `tbot-backend`/`tbot-edge` помечены
    `internal`, `tbot-egress` и добавленная overlay'ом `tbot-public` — нет.
    """
    return {
        "name": "tbot",
        "networks": {
            "tbot-backend": {"name": "tbot_tbot-backend", "driver": "bridge", "internal": True},
            "tbot-edge": {"name": "tbot_tbot-edge", "driver": "bridge", "internal": True},
            "tbot-egress": {"name": "tbot_tbot-egress", "driver": "bridge"},
            "tbot-public": {"name": "tbot_tbot-public", "driver": "bridge"},
        },
        "services": {
            "postgres": _service(
                "postgres",
                POSTGRES_DIGEST_IMAGE,
                {"tbot-backend": None},
                secrets=[_secret("db_password"), _secret("backup_key")],
                mem=3072 * MIB,
                cpus=2.0,
                extra={
                    # Разбор списка `command` — то, что отдаёт compose v2 после слияния базового
                    # файла и overlay (`ADR-029` пп. 19–21, срез `R2c`). `config_file` обязан
                    # повторяться: overlay заменяет список целиком.
                    "command": [
                        "postgres",
                        "-c",
                        "config_file=/etc/postgresql/tbot.conf",
                        "-c",
                        "archive_mode=on",
                        "-c",
                        "archive_timeout=600",
                        "-c",
                        "archive_command=bash /etc/postgresql/wal-archive-command.sh %f %p",
                    ],
                    "volumes": [
                        {
                            "type": "bind",
                            "source": "/opt/tbot/deploy/postgres/wal-archive-command.sh",
                            "target": ARCHIVE_SCRIPT_TARGET,
                            "read_only": True,
                        },
                        {
                            "type": "bind",
                            "source": ARCHIVE_HOST_DIR,
                            "target": ARCHIVE_HOST_DIR,
                            "read_only": False,
                        },
                    ],
                },
            ),
            # `migrate` — одноразовый запуск: restart у него "no", и в бюджет он не входит.
            "migrate": _service(
                "migrate",
                WEB_DIGEST_IMAGE,
                {"tbot-backend": None},
                secrets=[_secret("db_url")],
                mem=320 * MIB,
                restart="no",
            ),
            "web": _service(
                "web",
                WEB_DIGEST_IMAGE,
                {"tbot-edge": None, "tbot-backend": None, "tbot-public": None},
                secrets=[_secret("db_url"), _secret("kek_file")],
                mem=320 * MIB,
                cpus=0.5,
            ),
            "engine": _service(
                "engine",
                WEB_DIGEST_IMAGE,
                {"tbot-backend": None, "tbot-egress": None},
                secrets=[_secret("db_url")],
                mem=896 * MIB,
                cpus=1.0,
                extra={"stop_grace_period": "1m0s"},
            ),
            "tgbot": _service(
                "tgbot",
                WEB_DIGEST_IMAGE,
                {"tbot-backend": None, "tbot-egress": None},
                secrets=[_secret("tg_bot_token"), _secret("tg_socks_password")],
                mem=256 * MIB,
                cpus=0.25,
            ),
            "jobs": _service(
                "jobs",
                WEB_DIGEST_IMAGE,
                {"tbot-backend": None},
                secrets=[_secret("db_url")],
                mem=512 * MIB,
                cpus=0.5,
            ),
            "caddy": _service(
                "caddy",
                CADDY_DIGEST_IMAGE,
                {"tbot-public": None},
                ports=[_port(80, "80"), _port(443, "443"), _port(443, "443", "udp")],
                mem=128 * MIB,
                cpus=0.25,
            ),
        },
        "secrets": {
            "db_password": _top_secret("db_password", "/etc/tbot/secrets/db_password"),
            "db_url": _top_secret("db_url", "/etc/tbot/secrets/db_url"),
            "tg_bot_token": _top_secret("tg_bot_token", "/etc/tbot/secrets/telegram_token"),
            "tg_socks_password": _top_secret(
                "tg_socks_password", "/etc/tbot/secrets/telegram_socks_pass"
            ),
            "backup_key": _top_secret("backup_key", "/etc/tbot/secrets/backup_key"),
            # Файл ключей лежит вне каталога секретов: путь называет TZ §8.4, и это не опечатка
            # (см. комментарий в `deploy/compose.prod.yaml` и `ADR-014` п. 5).
            "kek_file": _top_secret("kek_file", "/etc/tbot/keys/kek.json"),
        },
    }


def _imap(модель: dict[str, Any]) -> dict[str, Any]:
    return {item.name: item for item in check.collect_checks(модель)}


def test_эталонный_состав_проходит_все_проверки() -> None:
    результаты = check.collect_checks(_model())
    assert результаты, "проверок не должно быть пустым списком"
    упавшие = [f"{item.name}: {item.detail}" for item in результаты if not item.ok]
    assert not упавшие, "эталон обязан сходиться: " + "; ".join(упавшие)


def test_лишняя_публикация_у_web_отклоняется() -> None:
    """Порт, опубликованный Docker'ом, доступен снаружи независимо от ufw — это дыра периметра.

    Память проекта: `[[docker-networking]]`. Проверка обязана сработать и для короткой строковой
    формы публикации, которую тоже отдаёт compose.
    """
    модель = _model()
    модель["services"]["web"]["ports"] = [_port(8080, "8080")]
    проверка = _imap(модель)["ports_only_proxy"]
    assert not проверка.ok
    assert "8080:8080" in проверка.detail
    assert "web" in проверка.detail

    модель = _model()
    модель["services"]["postgres"]["ports"] = ["5432:5432"]
    проверка = _imap(модель)["ports_only_proxy"]
    assert not проверка.ok, "строковая форма публикации должна пониматься так же"
    assert "postgres" in проверка.detail


def test_прокси_обязан_слушать_и_80_и_443() -> None:
    """Без 80 не проходит HTTP-01 и не работает редирект HTTP→HTTPS (TZ §8.3)."""
    модель = _model()
    модель["services"]["caddy"]["ports"] = [_port(443, "443")]
    проверка = _imap(модель)["ports_proxy_publication"]
    assert not проверка.ok
    assert "80" in проверка.detail


def test_неожиданный_порт_у_прокси_отклоняется() -> None:
    модель = _model()
    модель["services"]["caddy"]["ports"] = [_port(80, "80"), _port(443, "443"), _port(8443, "8443")]
    assert not _imap(модель)["ports_proxy_publication"].ok


def test_http_3_без_udp_публикации_отклоняется() -> None:
    """`443:443` без `443:443/udp` — это обещанный и отсутствующий транспорт.

    Замер на площадке 2026-11-20: Caddyfile отдаёт `Alt-Svc: h3=":443"`, `ufw` пропускает
    443/udp, а публикаций UDP у Docker нет — на UDP/443 приходит ICMP port unreachable. Проверка
    обязана падать и на отсутствующем udp, и на udp без tcp (это был бы прокси без HTTPS).
    """
    модель = _model()
    модель["services"]["caddy"]["ports"] = [_port(80, "80"), _port(443, "443")]
    проверка = _imap(модель)["ports_proxy_publication"]
    assert not проверка.ok, "пропуск udp-публикации при объявленном h3 обязан быть красным"
    assert "443/udp" in проверка.detail or "443:443/udp" in проверка.detail

    модель = _model()
    модель["services"]["caddy"]["ports"] = [_port(80, "80"), _port(443, "443", "udp")]
    assert not _imap(модель)["ports_proxy_publication"].ok, "udp без tcp — это не HTTPS-периметр"


def test_протокол_публикации_не_теряется() -> None:
    """Строковая и объектная формы обязаны различать tcp и udp."""
    модель = _model()
    модель["services"]["web"]["ports"] = ["8080:8080", "8080:8080/udp"]
    проверка = _imap(модель)["ports_only_proxy"]
    assert not проверка.ok
    assert "8080:8080/tcp" in проверка.detail
    assert "8080:8080/udp" in проверка.detail, "строковая форма обязана различать протоколы"


def test_образ_без_digest_отклоняется() -> None:
    модель = _model()
    модель["services"]["web"]["image"] = "ghcr.io/rusiksoft-afk/tbot-web:0.2.0"
    проверка = _imap(модель)["images_by_digest"]
    assert not проверка.ok
    assert "web" in проверка.detail


def test_образ_базы_тоже_обязан_быть_по_digest() -> None:
    модель = _model()
    модель["services"]["postgres"]["image"] = "postgres:16.4"
    assert not _imap(модель)["images_by_digest"].ok


def test_оставшаяся_сборка_в_составе_отклоняется() -> None:
    """Так выглядел первый прогон `prod-config`: `!reset null` в overlay не дожил до разбора."""
    модель = _model()
    модель["services"]["engine"]["build"] = {"context": ".", "dockerfile": "deploy/Dockerfile"}
    проверка = _imap(модель)["no_local_build"]
    assert not проверка.ok
    assert "engine" in проверка.detail


def test_ключ_build_даже_со_значением_null_отклоняется() -> None:
    """`build: null` в разобранном составе — не «сборки нет», а попытка её отключить.

    Разница между «ключа нет» и «ключ есть со значением null» — ровно та стена, на которой
    compose v5.1.3 оставил context/dockerfile из базового файла. Проверка не даёт решить,
    что достаточно дописать тег: `build` обязан исчезнуть из боевого разбора целиком.
    """
    модель = _model()
    модель["services"]["web"]["build"] = None
    проверка = _imap(модель)["no_local_build"]
    assert not проверка.ok, "пустой `build` принят как «сборки нет»"
    assert "web" in проверка.detail


def test_в_эталоне_боевого_разбора_ключа_build_нет_ни_у_одного_сервиса() -> None:
    """Иначе предыдущие два теста проверяют отсутствие ключа, которого в модели нет вовсе."""
    for name, spec in _model()["services"].items():
        assert "build" not in spec, f"{name}: в эталоне появился build"


def test_сеть_с_egress_у_базы_отклоняется() -> None:
    """Слияние `networks` идёт по имени сети: статически этого не увидеть."""
    модель = _model()
    модель["services"]["postgres"]["networks"]["tbot-egress"] = None
    проверка = _imap(модель)["egress_denied"]
    assert not проверка.ok
    assert "postgres" in проверка.detail
    assert "tbot-egress" in проверка.detail


def test_прокси_без_egress_отклоняется_из_за_acme() -> None:
    модель = _model()
    модель["services"]["caddy"]["networks"] = {"tbot-edge": None}
    проверка = _imap(модель)["proxy_has_egress"]
    assert not проверка.ok
    assert "ACME" in проверка.detail


def test_tgbot_и_engine_не_считаются_нарушением_egress() -> None:
    """Им исходящий трафик нужен (брокер и Telegram): список запрета не должен их задевать."""
    assert _imap(_model())["egress_denied"].ok


@pytest.mark.parametrize("сервис", ["migrate", "jobs", "postgres"])
def test_каждому_из_запрещённых_сервисов_egress_запрещён(сервис: str) -> None:
    """Список запрета работает целиком: выпадение сервиса из него ловится здесь.

    Иначе `jobs`, добавленный в сеть с исходящим трафиком, прошёл бы незамеченным, а именно
    воркер бэктеста — самый вероятный кандидат «потихоньку разрешить доступ в интернет». Список
    сервисов здесь записан руками, а не взят из константы: иначе проверка «построй модель для
    каждого запрещённого сервиса» тихо сжималась бы вместе с константой.
    """
    assert сервис in check.MUST_HAVE_NO_EGRESS, f"{сервис} выпал из списка запрета"
    модель = _model()
    модель["services"][сервис]["networks"]["tbot-egress"] = None
    проверка = _imap(модель)["egress_denied"]
    assert not проверка.ok, f"{сервис} получил egress, а проверка молчит"
    assert сервис in проверка.detail


def test_списки_запрета_и_разрешения_полны_и_не_пересекаются() -> None:
    """Состав списков — предмет решения, а не следствие кода проверки.

    Постоянные процессы стенда известны: если в состав добавят новый сервис, он не должен
    «получить» разрешение по умолчанию.
    """
    assert sorted(check.MUST_HAVE_NO_EGRESS) == ["jobs", "migrate", "postgres"]
    assert sorted(check.SECRETS_BY_SERVICE) == sorted(_model()["services"])
    assert sorted(check.ALLOWED_EXTERNAL_NETWORKS) == ["tbot-egress", "tbot-public"]
    assert check.HOST_VCPU == 6.0, (
        "число ядер площадки переснято замером хозяйского входа (`ADR-093`, ответ заказчика "
        "raise_to_tz): 6 vCPU — пересчитать лимиты"
    )
    assert check.HOST_RAM_MIB == 11438, "замер RAM площадки — 11438 МиБ (11.17 ГиБ)"
    assert check.HOST_SERVICE_RESERVE_MIB == 2048, "резерв служб вне состава назван 2048 МиБ"


def test_новая_сеть_с_исходящим_трафиком_требует_решения() -> None:
    """Появление третьей внешней сети — это изменение политики, оно обязана быть замечено."""
    модель = _model()
    модель["networks"]["tbot-sidecar"] = {"name": "tbot_tbot-sidecar", "driver": "bridge"}
    проверка = _imap(модель)["external_networks_expected"]
    assert not проверка.ok
    assert "tbot-sidecar" in проверка.detail


def test_лишний_секрет_у_процесса_отклоняется() -> None:
    модель = _model()
    модель["services"]["caddy"]["secrets"] = [_secret("db_url")]
    проверка = _imap(модель)["secrets_per_service"]
    assert not проверка.ok
    assert "db_url" in проверка.detail


def test_пропущенный_секрет_у_процесса_отклоняется() -> None:
    """Без SOCKS-пароля tgbot уйдёт в прямой вход в Telegram (TZ §10.7) — это отказ, а не «тихо работает»."""
    модель = _model()
    модель["services"]["tgbot"]["secrets"] = [_secret("tg_bot_token")]
    проверка = _imap(модель)["secrets_per_service"]
    assert not проверка.ok
    assert "tg_socks_password" in проверка.detail


def test_секреты_в_строковой_форме_тоже_понимаются() -> None:
    модель = _model()
    модель["services"]["postgres"]["secrets"] = ["db_password", "backup_key"]
    assert _imap(модель)["secrets_per_service"].ok


def test_файл_ключей_у_чужого_процесса_отклоняется() -> None:
    """KEK обязан монтироваться только панели: `engine` ключевой материал не читает.

    Лишний монтированный ключ — это не «просто ещё один файл»: `ADR-014` прямо называет цену —
    компрометация KEK вскрывает все привязки сразу, а процесс, который ключом не пользуется,
    только добавляет поверхность (лог, дамп, `/proc/<pid>/environ`).
    """
    модель = _model()
    модель["services"]["engine"]["secrets"] = [_secret("db_url"), _secret("kek_file")]
    проверка = _imap(модель)["secrets_per_service"]
    assert not проверка.ok
    assert "kek_file" in проверка.detail
    assert "engine" in проверка.detail


def test_файл_ключей_у_web_обязан_быть_смонтирован() -> None:
    """Без KEK панель не сможет ни зашифровать секрет привязки, ни прочитать его (§8.4)."""
    модель = _model()
    модель["services"]["web"]["secrets"] = [_secret("db_url")]
    проверка = _imap(модель)["secrets_per_service"]
    assert not проверка.ok
    assert "kek_file" in проверка.detail


def test_файл_ключей_в_каталоге_секретов_отклоняется() -> None:
    """Перенос KEK в `SECRETS_ROOT` — это смена политики прав, а не «наведение порядка».

    Каталог секретов обслуживает `secrets-setup.sh` (TZ §14.3): он умеет писать строку и ставить
    режимы из своего перечня имён, а JSON с версиями ключей он создать не может. Если файл ключей
    туда переедет, права на него начнёт определять скрипт, который о нём не знает, а TZ §8.4
    теряет смысл (путь назван явно). Разворот этого решения — только через новый ADR.
    """
    модель = _model()
    модель["secrets"]["kek_file"]["file"] = "/etc/tbot/secrets/kek.json"
    проверка = _imap(модель)["secret_paths_policy"]
    assert not проверка.ok
    assert "kek_file" in проверка.detail


def test_путь_секрета_из_dev_каталога_в_боевом_разборе_отклоняется() -> None:
    """Секрет боевого контура не может читаться из дерева репозитория (TZ §14.3).

    Путь вида `deploy/secrets/db_url` появляется, если overlay не переопределил базовый файл или
    если состав запускают без `--env-file`/без overlay. значение при этом лежит рядом с git-деревом
    и попадает в архив репозитория — то есть в тот же канал, из которого его читают все, у кого
    есть доступ к клону.
    """
    модель = _model()
    модель["secrets"]["db_url"]["file"] = "/opt/tbot/deploy/secrets/db_url"
    проверка = _imap(модель)["secret_paths_policy"]
    assert not проверка.ok
    assert "db_url" in проверка.detail


def test_секрет_без_поля_file_не_даёт_зелёного_вердикта() -> None:
    """Если разбор не отдал пути, проверка путей не может быть зелёной.

    Именно так выглядит тихое отключение проверки: compose перевёл секрет на `external` или
    инлайн-`content`, и проверка, которая «ничего не нашла», отвечает OK. Здесь отсутствия пути
    достаточно для отказа.
    """
    модель = _model()
    модель["secrets"]["db_url"] = {"name": "tbot_db_url", "external": True}
    проверка = _imap(модель)["secret_paths_policy"]
    assert not проверка.ok
    assert "db_url" in проверка.detail
    assert "file" in проверка.detail


def test_лишний_секрет_верхнего_уровня_отклоняется() -> None:
    """Закрытый перечень путей держит и появление нового секретного файла.

    Новый секрет в составе — это изменение политики (кто его создаёт, какие у него права, кто
    читает), поэтому он обязан появится в скрипте проверки явно, а не «проскочить».
    """
    модель = _model()
    модель["secrets"]["sidecar_token"] = _top_secret("sidecar_token", "/etc/tbot/secrets/sidecar")
    проверка = _imap(модель)["secret_paths_policy"]
    assert not проверка.ok
    assert "sidecar_token" in проверка.detail


def test_файл_ключей_обязан_быть_объявлен_в_секции_secrets() -> None:
    """Монтирование KEK обязательно через `secrets:`, а не через bind-mount каталога.

    Bind-mount (`volumes:`) не даёт ни политики «только туда, где читают», ни read-only по
    умолчанию, и перестаёт быть секретом в смысле TZ §8.4/§14.3: путь виден в описании сервиса,
    а права берёт хозяйский каталог. Поэтому отсутствие имени в `secrets:` — отказ.
    """
    модель = _model()
    del модель["secrets"]["kek_file"]
    проверка = _imap(модель)["secret_paths_policy"]
    assert not проверка.ok
    assert "kek_file" in проверка.detail


def test_политика_путей_совпадает_с_фактическими_compose_файлами() -> None:
    """Проверка путей не имеет права сверяться со своей устаревшей копией.

    Как и в случае с потолками лимитов, два артефакта хранят одни и те же пути: скрипт и
    `deploy/compose.prod.yaml`. Если пути разъедутся, `secret_paths_policy` начнёт подтверждать
    несуществующий состав, а не фактический.
    """
    факты = {
        str(имя): str(spec["file"])
        for имя, spec in load_compose_yaml(COMPOSE_PROD)["secrets"].items()
        if isinstance(spec, dict) and spec.get("file")
    }
    assert (
        факты == check.ALLOWED_SECRET_PATHS
    ), f"политика путей скрипта разошлась с compose.prod.yaml: {факты ^ check.ALLOWED_SECRET_PATHS}"
    assert check.ALLOWED_SECRET_PATHS[check.KEYS_FILE].startswith(
        f"{check.KEYS_ROOT}/"
    ), "файл ключей обязан оставаться в отдельном каталоге (TZ §8.4)"
    assert (
        check.KEYS_FILE not in check.SECRETS_BY_SERVICE["caddy"]
    ), "прокси ключевой материал не читает"
    assert check.KEYS_FILE in check.SECRETS_BY_SERVICE["web"]
    for сервис in ("postgres", "engine", "jobs", "migrate", "tgbot"):
        assert check.KEYS_FILE not in check.SECRETS_BY_SERVICE[сервис], сервис


def test_лимит_памяти_выше_потолка_тз_отклоняется() -> None:
    модель = _model()
    модель["services"]["caddy"]["mem_limit"] = 512 * MIB
    проверка = _imap(модель)["resource_limits"]
    assert not проверка.ok
    assert "caddy" in проверка.detail
    assert "ТЗ" in проверка.detail


def test_отсутствующий_лимит_памяти_отклоняется() -> None:
    """Без потолка OOM-killer выбирает самое крупное — то есть базу (TZ §14.9)."""
    модель = _model()
    del модель["services"]["engine"]["mem_limit"]
    проверка = _imap(модель)["resource_limits"]
    assert not проверка.ok
    assert "engine" in проверка.detail


def test_весь_набор_потолков_ТЗ_влезает_в_бюджет_а_сумма_сверх_него_отказывается() -> None:
    """Следствие `ADR-093`: правило бюджета перестаёт быть обычным состоянием площадки.

    На прежней машине (3.8 ГиБ) набор значений `TZ` §14.6 не влезал в бюджет — и краснота
    `resource_limits` была обычным делом. На фактической машине (`RAM` 11438 МиБ минус
    названный резерв служб 2048 МиБ = 9390 МиБ) сумма потолков раздела (8576 МиБ) в бюджет
    входит, поэтому правило бюджета ловит только выход за границы раздела. Проверка держит обе
    половины: набор по потолкам — зелёный, сумма сверх бюджета — красная со словом «бюджет».
    """
    по_потолкам = _model()
    for имя, потолок in check.MEM_CEILING_BYTES.items():
        по_потолкам["services"][имя]["mem_limit"] = потолок
        по_потолкам["services"][имя]["cpus"] = check.CPU_CEILING[имя]
    проверка = _imap(по_потолкам)["resource_limits"]
    assert проверка.ok, f"набор значений TZ §14.6 обязан влезать в бюджет: {проверка.detail}"
    assert (
        "бюджет" in проверка.detail
    ), f"зелёный вердикт перестал называть бюджет площадки: {проверка.detail}"
    сумма_по_потолкам = sum(check.MEM_CEILING_BYTES.values())
    assert сумма_по_потолкам < check.HOST_MEM_BUDGET_BYTES, (
        f"сумма потолков раздела {сумма_по_потолкам // MIB} МиБ не меньше бюджета "
        f"{check.HOST_MEM_BUDGET_BYTES // MIB} МиБ — названное следствие ADR-093 сломалось"
    )

    сверху = _model()
    for имя, потолок in check.MEM_CEILING_BYTES.items():
        сверху["services"][имя]["mem_limit"] = потолок
    # Бюджет памяти достижим только за границами раздела: поднимаем web и engine вдвое выше их
    # потолков и требуем назвать обе причины разными словами — потолок раздела и бюджет
    # площадки. Один сервис над потолком для этого не достаточен: об этом говорит само число
    # (сумма потолков 8576 МиБ против бюджета 9390 МиБ), и проверка это фиксирует.
    assert sum(check.MEM_CEILING_BYTES.values()) + check.MEM_CEILING_BYTES["web"] < (
        check.HOST_MEM_BUDGET_BYTES
    ), "подъём одного сервиса над потолком раздела ещё не бьёт по бюджету — нужен второй"
    for имя in ("web", "engine"):
        сверху["services"][имя]["mem_limit"] = 2 * check.MEM_CEILING_BYTES[имя]
    проверка = _imap(сверху)["resource_limits"]
    assert not проверка.ok, "сумма сверх бюджета площадки обязана отказывать"
    assert "бюджет" in проверка.detail, f"отказ не называет бюджет: {проверка.detail}"
    assert (
        "выше потолка" in проверка.detail
    ), f"отказ перестал называть потолок раздела: {проверка.detail}"
    # Числа отказа — из держателей, а не из прозы: без замера RAM и названного резерва строка
    # перестаёт отвечать на вопрос «почему ровно столько».
    assert "замер RAM" in проверка.detail, f"отказ не называет замер RAM: {проверка.detail}"
    assert "11438" in проверка.detail, f"отказ не называет число RAM: {проверка.detail}"
    assert "2048" in проверка.detail, f"отказ не называет резерв служб: {проверка.detail}"


def test_потолки_раздела_заперты_числами_по_каждому_сервису() -> None:
    """Реестры потолков — предмет решения, а не следствие кода проверки (`ADR-093`).

    Вычеркнутый сервис или опущенный потолок не меняют поведение на законном наборе: проверка
    просто перестаёт смотреть этот сервис, а сумма перестаёт его считать. Поэтому состав и числа
    заперты равенством словарей — выпадение имени или lowering любого потолка красит CI.
    """
    ожидаемая_память = {
        "web": 512,
        "engine": 1536,
        "tgbot": 256,
        "jobs": 3072,
        "postgres": 3072,
        "caddy": 128,
    }
    assert {имя: лимит // MIB for имя, лимит in check.MEM_CEILING_BYTES.items()} == (
        ожидаемая_память
    ), "потолок памяти сервиса переснят без решения заказчика (TZ §14.6)"
    ожидаемый_cpu = {
        "web": 1.0,
        "engine": 2.0,
        "tgbot": 0.25,
        "jobs": 3.0,
        "postgres": 2.0,
        "caddy": 0.25,
    }
    assert (
        dict(check.CPU_CEILING) == ожидаемый_cpu
    ), "потолок CPU сервиса переснят без решения заказчика (TZ §14.6)"


def test_ровный_бюджет_разрешён_а_лишний_мибибайт_отклоняется() -> None:
    """Граница бюджета — строгое сравнение, и она измеряется на самой границе (`ADR-093`).

    Сумма ровно равна бюджету — превышения нет; лишний МиБиБайт — отказ со словом «бюджет».
    Без пробы `>` и `>=` неразличимы, и сравнение можно переставить молча.
    """
    модель = _model()
    for имя, потолок in check.MEM_CEILING_BYTES.items():
        модель["services"][имя]["mem_limit"] = потолок
    запас = check.HOST_MEM_BUDGET_BYTES - sum(check.MEM_CEILING_BYTES.values())
    # Ровно к бюджету набор доводится только выходом web за свой потолок: сумма потолков раздела
    # меньше бюджета (названное следствие ADR-093), поэтому проба держит и слово потолка.
    модель["services"]["web"]["mem_limit"] = check.MEM_CEILING_BYTES["web"] + запас
    проверка = _imap(модель)["resource_limits"]
    assert "выше потолка" in проверка.detail
    assert (
        "превышает бюджет" not in проверка.detail
    ), f"сумма ровно на бюджете не обязана называться превышением: {проверка.detail}"
    модель["services"]["web"]["mem_limit"] += MIB
    проверка = _imap(модель)["resource_limits"]
    assert not проверка.ok, "лишний МиБиБайт сверх бюджета обязан отказывать"
    assert "бюджет" in проверка.detail, f"отказ не называет бюджет: {проверка.detail}"


def test_ровный_бюджет_cpu_разрешён_а_лишний_шаг_отклоняется() -> None:
    """Та же граница для CPU: ровно 12.0 разрешено, больше — отказ (`ADR-093`)."""
    модель = _model()
    for имя, потолок in check.CPU_CEILING.items():
        модель["services"][имя]["cpus"] = потолок
    свободный = check.HOST_CPU_BUDGET - sum(check.CPU_CEILING.values())
    модель["services"]["web"]["cpus"] = check.CPU_CEILING["web"] + свободный
    проверка = _imap(модель)["cpu_limits"]
    assert "выше потолка" in проверка.detail
    assert (
        "превышает" not in проверка.detail
    ), f"сумма CPU ровно на бюджете не обязана называться превышением: {проверка.detail}"
    модель["services"]["web"]["cpus"] += 0.5
    проверка = _imap(модель)["cpu_limits"]
    assert not проверка.ok, "сумма CPU сверх бюджета ядер обязана отказывать"
    assert "vCPU" in проверка.detail, f"отказ не называет бюджет ядер: {проверка.detail}"


def test_нулевой_лимит_cpu_отклоняется() -> None:
    """`cpus: 0` — не «нет лимита», а «процессу не дают ни одного ядра» (`ADR-093`).

    Прежняя проверка ловила только отсутствие и неразбираемое значение; ветвь `cpus <= 0`
    оставалась неизмеренной, и её можно было переставить на `< 0` без красного CI.
    """
    модель = _model()
    модель["services"]["web"]["cpus"] = 0
    проверка = _imap(модель)["cpu_limits"]
    assert not проверка.ok, "cpus = 0 обязан отказывать: процессу не остаётся ядер"
    assert "web" in проверка.detail, f"отказ не называет сервис: {проверка.detail}"
    assert (
        "отсутствует" in проверка.detail
    ), f"отказ перестал называть причину по CPU: {проверка.detail}"


def test_неразбираемый_лимит_памяти_называется_словом() -> None:
    """Значение не разбирается — отказ обязан называть это, а не молчать (`ADR-093`)."""
    модель = _model()
    модель["services"]["web"]["mem_limit"] = "512 мегабайт"
    проверка = _imap(модель)["resource_limits"]
    assert not проверка.ok, "неразбираемый mem_limit обязан отказывать"
    assert "неразбираем" in проверка.detail, f"отказ перестал называть причину: {проверка.detail}"


def test_сумма_фактических_лимитов_уложена_в_бюджет_с_запасом() -> None:
    """Отдельный смысл: запас между суммой лимитов и бюджетом площадки обязан существовать."""
    модель = _model()
    сумма = sum(int(модель["services"][имя]["mem_limit"]) for имя in check.MEM_CEILING_BYTES)
    assert сумма < check.HOST_MEM_BUDGET_BYTES
    проверка = _imap(модель)["resource_limits"]
    assert проверка.ok
    assert str(сумма // MIB) in проверка.detail


def test_держатели_бюджета_и_нижней_границы_не_подменяют_друг_друга() -> None:
    """Два разных утверждения живут у двух разных держателей (`ADR-093`).

    `HOST_VCPU` / `HOST_RAM_MIB` / `HOST_SERVICE_RESERVE_MIB` / `HOST_MEM_BUDGET_BYTES` описывают
    фактическую машину и потолок суммы лимитов; `FLOOR_CPU` / `FLOOR_RAM_GIB` в
    `scripts/deploy_policy.py` — минимально допустимую машину (`TZ` §14.9, `OQ-11`). Склеивание
    чисел молча превращает «минимум машины» в «сколько можно забрать составу» — и наоборот.
    """
    policy = load_script("deploy_policy")

    assert check.HOST_VCPU == 6.0, "vCPU по замеру хозяйского входа — 6"
    assert check.HOST_RAM_MIB == 11438, "RAM по замеру хозяйского входа — 11438 МиБ"
    assert check.HOST_SERVICE_RESERVE_MIB == 2048, "резерв служб вне состава назван 2048 МиБ"
    assert check.HOST_MEM_BUDGET_BYTES == (check.HOST_RAM_MIB - check.HOST_SERVICE_RESERVE_MIB) * (
        1024**2
    ), "бюджет обязан выводиться из замера RAM и названного резерва"
    assert (
        check.HOST_CPU_BUDGET == check.HOST_VCPU * check.CPU_OVERSUBSCRIPTION
    ), "потолок суммы потолков CPU обязан выводиться из vCPU машины и коэффициента"
    assert policy.FLOOR_CPU == 2, "нижняя граница CPU площадки (TZ §14.9, OQ-11) переснята"
    assert policy.FLOOR_RAM_GIB == 3.5, "нижняя граница RAM площадки (TZ §14.9, OQ-11) переснята"
    assert (
        float(policy.FLOOR_RAM_GIB) * 1024 < check.HOST_RAM_MIB
    ), "фактическая RAM не может быть ниже нижней границы площадки"


def test_лимит_cpu_выше_потолка_тз_отклоняется() -> None:
    модель = _model()
    модель["services"]["engine"]["cpus"] = 2.5
    проверка = _imap(модель)["cpu_limits"]
    assert not проверка.ok
    assert "engine" in проверка.detail


def test_сумма_потолков_cpu_на_фактической_машине_влезает_а_сверх_отказывается() -> None:
    """`ADR-093`: на 6 vCPU набор `TZ` §14.6 влезает в бюджет — и это названное следствие.

    Прежняя проверка считала красным весь набор потолков CPU (8.5 при 4.0 vCPU-бюджете прежней
    машины). На фактической машине бюджет — 6 ядер × 2.0 = 12, и набор раздела становится
    зелёным. Правило остаётся живым: краснота достижима, но только выходом за потолок раздела,
    и отказ обязан назвать обе причины разными словами.
    """
    по_потолкам = _model()
    for имя, потолок in check.CPU_CEILING.items():
        по_потолкам["services"][имя]["cpus"] = потолок
    проверка = _imap(по_потолкам)["cpu_limits"]
    assert проверка.ok, f"набор потолков CPU обязан влезать в бюджет 6 ядер: {проверка.detail}"
    сумма = sum(check.CPU_CEILING.values())
    assert (
        сумма < check.HOST_CPU_BUDGET
    ), f"сумма потолков CPU {сумма} не меньше бюджета {check.HOST_CPU_BUDGET}"

    сверху = _model()
    for имя, потолок in check.CPU_CEILING.items():
        сверху["services"][имя]["cpus"] = потолок
    # Бюджет ядер достижим только за границами раздела: поднимаем web и jobs вдвое выше их
    # потолков и требуем, чтобы отказ назвал обе причины — и потолок раздела, и бюджет ядер.
    for имя in ("web", "jobs"):
        сверху["services"][имя]["cpus"] = 2 * check.CPU_CEILING[имя]
    проверка = _imap(сверху)["cpu_limits"]
    assert not проверка.ok, "сумма CPU сверх бюджета ядер обязана отказывать"
    assert "vCPU" in проверка.detail, f"отказ не называет бюджет ядер: {проверка.detail}"
    assert (
        "выше потолка" in проверка.detail
    ), f"отказ перестал называть потолок раздела: {проверка.detail}"


def test_отсутствующий_лимит_cpu_отклоняется() -> None:
    модель = _model()
    del модель["services"]["caddy"]["cpus"]
    проверка = _imap(модель)["cpu_limits"]
    assert not проверка.ok
    assert "caddy" in проверка.detail


def test_размеры_памяти_в_строковой_форме_понимаются() -> None:
    """compose отдаёт `mem_limit` то числом байтов, то строкой с суффиксом — понимать надо оба."""
    for значение, ожидание in (
        ("128m", 128 * MIB),
        ("128M", 128 * MIB),
        ("1g", 1024 * MIB),
        (128 * MIB, 128 * MIB),
        ("128x", None),
        ("", None),
    ):
        assert check.limit_bytes(значение) == ожидание, f"{значение!r} разобрано неверно"


def test_строковый_лимит_в_составе_проходит_проверку() -> None:
    модель = _model()
    модель["services"]["caddy"]["mem_limit"] = "128m"
    assert _imap(модель)["resource_limits"].ok
    модель["services"]["caddy"]["mem_limit"] = "128 мебибайт"
    проверка = _imap(модель)["resource_limits"]
    assert not проверка.ok
    assert "caddy" in проверка.detail


def test_restart_отличный_от_always_отклоняется() -> None:
    модель = _model()
    модель["services"]["caddy"]["restart"] = "unless-stopped"
    проверка = _imap(модель)["restart_always"]
    assert not проверка.ok
    assert "caddy" in проверка.detail


def test_grace_остановки_engine_ниже_шестидесяти_секунд_это_замечание() -> None:
    """Не блокирующий уровень: без 60 секунд ядро не успевает записать состояние (TZ §7.6)."""
    модель = _model()
    модель["services"]["engine"]["stop_grace_period"] = "10s"
    проверка = _imap(модель)["engine_stop_grace"]
    assert not проверка.ok
    assert проверка.severity == check.WARN


def test_grace_в_нормализованном_виде_compose_принимается() -> None:
    """`60s` в файле compose выводит как `1m0s` — проверка обязана принимать обе записи."""
    for запись in ("60s", "1m", "1m0s"):
        модель = _model()
        модель["services"]["engine"]["stop_grace_period"] = запись
        assert _imap(модель)["engine_stop_grace"].ok, запись
    модель = _model()
    del модель["services"]["engine"]["stop_grace_period"]
    assert not _imap(модель)["engine_stop_grace"].ok


def test_открытый_rootfs_отклоняется() -> None:
    модель = _model()
    модель["services"]["caddy"]["read_only"] = False
    проверка = _imap(модель)["read_only_rootfs"]
    assert not проверка.ok
    assert "caddy" in проверка.detail


def test_проверка_не_ломается_если_сервиса_нет_в_составе() -> None:
    """Удаление сервиса из состава — это изменение состава, оно обязано быть замечено, а не схлопнуто."""
    модель = _model()
    del модель["services"]["jobs"]
    результаты = _imap(модель)
    assert not результаты["resource_limits"].ok
    assert "jobs" in результаты["resource_limits"].detail
    assert not результаты["cpu_limits"].ok


def test_main_ноль_на_этлоне_и_единица_на_отклонении(tmp_path: Path) -> None:
    эталон = tmp_path / "prod-config.json"
    эталон.write_text(json.dumps(_model(), ensure_ascii=False), encoding="utf-8")
    assert check.main([f"--model={эталон}"]) == 0

    сломанный = tmp_path / "leak.json"
    модель = _model()
    модель["services"]["web"]["ports"] = [_port(8080, "8080")]
    сломанный.write_text(json.dumps(модель, ensure_ascii=False), encoding="utf-8")
    assert check.main([f"--model={сломанный}"]) == 1


def test_main_два_если_снимок_не_читается(tmp_path: Path) -> None:
    """Отсутствующий или битый снимок — это отдельный код возврата: «проверка не выполнена»."""
    битый = tmp_path / "broken.json"
    битый.write_text("{это не json", encoding="utf-8")
    assert check.main([f"--model={битый}"]) == 2
    assert check.main([f"--model={tmp_path / 'нет-такого-файла.json'}"]) == 2


def test_вывод_json_отражает_итог(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    эталон = tmp_path / "prod-config.json"
    эталон.write_text(json.dumps(_model(), ensure_ascii=False), encoding="utf-8")
    assert check.main([f"--model={эталон}", "--json"]) == 0
    данные = json.loads(capsys.readouterr().out)
    assert данные["ok"] is True
    имена = {item["name"] for item in данные["checks"]}
    assert {"ports_only_proxy", "egress_denied", "images_by_digest"} <= имена


def _patch_setting(модель: dict[str, Any], name: str, value: str | None) -> None:
    """Заменяет (или снимает) одну пару `-c <параметр>=<значение>` у базы в эталонной модели."""
    spec = модель["services"]["postgres"]
    команда = spec["command"]
    пары = [item for item in команда[2::2] if not item.startswith(f"{name}=")]
    if value is not None:
        пары.append(f"{name}={value}")
    spec["command"] = [команда[0]] + [x for пара in пары for x in ("-c", пара)]


def test_отключённая_архивация_в_боевом_разборе_отклоняется() -> None:
    """Главный риск `R2c` — «деплой зелёный, а резервного контура нет».

    `archive_mode = off` и пустая `archive_command` не дают Postgres упасть: база работает, метрики
    зелёные, а глубина потери равна возрасту последнего закрытого сегмента (замер площадки
    2026-11-20: `pg_wal` 25 МиБ ≈ сутки потоков записи). Отдельно проверяется таймер: `0` — это
    не «нет таймера», а «сегмент при слабой записи не уходит в архив никогда», и на холостом
    кластере RPO ≤15 мин (TZ §4.13) с ним недостижим физически.
    """
    for параметр, значение, ожидание in (
        ("archive_mode", "off", "archive_mode"),
        ("archive_mode", None, "archive_mode"),
        ("archive_command", "", "archive_command"),
        ("archive_command", "bash /etc/postgresql/другой-скрипт.sh %f %p", "archive_command"),
        ("archive_timeout", "0", "archive_timeout"),
        ("archive_timeout", "3600", "archive_timeout"),
        ("archive_timeout", None, "archive_timeout"),
    ):
        модель = _model()
        _patch_setting(модель, параметр, значение)
        проверка = _imap(модель)["wal_archiving_settings"]
        assert not проверка.ok, f"{параметр}={значение!r} принято как корректная архивация"
        assert ожидание in проверка.detail, (параметр, проверка.detail)


def test_включённый_режим_always_не_считается_отказом() -> None:
    """`archive_mode = always` — тот же контур, только архивирует и стоящую рядом реплику.

    Отказывать этой форме незачем, а отказ подталкивает ослаблять проверку до ровно `on` и теряется
    вторая законная настройка (уровень postmaster, требует рестарта контейнера базы)."""
    модель = _model()
    _patch_setting(модель, "archive_mode", "always")
    assert _imap(модель)["wal_archiving_settings"].ok


def test_без_config_file_аргументы_базы_непринимаются() -> None:
    """Overlay заменяет список `command` целиком: без повтора `config_file` конфиг базы не читается.

    Практика среза `R2a`: `shared_buffers`, `wal_level` и `max_wal_size` живут в
    `deploy/postgres/tbot.conf`, и их пропажа — это «база поднялась с дефолтами» на площадке.
    """
    модель = _model()
    _patch_setting(модель, "config_file", None)
    проверка = _imap(модель)["wal_archiving_settings"]
    assert not проверка.ok
    assert "config_file" in проверка.detail


def test_кривые_пары_c__в_команде_базы_не_разбираются_как_настройки() -> None:
    """Лишний `-c` превращается в аргумент `-c -c`: параметр не разобран, база не стартует.

    Проверка обязана это видеть, а не принимать молча: пустой разбор означает «настроек нет», и без
    этого наблюдения `wal_archiving_settings` зелёнеет при пустом списке параметров.
    """
    модель = _model()
    команда = модель["services"]["postgres"]["command"]
    модель["services"]["postgres"]["command"] = [*команда, "-c"]
    проверка = _imap(модель)["wal_archiving_settings"]
    assert not проверка.ok
    assert "-c" in проверка.detail


def test_скрипт_архивации_обязан_быть_примонтирован_только_на_чтение() -> None:
    """Расхождение строки `archive_command` и монтирования = «архивации нет», и молча.

    База зовёт скрипт, которого в контейнере нет, `archive_command` возвращает ненулевой код,
    Postgres копит WAL в `pg_wal` и предупреждает в журнале — деплой этого не замечает. Второй
    половиной: запись внутрь файла, который исполняет `archive_command` изнутри контейнера с
    `cap_add: CHOWN/DAC_OVERRIDE/FOWNER`, — возможность подменить шифрование своих же WAL.
    """
    модель = _model()
    модель["services"]["postgres"]["volumes"] = [
        item
        for item in модель["services"]["postgres"]["volumes"]
        if item["target"] != ARCHIVE_SCRIPT_TARGET
    ]
    проверка = _imap(модель)["wal_archiving_mounts"]
    assert not проверка.ok
    assert ARCHIVE_SCRIPT_TARGET in проверка.detail

    модель = _model()
    архивный_том = next(
        item
        for item in модель["services"]["postgres"]["volumes"]
        if item["target"] == ARCHIVE_HOST_DIR
    )
    модель["services"]["postgres"]["volumes"] = [
        item for item in модель["services"]["postgres"]["volumes"] if item is not архивный_том
    ] + [{**архивный_том, "read_only": True}]
    проверка = _imap(модель)["wal_archiving_mounts"]
    assert not проверка.ok
    assert "только на чтение" in проверка.detail


def test_каталог_архива_обязан_быть_хостовым_томом_на_запись() -> None:
    """Именованный том вместо `/var/backups/tbot/wal` — копии нет там, где её ищут.

    Хозяйские `base-backup.sh`/`pitr-rehearse.sh`, `restore_command` и ретенция (`
    scripts/wal_catalog.py`) работают с путём площадки из TZ §14.10. Шифртексты WAL в томе docker
    недоступны ни им, ни `backup.sh --check`, ни переносу копии на другой узел; запись в такой том
    архиватору тоже не помогает — предпосылки скрипта требуют ровно хостовый каталог с правами
    `0770 root:gid 999` (`ADR-029` п. 20).
    """
    модель = _model()
    модель["services"]["postgres"]["volumes"] = [
        {**item, "source": "tbot_wal_archive"} if item["target"] == ARCHIVE_HOST_DIR else item
        for item in модель["services"]["postgres"]["volumes"]
    ]
    проверка = _imap(модель)["wal_archiving_mounts"]
    assert not проверка.ok
    assert ARCHIVE_HOST_DIR in проверка.detail, проверка.detail
    assert "именованн" in проверка.detail, проверка.detail

    модель = _model()
    модель["services"]["postgres"]["volumes"] = [
        item
        for item in модель["services"]["postgres"]["volumes"]
        if item["target"] != ARCHIVE_HOST_DIR
    ]
    проверка = _imap(модель)["wal_archiving_mounts"]
    assert not проверка.ok
    assert ARCHIVE_HOST_DIR in проверка.detail


def test_ключ_копий_выданный_не_в_точку_по_умолчанию_архиватору_недоступен() -> None:
    """Длинная форма секрета с `target:` — тихий отказ архивации.

    Архиватор читает `TBOT_WAL_KEY_FILE` с значением по умолчанию `/run/secrets/backup_key`
    (`deploy/postgres/wal-archive-command.sh`). Если compose смонтирует ключ в
    `/etc/postgresql/backup_key`, скрипт ответит «нет файла ключа», а сбой `archive_command`
    Postgres в ошибку деплоя не поднимает: контур выглядит зелёным без шифрования WAL.
    """
    модель = _model()
    секреты = модель["services"]["postgres"]["secrets"]
    модель["services"]["postgres"]["secrets"] = [
        item | {"target": "/etc/postgresql/backup_key"}
        if isinstance(item, dict) and item.get("source") == "backup_key"
        else item
        for item in секреты
    ]
    проверка = _imap(модель)["wal_archiving_key"]
    assert not проверка.ok
    assert "/run/secrets/backup_key" in проверка.detail, проверка.detail

    модель = _model()
    модель["services"]["postgres"]["secrets"] = [
        item
        for item in модель["services"]["postgres"]["secrets"]
        if not (isinstance(item, dict) and item.get("source") == "backup_key")
    ]
    итоги = _imap(модель)
    assert not итоги["wal_archiving_key"].ok
    assert not итоги["secrets_per_service"].ok, "ключ перестал учитываться в составе секретов базы"


def test_ключ_копий_не_уходит_за_пределы_базы_в_политике_скрипта() -> None:
    """`SECRETS_BY_SERVICE` — закрытый перечень: `backup_key` только у базы.

    Тот же порядок, что у `kek_file`: ключ шифрования читает архиватор внутри контейнера базы и
    хозяйские скрипты на хосте. `web`/`engine`/`jobs`/`migrate`/`tgbot` его получать не должны —
    компрометация прикладного процесса не должна превращаться в компрометацию носителя копий.
    """
    assert "backup_key" in check.SECRETS_BY_SERVICE["postgres"]
    for сервис in ("web", "engine", "jobs", "migrate", "tgbot", "caddy"):
        assert "backup_key" not in check.SECRETS_BY_SERVICE[сервис], сервис
    assert (
        check.ALLOWED_SECRET_PATHS["backup_key"] == "/etc/tbot/secrets/backup_key"
    ), "путь ключа копий обязан совпадать с каталогом секретов площадки: его заводит `secrets-setup.sh`, а не каталог репозитория"


def test_потолки_скрипта_не_ниже_фактических_лимитов_боевого_compose() -> None:
    """Два артефакта хранят одни и те же границы: расходится может только фактический лимит.

    `scripts/prod_compose_check.py` задаёт потолки ТЗ §14.6, `deploy/compose.prod.yaml` выставляет
    лимиты под площадку (они обязаны быть НЕ ВЫШЕ потолков, OQ-11). Если лимит в compose поднимут
    выше потолка, проверка «лимиты в бюджете» превратилась бы в самоподтверждение — здесь это
    ловится напрямую.
    """
    overlay = load_compose_yaml(COMPOSE_PROD)["services"]
    суммы = 0
    for имя, потолок in check.MEM_CEILING_BYTES.items():
        факт = check.limit_bytes(overlay[имя]["mem_limit"])
        assert факт is not None, f"{имя}: mem_limit в compose неразбираем"
        assert факт <= потолок, f"{имя}: лимит compose {факт} выше потолка скрипта {потолок}"
        суммы += факт
        процессор = float(overlay[имя]["cpus"])
        assert процессор <= check.CPU_CEILING[имя], f"{имя}: cpus compose выше потолка скрипта"
    assert (
        суммы <= check.HOST_MEM_BUDGET_BYTES
    ), f"сумма лимитов compose {суммы // MIB} МиБ не влезает в бюджет {check.HOST_MEM_BUDGET_BYTES // MIB} МиБ"


def test_модуль_не_использует_subprocess_и_не_требует_подавлений() -> None:
    """Без `subprocess` скрипту не нужны `nosec` — базовый уровень подавлений (14) не растёт."""
    текст = (SCRIPTS / "prod_compose_check.py").read_text(encoding="utf-8")
    assert "import subprocess" not in текст
    assert "subprocess." not in текст
