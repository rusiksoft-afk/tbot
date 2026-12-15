"""Контракт на файлы конфигурации **хоста** (deploy/vps/).

Смысл тот же, что у контракта на compose: смысл держится не словами в docs, а значениями,
которые реально лежат в репозитории. Площадка настраивается один раз руками, и единственное,
что мешает ей через полгода разъехаться с ТЗ, — проверка, что в эталонных файлах остались
порты, политики и лимиты из ТЗ §8.3, §14.5, §14.6.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest

from packages.common import crypto
from packages.common.config import Settings
from tests.paths import (
    COMPOSE_BASE,
    COMPOSE_PROD,
    DOCKERFILE,
    ROOT,
    VPS,
    load_compose_yaml,
    load_script,
)

RULES = VPS / "ufw.rules"
FIREWALL = VPS / "firewall.sh"
SAFE_APPLY = VPS / "ufw_apply_safe.sh"
JAIL = VPS / "fail2ban-jail.local"
DAEMON = VPS / "docker-daemon.json"
SECRETS_SETUP = VPS / "secrets-setup.sh"
VPS_README = VPS / "README.md"
# Имя файла ключей TOTP на хосте (`TZ` §8.4). Политика прав для него живёт не в
# `secrets-setup.sh`, а в `deploy/vps/keys_setup.py` — поэтому имя вынесено в константу:
# исключение из «все файловые секреты состава» должно быть названо, а не выведено из каталога.
KEYS_FILE_NAME = "kek.json"

# Что требует ТЗ §8.5 («вход наружу: 443/tcp, 443/udp, 80/tcp и 22»): 80 — редирект и ACME,
# 443/udp — HTTP/3 (решение заказчика от 2026-11-20, docs/adr/ADR-003). Набор udp-портов связан
# с Caddyfile контрактом `test_HTTP_3_объявлен_только_вместе_с_открытым_UDP_443`: `h3` без
# `allow 443/udp` обещает транспорт, который файрвол теряет, а udp без `h3` — открыт зря.
ALLOWED_INBOUND = {"22/tcp", "80/tcp", "443/tcp", "443/udp"}
# Порты внутренних сервисов: наружу они не смотрят никогда (ни в dev, ни в боевом составе).
MUST_NOT_BE_PUBLIC = ("5432", "8080", "9101", "9102", "9103", "10800")
# Разрешённые исключения в ignoreip fail2ban: только loopback и приватные сети.
PRIVATE_IGNORE = {"127.0.0.1/8", "::1", "10.0.0.0/8", "192.168.0.0/16"}

#: Закрытый реестр входящих правил с явным источником (`ADR-104`, ответ заказчика
#: `a_listener_ufw` от 2026-12-15, ask `2de097d7-b485-4b3b-8df1-5cacfb44d888`):
#: docker-подсети → SOCKS-порт хозяйского туннеля. Число docker-сетей и их подсети
#: динамичны, а `default-address-pools` в `daemon.json` лежит внутри `172.16.0.0/12`, поэтому
#: диапазон один на все мосты. Расширять реестр без нового ответа заказчика нельзя; голое
#: `allow 10800` запрещено проверкой ниже при любом раскладе.
ALLOWED_INBOUND_FROM = {"allow-from 172.16.0.0/12 10800/tcp comment tgbot-tunnel-entry"}


def _rules_lines() -> list[str]:
    text = RULES.read_text(encoding="utf-8")
    return [line.split("#", 1)[0].strip() for line in text.splitlines()]


def _policies() -> dict[str, str]:
    found: dict[str, str] = {}
    for line in _rules_lines():
        if line.startswith("policy "):
            _, direction, policy = line.split()
            found[direction] = policy
    return found


def _allow_specs() -> set[str]:
    specs: set[str] = set()
    for line in _rules_lines():
        if line.startswith("allow "):
            spec = line[len("allow ") :].split(" comment", 1)[0].strip()
            specs.add(spec)
    return specs


def _jail_options() -> dict[str, str]:
    """Значения из секции [DEFAULT] плюс флаг включённости jail sshd."""
    options: dict[str, str] = {}
    section = ""
    for raw in JAIL.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section == "DEFAULT" and "=" in line:
            key, value = (part.strip() for part in line.split("=", 1))
            options[key] = value
        if section == "sshd" and line.startswith("enabled"):
            options["sshd_enabled"] = line.split("=", 1)[1].strip()
    return options


def _daemon() -> dict[str, Any]:
    data = json.loads(DAEMON.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError("daemon.json должен содержать объект")
    return cast(dict[str, Any], data)


def test_артефакты_хоста_существуют() -> None:
    for path in (RULES, FIREWALL, SAFE_APPLY, JAIL, DAEMON, SECRETS_SETUP, VPS_README):
        assert path.is_file(), f"нет эталонного файла хоста: {path}"


def test_разрешены_только_22_80_443_tcp_и_443_udp() -> None:
    assert _allow_specs() == ALLOWED_INBOUND


def test_HTTP_3_имеет_подписанное_udp_правило() -> None:
    """У правила 443/udp обязано быть назначение: без комментария его снимают «за ненадобностью»,
    и Caddyfile остаётся с `h3`, которого сеть не пропускает."""
    строки = [line for line in _rules_lines() if line.startswith("allow 443/udp")]
    assert len(строки) == 1, f"ожидалось одно правило 443/udp: {строки}"
    assert " comment " in строки[0], f"у правила нет назначения: {строки[0]!r}"


def test_внутренние_порты_не_публикуются_наружу() -> None:
    text = RULES.read_text(encoding="utf-8")
    for port in MUST_NOT_BE_PUBLIC:
        assert f"allow {port}" not in text, f"правило открывает внутренний порт {port}"


def _allow_from_lines() -> list[str]:
    return [line for line in _rules_lines() if line.startswith("allow-from ")]


def test_правила_с_источником_закрыты_перечнем() -> None:
    """Правила `allow-from` — замкнутый реестр: добавление нового источника или порта без
    нового ответа заказчика красит CI; дубль строки красен, отсутствие назначения красено."""
    lines = _allow_from_lines()
    assert len(lines) == len(set(lines)), f"в файле дубль правил с источником: {lines}"
    assert (
        set(lines) == ALLOWED_INBOUND_FROM
    ), f"набор правил с источником разошёлся с реестром ADR-104: {sorted(set(lines) ^ ALLOWED_INBOUND_FROM)}"
    for line in lines:
        assert " comment " in line, f"у правила с источником нет назначения: {line!r}"


def test_скрипт_понимает_правила_с_источником() -> None:
    """`firewall.sh` обязан собирать из такой строки команду ufw с подсетью, портом,
    протоколом и назначением — и называть отказ при битом формате."""
    script = FIREWALL.read_text(encoding="utf-8")
    assert "allow-from)" in script, "разбор правил более не понимает allow-from"
    assert (
        'commands+=("ufw allow from $subnet to any port $port proto $proto comment $comment")'
        in script
    ), "шаблон команды для правила с источником разошёлся с форматом ufw"
    assert "нужна подсеть вида a.b.c.d/n" in script, "отказ при битой подсети потерял текст"


def _run_firewall_show(rules_text: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    script_dir = tmp_path / "vps"
    script_dir.mkdir(exist_ok=True)
    shutil.copy(FIREWALL, script_dir / "firewall.sh")
    (script_dir / "ufw.rules").write_text(rules_text, encoding="utf-8", newline="\n")
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("нет bash — половина проверяется в CI на Ubuntu")
    return subprocess.run(
        [bash, str(script_dir / "firewall.sh")],
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_показ_команд_собирает_эталонный_набор(tmp_path: Path) -> None:
    """Поведенная половина: разбор штатного файла правил обязан напечатать ровно те команды,
    которые нужны площадке; выпадение правила из набора или поломка формата красит CI."""
    proc = _run_firewall_show(RULES.read_text(encoding="utf-8"), tmp_path)
    assert proc.returncode == 0, f"разбор штатного файла правил отказал: {proc.stderr}"
    for expected in (
        "ufw allow 22/tcp",
        "ufw allow 80/tcp",
        "ufw allow 443/tcp",
        "ufw allow 443/udp",
        "ufw allow from 172.16.0.0/12 to any port 10800 proto tcp comment tgbot-tunnel-entry",
        "ufw --force enable",
    ):
        assert expected in proc.stdout, f"в разборе нет команды: {expected}"
    # Голая форма `allow` в предсуществующей грамматике носителя снимает назначение при
    # сборке команды (назначение держат файл и гейт), а ветви правил — порядок в файле.
    assert proc.stdout.count("ufw allow from") == 1, "правило с источником задублировано"


def test_битые_правила_с_источником_отвергаются_до_исполнения(tmp_path: Path) -> None:
    """Молча разобранный битый формат — это дыра: правило не создаётся, а выглядит применённым.
    Каждая поломка обязана дать код `2` и текст отказа."""
    broken = {
        "нет маски подсети": "allow-from 172.16.0.1 10800/tcp comment x\n",
        "нет протокола": "allow-from 172.16.0.0/12 10800 comment x\n",
        "нет назначения": "allow-from 172.16.0.0/12 10800/tcp\n",
        "чужой протокол": "allow-from 172.16.0.0/12 10800/sctp comment x\n",
    }
    for name, line in broken.items():
        proc = _run_firewall_show(line, tmp_path)
        assert (
            proc.returncode == 2
        ), f"{name}: скрипт принял битое правило с кодом {proc.returncode}"


def test_политики_уф_соответствуют_тз() -> None:
    """§8.3/§14.5: входящий — deny, исходящий — allow; пересылка — allow из-за Docker."""
    assert _policies() == {"incoming": "deny", "outgoing": "allow", "routed": "allow"}


def test_файрвол_включается_только_после_правил() -> None:
    """Порядок в скрипте — часть безопасности: `deny incoming` до правила 22/tcp отрезает SSH."""
    script = FIREWALL.read_text(encoding="utf-8")
    enable = script.index("ufw --force enable")
    first_allow = script.index('commands+=("ufw allow')
    assert first_allow < enable, "правила должны добавляться до `ufw enable`"
    assert "--revert" in script, "нет режима отката"
    assert "ufw disable" in script, "откат не выключает файрвол"


def test_политику_пересылки_читает_etc_default_ufw() -> None:
    """Docker требует ACCEPT в FORWARD; ufw берёт это из /etc/default/ufw, а не из правил."""
    script = FIREWALL.read_text(encoding="utf-8")
    assert "/etc/default/ufw" in script
    assert "DEFAULT_FORWARD_POLICY" in script
    # ACCEPT/DROP — имена политик пакета фильтра, а не слова ufw: в скрипте есть сопоставление
    # `allow → ACCEPT`, `deny → DROP`, и значение подставляется в кавычках.
    assert 'forward_policy="ACCEPT"' in script
    assert 'forward_policy="DROP"' in script
    assert 'DEFAULT_FORWARD_POLICY=\\"$forward_policy\\"' in script


def test_включение_идёт_со_сторожевым_таймером() -> None:
    """Если правило для 22/tcp окажется кривым, чинить SSH будет нечем — поэтому таймер сам
    выключает ufw, а администратор получает команду снятия."""
    script = SAFE_APPLY.read_text(encoding="utf-8")
    assert "sleep" in script, "сторож не ждёт"
    assert "ufw disable" in script, "сторож не выключает файрвол"
    assert "WATCHDOG_PID" in script, "в выводе нет команды снятия сторожа"
    assert "firewall.sh" in script
    assert "--apply" in script


def test_jail_соответствует_тз_8_3() -> None:
    """Три неудачи за десять минут → бан на полчаса."""
    options = _jail_options()
    assert options["maxretry"] == "3"
    assert options["findtime"] == "600"
    assert options["bantime"] == "1800"
    assert options["sshd_enabled"] == "true"
    assert options["backend"] == "systemd", "на 24.04 sshd пишет в journald, auth.log отсутствует"


def test_из_исключений_банa_нет_публичных_адресов() -> None:
    """Свой публичный адрес в ignoreip — это «fail2ban никогда не сработает для администратора»,
    то есть обнуление требования §8.3. Исключения — только loopback и приватные сети."""
    raw = _jail_options()["ignoreip"]
    entries = {entry.strip() for entry in raw.split() if entry.strip()}
    assert entries, "строка ignoreip пуста"
    assert (
        entries <= PRIVATE_IGNORE
    ), f"в исключения попали лишние адреса: {entries - PRIVATE_IGNORE}"


def test_ротация_логов_docker_из_тз_14_6() -> None:
    """50 МБ × 10 на контейнер: без этого json-логи занимают диск раньше, чем кончаются данные."""
    options = _daemon()["log-opts"]
    assert _daemon()["log-driver"] == "json-file"
    assert options["max-size"] == "50m"
    assert int(options["max-file"]) == 10


def test_пул_сетей_docker_вне_адресов_площадки() -> None:
    """Докер-подсети не должны совпадать ни с приватной сетью ВМ (10.130.0.0/24), ни с
    docker0-подсетью по умолчанию, иначе маршрутизация ломается тихо."""
    pools = _daemon()["default-address-pools"]
    assert len(pools) == 1
    base = pools[0]["base"]
    assert base.startswith("172."), base
    assert not base.startswith("172.17."), "нельзя занимать подсеть docker0 по умолчанию"
    assert int(pools[0]["size"]) >= 24


def test_файлы_хоста_обязаны_быть_с_lf() -> None:
    """Парсер правил и jail.local читает bash на Linux: CRLF из рабочей копии Windows ломает
    разбор порта молча, поэтому концовка закреплена в .gitattributes."""
    attrs = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    for rule in (
        "*.sh text eol=lf",
        "*.json text eol=lf",
        "deploy/vps/*.rules text eol=lf",
        "deploy/vps/*.local text eol=lf",
    ):
        assert rule in attrs, f"в .gitattributes нет правила: {rule}"


def test_в_daemon_json_нет_секретов() -> None:
    """daemon.json читается доверенно всем, у кого есть доступ к хосту: токены туда не кладут."""
    raw = DAEMON.read_text(encoding="utf-8")
    for forbidden in ("token", "password", "ghcr_login"):
        assert forbidden not in raw.lower(), f"в daemon.json появилось {forbidden}"


# ─── deploy/vps/secrets-setup.sh: ввод секретов заказчиком (TZ §14.3, docs/adr/ADR-003) ───

# Порядок имён в скрипте = порядок ответов на вопросы. Он закреплён, потому что перепутанный
# порядок кладёт токен в файл с паролем: значения не видны ни агенту, ни логам, поэтому
# единственный способ поймать такую ошибку — контракт на имена и длины.
SETUP_NAMES: tuple[str, ...] = (
    "db_password",
    "db_url",
    "ghcr_token",
    "telegram_token",
    # Ключ шифрования резервных копий внесён срезом `R2c` (`ADR-029` п. 11): имя появляется здесь
    # ровно тогда, когда оно появляется в боевом составе и на площадке заводится каталог и сам
    # файл. Раньше — зелёный гейт `--check` стал бы красным раньше значения, позже — состав требовал
    # бы файл, которого скрипт не создаёт (`test_имена_секретов_совпадают_с_боевым_составом`).
    "backup_key",
)
HOST_ONLY_NAMES: tuple[str, ...] = ("telegram_socks_pass",)


def _setup_text() -> str:
    return SECRETS_SETUP.read_text(encoding="utf-8")


def _setup_lines() -> list[str]:
    return _setup_text().splitlines()


def _setup_code() -> str:
    """Скрипт без полноструочных комментариев.

    Без этого контракт проверяет текст подсказки вместо кода: мутация 2026-11-20 (заменить
    `set +o history 2>/dev/null || true` на `:`) прошла незамеченной именно потому, что та же
    строка упоминается в шапке скрипта. Тот же приём ловит «вызов функции заменён, а упоминание
    в комментарии остался».
    """
    return "\n".join(line for line in _setup_lines() if not line.lstrip().startswith("#"))


def _bash_func(name: str) -> str:
    """Тело bash-функции: от строки `name() {` до `}` в колонке 0."""
    текст = _setup_code()
    начало = текст.index(f"{name}() {{")
    конец = текст.index("\n}", начало)
    return текст[начало:конец]


def test_скрипт_секретов_не_выводит_и_не_сохраняет_значения() -> None:
    """Ценность скрипта — в том, чего не видно: ни echo значения, ни значения в argv и в истории.

    `read -s` без `-r` съедал бы обратный слэш из пароля, `echo "$val"` выписывал бы секрет в
    терминал (а SSH-сессию пишут в журнал), `printenv` или забытая переменная — та же утечка через
    `ps` и дампы. Поэтому перечислены ЯВНО все строки кода, которые обращаются к любому из
    значений: `val` (ввод), `probe` (чтение файла в `--check`), `existing_password` и
    `db_password_value` (пароль, из которого собирается DSN). Последняя пара появилась не из
    фантазии: скрипт собирает `db_url` из `db_password`, и пароль перестал быть одноразовой
    переменной — утечка такого значения компрометирует сразу оба файла пары.
    """
    переменные_значений: dict[str, tuple[str, ...]] = {
        "$val": (
            """printf '%s' "$val\"""",
            '[ -z "$val" ]',
            "IFS= read -r -s val",
            "unset val",
            'shape_ok "$name" "$val"',
            'db_password_value="$val"',
            'val="$existing_password"',
            'val="$TBOT_DB_URL"',
            'val="postgresql+psycopg://',
            '"${#val}"',
            "printf '  %s: записать это значение несмотря на форму? [y/N]: ' \"$name\"",
        ),
        "$probe": ('probe=$(<"$path")', 'shape_ok "$name" "$probe"', 'probe=""'),
        "$existing_password": (
            'if [ -n "$existing_password" ]',
            'val="$existing_password"',
            'db_password_value="$existing_password"',
        ),
        "$db_password_value": ('val="postgresql+psycopg://',),
    }
    строки_со_значением = [
        line
        for line in _setup_code().splitlines()
        if any(var in line for var in переменные_значений)
    ]
    assert строки_со_значением, "скрипт не работает со значениями — он бессмысленен"
    for line in строки_со_значением:
        допустимо = next(
            (разрешено for var, разрешено in переменные_значений.items() if var in line), ()
        )
        assert any(
            hay in line for hay in допустимо
        ), f"строка обращается к значению вне белого списка: {line.strip()!r}"
    код = _setup_code()
    for forbidden in ('echo "$', "tee ", "printenv", "logger", "curl ", "env >", "set -x"):
        assert forbidden not in код, f"в коде скрипта появилось {forbidden!r}"
    assert "set -euo pipefail" in код
    assert "set +o history 2>/dev/null || true" in код, (
        "история оболочки на время ввода не отключена: значение останется в ~/.bash_history "
        "и в журнале SSH-сессии"
    )
    assert "unset val" in код, "значение остаётся в переменных оболочки после записи"
    assert (
        _bash_func("check_mode").count('probe=""') >= 2
    ), "в `--check` значение не стирается на одной из веток: оно переживает функцию"


def test_скрипт_пишет_файлы_с_правами_из_тз() -> None:
    """TZ §14.3: файлы 600 с root-владельцем; каталог 700; без перевода строки в конце.

    Лишний перевод строки в конце токена или DSN — это «пароль не подходит», который ищут сутки:
    приложение читает файл как есть. Режим 644 читается любой учёткой на хосте, а каталог 755
    позволяет перечислить, какие секреты на площадке вообще есть.
    """
    код = _setup_code()
    запись = _bash_func("write_file")
    assert "umask 077" in код
    assert 'install -d -m 700 -o root -g root "$SECRETS_DIR"' in код
    политика = _bash_func("apply_policy")
    assert 'apply_policy "$name" "$path"' in запись, (
        "write_file обязан ставить права по имени файла: 600 root:root у секрета, который compose "
        "монтирует в контейнер, означает недоступный секрет для процесса под uid/gid 10001 "
        "(ADR-005)"
    )
    assert 'chmod 640 "$path"' in политика, "монтируемым секретам не выдаётся режим по группе"
    assert (
        'chown "0:$(expected_gid "$name")" "$path"' in политика
    ), "монтируемым секретам не ставится gid: читатель обязан выбираться по имени файла "
    "(у ключа копий читатель — процесс базы, gid 999, у остальных — приложение, gid 10001)"
    assert 'chmod 600 "$path"' in политика, "файлу хозяйственного инструмента обязан остаться 600"
    assert 'chown root:root "$path"' in политика, "файл хозяйственного инструмента теряет 0:0"
    assert (
        """printf '%s' "$val" >"$path\"""" in запись
    ), "значение обязано писаться через printf без завершающего перевода строки"
    assert """printf '%s\\n'""" not in запись, (
        "в записи значения появился завершающий перевод строки: DSN и токен читаются «как есть», "
        "лишний \\n ломает подключение к базе на первом же migrate"
    )
    assert 'if [ "$(id -u)" -ne 0 ]; then' in код, (
        "скрипт обязан требовать root: иначе владелец файла — пользователь, и compose не сможет "
        "прочитать секрет"
    )


def test_права_монтируемых_секретов_совпадают_с_gid_процесса_в_образе() -> None:
    """ADR-005: режим и владелец файла секрета обязан подходить процессу внутри контейнера.

    Замер на площадке 2026-11-20: `run --rm migrate` упал с `PermissionError: [Errno 13] Permission
    denied: '/run/secrets/db_url'` (migrate_exit=1). Причина не в площадке, а в сочетании требований:
    bind-маунт секрета сохраняет владельца и режим с хоста, процесс в образе работает под
    uid/gid 10001 (`deploy/Dockerfile`: `USER 10001:10001`), а compose 2.40.3 отказывается принимать
    `uid`/`gid`/`mode` у file-секретов (`secrets.db_url additional properties 'uid', 'gid', 'mode'
    not allowed`). Значит единственный рычаг — права на хосте, и они обязаны совпадать с gid
    процесса: 640 и группа с gid 10001. Замеры хоста того же дня: учётной записи с uid или gid
    10001 на хосте нет, поэтому «мир» и локальные пользователи по-прежнему ничего не читают.
    """
    код = _setup_code()
    m = re.search(r"CONTAINER_GID=(\d+)", код)
    assert m, "в скрипте нет CONTAINER_GID: политика прав не выражена явным числом"
    gid = m.group(1)
    образ = re.search(r"(?m)^USER (\d+):(\d+)$", DOCKERFILE.read_text(encoding="utf-8"))
    assert образ, "в deploy/Dockerfile нет числовой USER: gid процесса нечем сверить"
    assert (образ.group(1), образ.group(2)) == (gid, gid), (
        f"gid процесса в образе {образ.group(1)}:{образ.group(2)} не совпадает с CONTAINER_GID={gid}: "
        "монтируемые секреты окажутся нечитаемыми"
    )

    состав = load_compose_yaml(COMPOSE_PROD)["secrets"]
    все_файлы = {
        str(spec["file"]).rsplit("/", 1)[-1]
        for spec in состав.values()
        if isinstance(spec, dict) and spec.get("file")
    }
    # Файл ключей — единственный файловый секрет состава, чьи права задаёт не `secrets-setup.sh`:
    # у значения закрытый JSON-формат, а скрипт умеет писать только строку (`ADR-014` п. 5); норму
    # прав для него держит `deploy/vps/keys_setup.py` — см.
    # `test_норма_прав_файла_ключей_строже_предела_приложения_и_совпадает_с_gid_контейнера`.
    # Исключение названо именем файла, а не «своим каталогом»: иначе новый файловый секрет мог бы
    # выпасть из политики прав незаметно.
    ks = _keys_module()
    assert Path(ks.DEFAULT_PATH).name == KEYS_FILE_NAME, (
        f"имя файла ключей разошлось: инструмент пишет {Path(ks.DEFAULT_PATH).name!r}, "
        f"политика ожидает {KEYS_FILE_NAME!r}"
    )
    assert (
        KEYS_FILE_NAME in все_файлы
    ), "файл ключей пропал из состава: проверку его прав нечем выполнить"
    монтируемые = все_файлы - {KEYS_FILE_NAME}
    m_mount = re.search(r"MOUNTED_NAMES=\(([^)]*)\)", код)
    assert m_mount, "в скрипте нет MOUNTED_NAMES: список «файл монтируется в контейнер» потерян"
    assert set(m_mount.group(1).split()) == монтируемые, (
        f"политика прав разошлась с составом: в контейнеры монтируются {sorted(монтируемые)}, "
        f"а по группе доступ настроен для {sorted(m_mount.group(1).split())}"
    )
    m_host = re.search(r"HOST_READ_ONLY_NAMES=\(([^)]*)\)", код)
    assert m_host, "в скрипте нет HOST_READ_ONLY_NAMES: не описано, какой файл читает только хост"
    assert set(m_host.group(1).split()) == set(SETUP_NAMES) - монтируемые, (
        "файл, который читает только хозяйственный инструмент, обязан быть ровно "
        "«имена скрипта минус монтируемые»: иначе 600 получит читаемый контейнером файл"
    )


def test_ключ_копий_получает_gid_базы_а_не_gid_приложения() -> None:
    """`backup_key` — монтируемый секрет, но читает его не приложение, а база (`ADR-029` п. 19).

    Обычная норма `ADR-005` (`640 root:gid 10001`) завязана на `USER 10001:10001` из
    `deploy/Dockerfile`. У ключа шифрования копий читатель другой: `archive_command` исполняет
    процесс archiver внутри контейнера базы, а в образе `postgres:16.4` это uid/gid 999
    (`gosu postgres` в entrypoint). Поэтому скрипт выбирает группу по имени файла, а не одну группу
    на все монтируемые секреты: `640 root:gid 999`.

    Значение проверки не косметическое: с `gid 10001` архиватор не прочитал бы ключ, а отказ
    `archive_command` тихий — Postgres накапливает WAL в `pg_wal`, и «зелёный деплой» об этом не
    сообщает. Обратный случай (`644`, мировое чтение) отклоняет сам архиватор той же политикой,
    что и `ADR-005` для монтируемых секретов (`ADR-029` п. 20: прежняя норма «не шире 600» тоже
    отказала бы ключу площадки).
    """
    код = _setup_code()
    m = re.search(r"POSTGRES_GID=(\d+)", код)
    assert m, "в скрипте нет POSTGRES_GID: группа читателя ключа копий не выражена числом"
    gid = int(m.group(1))
    assert gid == 999, f"gid читателя ключа копий {gid}: в образе postgres пользователь базы — 999"

    # Ту же границу читает сам архиватор: расхождение «скрипт выдаёт одну группу, архиватор ждёт
    # другую» — это красная архивация на площадке, а не разночтение в комментариях.
    archiver = (ROOT / "deploy" / "postgres" / "wal-archive-command.sh").read_text(encoding="utf-8")
    assert '$KEY_GID" -ne 999' in archiver, (
        "архиватор перестал требовать групповое чтение ровно для gid 999 — политика скрипта и "
        "политика читателя разошлись"
    )

    assert "expected_gid" in _bash_func("expected_owner"), (
        "владелец файла больше не выводится из имени: одна группа на все монтируемые секреты "
        "сделала бы ключ нечитаемым для базы"
    )
    assert 'elif [ "$1" = "backup_key" ]' in _bash_func(
        "expected_gid"
    ), "имя `backup_key` не исключено из общей группы монтируемых секретов"

    состав = load_compose_yaml(COMPOSE_PROD)["secrets"]
    assert (
        "backup_key" in состав
    ), "ключ копий не объявлен в боевом составе: архивации нечем шифровать"
    assert str(состав["backup_key"]["file"]) == "/etc/tbot/secrets/backup_key", (
        "путь ключа копий обязан лежать в каталоге секретов площадки (TZ §14.3): тот же файл "
        "читают хозяйские `backup.sh` и `base-backup.sh`"
    )


def test_значение_ключа_копий_генерирует_скрипт_а_не_оператор() -> None:
    """Режим (2) `ADR-004`: машиногенерируемое значение вносит только скрипт, с пустого ввода.

    `db_password` и `backup_key` — единственные имена, значение которых генерирует скрипт; у
    внешних токенов значение задаёт только заказчик (режим (1)), поэтому перечень `GENERATED_NAMES`
    замкнут, а не «всё, кроме токенов». Второй половиной смысла стоит запрет тихой перегенерации:
    если файл уже лежит, пустой ввод не должен менять значение — отката прежнего нет (`runbook
    secret-rotation`), а тихая перегенерация ключа сделала бы нечитаемыми уже записанные копии.
    """
    код = _setup_code()
    m = re.search(r"GENERATED_NAMES=\(([^)]*)\)", код)
    assert m, "в скрипте нет GENERATED_NAMES: «значение генерирует скрипт» не выражено перечнем"
    assert set(m.group(1).split()) == {
        "db_password",
        "backup_key",
    }, f"перечень машиногенерируемых имён изменился: {m.group(1).split()}"

    ввод = _bash_func("ask_value")
    assert "is_generated_name" in ввод, "ветка генерации не вызывается из ввода значений"
    assert (
        'val=$(openssl rand -hex "$DB_PASSWORD_BYTES")' in код
    ), "генерация пароля базы исчезла: оператору пришлось бы переносить значение через буфер"
    assert (
        'openssl rand -hex "$(generated_bytes "$name")"' in ввод
    ), "генерация второго имени не использует общий разбор длины"
    assert '[ ! -f "$SECRETS_DIR/$name" ]' in ввод, (
        "пустой ввод перестал различать «файла нет» и «файл уже есть»: тихая перегенерация "
        "ключа сделала бы нечитаемыми уже записанные копии"
    )

    форма = _bash_func("shape_ok")
    assert re.search(
        r"^\s+backup_key\)", форма, re.MULTILINE
    ), "для ключа копий нет шаблона формы: значение не проверяется до записи файла"
    assert (
        "BACKUP_KEY_MIN" in форма
    ), "нижняя граница длины ключа не выражена константой: архиватор отвергает ключ короче 16 байт"
    assert (
        "BACKUP_KEY_MAX" in форма
    ), "верхняя граница длины ключа не выражена константой: генерация обязана быть с запасом"


def test_remed_приводит_права_не_касаясь_значений() -> None:
    """Переход площадки на ADR-005 возможен только без перезаписи значений.

    Пароль базы при initdb оседает в томе `pgdata`: перегенерация означала бы новый том и потерю
    данных, а внешние токены (ADR-004) при повторном вводе считаются скомпрометированными. Поэтому
    режим и владелец приводятся отдельной операцией, которая читает метаданные и ничего не пишет в
    содержимое файлов.
    """
    текст = _setup_text()
    assert "--remed) REMEDIATE_ONLY=1 ;;" in текст, "у скрипта нет режима приведения прав"
    тело = _bash_func("remediate")
    assert "apply_policy" in тело, "`--remed` не вызывает политику прав"
    assert "stat -c '%a'" in тело, "`--remed` не сверяет текущий режим: он чинит только отклонения"
    assert "stat -c '%u:%g'" in тело, "`--remed` не сверяет текущий gid: он чинит только отклонения"
    for запрещено in ('>"$path"', """printf '%s' "$""", "read -", "$(<"):
        assert (
            запрещено not in тело
        ), f"`--remed` трогает содержимое файла ({запрещено!r}): значения перезаписывать нельзя"


def test_имена_секретов_совпадают_с_боевым_составом() -> None:
    """Набор файлов скрипта и набор файлов, которые читает compose, обязаны сходиться.

    Расхождение выглядит как «контейнер стартанул и упал с секретом не найден» уже на деплое, а
    чинить его придётся на живой площадке. `ghcr_token` — единственное имя вне compose: он нужен
    хосту для `docker login ghcr.io` (docs/runbook/ghcr-pull.md §3) и в контейнеры не монтируется.
    """
    match = re.search(r"SECRET_NAMES=\(([^)]*)\)", _setup_code())
    assert match, "в скрипте нет списка SECRET_NAMES — контракт на имена теряется"
    имена = tuple(match.group(1).split())
    assert имена == SETUP_NAMES, f"порядок или набор имён изменились: {имена}"

    состав = load_compose_yaml(COMPOSE_PROD)["secrets"]
    assert isinstance(состав, dict), "в deploy/compose.prod.yaml нет секции secrets"
    из_состава = {
        str(spec["file"]).rsplit("/", 1)[-1]
        for spec in состав.values()
        if isinstance(spec, dict) and spec.get("file")
    }
    assert из_состава, "боевой состав не читает файловых секретов"
    assert (
        из_состава - {KEYS_FILE_NAME} - set(HOST_ONLY_NAMES) <= set(имена)
    ), f"составу нужен файл, который скрипт не создаёт: {из_состава - set(имена) - set(HOST_ONLY_NAMES) - {KEYS_FILE_NAME}}"
    assert set(имена) - из_состава == {"ghcr_token"}, (
        "у хостового секрета появился лишний сосед или compose перестал читать известный: "
        f"{set(имена) ^ из_состава}"
    )


def test_состав_требует_пять_файлов_и_все_пять_видны_в_диагностике() -> None:
    """Подзадача из замера 2026-11-20: проверка готовности не должна молчать про пятый файл.

    Скрипт записи создаёт четыре файла, а compose читает пять: `telegram_socks_pass` появился
    раньше, вместе с туннелем Telegram (T-714). Пока его не было ни в списке записи, ни в
    диагностике, «всё готово» на площадке означало «состав упадёт при старте». Разделение
    зафиксировано отдельным списком `HOST_ONLY_NAMES`, а диагностика обязана пройти по обоим
    спискам — иначе пятый файл снова станет невидимкой.
    """
    match = re.search(r"HOST_ONLY_NAMES=\(([^)]*)\)", _setup_code())
    assert match, "в скрипте нет отдельного списка файлов, которые состав требует, но не создаёт"
    только_хоста = tuple(match.group(1).split())
    assert только_хоста == HOST_ONLY_NAMES, f"состав изменился: {только_хоста}"

    состав = load_compose_yaml(COMPOSE_PROD)["secrets"]
    из_состава = {
        str(spec["file"]).rsplit("/", 1)[-1]
        for spec in состав.values()
        if isinstance(spec, dict) and spec.get("file")
    }
    assert set(только_хоста) == из_состава - {KEYS_FILE_NAME} - set(SETUP_NAMES), (
        "файлы состава разделены между списками не полностью: "
        f"{из_состава ^ (set(SETUP_NAMES) | {KEYS_FILE_NAME} | set(только_хоста))}"
    )
    диагностика = _bash_func("check_mode")
    assert '"${SECRET_NAMES[@]}" "${HOST_ONLY_NAMES[@]}"' in диагностика, (
        "`--check` перебирает только записываемые файлы: пятый файл состава снова станет "
        "невидимкой, и зелёный вывод соврёт о готовности"
    )
    assert (
        'for name in "${SECRET_NAMES[@]}"; do' not in диагностика
    ), "в диагностике остался цикл только по записываемым файлам: он подменяет полный обход"


def test_значения_проверяются_по_форме_до_записи_файла() -> None:
    """Главный вывод замера 2026-11-20: наличие файла и режим 600 о значении не говорят ничего.

    На площадке `--check` был зелёным, а значения — не по назначению: 11 цифр вместо DSN, 11
    символов вместо PAT, пароль с пробелами, отсутствующий токен бота. Проверка формы обязана
    вызываться в ветке ввода (а не только в диагностике) и до `write_file`: иначе мусор всё равно
    ложится на диск, а оператор видит «записано».
    """
    ввод = _bash_func("ask_value")
    assert 'shape_ok "$name" "$val"' in ввод, "введённое значение не проверяется по форме"
    assert "НЕ ПОДХОДИТ" in ввод, "отказ по форме не виден оператору: он не поймёт, что вводить"
    assert '"${#val}"' in ввод, "длина значения — единственная подсказка оператора об опечатке"
    assert (
        "[y/N]" in ввод
    ), "после трёх неудач скрипт обязан спросить, а не записывать молча и не умирать молча"

    код = _setup_code()
    assert 'ask_value "$name"' in код, "в цикле записи нет вызова ввода значений"
    assert 'write_file "$name"' in код, "в цикле нет вызова записи файла"
    assert код.index('ask_value "$name"') < код.index(
        'write_file "$name"'
    ), "форма проверяется после записи файла: проверка превращается в консультацию"

    шаблоны = _bash_func("shape_ok")
    for name in (*SETUP_NAMES, *HOST_ONLY_NAMES):
        assert re.search(rf"^\s+{name}\)", шаблоны, re.MULTILINE), f"для {name} нет шаблона формы"
    assert "grep -Eq" in шаблоны, (
        "шаблон не прикреплён якорями и не читает значение из stdin: значение попало бы в argv "
        "подпроцесса (видно в `ps`) или совпало бы с его частью"
    )


def test_db_url_собирается_из_пароля_а_не_вручается_оператору() -> None:
    """Пара `db_password` + `db_url` рассинхронилась на площадке: DSN скопировали отдельно.

    Пока `db_url` вводят с клавиатуры, он может быть кем угодно (2026-11-20 в нём лежало 11 цифр).
    Скрипт собирает DSN из параметров состава и пароля, а для внешней базы оставляет явный
    `TBOT_DB_URL` — с проверкой формы, а не «доверяю на слово».
    """
    код = _setup_code()
    assert 'if [ "$name" = "db_url" ]' in код, "у db_url нет отдельного обращения с ним"
    assert (
        'val="postgresql+psycopg://${DB_USER}:${db_password_value}@${DB_HOST}:${DB_PORT}/${DB_NAME}"'
        in код
    ), "db_url не собирается из пароля состава: остаются два независимых источника истины"
    assert 'val="$TBOT_DB_URL"' in код, "для внешней базы нет явного переопределения DSN"
    assert (
        код.count("IFS= read -r -s val") == 1
    ), "значение читается в нескольких местах: порядок ответов контролировать невозможно"
    assert (
        "собранный DSN не по форме" in код
    ), "собственный DSN скрипта не проверяется: пустой пароль дал бы нерабочий файл с тихим видом"


def test_пароль_базы_можно_не_придумывать_и_не_переносить_через_буфер() -> None:
    """Пароль базы нужен только внутри пары файлов: требовать от оператора придумать его — риск.

    Пустой ввод = генерация (`openssl rand -hex`), а если пароль уже лежит на площадке и его не
    вводят заново, DSN собирается из существующего значения: оператору не нужно знать пароль,
    чтобы пересобрать пару файлов. Границы длины общие с шаблоном формы, иначе «генерируем одно,
    а принимаем другое».
    """
    код = _setup_code()
    assert 'val=$(openssl rand -hex "$DB_PASSWORD_BYTES")' in код, (
        "пароль базы не генерируется: оператор выдумывает его, придумывает ограничение по длине "
        "и переносит через буфер обмена — ровно так появился пароль с пробелами на площадке"
    )
    assert 'DB_PASSWORD_BYTES="${TBOT_DB_PASSWORD_BYTES:-24}"' in код
    assert 'if [ -n "$existing_password" ]; then' in код, (
        "при повторном запуске DSN нельзя собрать из уже лежащего пароля: оператору пришлось бы "
        "вводить секрет, которого он не знает"
    )
    ввод = _bash_func("ask_value")
    assert (
        'if [ -n "$existing_password" ] && shape_ok db_password "$existing_password"; then' in ввод
    ), (
        "пустой ввод повторяет лежащий пароль без проверки формы: на площадке 2026-11-20 там "
        "остался бы пароль с пробелами, и оператор, нажав Enter, сохранил бы нерабочую пару"
    )
    assert (
        "генерируется новое" in ввод
    ), "случай «лежащий пароль не по форме» не объяснён оператору: он решит, что Enter безопасен"
    assert (
        'if ! shape_ok "$name" "$(<"$SECRETS_DIR/$name")"; then' in ввод
    ), "пустой ввод оставляет нерабочее значение молча: предупреждение о форме обязательно"
    шаблоны = _bash_func("shape_ok")
    assert "{${DB_PASSWORD_MIN},${DB_PASSWORD_MAX}}" in шаблоны, (
        "шаблон формы пароля не использует общие границы DB_PASSWORD_MIN/DB_PASSWORD_MAX: "
        "сгенерированное значение могут отклонить, а слишком короткое — принять"
    )


def test_перезапись_требует_подтверждения_а_неинтерактивный_прогон_отказывается() -> None:
    """Скрипт запускают на живой площадке: молча перезаписать секрет — значит устроить простой.

    Подтверждение `[y/N]` и отказ без терминала (`--force` обязателен в CI) — защита от «запустили
    не в том каталоге» и от прогона, который пишет значения из неинтерактивного канала. `--only`
    нужен, чтобы перезаливать одно значение, а не пересоздавать весь набор ценой новой пары
    пароль+DSN.
    """
    запись = _bash_func("write_file")
    assert '[ ! -t 1 ] && [ "$FORCE" -eq 0 ]' in запись, (
        "без терминала скрипт обязан отказаться писать: иначе значения читаются из случайного "
        "канала (пайп, cron, CI) и попадают в боевой каталог"
    )
    assert "INTERACTIVE_REQUIRED" in запись
    assert (
        '[ -e "$path" ] && [ "$FORCE" -eq 0 ] && [ -t 0 ]' in запись
    ), "существующий секрет перезаписывается без подтверждения"
    assert "[y/N]" in запись, "подтверждение перезаписи должно быть по умолчанию «нет»"
    assert "--only" in _setup_code(), (
        "нет возможности перезалить одно значение: оператор пересоздаёт весь набор, меняя пароль "
        "базы и DSN там, где этого не просили"
    )


def test_режим_check_не_трогает_файлы_и_не_печатает_содержимое() -> None:
    """`--check` — единственный способ для агента убедиться в готовности площадки: имена, размеры,
    права, владелец и вердикт формы. Сами значения при этом не печатаются и не уходят в подпроцесс.

    Значение в `--check` приходится читать: иначе не вынести вердикт о форме, а ровно этого
    вердикта не хватило 2026-11-20, когда зелёный вывод сопровождал 11 цифр вместо DSN и 11
    символов вместо PAT. Поэтому правила здесь точнее, чем запрет `printf`:
      - `printf` в этом режиме печатает только метаданные — ни одна его строка не упоминает
        переменную значения;
      - значение читается встроенным механизмом оболочки (`$(<файл)`), без `cat`: аргументы
        подпроцессов видно в `ps`, а вывод `cat` легко унести в терминал;
      - переменная значения локальна и обнуляется на обеих ветках;
      - из перенаправлений разрешён только `>&2`;
      - размер, режим и владелец печатаются (иначе обрезанное или открытое на всех значение не
        видно), и обязательно вызывается проверка формы.
    """
    код = _setup_code()
    assert "--check) CHECK_ONLY=1 ;;" in код, (
        "режим диагностики не отделён от записи явным флагом: «посмотреть готовность» и «залить "
        "значения» не должны быть одним и тем же вызовом"
    )
    assert 'if [ "$CHECK_ONLY" -eq 1 ]; then' in код, "флаг CHECK_ONLY ни на что не влияет"
    диагностика = _bash_func("check_mode")
    assert "$val" not in диагностика, "`--check` обращается к переменным ввода"
    assert "cat " not in диагностика, (
        "`--check` читает значение подпроцессом: аргументы `cat` видно в `ps`, а его stdout "
        "легко оставить в терминале"
    )
    assert 'probe=$(<"$path")' in диагностика, "значение читается не встроенным механизмом оболочки"
    assert 'shape_ok "$name" "$probe"' in диагностика, (
        "`--check` не проверяет форму: значение не по назначению снова станет невидимым, как это "
        "было на площадке 2026-11-20"
    )
    assert re.search(
        r"^\s*local\b.*\bprobe\b", диагностика, re.MULTILINE
    ), "переменная значения не локальна: после `--check` оно останется в переменных оболочки"
    for line in диагностика.splitlines():
        if "printf" in line:
            assert (
                "$probe" not in line
            ), f"`--check` печатает прочитанное значение: {line.strip()!r}"
            assert "$val" not in line, f"`--check` печатает введённое значение: {line.strip()!r}"
        if ">" in line:
            assert ">&2" in line, f"`--check` перенаправляет вывод не в stderr: {line.strip()!r}"
    assert (
        "stat -c '%s'" in диагностика
    ), "`--check` не печатает размер: обрезанное значение не видно"
    assert "stat -c '%a'" in диагностика, "`--check` не проверяет режим файла"
    assert "stat -c '%U:%G'" in диагностика, "`--check` не проверяет владельца"
    assert (
        'if [ "$size" -eq 0 ]; then' in диагностика
    ), "пустой файл состава не отличается от рабочего: 0 байт — это тоже «секрет на месте»"
    assert 'if [ "$mode" != "$(expected_mode "$name")" ]' in диагностика, (
        "`--check` не сверяет режим с политикой ADR-005: у монтируемых в контейнер файлов нужен "
        "640, у файла хозяйственного инструмента — 600"
    )
    assert (
        '"$(expected_owner "$name")"' in диагностика
    ), "`--check` не сверяет владельца с политикой ADR-005 (gid контейнера)"
    assert "stat -c '%u:%g'" in диагностика, (
        "`--check` сверяет владельца по имени группы: на хосте у gid контейнера имени может не "
        "быть, и проверка начнёт сравнивать NULL с NULL"
    )
    for запись_файла in ("chmod ", "chown ", "install -d ", "read -", """printf '%s' "$"""):
        assert запись_файла not in диагностика, (
            f"`--check` что-то меняет или читает из терминала ({запись_файла!r}): "
            "режим проверки обязан остаться только чтением метаданных"
        )


# ─── deploy/vps/keys_setup.py: файл ключей TOTP (TZ §8.4, docs/adr/ADR-014 п. 5) ───

KEYS_SETUP = VPS / "keys_setup.py"

# Закрытый список верхних уровней импорта. Инструмент запускается на хосте системным `python3`
# (`sudo python3 deploy/vps/keys_setup.py`), где окружения проекта нет, а значит любое
# нестандартное имя (`cryptography`, `packages`) превращает инструкцию в отказ
# `ModuleNotFoundError`. Числа формата поэтому продублированы из `packages/common/crypto.py`,
# а не импортированы: этот список и контракт ниже держат границу «хост без зависимостей».
KEYS_SETUP_STDLIB: frozenset[str] = frozenset(
    {
        "__future__",
        "argparse",
        "base64",
        "binascii",
        "json",
        "os",
        "re",
        "secrets",
        "stat",
        "sys",
        "pathlib",
        "typing",
        "dataclasses",
        "contextlib",
        "textwrap",
        "collections",
        "hashlib",
        "hmac",
        "datetime",
        "enum",
        "functools",
        "itertools",
        "string",
        "shutil",
        "uuid",
    }
)


def _keys_text() -> str:
    return KEYS_SETUP.read_text(encoding="utf-8")


def _keys_module() -> ModuleType:
    """Загрузить `deploy/vps/keys_setup.py` как модуль: он не установлен в окружение.

    Тот же приём, что у `tests.paths.load_script` для `scripts/`: скрипт хоста загружается файлом
    по пути, так же, как его запускает оператор и CI.
    """
    spec = importlib.util.spec_from_file_location("tbot_vps.keys_setup", KEYS_SETUP)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_инструмент_файла_ключей_не_требует_ничего_кроме_стандартной_библиотеки() -> None:
    """`python3 deploy/vps/keys_setup.py` на хосте обязан работать без окружения проекта.

    Инструктаж площадки («выполни скрипт») рассчитан на системный интерпретатор: venv на ВМ не
    поднят, потому что приложение живёт в контейнерах. Импорт `packages.common.crypto` или
    `cryptography` превратил бы инструкцию в `ModuleNotFoundError`, причём обнаружилось бы это
    только на площадке. Числа формата из-за этого дублированы — и ровно поэтому их сверку держит
    контракт ниже, а не импорт.
    """
    код = _keys_text()
    for импорт in re.finditer(r"(?m)^(?:from|import)\s+([a-zA-Z_][\w.]*)", код):
        верх = импорт.group(1).split(".", 1)[0]
        assert верх in KEYS_SETUP_STDLIB, (
            f"инструмент хоста импортирует {верх!r}: на ВМ системный python3 без зависимостей "
            "проекта, запуск станет невозможным"
        )


def test_константы_файла_ключей_совпадают_с_модулем_криптографии() -> None:
    """Дубликат чисел формата обязан оставаться идентичным оригиналу.

    Дублирование — осознанная цена за запуск без зависимостей, и оно держится проверкой: расхождение
    даёт ровно тот класс отказов, который дороже всего чинить на площадке — «файл создан инструментом,
    а приложение его не принимает» (например `format_version: ожидалось 1, получено 2`).
    """
    ks = _keys_module()
    assert (
        ks.KEY_BYTES == crypto.AES_KEY_BYTES
    ), f"длина ключа: инструмент {ks.KEY_BYTES}, приложение {crypto.AES_KEY_BYTES}"
    assert ks.DOCUMENT_FORMAT_VERSION == crypto.KEY_FILE_FORMAT_VERSION, (
        f"версия формата документа: инструмент {ks.DOCUMENT_FORMAT_VERSION}, "
        f"приложение {crypto.KEY_FILE_FORMAT_VERSION}"
    )
    assert (ks.KEY_VERSION_MIN, ks.KEY_VERSION_MAX) == (
        crypto.KEY_VERSION_MIN,
        crypto.KEY_VERSION_MAX,
    ), (
        f"диапазон версий ключа: инструмент {(ks.KEY_VERSION_MIN, ks.KEY_VERSION_MAX)}, "
        f"приложение {(crypto.KEY_VERSION_MIN, crypto.KEY_VERSION_MAX)} — версии попадают "
        "в двухбайтное поле заголовка конверта, расхождение означает «привязка зашифрована "
        "версией, которой нет в файле ключей»"
    )
    assert ks.MODE_MAX == crypto.KEK_FILE_MODE_MAX, (
        f"предел прав, который отвергает приложение: {crypto.KEK_FILE_MODE_MAX:o}, "
        f"а инструмент считает нормой {ks.MODE_MAX:o}"
    )


def test_норма_прав_файла_ключей_строже_предела_приложения_и_совпадает_с_gid_контейнера() -> None:
    """Норма инструмента (`0640 root:gid 10001`) — частный случай предела приложения.

    `packages.common.crypto.kek_file_mode_error` разрешает любые биты до `0640` включительно,
    поэтому `0400` приложение примет, а `--check` инструмента отвергнет: площадка выбрала вариант
    монтируемого секрета (`ADR-005`), и файл с правами `0600` читает только root, тогда как процесс
    состава работает под uid/gid 10001 (`deploy/Dockerfile: USER 10001:10001`). Разница двух уровней
    зафиксирована в `ADR-014` п. 5 и не является противоречием; проверяется здесь, чтобы «чище»
    не стало ошибкой: `0600` проходит предел приложения и обязан падать на норме инструмента.
    """
    ks = _keys_module()
    assert (ks.FILE_MODE, ks.OWNER_UID) == (0o640, 0), "норма прав инструмента потеряна"
    assert ks.FILE_MODE <= ks.MODE_MAX, "норма инструмента шире предела приложения"
    политика = load_script("deploy_policy")
    # Гейт обязан требовать ровно тот набор, который ставит инструмент (`T-719`, `ADR-041`).
    # Расхождение здесь приняло бы вид «зелёный прогон ничего не измеряет»: политика требовала бы
    # чисел, которых площадка не делает, и находку приходилось бы чинить правкой гейта, а не прав.
    assert (
        политика.KEK_FILE_MODE == ks.FILE_MODE
    ), f"гейт требует {политика.KEK_FILE_MODE:o}, а инструмент ставит {ks.FILE_MODE:o}"
    assert (
        политика.KEK_DIR_MODE == ks.DIR_MODE
    ), "норма каталога ключей у гейта и у инструмента разная"
    assert политика.KEK_OWNER_UID == ks.OWNER_UID, (
        f"владелец файла ключей у гейта ({политика.KEK_OWNER_UID}) не тот, что у инструмента "
        f"({ks.OWNER_UID}): починка прав отказала бы на машине, где root правит каталогом"
    )
    assert политика.KEK_OWNER_GID == ks.CONTAINER_GID, (
        "gid читателя файла ключей разошёлся у гейта и у инструмента: файл, смонтированный "
        "составу, оказался бы нечитаемым при зелёном гейте (тот же дефект, что у ADR-005)"
    )
    assert политика.KEK_FILE_MODE <= crypto.KEK_FILE_MODE_MAX, (
        f"норма гейта {политика.KEK_FILE_MODE:o} шире предела приложения "
        f"{crypto.KEK_FILE_MODE_MAX:o}: приложение отвергло бы файл, который гейт принял"
    )
    assert crypto.kek_file_mode_error(0o600) is None, (
        "предел приложения больше не снисходителен к 0600: разница уровней из ADR-014 п. 5 "
        "утеряна, и «чище нормы» перестаёт быть различимым"
    )
    assert crypto.kek_file_mode_error(0o644), "предел приложения перестал отвершать 644"

    образ = re.search(r"(?m)^USER (\d+):(\d+)$", DOCKERFILE.read_text(encoding="utf-8"))
    assert образ, "в deploy/Dockerfile нет числовой USER: gid процесса нечем сверить"
    assert int(образ.group(2)) == ks.CONTAINER_GID, (
        f"группа файла ключей ({ks.CONTAINER_GID}) не совпадает с gid процесса в образе "
        f"({образ.group(2)}): bind-маунт приносит хозяйские права, и примонтированный "
        "секрет окажется нечитаемым для состава"
    )
    gid_скрипта = re.search(r"CONTAINER_GID=(\d+)", _setup_code())
    assert gid_скрипта, "в скрипте ввода секретов нет CONTAINER_GID"
    assert int(gid_скрипта.group(1)) == ks.CONTAINER_GID, (
        "gid контейнера разошёлся у двух хозяйских инструментов: у файла ключей и у строковых "
        "секретов доступ выдаётся разным группам"
    )


def test_документ_созданный_инструментом_принимает_парсер_приложения() -> None:
    """Главная пара среза: файл пишет один код, читает другой, и они обязаны совпасть.

    Константы выше — необходимая, но не достаточная часть: парсер приложения проверяет ещё и
    неизвестные поля, диапазон версий, канонический base64 и длину ключа. Без этой проверки
    инструмент мог писать валидный JSON, который приложение отвергает, а на площадке это выглядит
    как «привязку создать нельзя» — уже после того, как значение ключа стало боевым.
    """
    ks = _keys_module()
    документ = ks.new_document()
    дефекты, версии, активная, длина = ks.document_problems(документ)
    assert дефекты == [], f"инструмент не принял собственный документ: {дефекты}"
    assert (версии, активная, длина) == (
        [1],
        1,
        ks.KEY_BYTES,
    ), f"неожиданная форма созданного документа: {(версии, активная, длина)}"

    связка = crypto.parse_key_ring_document(документ, source="keys_setup")
    assert sorted(связка.keys) == [
        1
    ], f"парсер приложения увидел другой набор версий: {sorted(связка.keys)}"
    assert связка.active.version == 1, "активная версия разошлась с тем, что записал инструмент"
    assert (
        len(связка.active.key) == crypto.AES_KEY_BYTES
    ), "ключ из документа инструмента не годится приложению по длине"
    assert (
        repr(связка.active).find(base64.b64encode(связка.active.key).decode()) == -1
    ), "`repr` ключа содержит его значение: §8.4 «красное правило» нарушено"

    # Обратная половина пары: инструмент обязан отклонить то, что отвергает приложение, иначе
    # зелёный `--check` соседствует с красным запуском контейнера.
    def mutate_missing_key_field(text: str) -> str:
        return text.replace('"key"', '"key2"', 1)

    def mutate_unknown_field(text: str) -> str:
        return text.replace('"keys"', '"keysX"', 1)

    for подпись, портит in (
        ("запись ключа без поля `key`", mutate_missing_key_field),
        ("неизвестное поле документа", mutate_unknown_field),
    ):
        испорченный = портит(документ)
        собственные, *_ = ks.document_problems(испорченный)
        assert собственные, f"инструмент не отклонил дефект «{подпись}»"
        with pytest.raises(crypto.CryptoError):
            crypto.parse_key_ring_document(испорченный, source="порт")


def test_файл_ключей_входит_в_состав_как_файловый_секрет_а_не_как_tom() -> None:
    """KEK попадает в контейнер тем же механизмом, что остальные секреты, а не монтированием тома.

    Разница не косметическая: `secrets:` с `file:` compose читает как секрет (в `docker inspect`
    и в `ps` пути к значениям не размножаются, том же раскрывает хозяйский путь и разрешает
    запись, если не указан `:ro`), а `TZ` §8.4 требует, чтобы значение не попадало ни в переменные
    окружения, ни в аргументы процессов. Плюс том, примонтированный к каталогу, открывает составу
    соседние файлы.
    """
    for путь in (COMPOSE_BASE, COMPOSE_PROD):
        состав = load_compose_yaml(путь)
        spec = состав["secrets"]["kek_file"]
        assert isinstance(
            spec, dict
        ), f"{путь.name}: секрет kek_file обязан быть файловым (`file:`), получено {spec!r}"
        assert spec.get(
            "file"
        ), f"{путь.name}: секрет kek_file обязан быть файловым (`file:`), получено {spec!r}"
        assert (
            "name" not in spec or spec["name"] == "kek_file"
        ), f"{путь.name}: имя секрета внутри контейнера обязано совпадать с точкой монтирования"
        for service, config in состав["services"].items():
            for volume in config.get("volumes") or []:
                volume_path = str(volume)
                hit = next((m for m in ("kek", "/keys") if m in volume_path), "")
                assert not hit, (
                    f"{путь.name}: {service} получает файл ключей томом ({volume_path!r}) — "
                    "права на том compose не задаёт, а хозяйский каталог становится виден составу"
                )
            environment = config.get("environment") or {}
            if "TBOT_KEK_FILE" in environment:
                assert (
                    service == "web"
                ), f"{путь.name}: {service} получает путь к ключам чужой настройкой"


def test_путь_файла_ключей_назван_одним_значением_во_всех_пяти_источниках() -> None:
    """Путь из TZ §8.4 повторяют пять мест: инструмент, настройки, проверка состава, compose, гейт.

    Каждый берёт его из своего места по уважительной причине: инструмент пишет файл, приложение
    читает, `prod_compose_check` сверяет политику путей, `compose.prod.yaml` монтирует,
    `deploy_policy` меряет права на этом пути (срез `T-719`, `ADR-041`). Расхождение
    любого из них даёт либо «файл есть, приложение его не видит», либо «проверка состава зелёная,
    а контейнер падает», либо «гейт доложил о правах каталога, которого на площадке нет»,
    поэтому сверяется именно значение, а не четыре комментария.
    """
    ks = _keys_module()
    проверка = load_script("prod_compose_check")
    политика = load_script("deploy_policy")
    ожидания = {
        "deploy/vps/keys_setup.py": ks.DEFAULT_PATH,
        "packages/common/config.py": Path(Settings.model_fields["kek_file"].default).as_posix(),
        "scripts/prod_compose_check.py": str(проверка.ALLOWED_SECRET_PATHS["kek_file"]),
        "scripts/deploy_policy.py": политика.KEK_FILE_PATH.as_posix(),
        "deploy/compose.prod.yaml": str(
            load_compose_yaml(COMPOSE_PROD)["secrets"]["kek_file"]["file"]
        ),
    }
    единое = set(ожидания.values())
    assert len(единое) == 1, f"путь файла ключей разошёлся по источникам: {ожидания}"
    assert (
        ожидания["deploy/compose.prod.yaml"] == "/etc/tbot/keys/kek.json"
    ), "этот путь называет TZ §8.4 — менять его можно только вместе с формулировкой ТЗ"
