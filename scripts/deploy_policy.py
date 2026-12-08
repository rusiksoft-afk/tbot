#!/usr/bin/env python3
"""Политика гейтов готовности: имена и права файлов секретов, форма значений, границы машины.

Модуль на чистой стандартной библиотеке и без зависимостей приложения. Он не «ещё один файл со
своими правилами», а единственный источник, который читают оба входа гейта:

* `scripts/deploy_check.py` — полный гейт там, где зависимости приложения есть: CI-раннёр,
  контейнер боевого образа, dev-машина. Только он видит базу (нужен `psycopg`), настраиваемый
  каталог секретов из `Settings` и срок действия корня НУЦ (нужен разбор X.509);
* `scripts/deploy_check_host.py` — хозяйский вход на машине площадки, где зависимостей приложения
  нет и решать про них отдельно не стали (`ADR-033`, задача `T-718`).

Причина, по которой источник один, измерена в `ADR-031`: копия политики расходится с оригиналом
молча. `check_secret_files` требовал `600 root:root` и от файлов, которые compose читает группой
процесса-читателя, и расхождение не проявилось ни разу как отказ ровно потому, что хозяйский
прогон на площадке не исполнялся. Тот же урок держит этот файл: имена, режимы, gid групп и границы
машины здесь, а не в двух копиях.

Что здесь живёт и почему:

1. Реестр политик прав (`SECRET_POLICIES`) повторяет норму `deploy/vps/secrets-setup.sh` — скрипта,
   которым оператор заводит каталог на площадке. Проверять нужно политику этого инструмента, а не
   свои догадки о ней (`ADR-005`, `ADR-029` п. 19).
2. Границы машины (`FLOOR_*`) — измеренная конфигурация площадки 2 vCPU / 3.8 ГиБ / 72 ГиБ и
   решение OQ-11 «без расширения»: всё, что ниже, работать не будет.
3. Точки брокера (`BROKER_TLS_TARGETS`) — закрытый список адресов; он же у
   `scripts/prod_bootstrap_check.py`, иначе два гейта проверяют разное множество.
4. Значения по умолчанию, которые иначе пришлось бы угадывать без `Settings`: каталог секретов
   площадки, каталог носителя копий и адрес SOCKS-входа туннеля. Их подлинность держат контрактные
   проверки из `tests/contract/test_deploy_check_host_contract.py` — молча разойтись с
   `packages/common/config.py` (первые два — с `packages/common/config.py` и с хозяйскими скриптами
   `deploy/backup/*.sh`) этим значениям не разрешено.
5. Разбор состава копий (`evaluate_backup_copies`) — не своя политика каталога, а вызов
   `scripts/backup_catalog.py`: счёт классов копий, глубина по контракту и нижняя граница архива WAL
   живут в одном месте и у ретенции, и у уборки архива, и у сводки (`ADR-029` п. 28, `ADR-035`).
   Здесь остаётся только уровень вердикта: что блокирует деплой, а что докладывает строкой.
6. Правило срока сертификата TLS-периметра (`evaluate_perimeter_cert`, `ADR-036`) — то же
   устройство: сам замер делает `scripts/tls_trust_probe.py`, порог и ярусы срока живут в
   `scripts/ca_policy.py` (это то же число, что в таблице алертов `TZ` §12.4), а здесь решается
   ровно одно — какой уровень получает доклад: «лист истёк» блокирует вывод «готово», «перевыпуск
   сломался, но лист ещё жив» остаётся замечанием.
7. Политика файла ключей KEK (`evaluate_kek_file`, `T-719`, `ADR-041`) — та же схема: норму прав
   объявляет тот инструмент, который эти права ставит (`deploy/vps/keys_setup.py`), здесь она
   повторена ровно один раз и читается обоими входами гейта. Третьего набора чисел у самого
   входа нет: контракт сверяет реестр с константами инструмента, с настройками приложения и с
   пределом, который отвергает приложение (`packages.common.crypto.KEK_FILE_MODE_MAX`). Расхождение
   дало бы ровно тот дефект, что описан в `ADR-014` п. 5: «файл создан инструментом, а его не
   принимает ни приложение, ни гейт».
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

import backup_catalog
import ca_policy
import tls_trust_probe
import update_window

# Уровни вердикта: `fatal` блокирует вывод «готово», `warn` требует решения заказчика.
FATAL = "fatal"
WARN = "warn"

# Нижние границы площадки (TZ §14.9, OQ-11). Значения соответствуют измеренной конфигурации.
FLOOR_CPU = 2
FLOOR_RAM_GIB = 3.5
FLOOR_DISK_FREE_GIB = 20.0

# Адреса публичного API брокера: цепочка обязана проходить с закреплённым корнём НУЦ
# (`ADR-007`, `docs/runbook/nucc-ca.md`). Список замкнут — расширять его «на ходу» нельзя.
BROKER_TLS_TARGETS: tuple[tuple[str, int], ...] = (
    ("invest-public-api.tbank.ru", 443),
    ("sandbox-invest-public-api.tbank.ru", 443),
)

# Значения `packages/common/config.py`, повторённые здесь без pydantic. Совпадение держит
# контракт; расхождение означало бы, что хозяйский гейт смотрит в другой каталог, чем приложение.
PRODUCTION_SECRETS_DIR = Path("/etc/tbot/secrets")
# Корень носителя копий (`TZ` §14.10, `ADR-002` п. 1). Это не значение настроек приложения: каталог
# копий приложению не монтируется и не читается им вовсе (`ADR-005`, `ADR-026`). Путь задают
# хозяйские скрипты `deploy/backup/*.sh` (`TBOT_BACKUP_DIR:=/var/backups/tbot`), и контракт
# сверяет его с гейтом: иначе сводка докладывала бы о пустом каталоге там, где копии лежат.
PRODUCTION_BACKUP_CARRIER_DIR = Path("/var/backups/tbot")
DEFAULT_SOCKS_HOST = "127.0.0.1"
DEFAULT_SOCKS_PORT = 10800

# TLS-периметр (`ADR-036`, `TZ` §12.4). Боевое имя объявляет `deploy/caddy/Caddyfile`, а порт
# публикует `deploy/compose.prod.yaml`; контракт сверяет все три места, иначе алерт мерил бы имя,
# которое наружу не отдаётся вовсе (или молчал бы о листе домена, который никто не слушает).
# Боевое имя — `bot-trading.ru` (решение заказчика от 2026-12-08, пакет ответов `§4` в
# `docs/HANDOFF.md`, выбор `bot_trading_only`; оформление — `docs/adr/ADR-083-new-prod-host-and-bot-trading-domain.md`).
# Прежнее имя `tbot.rusiksoft.ru` выводится вместе со старой ВМ и в боевом контуре не участвует:
# проверка состава запрещает его в `Caddyfile`.
PERIMETER_HOSTNAME = "bot-trading.ru"
PERIMETER_PORT = 443
# С чем хозяйский вход мерит срок на самой машине: публикация 443 слушает на хозяйском адресе
# (её поднимает compose), поэтому проба с SNI боевого имени отвечает на вопрос «какой лист раздаёт
# мой краевой прокси» и не зависит от DNS и от обратного пути «снаружи → внутрь», которые у этого
# входа вне зоны видимости. Наружную половину (DNS, группа безопасности, `ufw`, цепочку глазами
# чужого клиента) меряет ежедневный проб с чужой машины — `.github/workflows/perimeter-tls.yml`.
PERIMETER_PROBE_HOST = "127.0.0.1"

# Грамматика контуров (`packages/common/config.Contour`, TZ §2.4). Хозяйский гейт читает контур из
# переменных окружения, поэтому имена повторяются здесь без перечисления pydantic-класса.
CONTOUR_SANDBOX = "sandbox"
CONTOUR_PAPER = "paper"
CONTOUR_PRODUCTION = "production"
CONTOUR_NAMES: tuple[str, ...] = (CONTOUR_SANDBOX, CONTOUR_PAPER, CONTOUR_PRODUCTION)

# ─── Файл ключей KEK (`TZ` §8.4, `ADR-014` п. 5, задача `T-719`) ───────────────────────
#
# Файл живёт вне каталога секретов намеренно: его заводит не `secrets-setup.sh` (тот умеет только
# строку секрета, а здесь JSON с версиями ключей), а отдельный инструмент
# `deploy/vps/keys_setup.py`; попытка «унифицировать» каталоги молча сменила бы этому файлу права
# (тот же разбор, что у `scripts/prod_compose_check.py` в комментарии к `ALLOWED_SECRET_PATHS`).
# Числа ниже — норма этого инструмента (решение заказчика от 2026-11-21, ask `05f7f262…`: файл
# монтируется в контейнер, поэтому вариант `ADR-005`, а не буква `TZ` §8.4 про `0400`).
KEK_KEYS_DIR = Path("/etc/tbot/keys")
KEK_FILE_NAME = "kek.json"
KEK_FILE_PATH = KEK_KEYS_DIR / KEK_FILE_NAME
# Ровно этот режим и ровно эта пара владельца ставятся инструментом. Гейт требует того же, а не
# «предела, который примет приложение»: `0600 root:root` у монтируемого файла означает нечитаемый
# ключ внутри контейнера (`ADR-005`), приложение же снисходительнее и принимает в том числе `0400`
# — эта разница уровней зафиксирована в `ADR-014` п. 5 и свёркой констант не сглаживается.
KEK_FILE_MODE = 0o640
KEK_DIR_MODE = 0o700
KEK_OWNER_UID = 0
# Тот же gid процесса состава, что `SECRET_GID_APP` ниже; контракт сверяет пару, чтобы числа не
# разъехались внутри одного модуля.
KEK_OWNER_GID = 10001
# Замкнутый набор токено вердикта: «в норме», «нечего проверять», «не тот режим», «не тот
# владелец», «не тот каталог», «лишние имена», «прав не видно». Новый токен — только вместе с
# объяснением в `ADR-041`: без имени в замкнутом наборе доклад становится свободным текстом, и
# сверить его контрактом уже нельзя.
KEK_OK = "KEK_OK"
KEK_MISSING = "KEK_MISSING"
KEK_MODE = "KEK_MODE"
KEK_OWNER = "KEK_OWNER"
KEK_DIR = "KEK_DIR"
KEK_EXTRA = "KEK_EXTRA"
KEK_UNMEASURED = "KEK_UNMEASURED"
KEK_VERDICTS: tuple[str, ...] = (
    KEK_OK,
    KEK_MISSING,
    KEK_MODE,
    KEK_OWNER,
    KEK_DIR,
    KEK_EXTRA,
    KEK_UNMEASURED,
)


@dataclass(frozen=True)
class GateContext:
    """Контекст, от которого зависят правила площадки: контур, каталог секретов, каталог копий.

    Поле `contour` — строка из `CONTOUR_NAMES`, а не член pydantic-перечисления: хозяйский вход не
    может его построить (нет `pydantic-settings`), и сравнивать «production» по смыслу нужно с
    тем, что пишет в окружение compose (`deploy/compose.prod.yaml`: `TBOT_CONTOUR`).
    """

    contour: str
    secrets_dir: Path = PRODUCTION_SECRETS_DIR
    backup_carrier_dir: Path = PRODUCTION_BACKUP_CARRIER_DIR
    # Файл ключей KEK (`TZ` §8.4) — отдельный от `secrets_dir`: у него своя норма прав и свой
    # инструмент. Каталог ключей выводится из пути файла (`kek_file.parent`), поэтому второго
    # пути, который мог бы разойтись с настройками приложения, здесь нет.
    kek_file: Path = KEK_FILE_PATH

    @property
    def production(self) -> bool:
        return self.contour == CONTOUR_PRODUCTION

    @property
    def sandbox(self) -> bool:
        return self.contour == CONTOUR_SANDBOX

    @property
    def failure_severity(self) -> str:
        """Уровень отказа: на бою он блокирующий, вне боя — замечание к подготовке машины."""
        return FATAL if self.production else WARN


# ─── Файловые секреты: слоты, имена, права, форма значений ────────────────────────────────
#
# Имена файлов секретов различаются в двух местах, и путать их — значит получить красный
# `secret_files` на полностью готовой площадке (замер 2026-11-20, `stand-deploy §8`): внутри
# контейнера приложение читает имена **конфигурации** (`/run/secrets/{db_url,tg_bot_token,
# tg_socks_password}`, `packages.common.config.SECRET_FIELDS`), а на хосте площадки файлы названы
# по `deploy/compose.prod.yaml` — `db_url`, `db_password`, `telegram_token`,
# `telegram_socks_pass`, `ghcr_token` и `backup_key` (последние два в контейнеры не монтируются:
# `ghcr_token` нужен хосту для `docker login ghcr.io`). Какое из имён принимает конкретный контур,
# решает `slot_names`, а не порядок в кортеже.
@dataclass(frozen=True)
class SecretSlot:
    key: str
    names: tuple[str, ...]
    required_everywhere: bool
    required_in_production_only: bool = False


SECRET_SLOTS: tuple[SecretSlot, ...] = (
    SecretSlot("db_password", ("db_password",), True),
    SecretSlot("db_url", ("db_url",), True),
    SecretSlot("telegram_token", ("telegram_token", "tg_bot_token"), False, True),
    SecretSlot("telegram_socks_pass", ("telegram_socks_pass", "tg_socks_password"), True),
    SecretSlot("ghcr_token", ("ghcr_token",), False, True),
    # Ключ шифрования копий: с среза `R2c` он есть на площадке и без него архивация WAL не работает,
    # поэтому на бою его отсутствие — отказ. Вне боя (dev-стенд, CI-раннер) он не требуется:
    # стенд вправе жить без резервного контура (`ADR-029` п. 11).
    SecretSlot("backup_key", ("backup_key",), False, True),
)

# Форма значений (признаки подмены и несоответствия назначению — docs/runbook/secrets-on-host.md
# §4.1). Схема DSN допускает и `postgresql://`, и `postgresql+psycopg://`: нормализация диалекта
# — забота `packages/common/db.py`, а жёсткость здесь давала бы ложные отказы dev-стенда.
SECRET_SHAPES: dict[str, re.Pattern[str]] = {
    "db_url": re.compile(
        r"postgres(ql|ql\+psycopg)://[A-Za-z][A-Za-z0-9_]*:[^@\s]+@[A-Za-z0-9._-]+:[0-9]{2,5}"
        r"/[A-Za-z][A-Za-z0-9_]*"
    ),
    "ghcr_token": re.compile(
        r"github_pat_[A-Za-z0-9_]{22,}|gh[pousr]_[A-Za-z0-9]{36,}|[0-9a-f]{40}"
    ),
    "telegram_token": re.compile(r"[0-9]{6,12}:[A-Za-z0-9_-]{35}"),
    "db_password": re.compile(r"[A-Za-z0-9._~-]{16,64}"),
    "telegram_socks_pass": re.compile(r"[^\s]{8,128}"),
}

SECRET_SHAPE_HINTS: dict[str, str] = {
    "db_url": "postgresql+psycopg://<user>:<пароль>@<хост>:<порт>/<база>",
    "ghcr_token": "personal access token GitHub (github_pat_…, gh…_… или классический hex-40)",
    "telegram_token": "<id бота>:<35 символов из @BotFather>",
    "db_password": "16–64 символа без пробелов и спецсимволов (URL-безопасно: он же внутри db_url)",
    "telegram_socks_pass": "8–128 символов без пробелов (пароль SOCKS-входа туннеля)",
}

# Числовые группы читателей. Процессы контейнеров работают под uid/gid 10001
# (`deploy/Dockerfile.user`), а читатель ключа копий — пользователь контейнера базы (gid 999).
# На хосте площадки gid 999 занят сервисным аккаунтом `tbot-tunnel`: значима группа, а не имя
# (`ADR-029` п. 19).
SECRET_GID_APP = 10001
SECRET_GID_POSTGRES = 999
# Ни одна служба состава эти файлы не читает: они нужны хосту, поэтому группа не значима.
HOST_ONLY_SECRETS: tuple[str, ...] = ("ghcr_token", "telegram_socks_user")
# Ключ шифрования резервных копий: его читает архиватор WAL внутри контейнера базы.
BACKUP_KEY_NAME = "backup_key"

# Замкнутый реестр политик: имя файла -> (режим, gid группы-читателя). Хостовые имена dev-стенда
# `tg_bot_token` и `tg_socks_password` существуют только внутри контейнера боевого состава, но в
# каталоге `deploy/secrets/` стенда это штатные имена, и политика у них та же, что у монтируемых.
SECRET_POLICIES: dict[str, tuple[int, int]] = {
    "db_password": (0o640, SECRET_GID_APP),
    "db_url": (0o640, SECRET_GID_APP),
    "telegram_token": (0o640, SECRET_GID_APP),
    "telegram_socks_pass": (0o640, SECRET_GID_APP),
    "tg_bot_token": (0o640, SECRET_GID_APP),
    "tg_socks_password": (0o640, SECRET_GID_APP),
    BACKUP_KEY_NAME: (0o640, SECRET_GID_POSTGRES),
    # Хостовые файлы (состав их не читает): ADR-005 — строго 600 root:root, группа не отдаётся.
    **dict.fromkeys(HOST_ONLY_SECRETS, (0o600, 0)),
}


def secret_file_policy(name: str) -> tuple[int, int]:
    """Требуемые (права, gid группы) для файла секрета на хосте площадки.

    `ADR-005`: мировые биты запрещены всегда, а смонтированный составу файл обязан быть доступен
    группе процесса-читателя — при `600 root:root` база и приложение получают `Permission denied`
    на своём же секрете (замер площадки 2026-11-20). `ADR-029` п. 19 добавляет исключение: ключ
    копий читает база, поэтому его группа — `gid 999`.

    Незарегистрированное имя получает самый строгий режим (только хост, `600 root:root`) и отдельную
    претензию: молча принять новое имя — значит позже получить контейнер без права чтения или секрет,
    который никто не ротирует.
    """
    return SECRET_POLICIES.get(name, (0o600, 0))


def secret_ownership_ok(stat_result: os.stat_result, name: str = "") -> bool:
    """Владелец — root (TZ §8.3), группа — та, что читает файл в контейнере (`ADR-005`).

    Вызывается только для боевого контура. Для хостовых файлов группа обязана быть нулевой: это
    `600 root:root`, и групповое чтение в таких файлах не появляется ни при каких обстоятельствах.
    """
    _mode, gid = secret_file_policy(name)
    return stat_result.st_uid == 0 and stat_result.st_gid == gid


def slot_required(slot: SecretSlot, context: GateContext) -> bool:
    if slot.required_everywhere:
        return True
    return slot.required_in_production_only and context.production


def slot_names(slot: SecretSlot, context: GateContext) -> tuple[str, ...]:
    """Имена файла, которые читает именно этот контур.

    Боевой контур — это каталог площадки, а состав (`deploy/compose.prod.yaml`) монтирует
    `/etc/tbot/secrets/telegram_token` и `…/telegram_socks_pass`. Имена `tg_bot_token` и
    `tg_socks_password` существуют только **внутри** контейнера
    (`packages.common.config.SECRET_FIELDS`), и файл с таким именем в каталоге площадки состав не
    прочитает. Принимать его за наличие слота — значит соврать дважды: и про готовность, и про то,
    какой файл надо создать (замер 2026-11-20, `docs/runbook/stand-deploy.md §8`).

    Вне боя каталог секретов — `deploy/secrets/` dev-стенда, где штатные имена как раз из
    конфигурации, поэтому там принимаются оба варианта.
    """
    return slot.names[:1] if context.production else slot.names


def slot_foreign_names(slot: SecretSlot, context: GateContext) -> tuple[str, ...]:
    """Имена из другой пары, которые этот контур не читает, но которые могут лежать рядом.

    Лишний файл с именем конфигурации в каталоге площадки — признак подмены пары имён: кто-то уже
    пытался починить красный `secret_files` созданием лишнего секрета. Наружу это выводится
    отдельной строкой, чтобы «файла нет» и «есть не тот файл» не путались.
    """
    admissible = set(slot_names(slot, context))
    return tuple(name for name in slot.names if name not in admissible)


@dataclass(frozen=True)
class GateVerdict:
    """Разбор политики гейта без привязки к уровню вердикта: уровень решает вызывающий гейт.

    `failure_severity` используется при отказе, `note_severity` — когда проверка прошла, но
    её результат нельзя читать как «проверено»: пропуск из-за не-POSIX или песочца с фиктивными
    значениями. Поле нужно ровно для того, чтобы вызывающий код не решал на глаз, что именно
    означает зелёную строку. Форма одна для секретов и для состава копий: две формы одного и того
    же протокола расходятся при первой же правке (`ADR-031`).
    """

    ok: bool
    detail: str
    failure_severity: str = FATAL
    note_severity: str | None = None


def _catalog_problems(context: GateContext) -> list[str]:
    """Претензии к файлам каталога секретов: наличие, тип, пустота, права, владелец, лишние имена.

    Значения файлов здесь не читаются: это проверка наличия и формы доступа, а содержимое —
    отдельная проверка (`evaluate_secret_shapes`), и обе не печатают значения (`REQ-sec-04`).
    """
    problems: list[str] = []
    for slot in SECRET_SLOTS:
        names = slot_names(slot, context)
        found = False
        for name in names:
            path = context.secrets_dir / name
            try:
                stat = path.stat()
            except FileNotFoundError:
                continue
            except PermissionError:
                problems.append(f"{name}: нет доступа к файлу (нужен root)")
                found = True
                break
            found = True
            if stat.st_mode & 0o170000 == 0o040000:
                problems.append(f"{name}: каталог вместо файла")
                break
            if stat.st_size == 0:
                problems.append(f"{name}: пустой файл")
                break
            mode = stat.st_mode & 0o777
            needed_mode, needed_gid = secret_file_policy(name)
            gid_hint = "root:root" if needed_gid == 0 else f"root:gid {needed_gid}"
            if mode & 0o7000:
                problems.append(f"{name}: на файле есть setuid/setgid/sticky бит ({oct(mode)})")
            elif mode & 0o007:
                # Маска ровно «наружу»: групповые биты сюда не входят — у смонтированного составу
                # файла групповое чтение и есть способ чтения (ADR-005), а режим 640 попал бы под
                # отказ, если брать маску 0o077.
                problems.append(f"{name}: права {oct(mode)}, мировые биты запрещены (ADR-005)")
            elif context.production and mode != needed_mode:
                problems.append(
                    f"{name}: права {oct(mode)}, нужно {oct(needed_mode)} ({gid_hint}) — ADR-005: "
                    "смонтированный составу секрет читает группа процесса-читателя"
                )
            if context.production and not secret_ownership_ok(stat, name):
                owner_hint = "root:root" if needed_gid == 0 else f"root:gid {needed_gid}"
                problems.append(
                    f"{name}: владелец {stat.st_uid}:{stat.st_gid}, нужно {owner_hint} "
                    "(ADR-005: смонтированный составу файл читает группа процесса)"
                )
            break
        if not found and slot_required(slot, context):
            problems.append(f"{slot.key}: файла нет (имя этого контура: {', '.join(names)})")
        for foreign in slot_foreign_names(slot, context):
            if (context.secrets_dir / foreign).is_file():
                problems.append(
                    f"{foreign}: файл с именем контейнера, а не хоста — этот контур читает "
                    f"{', '.join(names)} (deploy/compose.prod.yaml)"
                )
    if context.production:
        # Каталог площадки замкнут: имена в нём задаёт deploy/vps/secrets-setup.sh. Лишнее имя —
        # либо подмена (секрет второго DSN `db_url_owner` прямо запрещён ADR-006/ADR-018), либо
        # имя, для которого никто не оговорил политику прав. Молча принять его — значит позже
        # получить контейнер без права чтения или секрет, который никто не ротирует.
        try:
            entries = sorted(path.name for path in context.secrets_dir.iterdir() if path.is_file())
        except (FileNotFoundError, PermissionError):
            entries = []
        for name in entries:
            if name not in SECRET_POLICIES:
                problems.append(
                    f"{name}: имя не в реестре политик секретов (ADR-005, ADR-029 п. 19) — "
                    "файлы этого каталога заводит только deploy/vps/secrets-setup.sh"
                )
    return problems


def evaluate_secret_files(context: GateContext) -> GateVerdict:
    """Наличие, права и владелец файлов секретов; содержимое не выводится (REQ-sec-04)."""
    severity = context.failure_severity
    if os.name != "posix":
        return GateVerdict(
            ok=True,
            detail="проверка прав доступна только на POSIX",
            failure_severity=severity,
            note_severity=WARN,
        )
    problems = _catalog_problems(context)
    if problems:
        return GateVerdict(ok=False, detail="; ".join(problems), failure_severity=severity)
    present: list[str] = []
    for slot in SECRET_SLOTS:
        for name in slot_names(slot, context):
            path = context.secrets_dir / name
            try:
                size = path.stat().st_size
            except (FileNotFoundError, PermissionError):
                continue
            present.append(f"{name} ({size} байт)")
            break
    return GateVerdict(
        ok=True,
        detail="права по ADR-005 (600 root:root для хостовых, 640 с группой читателя для "
        "монтируемых составу, у ключа копий — gid 999): " + ", ".join(present),
        failure_severity=severity,
    )


def evaluate_secret_shapes(context: GateContext) -> GateVerdict:
    """Форма значений секретов — отдельно от наличия, прав и владельца.

    Проверка наличия этого не ловит: замер 2026-11-20 на площадке дал зелёный `--check` по
    режимам при значениях не по назначению (`db_url` из 11 цифр без схемы, токен не-PAT из 11
    символов, пароль с пробелами). Проверка читает файл, но в вывод кладёт только имя, длину и
    подсказку формата: значение не печатается ни целиком, ни по частям (разбор поля значения =
    утечка в журнал сессии).
    """
    severity = context.failure_severity
    if context.sandbox:
        # В песочце значения фиктивные (`deploy/README.md §2`: `dev-not-a-real-token`), и форма
        # здесь не показательна. Для бумажного и боевого контуров значения настоящие, и именно
        # там не-форма означает «деплой встанет на месте» — см. замер 2026-11-20.
        return GateVerdict(
            ok=True,
            detail="форма значений проверяется в бумажном и боевом контурах "
            "(песочца — фиктивные)",
            failure_severity=severity,
            note_severity=WARN,
        )
    problems: list[str] = []
    ok_items: list[str] = []
    for slot in SECRET_SLOTS:
        shape = SECRET_SHAPES.get(slot.key)
        if shape is None:
            continue
        for name in slot_names(slot, context):
            path = context.secrets_dir / name
            try:
                raw = path.read_bytes()
            except (FileNotFoundError, PermissionError):
                continue
            text = raw.decode("utf-8", "replace").strip()
            if shape.fullmatch(text):
                ok_items.append(f"{name} ({len(raw)} байт)")
            else:
                problems.append(
                    f"{name}: значение не по форме ({len(raw)} байт) — ожидалось: "
                    f"{SECRET_SHAPE_HINTS[slot.key]}"
                )
            break
    if problems:
        return GateVerdict(ok=False, detail="; ".join(problems), failure_severity=severity)
    if not ok_items:
        # Ни одного файла слота не прочитано: формы не проверялись. Зелёная пустая строка здесь
        # читалась бы как «значения подходят», тогда как причина обычно в другом каталоге
        # (`--secrets-dir`) или в отсутствии доступа без root.
        return GateVerdict(
            ok=True,
            detail=f"в {context.secrets_dir} не прочитано ни одного файла слота — "
            "форма значений не проверялась (нужен root или другой --secrets-dir)",
            failure_severity=severity,
            note_severity=WARN,
        )
    return GateVerdict(
        ok=True,
        detail="форма значений соответствует: " + ", ".join(ok_items),
        failure_severity=severity,
    )


def _kek_owner_hint() -> str:
    """Одна фраза про владельца для всех текстов отказа: `0:10001`, а не два разных объяснения."""
    return f"{KEK_OWNER_UID}:{KEK_OWNER_GID}"


def kek_ownership_ok(stat_result: os.stat_result) -> bool:
    """Пара владельца файла ключей и каталога: `root:gid 10001` (`ADR-005`, `ADR-014` п. 5).

    Отдельная функция — по той же причине, что и `secret_ownership_ok`: прогоны тестов идут не от
    root, и половинку «чужой владелец обязан отказывать в бою» без точки подмены проверялась бы
    только на живой площадке.
    """
    return stat_result.st_uid == KEK_OWNER_UID and stat_result.st_gid == KEK_OWNER_GID


def evaluate_kek_file(context: GateContext) -> GateVerdict:
    """Права файла ключей и каталога ключей: закрытый набор токенов `KEK_*` (`T-719`, `ADR-041`).

    До этого среза права `kek.json` не сверял ни один вход гейта: файл лежит вне каталога
    секретов, и список вне зоны хозяйского входа называл его пунктом `kek_file` (`ADR-033`,
    замер 2026-12-01, `docs/acceptance/t-718-host-gate-live-run.md` §7). При этом это единственный
    ключ, без которого не читаются *все* привязки TOTP: каталог секретов ротируется, копируется и
    проверяется, а файл ключей проверял только собственный `--check` инструмента, который его и
    создал.

    Что меряется и чем не является:

    * наличие файла и каталога, режим, владелец, длина — только метаданные. Значение файла ни в
      какой ветке не читается и не печатается: наружу выходят имя, режим, пара `uid:gid` и число
      байт. Напечатать содержимое файла ключей — значит выложить KEK в журнал публичного прогона
      (`ADR-019`, «красное» правило `TZ` §8.4 про `repr`, логи и исключения);
    * ровно тот режим и ровно та пара владельца, которые ставит `deploy/vps/keys_setup.py`, а не
      «предел, который примет приложение». Приложение снисходительнее (`KEK_FILE_MODE_MAX`
      разрешает и `0400`), и это зафиксированная разница уровней `ADR-014` п. 5. Для гейта норма —
      инструмент: смонтированный файл с `0600 root:root` читает только root, а процесс состава
      работает под gid 10001 (`ADR-005`), то есть «чище, чем надо» здесь означает «привязки не
      читаются»;
    * лишние имена в каталоге ключей. Каталог замкнут так же, как каталог секретов: лишнее имя —
      либо остаток незавершённой записи (инструмент пишет через `.kek.json.tmp.<pid>` и делает
      `os.replace`), либо второй ключ, которого в политике нет. Молча принять его — значит позже
      восстанавливать из копии то, что никто не считал ключом.

    Уровни: на боевом контуре любой токен, кроме `KEK_OK`, блокирующий (`failure_severity`), вне
    боя — замечание. Разница с инструментом намеренная: `--check` называет режим каталога
    предупреждением, а гейт — находкой, потому что `docs/runbook/kek-keys.md §4` зафиксировал норму
    каталога (`0700 root:gid 10001`) как контракт площадки, а не как пожелание.

    Точное совпадение режима и пары владельца требуется только в бою — по той же причине, что и у
    файлов секретов: на dev-стенде файл заводится без root (`--expect-owner any`), и требовать там
    владельца означало бы красный гейт на машине, где владелец другой по устройству.
    """
    kek = context.kek_file
    keys_dir = kek.parent
    severity = context.failure_severity
    if os.name != "posix":
        # Та же граница, что у `evaluate_secret_files`: на платформе без POSIX-бит докладывать о
        # правах нечего. Отдельный токен нужен затем, чтобы «мы не смотрели» отличалось от
        # «файла нет».
        return GateVerdict(
            ok=True,
            detail=f"{KEK_UNMEASURED}: POSIX-прав на этой платформе нет — режим файла {kek} "
            "не измерялся",
            failure_severity=severity,
            note_severity=WARN,
        )

    try:
        dir_info = keys_dir.stat()
    except FileNotFoundError:
        return GateVerdict(
            ok=False,
            detail=f"{KEK_MISSING}: каталог {keys_dir} не найден — его заводит "
            "deploy/vps/keys_setup.py (TZ §8.4: KEK лежит файлом, не в базе и не в образе)",
            failure_severity=severity,
        )
    except PermissionError:
        return GateVerdict(
            ok=False,
            detail=f"{KEK_UNMEASURED}: нет доступа к каталогу {keys_dir} — прогон нужен под root "
            "(sudo python3 deploy/vps/keys_setup.py --check)",
            failure_severity=severity,
        )
    if not stat.S_ISDIR(dir_info.st_mode):
        return GateVerdict(
            ok=False,
            detail=f"{KEK_MISSING}: {keys_dir} — не каталог: файл ключей обязан лежать в "
            "каталоге, который заводит deploy/vps/keys_setup.py",
            failure_severity=severity,
        )

    findings: list[str] = []
    tokens: list[str] = []

    dir_mode = stat.S_IMODE(dir_info.st_mode)
    if dir_mode != KEK_DIR_MODE:
        tokens.append(KEK_DIR)
        findings.append(
            f"каталог {keys_dir}: режим {oct(dir_mode)}, нужно {oct(KEK_DIR_MODE)} "
            "(docs/runbook/kek-keys.md §4: так ставит deploy/vps/keys_setup.py)"
        )
    if context.production and not kek_ownership_ok(dir_info):
        tokens.append(KEK_DIR)
        findings.append(
            f"каталог {keys_dir}: владелец {dir_info.st_uid}:{dir_info.st_gid}, нужно "
            f"{_kek_owner_hint()} — каталог и файл ченуются одной парой (ADR-005)"
        )

    try:
        info = kek.stat()
    except FileNotFoundError:
        return GateVerdict(
            ok=False,
            detail=f"{KEK_MISSING}: файла {kek} нет — без него привязки TOTP не читаются, а "
            "создаёт его только deploy/vps/keys_setup.py (значение генерирует скрипт)",
            failure_severity=severity,
        )
    except PermissionError:
        return GateVerdict(
            ok=False,
            detail=f"{KEK_UNMEASURED}: нет доступа к {kek} — прогон нужен под root",
            failure_severity=severity,
        )
    if stat.S_ISDIR(info.st_mode):
        return GateVerdict(
            ok=False,
            detail=f"{KEK_MISSING}: {kek} — каталог вместо файла ключей",
            failure_severity=severity,
        )
    if info.st_size == 0:
        return GateVerdict(
            ok=False,
            detail=f"{KEK_MISSING}: {kek} пуст (0 байт) — связку ключей из пустого файла не "
            "прочитать",
            failure_severity=severity,
        )

    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o7000:
        tokens.append(KEK_MODE)
        findings.append(
            f"{kek}: на файле ключей есть setuid/setgid/sticky бит ({oct(mode)}) — TZ §8.4 не "
            "допускает ничего, кроме обычных битов чтения"
        )
    elif mode & 0o007:
        tokens.append(KEK_MODE)
        findings.append(
            f"{kek}: права {oct(mode)}, мировые биты запрещены: ключ читает процесс состава "
            f"(gid {KEK_OWNER_GID}), а не любая учётная запись машины"
        )
    elif context.production and mode != KEK_FILE_MODE:
        tokens.append(KEK_MODE)
        findings.append(
            f"{kek}: права {oct(mode)}, нужно {oct(KEK_FILE_MODE)} ({_kek_owner_hint()}) — файл "
            "монтируется в контейнер и читается группой процесса; режим ставит "
            "deploy/vps/keys_setup.py (--remed меняет только права, значение не трогает)"
        )

    if context.production and not kek_ownership_ok(info):
        tokens.append(KEK_OWNER)
        findings.append(
            f"{kek}: владелец {info.st_uid}:{info.st_gid}, нужно {_kek_owner_hint()} "
            "(ADR-005: смонтированный составу файл читает группа процесса)"
        )

    if context.production:
        try:
            extra = sorted(item.name for item in keys_dir.iterdir() if item.name != kek.name)
        except PermissionError:
            tokens.append(KEK_UNMEASURED)
            findings.append(
                f"состав каталога {keys_dir} не прочитан — лишние имена не проверялись "
                "(прогон нужен под root)"
            )
        else:
            if extra:
                tokens.append(KEK_EXTRA)
                findings.append(
                    f"в {keys_dir} лишние имена: {', '.join(extra)} — каталог заводит только "
                    "deploy/vps/keys_setup.py, а имя вида «.kek.json.tmp.<pid>» означает "
                    "незавершённую запись ключа"
                )

    if tokens:
        order = [token for token in KEK_VERDICTS if token in set(tokens)]
        return GateVerdict(
            ok=False,
            detail="; ".join(order) + ": " + "; ".join(findings),
            failure_severity=severity,
        )
    return GateVerdict(
        ok=True,
        detail=f"{KEK_OK}: {kek} — {oct(mode)} {info.st_uid}:{info.st_gid}, {info.st_size} "
        f"байт; каталог {keys_dir} {oct(dir_mode)} {dir_info.st_uid}:{dir_info.st_gid}; значений "
        "не читали, лишних имён нет",
        failure_severity=severity,
    )


def evaluate_backup_copies(
    context: GateContext,
    carrier_dir: Path | None = None,
    *,
    now: datetime | None = None,
) -> GateVerdict:
    """Состав копий на носителе: что докладывает гейт и с каким уровнем (`ADR-035`).

    Счёт по классам, контрактная глубина 3+2+3, глубина копий-основ и нижняя граница архива WAL
    приходят из `scripts/backup_catalog.copy_census` — того же модуля, который даёт имена ретенции и
    границу уборки архива (`ADR-029` п. 28). Здесь решается ровно одно: что из доклада блокирует
    деплой.

    Уровни:

    * «носителя не видно» (нет корня или одного из трёх каталогов) — отказ той же строгости, что и
      прочие приготовления машины: на бою блокирующий. Каталоги заводит хозяйский порядок
      (`ADR-002` п. 1), и их пропажа — поломка площадки, а не вариант нормы;
    * «копий одного из классов нет вовсе» и «состав неполон или с браком» — замечание, которое
      ничего не блокирует. Сделать их блокирующими значило бы завести порога, которого в контракте
      нет: расписание копий-основ заводит только заказчик (`ADR-003`), порога «копия устарела» не
      задавано (`ADR-034`), а преддеплойный дамп по `TZ` §14.10 снимается самим порядком деплоя —
      после гейта, а не до него. Доклад обязан быть строкой с машинным токеном, а не зелёной
      пустотой: «копий нет» и «мы не смотрели» различимы, и обе фразы — не «готово».

    Сводка не читает содержимое копий и не печатает значений: имена, счёт, метки времени из имён
    (`ADR-029` п. 4) и манифесты копий-основ (`ADR-029` п. 26) — этого достаточно для состава.
    """
    carrier = carrier_dir or context.backup_carrier_dir
    try:
        census = backup_catalog.copy_census(carrier, now=now)
    except backup_catalog.CatalogError as error:
        # Несуществующий корень носителя — не «копий нет, всё хорошо», а «спрашивать не о чём»:
        # тот же класс, из которого вырос `ARCHIVE_PARTIAL` (`ADR-034`).
        return GateVerdict(
            ok=False,
            detail=f"носитель {carrier}: {error.detail} — состав копий не измерялся",
            failure_severity=context.failure_severity,
        )
    if census.verdict == backup_catalog.COPIES_UNMEASURED:
        return GateVerdict(
            ok=False,
            detail=census.verdict_line,
            failure_severity=context.failure_severity,
        )
    if census.verdict in (backup_catalog.COPIES_MISSING, backup_catalog.COPIES_INCOMPLETE):
        return GateVerdict(ok=False, detail=census.verdict_line, failure_severity=WARN)
    return GateVerdict(ok=True, detail=census.verdict_line)


# ─── Реестр контрольных значений против схемы: строка гейта (`ADR-078`) ─────────────────
#
# Между «клон обновлён до головы» и «миграции применены» pre-deploy-копия отказывает, потому что
# `backup.sh` читает реестр головы против живой базы (замер 2026-12-04, окно `0008`, протокол
# `docs/acceptance/t-108-window-2026-12-04-schema-0008.md §4`: код `1`,
# `relation "credentials" does not exist`). Правило порядка записано в
# `docs/runbook/deploy.md §2` п. 3, но машинного контроля не было: его отсутствующую строку
# оператор читал как «всё в порядке». Заказчик завёл контроль уровнем `warn` (ответ 2026-12-07,
# ask `1f659ffe-0968-44bd-8193-b119a51c03b3`, выбор `gate_row` в уровне `warn`): расхождение
# докладывается строкой и окно не красит.

CONTROL_REGISTRY_ROW: Final = "control_registry"

#: Корень клона, из которого хозяйский вход берёт и реестр, и файлы ревизий. Оба пути выводятся
#: из положения скрипта: на площадке клон лежит в `/opt/tbot`, а абсолютный путь, вписанный
#: вручную, разошёлся бы с положением клона при первом же переносе — ровно тот класс расхождения,
#: из-за которого `ADR-031` запретил копии политик.
CLONE_ROOT: Final = Path(__file__).resolve().parents[1]
CONTROL_REGISTRY_FILE: Final = CLONE_ROOT / "deploy" / "backup" / "control_queries.toml"
CONTROL_MIGRATIONS_DIR: Final = CLONE_ROOT / "migrations" / "versions"

#: Уровень расхождения строки. `warn` — значение заказчика; перевод в `fatal` оформляется
#: правкой этой одной константы, а не уровнем по месту, и контракт `ADR-078` краснеет, если
#: уровень поедёт молча.
CONTROL_REGISTRY_SEVERITY: Final = WARN

REGISTRY_MATCHED: Final = "REGISTRY_MATCHED"
REGISTRY_SCHEMA_BEHIND: Final = "REGISTRY_SCHEMA_BEHIND"
REGISTRY_SCHEMA_FOREIGN: Final = "REGISTRY_SCHEMA_FOREIGN"
REGISTRY_NAMES_DIFFER: Final = "REGISTRY_NAMES_DIFFER"
REGISTRY_UNMEASURED: Final = "REGISTRY_UNMEASURED"

#: Закрытый набор вердиктов строки. Пятого вердикта нет: четвёртый — «не измерялось», и он
#: обязан называть причину (тот же приём, что у `COPIES_UNMEASURED` и `ARCHIVE_PARTIAL`).
CONTROL_REGISTRY_VERDICTS: Final[tuple[str, ...]] = (
    REGISTRY_MATCHED,
    REGISTRY_SCHEMA_BEHIND,
    REGISTRY_SCHEMA_FOREIGN,
    REGISTRY_NAMES_DIFFER,
    REGISTRY_UNMEASURED,
)

#: Граница, которую обязан произнести каждый вердикт, включая зелёный: хост не видит живую
#: схему, он видит голову схемы, снятую в момент копии. Без этой фразы зелёная строка читалась
#: бы как «реестр сверен с живой базой», а это обещание другого контроля.
CONTROL_REGISTRY_BOUNDARY: Final = (
    "; голова схемы взята из манифеста копии, живую схему этот вход не видит "
    "(прямая сверка реестра с отношениями базы — `backup.sh` и job `миграции`)"
)


def _names_difference(left: tuple[str, ...], right: tuple[str, ...]) -> str:
    """Одна строка про два перечня: сколько и чего не хватает с каждой стороны."""
    only_left = sorted(set(left) - set(right))
    only_right = sorted(set(right) - set(left))
    parts = [f"в клоне {len(left)} имён, в копии {len(right)}"]
    if only_left:
        shown = ", ".join(only_left[:8])
        tail = "…" if len(only_left) > 8 else ""
        parts.append(f"только в клоне: {shown}{tail}")
    if only_right:
        shown = ", ".join(only_right[:8])
        tail = "…" if len(only_right) > 8 else ""
        parts.append(f"только в копии: {shown}{tail}")
    return "; ".join(parts)


def evaluate_control_registry(
    context: GateContext,
    *,
    registry_file: Path | None = None,
    migrations_dir: Path | None = None,
    carrier_dir: Path | None = None,
) -> GateVerdict:
    """Реестр контрольных значений клона против головы схемы, зафиксированной последней копией.

    Что сравнивается. Реестр `deploy/backup/control_queries.toml` и файлы ревизий — это то, чем
    `backup.sh` будет измерять базу в следующем окне; манифест `*.dump.meta` самой свежей копии
    дампа — это то, какой была схема в момент последней успешной копии. Пока обе головы равны,
    реестр клона с этой схемой согласован, и pre-deploy-копия этим же реестром проходит. Равенство
    голов перестаёт отвечать на вопрос, как только клон уехал вперёд: реестр головы `0008` знает
    отношение `credentials`, а схема площадки — `0007`, и копия падает (`ADR-029`,
    `docs/runbook/deploy.md §2` п. 3).

    Почему ровно так, а не «живая схема глазами хоста». У хостового входа нет драйвера базы,
    опубликованного порта у базы нет намеренно, и дочерних процессов этот вход не заводит
    (`ADR-033`), поэтому «спросить у базы» здесь построиться не может. Единственный честный
    след схемы на хосте — манифест копии, и строка называет это сама: она отвечает на вопрос
    «согласован ли реестр клона со схемой по состоянию последней копии», а не «что база скажет
    сейчас».

    Уровни. Все расхождения и весь отказ замера — `CONTROL_REGISTRY_SEVERITY` (сейчас `warn`,
    значение заказчика от 2026-12-07), и на боевом контуре тоже: строка не имеет права красить
    окно до обкатки на реальных окнах. Зелёным бывает только полное совпадение.
    """
    registry_path = registry_file or CONTROL_REGISTRY_FILE
    revisions_dir = migrations_dir or CONTROL_MIGRATIONS_DIR
    carrier = carrier_dir or context.backup_carrier_dir

    problems: list[str] = []
    clone_names: tuple[str, ...] = ()
    try:
        queries = backup_catalog.load_registry(registry_path)
    except backup_catalog.CatalogError as error:
        problems.append(f"реестр: {error.detail}")
    else:
        clone_names = tuple(sorted(query.name for query in queries))

    chain, unreadable = update_window.read_revision_chain(revisions_dir)
    problems.extend(unreadable)
    problems.extend(chain.problems)

    try:
        probe = backup_catalog.newest_dump_control(carrier)
    except backup_catalog.CatalogError as error:
        problems.append(f"носитель: {error.detail}")
        probe = backup_catalog.ControlProbe(control=None, reasons=())
    problems.extend(probe.reasons)

    if problems:
        return GateVerdict(
            ok=False,
            detail=f"{REGISTRY_UNMEASURED}: " + "; ".join(problems) + CONTROL_REGISTRY_BOUNDARY,
            failure_severity=CONTROL_REGISTRY_SEVERITY,
        )

    control = probe.control
    copy_head = control.head if control is not None else None
    if control is None or copy_head is None:
        # Достичь этой ветви при пустых отказах не должно: отказ «нет головы» возвращается выше.
        # Оставить её молча невозможно, иначе молчание стало бы зелёной строкой.
        return GateVerdict(
            ok=False,
            detail=f"{REGISTRY_UNMEASURED}: манифест копии не назвал контрольные значения"
            + CONTROL_REGISTRY_BOUNDARY,
            failure_severity=CONTROL_REGISTRY_SEVERITY,
        )

    if chain.head is None:
        # Разбор без головы при пустых отказах невозможен, но молчать нельзя: без головы
        # сравнивать нечем, и это отдельный вердикт с причиной.
        return GateVerdict(
            ok=False,
            detail=f"{REGISTRY_UNMEASURED}: голова цепочки ревизий клона не определена"
            + CONTROL_REGISTRY_BOUNDARY,
            failure_severity=CONTROL_REGISTRY_SEVERITY,
        )

    where = f"копия {control.copy} от {control.moment}"
    heads = f"клон: {chain.head}, схема по последней копии: {copy_head}"

    if chain.head != copy_head:
        if copy_head in chain.revisions:
            return GateVerdict(
                ok=False,
                detail=f"{REGISTRY_SCHEMA_BEHIND}: {heads}; {where}. Реестр клона знает ревизию, "
                "которую ещё не применяли: pre-deploy-копия этим клоном против этой схемы, "
                "скорее всего, откажет (`relation … does not exist`, код `1`). Порядок "
                "docs/runbook/deploy.md §2 п. 3: сначала миграции, либо копия снимается клоном "
                "версии пина, чей реестр совпадает со схемой площадки" + CONTROL_REGISTRY_BOUNDARY,
                failure_severity=CONTROL_REGISTRY_SEVERITY,
            )
        return GateVerdict(
            ok=False,
            detail=f"{REGISTRY_SCHEMA_FOREIGN}: {heads}; {where}. Голова последней копии не "
            "входит в набор ревизий клона — копия снята реестром, которого в клоне нет "
            "(откат клона назад или чужой набор на носителе). Проверить такую копию из головы "
            "нельзя: `restore-verify.sh` даёт `COPY_UNUSABLE`, код `3`" + CONTROL_REGISTRY_BOUNDARY,
            failure_severity=CONTROL_REGISTRY_SEVERITY,
        )

    if clone_names != control.names:
        return GateVerdict(
            ok=False,
            detail=f"{REGISTRY_NAMES_DIFFER}: {heads}; {where}; "
            + _names_difference(clone_names, control.names)
            + ". Головы совпали, а перечень величин разный: реестр правился без новой ревизии "
            "или копия снята другим перечнем. Расхождение перечня — правка политики приёмки "
            "дампа (TZ §15.5), она оформляется записью в tasks/todo.md" + CONTROL_REGISTRY_BOUNDARY,
            failure_severity=CONTROL_REGISTRY_SEVERITY,
        )

    return GateVerdict(
        ok=True,
        detail=f"{REGISTRY_MATCHED}: {heads}; {where}; {_names_difference(clone_names, control.names)} "
        f"— расхождений нет; ревизий в клоне {len(chain.revisions)}" + CONTROL_REGISTRY_BOUNDARY,
    )


def evaluate_perimeter_cert(
    outcome: tls_trust_probe.Outcome,
    context: GateContext,
    *,
    sni: str | None = None,
    now: datetime | None = None,
) -> GateVerdict:
    """Срок сертификата TLS-периметра: уровень доклада и его машинный токен (`ADR-036`, `TZ` §12.4).

    Ничего не измеряя здесь, функция решает ровно одно: что из доклада пробы блокирует вывод
    «готово». Замер делает `scripts/tls_trust_probe.py` (stdlib-рукопожатие, без `cryptography`),
    порог и ярусы срока даёт `scripts/ca_policy.evaluate_expiry` — то же число, о котором говорит
    строка алертов `TZ` §12.4 и тот же разбор, что у срока листа брокера в полном входе
    (`ADR-007`). Свой порог здесь был бы вторым экземпляром числа: алерт по одному, гейт — по
    другому (урок дублей политик, разобранный в `ADR-033`).

    Уровни и почему именно так:

    * цепочка не доверена, лист истёк, срок не разобрался, конца нет вовсе — отказ той же
      строгости, что и прочие приготовления машины (`context.failure_severity`: на бою
      блокирующий). Мёртвый HTTPS на `tbot.rusiksoft.ru` — не «замечание о сертификате», а
      нерабочий периметр: панель недоступна, а ACME-привычка заводить лист заново упирается
      в лимит выпуска Let's Encrypt (`AGENTS.md`, стоп-лист по тому). Поднимать новую версию
      поверх мёртвого периметра — значит закрепить отказ;
    * `EXPIRY_SOON` (остаток меньше порога) — замечание, которое ничего не блокирует. Порог
      заведомо ниже срока, на который Let's Encrypt перевыпускает лист сам (30 суток до конца),
      значит красный на остатке 13 суток означал бы «перевыпуск сломался», но сам сервис ещё
      работает: деплой откладывать не за чем, а вот услышать об этом — нужно. Именно поэтому
      строка обязана быть строкой с ярусом, а не зелёной пустотой: «лист в норме» и «лист на
      исходе» различимы в выводе, и оба — не «мы не смотрели»;
    * «конца нет вовсе» и «цепочка не доверена» не превращаются в замечание о сроке: у пробы для
      них есть отдельные имена (`unreachable`, `unverified`), и подмена под них яруса срока
      потеряла бы ровно тот дефект, из-за которого браузер показывает `NET::ERR_CERT_…`.

    `now` — параметр для служебных прогонов с подставной датой (постановка `T-716` требует
    проверять срабатывание именно так, а не ожиданием реального истечения). Боевой прогон его не
    передаёт; никакого обхода порога через окружение здесь нет и быть не может.
    """
    where = f"{outcome.host}:{outcome.port}"
    if sni and sni != outcome.host:
        where += f", SNI {sni}"
    if outcome.verdict == tls_trust_probe.UNREACHABLE:
        return GateVerdict(
            ok=False,
            detail=f"периметр {where}: {outcome.verdict} ({outcome.detail}) — "
            f"{ca_policy.EXPIRY_UNKNOWN}: рукопожатие не состоялось, о сроке листа ничего нет",
            failure_severity=context.failure_severity,
        )
    if outcome.verdict != tls_trust_probe.VERIFIED:
        return GateVerdict(
            ok=False,
            detail=f"периметр {where}: {outcome.verdict} ({outcome.detail}) — "
            "цепочка не проходит штатный набор доверия: это не про срок, а про доверие "
            "(подмена листа или отсутствие корня в связке)",
            failure_severity=context.failure_severity,
        )

    # Ярус считается здесь, а не копируется из пробы: гейт обязан уметь отвечать на подставную
    # дату, и делает это тем же кодом, что и живой прогон. Порог при этом тот же самый
    # `ca_policy.MIN_LEAF_DAYS_LEFT` — расхождения между «что видит проба» и «что решает гейт»
    # здесь просто не из чего строить.
    expiry = ca_policy.evaluate_expiry(outcome.not_after, now=now)
    head = f"периметр {where}: {outcome.verdict},"
    if expiry.verdict == ca_policy.EXPIRY_OK:
        return GateVerdict(ok=True, detail=f"{head} {expiry.verdict_line()}")
    if expiry.verdict == ca_policy.EXPIRY_SOON:
        return GateVerdict(
            ok=False,
            detail=f"{head} {expiry.verdict_line()} — лист ещё жив, но перевыпуск не произошёл "
            "в срок: Let's Encrypt заводит новый лист за 30 суток до конца (docs/runbook/"
            "tls-perimeter-cert.md)",
            failure_severity=WARN,
        )
    if expiry.verdict == ca_policy.EXPIRY_EXPIRED:
        return GateVerdict(
            ok=False,
            detail=f"{head} {expiry.verdict_line()} — срок листа истёк: HTTPS периметра "
            "не работает, повторный выпуск упирается в лимит Let's Encrypt",
            failure_severity=context.failure_severity,
        )
    return GateVerdict(
        ok=False,
        detail=f"{head} {expiry.verdict_line()} — отсутствие замера — не готовность",
        failure_severity=context.failure_severity,
    )
