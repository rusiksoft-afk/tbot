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
8. Off-site носитель копий (`evaluate_offsite_store`, `ADR-085`) — та же схема: покрытие,
   глубина, имена и хэши считает `scripts/offsite_carrier.py` (тот же `backup_catalog`, что
   держит имена ретенции и границу уборки WAL), а здесь решается ровно одно — какой уровень
   получает доклад. «Хранилище не подключено», «запись не принимается» и «файл учётных данных
   davfs2 читается всеми» блокируют, «двойника нет» и «глубина тоньше» остаются замечанием:
   расписание копий и переносов заводит только заказчик (`ADR-003`, `ADR-035`).
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

import backup_catalog
import ca_policy
import offsite_carrier
import tls_trust_probe
import update_window

# Уровни вердикта: `fatal` блокирует вывод «готово», `warn` требует решения заказчика.
FATAL = "fatal"
WARN = "warn"

# Нижние границы площадки (TZ §14.9, OQ-11): «машина МОЖЕТ быть не меньше этого». Это не описание
# фактической ВМ: фактические значения (замер хозяйского входа: `CPU=6`, `RAM=11.17 ГиБ`) и бюджет
# суммы лимитов держит `scripts/prod_compose_check.py` (`HOST_VCPU`, `HOST_RAM_MIB`,
# `HOST_SERVICE_RESERVE_MIB`, `HOST_MEM_BUDGET_BYTES`) — срез `ADR-093` по ответу заказчика
# `raise_to_tz` от 2026-12-12 (`docs/HANDOFF.md` §4 п. 18). Эти два числа не должны склеиваться:
# нижняя граница описывает минимально допустимую машину, бюджет — сколько разрешено забрать
# постоянному составу под ядро и служб.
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


# ─── Off-site носитель копий: строка `offsite_store` (`ADR-085`) ─────────────────────────
#
# Между удалением прежней машины (`ADR-083`, 2026-12-08) и заведением хранилища вне машины у
# площадки был момент, когда единственный носитель восстановления лежал на том же диске, что и
# база. Хранилище заведено и принято (пакет `49d1dc6c-49c4-4f7c-9a59-8bac1beaf0f2`, ask
# `db4727a6-3652-41a4-a125-2b6b96c1ccbf`), но сам факт подключения ни монтажа, ни записей, ни
# совпадения копий не гарантирует: `davfs2` поднимается automount-триггером, WebDAV-сервер может не
# отвечать, файл учётных данных может быть доступен всем, а копия может «лежать» на хранилище и не
# совпадать с локальной. Строка докладывать обязана: зелёный список входа без неё читался бы как
# «про off-site спрашивали».
#
# Уровень для этой строки заказчик отдельным значением не назначал, поэтому он выведен аналогией и
# назван: `ADR-035` делает блокирующим отказ замера («носителя не видно») и замечанием пробел
# покрытия (расписание копий заводит только заказчик); `ADR-078` держит уровень одной именованной
# константой, чтобы перевод в `fatal` был правкой политики, а не уровнем по месту.

#: Имя строки в выводе входа.
OFFSITE_ROW: Final = "offsite_store"

#: Точка монтирования off-site хранилища. Держатель пути — здесь, а не в ранбуке и не у
#: переносчика (у переносчика путь обязателен аргументом): третий путь, вписанный в команду
#: вручную, разошёлся бы с реальным монтажом при первом же переносе. Соответствие `/etc/fstab`
#: и `docs/runbook/offsite-store.md` держит контракт.
OFFSITE_MOUNT_DIR: Final = Path("/mnt/offsite")

#: Файл учётных данных `davfs2`: он вне `secrets_dir`, потому что его читает не состав, а
#: хозяйский монтаж (`ADR-005` и поправка к нему в `ADR-085`). Норма прав своя и строже нормы
#: монтируемых секретов: файл выдаёт доступ ко всему хранилищу, а не к одному тому.
DAVFS_SECRETS_FILE: Final = Path("/etc/davfs2/secrets")
DAVFS_SECRETS_MODE: Final = 0o600
DAVFS_SECRETS_UID: Final = 0
DAVFS_SECRETS_GID: Final = 0

#: Уровень **тонкого покрытия**: двойника нет, глубина off-site тоньше локальной, на локальном
#: носителе открытый сегмент WAL. `warn` — по аналогии с `COPIES_INCOMPLETE`/`COPIES_MISSING`
#: (`ADR-035`): переносчик запускает человек (планировщик — решение заказчика, `ADR-003`), и
#: блокировать окно из-за пробела ручного расписания — значит завести порог, которого в контракте
#: нет. Прежняя единая константа на оба рода находок была выбором агента по образцу `ADR-078`;
#: роды разделены решением заказчика от 2026-12-09 (ask `3a0d8e9a-ce08-4670-a5a3-2493e780a5e9`,
#: ответ `split_levels`, поправка 1 к `ADR-085`). Уровень каждого рода держит своя константа, и
#: перевод любого из них — отдельное решение заказчика и правка ровно одной константы.
OFFSITE_COVERAGE_SEVERITY: Final = WARN

#: Уровень **расхождения шифртекста** свежайшей копии: на хранилище лежит объект с тем же именем и
#: тем же размером, но с другим отпечатком (вердикт переносчика `OFFSITE_UNVERIFIED`, исход ноги
#: сверки `ROW_HASH_DIFFERS`). Это не пробел ручного расписания, а испорченная половина набора
#: восстановления: копия, которая не совпадает с оригиналом, базу не восстанавливает (`ADR-029`,
#: `deploy/backup/restore-verify.sh`), а «замечание» здесь означало бы «проверку копии можно
#: отложить». Уровень назначен заказчиком (`split_levels`); перевод в `warn` — тоже отдельное
#: решение заказчика и правка ровно этой константы.
OFFSITE_CIPHER_MISMATCH_SEVERITY: Final = FATAL

#: Порядок строгости уровней: `fatal` строже `warn`. Строка получает самый строгий из уровней тех
#: родов находок, которые в ней есть: расхождение шифртекста, случившееся вместе с пробелом
#: покрытия, не должно тонуть в замечании.
SEVERITY_STRICTNESS: Final[tuple[str, ...]] = (WARN, FATAL)

#: Зелёный токен строки.
OFFSITE_ROW_OK: Final = "OFFSITE_ROW_OK"
#: Права или доступность файла учётных данных `davfs2` не соответствуют норме.
OFFSITE_ROW_DAVFS_FILE: Final = "OFFSITE_ROW_DAVFS_FILE"
#: Хранилище не смонтировано (или поднят только automount-триггер): о покрытии не известно ничего.
OFFSITE_ROW_NOT_MOUNTED: Final = "OFFSITE_ROW_NOT_MOUNTED"
#: Смонтировано, но запись не принимается: off-site копий не будет, а ёмкость изнутри не читается.
OFFSITE_ROW_NOT_WRITABLE: Final = "OFFSITE_ROW_NOT_WRITABLE"
#: Покрытие тоньше плана (двойника нет, глубина тоньше, открытый сегмент WAL): требует действия
#: человека, но окно не блокирует — расписание переносов заводит только заказчик (`ADR-003`).
OFFSITE_ROW_COVERAGE: Final = "OFFSITE_ROW_COVERAGE"

#: Отпечаток свежайшей копии на хранилище разошёлся с локальным: шифртекст на чужом носителе не тот.
#: Отдельный токен, а не общий «покрытие»: род находки решает уровень (`split_levels`), а два рода
#: в одном слове читались бы как одно правило с одним уровнем.
OFFSITE_ROW_CIPHER_DIFFERS: Final = "OFFSITE_ROW_CIPHER_DIFFERS"
#: Локальный носитель или хранилище не прочитаны: спрашивать не о чём.
OFFSITE_ROW_UNMEASURED: Final = "OFFSITE_ROW_UNMEASURED"

#: Закрытый набор токенов строки. Вердикты переносчика (`OFFSITE_*`) — другой набор, и пересекаться
#: они не должны: строка гейта обязана называть собственное решение об уровне, а не перекладывать
#: слова инструмента на уровень.
OFFSITE_ROW_VERDICTS: Final[tuple[str, ...]] = (
    OFFSITE_ROW_OK,
    OFFSITE_ROW_DAVFS_FILE,
    OFFSITE_ROW_NOT_MOUNTED,
    OFFSITE_ROW_NOT_WRITABLE,
    OFFSITE_ROW_COVERAGE,
    OFFSITE_ROW_CIPHER_DIFFERS,
    OFFSITE_ROW_UNMEASURED,
)

#: Разбор находок переносчика по родам. Род решает уровень, а не уровень по месту: закрытые перечни
#: обязаны покрывать `offsite_carrier.OFFSITE_VERDICTS` целиком без пересечения (кроме `OFFSITE_OK`
#: — это отсутствие находок), иначе новый вердикт переносчика получит уровень «по умолчанию» и
#: строгость упадёт молча. Тотальность в обе стороны проверяет
#: `tests/contract/test_offsite_carrier_contract.py`.
OFFSITE_THIN_COVERAGE_VERDICTS: Final[tuple[str, ...]] = (
    offsite_carrier.OFFSITE_MISSING,
    offsite_carrier.OFFSITE_THINNER,
    offsite_carrier.OFFSITE_PLAIN_WAL,
)
#: Слово переносчика о несовпадении отпечатка — тот же род, что `ROW_HASH_DIFFERS` у ноги сверки.
OFFSITE_CIPHER_VERDICTS: Final[tuple[str, ...]] = (offsite_carrier.OFFSITE_UNVERIFIED,)
#: «Замер не состоялся» и «объект хранилища не прочитан»: сломанная предпосылка машины, а не пробел
#: расписания — тот же класс, что `COPIES_UNMEASURED` (`ADR-035`).
OFFSITE_PRECONDITION_VERDICTS: Final[tuple[str, ...]] = (
    offsite_carrier.OFFSITE_UNMEASURED,
    offsite_carrier.OFFSITE_WRITE_FAILED,
)

#: Те же три рода для ног сверки свежайших копий: `offsite_carrier.ROW_OUTCOMES` без `ROW_MATCHED`.
#: Токены строки здесь собственные (`OFFSITE_ROW_*`): строка обязана называть своё решение об
#: уровне, а не перекладывать слова инструмента.
OFFSITE_THIN_COVERAGE_LEGS: Final[tuple[str, ...]] = (
    offsite_carrier.ROW_ABSENT,
    offsite_carrier.ROW_REFUSED,
)
OFFSITE_CIPHER_LEGS: Final[tuple[str, ...]] = (offsite_carrier.ROW_HASH_DIFFERS,)
OFFSITE_PRECONDITION_LEGS: Final[tuple[str, ...]] = (offsite_carrier.ROW_WRITE_FAILED,)

#: Слово строки, которым называется род «предпосылка машины». Вердикт предпосылки не может
#: называться словом тонкого покрытия (`OFFSITE_ROW_COVERAGE`): по таблице
#: `docs/runbook/offsite-store.md §6` то слово читается как «замечание», а уровень решает род, и
#: оператор прочитал бы блокирующую строку как мягкую. Ключи отображения — ровно
#: `OFFSITE_PRECONDITION_VERDICTS`, значения — слова того же рода из той же таблицы; равенство
#: проверяет `tests/contract/test_offsite_carrier_contract.py`.
OFFSITE_PRECONDITION_VERDICT_ROWS: Final[dict[str, str]] = {
    offsite_carrier.OFFSITE_UNMEASURED: OFFSITE_ROW_UNMEASURED,
    offsite_carrier.OFFSITE_WRITE_FAILED: OFFSITE_ROW_NOT_WRITABLE,
}
#: Те же слова для исходов ног сверки: нога «объект не прочитан» — тоже предпосылка.
OFFSITE_PRECONDITION_LEGS_ROWS: Final[dict[str, str]] = {
    offsite_carrier.ROW_WRITE_FAILED: OFFSITE_ROW_NOT_WRITABLE,
}
#: Консервативная ветвь: род находки вне закрытых перечней — это нераспознанный замер, поэтому
#: строка называет его родом предпосылки, а не тонким покрытием (уровень у обеих ветвей
#: блокирующий, а слово покрытия обещало бы «замечание»).
OFFSITE_UNKNOWN_ROD_ROW_TOKEN: Final = OFFSITE_ROW_UNMEASURED


def strictest_severity(levels: tuple[str, ...]) -> str:
    """Самый строгий уровень из названных родов находок (`SEVERITY_STRICTNESS`).

    Пустой набор и уровень вне перечня — отказ, а не значение по умолчанию: у вызывающего слоя нет
    права придумывать уровень, которого политика не называла. Уровня два, и их порядок — константа,
    а не сравнение строк по месту.
    """
    if not levels:
        raise ValueError("strictest_severity: пустой набор уровней — уровня по умолчанию нет")
    unknown = [level for level in levels if level not in SEVERITY_STRICTNESS]
    if unknown:
        raise ValueError(f"strictest_severity: уровень вне перечня: {unknown}")
    return FATAL if FATAL in levels else WARN


#: Граница, которую строка обязана произнести при любом вердикте, включая зелёный: этот вход не
#: переносит копии и не снимает монтаж. Без фразы зелёная строка читалась бы как «off-site
#: подтверждён целиком», а подтверждена здесь актуальность свежайших копий в рамках одного прогона.
OFFSITE_ROW_BOUNDARY: Final = (
    "; этот вход не переносит копии и не снимает монтаж: «шифртекст ушёл на сервер, а не в кэш "
    "davfs2» доказывает `scripts/offsite_carrier.py --tool transfer` (`ADR-085`), состав локальных "
    "копий докладывает строка `backup_copies` (`ADR-035`)"
)


def short_hash(value: str) -> str:
    """Короткая форма хэша для строки гейта: 12 знаков из 64; нечитаемое значение остаётся как есть."""
    return value[:12] if len(value) == 64 else value


def evaluate_davfs_secret(
    path: Path = DAVFS_SECRETS_FILE,
    *,
    expected_uid: int = DAVFS_SECRETS_UID,
    expected_gid: int = DAVFS_SECRETS_GID,
) -> tuple[bool, str]:
    """Права файла учётных данных `davfs2`: только метаданные, значение не читается.

    Тот же приём, что у `evaluate_kek_file` (`ADR-041`): меряются `lstat`-метаданные, содержимое не
    открывается ни при каком исходе. Файл выдаёт доступ ко всему хранилищу вне машины, а репозиторий
    и артефакты прогонов публичные (`ADR-019`).

    Норму владельца называют константы политики, и хозяйский вход их не переопределяет. Параметр
    нужен ради чувствительности сравнения на машине без права `chown` (прогоновая машина CI): тест
    подаёт фактического владельца фикстуры и отдельно подаёт заведомо чужого, чтобы отказ на
    расхождении владельца печатался и там, где сменить владельца файла нельзя.
    """
    try:
        info = path.lstat()
    except OSError as error:
        return False, f"{path}: файл учётных данных davfs2 не прочитан ({error})"
    if stat.S_ISLNK(info.st_mode):
        return False, f"{path}: это симлинк — учётные данные не должны вести наружу"
    if not stat.S_ISREG(info.st_mode):
        return False, f"{path}: это не обычный файл"
    mode = stat.S_IMODE(info.st_mode)
    problems: list[str] = []
    if mode & 0o077:
        problems.append(f"права {oct(mode)} шире нормы {oct(DAVFS_SECRETS_MODE)}")
    if info.st_uid != expected_uid or info.st_gid != expected_gid:
        problems.append(
            f"владелец {info.st_uid}:{info.st_gid}, ожидается {expected_uid}:{expected_gid}"
        )
    if problems:
        return False, f"{path}: " + "; ".join(problems)
    return (
        True,
        f"{path}: {oct(mode)} {info.st_uid}:{info.st_gid}, {info.st_size} Б — значений не читали",
    )


def evaluate_offsite_store(
    context: GateContext,
    *,
    store_dir: Path | None = None,
    carrier_dir: Path | None = None,
    davfs_secret_file: Path | None = None,
    now: datetime | None = None,
    mounted: tuple[bool, str] | None = None,
    probe: Callable[[Path], tuple[bool, str]] | None = None,
    davfs_check: Callable[[Path], tuple[bool, str]] | None = None,
) -> GateVerdict:
    """Состояние off-site носителя: монтаж, запись фактом, покрытие, хэш свежайших копий.

    Имена, классы, глубина и хэши копий считаются не здесь, а в `scripts/offsite_carrier.py` — тем
    же разбором, на котором держатся ретенция (`ADR-029` п. 28) и сводка состава (`ADR-035`). Здесь
    решается ровно одно: какой уровень получает доклад (`ADR-031`: копия политики расходится с
    оригиналом молча).

    Три факта, которые обязан назвать именно этот вход, потому что ни один из них не следует из
    зелёной строки `backup_copies`:

    * **монтаж**. `davfs2` поднят automount-триггером, и тип `autofs` у точки означает «триггер
      live, хранилище ещё не смонтировано». Принять такую заглушку за смонтированный носитель —
      значит доложить зелёным пустой каталог;
    * **запись фактом записи**. Ёмкость у FUSE-монтирования изнутри не читается (`df` даёт `16E`),
      поэтому «место есть» неоткуда взять. Проба пишется, перечитывается, сверяется по хэшу и
      снимается тем же прогоном;
    * **покрытие и актуальность**. У каждой локальной копии обязан быть off-site двойник всей
      тройки файлов, глубина off-site не обязана быть тоньше локальной, а свежайшая копия каждого
      класса обязана совпадать по хэшу с локальной. Полная сверка всех копий — работа переносчика
      (`--tool verify`), здесь мерится по одному объекту на класс: строка гейта не должна читать
      сотни мегабайт перед каждым деплоем.

    Уровни:

    * файл учётных данных, монтаж и запись — `context.failure_severity` (на бою блокирующий): это
      сломанная предпосылка машины, а не пробел расписания. Мировые права на файл, выдающий доступ
      ко всему хранилищу, — утечка, а не замечание (`ADR-005`, `ADR-041`);
    * покрытие тоньше плана (двойника нет, глубина off-site тоньше локальной, открытый сегмент WAL
      на носителе) — `OFFSITE_COVERAGE_SEVERITY` (`warn`): переносчик запускает человек, и красить
      окно деплой-гейтом из-за пропущенной недели ручного расписания — значит подменять
      отсутствующий порог (`ADR-035`);
    * расхождение отпечатка свежайшей копии — токен `OFFSITE_ROW_CIPHER_DIFFERS` с уровнем
      `OFFSITE_CIPHER_MISMATCH_SEVERITY` (`fatal`). Разделение этих двух родов — решение заказчика
      от 2026-12-09 (ask `3a0d8e9a-ce08-4670-a5a3-2493e780a5e9`, ответ `split_levels`, поправка 1 к
      `ADR-085`): пробел ручного расписания доживается до следующего переноса, а испорченный
      шифртекст копии — нет, потому что восстанавливать будет нечем (`ADR-029`). Прежний единый
      `warn` на оба рода был выбором агента по образцу `ADR-078` и остаётся названным основанием
      поправки;
    * уровень открытого сегмента WAL (`OFFSITE_PLAIN_WAL`) заказчик этим пакетом не назначал: он
      остаётся в роду тонкого покрытия (`warn`), а нарушение правила «открытого сегмента на
      носителе не бывает» (`ADR-029`) по-прежнему называет строкой и решается заказчиком отдельно;
    * «носитель или хранилище не прочитаны» (`OFFSITE_UNMEASURED`, `OFFSITE_WRITE_FAILED`) и нога
      «объект не прочитан» (`ROW_WRITE_FAILED`) — отказ замера той же строгости, что
      `COPIES_UNMEASURED` (`ADR-035`): «не смотрели» неотлично от «всё в порядке»;
    * вердикт переносчика или исход ноги вне закрытых перечней родов получает строгость
      предпосылки (блокирует): понизить уровень нового правила молча — тот же дефект, что усохший
      перечень (`ADR-054`).

    `mounted`, `probe` и `davfs_check` — швы для служебных прогонов и репетиций (тот же приём, что
    `now` у срока листа): фактического монтирования `davfs2` в репетиции нет, прав файла у
    служебной машины тоже нет, и из-за этого отказываться от замера уровня нельзя. Боевой прогон
    швы не передаёт, и смонтированным здесь считается только то, что видно в таблице монтирования:
    путь совпадает, тип не `autofs`.
    """
    store = store_dir or OFFSITE_MOUNT_DIR
    carrier = carrier_dir or context.backup_carrier_dir
    davfs_file = davfs_secret_file or DAVFS_SECRETS_FILE
    writer = probe or offsite_carrier.write_probe
    reader = davfs_check or evaluate_davfs_secret

    secret_ok, secret_text = reader(davfs_file)
    try:
        census = offsite_carrier.offsite_census(carrier, store, now=now, mounted=mounted)
    except backup_catalog.CatalogError as error:
        return GateVerdict(
            ok=False,
            detail=f"{OFFSITE_ROW_UNMEASURED}: {error.detail}; {secret_text}{OFFSITE_ROW_BOUNDARY}",
            failure_severity=context.failure_severity,
        )

    tokens: list[str] = []
    facts: list[str] = []
    blocking = False

    facts.append(secret_text)
    if not secret_ok:
        tokens.append(OFFSITE_ROW_DAVFS_FILE)
        blocking = True

    facts.append(f"хранилище {store}: {census.mount_note}")
    if not census.mounted:
        tokens.append(OFFSITE_ROW_NOT_MOUNTED)
        blocking = True
    else:
        probe_ok, probe_text = writer(store)
        facts.append(probe_text)
        if not probe_ok:
            tokens.append(OFFSITE_ROW_NOT_WRITABLE)
            blocking = True

    levels: list[str] = []

    if census.verdicts:
        facts.append("покрытие: " + "; ".join(census.verdicts))
        facts.extend(census.findings)
        for verdict_token in census.verdicts:
            if verdict_token in OFFSITE_CIPHER_VERDICTS:
                tokens.append(OFFSITE_ROW_CIPHER_DIFFERS)
                levels.append(OFFSITE_CIPHER_MISMATCH_SEVERITY)
            elif verdict_token in OFFSITE_THIN_COVERAGE_VERDICTS:
                tokens.append(OFFSITE_ROW_COVERAGE)
                levels.append(OFFSITE_COVERAGE_SEVERITY)
            elif verdict_token in OFFSITE_PRECONDITION_VERDICTS:
                tokens.append(OFFSITE_PRECONDITION_VERDICT_ROWS[verdict_token])
                blocking = True
            else:
                # Род находки вне закрытого перечня: консервативно считаем предпосылкой, потому что
                # выдать новому вердикту уровень «по умолчанию» — значит уронить строгость молча.
                tokens.append(OFFSITE_UNKNOWN_ROD_ROW_TOKEN)
                facts.append(f"род находки {verdict_token} вне закрытого перечня — блокируем")
                blocking = True

    legs = offsite_carrier.newest_legs(census.local, census.store_scan)
    differs = [leg for leg in legs if leg.outcome != offsite_carrier.ROW_MATCHED]
    if differs:
        for leg in differs:
            if leg.outcome in OFFSITE_CIPHER_LEGS:
                tokens.append(OFFSITE_ROW_CIPHER_DIFFERS)
                levels.append(OFFSITE_CIPHER_MISMATCH_SEVERITY)
            elif leg.outcome in OFFSITE_THIN_COVERAGE_LEGS:
                tokens.append(OFFSITE_ROW_COVERAGE)
                levels.append(OFFSITE_COVERAGE_SEVERITY)
            elif leg.outcome in OFFSITE_PRECONDITION_LEGS:
                tokens.append(OFFSITE_PRECONDITION_LEGS_ROWS[leg.outcome])
                blocking = True
            else:
                tokens.append(OFFSITE_UNKNOWN_ROD_ROW_TOKEN)
                facts.append(f"исход ноги {leg.outcome} вне закрытого перечня — блокируем")
                blocking = True
        facts.append(
            "свежайшие копии: "
            + ", ".join(f"{leg.category}/{leg.stem} ({leg.outcome}: {leg.note})" for leg in differs)
        )
    else:
        facts.append(
            "свежайшие копии: "
            + ", ".join(f"{leg.category}/{leg.stem}={short_hash(leg.reread)}" for leg in legs)
        )

    per_class = ", ".join(
        f"{scan.label}={len(scan.units)} копий, {scan.bytes_total} Б"
        for scan in census.store_scan
        if scan.present
    )
    facts.append("на хранилище: " + (per_class or "не прочитано ни одного каталога"))

    if not tokens:
        return GateVerdict(
            ok=True,
            detail=f"{OFFSITE_ROW_OK}: " + "; ".join(facts) + OFFSITE_ROW_BOUNDARY,
        )

    order = [token for token in OFFSITE_ROW_VERDICTS if token in set(tokens)]
    if blocking:
        levels.append(context.failure_severity)
    severity = strictest_severity(tuple(levels))
    return GateVerdict(
        ok=False,
        detail=" ".join(order) + ": " + "; ".join(facts) + OFFSITE_ROW_BOUNDARY,
        failure_severity=severity,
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
