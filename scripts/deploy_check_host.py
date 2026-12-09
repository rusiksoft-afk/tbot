#!/usr/bin/env python3
"""Хозяйский гейт готовности площадки: `deploy-check` без зависимостей приложения (`ADR-033`, `T-718`).

Зачем у гейта два входа. `scripts/deploy_check.py` на хозяйской машине площадки не исполняется:
хостовый `python3` дистрибутива не содержит `pydantic`, `pydantic-settings`, `sqlalchemy` и
`cryptography`, от которых он зависит, — замер 2026-12-01:

```text
$ sudo python3 /opt/tbot/scripts/deploy_check.py --json
ModuleNotFoundError: No module named 'packages'
```

Ставить зависимости приложения на ВМ не решено (на хосте нет ни `pip`, ни `ensurepip`, ни пакета
`python3-venv` — замер того же дня), а переносить проверку внутрь контейнера состава нельзя без
отдельного режима: из контейнера `telegram_path` мерил бы собственный сетевой стек вместо
хозяйского SOCKS-туннеля, `secret_files` видел бы имена монтирования (`tg_bot_token`,
`tg_socks_password`) вместо хостовых и дополнительно кричал бы о подмене пары имён, а `time_sync`
остался бы без `timedatectl` (в `python:3.12-slim` его нет). Итог был бы хуже прежнего: зелёные
строки, которые измеряют не площадку.

Поэтому этот вход исполняет на хосте ровно то, что там честно измеряется, и отдельным списком
говорит, чего он не проверяет. Разница зон зафиксирована в `ADR-033`.

Правила этого файла:

1. Только стандартная библиотека и соседние модули `scripts/`. Дочерних процессов нет вовсе:
   состояние системы читается из `/proc`, `/etc` и `shutil.disk_usage`, как в
   `scripts/prod_bootstrap_check.py` (тот же приём, тот же отказ от новых подавлений bandit —
   базовый уровень подавлений проекта не повышается без решения заказчика).
2. Политики не дублируются: имена слотов секретов, режимы и gid групп-читателей, форма
   значений, права файла ключей KEK, границы машины и адреса брокера приходят из
   `scripts/deploy_policy.py`, корень НУЦ и порог срока конца цепочки — из
   `scripts/ca_policy.py`, часовые и ресурсные проверки — из `scripts/prod_bootstrap_check.py`,
   счёт копий и нижняя граница архива WAL — из `scripts/backup_catalog.py` (тоже только
   стандартная библиотека; тот же модуль спрашивают ретенция и уборка архива), а рукопожатие
   периметра и ярусы его срока — из `scripts/tls_trust_probe.py` и `scripts/deploy_policy.py`
   (`ADR-036`), покрытие off-site хранилища, имена копий и хэши свежайших копий — из `scripts/offsite_carrier.py`, который держит те же грамматики имён, что ретенция и уборка
   архива WAL (`ADR-085`). Причина измерена в `ADR-031`: копия политики расходится с оригиналом
   молча.
3. Вывод не содержит значений секретов и ключей: читаются наличие, размер, права и владелец,
   а форма значений описывается подсказкой формата, а не прочитанным; файл ключей KEK меряется
   теми же метаданными и не читается вовсе (`REQ-sec-04`, публичный репозиторий `ADR-019`).
4. Контур по умолчанию — боевой. Это не «строже, чем в приложении», а защита от зелёной фальши:
   `Settings.contour` по умолчанию `sandbox`, и хозяйский гейт, унаследуй он это значение, на
   боевой машине молча перестал бы требовать точные режимы прав и обязательные секреты. Вне
   боевого контура этот вход обязан быть замечанием, а не «готово».

Запуск на площадке (каталог клона — `/opt/tbot`, переменные только через `sudo env`):

```text
sudo env TBOT_CONTOUR=production TBOT_CONFIRM_PRODUCTION=true \
    python3 /opt/tbot/scripts/deploy_check_host.py --json
```
"""

from __future__ import annotations

import argparse
import json
import os
import socket
from collections.abc import Callable
from pathlib import Path

import ca_policy
import deploy_policy
import prod_bootstrap_check
import tls_trust_probe

# Тип вердикта и уровни общие: у обоих входов «fatal» обязан означать одно и то же.
CheckResult = prod_bootstrap_check.CheckResult
FATAL = deploy_policy.FATAL
WARN = deploy_policy.WARN

# Проверки, которые хозяйская машина физически не может исполнить. Список печатается в выводе и
# в JSON: без него зелёный список этого входа читался бы как «проверено всё».
OUT_OF_SCOPE: tuple[tuple[str, str], ...] = (
    (
        "database",
        "соединение с базой: у базы нет опубликованного порта (deploy/compose.prod.yaml, п. 2 "
        "шапки), а драйвера `psycopg` на хосте нет; проверка — внутри сети состава: "
        "`sudo docker compose -f deploy/compose.yaml -f deploy/compose.prod.yaml "
        "--env-file deploy/tbot.prod.env exec -T postgres pg_isready -U tbot_app`",
    ),
    (
        "secret_readability_in_container",
        "читается ли файл секрета процессом контейнера под `uid 10001` / `gid 999`: это доказывает "
        "проба job'а `compose-smoke` (`ADR-032`, `T-715`), а не хост",
    ),
    (
        "kek_document_shape",
        "формат документа ключей (версии, активная версия, длина ключа): его разбирает "
        "`deploy/vps/keys_setup.py --check` и приложение "
        "(`packages.common.crypto.parse_key_ring_document`). Строка `kek_file` этого входа меряет "
        "права файла ключей и состав каталога (`ADR-041`), а содержимое файла не читает вовсе: "
        "KEK в выводе публичного прогона — компрометация всех привязок TOTP (`TZ` §8.4, `ADR-019`)",
    ),
    (
        "ca_root_expiry",
        "срок действия корня НУЦ: нужен разбор X.509 (`cryptography`); артефакт репозитория "
        "сверяется по отпечатку, а живые цепочки брокера — по сроку листа",
    ),
    (
        "perimeter_external_path",
        "наружный путь до TLS-периметра `tbot.rusiksoft.ru`: DNS, группа безопасности облака, `ufw` "
        "и цепочка, которую видит чужой клиент. Строка `perimeter_cert` этого входа мерит срок "
        "того листа, который раздаёт этой машине её же прокси (`ADR-036`); наружную половину "
        "доказывают ежедневный проб `.github/workflows/perimeter-tls.yml` с чужой машины и "
        "приёмка `docs/acceptance/tls-edge.md §9`",
    ),
    (
        "container_states",
        "живость контейнеров состава и версия схемы: это смотрят `docker compose ps`, job `image` "
        "и `integrity-check` процесса `jobs` (`ADR-026`)",
    ),
    (
        "copy_schedule",
        "расписание копий-основ и оценка их возраста: планировщик на ВМ заводит только заказчик "
        "(`ADR-003`), порога «копия устарела» не задавано (`ADR-034`). Строка `backup_copies` "
        "называет возраст старейшей копии-основы числом (глубина отката), но на возраст не "
        "жалуется и расписания не имеет (`ADR-035`)",
    ),
    (
        "offsite_store_quota",
        "сколько места осталось на off-site хранилище и каков его потолок: `davfs2` (FUSE) отдаёт изнутри `16E` и пустые счётчики (`ADR-085` п. 5), а квота живёт в аккаунте хранилища — его видит только заказчик. Строка `offsite_store` меряет приём записи фактом записи и называет объём перенесённых копий числом, но потолка не знает: потолок локального носителя (`ADR-084`, 100 ГиБ) к хранилищу вне машины не относится",
    ),
    (
        "control_registry_live_schema",
        "какие отношения живого дампа видит база в эту секунду: у хостового входа нет драйвера "
        "базы и нет опубликованного порта, поэтому прямого запроса здесь быть не может. Строка "
        "`control_registry` сверяет реестр и ревизии клона с головой схемы, записанной в "
        "манифесте последней копии (`ADR-078`), а отношение за отношением спрашивает `backup.sh` "
        "в момент копии и job `миграции` в CI",
    ),
)

# Порядок строк вывода: сначала то, что определяет строгость остальных проверок (контура), затем
# секреты, доверие TLS, канал, система. Имена сверяются с `scripts/deploy_check.py` там, где
# проверка общая; имена, которые здесь значат другое, названы иначе (см. ADR-033, таблица зон).
SOCKS_PROBE_TIMEOUT_SECONDS = 5.0
# Сколько ждать рукопожатия с краем периметра: на той же машине, где поднят прокси, соединение
# локальное, и длинный тайм-аут только затягивает прогон в тот момент, когда края нет.
PERIMETER_PROBE_TIMEOUT_SECONDS = 5.0


def contour_from_environment(override: str | None) -> tuple[str, bool]:
    """Контур и флаг подтверждения — из окружения в той же грамматике, что у compose.

    `deploy/compose.prod.yaml` пишет `TBOT_CONTOUR` и `TBOT_CONFIRM_PRODUCTION`; приложение
    читает их через `Settings` (env_prefix `TBOT_`). Здесь чтение прямое: `pydantic-settings` на
    хосте нет. Значение по умолчанию — `production`, а не `sandbox`: см. правило 4 в докстринге.
    """
    contour = (override or os.environ.get("TBOT_CONTOUR") or "").strip() or "production"
    confirmation = (os.environ.get("TBOT_CONFIRM_PRODUCTION") or "").strip().lower()
    return contour, confirmation in {"1", "true", "yes", "on"}


def check_contour(contour: str, confirmed: bool) -> tuple[CheckResult, str]:
    """Вердикт по контуру и уровень строгости для остальных проверок этого входа."""
    if contour not in deploy_policy.CONTOUR_NAMES:
        return (
            CheckResult(
                "contour",
                False,
                f"контур {contour!r} вне грамматики "
                f"({', '.join(deploy_policy.CONTOUR_NAMES)}) — опечатка в TBOT_CONTOUR",
            ),
            FATAL,
        )
    context = deploy_policy.GateContext(contour=contour)
    if context.production:
        if not confirmed:
            return (
                CheckResult(
                    "contour",
                    False,
                    "боевой контур без подтверждения: TBOT_CONFIRM_PRODUCTION=true "
                    "(TZ §2.4, то же правило, что у deploy_check.py)",
                ),
                FATAL,
            )
        return (
            CheckResult(
                "contour",
                True,
                "боевой контур подтверждён: требуются точные режимы прав и обязательные секреты",
            ),
            FATAL,
        )
    return (
        CheckResult(
            "contour",
            True,
            f"контур {contour}: точные режимы прав не требуются — на живой площадке должен быть "
            "production, иначе этот гейт не проверяет права файлов",
            WARN,
        ),
        WARN,
    )


def check_secret_verdicts(context: deploy_policy.GateContext) -> tuple[CheckResult, CheckResult]:
    """Разбор слотов секретов тем же кодом, что и полный гейт (`deploy_policy`)."""
    files = deploy_policy.evaluate_secret_files(context)
    shapes = deploy_policy.evaluate_secret_shapes(context)
    results: list[CheckResult] = []
    for name, verdict in (("secret_files", files), ("secret_shapes", shapes)):
        if verdict.ok:
            results.append(CheckResult(name, True, verdict.detail, verdict.note_severity or FATAL))
        else:
            results.append(CheckResult(name, False, verdict.detail, verdict.failure_severity))
    return results[0], results[1]


def check_ca_artifact(path: Path = Path(ca_policy.CA_FILE)) -> CheckResult:
    """Артефакт корня в клоне репозитория: тот ли это корень, чей отпечаток закреплён.

    Разбор X.509 здесь не исполняется (нет `cryptography`), поэтому срок действия корня в этот
    вход не входит — он в списке вне зоны видимости. То, что хост реально доверяет этому корню,
    проверяет отдельная строка `ca_trust_store`.
    """
    problems = ca_policy.check_root(path)
    if problems:
        return CheckResult("ca_artifact", False, "; ".join(problems))
    return CheckResult(
        "ca_artifact",
        True,
        f"{path}: отпечаток совпадает с закреплённым якорем scripts/ca_policy.py "
        f"({ca_policy.EXPECTED_CA_FINGERPRINT[:16]}…)",
    )


def check_ca_trust_store(bundle: Path = Path(ca_policy.CA_SYSTEM_BUNDLE)) -> CheckResult:
    """Корень НУЦ в системном наборе доверия хоста: без него краснеют и брокер, и `https` наружу.

    Полный гейт (`deploy_check.py`) проверяет артефакт репозитория и живую цепочку, но не видит
    связку дистрибутива: в контейнере образа корень кладёт `deploy/Dockerfile`. На хосте его
    ставит оператор (`docs/runbook/nucc-ca.md`), и именно здесь это видно.
    """
    if not bundle.is_file():
        return CheckResult("ca_trust_store", False, f"связка доверия `{bundle}` не найдена")
    if ca_policy.contains_fingerprint(bundle, ca_policy.EXPECTED_CA_FINGERPRINT):
        return CheckResult(
            "ca_trust_store",
            True,
            f"корень НУЦ входит в `{bundle}` (отпечаток "
            f"{ca_policy.EXPECTED_CA_FINGERPRINT[:16]}…)",
        )
    return CheckResult(
        "ca_trust_store",
        False,
        f"корня с закреплённым отпечатком нет в `{bundle}`: нужен файл "
        f"`{ca_policy.CA_IMAGE_FILE}` и `update-ca-certificates` (docs/runbook/nucc-ca.md)",
    )


def check_telegram_path(
    host: str, port: int, severity: str, timeout: float = SOCKS_PROBE_TIMEOUT_SECONDS
) -> CheckResult:
    """SOCKS-вход туннеля обязан слушать на хосте (`docs/runbook/telegram-egress-proxy.md`).

    Проверка говорит только про доступность конца: никакого трафика в канал Telegram она не
    отправляет и значений не читает. На бою отказ блокирующий: без туннеля `tgbot` не имеет пути
    к Bot API, а лимиты `TZ` §8 на канал остаются невыполнимыми.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        return CheckResult(
            "telegram_path",
            False,
            f"SOCKS {host}:{port} не отвечает: {type(exc).__name__} — туннель `tbot-tunnel` "
            "на этой машине не слушает (см. `systemctl status tbot-tunnel`)",
            severity,
        )
    return CheckResult(
        "telegram_path",
        True,
        f"SOCKS {host}:{port} отвечает: слушает хозяйский туннель, из контейнера этот адрес "
        "был бы другим контейнером",
    )


def check_database_out_of_scope() -> CheckResult:
    """Строка вместо проверки: базу с хоста видно иначе, чем её видят службы состава.

    Публикации порта наружу нет намеренно (шапка `deploy/compose.prod.yaml` п. 2: опубликованный
    Docker-портом порт доступен снаружи независимо от `ufw`), а `psycopg` на хосте нет. Оставлять
    строку «database OK» было бы обещанием: отказ базы на площадке — это просто отсутствующая
    строка в чек-листе, и выглядит она ровно так же, как «не проверялось».
    """
    reason = dict(OUT_OF_SCOPE)["database"]
    return CheckResult("database", True, f"не проверяется на хосте: {reason}", WARN)


def check_perimeter_certificate(
    context: deploy_policy.GateContext,
    host: str,
    port: int,
    sni: str | None = None,
    *,
    timeout: float = PERIMETER_PROBE_TIMEOUT_SECONDS,
    probe: Callable[..., tls_trust_probe.Outcome] | None = None,
) -> CheckResult:
    """Срок сертификата, который раздаёт этой машине её же краевой прокси (`ADR-036`, `TZ` §12.4).

    Зачем эта строка вообще появилась во втором входе. `ADR-033` оставил срок периметра вне зоны
    обоих входов прямо: «алерта `T-716` ещё нет, и проверка без алерта выглядела бы зелёной
    строкой, за которую некому отвечать». Алерт есть с этого среза — ежедневный проб имени с чужой
    машины (`perimeter-tls`), а строка входа добавляет вторую половину: «что говорит моя же машина
    перед деплоем». Разделение честное: проба с `SNI` боевого имени на локальной публикации
    отвечает на вопрос о сроке и о доверии листа, но не о DNS, группе безопасности и `ufw` — они
    названы в списке вне зоны.

    Порог срока и ярусы берёт `deploy_policy.evaluate_perimeter_cert` (число — из
    `scripts/ca_policy.py`, тот же разбор, что у листа брокера); здесь решается только вывод
    `CheckResult`. `probe` — параметром, а не вызовом внутри: служебный прогон обязан подставить
    рукопожатие с заведомо коротким листом, не подделывая дату на всей машине.

    Значение `probe` разбирается при вызове, а не в сигнатуре: значение по умолчанию, связанное на
    этапе объявления, заморозило бы конкретный объект функции, и подменить его для служебного
    прогона было бы уже нечем (тесты краснели бы не на политике, а на этой деталь).
    """
    handshake = probe or tls_trust_probe.probe
    outcome = handshake(host, port, sni=sni, timeout=timeout)
    verdict = deploy_policy.evaluate_perimeter_cert(outcome, context, sni=sni)
    if verdict.ok:
        return CheckResult(
            "perimeter_cert",
            True,
            verdict.detail,
            verdict.note_severity or FATAL,
        )
    return CheckResult("perimeter_cert", False, verdict.detail, verdict.failure_severity)


def check_kek_file(context: deploy_policy.GateContext) -> CheckResult:
    """Права файла ключей и состава каталога ключей (`T-719`, `ADR-041`, `TZ` §8.4).

    Разбор живёт в `deploy_policy.evaluate_kek_file` — тот же код у полного входа и у этого,
    поэтому «полный гейт говорит одно, а хозяйский — другое» здесь построиться не может: ровно
    тот урок, из-за которого появился `ADR-031`. Здесь решается только вывод `CheckResult`.

    Почему строка появилась именно здесь: `kek.json` лежит вне каталога секретов, его заводит
    отдельный инструмент, и до этого среза его права не сверял ни один вход (пункт `kek_file` в
    списке вне зоны). Между тем отсутствие права чтения на этом файле — не «замечание о файле», а
    нерабочие привязки TOTP у всех учётных записей: их секреты зашифрованы этим ключом, а второго
    экземпляра нет (`T-107` с ротацией и журналом не сделан).
    """
    verdict = deploy_policy.evaluate_kek_file(context)
    if verdict.ok:
        return CheckResult("kek_file", True, verdict.detail, verdict.note_severity or FATAL)
    return CheckResult("kek_file", False, verdict.detail, verdict.failure_severity)


def check_backup_copies(context: deploy_policy.GateContext) -> CheckResult:
    """Состав копий на носителе — строка того входа, который носитель видит (`ADR-035`).

    Смысл строки в том, что глубина отката равна возрасту старейшей копии-основы, а копии и
    ретенция ручные (`ADR-029` п. 35): оператор обязан видеть счёт по классам, копии без боковых
    файлов (их нельзя проверить) и нижнюю границу архива WAL до инцидента, а не в его разгар.
    Уровень решает `deploy_policy`: отсутствие носителя — отказ, неполный состав — замечание,
    порог возраста не заводится (`ADR-003`, `ADR-034`).
    """
    verdict = deploy_policy.evaluate_backup_copies(context)
    if verdict.ok:
        return CheckResult(
            "backup_copies",
            True,
            verdict.detail,
            verdict.note_severity or FATAL,
        )
    return CheckResult("backup_copies", False, verdict.detail, verdict.failure_severity)


def check_control_registry(
    context: deploy_policy.GateContext,
    registry_file: Path,
    migrations_dir: Path,
) -> CheckResult:
    """Реестр контрольных значений против головы схемы, записанной последней копией (`ADR-078`).

    Строка отвечает на вопрос, который оператор иначе узнаёт только из отказа копии: согласован
    ли реестр клона со схемой площадки. Между «клон обновлён до головы» и «миграции применены»
    `backup.sh` читает реестр новой головы против старой базы и отказывает
    (`relation "credentials" does not exist`, код `1`; замер 2026-12-04,
    `docs/acceptance/t-108-window-2026-12-04-schema-0008.md §4`). Порядок, который это запрещает,
    записан в `docs/runbook/deploy.md §2` п. 3, но машинного контроля не было, и отсутствие
    строки в чек-листе выглядело как «пара согласована».

    Уровень — `warn` и на бою, и вне его: так решил заказчик (ответ 2026-12-07, ask
    `1f659ffe-0968-44bd-8193-b119a51c03b3`, выбор `gate_row` в уровне `warn`), потому что строка
    появляется в клоне раньше, чем обкатана на реальных окнах. Перевод в `fatal` — отдельное
    решение и одна константа в политике (`CONTROL_REGISTRY_SEVERITY`), а не уровень по месту.
    Флага пропуска у строки нет: «мы не смотрели на реестр» обязано отличаться от «реестр
    согласован» (тот же приём, что у `perimeter_cert` и `backup_copies`).
    """
    verdict = deploy_policy.evaluate_control_registry(
        context,
        registry_file=registry_file,
        migrations_dir=migrations_dir,
    )
    if verdict.ok:
        return CheckResult(
            deploy_policy.CONTROL_REGISTRY_ROW,
            True,
            verdict.detail,
            verdict.note_severity or FATAL,
        )
    return CheckResult(
        deploy_policy.CONTROL_REGISTRY_ROW,
        False,
        verdict.detail,
        verdict.failure_severity,
    )


def check_offsite_store(
    context: deploy_policy.GateContext,
    store_dir: Path,
    davfs_secret_file: Path,
) -> CheckResult:
    """Состояние off-site хранилища копий (`ADR-085`).

    Строка отвечает на вопрос, на который зелёная `backup_copies` не отвечает вовсе: лежат ли
    копии **вне этой машины**. После удаления прежней ВМ (`ADR-083`, 2026-12-08) единственным
    восстанимым носителем остались шифрованные копии на диске той же площадки, и до появления
    хранилища вне машины отказ диска означал потерю данных вместе с копиями. Хранилище заведено
    и принято (пакет `49d1dc6c-49c4-4f7c-9a59-8bac1beaf0f2`), но сам факт подключения ни монтажа,
    ни записей, ни совпадения копий не гарантирует: `davfs2` поднимается automount-триггером,
    WebDAV-сервер может не отвечать, файл учётных данных — быть доступен всем, а копия на
    хранилище — расходиться с локальной.

    Флага пропуска у строки нет по той же причине, что у `backup_copies` (`ADR-035`) и
    `control_registry` (`ADR-078`): «мы не смотрели на off-site» обязано отличаться от «off-site
    в порядке».

    Уровень решает политика, и роды находок у неё разделены (поправка 1 к `ADR-085`, решение
    заказчика от 2026-12-09, ask `3a0d8e9a-ce08-4670-a5a3-2493e780a5e9`, ответ `split_levels`):

    * хранилища нет, запись не принимается, файл учётных данных читается всеми, объект хранилища
      не прочитан — предпосылка сломана (слова рода: `OFFSITE_ROW_NOT_MOUNTED`,
      `OFFSITE_ROW_NOT_WRITABLE`, `OFFSITE_ROW_UNMEASURED`), на бою блокирует;
    * двойника нет, глубина off-site тоньше локальной, на носителе открытый сегмент WAL — пробел
      ручного расписания переносов, и он остаётся замечанием (`ADR-003`: расписание заводит
      только заказчик);
    * отпечаток свежайшей копии разошёлся (`OFFSITE_ROW_CIPHER_DIFFERS`) — блокирует: копия с
      другим шифртекстом не восстанавливает базу (`ADR-029`), и отложить её проверку нельзя.

    Ёмкость хранилища строка не называет: из-под `davfs2` она не читается, и это отдельной
    строкой стоит в списке вне зоны.
    """
    verdict = deploy_policy.evaluate_offsite_store(
        context,
        store_dir=store_dir,
        davfs_secret_file=davfs_secret_file,
    )
    if verdict.ok:
        return CheckResult(
            deploy_policy.OFFSITE_ROW,
            True,
            verdict.detail,
            verdict.note_severity or FATAL,
        )
    return CheckResult(
        deploy_policy.OFFSITE_ROW,
        False,
        verdict.detail,
        verdict.failure_severity,
    )


def collect_checks(arguments: argparse.Namespace) -> tuple[list[CheckResult], str, bool]:
    """Собрать вердикты. Возвращает строки, контур и признак «контур подтверждён»."""
    contour, confirmed = contour_from_environment(arguments.contour)
    contour_result, severity = check_contour(contour, confirmed)
    context = deploy_policy.GateContext(
        contour=contour,
        secrets_dir=Path(arguments.secrets_dir),
        backup_carrier_dir=Path(arguments.carrier_dir),
        kek_file=Path(arguments.kek_file),
    )

    results: list[CheckResult] = [
        prod_bootstrap_check.check_python(),
        contour_result,
    ]
    secret_files, secret_shapes = check_secret_verdicts(context)
    results.extend([secret_files, secret_shapes])
    # Права файла ключей — сразу за каталогом секретов: у файла тот же смысл (его читает процесс
    # состава), только другой каталог и другой инструмент. Разрывать это соседство — значит
    # получить зелёный список, в котором «секреты проверили», а про KEK никто не сказал.
    results.append(check_kek_file(context))
    results.append(check_ca_artifact())
    results.append(check_ca_trust_store())
    if arguments.skip_broker:
        results.append(
            CheckResult(
                "broker_tls",
                True,
                "проверка пропущена (--skip-broker): живые точки брокера не опрашивались",
                WARN,
            )
        )
    else:
        results.append(prod_bootstrap_check.check_broker_tls())
    # Срок листа, который раздаёт этой машине её же прокси. Пропуска у строки нет по той же
    # причине, что у `backup_copies` (`ADR-035`): «мы не смотрели на периметр» неотличимо от
    # «периметр в порядке», если строку можно выключить флагом. Вне боевого контура отказ сам
    # становится замечанием — уровень решает `context.failure_severity`.
    results.append(
        check_perimeter_certificate(
            context,
            arguments.perimeter_host,
            arguments.perimeter_port,
            arguments.perimeter_sni,
        )
    )
    if arguments.skip_telegram:
        results.append(
            CheckResult(
                "telegram_path",
                True,
                "проверка пропущена (--skip-telegram): SOCKS-вход туннеля не опрашивался",
                WARN,
            )
        )
    else:
        results.append(check_telegram_path(arguments.socks_host, arguments.socks_port, severity))

    chronyd, chrony_unit = prod_bootstrap_check.check_chrony()
    results.extend(
        [
            chronyd,
            chrony_unit,
            prod_bootstrap_check.check_clock_offset(arguments.chrony_tracking),
        ]
    )
    results.append(prod_bootstrap_check.check_swap())
    results.append(prod_bootstrap_check.check_swap_in_fstab())
    results.append(prod_bootstrap_check.check_swappiness())
    results.append(prod_bootstrap_check.check_resources())
    # Состав копий — в конце: он не меняет строгости остальных проверок, но обязан быть виден
    # строкой. Зелёный список этого входа без него читался бы как «про копий тоже спрашивали».
    results.append(check_backup_copies(context))
    # Реестр контрольных значений — сразу за составом копий: у строк общий носитель (манифесты
    # копий) и общий смысл — «копия, которую вы сейчас снимете, измерима».
    results.append(
        check_control_registry(context, arguments.registry_file, arguments.migrations_dir)
    )
    # Off-site хранилище — сразу за реестром
    # копий: у строк общий носитель (те же
    # копии) и общий смысл — «копию можно
    # восстановить». Разница в том, что
    # эта строка спрашивает, лежит ли
    # копия вне машины (`ADR-085`); флага пропуска
    # у нее нет.
    results.append(
        check_offsite_store(context, arguments.offsite_dir, arguments.davfs_secrets_file)
    )
    results.append(check_database_out_of_scope())
    return results, contour, confirmed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="хозяйский гейт готовности площадки без зависимостей приложения (ADR-033)"
    )
    parser.add_argument(
        "--contour",
        choices=deploy_policy.CONTOUR_NAMES,
        default=None,
        help="контур; по умолчанию — значение TBOT_CONTOUR, а при нём тоже пусто — production",
    )
    parser.add_argument(
        "--secrets-dir",
        type=Path,
        default=deploy_policy.PRODUCTION_SECRETS_DIR,
        help="каталог файлов секретов площадки (по умолчанию — тот же путь, что у настроек)",
    )
    parser.add_argument(
        "--carrier-dir",
        type=Path,
        default=deploy_policy.PRODUCTION_BACKUP_CARRIER_DIR,
        help="корень носителя копий (тот же путь, что у `TBOT_BACKUP_DIR` в deploy/backup/*.sh): "
        "строка `backup_copies` докладывает состав копий (ADR-035)",
    )
    parser.add_argument(
        "--kek-file",
        type=Path,
        default=deploy_policy.KEK_FILE_PATH,
        help="файл ключей KEK (тот же путь, что у `Settings.kek_file` и у "
        "deploy/vps/keys_setup.py; каталог ключей берётся из него, а строка `kek_file` сверяет "
        "права файла, режим каталога и лишние имена — ADR-041)",
    )
    parser.add_argument(
        "--offsite-dir",
        type=Path,
        default=deploy_policy.OFFSITE_MOUNT_DIR,
        help="точка монтажа off-site хранилища "
        "копий (`/mnt/offsite` из `/etc/fstab` и "
        "`docs/runbook/offsite-store.md`; путь держит "
        "`deploy_policy.OFFSITE_MOUNT_DIR`, и переносчик "
        "пишет в тот же каталог — "
        "строка `offsite_store` докладывает "
        "покрытие и свежие хэши (`ADR-085`)",
    )
    parser.add_argument(
        "--davfs-secrets-file",
        type=Path,
        default=deploy_policy.DAVFS_SECRETS_FILE,
        help="файл учётных данных `davfs2` "
        "(норма прав — `deploy_policy.DAVFS_SECRETS_MODE`). "
        "Файл вне каталога секретов "
        "состава, потому что его читает "
        "хозяин по монтажу, а не контейнер; "
        "содержимое не читается ни при "
        "каком исходе — мерятся "
        "`lstat`-метаданные, как у файла "
        "ключей по `ADR-041`",
    )
    parser.add_argument(
        "--registry-file",
        type=Path,
        default=deploy_policy.CONTROL_REGISTRY_FILE,
        help="реестр контрольных запросов клона (тот же файл, который читает `backup.sh`; "
        "строка `control_registry` сверяет его с головой схемы по последней копии — ADR-078)",
    )
    parser.add_argument(
        "--migrations-dir",
        type=Path,
        default=deploy_policy.CONTROL_MIGRATIONS_DIR,
        help="каталог файлов ревизий клона: из него считается голова цепочки для строки "
        "`control_registry` (ADR-078); разбор — общий с инструментом окна (`update_window`)",
    )
    parser.add_argument(
        "--socks-host",
        default=deploy_policy.DEFAULT_SOCKS_HOST,
        help="хост SOCKS-входа туннеля (значение настроек по умолчанию)",
    )
    parser.add_argument(
        "--socks-port",
        type=int,
        default=deploy_policy.DEFAULT_SOCKS_PORT,
        help="порт SOCKS-входа туннеля (значение настроек по умолчанию)",
    )
    parser.add_argument(
        "--perimeter-host",
        default=deploy_policy.PERIMETER_PROBE_HOST,
        help="куда мерить TLS-рукопожатие периметра с этой машины (по умолчанию — локальная "
        f"публикация {deploy_policy.PERIMETER_PROBE_HOST}: наружный путь входит в зону входа)",
    )
    parser.add_argument(
        "--perimeter-port",
        type=int,
        default=deploy_policy.PERIMETER_PORT,
        help="порт TLS периметра (тот же, что публикует deploy/compose.prod.yaml)",
    )
    parser.add_argument(
        "--perimeter-sni",
        default=deploy_policy.PERIMETER_HOSTNAME,
        help="имя в рукопожатии и в проверке подстановки: боевое имя периметра из "
        "deploy/caddy/Caddyfile (его же мерит ежедневный проб `perimeter-tls`)",
    )
    parser.add_argument(
        "--chrony-tracking",
        type=Path,
        default=None,
        help="снимок вывода `chronyc tracking` для замера смещения часов (порог TZ — 2 с)",
    )
    parser.add_argument(
        "--skip-broker",
        action="store_true",
        help="не обращаться к точкам брокера (офлайн-прогон; в выводе — замечание)",
    )
    parser.add_argument(
        "--skip-telegram",
        action="store_true",
        help="не опрашивать SOCKS-вход туннеля (офлайн-прогон и репетиции без канала; в выводе — "
        "замечание, а не зелёная строка)",
    )
    parser.add_argument("--json", action="store_true", help="машинный вывод для протокола")
    arguments = parser.parse_args(argv)

    results, contour, confirmed = collect_checks(arguments)
    blocking = [item for item in results if not item.ok and item.severity == FATAL]

    if arguments.json:
        print(
            json.dumps(
                {
                    "gate": "deploy_check_host",
                    "contour": contour,
                    "production_confirmed": confirmed,
                    "passed": not blocking,
                    "checks": [
                        {
                            "name": item.name,
                            "ok": item.ok,
                            "severity": item.severity,
                            "detail": item.detail,
                        }
                        for item in results
                    ],
                    "out_of_scope": [
                        {"name": name, "reason": reason} for name, reason in OUT_OF_SCOPE
                    ],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"хозяйский гейт площадки (контур {contour}); зависимости приложения не используются")
        for item in results:
            mark = "OK  " if item.ok else ("FAIL" if item.severity == FATAL else "WARN")
            print(f"  [{mark}] {item.name:<22} {item.detail}")
        if blocking:
            print(f"\nитог: не пройдено {len(blocking)} блокирующих проверок — запуск блокируется")
        else:
            print("\nитог: блокирующих замечаний нет")
        print("вне зоны видимости этого входа (не проверять его зелёным списком):")
        for name, reason in OUT_OF_SCOPE:
            print(f"  - {name}: {reason}")
    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
