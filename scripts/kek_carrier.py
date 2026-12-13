#!/usr/bin/env python3
"""Офлайн-копия файла ключей KEK: шифрование до выхода с машины и проверка поднятия
(`ADR-096`, позиция `docs/HANDOFF.md §4` п. 22, приём шифрования `ADR-029`, норма прав
источника — разбор гейта `ADR-041`).

Модуль отвечает на один вопрос: **существует ли вне боевой машины шифрованная копия `kek.json`,
которую можно поднять, и это ровно тот же файл.** До этого среза ответа на вопрос не существовало:
после выключения прежней машины у ключа ровно один физический носитель (`ADR-083`), и ни одна
программа копий его не резервирует: переносчик `scripts/offsite_carrier.py` держит закрытую
границу «ключи не читаются» (`ADR-085` п. 2, ответ заказчика `keys_offline_only`), и это правильно.
Без KEK восстановление базы не поднимает привязки 2FA и секреты `credentials` (`ADR-014`,
`ADR-043`) — дамп базы при этом остаётся целым, и именно это делает позицию отдельным срезом,
а не хвостом `T-702`.

Основание — решение заказчика от 2026-12-12 (пакет `30838030-e0ee-461e-9c82-8f21e66bae20`,
ответ «сделать сейчас, не откладывая до окна обновления»). Предпосылки решения, вшитые в код:

* **шифрование — до появления файла вне машины**: открытый `kek.json` не записывается никуда,
  кроме того места, где он уже лежит. Открытый ключевой материал проходит только по конвейеру
  в память `gpg` — тот же приём, что у `deploy/backup/backup.sh` («открытый дамп на диск не
  попадает вообще», `ADR-029` п. 3);
* **`gpg --symmetric --cipher-algo AES256`, фраза только через `--passphrase-file`** (приём
  `ADR-029`): значение фразы не попадает ни в argv (видно в `ps`), ни в stdout/stderr, ни в git,
  ни в журнал CI (`ADR-019`, «красное правило» `TZ` §8.4);
`subprocess` в модуле — осознанная позиция, а не небрежность: пять подавлений bandit
(`B404`×1 и `B603`×4) — единственные подавления среза, разрешённые **решением заказчика**
от 2026-12-13 (ask `4d1586c0-7198-4d01-85f7-867c69af9a3f`, ответ `allow_nosec_19`); база
подавлений переснята с 14 на 19 (`ADR-096` поправка 1, инвентаризация
`docs/acceptance/m0-quality.md §2`, п. 15–19). Вызовы идут со `shell=False`, argv — закрытые
списки этого же модуля, путь исполняемого — абсолютный из `shutil.which` (тот же приём, что у
`scripts/{dev,deploy_check}.py`, чьи четыре `nosec` держат базу с `T-004`); замечание `B607`
(частичный путь) не подавлено, а исключено самой формой вызова.

* **фраза расшифровки живёт только вне боевой машины**: файл фразы существует только внутри
  временного каталога прогона (`O_CREAT|O_EXCL`, режим `0600`), обнуляется и снимается до выхода
  из программы; на носителе копии лежат только шифртекст, чек-сумма и манифест.

Три инструмента одного модуля:

* `--tool copy` — создаёт тройку `kek-<метка>.{gpg,sha256,meta}` в названном аргументом
  каталоге: проверяет источник разбором `deploy_policy.evaluate_kek_file` (тем же, что у гейта
  `ADR-041` — второго набора норм срез не заводил), шифрует конвейером в `gpg`, тут же исполняет
  **круговую сверку** (расшифровать записанный шифртекст и сверить отпечаток и размер с
  прочитанным источником — приём `backup.sh`: кривой набор байтов обнаруживается на месте, а не
  в день восстановления), публикует тройку и перечитывает её с финального места;
* `--tool verify` — свёрка **тремя независимыми счётами** шифртекста: отпечаток из `.sha256`,
  отпечаток из `.meta` и отпечаток, перечитанный с самого файла; плюс сверка размера из манифеста
  с фактическим размером и имени `artifact` с именем файла. Ключей и фразы этот инструмент не
  требует вовсе: зелёный ответ отвечает за целостность носимого комплекта, а не за возможность
  поднять;
* `--tool lift` — **проверка поднятия**: расшифровывает названную копию и сверяет отпечаток и
  размер с манифестом, не записывая открытый файл нигде (отпечаток считается из конвейера).
  Поднятие исполняется только над копией, прошедшей свёрку: расшифровывать шифртекст, чья
  целостность не сверена, — значит смешивать «носитель испорчен» и «фраза не та», а оператору
  по этим двум словам нужны разные действия.

Чего этот модуль сознательно не делает (границы держат проверки
`tests/contract/test_kek_carrier_contract.py`, а не комментарий):

* **не записывает открытый ключевой материал никуда.** У вызова `gpg --decrypt` нет `--output`:
  открытый поток идёт только в счётчик отпечатка. Фактическое восстановление на площадке —
  ручная процедура `docs/runbook/kek-offsite-copy.md` §5, потому что записать `kek.json` на место
  — это операция над состоянием машины, а не над копией;
* **ничего не удаляет.** Ни на носителе, ни в выходном каталоге (чужие и лишние имена
  докладываются и не трогаются — приём `ADR-085`), ни в каталоге ключей;
* **не планирует переносы.** Расписание заводит только заказчик (`ADR-003`); копия делается
  человеком после создания или смены ключа (`docs/runbook/kek-keys.md §8`);
* **не пишет открытый файл во временный каталог даже на секунду.** Временный каталог прогона
  содержит только шифртекст до переноса, файл фразы и домашний каталог `gpg`;
* **не трогает носитель резервных копий базы и не читает `backup_key`.** Выходной каталог внутри
  `/var/backups/tbot` отказывает отдельным словом: копия, лежащая на той же машине, не является
  офлайн-копией. Комплект восстановления состоит из двух частей — дампа (`ADR-029`) и KEK, —
  и каждая имеет своего переносчика и своего носителя;
* **норма прав источника меряется фактом платформы.** На платформе без POSIX-бит разбор политик
  честно докладывает `KEK_UNMEASURED` и не блокирует прогон — ровно как у гейта (`ADR-041`);
  это названная ветвь, а не ослабление: на площадке биты есть.

`verify` и `lift` исполняются и на машине разработчика, и на носителе вне машины: предпосылки у
них — только файлы тройки. Инструмент `copy` на боевом пути требует root — как `keys_setup.py`
и гейт `ADR-041`: файл читает владелец, а не любой процесс.

Фраза копируется в файл фразы **без завершающего перевода строки**, и в обе стороны файл
пишется одним и тем же писателем: идентичность байтов файла фразы — часть круговой сверки.
Затирание нулями перед снятием — лучшая попытка: журналирование файловой системы остаётся за
зоной модуля, и это названная граница `ADR-096`, а не обещание стирания.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404 — argv ниже: фиксированные списки, бинарники из shutil.which, `shell` не используется (ADR-096 поправка 1: пять nosec разрешены решением заказчика 2026-12-13, база подавлений переснята 14 → 19)
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, TextIO, cast

import deploy_policy
from backup_catalog import EXIT_ALERT, EXIT_OK, EXIT_UNEXPECTED, EXIT_USAGE

# ─── коды возврата: закрытый набор {0,2,3,4}, общий с программами носителей копий ─────────────
# `1` занят `scripts/audit_verify.py`, пятого кода нет (`ADR-029` п. 8). Отображение «вердикт →
# код» заперто контрактом `tests/contract/test_kek_carrier_contract.py`.

# ─── инструменты ──────────────────────────────────────────────────────────────────────────────

TOOL_COPY: Final = "copy"
TOOL_VERIFY: Final = "verify"
TOOL_LIFT: Final = "lift"
TOOLS: Final[tuple[str, ...]] = (TOOL_COPY, TOOL_VERIFY, TOOL_LIFT)

# ─── форма тройки копии ───────────────────────────────────────────────────────────────────────

#: Схема манифеста. Читатель принимает только её; прежней (несуществующей) формы нет, и новая
#: не читается молча — её отвергает разбор (приём закрытой формы записи `ADR-080`).
META_VERSION: Final = "kek-copy/1"

#: Закрытый набор ключей манифеста. Лишнее имя — тоже отказ: манифест, в котором завёлся ключ,
#: о котором читатель не знает, читается как «значение есть, а где — неизвестно».
META_KEYS: Final[tuple[str, ...]] = (
    "meta_version",
    "artifact",
    "created_utc",
    "source_path",
    "source_bytes",
    "source_sha256",
    "cipher_bytes",
    "cipher_sha256",
    "gpg_cipher_algo",
    "gpg_version",
    "key_format_version",
    "key_active_version",
    "key_versions",
)

#: Имя копии: `kek-<ГГГГММДД>Т<ЧЧММСС>Z`. Возраст копии — по метке в имени, а не по `mtime`
#: (приём `ADR-035`: перенос и копирование ломают `mtime`, метка имени не ломается).
NAME_STAMP_RE: Final = re.compile(r"^kek-(\d{8}T\d{6}Z)$")
CIPHER_SUFFIX: Final = ".gpg"
SHA_SUFFIX: Final = ".sha256"
META_SUFFIX: Final = ".meta"
TRIPLET_SUFFIXES: Final[tuple[str, ...]] = (CIPHER_SUFFIX, SHA_SUFFIX, META_SUFFIX)

#: Чек-сумма совместима с `sha256sum -c`: `<hex><два пробела><имя файла>` (`ADR-029` п. 14).
SHA_LINE_RE: Final = re.compile(r"^([0-9a-f]{64})  (\S+)$")
DIGEST_RE: Final = re.compile(r"^[0-9a-f]{64}$")

# ─── вердикты: закрытые перечни по инструментам, пересечения запрещены ──────────────────────

KEK_COPY_OK: Final = "KEK_COPY_OK"
KEK_COPY_REFUSED: Final = "KEK_COPY_REFUSED"
KEK_COPY_UNMEASURED: Final = "KEK_COPY_UNMEASURED"
COPY_VERDICTS: Final[tuple[str, ...]] = (KEK_COPY_OK, KEK_COPY_REFUSED, KEK_COPY_UNMEASURED)

KEK_TRIPLET_OK: Final = "KEK_TRIPLET_OK"
KEK_TRIPLET_BROKEN: Final = "KEK_TRIPLET_BROKEN"
KEK_TRIPLET_UNMEASURED: Final = "KEK_TRIPLET_UNMEASURED"
VERIFY_VERDICTS: Final[tuple[str, ...]] = (
    KEK_TRIPLET_OK,
    KEK_TRIPLET_BROKEN,
    KEK_TRIPLET_UNMEASURED,
)

KEK_LIFT_MATCHED: Final = "KEK_LIFT_MATCHED"
KEK_LIFT_DIFFERS: Final = "KEK_LIFT_DIFFERS"
KEK_LIFT_REFUSED: Final = "KEK_LIFT_REFUSED"
KEK_LIFT_UNMEASURED: Final = "KEK_LIFT_UNMEASURED"
LIFT_VERDICTS: Final[tuple[str, ...]] = (
    KEK_LIFT_MATCHED,
    KEK_LIFT_DIFFERS,
    KEK_LIFT_REFUSED,
    KEK_LIFT_UNMEASURED,
)

ALL_VERDICTS: Final[tuple[str, ...]] = COPY_VERDICTS + VERIFY_VERDICTS + LIFT_VERDICTS

# ─── слова отказов: каждая ветвь названа различимым словом (снятый текст красит CI) ───────────

#: Отказ выходного каталога — до любой записи и до любого чтения. Порядок проверок — часть
#: правила: оператор обязан получить то слово, которое описывает его случай.
DIR_NOT_CREATED: Final = "каталог_не_создан"
DIR_NOT_DIRECTORY: Final = "не_каталог"
DIR_IS_SYMLINK: Final = "симлинк_каталога"
DIR_INSIDE_CLONE: Final = "внутри_клона"
DIR_INSIDE_KEYS: Final = "внутри_каталога_ключей"
DIR_INSIDE_SECRETS: Final = "внутри_каталога_секретов"
DIR_OVER_COPY_CARRIER: Final = "поверх_перечня_копий"
DIR_REFUSAL_WORDS: Final[tuple[str, ...]] = (
    DIR_NOT_CREATED,
    DIR_NOT_DIRECTORY,
    DIR_IS_SYMLINK,
    DIR_INSIDE_CLONE,
    DIR_INSIDE_KEYS,
    DIR_INSIDE_SECRETS,
    DIR_OVER_COPY_CARRIER,
)

#: Отказы источника до шифрования. Слово про права всегда идёт в паре с токеном `KEK_*`
#: из разбора политик — второго набора норм у среза нет.
SRC_UNREADABLE: Final = "источник_не_читается"
SRC_DOCUMENT_BROKEN: Final = "документ_источника_не_разбирается"
SRC_TOO_LARGE: Final = "источник_больше_границы"
SRC_KEK_DEFECT: Final = "права_источника_с_дефектом"
SRC_REFUSAL_WORDS: Final[tuple[str, ...]] = (
    SRC_UNREADABLE,
    SRC_DOCUMENT_BROKEN,
    SRC_TOO_LARGE,
    SRC_KEK_DEFECT,
)

#: Отказы фразы до дочернего процесса.
PHRASE_EMPTY: Final = "фраза_пуста"
PHRASE_TOO_LONG: Final = "фраза_длиннее_границы"
PHRASE_MISMATCH: Final = "фразы_не_совпали"
PHRASE_STDIN_UNREADABLE: Final = "stdin_не_читается"
PHRASE_REFUSAL_WORDS: Final[tuple[str, ...]] = (
    PHRASE_EMPTY,
    PHRASE_TOO_LONG,
    PHRASE_MISMATCH,
    PHRASE_STDIN_UNREADABLE,
)

#: Отказы и несовершившиеся замеры самого прогона переноса.
GPG_MISSING: Final = "gpg_не_найден"
COPY_EXISTS: Final = "копия_с_таким_именем_уже_есть"
ENCRYPT_FAILED: Final = "шифрование_не_состоялось"
CIPHER_EMPTY: Final = "шифртекст_пуст"
ROUNDTRIP_DIFFERS: Final = "круговая_сверка_разошлась"
PUBLISH_FAILED: Final = "публикация_не_состоялась"
PUBLISH_NOT_MATCHED: Final = "опубликованная_копия_не_сверилась"

#: Слова красноты свёрки: три счёта шифртекста, размер, имя из манифеста, спутники, формы.
NAME_FORM_BROKEN: Final = "имя_не_по_грамматике"
COMPANION_MISSING: Final = "сопутствующий_файл_отсутствует"
COMPANION_UNREADABLE: Final = "сопутствующий_файл_не_читается"
CIPHER_UNREADABLE: Final = "шифртекст_не_читается"
SHA_FORM_BROKEN: Final = "чек_сумма_не_по_форме"
SHA_DIFFERS: Final = "чек_сумма_разошлась"
META_UNREADABLE: Final = "манифест_не_читается"
META_FORM_BROKEN: Final = "манифест_не_разбирается"
META_CIPHER_SHA_DIFFERS: Final = "отпечаток_манифеста_с_файлом_разошёлся"
META_BYTES_DIFFERS: Final = "размер_манифеста_с_файлом_разошёлся"
META_ARTIFACT_DIFFERS: Final = "имя_из_манифеста_с_файлом_разошлось"

#: Слова поднятия: фраза отделена от несовершившегося расшифрования и от расхождения.
LIFT_NOT_NAMED: Final = "поднятие_не_названо"
LIFT_NOT_VERIFIED: Final = "копия_не_сверена"
LIFT_PHRASE_REJECTED: Final = "фраза_отклонена"
LIFT_DECRYPT_FAILED: Final = "расшифрование_не_состоялось"
LIFT_DIGEST_DIFFERS: Final = "отпечаток_поднятия_разошёлся"
LIFT_SIZE_DIFFERS: Final = "размер_поднятия_разошёлся"

#: Подписи отказа `gpg`, по которым фраза отделена от прочего несовершившегося прохода.
#: Смешать «фраза не та» с «расшифрование не состоялось» — значит соврать оператору о причине:
#: у этих двух слов разные действия (первая — к записи фразы, второе — к состоянию прогона).
PHRASE_FAILURE_MARKS: Final[tuple[str, ...]] = (
    "bad passphrase",
    "missing passphrase",
    "bad session key",
)

# ─── границы ──────────────────────────────────────────────────────────────────────────────────

#: Максимальная длина фразы, принимаемой программой: выше разумного выбора оператора, ниже
#: случайного «скормили весь файл». Меряется на самой границе пробой.
PHRASE_MAX_CHARS: Final = 256

#: Граница размера документа KEK: инструмент читает источник целиком, и без границы читатель
#: уткнулся бы в память машины (или в `/dev/zero`). Эталонный документ одной версии — десятки
#: байт; граница на три порядка выше эталона. Меряется на самой границе пробой.
SOURCE_MAX_BYTES: Final = 1_048_576

#: Кусок счёта отпечатка из конвейера. На вердикт не влияет; без куска открытый поток
#: пришлось бы накапливать в памяти целиком.
HASH_CHUNK_BYTES: Final = 65_536

GPG_CIPHER_ALGO: Final = "AES256"
TEMP_PREFIX: Final = ".kek-carrier-"

#: Потолок ожидания снятия `gpg-agent`: сигнал «kill» асинхронный, а вешать прогон
#: бесконечным ожиданием нельзя — на зависший агент прогон обязан отказать, а не стоять.
GPG_WAIT_SECONDS: Final = 15.0


class CarrierRefusal(Exception):
    """Отказ, названный словом из закрытого перечня; в тексте нет ни ключей, ни фразы."""

    def __init__(self, word: str, detail: str = "") -> None:
        super().__init__(word if not detail else f"{word}: {detail}")
        self.word = word
        self.detail = detail


@dataclass
class DecryptOutcome:
    """Исход расшифрования: поднятые (отпечаток, размер) либо причина несовершившегося прохода."""

    lifted: tuple[str, int] | None
    stderr_text: str


def now_utc() -> datetime:
    return datetime.now(UTC)


def format_stamp(moment: datetime) -> str:
    return f"kek-{moment.strftime('%Y%m%dT%H%M%SZ')}"


def parse_stamp(name: str) -> datetime | None:
    match = NAME_STAMP_RE.match(name)
    if match is None:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        # цифровая форма пройдена, а календарной даты нет (месяц 13, час 25): это тоже
        # «не по грамматике копии», а не авария читателя — иначе одна опечатка в имени
        # роняет программу исключением вместо слова отказа
        return None


def triplet_paths(directory: Path, stamp_name: str) -> tuple[Path, Path, Path]:
    return (
        directory / f"{stamp_name}{CIPHER_SUFFIX}",
        directory / f"{stamp_name}{SHA_SUFFIX}",
        directory / f"{stamp_name}{META_SUFFIX}",
    )


def discover_stamps(directory: Path) -> tuple[list[str], list[str]]:
    """Перечень копий каталога и перечень чужих имён.

    Копией считается метка `kek-<метка>`, у которой на диске есть хотя бы один файл тройки:
    неполная тройка попадёт в разбор красной строкой свёрки (`сопутствующий_файл_отсутствует`),
    а не исчезнет молча. Чужое имя только докладывается и не трогается (приём `ADR-085`).
    """
    stamps: set[str] = set()
    foreign: set[str] = set()
    for item in sorted(directory.iterdir()):
        if item.name.startswith(TEMP_PREFIX):
            continue
        if not item.is_file():
            foreign.add(item.name)
            continue
        base = ""
        for suffix in TRIPLET_SUFFIXES:
            if item.name.endswith(suffix):
                base = item.name[: -len(suffix)]
                break
        if base and parse_stamp(base) is not None:
            stamps.add(base)
        else:
            foreign.add(item.name)
    return sorted(stamps), sorted(foreign)


def check_out_dir(directory: Path) -> None:
    """Закрытый перечень отказов выходного каталога — до любой записи и до любого чтения.

    Отказ выходного каталога — защита четырёх границ разом: рабочее дерево git (публичная поверхность,
    `ADR-019`), каталог ключей (лишнее имя рядом с `kek.json` гейт `ADR-041` законно считает
    находкой `KEK_EXTRA`), каталог секретов (его набор замкнут `secrets-setup.sh`) и носитель
    копий базы (копия на той же машине не является офлайн-копией — `ADR-096`).
    """
    if not directory.exists():
        raise CarrierRefusal(DIR_NOT_CREATED, f"{directory} не существует — его создаёт оператор")
    if directory.is_symlink():
        raise CarrierRefusal(
            DIR_IS_SYMLINK,
            f"{directory} — симлинк; копия обязана лечь в названный каталог, а не туда, куда указывает ссылка",
        )
    if not directory.is_dir():
        raise CarrierRefusal(DIR_NOT_DIRECTORY, f"{directory} — не каталог")
    resolved = directory.resolve()
    clone_root = deploy_policy.CLONE_ROOT.resolve()
    if resolved == clone_root or clone_root in resolved.parents:
        raise CarrierRefusal(
            DIR_INSIDE_CLONE,
            f"{resolved} лежит внутри клона {clone_root}: шифртекст ключа не должен попадать "
            "в рабочее дерево git (ADR-019 — публичная поверхность)",
        )
    keys_dir = deploy_policy.KEK_KEYS_DIR.resolve()
    if resolved == keys_dir or keys_dir in resolved.parents:
        raise CarrierRefusal(
            DIR_INSIDE_KEYS,
            f"{resolved} — каталог ключей или его часть: лишнее имя рядом с "
            f"{deploy_policy.KEK_FILE_NAME} гейт ADR-041 законно считает находкой KEK_EXTRA",
        )
    secrets_dir = deploy_policy.PRODUCTION_SECRETS_DIR.resolve()
    if resolved == secrets_dir or secrets_dir in resolved.parents:
        raise CarrierRefusal(
            DIR_INSIDE_SECRETS,
            f"{resolved} — каталог секретов площадки: его набор замкнут secrets-setup.sh, "
            "носимая копия ключа — не секрет состава",
        )
    carrier = deploy_policy.PRODUCTION_BACKUP_CARRIER_DIR.resolve()
    if resolved == carrier or carrier in resolved.parents:
        raise CarrierRefusal(
            DIR_OVER_COPY_CARRIER,
            f"{resolved} лежит внутри носителя копий базы {carrier}: копия, лежащая на той же "
            "машине, офлайн-копией не является (ADR-096, docs/runbook/kek-offsite-copy.md §3)",
        )


def read_source(path: Path) -> bytes:
    if path.stat().st_size > SOURCE_MAX_BYTES:
        raise CarrierRefusal(SRC_TOO_LARGE, f"{path}: больше {SOURCE_MAX_BYTES} байт")
    try:
        return path.read_bytes()
    except OSError as error:
        raise CarrierRefusal(SRC_UNREADABLE, f"{path}: {error.__class__.__name__}") from error


def parse_key_document(data: bytes) -> tuple[int, int, list[int]]:
    """Метаданные документа KEK: номер формата, активная версия, перечень версий ключей.

    Разбор структурный, а не валидационный: форму документа валидирует `keys_setup.py` и модуль
    приложения (`ADR-014` п. 5), а копия обязана идентифицировать себя для оператора — версиями,
    не значением. Значения ключей функция не возвращает и ни в какой ветке не печатает.
    """
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CarrierRefusal(
            SRC_DOCUMENT_BROKEN, f"{error.__class__.__name__}: документ источника не является JSON"
        ) from error
    if not isinstance(document, dict):
        raise CarrierRefusal(SRC_DOCUMENT_BROKEN, "документ источника — не отображение")
    format_version = document.get("format_version")
    active_version = document.get("active_version")
    keys = document.get("keys")
    if (
        not isinstance(format_version, int)
        or isinstance(format_version, bool)
        or not isinstance(active_version, int)
        or isinstance(active_version, bool)
        or not isinstance(keys, list)
        or not keys
    ):
        raise CarrierRefusal(
            SRC_DOCUMENT_BROKEN,
            "в документе источника нет полей format_version/active_version/keys[]",
        )
    versions: list[int] = []
    for entry in keys:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("version"), int)
            or isinstance(entry.get("version"), bool)
        ):
            raise CarrierRefusal(SRC_DOCUMENT_BROKEN, "в keys[] есть запись без числовой версии")
        versions.append(int(entry["version"]))
    return format_version, active_version, sorted(versions)


def read_phrase(*, confirm: bool) -> str:
    """Фраза: из терминала — скрытым вводом (при `confirm` — дважды), из канала — одной строкой.

    Значение не печатается ни в одной ветке и не попадает в тексты отказов: отказ называет
    только слово границы (`фраза_пуста`, `фраза_длиннее_границы`, `фразы_не_совпали`).
    """
    first = _read_phrase_line("Кодовая фраза копии KEK: ")
    if confirm:
        second = _read_phrase_line("Повторите кодовую фразу: ")
        if first != second:
            raise CarrierRefusal(PHRASE_MISMATCH)
    return first


def _read_phrase_line(prompt: str) -> str:
    if sys.stdin.isatty():
        try:
            line = getpass.getpass(prompt)
        except (EOFError, OSError) as error:
            raise CarrierRefusal(PHRASE_STDIN_UNREADABLE, error.__class__.__name__) from error
    else:
        try:
            raw = sys.stdin.readline()
        except OSError as error:
            raise CarrierRefusal(PHRASE_STDIN_UNREADABLE, error.__class__.__name__) from error
        if raw == "":
            raise CarrierRefusal(PHRASE_STDIN_UNREADABLE, "канал закрыт до строки фразы")
        line = raw.rstrip("\r\n")
    if line == "":
        raise CarrierRefusal(PHRASE_EMPTY)
    if len(line) > PHRASE_MAX_CHARS:
        raise CarrierRefusal(PHRASE_TOO_LONG, f"граница {PHRASE_MAX_CHARS} знаков")
    return line


def gpg_binary() -> str | None:
    return shutil.which("gpg")


def gpg_version(binary: str) -> str:
    completed = subprocess.run(  # nosec B603 — абсолютный путь из shutil.which, аргументы фиксированы
        [binary, "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    first_line = (completed.stdout or "").splitlines()
    return str(first_line[0]) if first_line else "gpg (версия не прочитана)"


class GpgKit:
    """Временный каталог прогона: домашний каталог `gpg` и файл фразы.

    Файл фразы создаётся `O_CREAT|O_EXCL` с режимом `0600` и **обязан** быть снят: сначала
    затиранием нулями, затем `unlink` (лучшая попытка: журналирование файловой системы — за
    зоной модуля, это названная граница `ADR-096`). Байты файла фразы не содержат завершающего
    перевода строки, и в обе стороны файл пишет один и тот же код: идентичность байтов — часть
    круговой сверки.

    Ключевое: в argv `gpg` не попадает НИ ОДИН абсолютный путь. Домашний каталог — сам
    временный каталог прогона (`--homedir .`), файл фразы называется относительным именем,
    шифртекст приходит и уходит трубой, а рабочий каталог процесса выставляется явно. Это не
    косметика: нативный `python` передаёт виндовый путь как есть, а `gpg` из git-bash
    (msys-сборка) считает такой аргумент относительным и приклеивает к корню своего окружения
    — `keyblock resource ... pubring.kbx: No such file or directory`; та же ловушка в форме
    с прямым слешем, у msys POSIX-семантика абсолютности (замер 2026-12-13). Относительные
    имена плюс `cwd` одинаково работают на Linux, в msys-сборке и у нативного GnuPG.

    Второй измеренный запрет: домашний каталог прогона заводится **в системном временном
    каталоге**, а не внутри каталога носителя. `gpg-agent` создаёт сокет `S.gpg-agent`
    внутри домашнего каталога, а длина пути сокета ограничена (~108 знаков в msys и в
    Linux AF_UNIX): при домашнем каталоге `носитель/.kek-carrier-X/.kek-carrier-Y` из
    временного каталога pytest путь выходил 107 знаков (работает) и 117 знаков
    (`gpg: error running 'gpg-agent': exit status 2`) — замер dev-машины 2026-12-13; на
    CI Linux тот же предел сломал бы круговую сверку. Файлы тройки при этом пишутся
    **в каталог носителя** атомарной парой «`.part` + `os.replace`»: между томом
    `/var/backups/tbot` и системным `/tmp` переименование межраздельное и отказывает
    (`EXDEV`), поэтому разделение двух мест — следствие физики, а не аккуратности.
    """

    def __init__(self, parent: Path | None, binary: str, phrase: str) -> None:
        self.binary = binary
        self.home = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX, dir=parent))
        self.phrase_file = self.home / "phrase"
        descriptor = os.open(self.phrase_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(phrase)

    def base_command(self) -> list[str]:
        """Один носитель общего набора флагов `gpg` для обеих операций (`copy` и `lift`).

        `--passphrase-file`, а не `--passphrase`: значение не видно в `ps` (приём `ADR-029`).
        `--homedir` на временном каталоге: чужой `~/.gnupg` трогать нельзя, а без него `gpg`
        заведёт каталог ключей в домашней папке вызывающего (замер в комментарии `backup.sh`).
        `--batch --no-tty --pinentry-mode loopback`: без последнего `gpg` в неинтерактивном
        прогоне встаёт в ожидание фразы вместо отказа (замер 2026-11-30: тайм-аут job'а вместо
        красноты хуже красноты).
        """
        return [
            self.binary,
            "--batch",
            "--no-tty",
            "--lock-never",
            "--homedir",
            ".",
            "--pinentry-mode",
            "loopback",
            "--passphrase-file",
            self.phrase_file.name,
        ]

    def shred_phrase(self) -> None:
        with contextlib.suppress(OSError), self.phrase_file.open("r+b") as handle:
            handle.write(b"\0" * self.phrase_file.stat().st_size)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            self.phrase_file.unlink()

    def dispose(self) -> None:
        self.shred_phrase()
        # агента снимаем до удаления домашней папки: оставшийся живой агент с уже
        # удалённым homedir — мусор между прогонами (на Windows он ещё и переживает
        # снятие каталога), а снимать агента после rmtree уже нечем — путь homedir
        # потерян (замеры dev-машины 2026-12-13)
        self._kill_agent()
        shutil.rmtree(self.home, ignore_errors=True)

    def _kill_agent(self) -> None:
        gpgconf = shutil.which("gpgconf")
        if gpgconf is None:
            return
        with (
            contextlib.suppress(OSError),
            subprocess.Popen(  # nosec B603 — абсолютный путь из shutil.which, аргументы фиксированы
                [gpgconf, "--homedir", ".", "--kill", "gpg-agent"],
                cwd=self.home,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as process,
        ):
            process.wait(timeout=GPG_WAIT_SECONDS)


def hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            total = 0
            while True:
                chunk = handle.read(HASH_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                digest.update(chunk)
    except OSError as error:
        raise CarrierRefusal(CIPHER_UNREADABLE, f"{path}: {error.__class__.__name__}") from error
    return digest.hexdigest(), total


def decrypt_outcome(kit: GpgKit, cipher_bytes: bytes) -> DecryptOutcome:
    """Отпечаток и размер поднятого потока; открытый файл нигде не появляется.

    Шифртекст подаётся на stdin, у вызова `--decrypt` нет ни файла-аргумента, ни `--output`:
    открытый поток существует только в трубе, из которой его читает счётчик отпечатка. Шире
    гарантии это делает и в другую сторону: `gpg` за прогон не создаёт файлов вне домашнего
    каталога вовсе. При этом круговая сверка поднимает ровно те байты, которые легли на диск:
    шифртекст для неё перечитывается с записанного файла, а не берётся из памяти шифрования.
    """
    process = subprocess.Popen(  # nosec B603 — base_command: абсолютный путь из shutil.which, argv фиксирован
        [*kit.base_command(), "--decrypt"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=kit.home,
    )
    if process.stdout is None or process.stderr is None or process.stdin is None:
        return DecryptOutcome(lifted=None, stderr_text="каналы gpg не созданы")
    digest = hashlib.sha256()
    total = 0
    try:
        process.stdin.write(cipher_bytes)
        process.stdin.close()
        while True:
            chunk = process.stdout.read(HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    finally:
        process.stdout.close()
    with process.stderr:
        stderr_text = process.stderr.read().decode("utf-8", errors="replace")
    code = process.wait()
    if code != 0:
        return DecryptOutcome(lifted=None, stderr_text=stderr_text)
    return DecryptOutcome(lifted=(digest.hexdigest(), total), stderr_text=stderr_text)


def stderr_is_phrase_failure(stderr_text: str) -> bool:
    lowered = stderr_text.lower()
    return any(mark in lowered for mark in PHRASE_FAILURE_MARKS)


def read_file_bytes(path: Path) -> bytes:
    """Чтение байтов файла носителя с отказом слова `шифртекст_не_читается`."""
    try:
        return path.read_bytes()
    except OSError as error:
        raise CarrierRefusal(
            CIPHER_UNREADABLE, f"{path.name}: {error.__class__.__name__}"
        ) from error


def write_bytes_atomic(path: Path, payload: bytes) -> None:
    """Шифртекст пишется временным файлом в том же каталоге и `os.replace` (приём `ADR-029`).

    Именно этот писатель кладёт шифртекст на диск: `gpg` вызывается без `--output`, и широкое
    обещание «открытый материал нигде не появляется» усиливается до «ни один открытый файл не
    создавался даже во временном каталоге».
    """
    temporary = path.with_name(f"{TEMP_PREFIX}write-{path.name}")
    with temporary.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def write_text_atomic(path: Path, text: str) -> None:
    """Запись через временный файл в том же каталоге и `os.replace` (приёмы `ADR-029`/`ADR-089`).

    `newline="\\n"` обязателен: байты спутников читает сверка, и на машине с иной конвенцией
    переводов открытая строка дала бы CRLF — расхождение байтов, посчитанных в разных местах
    (находка писателя манифеста `ADR-089`).
    """
    temporary = path.with_name(f"{TEMP_PREFIX}write-{path.name}")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def parse_sha_sidecar(path: Path) -> tuple[str, str]:
    """Разбор строки `<hex64><два пробела><имя>`; иначе — отказ словом формы."""
    try:
        with path.open("r", encoding="utf-8", newline="") as handle:
            text = handle.read()
    except OSError as error:
        raise CarrierRefusal(
            COMPANION_UNREADABLE, f"{path.name}: {error.__class__.__name__}"
        ) from error
    lines = [line for line in text.split("\n") if line != ""]
    if len(lines) != 1:
        raise CarrierRefusal(SHA_FORM_BROKEN, f"{path.name}: строк {len(lines)}, нужна одна")
    match = SHA_LINE_RE.match(lines[0])
    if match is None:
        raise CarrierRefusal(SHA_FORM_BROKEN, f"{path.name}: строка не по форме sha256sum")
    return match.group(1), match.group(2)


def read_manifest(path: Path) -> dict[str, object]:
    """Разбор манифеста с закрытым набором ключей: лишнее имя — отказ, снятое — тоже."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise CarrierRefusal(META_UNREADABLE, f"{path.name}: {error.__class__.__name__}") from error
    except json.JSONDecodeError as error:
        raise CarrierRefusal(
            META_FORM_BROKEN, f"{path.name}: {error.__class__.__name__}"
        ) from error
    if not isinstance(data, dict):
        raise CarrierRefusal(META_FORM_BROKEN, f"{path.name}: манифест — не отображение")
    keys = set(data)
    missing = [key for key in META_KEYS if key not in keys]
    extra = sorted(key for key in keys if key not in META_KEYS)
    if missing or extra:
        raise CarrierRefusal(META_FORM_BROKEN, f"{path.name}: не хватает {missing}; лишние {extra}")
    if data["meta_version"] != META_VERSION:
        raise CarrierRefusal(
            META_FORM_BROKEN,
            f"{path.name}: meta_version {data['meta_version']!r}, нужна {META_VERSION!r}",
        )
    for key in ("source_bytes", "cipher_bytes"):
        if (
            not isinstance(data[key], int)
            or isinstance(data[key], bool)
            or cast(int, data[key]) < 0
        ):
            raise CarrierRefusal(META_FORM_BROKEN, f"{path.name}: {key} — не целое ≥ 0")
    for key in ("source_sha256", "cipher_sha256"):
        if not isinstance(data[key], str) or not DIGEST_RE.match(cast(str, data[key])):
            raise CarrierRefusal(META_FORM_BROKEN, f"{path.name}: {key} — не hex64")
    if not isinstance(data["artifact"], str) or not isinstance(data["source_path"], str):
        raise CarrierRefusal(META_FORM_BROKEN, f"{path.name}: artifact/source_path — не строки")
    versions = data["key_versions"]
    if not isinstance(versions, list) or not all(
        isinstance(item, int) and not isinstance(item, bool) for item in versions
    ):
        raise CarrierRefusal(META_FORM_BROKEN, f"{path.name}: key_versions — не перечень целых")
    return data


def posix_bits_exposed() -> bool:
    """Факт носителя: выставляет ли эта платформа POSIX-биты прав (приём `ADR-085` поправка 2)."""
    return os.name == "posix"


# ─── свёрка тройки ────────────────────────────────────────────────────────────────────────────


def verify_one(directory: Path, stamp: str) -> tuple[str, str]:
    """Одна копия: три счёта шифртекста, размер и имя из манифеста.

    Возвращает пару `(KEK_TRIPLET_OK | KEK_TRIPLET_BROKEN, деталь)`. Слово `KEK_TRIPLET_UNMEASURED`
    здесь не появляется: у вызванной без предпосылок метки есть полный набор имён — иначе
    красноту называет `сопутствующий_файл_отсутствует`.
    """
    cipher, sha_file, meta_file = triplet_paths(directory, stamp)
    for path in (cipher, sha_file, meta_file):
        if not path.is_file():
            return KEK_TRIPLET_BROKEN, f"{COMPANION_MISSING}: нет {path.name}"
    try:
        sidecar_hex, sidecar_name = parse_sha_sidecar(sha_file)
    except CarrierRefusal as refusal:
        return KEK_TRIPLET_BROKEN, _refusal_text(refusal)
    try:
        manifest = read_manifest(meta_file)
    except CarrierRefusal as refusal:
        return KEK_TRIPLET_BROKEN, _refusal_text(refusal)
    if sidecar_name != cipher.name or manifest["artifact"] != cipher.name:
        return KEK_TRIPLET_BROKEN, (
            f"{META_ARTIFACT_DIFFERS}: чек-сумма или манифест называют другое имя файла"
        )
    try:
        cipher_hex, cipher_bytes = hash_file(cipher)
    except CarrierRefusal as refusal:
        return KEK_TRIPLET_BROKEN, _refusal_text(refusal)
    findings: list[str] = []
    if cipher_hex != sidecar_hex:
        findings.append(f"{SHA_DIFFERS}: отпечаток файла и отпечаток из {sha_file.name}")
    if cipher_hex != str(manifest["cipher_sha256"]):
        findings.append(
            f"{META_CIPHER_SHA_DIFFERS}: отпечаток файла и отпечаток из {meta_file.name}"
        )
    if cipher_bytes != int(cast(int, manifest["cipher_bytes"])):
        findings.append(
            f"{META_BYTES_DIFFERS}: файл {cipher_bytes} байт, манифест — {manifest['cipher_bytes']}"
        )
    if findings:
        return KEK_TRIPLET_BROKEN, "; ".join(findings)
    return KEK_TRIPLET_OK, f"три счёта шифртекста совпали; {cipher_bytes} байт"


def _refusal_text(refusal: CarrierRefusal) -> str:
    return refusal.word + (f": {refusal.detail}" if refusal.detail else "")


# ─── инструменты ──────────────────────────────────────────────────────────────────────────────


def run_verify(directory: Path, name: str | None, report: TextIO) -> tuple[str, int]:
    """Свёрка тройки тремя независимыми счётами шифртекста; фразы и ключей не требует."""
    check_out_dir(directory)
    stamps, foreign = discover_stamps(directory)
    if name is not None:
        if parse_stamp(name) is None:
            raise CarrierRefusal(NAME_FORM_BROKEN, f"имя {name!r} не по грамматике копии")
        if name not in stamps:
            report.write(f"kek-copy {name}: полного набора имён в {directory} нет\n")
            report.write(
                f"ИТОГ verify: {KEK_TRIPLET_UNMEASURED}; названная копия не найдена; код {EXIT_USAGE}\n"
            )
            return KEK_TRIPLET_UNMEASURED, EXIT_USAGE
        stamps = [name]
    if not stamps:
        report.write(f"kek-copy: в {directory} нет ни одной копии по грамматике\n")
        report.write(f"ИТОГ verify: {KEK_TRIPLET_UNMEASURED}; копий: 0; код {EXIT_USAGE}\n")
        return KEK_TRIPLET_UNMEASURED, EXIT_USAGE
    broken = 0
    for stamp in stamps:
        verdict, detail = verify_one(directory, stamp)
        if verdict != KEK_TRIPLET_OK:
            broken += 1
        report.write(f"kek-copy {stamp}: {verdict}; {detail}\n")
    if foreign:
        shown = ", ".join(foreign[:5])
        report.write(
            f"kek-copy: чужих имён в каталоге {len(foreign)} ({shown}{' …' if len(foreign) > 5 else ''});"
            " они не трогаются\n"
        )
    if broken:
        report.write(f"ИТОГ verify: {KEK_TRIPLET_BROKEN}; копий: {len(stamps)}; код {EXIT_ALERT}\n")
        return KEK_TRIPLET_BROKEN, EXIT_ALERT
    report.write(f"ИТОГ verify: {KEK_TRIPLET_OK}; копий: {len(stamps)}; код {EXIT_OK}\n")
    return KEK_TRIPLET_OK, EXIT_OK


def run_copy(
    directory: Path,
    source: Path,
    *,
    expect_owner_any: bool,
    report: TextIO,
) -> tuple[str, int]:
    check_out_dir(directory)
    context = deploy_policy.GateContext(
        contour=(
            deploy_policy.CONTOUR_SANDBOX if expect_owner_any else deploy_policy.CONTOUR_PRODUCTION
        ),
        kek_file=source,
    )
    verdict = deploy_policy.evaluate_kek_file(context)
    if not verdict.ok:
        report.write(
            f"kek-copy: {SRC_KEK_DEFECT}; разбор политик: {verdict.detail}; "
            "чинится deploy/vps/keys_setup.py --remed (права, значения не трогаются)\n"
        )
        report.write(f"ИТОГ copy: {KEK_COPY_REFUSED}; код {EXIT_ALERT}\n")
        return KEK_COPY_REFUSED, EXIT_ALERT
    if deploy_policy.KEK_UNMEASURED in verdict.detail:
        report.write(f"kek-copy: находка: {verdict.detail}\n")
    try:
        data = read_source(source)
    except CarrierRefusal as refusal:
        report.write(f"kek-copy: {_refusal_text(refusal)}\n")
        report.write(f"ИТОГ copy: {KEK_COPY_REFUSED}; код {EXIT_ALERT}\n")
        return KEK_COPY_REFUSED, EXIT_ALERT
    try:
        format_version, active_version, versions = parse_key_document(data)
    except CarrierRefusal as refusal:
        report.write(f"kek-copy: {_refusal_text(refusal)}\n")
        report.write(f"ИТОГ copy: {KEK_COPY_REFUSED}; код {EXIT_ALERT}\n")
        return KEK_COPY_REFUSED, EXIT_ALERT
    try:
        phrase = read_phrase(confirm=True)
    except CarrierRefusal as refusal:
        report.write(f"kek-copy: {_refusal_text(refusal)}\n")
        report.write(f"ИТОГ copy: {KEK_COPY_REFUSED}; код {EXIT_USAGE}\n")
        return KEK_COPY_REFUSED, EXIT_USAGE
    binary = gpg_binary()
    if binary is None:
        report.write(
            f"kek-copy: {GPG_MISSING}: штатный gpg не найден в PATH; на площадке он есть — "
            "его же использует deploy/backup/backup.sh\n"
        )
        report.write(f"ИТОГ copy: {KEK_COPY_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
        return KEK_COPY_UNMEASURED, EXIT_UNEXPECTED

    moment = now_utc()
    stamp = format_stamp(moment)
    final_paths = triplet_paths(directory, stamp)
    if any(path.exists() for path in final_paths):
        report.write(f"kek-copy: {COPY_EXISTS}: {stamp}\n")
        report.write(f"ИТОГ copy: {KEK_COPY_REFUSED}; код {EXIT_ALERT}\n")
        return KEK_COPY_REFUSED, EXIT_ALERT

    part_paths = [directory / f"{stamp}{suffix}.part" for suffix in TRIPLET_SUFFIXES]
    try:
        kit = GpgKit(None, binary, phrase)
        try:
            cipher_part, sha_part, meta_part = part_paths
            encryption = subprocess.run(  # nosec B603 — base_command: абсолютный путь из shutil.which, argv фиксирован
                [
                    *kit.base_command(),
                    "--symmetric",
                    f"--cipher-algo={GPG_CIPHER_ALGO}",
                    "-",
                ],
                input=data,
                capture_output=True,
                check=False,
                cwd=kit.home,
            )
            cipher_bytes = encryption.stdout if isinstance(encryption.stdout, bytes) else b""
            if encryption.returncode != 0:
                stderr_bytes = encryption.stderr if isinstance(encryption.stderr, bytes) else b""
                report.write(
                    f"kek-copy: {ENCRYPT_FAILED}: gpg код {encryption.returncode}: "
                    f"{_safe_gpg_note(stderr_bytes.decode('utf-8', errors='replace'))}\n"
                )
                report.write(f"ИТОГ copy: {KEK_COPY_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
                return KEK_COPY_UNMEASURED, EXIT_UNEXPECTED
            if cipher_bytes == b"":
                report.write(
                    f"kek-copy: {ENCRYPT_FAILED}: gpg вернул пустой шифртекст при коде 0\n"
                )
                report.write(f"ИТОГ copy: {KEK_COPY_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
                return KEK_COPY_UNMEASURED, EXIT_UNEXPECTED
            write_bytes_atomic(cipher_part, cipher_bytes)
            # отпечаток считается с записанного файла, а не из памяти шифрования
            cipher_hex, cipher_count = hash_file(cipher_part)
            if cipher_count == 0:
                report.write(f"kek-copy: {CIPHER_EMPTY}: шифртекст {cipher_part.name} пуст\n")
                report.write(f"ИТОГ copy: {KEK_COPY_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
                return KEK_COPY_UNMEASURED, EXIT_UNEXPECTED
            # Круговая сверка на месте: расшифровать записанный шифртекст и сверить с
            # прочитанным источником. Приём `backup.sh`: кривой набор байтов обнаруживается
            # сейчас, а не в день восстановления (`ADR-029` п. 3).
            source_hex = hashlib.sha256(data).hexdigest()
            roundtrip = decrypt_outcome(kit, read_file_bytes(cipher_part))
            if (
                roundtrip.lifted is None
                or roundtrip.lifted[0] != source_hex
                or roundtrip.lifted[1] != len(data)
            ):
                report.write(
                    f"kek-copy: {ROUNDTRIP_DIFFERS}: расшифрованный шифртекст не совпал с "
                    "прочитанным источником — копия не опубликована\n"
                )
                report.write(f"ИТОГ copy: {KEK_COPY_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
                return KEK_COPY_UNMEASURED, EXIT_UNEXPECTED
            manifest: dict[str, object] = {
                "meta_version": META_VERSION,
                "artifact": f"{stamp}{CIPHER_SUFFIX}",
                "created_utc": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source_path": str(source),
                "source_bytes": len(data),
                "source_sha256": source_hex,
                "cipher_bytes": cipher_count,
                "cipher_sha256": cipher_hex,
                "gpg_cipher_algo": GPG_CIPHER_ALGO,
                "gpg_version": gpg_version(binary),
                "key_format_version": format_version,
                "key_active_version": active_version,
                "key_versions": versions,
            }
            write_text_atomic(sha_part, f"{cipher_hex}  {stamp}{CIPHER_SUFFIX}\n")
            write_text_atomic(
                meta_part,
                json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
            )
            for path in final_paths:
                if path.exists():
                    report.write(
                        f"kek-copy: {COPY_EXISTS}: {path.name} появилось во время прогона\n"
                    )
                    report.write(f"ИТОГ copy: {KEK_COPY_REFUSED}; код {EXIT_ALERT}\n")
                    return KEK_COPY_REFUSED, EXIT_ALERT
            published = 0
            try:
                for part, suffix in zip(part_paths, TRIPLET_SUFFIXES, strict=True):
                    part.replace(directory / f"{stamp}{suffix}")
                    published += 1
            except OSError as error:
                report.write(
                    f"kek-copy: {PUBLISH_FAILED}: {error.__class__.__name__}; перенесено файлов: "
                    f"{published} из {len(TRIPLET_SUFFIXES)}; незавершённый набор докладывается "
                    "красной строкой verify и не дописывается задним числом\n"
                )
                report.write(f"ИТОГ copy: {KEK_COPY_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
                return KEK_COPY_UNMEASURED, EXIT_UNEXPECTED
            if posix_bits_exposed():
                with contextlib.suppress(OSError):
                    final_paths[0].chmod(0o600)
            published_verdict, published_detail = verify_one(directory, stamp)
            if published_verdict != KEK_TRIPLET_OK:
                report.write(
                    f"kek-copy: {PUBLISH_NOT_MATCHED}: тройка перенесена, но сверить её с "
                    f"финального места не удалось: {published_detail}\n"
                )
                report.write(f"ИТОГ copy: {KEK_COPY_REFUSED}; код {EXIT_ALERT}\n")
                return KEK_COPY_REFUSED, EXIT_ALERT
            total_copies, foreign = discover_stamps(directory)
            report.write(
                f"kek-copy {stamp}: {KEK_COPY_OK}: {stamp}{CIPHER_SUFFIX} ({cipher_count} байт); "
                f"алгоритм {GPG_CIPHER_ALGO}; {gpg_version(binary)}\n"
            )
            report.write(
                f"kek-copy: документ KEK: формат {format_version}, активная версия "
                f"{active_version}, версии ключей {versions} (значения не читаются)\n"
            )
            report.write(
                f"kek-copy: копий в каталоге теперь {len(total_copies)}; чужих имён "
                f"{len(foreign)}; комплект обязан быть вынесен с машины "
                "(docs/runbook/kek-offsite-copy.md §3)\n"
            )
            report.write(f"ИТОГ copy: {KEK_COPY_OK}; код {EXIT_OK}\n")
            return KEK_COPY_OK, EXIT_OK
        finally:
            kit.dispose()
    finally:
        for part in part_paths:
            with contextlib.suppress(OSError):
                part.unlink()


def run_lift(directory: Path, name: str | None, report: TextIO) -> tuple[str, int]:
    check_out_dir(directory)
    stamps, _ = discover_stamps(directory)
    if name is None:
        if not stamps:
            report.write(f"kek-copy: в {directory} нет ни одной копии по грамматике\n")
            report.write(f"ИТОГ lift: {KEK_LIFT_UNMEASURED}; копий: 0; код {EXIT_USAGE}\n")
            return KEK_LIFT_UNMEASURED, EXIT_USAGE
        if len(stamps) > 1:
            report.write(
                f"kek-copy: {LIFT_NOT_NAMED}: в каталоге {len(stamps)} копий — нужна одна, "
                f"названная аргументом --name ({', '.join(stamps)})\n"
            )
            report.write(f"ИТОГ lift: {KEK_LIFT_REFUSED}; копий: {len(stamps)}; код {EXIT_USAGE}\n")
            return KEK_LIFT_REFUSED, EXIT_USAGE
        stamp = stamps[0]
    else:
        if parse_stamp(name) is None:
            raise CarrierRefusal(NAME_FORM_BROKEN, f"имя {name!r} не по грамматике копии")
        if name not in stamps:
            report.write(f"kek-copy: копии {name!r} нет в {directory} (ни одного файла тройки)\n")
            report.write(
                f"ИТОГ lift: {KEK_LIFT_UNMEASURED}; названная копия не найдена; код {EXIT_USAGE}\n"
            )
            return KEK_LIFT_UNMEASURED, EXIT_USAGE
        stamp = name

    verify_verdict, verify_detail = verify_one(directory, stamp)
    if verify_verdict != KEK_TRIPLET_OK:
        report.write(f"kek-copy: {LIFT_NOT_VERIFIED}: {stamp}: {verify_detail}\n")
        report.write(f"ИТОГ lift: {KEK_LIFT_REFUSED}; код {EXIT_ALERT}\n")
        return KEK_LIFT_REFUSED, EXIT_ALERT

    try:
        phrase = read_phrase(confirm=False)
    except CarrierRefusal as refusal:
        report.write(f"kek-copy: {_refusal_text(refusal)}\n")
        report.write(f"ИТОГ lift: {KEK_LIFT_REFUSED}; код {EXIT_USAGE}\n")
        return KEK_LIFT_REFUSED, EXIT_USAGE
    binary = gpg_binary()
    if binary is None:
        report.write(f"kek-copy: {GPG_MISSING}\n")
        report.write(f"ИТОГ lift: {KEK_LIFT_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
        return KEK_LIFT_UNMEASURED, EXIT_UNEXPECTED

    cipher, _, meta_file = triplet_paths(directory, stamp)
    manifest = read_manifest(meta_file)
    cipher_payload = read_file_bytes(cipher)
    kit = GpgKit(None, binary, phrase)
    try:
        outcome = decrypt_outcome(kit, cipher_payload)
    finally:
        kit.dispose()
    if outcome.lifted is None:
        if stderr_is_phrase_failure(outcome.stderr_text):
            report.write(
                f"kek-copy {stamp}: {LIFT_PHRASE_REJECTED}: gpg отверг фразу; целостность "
                "шифртекста сверена до поднятия — значит дело во фразе, а не в носителе\n"
            )
            report.write(f"ИТОГ lift: {KEK_LIFT_REFUSED}; код {EXIT_ALERT}\n")
            return KEK_LIFT_REFUSED, EXIT_ALERT
        report.write(f"kek-copy {stamp}: {LIFT_DECRYPT_FAILED}\n")
        report.write(f"ИТОГ lift: {KEK_LIFT_UNMEASURED}; код {EXIT_UNEXPECTED}\n")
        return KEK_LIFT_UNMEASURED, EXIT_UNEXPECTED
    findings: list[str] = []
    if outcome.lifted[0] != str(manifest["source_sha256"]):
        findings.append(LIFT_DIGEST_DIFFERS)
    if outcome.lifted[1] != int(cast(int, manifest["source_bytes"])):
        findings.append(LIFT_SIZE_DIFFERS)
    if findings:
        report.write(
            f"kek-copy {stamp}: {KEK_LIFT_DIFFERS}: {'; '.join(findings)}; поднято "
            f"{outcome.lifted[1]} байт, манифест — {manifest['source_bytes']}\n"
        )
        report.write(f"ИТОГ lift: {KEK_LIFT_DIFFERS}; код {EXIT_ALERT}\n")
        return KEK_LIFT_DIFFERS, EXIT_ALERT
    report.write(
        f"kek-copy {stamp}: {KEK_LIFT_MATCHED}: поднято {outcome.lifted[1]} байт; отпечаток и "
        "размер совпали с манифестом; открытый файл нигде не записан\n"
    )
    report.write(f"ИТОГ lift: {KEK_LIFT_MATCHED}; код {EXIT_OK}\n")
    return KEK_LIFT_MATCHED, EXIT_OK


def _safe_gpg_note(text: str) -> str:
    """Строка `gpg` для доклада: первая непустая строка stderr, срезанная до разумной длины.

    Фразу `gpg` в stderr не пишет (он читает её из файла), поэтому перенос строки ошибки безопасен.
    """
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:300]
    return "пустой stderr"


# ─── вход программы ───────────────────────────────────────────────────────────────────────────

#: Слово отказа для несовершившейся предпосылки каждого инструмента: «копия не создана»,
#: «свёрка не исполнена» и «поднятие не исполнено» — разные утверждения, второй общей позиции
#: у них нет.
REFUSAL_VERDICT_BY_TOOL: Final[dict[str, str]] = {
    TOOL_COPY: KEK_COPY_REFUSED,
    TOOL_VERIFY: KEK_TRIPLET_UNMEASURED,
    TOOL_LIFT: KEK_LIFT_REFUSED,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kek_carrier.py",
        description=(
            "Офлайн-копия файла ключей KEK вне боевой машины: шифрование до выхода с машины "
            "и проверка поднятия (ADR-096)."
        ),
    )
    parser.add_argument("--tool", required=True, choices=TOOLS, help="инструмент прогона")
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="каталог тройки копии; для copy — будущий носитель; закрытый перечень отказов — "
        "docs/runbook/kek-offsite-copy.md §3",
    )
    parser.add_argument(
        "--kek-file",
        type=Path,
        default=deploy_policy.KEK_FILE_PATH,
        help="файл ключей; по умолчанию — путь из TZ §8.4, он же норма гейта ADR-041",
    )
    parser.add_argument(
        "--expect-owner",
        choices=("any",),
        default=None,
        help="отменить требование владельца 0:10001 для прогонов не по боевому пути (тот же "
        "флаг, что у deploy/vps/keys_setup.py); мировые биты по-прежнему запрещены",
    )
    parser.add_argument(
        "--name",
        default=None,
        help="метка копии (kek-<метка>) для verify/lift; для lift без аргумента — ровно одна "
        "копия в каталоге",
    )
    return parser


def main(argv: list[str] | None = None, *, report: TextIO | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    stream: TextIO = report if report is not None else sys.stdout
    directory: Path = args.out_dir
    tool: str = str(args.tool)
    try:
        if tool == TOOL_COPY:
            verdict, code = run_copy(
                directory,
                cast(Path, args.kek_file),
                expect_owner_any=args.expect_owner is not None,
                report=stream,
            )
        elif tool == TOOL_VERIFY:
            verdict, code = run_verify(directory, args.name, report=stream)
        else:
            verdict, code = run_lift(directory, args.name, report=stream)
    except CarrierRefusal as refusal:
        verdict = REFUSAL_VERDICT_BY_TOOL[tool]
        code = (
            EXIT_USAGE
            if refusal.word in DIR_REFUSAL_WORDS + PHRASE_REFUSAL_WORDS + (NAME_FORM_BROKEN,)
            else EXIT_ALERT
        )
        stream.write(f"kek-copy: {_refusal_text(refusal)}\n")
        stream.write(f"ИТОГ {tool}: {verdict}; код {code}\n")
        return code
    if verdict not in ALL_VERDICTS:
        stream.write(
            f"ИТОГ {tool}: вердикт {verdict!r} вне закрытого перечня; код {EXIT_UNEXPECTED}\n"
        )
        return EXIT_UNEXPECTED
    return code


if __name__ == "__main__":
    sys.exit(main())
