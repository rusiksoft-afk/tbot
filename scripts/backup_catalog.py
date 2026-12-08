#!/usr/bin/env python3
"""Каталог копий: имена, манифесты, контрольные запросы и ретенция дампов и копий-основ
(TZ §14.10, `ADR-002`, `ADR-029`, `T-702` R1/R2b).

Модуль — единый источник истины про содержимое носителя `/var/backups/tbot`: какую копию считать
ежедневной, как называется копия-основа `pg_basebackup`, что записано в манифестах, какие копии
удаляет ретенция и **до какой позиции нельзя убирать архив WAL** (границу задаёт копия-основа,
`ADR-029` пп. 24–29). Оркестраторы `deploy/backup/backup.sh`, `deploy/backup/base-backup.sh` и
`scripts/wal_catalog.py` имена не вычисляют и файлы не выбирают — они спрашивают здесь. Причина ровно
та же, что с `scripts/ca_policy.py`: значение или правило, продублированные в двух местах, расходятся
при первой же правке, а расхождение здесь означает «удалили не ту копию» или «вырезали WAL, который
нужен оставшейся копии».

Модуль исполняется **штатным `python3` хоста площадки** (замер 2026-11-30: Python 3.12.3) и потому не
импортирует `packages.*` и не тянет `_bootstrap`: зависимостей приложения на хосте нет, состав
работает в контейнерах. Отсюда второе следствие — здесь нет `subprocess` (уровень подавлений 14,
добавлять `nosec` запрещено): вся работа с процессами остаётся в shell-оркестраторе.

Три решения, закреплённые явно:

* **контрактный набор копий не вырезается никогда.** `ADR-002` п. 3 и TZ §14.10 дают глубину
  «3 ежедневных + 2 еженедельных + 3 pre-deploy» и потолок 100 ГиБ (`ADR-002` п. 4 в редакции `ADR-084`). Порог не означает «удалить что
  попало, лишь бы влезло»: сначала снимаются сверхквотные копии (то, что принесли ручные прогоны),
  затем старейшие еженедельные сверх одной, и только если этого не хватило — включается алерт
  `CAP_EXCEEDED` с кодом возврата 3. Молча съесть диск или молча остаться без глубокой копии —
  одинаковый отказ, поэтому вердикт обязан быть слышен (`ADR-002` «Последствия»);
* **имена вне грамматики не удаляются.** Каталог может содержать чужие файлы (ручную выгрузку,
  временный архив учёения): политика знает свой формат имени и чужое не трогает, а симлинки
  не удаляет вовсе — «удалить по симлинку» значит удалить цель вне каталога;
* **копия проверяется до того, как ей что-то восстанавливать.** `--tool verify` сверяет тройку
  файлов, шифртекст с манифестом и перечень контрольных значений с реестром. Вердикт
  `COPY_UNUSABLE` отдаётся кодом 3: «шифртекст лежит» и «шифртекст тот» — разные утверждения, а
  проверка восстановления (`ADR-029` п. 12) без этой границы отличала бы подделку от неудачного
  восстановления;
* **контрольные запросы — реестр, а не догадка верификатора** (`deploy/backup/control_queries.toml`).
  Значения снимаются в момент дампа (одной пачкой в одном имплицитном транзакте — все запросы видят
  один снимок) и пишутся в манифест. Реестр делит проверки на `hard` (структура схемы и отпечатки
  неизменяемых колонок: расхождение = дамп не тот или восстановлен криво) и `advisory` (счётчики и
  головы журналов: между дампом и снятием значений между записями могли войти законные строки).
  Без этого различия `restore-verify` валил бы прогон из-за одной записи, появившейся на секунду
  позже дампа, а «уронить проверку» — худший из доступных исходов (`docs/HANDOFF.md §1.61` п. 6).
* **порог наблюдения за ростом носителя — наблюдение, а не право удалять** (`ADR-034`,
  `T-702` хвост `R2c`). `--tool observe` измеряет `dumps` + `bases` + `wal` против того же потолка
  100 ГиБ и выносит ярус: ниже 60 % — `ARCHIVE_OK`, 60–80 % — `ARCHIVE_WARN`, выше 80 % —
  `ARCHIVE_CRITICAL` (числа — решение заказчика от 2026-12-01, ask
  `282a1fdc-1284-4ef7-8b65-e3f2bbaae998`; при потолке 100 ГиБ это 60 ГиБ и 80 ГиБ). Если часть
  совокупности не измерена, вердикта о коридоре нет вовсе — `ARCHIVE_PARTIAL`: зелёный ответ о
  части носителя неотличим от зелёного ответа о носителе. Право выбирать файлы остаётся у ретенции
  копий и у границы копии-основы: попытка «вписаться в потолок», вырезав сегменты не ниже границы,
  удалила бы WAL, нужный оставшейся копии (`ADR-029` п. 23). Коды возврата при этом не
  раздвигаются: предупреждение отвечает 0, критический ярус — 3 (`ADR-029` п. 8).
* **состав копий называется числами без порога возраста** (`ADR-035`, `T-702` хвост `R2c`).
  `--tool copies` отвечает на другой вопрос — не «сколько занято», а «что лежит»: сколько копий
  каждого класса против контрактной глубины 3+2+3 и двух копий-основ, когда снята свежайшая,
  сколько копий без боковых файлов (их нельзя проверить), сколько имён вне грамматики и симлинков,
  и до какой позиции архива WAL хватает хранимых копий-основ (`wal_boundary` — та же функция, которую
  спрашивает уборка архива). Ярусы: `COPIES_OK`, `COPIES_INCOMPLETE`, `COPIES_MISSING`,
  `COPIES_UNMEASURED`; коды — те же 0 (неполный состав — предупреждение ручной схемы) и 3
  (копий нет вовсе / состава не видно), `2` за отсутствующий корень. Порога «копия устарела» здесь
  нет сознательно: расписание копий-основ заводит только заказчик (`ADR-003`), и число без
  расписания было бы числом из воздуха (`ADR-034`). Сводка ничего не удаляет и не пишет.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, TextIO

# ─── коды возврата ───────────────────────────────────────────────────────────────────────────

EXIT_OK: Final = 0
#: `1` занят семантикой «найдено нарушение» у `scripts/audit_verify.py`. Здесь он не используется
#: намеренно: один и тот же код, читаемый в двух инструментах по-разному, — это будущая ошибка
#: оператора («единица была — значит, нарушения?» «нет, это алерт потолка»).
EXIT_USAGE: Final = 2
#: Вердикт вынесен, но требует действия: контрактный набор не покрывает потолок носителя.
EXIT_ALERT: Final = 3
EXIT_UNEXPECTED: Final = 4

# ─── классы копий и глубина хранения (TZ §14.10, ADR-002 п. 3) ───────────────────────────────

KIND_DAILY: Final = "daily"
KIND_WEEKLY: Final = "weekly"
KIND_PRE_DEPLOY: Final = "pre-deploy"
KINDS: Final[tuple[str, ...]] = (KIND_DAILY, KIND_WEEKLY, KIND_PRE_DEPLOY)

#: Глубина по каждому классу. Числа — цитата из контракта, а не настройка: менять их может только
#: новое решение заказчика (TZ §15.5 «изменение политики ретенции»).
KEEP_BY_KIND: Final[dict[str, int]] = {
    KIND_DAILY: 3,
    KIND_WEEKLY: 2,
    KIND_PRE_DEPLOY: 3,
}
#: Нижняя граница яруса еженедельных при потолке: контракт требует двух, но третьим sacrificial
#: слоем TZ §14.10 называет именно их. Последняя еженедельная не удаляется: с неё начинается
#: любая точка восстановления дальше трёх дней, и «стало свободнее, но восстанавливать нечем» —
#: не тот обмен, который контракт разрешает.
WEEKLY_MIN: Final = 1

#: Потолок на все дампы: `ADR-002` п. 4 в редакции `ADR-084` (ответ заказчика
#: `cap_100gib`, ask `42dc6fe5-dedb-438c-bddb-638eed378b68`). `TZ` §14.10 по-прежнему
#: печатает прежний потолок (число названо оформлением `ADR-084`): расхождение названо,
#: а не подмазано, и правка ТЗ — поправка заказчика. ГиБ, а не ГБ — как в контракте.
CAP_BYTES_DEFAULT: Final = 100 * 1024**3

# ─── наблюдение за ростом носителя (`ADR-034`, `T-702` хвост `R2c`) ────────────────────────────
#
# Порог наблюдения — НЕ правило удаления. Он ничего не вырезает и не добавляет кодов возврата
# (`ADR-029` п. 8): право выбирать файлы остаются у ретенции копий (`plan_retention`,
# `plan_base_retention`) и у границы копии-основы (`wal_boundary`). Причина, по которой порог всё
# равно нужен: уборка WAL выводится из копии-основы (`ADR-029` п. 23), а копия-основа снимается
# вручную, значит между копией и стиранием сегментов никто не измеряет, сколько занято. Пока
# измерения нет, носитель может вырасти до контракного потолка молча — и упереться в него обязаны
# уже не файлы, а RPO и раздел (`ADR-002` «Последствия»).

#: Каталоги носителя, которые заводит хозяйский порядок (`ADR-002` п. 1; на площадке —
# `docs/HANDOFF.md §1.77`: `dumps` и `bases` — `750 root:root`, `wal` — `770 root:gid 999`).
# Имена задаёт не этот модуль: правка здесь разошлась бы с тем, что реально создано на ВМ, и
# наблюдение молча стало бы мерить половину носителя.
CARRIER_DUMPS: Final = "dumps"
CARRIER_BASES: Final = "bases"
CARRIER_WAL: Final = "wal"
CARRIER_DIRS: Final[tuple[str, ...]] = (CARRIER_DUMPS, CARRIER_BASES, CARRIER_WAL)

#: Доли потолка, на которых меняется вердикт. Числа — решение заказчика от 2026-12-01 (ask
# `282a1fdc-1284-4ef7-8b65-e3f2bbaae998`): ниже 60 % потолка — штатный коридор, 60–80 % —
# предупреждение, выше 80 % — критический вердикт. При потолке 100 ГиБ это 60 ГиБ и 80 ГиБ.
#: Числа закрывают темп роста архива: при `archive_timeout = 600 с` кластер отдаёт до 144 сегментов
# в сутки, то есть до 2.25 ГиБ: коридор до предупреждения (60 ГиБ) — примерно 27 суток
# непрерывной записи без сдвига границы ретенции.
OBSERVE_WARN_FRACTION: Final = 0.60
OBSERVE_CRITICAL_FRACTION: Final = 0.80

#: Ярусы наблюдения. Машинное имя обязано быть в строке вердикта — тот же порядок, что у вердиктов
#: уборки WAL (`ADR-029` п. 34): оркестратор и пробы сверяют токен, а не пересказ.
ARCHIVE_OK: Final = "ARCHIVE_OK"
ARCHIVE_WARN: Final = "ARCHIVE_WARN"
ARCHIVE_CRITICAL: Final = "ARCHIVE_CRITICAL"
#: Часть каталогов носителя не измерена: одного из трёх нет, или его обход не исполнился. Вердикт о
#: коридоре при этом не выносится сознательно: зелёный ответ о неполном измерении — это «выглядит
#: зелёным, а отвечает за часть объёма», тот же класс дефекта, что права файла с `644` (`ADR-005`).
ARCHIVE_PARTIAL: Final = "ARCHIVE_PARTIAL"

#: Единица, которой порог переводится в понятную оператору величину: «сколько сегментов помещается
#: до предупреждения». 16 МиБ — `wal_segment_size` по умолчанию; фактический размер из базы здесь не
#: читается, потому что у инструмента нет соединения с базой (`ADR-029` п. 2), а расхождение с
#: площадочным значением меняет только текст замечания, не границу порога.
WAL_SEGMENT_BYTES: Final = 16 * 1024 * 1024

#: Временные файлы архиватора (`.tmp.<сегмент>.XXXXXXXX`, атомарная запись `ADR-029` п. 15). В
#: объём они входят: место на разделе занимает уже файл, а не тот, что получится после `mv`.
_TMP_PREFIX: Final = ".tmp."

# Суффиксы тройки — публичные имена: их читает `scripts/offsite_carrier.py`, и грамматика
# имён копий обязана остаться одной программой (`ADR-085`). Прежние приватные имена остаются
# ссылками на них, а не вторым литералом.
DUMP_SUFFIX: Final = ".dump.gpg"
SHA_SUFFIX: Final = ".dump.sha256"
META_SUFFIX: Final = ".dump.meta"
_DUMP_SUFFIX: Final = DUMP_SUFFIX
_SHA_SUFFIX: Final = SHA_SUFFIX
_META_SUFFIX: Final = META_SUFFIX

#: Грамматика имени. Дата в имени — UTC (TZ §2.7 «хранение в UTC»); по ней же ретенция
#: упорядочивает копии, поэтому метка времени файла (mtime) в политике не участвует вовсе:
#: `cp -p`, перенос тома и rsync меняют mtime, а возраст копии менять не должны.
_NAME_RE: Final = re.compile(
    r"^tbot-(?P<utc>\d{8}T\d{6}Z)-(?P<kind>daily|weekly|pre-deploy)"
    r"\.dump\.(?P<ext>gpg|sha256|meta)$"
)
_NAME_FMT: Final = "tbot-{utc}-{kind}"
_UTC_FMT: Final = "%Y%m%dT%H%M%SZ"

# ─── копия-основа (`pg_basebackup`) и граница WAL (срез `R2b`, `ADR-029` пп. 24–29) ────────────

#: Класс «копия-основа» — вне `KINDS` сознательно. Физика другая: это файлы кластера плюс replay
#: WAL, а не логический снимок; и ретенция другая: глубина копий-основ контрактом не задана, а WAL
#: режется относительно них. Смешать их с daily/weekly/pre-deploy в одном перечне — значит когда-
#: нибудь удалить копию-основу правилом для дампов (или наоборот).
KIND_BASE: Final = "base"
#: Подкласс копии-основы. Единственный: копия-основа снимается по расписанию полных копий, и `TZ`
#: §14.10 не вводит для неё отдельного класса «перед деплоем» (pre-deploy остаётся дампом).
BASE_CLASS_FULL: Final = "full"
BASE_CLASSES: Final[tuple[str, ...]] = (BASE_CLASS_FULL,)
#: Сколько копий-основ храним. Одна — рабочая; вторая — страховка: если свежая окажется нечитаемой
#: (шифртекст испорчен, ключ подменён), единственная копия означает «восстанавливать нечем», а WAL
#: под неё уже вырезан. Число 2 — компромисс объёма и этой страховки; контракт (`TZ` §14.10,
#: `ADR-002` п. 3) задаёт глубину только для дампов, поэтому число предложено срезом и правится
#: решением заказчика (`ADR-029` п. 26), а не кодом.
BASE_KEEP_DEFAULT: Final = 2

BASE_SUFFIX: Final = ".base.tar.gpg"
BASE_SHA_SUFFIX: Final = ".base.tar.sha256"
BASE_META_SUFFIX: Final = ".base.tar.meta"
_BASE_SUFFIX: Final = BASE_SUFFIX
_BASE_SHA_SUFFIX: Final = BASE_SHA_SUFFIX
_BASE_META_SUFFIX: Final = BASE_META_SUFFIX

#: Грамматика копии-основы отличается от дампа намеренно: `tbot-<UTC>-daily.dump.gpg` и
#: `tbot-base-<UTC>-full.base.tar.gpg` не перепутает ни политика удаления, ни человек. Тот же смысл,
#: что с боковыми файлами дампа: имя, которого политика не знает, не удаляется, а «похожее, но из
#: другого яруса» имя — уже удалённая копия.
_BASE_NAME_RE: Final = re.compile(
    r"^tbot-base-(?P<utc>\d{8}T\d{6}Z)-(?P<cls>full)\.base\.tar\.(?P<ext>gpg|sha256|meta)$"
)
_BASE_NAME_FMT: Final = "tbot-base-{utc}-{cls}"

#: Имя сегмента WAL — 24 hex-символа: таймлайн (8) + номер журнала (10) + смещение в журнале (6).
#: Лексикографический порядок по всей строке совпадает с порядком LSN внутри кластера, поэтому
#: сравнение «сегмент ниже границы» делается по имени, а не по разбору трёх частей.
#: Грамматика живёт здесь, а не в `wal_catalog.py`, потому что её же фиксирует манифест копии-
#: основы (`start_wal_file`): правило «что записано в манифест» и правило «что удаляет ретенция»
#: обязаны читать один и тот же источник, иначе граница разъедется с именами на носителе.
SEGMENT_RE: Final = re.compile(r"[0-9A-Fa-f]{24}")
#: Имена, которые архиватор принимает, но ретенция не трогает никогда: файл истории таймлайна и
#: файл истории резервной копии (`ADR-029` п. 28 — их удаление ломает разбор таймлайнов, а места
#: они не занимают).
HISTORY_RE: Final = re.compile(r"[0-9A-Fa-f]{8}\.history")
BACKUP_HISTORY_RE: Final = re.compile(r"[0-9A-Fa-f]{24}\.[0-9A-Fa-f]{8}")


class CatalogError(RuntimeError):
    """Штатный отказ с объяснением; код возврата держится в атрибуте `code`."""

    def __init__(self, code: int, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _utc_of(when: datetime) -> datetime:
    """Навести обязательный UTC: наивная метка — ошибка инструмента, а не «локальное время»."""
    if when.tzinfo is None:
        raise CatalogError(
            EXIT_USAGE, "метка времени обязана быть с указанием часового пояса (TZ §2.7)"
        )
    return when.astimezone(UTC)


# ─── имена ────────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class DumpName:
    kind: str
    when: datetime

    @property
    def stem(self) -> str:
        """Общая основа тройки файлов: дамп, чек-сумма и манифест различаются только суффиксом."""
        return _NAME_FMT.format(utc=self.when.strftime(_UTC_FMT), kind=self.kind)

    @property
    def dump_file(self) -> str:
        return self.stem + _DUMP_SUFFIX

    @property
    def sha_file(self) -> str:
        return self.stem + _SHA_SUFFIX

    @property
    def meta_file(self) -> str:
        return self.stem + _META_SUFFIX


def parse_kind(raw: str) -> str:
    if raw not in KINDS:
        raise CatalogError(
            EXIT_USAGE, f"класс копии должен быть одним из {', '.join(KINDS)}; получено {raw!r}"
        )
    return raw


def parse_moment(raw: str | None) -> datetime:
    """Метка из аргумента (`--utc`) или текущая. Принимается ISO-8601 и форма имени."""
    if raw is None:
        return datetime.now(UTC)
    try:
        when = datetime.strptime(raw, _UTC_FMT).replace(tzinfo=UTC)
    except ValueError:
        try:
            when = datetime.fromisoformat(raw)
        except ValueError as error:
            raise CatalogError(
                EXIT_USAGE, f"метка времени {raw!r} не разбирается (ISO-8601)"
            ) from error
    return _utc_of(when.replace(tzinfo=UTC) if when.tzinfo is None else when)


def new_name(kind: str, when: datetime) -> DumpName:
    return DumpName(kind=parse_kind(kind), when=_utc_of(when))


def parse_dump_name(name: str) -> DumpName | None:
    """Разобрать имя **дампа**. Боковые файлы (`sha256`, `meta`) копией не являются: их разбирает
    `parse_artifact_name`, иначе ретенция посчитала бы их «именами вне грамматики»."""
    parsed = parse_artifact_name(name)
    return None if parsed is None or parsed[1] != "gpg" else parsed[0]


def parse_base_class(raw: str) -> str:
    if raw not in BASE_CLASSES:
        raise CatalogError(
            EXIT_USAGE,
            f"подкласс копии-основы должен быть одним из {', '.join(BASE_CLASSES)}; "
            f"получено {raw!r}",
        )
    return raw


@dataclass(frozen=True)
class BaseName:
    """Имя копии-основы: тройка файлов с общей основой (шифртекст, чек-сумма, манифест)."""

    cls: str
    when: datetime

    @classmethod
    def new(cls, when: datetime, base_class: str = BASE_CLASS_FULL) -> BaseName:
        return cls(cls=parse_base_class(base_class), when=_utc_of(when))

    @property
    def stem(self) -> str:
        return _BASE_NAME_FMT.format(utc=self.when.strftime(_UTC_FMT), cls=self.cls)

    @property
    def base_file(self) -> str:
        return self.stem + _BASE_SUFFIX

    @property
    def sha_file(self) -> str:
        return self.stem + _BASE_SHA_SUFFIX

    @property
    def meta_file(self) -> str:
        return self.stem + _BASE_META_SUFFIX


def parse_base_name(name: str) -> BaseName | None:
    """Разобрать имя **копии-основы** (шифртекст). Боковые файлы разбирает `parse_base_artifact_name`."""
    parsed = parse_base_artifact_name(name)
    return None if parsed is None or parsed[1] != "gpg" else parsed[0]


def parse_base_artifact_name(name: str) -> tuple[BaseName, str] | None:
    match = _BASE_NAME_RE.match(name)
    if match is None:
        return None
    try:
        when = datetime.strptime(match.group("utc"), _UTC_FMT).replace(tzinfo=UTC)
    except ValueError:
        return None
    return BaseName(cls=match.group("cls"), when=when), match.group("ext")


def segment_of(name: str) -> str | None:
    """Имя сегмента WAL из имени файла архива (`<сегмент>.gpg`); `None` — если это не сегмент.

    Имена истории сюда не попадают намеренно: их удалять нечем и не за чем (`ADR-029` п. 28).
    """
    if not name.endswith(".gpg"):
        return None
    stem = name[: -len(".gpg")]
    return stem if SEGMENT_RE.fullmatch(stem) else None


def parse_artifact_name(name: str) -> tuple[DumpName, str] | None:
    match = _NAME_RE.match(name)
    if match is None:
        return None
    try:
        when = datetime.strptime(match.group("utc"), _UTC_FMT).replace(tzinfo=UTC)
    except ValueError:
        # Имя похоже по форме, но дата невозможная (например месяц 13): копия не наша.
        return None
    return DumpName(kind=match.group("kind"), when=when), match.group("ext")


# ─── снимок каталога ──────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class DumpEntry:
    path: Path
    name: str
    kind: str
    when: datetime
    size: int
    sidecars: tuple[Path, ...] = ()


@dataclass(frozen=True)
class Orphan:
    name: str
    why: str


@dataclass(frozen=True)
class Snapshot:
    entries: tuple[DumpEntry, ...]
    unknown: tuple[str, ...]
    links: tuple[str, ...]
    orphans: tuple[Orphan, ...] = ()

    @property
    def total_bytes(self) -> int:
        return sum(entry.size for entry in self.entries)


def scan_catalog(catalog: Path) -> Snapshot:
    """Один проход по каталогу дампов. Подкаталоги не обходятся: `wal/` и `bases/` — другие ярусы."""
    if not catalog.exists():
        raise CatalogError(EXIT_USAGE, f"каталог {catalog} не существует")
    if not catalog.is_dir():
        raise CatalogError(EXIT_USAGE, f"{catalog} не является каталогом")
    entries: list[DumpEntry] = []
    unknown: list[str] = []
    links: list[str] = []
    artifacts: dict[str, dict[str, Path]] = {}
    for item in sorted(catalog.iterdir(), key=lambda p: p.name):
        if item.is_symlink():
            links.append(item.name)
            continue
        if not item.is_file():
            continue
        parsed = parse_artifact_name(item.name)
        if parsed is None:
            unknown.append(item.name)
            continue
        name, ext = parsed
        artifacts.setdefault(name.stem, {})[ext] = item
        if ext != "gpg":
            continue
        entries.append(
            DumpEntry(
                path=item,
                name=item.name,
                kind=name.kind,
                when=name.when,
                size=item.stat().st_size,
            )
        )
    enriched: list[DumpEntry] = []
    orphans: list[Orphan] = []
    for entry in entries:
        stem = entry.name.removesuffix(_DUMP_SUFFIX)
        sides = artifacts.get(stem, {})
        enriched.append(
            replace(entry, sidecars=tuple(sides[ext] for ext in sorted(sides) if ext != "gpg"))
        )
        for ext in ("sha256", "meta"):
            if ext not in sides:
                orphans.append(
                    Orphan(name=entry.name, why=f"нет файла {ext} — копию нельзя проверить")
                )
    for _stem, sides in artifacts.items():
        if "gpg" not in sides:
            for item in sides.values():
                orphans.append(Orphan(name=item.name, why="боковой файл без самого дампа"))
    entries = enriched
    entries.sort(key=lambda e: (e.when, e.name), reverse=True)
    return Snapshot(
        entries=tuple(entries),
        unknown=tuple(unknown),
        links=tuple(links),
        orphans=tuple(orphans),
    )


# ─── ретенция ─────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Removal:
    entry: DumpEntry
    reason: str


@dataclass(frozen=True)
class CompareReport:
    """Вердикт сверки контрольных значений: расхождение `hard` ломает прогон, `advisory` — замечание."""

    alert: str | None
    notes: tuple[str, ...]
    hard_total: int
    advisory_total: int


@dataclass(frozen=True)
class Plan:
    keep: tuple[DumpEntry, ...]
    remove: tuple[Removal, ...]
    kept_bytes: int
    freed_bytes: int
    alert: str | None
    notes: tuple[str, ...]

    @property
    def verdict(self) -> str:
        counts = ", ".join(
            f"{kind} {sum(1 for e in self.keep if e.kind == kind)}" for kind in KINDS
        )
        base = f"хранится копий {len(self.keep)} ({counts}), объём {self.kept_bytes}"
        if self.remove:
            base += f"; удаляется {len(self.remove)} (освобождение {self.freed_bytes})"
        if self.alert:
            base += f"; АЛЕРТ {self.alert}"
        return base


def plan_retention(snapshot: Snapshot, cap_bytes: int = CAP_BYTES_DEFAULT) -> Plan:
    """Закрытая политика: что оставить, что удалить, что требует решения человека.

    Порядок ярусов (§14.10 «при потолке удаляются старейшие еженедельные, затем алерт»):

    1. сверхквотные копии каждого класса (старее первых `KEEP_BY_KIND` в своём классе) — это то,
       что принесли ручные прогоны и учёения;
    2. при потолке — старейшие еженедельные сверх `WEEKLY_MIN`;
    3. если и этого мало — `CAP_EXCEEDED`: ежедневные и pre-deploy не вырезаются (последние держат
       RPO = 0 для ошибки релиза, `ADR-002` п. 6), вердикт отдаётся человеку.
    """
    notes: list[str] = []
    if snapshot.links:
        notes.append(f"симлинки не удаляются и не учитываются: {', '.join(snapshot.links)}")
    if snapshot.unknown:
        notes.append(f"имена вне грамматики не удаляются: {len(snapshot.unknown)} шт")
    for orphan in snapshot.orphans:
        notes.append(f"{orphan.name}: {orphan.why}")

    by_kind: dict[str, list[DumpEntry]] = {kind: [] for kind in KINDS}
    for entry in snapshot.entries:
        by_kind[entry.kind].append(entry)

    remove: list[Removal] = []
    keep: list[DumpEntry] = []
    for kind in KINDS:
        ordered = by_kind[kind]  # уже в порядке «свежие вперёд»
        quota = ordered[: KEEP_BY_KIND[kind]]
        keep.extend(quota)
        for entry in ordered[KEEP_BY_KIND[kind] :]:
            remove.append(
                Removal(entry=entry, reason=f"сверх квоты {KEEP_BY_KIND[kind]} по классу {kind}")
            )

    kept = sorted(keep, key=lambda e: (e.when, e.name), reverse=True)
    kept_bytes = sum(e.size for e in kept)
    if kept_bytes > cap_bytes:
        weekly = sorted(
            (e for e in kept if e.kind == KIND_WEEKLY), key=lambda e: (e.when, e.name), reverse=True
        )
        for entry in weekly[WEEKLY_MIN:]:  # порядок «свежие вперёд»: уходят старейшие
            remove.append(
                Removal(
                    entry=entry,
                    reason=f"потолок {cap_bytes // 1024**3} ГиБ: старейшая еженедельная сверх одной",
                )
            )
        gone = {removal.entry.name for removal in remove}
        kept = sorted(
            (e for e in kept if e.name not in gone),
            key=lambda e: (e.when, e.name),
            reverse=True,
        )
        kept_bytes = sum(e.size for e in kept)

    alert: str | None = None
    if kept_bytes > cap_bytes:
        alert = "CAP_EXCEEDED"
        notes.append(
            f"объём контрактного набора {kept_bytes} превышает потолок {cap_bytes}: "
            "старейшие ежедневные и pre-deploy не удаляются, нужно решение заказчика (TZ §15.5)"
        )
    if not snapshot.entries:
        notes.append("каталог пуст: удалять нечего, но и восстанавливать не из чего")

    remove_sorted = sorted(remove, key=lambda r: (r.entry.when, r.entry.name))
    freed = sum(r.entry.size for r in remove_sorted)
    return Plan(
        keep=tuple(kept),
        remove=tuple(remove_sorted),
        kept_bytes=kept_bytes,
        freed_bytes=freed,
        alert=alert,
        notes=tuple(notes),
    )


def apply_plan(plan: Plan) -> int:
    """Удалить то, что разрешила политика. `unlink`, а не «очистка по маске»: список уже собран.

    Вместе с дампом удаляются его чек-сумма и манифест: осиротевший манифест без дампа выглядит
    как «копия была», и следующий разбор каталога тратит время на призрак.
    """
    removed = 0
    for removal in plan.remove:
        for side in reversed(removal.entry.sidecars):
            side.unlink()
            removed += 1
        removal.entry.path.unlink()
        removed += 1
    return removed


# ─── каталог копий-основ и их ретенция (срез `R2b`) ────────────────────────────────────────


@dataclass(frozen=True)
class BaseEntry:
    path: Path
    name: str
    cls: str
    when: datetime
    size: int
    sidecars: tuple[Path, ...] = ()
    #: Первый сегмент WAL, нужный этой копии (`ADR-029` пп. 25, 28). Читается из манифеста сразу при
    #: сканировании: правилу уборки архива граница нужна для каждой **хранимой** копии, и читать её
    #: повторно по одному манифесту значило бы иметь два разных взгляда на тот же каталог.
    start_wal_file: str | None = None


@dataclass(frozen=True)
class BaseSnapshot:
    """Снимок каталога `bases`: копии-основы, имена вне грамматики, симлинки, сироты.

    Разбор тот же, что у дампов, и по той же причине: имя, которого политика не знает, не удаляется
    никогда, а симлинк не удаляется вовсе (удаление по симлинку удаляет цель вне каталога).
    """

    entries: tuple[BaseEntry, ...]
    unknown: tuple[str, ...]
    links: tuple[str, ...]
    orphans: tuple[Orphan, ...] = ()

    @property
    def total_bytes(self) -> int:
        return sum(entry.size for entry in self.entries)


def scan_bases(bases_dir: Path) -> BaseSnapshot:
    """Один проход по каталогу копий-основ. Файлы дампов сюда не попадают: другая грамматика."""
    if not bases_dir.exists():
        raise CatalogError(EXIT_USAGE, f"каталог копий-основ {bases_dir} не существует")
    if not bases_dir.is_dir():
        raise CatalogError(EXIT_USAGE, f"{bases_dir} не является каталогом")
    artifacts: dict[str, dict[str, Path]] = {}
    unknown: list[str] = []
    links: list[str] = []
    entries: list[BaseEntry] = []
    for item in sorted(bases_dir.iterdir(), key=lambda p: p.name):
        if item.is_symlink():
            links.append(item.name)
            continue
        if not item.is_file():
            continue
        parsed = parse_base_artifact_name(item.name)
        if parsed is None:
            unknown.append(item.name)
            continue
        name, ext = parsed
        artifacts.setdefault(name.stem, {})[ext] = item
        if ext != "gpg":
            continue
        entries.append(
            BaseEntry(
                path=item,
                name=item.name,
                cls=name.cls,
                when=name.when,
                size=item.stat().st_size,
            )
        )
    enriched: list[BaseEntry] = []
    orphans: list[Orphan] = []
    for entry in entries:
        stem = entry.name.removesuffix(_BASE_SUFFIX)
        sides = artifacts.get(stem, {})
        boundary: str | None = None
        if "meta" in sides:
            try:
                raw = str(read_meta(sides["meta"], BASE_META_KEYS).get("start_wal_file", ""))
            except CatalogError as error:
                orphans.append(Orphan(name=entry.name, why=str(error.detail)))
            else:
                boundary = raw if SEGMENT_RE.fullmatch(raw) else None
                if boundary is None:
                    orphans.append(
                        Orphan(
                            name=entry.name,
                            why=(
                                "`start_wal_file` манифеста не разбирается как имя сегмента WAL: "
                                f"{raw!r} — нижняя граница архива WAL по этой копии не вычисляется"
                            ),
                        )
                    )
        enriched.append(
            replace(
                entry,
                sidecars=tuple(sides[ext] for ext in sorted(sides) if ext != "gpg"),
                start_wal_file=boundary,
            )
        )
        for ext in ("sha256", "meta"):
            if ext not in sides:
                orphans.append(
                    Orphan(name=entry.name, why=f"нет файла {ext} — копию-основу нельзя проверить")
                )
    for _stem, sides in artifacts.items():
        if "gpg" not in sides:
            for item in sides.values():
                orphans.append(Orphan(name=item.name, why="боковой файл без самой копии-основы"))
    ordered = sorted(enriched, key=lambda e: (e.when, e.name), reverse=True)
    return BaseSnapshot(
        entries=tuple(ordered),
        unknown=tuple(unknown),
        links=tuple(links),
        orphans=tuple(orphans),
    )


@dataclass(frozen=True)
class BaseRemoval:
    entry: BaseEntry
    reason: str


@dataclass(frozen=True)
class BasePlan:
    keep: tuple[BaseEntry, ...]
    remove: tuple[BaseRemoval, ...]
    kept_bytes: int
    freed_bytes: int
    alert: str | None
    notes: tuple[str, ...]

    @property
    def verdict(self) -> str:
        base = (
            f"копий-основ: храним {len(self.keep)}, удаляем {len(self.remove)}, "
            f"объём хранимых {self.kept_bytes} Б"
        )
        if self.alert == "NO_BASE_COPY":
            base += "; АЛЕРТ NO_BASE_COPY: на носителе нет ни одной копии-основы"
        elif self.alert:
            base += f"; АЛЕРТ {self.alert}"
        return base


def plan_base_retention(snapshot: BaseSnapshot, keep: int = BASE_KEEP_DEFAULT) -> BasePlan:
    """Свежие `keep` копий-основ храним, старейшие сверх — снимаем.

    Порядок «свежие вперёд» здесь не косметика: ретенция WAL берёт нижнюю границу по **самой старой
    из хранимых** копий-основ (`ADR-029` п. 28). Срезать свежую вместо старой означало бы поднять
    границу и вырезать сегменты, которые нужды оставшейся копии, — то есть молча потерять RPO.
    Одна копия не удаляется никогда: без копии-основы граница не вычисляется вовсе, и следующая
    уборка WAL обязана отказаться что-либо удалять.
    """
    if keep < 1:
        raise CatalogError(EXIT_USAGE, f"--keep обязан быть не меньше 1; получено {keep}")
    notes: list[str] = []
    alert: str | None = None
    entries = snapshot.entries
    if not entries:
        alert = "NO_BASE_COPY"
        notes.append(
            "копий-основ нет: нижняя граница WAL не вычисляется, убирать сегменты нечем "
            "(ADR-029 п. 23)"
        )
        return BasePlan(
            keep=(), remove=(), kept_bytes=0, freed_bytes=0, alert=alert, notes=tuple(notes)
        )
    kept = list(entries[:keep])
    removed = [
        BaseRemoval(entry=e, reason=f"копия-основа сверх {keep} хранимых") for e in entries[keep:]
    ]
    if len(kept) < 2:
        notes.append(
            "на носителе одна копия-основа: страховки от нечитаемой свежей копии нет, а WAL под неё "
            "уже вырезан по её же границе"
        )
    for entry in snapshot.links:
        notes.append(f"{entry}: симлинк в каталоге копий-основ — политика его не трогает (ADR-005)")
    for entry in snapshot.unknown:
        notes.append(f"{entry}: имя вне грамматики копии-основы — не удаляется")
    kept_bytes = sum(entry.size for entry in kept)
    freed = sum(r.entry.size for r in removed)
    return BasePlan(
        keep=tuple(kept),
        remove=tuple(removed),
        kept_bytes=kept_bytes,
        freed_bytes=freed,
        alert=alert,
        notes=tuple(notes),
    )


def apply_base_plan(plan: BasePlan) -> int:
    """Удалить копии-основы вместе с их чек-суммой и манифестом: список уже собран политикой."""
    removed = 0
    for removal in plan.remove:
        for side in reversed(removal.entry.sidecars):
            side.unlink()
            removed += 1
        removal.entry.path.unlink()
        removed += 1
    return removed


# ─── реестр контрольных запросов ──────────────────────────────────────────────────────────────

TIERS: Final[tuple[str, ...]] = ("hard", "advisory")
_NAME_SQL_RE: Final = re.compile(r"^[a-z0-9_]{1,64}$")


def stray_operator(sql: str) -> str | None:
    """Найти «;» или «--» вне одинарных кавычек.

    Запрет «одного оператора» нельзя выразить как «в строке нет точки с запятой»: отпечатки
    строятся вызовом string_agg(..., ';' order by ...), и разделитель внутри строковой литерала
    — законная часть запроса, а не второй оператор.
    """
    in_literal = False
    index = 0
    while index < len(sql):
        char = sql[index]
        if char == "'":
            in_literal = not in_literal
        elif not in_literal:
            if char == ";":
                return ";"
            if char == "-" and sql[index + 1 : index + 2] == "-":
                return "--"
        index += 1
    return None


@dataclass(frozen=True)
class ControlQuery:
    name: str
    tier: str
    sql: str

    @property
    def is_hard(self) -> bool:
        return self.tier == "hard"


def load_registry(path: Path) -> tuple[ControlQuery, ...]:
    """Прочитать и проверить реестр. Реестр — данные, а не код: правка списка не требует правки скрипта."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise CatalogError(
            EXIT_UNEXPECTED, f"реестр контрольных запросов {path} не читается: {error}"
        ) from error
    items = raw.get("query")
    if not isinstance(items, list) or not items:
        raise CatalogError(EXIT_UNEXPECTED, f"в {path} нет ни одной записи [query]")
    queries: list[ControlQuery] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise CatalogError(
                EXIT_UNEXPECTED, "запись [query] обязана быть таблицей с name/tier/sql"
            )
        name = str(item.get("name", ""))
        tier = str(item.get("tier", ""))
        sql = str(item.get("sql", "")).strip()
        if not _NAME_SQL_RE.match(name):
            raise CatalogError(EXIT_UNEXPECTED, f"имя контрольного запроса {name!r} вне грамматики")
        if name in seen:
            raise CatalogError(EXIT_UNEXPECTED, f"контрольный запрос {name!r} объявлен дважды")
        if tier not in TIERS:
            raise CatalogError(
                EXIT_UNEXPECTED, f"ярус контрольного запроса {name!r} обязан быть hard или advisory"
            )
        if not sql.lower().startswith("select ") or stray_operator(sql):
            raise CatalogError(
                EXIT_UNEXPECTED,
                f"sql контрольного запроса {name!r} обязан быть одним select без «;» и без комментария",
            )
        seen.add(name)
        queries.append(ControlQuery(name=name, tier=tier, sql=sql))
    return tuple(queries)


def emit_sql(queries: tuple[ControlQuery, ...]) -> str:
    """Пачкой, одним пакетом: `psql -c` исполняет несколько операторов в одном имплицитном транзакте,
    поэтому все значения сняты с одного снимка, а не из разных моментов."""
    lines = [
        f"select '{query.name}' || chr(9) || coalesce(({query.sql})::text, 'NULL');"
        for query in queries
    ]
    return "\n".join(lines)


def control_from_tsv(text: str, queries: tuple[ControlQuery, ...]) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, _, value = line.partition("\t")
        values[name.strip()] = value.strip()
    missing = [q.name for q in queries if q.name not in values]
    if missing:
        raise CatalogError(
            EXIT_UNEXPECTED,
            "пачка контрольных запросов вернула не все имена: " + ", ".join(missing),
        )
    extra = sorted(set(values) - {q.name for q in queries})
    if extra:
        raise CatalogError(
            EXIT_UNEXPECTED, "пачка контрольных запросов вернула лишние имена: " + ", ".join(extra)
        )
    return values


def compare_control(
    expected: dict[str, str], actual: dict[str, str], queries: tuple[ControlQuery, ...]
) -> CompareReport:
    """Сверка значений восстановленной копии с манифестом: только `hard` даёт вердикт «копия не годится»."""
    notes: list[str] = []
    hard_total = 0
    advisory_total = 0
    for query in queries:
        if query.is_hard:
            hard_total += 1
        else:
            advisory_total += 1
        want, got = expected.get(query.name), actual.get(query.name)
        if want == got:
            continue
        mark = "расхождение hard-яруса" if query.is_hard else "отличие advisory-яруса"
        notes.append(f"{query.name}: ожидалось {want!r}, получено {got!r} — {mark}")
    mismatch = [note for note in notes if "hard-яруса" in note]
    alert = "CONTROL_MISMATCH" if mismatch else ("CONTROL_ADVISED" if notes else None)
    return CompareReport(
        alert=alert, notes=tuple(notes), hard_total=hard_total, advisory_total=advisory_total
    )


# ─── манифест ──────────────────────────────────────────────────────────────────────────────────

META_VERSION: Final = 1
_META_KEYS: Final[tuple[str, ...]] = (
    "meta_version",
    "kind",
    "utc",
    "dump_file",
    "plain_bytes",
    "cipher_bytes",
    "cipher_sha256",
    "plain_sha256",
    "pg_version",
    "gpg_version",
    "control",
    "notes",
)


def build_meta(
    *,
    name: DumpName,
    plain_bytes: int,
    cipher_bytes: int,
    cipher_sha256: str,
    plain_sha256: str,
    pg_version: str,
    gpg_version: str,
    control: dict[str, str],
    notes: tuple[str, ...] = (),
) -> dict[str, object]:
    return {
        "meta_version": META_VERSION,
        "kind": name.kind,
        "utc": name.when.strftime(_UTC_FMT),
        "dump_file": name.dump_file,
        "plain_bytes": plain_bytes,
        "cipher_bytes": cipher_bytes,
        "cipher_sha256": cipher_sha256,
        "plain_sha256": plain_sha256,
        "pg_version": pg_version,
        "gpg_version": gpg_version,
        "control": dict(control),
        "notes": list(notes),
    }


#: Параметры кластера, которые Postgres сверяет при восстановлении: временный кластер (как и любой
#: standby) обязан быть **не меньше** источника, иначе реплей обрывается до первой применимой записи:
#: `FATAL: recovery aborted because of insufficient parameter settings` и
#: `DETAIL: max_connections = 40 is a lower setting than on the primary server, where its value was
#: 60` (замер CI `46561445953`). Значения источника снимаются в момент снятие копии и кладутся в
#: манифест: офлайн-восстановлению больше взять их неоткуда — `config_file` источника монтируется вне
#: каталога данных и в копию не попадает, а на площадке он повышается ещё и отдельным файлом
#: override, которого в репозитории нет (`deploy/postgres/tbot.conf`, `deploy/README.md`).
RECOVERY_GUC_NAMES: Final[tuple[str, ...]] = (
    "max_connections",
    "superuser_reserved_connections",
    "max_worker_processes",
    "max_wal_senders",
    "max_prepared_transactions",
    "max_locks_per_transaction",
)

#: Ключ перечня в манифесте копии-основы.
RECOVERY_META_KEY: Final = "recovery_requirements"

#: Параметры, которым ноль не положен по смыслу; остальные вправе быть нулевыми (`max_wal_senders = 0`
#: — норма базы без реплик).
_RECOVERY_MIN_POSITIVE: Final[frozenset[str]] = frozenset(
    {"max_connections", "max_locks_per_transaction"}
)


def check_recovery_requirements(recovery: Mapping[str, str]) -> dict[str, str]:
    """Разобрать закрытый перечень recovery-параметров источника: имена, целые значения, порядок.

    Лишнее имя — отказ, а не «лишнее»: закрытый перечень держится именно затем, чтобы оркестратор не
    пересылал в `postgres -c` произвольные строки. Значения — только целые: они уходят параметром
    `-c`, и разбор обязан быть строже, чем «Postgres сам разберётся».
    """
    extra = sorted(set(recovery) - set(RECOVERY_GUC_NAMES))
    if extra:
        raise CatalogError(
            EXIT_USAGE,
            "recovery_requirements: имена вне закрытого перечня: " + ", ".join(extra),
        )
    missing = [name for name in RECOVERY_GUC_NAMES if name not in recovery]
    if missing:
        raise CatalogError(
            EXIT_USAGE,
            "recovery_requirements: нет значений: " + ", ".join(missing) + " — перечень замкнут, "
            "его снимает `pg_settings` источника в момент снятие копии (`ADR-029` п. 32)",
        )
    checked: dict[str, str] = {}
    for name in RECOVERY_GUC_NAMES:
        value = str(recovery[name]).strip()
        if re.fullmatch(r"[0-9]{1,10}", value) is None:
            raise CatalogError(
                EXIT_USAGE,
                f"recovery_requirements.{name} = {value!r} не является целым числом",
            )
        if name in _RECOVERY_MIN_POSITIVE and int(value) < 1:
            raise CatalogError(
                EXIT_USAGE,
                f"recovery_requirements.{name} = {value}: значение должно быть не меньше 1",
            )
        checked[name] = value
    return checked


def recovery_from_tsv(text: str) -> dict[str, str]:
    """Разобрать пачку `имя<TAB>значение` из `pg_settings` — той же формой, что контрольные значения."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, sep, value = line.partition("\t")
        if not sep:
            raise CatalogError(
                EXIT_USAGE, f"строка {line!r} в файле recovery-параметров не пара имя<TAB>значение"
            )
        values[name.strip()] = value.strip()
    return check_recovery_requirements(values)


#: Манифест копии-основы: те же поля целости, что у дампа, плюс три вещи, которых у дампа нет.
#: `start_wal_file` — нижняя граница WAL, вычисленная ДО запуска `pg_basebackup` (значит она заведомо
#: не выше реальной точки воспроизведения копии: `--checkpoint=fast` даёт точку REDO не раньше этого
#: момента); `stop_wal_file` — сегмент, открытое начало которого закрыл `pg_switch_wal()` после снятие
#: копии (без него копия не воспроизводится до своего конца); `system_identifier` — идентичность
#: кластера, чтобы восстановление могло доказать, что поднялась копия этого кластера, а не соседнего.
BASE_META_KEYS: Final[tuple[str, ...]] = (
    "meta_version",
    "kind",
    "class",
    "utc",
    "base_file",
    "plain_bytes",
    "cipher_bytes",
    "cipher_sha256",
    "plain_sha256",
    "pg_version",
    "pgbb_version",
    "gpg_version",
    "control",
    "start_wal_file",
    "stop_wal_file",
    "system_identifier",
    RECOVERY_META_KEY,
    "label",
    "checkpoint",
    "wal_included",
    "notes",
)


def build_base_meta(
    *,
    name: BaseName,
    plain_bytes: int,
    cipher_bytes: int,
    cipher_sha256: str,
    plain_sha256: str,
    pg_version: str,
    pgbb_version: str,
    gpg_version: str,
    control: dict[str, str],
    start_wal_file: str,
    stop_wal_file: str,
    system_identifier: str,
    recovery: Mapping[str, str] | None = None,
    label: str,
    checkpoint: str = "fast",
    wal_included: str = "no",
    notes: tuple[str, ...] = (),
) -> dict[str, object]:
    """Собрать манифест копии-основы. Границы WAL проверяются здесь, а не в оркестраторе.

    Кривое имя сегмента в манифесте — это будущая граница ретенции, по которой инструмент либо
    вырежет нужный сегмент, либо не вырежет ничего. Поэтому грамматика проверяется до записи файла:
    плохой манифест обязан появиться сломанным, а не «потом разобраться на восстановлении».
    """
    for key, value in (("start_wal_file", start_wal_file), ("stop_wal_file", stop_wal_file)):
        if not SEGMENT_RE.fullmatch(value):
            raise CatalogError(
                EXIT_USAGE, f"{key} = {value!r} не является именем сегмента WAL (24 hex-символа)"
            )
    if int(stop_wal_file, 16) < int(start_wal_file, 16):
        raise CatalogError(
            EXIT_USAGE,
            f"{stop_wal_file} < {start_wal_file}: конец копии раньше её начала — границы перепутаны "
            "местами или копию сняли на другом кластере",
        )
    if not re.fullmatch(r"[0-9]{1,20}", system_identifier):
        raise CatalogError(
            EXIT_USAGE, f"system_identifier = {system_identifier!r} не в форме числа идентификатора"
        )
    if checkpoint not in ("fast", "spread"):
        raise CatalogError(EXIT_USAGE, f"checkpoint = {checkpoint!r}: ожидались fast или spread")
    if recovery is None:
        raise CatalogError(
            EXIT_USAGE,
            f"{RECOVERY_META_KEY}: в манифест копии не переданы значения источника: "
            + ", ".join(RECOVERY_GUC_NAMES)
            + " — без них Postgres отказывает восстановлению, если поднимаемый кластер "
            "меньше источника (`ADR-029` п. 32)",
        )
    recovery_checked = check_recovery_requirements(recovery)
    return {
        "meta_version": META_VERSION,
        "kind": KIND_BASE,
        "class": name.cls,
        "utc": name.when.strftime(_UTC_FMT),
        "base_file": name.base_file,
        "plain_bytes": plain_bytes,
        "cipher_bytes": cipher_bytes,
        "cipher_sha256": cipher_sha256,
        "plain_sha256": plain_sha256,
        "pg_version": pg_version,
        "pgbb_version": pgbb_version,
        "gpg_version": gpg_version,
        "control": dict(control),
        "start_wal_file": start_wal_file,
        "stop_wal_file": stop_wal_file,
        "system_identifier": system_identifier,
        "recovery_requirements": recovery_checked,
        "label": label,
        "checkpoint": checkpoint,
        "wal_included": wal_included,
        "notes": list(notes),
    }


def write_meta(path: Path, meta: dict[str, object], keys: Sequence[str] = _META_KEYS) -> None:
    missing = [key for key in keys if key not in meta]
    if missing:
        raise CatalogError(EXIT_UNEXPECTED, "в манифесте не хватает полей: " + ", ".join(missing))
    for key in ("cipher_sha256", "plain_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", str(meta[key])):
            raise CatalogError(
                EXIT_UNEXPECTED, f"{key} обязан быть sha256 в hex (64 цифры): {meta[key]!r}"
            )
    text = json.dumps(meta, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    tmp = path.with_name(path.name + ".part")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def read_meta(path: Path, keys: Sequence[str] = _META_KEYS) -> dict[str, object]:
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise CatalogError(EXIT_UNEXPECTED, f"манифест {path} не читается: {error}") from error
    if not isinstance(meta, dict):
        raise CatalogError(EXIT_UNEXPECTED, f"манифест {path} обязан быть объектом JSON")
    version = meta.get("meta_version")
    if version != META_VERSION:
        raise CatalogError(
            EXIT_UNEXPECTED, f"манифест {path} имеет версию {version!r}, ожидается {META_VERSION}"
        )
    missing = [key for key in keys if key not in meta]
    if missing:
        raise CatalogError(EXIT_UNEXPECTED, "в манифесте не хватает полей: " + ", ".join(missing))
    return meta


# ─── проверка копии до восстановления ────────────────────────────────────────────────────────

#: Строка файла `*.dump.sha256` в том виде, в котором её пишет `sha256sum`: хэш, разделитель,
#: имя (префикс `*` — бинарный режим, `sha256sum -b`). Имя разбирается обязательно: чек-сумма,
#: которая называет другой файл, проверила бы не ту копию.
_SHA_LINE_RE: Final = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s].*)$")


def parse_sha_line(text: str) -> tuple[str, str] | None:
    """Разобрать содержимое `*.dump.sha256`; `None` — если это не вывод `sha256sum`."""
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        return None
    match = _SHA_LINE_RE.match(lines[0].strip())
    if match is None:
        return None
    return match.group(1), match.group(2).strip()


def sha256_of_file(path: Path) -> str:
    """sha256 шифртекста, посчитанный самой программой.

    Звать `sha256sum` отсюда нечем: `subprocess` в модуле запрещён (шапка модуля, уровень
    подавлений 14), а «проверить хэш чужим инструментом и поверить его выводу» — это то же самое,
    что поверить надписи на самом файле. Хэш считается независимо, поэтому расхождение ловится.
    """
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _meta_int(meta: dict[str, object], key: str, notes: list[str]) -> int:
    """Целое из манифеста: кривое поле — замечание, а не обрыв разбора.

    Манифест — производный артефакт: его могли править руками или перенести между площадками.
    Вердикт обязан перечислить все находки разом, а не остановиться на первой.
    """
    try:
        return int(str(meta[key]))
    except (TypeError, ValueError):
        notes.append(f"в манифесте поле {key} не является числом: {meta[key]!r}")
        return -1


@dataclass(frozen=True)
class VerifyReport:
    """Вердикт проверки копии **до** восстановления: файлы на месте, шифртекст — тот, перечень — полный.

    Отличие от `CompareReport` принципиальное: здесь ничего не восстанавливается и не сравнивается
    с живой базой, здесь отвечает на вопрос «есть ли чем восстанавливать». Ответ «нет» стоит кода 3
    (`COPY_UNUSABLE`): запуск восстановления на испорченной копии дал бы вердикт «контрольные
    значения не совпали», то есть соврала бы уже сама диагностика повреждения.
    """

    dump_file: str
    cipher_bytes: int
    control_total: int
    notes: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.notes

    @property
    def verdict(self) -> str:
        base = (
            f"копия {self.dump_file}: шифртекст {self.cipher_bytes} Б, "
            f"контрольных значений {self.control_total}"
        )
        if self.notes:
            base += f"; АЛЕРТ COPY_UNUSABLE ({len(self.notes)})"
        else:
            base += "; файлы, хэши и перечень значений сходятся"
        return base


def verify_copy(
    catalog: Path,
    dump_name: str,
    queries: Sequence[ControlQuery],
    *,
    plain_bytes: int | None = None,
    plain_sha256: str | None = None,
    triplet: DumpName | BaseName | None = None,
    meta_keys: Sequence[str] = _META_KEYS,
    cipher_field: str = "dump_file",
) -> VerifyReport:
    """Собрать все находки по копии одним прогоном: файлы, хэши, размеры, перечень значений.

    Порядок не случаен: сначала наличие тройки (осиротевший манифест обязан читаться только вместе
    с дампом), затем манифест (он источник ожиданий), затем шифртекст против ожиданий. Значения
    круговой расшифровки (`plain_bytes`/`plain_sha256`) передаёт оркестратор: посчитать их здесь
    нечем — расшифровывает `gpg`, а процессов модуль не запускает.

    `triplet`/`meta_keys`/`cipher_field` — то, чем копия-основа отличается от логического дампа: имя
    тройки, набор полей манифеста и имя шифртекста в манифесте. Проверки при этом одни и те же, и
    это сознательно: «снимок контрольных значений`, `sha256` шифртекста и осиротевший манифест обязаны
    значить одно и то же для обоих видов копии (`ADR-002` п. 6, `ADR-029` п. 12).
    """
    if (plain_bytes is None) != (plain_sha256 is None):
        raise CatalogError(
            EXIT_USAGE, "размер и sha256 расшифрованного дампа передаются только парой"
        )
    if triplet is None:
        parsed_name = parse_dump_name(dump_name)
        if parsed_name is None:
            raise CatalogError(EXIT_USAGE, f"имя {dump_name!r} не соответствует грамматике копии")
        triplet = parsed_name
    cipher = catalog / dump_name
    sha_path = catalog / triplet.sha_file
    meta_path = catalog / triplet.meta_file
    notes: list[str] = []

    for path, label in ((cipher, "шифртекст"), (sha_path, "чек-сумма"), (meta_path, "манифест")):
        if path.is_symlink():
            raise CatalogError(
                EXIT_UNEXPECTED,
                f"{label} {path.name} — симлинк: файл копии читается из чужого места (ADR-005)",
            )
        if not path.is_file():
            notes.append(f"нет файла {label} ({path.name}) — копию нельзя проверить")
    cipher_bytes = cipher.stat().st_size if cipher.is_file() else 0
    if notes:
        return VerifyReport(
            dump_file=dump_name, cipher_bytes=cipher_bytes, control_total=0, notes=tuple(notes)
        )

    meta = read_meta(meta_path, meta_keys)
    if str(meta[cipher_field]) != dump_name:
        notes.append(f"в манифесте имя {str(meta[cipher_field])!r}, проверяется {dump_name!r}")

    hashes: dict[str, str] = {}
    for key in ("cipher_sha256", "plain_sha256"):
        value = str(meta[key])
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            notes.append(f"{key} в манифесте не в форме sha256: {value!r}")
        else:
            hashes[key] = value

    declared = parse_sha_line(sha_path.read_text(encoding="utf-8"))
    if declared is None:
        notes.append(f"{sha_path.name}: содержимое не разбирается как вывод `sha256sum`")
    else:
        if declared[1] != dump_name:
            notes.append(
                f"{sha_path.name} называет файл {declared[1]!r}, а не {dump_name!r}: "
                "проверка чек-суммы проверяла бы другую копию"
            )
        if "cipher_sha256" in hashes and declared[0] != hashes["cipher_sha256"]:
            notes.append("sha256 в файле чек-суммы не совпадает с манифестом")

    actual_cipher_sha = sha256_of_file(cipher)
    if "cipher_sha256" in hashes and actual_cipher_sha != hashes["cipher_sha256"]:
        notes.append(
            f"sha256 шифртекста не совпал с манифестом (факт {actual_cipher_sha[:12]}…, "
            "манифест обещал другой) — файл испорчен или подменён"
        )
    if declared is not None and actual_cipher_sha != declared[0]:
        notes.append("sha256 шифртекста не совпал с файлом чек-суммы — `sha256sum -c` бы отказал")

    if _meta_int(meta, "cipher_bytes", notes) != cipher_bytes:
        notes.append(f"размер шифртекста {cipher_bytes} Б, в манифесте {meta['cipher_bytes']!s}")
    plain_total = _meta_int(meta, "plain_bytes", notes)
    if plain_total == 0:
        notes.append(
            "в манифесте размер открытого дампа 0 Б — круговой проверки при снятии не было"
        )
    if plain_bytes is not None and plain_bytes != plain_total:
        notes.append(f"размер расшифрованного дампа {plain_bytes} Б, в манифесте {plain_total} Б")
    if plain_sha256 is not None:
        if not re.fullmatch(r"[0-9a-f]{64}", plain_sha256):
            raise CatalogError(
                EXIT_USAGE, f"--plain-sha256 не в форме sha256 hex: {plain_sha256!r}"
            )
        if "plain_sha256" in hashes and plain_sha256 != hashes["plain_sha256"]:
            notes.append(
                "sha256 расшифрованного дампа не совпал с манифестом — ключ не тот "
                "или шифртекст испорчен"
            )

    raw_control = meta["control"]
    if not isinstance(raw_control, dict):
        raise CatalogError(
            EXIT_UNEXPECTED, f"в манифесте {meta_path.name} поле control обязано быть объектом"
        )
    names = {query.name for query in queries}
    recorded = {str(key) for key in raw_control}
    missing = sorted(names - recorded)
    extra = sorted(recorded - names)
    if missing:
        notes.append(
            "манифест снят другим перечнем реестра: нет значений "
            + ", ".join(missing)
            + " — копия снята до правки реестра, сравнивать нечем"
        )
    if extra:
        notes.append("в манифесте есть значения вне реестра: " + ", ".join(extra))

    return VerifyReport(
        dump_file=dump_name,
        cipher_bytes=cipher_bytes,
        control_total=len(recorded),
        notes=tuple(notes),
    )


# ─── проверка и границы копии-основы ─────────────────────────────────────────────────────────


def verify_base(
    bases_dir: Path,
    base_name: str,
    queries: Sequence[ControlQuery],
    *,
    plain_bytes: int | None = None,
    plain_sha256: str | None = None,
) -> VerifyReport:
    """Проверить копию-основу: та же проверка, что у логической копии, плюс границы WAL.

    Границы — единственное, чем копия-основа отличается при проверке: их наличие и грамматика значат
    для неё столько же, сколько `sha256` (`ADR-029` п. 25). Без них копия — просто архив каталога
    данных: непонятно, с какого момента её доигрывать, и нижнюю границу уборки архива WAL по такой
    копии не вывести, а значит и решить, какие сегменты можно удалить, нечем.
    """
    parsed_base = parse_base_artifact_name(base_name)
    if parsed_base is None:
        raise CatalogError(
            EXIT_USAGE, f"имя {base_name!r} не соответствует грамматике копии-основы"
        )
    bname = parsed_base[0]
    report = verify_copy(
        bases_dir,
        base_name,
        queries,
        plain_bytes=plain_bytes,
        plain_sha256=plain_sha256,
        triplet=bname,
        meta_keys=BASE_META_KEYS,
        cipher_field="base_file",
    )
    notes: list[str] = list(report.notes)
    if not notes:
        meta = read_meta(bases_dir / bname.meta_file, BASE_META_KEYS)
        for key in ("start_wal_file", "stop_wal_file"):
            value = str(meta[key])
            if SEGMENT_RE.fullmatch(value) is None:
                notes.append(
                    f"{key} в манифесте копии-основы не разбирается как имя сегмента WAL: "
                    f"{value!r} — копия не доигрывается и нижняя граница архива по ней не "
                    "вычисляется (`ADR-029` п. 25)"
                )
        start, stop = str(meta["start_wal_file"]), str(meta["stop_wal_file"])
        if (
            SEGMENT_RE.fullmatch(start)
            and SEGMENT_RE.fullmatch(stop)
            and int(stop, 16) < int(start, 16)
        ):
            notes.append(
                f"границы копии перевёрнуты: конец {stop} раньше начала {start} — метаданные сняты "
                "вразноброс, доигрывать по ним нечего"
            )
        if str(meta["system_identifier"]).strip() == "":
            notes.append(
                "в манифесте копии-основы пустой system_identifier — репетиция восстановления не "
                "сможет отличить копию нашей базы от любой другой (`ADR-029` п. 25)"
            )
        raw_recovery = meta[RECOVERY_META_KEY]
        if not isinstance(raw_recovery, dict) or any(
            name not in raw_recovery for name in RECOVERY_GUC_NAMES
        ):
            notes.append(
                f"в манифесте копии-основы нет полного {RECOVERY_META_KEY} ("
                + ", ".join(RECOVERY_GUC_NAMES)
                + "): "
                "репетиция PITR не знает, каким должен быть временный кластер, и Postgres "
                "обрывает восстановление на сверке размеров (`ADR-029` п. 32)"
            )
        if str(meta["wal_included"]) != "no":
            notes.append(
                f"wal_included = {str(meta['wal_included'])!r}, а не no: копия снята с WAL внутри "
                "архива — либо дублирует сегменты на носителе, либо вообще не требует архива, и "
                "тогда правило уборки WAL читает про неё неверно"
            )
    return VerifyReport(
        dump_file=report.dump_file,
        cipher_bytes=report.cipher_bytes,
        control_total=report.control_total,
        notes=tuple(notes),
    )


#: Факты манифеста копии-основы, которые нужны оркестратору в оболочке. Список замкнут и печатается
#: парами «ключ<TAB>значение», потому что иначе bash начинает разбирать JSON: `ADR-029` п. 17
#: запрещает вычислять в оболочке то, для чего есть каталожная программа, а разбор JSON на площадке
#: нечем (`jq` нет ни в образе, ни на хосте).
BASE_FACT_KEYS: Final[tuple[str, ...]] = (
    "start_wal_file",
    "stop_wal_file",
    "system_identifier",
    *RECOVERY_GUC_NAMES,
    "plain_bytes",
    "cipher_bytes",
    "cipher_sha256",
    "plain_sha256",
    "pg_version",
    "wal_included",
    "label",
)


def base_facts(bases_dir: Path, base_name: str) -> dict[str, str]:
    """Вынуть из манифеста копии-основы закрытый набор фактов для оркестратора."""
    parsed_base = parse_base_artifact_name(base_name)
    if parsed_base is None:
        raise CatalogError(
            EXIT_USAGE, f"имя {base_name!r} не соответствует грамматике копии-основы"
        )
    meta = read_meta(bases_dir / parsed_base[0].meta_file, BASE_META_KEYS)
    raw_recovery = meta[RECOVERY_META_KEY]
    if not isinstance(raw_recovery, dict):
        raise CatalogError(
            EXIT_ALERT,
            f"{RECOVERY_META_KEY} в манифесте {parsed_base[0].meta_file} — не объект: "
            "без recovery-параметров источника временный кластер может оказаться меньше "
            "боевого, и Postgres оборвёт восстановление (`ADR-029` п. 32)",
        )
    try:
        recovery = check_recovery_requirements({str(k): str(v) for k, v in raw_recovery.items()})
    except CatalogError as error:
        # Код неверного аргумента здесь — не про аргумент командной строки, а про содержимое
        # манифеста: разбор обязан остаться вердиктом о копии (код 3), а не «неверный запуск».
        raise CatalogError(
            EXIT_ALERT, f"манифест {parsed_base[0].meta_file}: {error.detail}"
        ) from error
    facts: dict[str, str] = {}
    for key in BASE_FACT_KEYS:
        if key in RECOVERY_GUC_NAMES:
            facts[key] = recovery[key]
            continue
        value = str(meta[key])
        if key in ("start_wal_file", "stop_wal_file") and SEGMENT_RE.fullmatch(value) is None:
            raise CatalogError(
                EXIT_ALERT,
                f"{key} в манифесте {parsed_base[0].meta_file} не является именем сегмента WAL: "
                f"{value!r}",
            )
        facts[key] = value
    return facts


@dataclass(frozen=True)
class BoundaryReport:
    """Нижняя граница архива WAL по хранимым копиям-основам.

    `alert` — различимый код причины, по которой границы нет: «копий вообще нет» и «границу не удалось
    разобрать из манифеста» для оркестратора значат разное (первое — нужно снять копию, второе —
    править манифест), и оба они суть «человек нужен», но не один и тот же.
    """

    boundary: str | None
    kept: tuple[str, ...]
    notes: tuple[str, ...]
    alert: str | None = None

    @property
    def ok(self) -> bool:
        return self.boundary is not None

    @property
    def verdict(self) -> str:
        if self.boundary is None:
            return (
                f"вердикт: BOUNDARY_UNKNOWN ({len(self.notes)}) — нижняя граница архива WAL не "
                "вычисляется, удалять сегменты нельзя; код 3"
            )
        return (
            f"вердикт: нижняя граница архива WAL — {self.boundary}, хранимых копий-основ "
            f"{len(self.kept)}: " + ", ".join(self.kept)
        )


def wal_boundary(bases_dir: Path, keep: int = BASE_KEEP_DEFAULT) -> BoundaryReport:
    """Нижняя граница уборки архива WAL — по хранимым копиям-основам, а не по возрасту сегментов.

    Замысел в том, что ни один сегмент не удалится, пока не вычислено, какой WAL нужен самой старой
    из хранимых копий-основ (`ADR-029` п. 28). Граница берётся не из `stop_wal_file`, а из
    `start_wal_file`: доигрывание нужно копии с её первой же записи, поэтому самый ранний нужный
    сегмент среди копий, которые переживут ретенцию, и есть нижняя граница.

    `keep` — та же глубина, которую применит `plan_base_retention`: граница обязана считаться по тому
    же набору копий, который останется после уборки. Иначе ретенция копий и уборка архива разойдутся,
    и архив потеряет диапазон, нужный оставшейся копии, — то есть молча потеряет RPO.
    """
    snapshot = scan_bases(bases_dir)
    if not snapshot.entries:
        return BoundaryReport(
            boundary=None,
            kept=(),
            notes=(
                "в каталоге нет ни одной копии-основы: нижняя граница архива WAL не вычисляется, "
                "ни один сегмент не удаляется (`ADR-029` п. 23)",
            ),
            alert="NO_BASE_COPY",
        )
    plan = plan_base_retention(snapshot, keep=keep)
    kept_names = tuple(entry.name for entry in plan.keep)
    notes: list[str] = []
    lowest: str | None = None
    for entry in plan.keep:
        start = entry.start_wal_file
        if start is None:
            notes.append(
                f"{entry.name}: в манифесте нет пригодного `start_wal_file` — граница по всей "
                "совокупности копий считается только когда она есть у каждой хранимой копии"
            )
            continue
        if SEGMENT_RE.fullmatch(start) is None:
            notes.append(f"{entry.name}: `start_wal_file` {start!r} вне грамматики сегмента")
            continue
        if lowest is None or int(start, 16) < int(lowest, 16):
            lowest = start
    if lowest is None:
        if not notes:
            notes.append(
                "ни у одной из хранимых копий-основ нет пригодного `start_wal_file` — граница не "
                "вычисляется (`ADR-029` п. 23)"
            )
        return BoundaryReport(
            boundary=None, kept=kept_names, notes=tuple(notes), alert="BOUNDARY_UNKNOWN"
        )
    return BoundaryReport(boundary=lowest, kept=kept_names, notes=())


# ─── наблюдение за содержимым носителя ────────────────────────────────────────────────


@dataclass(frozen=True)
class CarrierComponent:
    """Один каталог носителя: измерен он или нет, и сколько в нём места.

    `measured = False` — отдельное состояние, а не нулевой объём: несуществующий каталог и пустой
    каталог дают один и тот же ноль байт, но значат противоположное (первый — «носитель не
    собран», второй — «копий ещё нет»). Смешать их — значит получить зелёный вердикт там, где
    спрашивать было не о чём.
    """

    label: str
    path: Path
    measured: bool
    total_bytes: int
    files: int
    tmp_files: int
    links: tuple[str, ...]


@dataclass(frozen=True)
class CarrierObservation:
    """Итог наблюдения: объём по каталогам, доля потолка и вердикт коридора роста."""

    carrier: Path
    cap_bytes: int
    components: tuple[CarrierComponent, ...]
    total_bytes: int
    verdict: str
    notes: tuple[str, ...]

    @property
    def missing(self) -> tuple[str, ...]:
        return tuple(component.label for component in self.components if not component.measured)

    @property
    def warn_bytes(self) -> int:
        return int(self.cap_bytes * OBSERVE_WARN_FRACTION)

    @property
    def critical_bytes(self) -> int:
        return int(self.cap_bytes * OBSERVE_CRITICAL_FRACTION)

    @property
    def percent(self) -> int:
        """Доля потолка целым вниз: 79.9 % — это ещё не критический порог."""
        if self.cap_bytes <= 0:
            return 0
        return int(self.total_bytes * 100 // self.cap_bytes)

    @property
    def segments_to_warn(self) -> int:
        """Сколько сегментов WAL поместится до предупреждающего порога.

        Ответ даётся сегментами, потому что оператор архива думает именно ими: `archive_timeout`
        отдаёт сегменты (`ADR-029` п. 31), и ровно сегментами считается хвост под границей уборки
        (`scripts/wal_catalog.py`, `--keep-segments`).
        """
        return max(0, (self.warn_bytes - self.total_bytes) // WAL_SEGMENT_BYTES)

    @property
    def segments_to_critical(self) -> int:
        return max(0, (self.critical_bytes - self.total_bytes) // WAL_SEGMENT_BYTES)

    @property
    def alert(self) -> bool:
        """Коду 3 подверждены два вердикта: критический ярус и неполное измерение.

        Предупреждение отвечает нулём — это плановое действие, а не отказ прогона. Неполное
        измерение отвечает 3, потому что зелёный ответ о трети носителя выглядит как ответ о
        носителе: оператор решит, что коридор выдержан, хотя спрашивать было не о чём. Пятых кодов
        не появляется (`ADR-029` п. 8), и `1` остаётся занят `scripts/audit_verify.py`.
        """
        return self.verdict in (ARCHIVE_CRITICAL, ARCHIVE_PARTIAL)

    @property
    def verdict_line(self) -> str:
        share = f"{self.total_bytes} Б из потолка {self.cap_bytes} Б ({self.percent} %)"
        if self.verdict == ARCHIVE_PARTIAL:
            return (
                f"вердикт {ARCHIVE_PARTIAL}: измерено не всё — нет {', '.join(self.missing)}; "
                f"коридор роста не выносится, {share}; код 3"
            )
        if self.verdict == ARCHIVE_CRITICAL:
            return (
                f"вердикт {ARCHIVE_CRITICAL}: {share}, выше порога "
                f"{self.critical_bytes} Б ({OBSERVE_CRITICAL_FRACTION:.0%} потолка) — нужно "
                "решение человека: копия-основа (сдвигает нижнюю границу уборки WAL), ретенция "
                "копий и сегментов, либо пересмотр потолка заказчиком (TZ §15.5); код 3"
            )
        if self.verdict == ARCHIVE_WARN:
            return (
                f"вердикт {ARCHIVE_WARN}: {share}, коридор {self.warn_bytes}–"
                f"{self.critical_bytes} Б ({OBSERVE_WARN_FRACTION:.0%}–"
                f"{OBSERVE_CRITICAL_FRACTION:.0%} потолка): до критического порога "
                f"{self.segments_to_critical} сегмента(ов) по {WAL_SEGMENT_BYTES} Б — запланировать "
                "копию-основу и проверить, не отстала ли ретенция; код 0"
            )
        return (
            f"вердикт {ARCHIVE_OK}: {share} ниже {self.warn_bytes} Б "
            f"({OBSERVE_WARN_FRACTION:.0%} потолка); до предупреждающего порога "
            f"{self.segments_to_warn} сегмента(ов) по {WAL_SEGMENT_BYTES} Б; код 0"
        )


def _measure_tree(root: Path) -> tuple[int, int, int, tuple[str, ...], tuple[str, ...]]:
    """Обойти каталог без обхода по симлинкам: байты, число файлов, `.tmp.*` и сами симлинки.

    Считается `st_size` (`lstat`, симлинки в объём не входят), а не `st_blocks`: манифесты копий
    тоже оперируют байтами (`ADR-029` п. 6), и для не разреженных файлов это одна и та же величина.
    Симлинки не обходятся и не считаются: удалить по симлинку — значит удалить цель вне каталога
    (`ADR-005`), а посчитать их — значит приписать носителю чужие байты.

    Непрочитываемый каталог возвращается проблемой, а не молчаливым нулём: измерение, которое
    оборвалось, обязано сделать вердикт частичным (`ARCHIVE_PARTIAL`).
    """
    total = 0
    files = 0
    tmp_files = 0
    links: list[str] = []
    problems: list[str] = []
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError as error:
            problems.append(f"обход {current} не исполнен: {error}")
            continue
        for entry in entries:
            if entry.is_symlink():
                links.append(str(entry))
                continue
            if entry.is_dir():
                stack.append(entry)
                continue
            try:
                total += entry.lstat().st_size
            except OSError as error:
                problems.append(f"{entry}: размер не прочитан: {error}")
                continue
            files += 1
            if entry.name.startswith(_TMP_PREFIX):
                tmp_files += 1
    return total, files, tmp_files, tuple(sorted(links)), tuple(sorted(problems))


def observe_carrier(carrier_dir: Path, cap_bytes: int = CAP_BYTES_DEFAULT) -> CarrierObservation:
    """Измерить носитель целиком и вынести вердикт коридора роста.

    Наблюдение спрашивает про **весь** носитель, а не про каталог дампов. `ADR-002` п. 3 формулирует
    потолок «на все дампы», и ретенция дампов сверяется с ним по-прежнему только с дампами
    (`plan_retention`); расширение объекта наблюдения на `bases` и `wal` — решение `ADR-034`: у
    копии-основы и архива WAL свой потолок не задан, а физический лимит один, и вырастает он именно
    сегментами, которые убираются по границе копии-основы (`ADR-029` п. 23).

    Носитель обязан существовать; отсутствие отдельного каталога — не отказ инструмента, а
    содержательный ответ `ARCHIVE_PARTIAL`: до заводки каталога хозяйским порядком спрашивать не о
    чём, и это надо видеть строкой, а не кодом ошибки использования.
    """
    if not carrier_dir.exists():
        raise CatalogError(
            EXIT_USAGE,
            f"каталог носителя {carrier_dir} не существует: наблюдение не о чём спрашивать "
            "(каталог заводит хозяйский порядок, ADR-002 п. 1)",
        )
    if carrier_dir.is_symlink() or not carrier_dir.is_dir():
        raise CatalogError(
            EXIT_USAGE,
            f"{carrier_dir} — симлинк или не каталог: каталог резервных копий не должен вести "
            "наружу (ADR-005)",
        )

    components: list[CarrierComponent] = []
    notes: list[str] = []
    incomplete = False
    for label in CARRIER_DIRS:
        path = carrier_dir / label
        if path.is_symlink() or not path.is_dir():
            components.append(
                CarrierComponent(
                    label=label,
                    path=path,
                    measured=False,
                    total_bytes=0,
                    files=0,
                    tmp_files=0,
                    links=(),
                )
            )
            notes.append(
                f"{label}: {path} не является каталогом (или это симлинк) — в измерение он не "
                "войдёт (`ADR-005`); каталог носителя заводит хозяйский порядок, `ADR-002` п. 1"
            )
            incomplete = True
            continue
        total, files, tmp_files, links, problems = _measure_tree(path)
        if problems:
            incomplete = True
            notes.extend(problems)
        if links:
            notes.append(
                f"{label}: симлинки не измерятся и не удалятся никогда: {', '.join(links)}"
            )
        if tmp_files:
            notes.append(
                f"{label}: временных файлов архиватора — {tmp_files}; они посчитаны, потому что "
                "место на разделе занимает уже файл, а не результат `mv` (`ADR-029` п. 15)"
            )
        components.append(
            CarrierComponent(
                label=label,
                path=path,
                measured=True,
                total_bytes=total,
                files=files,
                tmp_files=tmp_files,
                links=links,
            )
        )

    total_bytes = sum(component.total_bytes for component in components)
    if incomplete:
        verdict = ARCHIVE_PARTIAL
    elif total_bytes > int(cap_bytes * OBSERVE_CRITICAL_FRACTION):
        verdict = ARCHIVE_CRITICAL
    elif total_bytes >= int(cap_bytes * OBSERVE_WARN_FRACTION):
        verdict = ARCHIVE_WARN
    else:
        verdict = ARCHIVE_OK
    if total_bytes == 0 and not incomplete:
        notes.append(
            "носитель пуст: копий и сегментов нет, восстанавливать нечего (`ADR-029` п. 23)"
        )
    return CarrierObservation(
        carrier=carrier_dir,
        cap_bytes=cap_bytes,
        components=tuple(components),
        total_bytes=total_bytes,
        verdict=verdict,
        notes=tuple(notes),
    )


# ─── состав копий: сколько копий какого класса лежит и как глубоко можно откатиться ──────────
#
# (`ADR-035`, `T-702` хвост `R2c`.) Наблюдение (`ADR-034`) отвечает на вопрос «сколько места занято»,
# сводка состава — на вопрос «что именно там лежит»: сколько копий каждого класса, когда снята
# свежайшая, есть ли копии без `.sha256`/`.meta` (такую нельзя проверить, то есть «копия есть» и
# «копия годится» — разные утверждения), имена вне грамматики и симлинки, и до какой позиции архива
# WAL хватает хранимых копий-основ. Вопрос задан `ADR-029` п. 35 как названный риск: копии-основы и
# ретенция ручные, поэтому глубина отката равна возрасту старейшей копии-основы, и оператор обязан
# видеть это до инцидента, а не после.
#
# Числа, с которыми сравнивается состав, — контрактные, а не выдуманные: глубина дампов
# `KEEP_BY_KIND` (3+2+3 — `TZ` §14.10, `ADR-002` п. 3) и глубина копий-основ `BASE_KEEP_DEFAULT`
# (`ADR-029` п. 27; то же число, что у ретенции копий-основ и у границы WAL). Порога возраста здесь
# нет сознательно: расписание копий-основ заводит только заказчик (`ADR-003`), и порог «копия
# устарела» без расписания был бы числом из воздуха (`ADR-034`). Возраст называется числом, но не
# оценивается.
#
# Сводка ничего не удаляет и не записывает: право выбирать файлы остаётся за ретенцией копий
# (`plan_retention`, `plan_base_retention`) и за границей копии-основы (`ADR-029` п. 23). Граница WAL
# берётся ровно из той же функции, которую спрашивает уборка архива: две разные границы в двух
# местах означали бы «сводка показывает одно, а уборка вырезает по другому».

#: Ярусы состава. Машинный токен в последней строке — тот же порядок, что у наблюдения (`ADR-034`)
#: и уборки WAL (`ADR-029` п. 34): прокол разбирается по токену, а не по пересказу.
COPIES_OK: Final = "COPIES_OK"
#: Набор неполон или брак в составе: класс ниже контрактной глубины, копия без бокового файла,
#: имя вне грамматики, симлинк, или граница WAL не вычисляется при наличии копий-основ.
COPIES_INCOMPLETE: Final = "COPIES_INCOMPLETE"
#: Одного из двух классов копий нет вовсе: ни дампов, или ни одной копии-основы. Восстанавливать
#: нечем — это не «мало», это «нечего».
COPIES_MISSING: Final = "COPIES_MISSING"
#: Один из трёх каталогов носителя не виден или не прочитан: считать состав не по чему. Тот же
#: смысл, что у `ARCHIVE_PARTIAL` (`ADR-034`): зелёный ответ о части носителя неотличим от
#: зелёного ответа о носителе.
COPIES_UNMEASURED: Final = "COPIES_UNMEASURED"
COPIES_VERDICTS: Final[tuple[str, ...]] = (
    COPIES_OK,
    COPIES_INCOMPLETE,
    COPIES_MISSING,
    COPIES_UNMEASURED,
)


@dataclass(frozen=True)
class CensusDir:
    """Один каталог носителя в своде состава: виден он или нет, и почему нет."""

    label: str
    path: Path
    present: bool
    reason: str


@dataclass(frozen=True)
class ClassCount:
    """Счёт одного класса копий: сколько лежит, сколько требует контракт, когда сняты крайние.

    Метки читаются из имён (`ADR-029` п. 4): `mtime` правится любой копировальной командой и
    вчерашняя копия, перенесённая сегодня, выглядела бы свежей.
    """

    label: str
    stored: int
    quota: int
    newest: datetime | None
    oldest: datetime | None


@dataclass(frozen=True)
class CopyCensus:
    """Состав копий на носителе и вердикт о нём.

    `deficits` — короткие формулировки того, что не сходится (они же попадают в строку вердикта),
    `over_quota` — классы, где копий больше контрактной глубины: это не недобор, а след того, что
    ретенция не исполнялась, и на вердикт оно не влияет.
    """

    carrier: Path
    now: datetime
    directories: tuple[CensusDir, ...]
    classes: tuple[ClassCount, ...]
    base: ClassCount
    #: Метка старейшей копии-основы, которую ретенция **оставляет** (`wal_boundary.kept`): именно
    #: её возраст и есть глубина отката, а не возраст самой старой лежащей копии — той уже может не
    #: хватать WAL, потому что граница уборки считается по оставшимся копиям (`ADR-029` п. 28).
    rollback_moment: datetime | None
    dump_orphans: int
    dump_unknown: int
    dump_links: int
    base_orphans: int
    base_unknown: int
    base_links: int
    boundary: str | None
    boundary_alert: str | None
    verdict: str
    missing_dirs: tuple[str, ...]
    empty_groups: tuple[str, ...]
    deficits: tuple[str, ...]
    over_quota: tuple[str, ...]
    notes: tuple[str, ...]

    @property
    def measured(self) -> bool:
        return not self.missing_dirs

    @property
    def dumps_stored(self) -> int:
        return sum(item.stored for item in self.classes)

    @property
    def rollback_days(self) -> int | None:
        """Возраст старейшей копии-основы из оставляемого ретенцией набора — глубина отката.

        `ADR-029` п. 35: глубина отката равна возрасту старейшей копии-основы. Считается по тому же
        набору, по которому считается и нижняя граница архива WAL (`wal_boundary`, `ADR-029` п. 28):
        возраст копии, под которую архив уже убран, обещать восстановление не вправе.
        """
        if self.rollback_moment is None:
            return None
        return _age_days(self.rollback_moment, self.now)

    @property
    def alert(self) -> bool:
        """Коду 3 подверждены два вердикта: копий нет вовсе и состава не видно.

        Неполный состав отвечает 0 по той же причине, что и `ARCHIVE_WARN` (`ADR-034`): это
        предупреждение о штатной ручной схеме, а не отказ прогона. Порог возраста, который сделал
        бы «мало и давно» отказом, контрактом не задан (`ADR-003`, `ADR-034`).
        """
        return self.verdict in (COPIES_MISSING, COPIES_UNMEASURED)

    @property
    def counts_line(self) -> str:
        parts = [f"{item.label} {item.stored}/{item.quota}" for item in self.classes]
        parts.append(f"основы {self.base.stored}/{self.base.quota}")
        depth = (
            f"глубина отката ≈ {self.rollback_days} сут (возраст старейшей копии-основы, которую "
            f"ретенция оставляет), нижняя граница WAL {self.boundary}"
            if self.boundary is not None
            else f"нижняя граница архива WAL не вычисляется ({self.boundary_alert or 'нет каталога bases'})"
        )
        return f"копии: {', '.join(parts)}; {depth}"

    @property
    def verdict_line(self) -> str:
        counts = self.counts_line
        if self.verdict == COPIES_UNMEASURED:
            return (
                f"вердикт {COPIES_UNMEASURED}: каталог носителя собран не полностью — нет "
                f"{', '.join(self.missing_dirs)}; {counts}; код 3"
            )
        if self.verdict == COPIES_MISSING:
            return (
                f"вердикт {COPIES_MISSING}: нет {' и '.join(self.empty_groups)} — восстанавливать "
                f"нечем; {counts}; код 3"
            )
        if self.verdict == COPIES_INCOMPLETE:
            return (
                f"вердикт {COPIES_INCOMPLETE}: {counts}; не сходится: "
                f"{'; '.join(self.deficits)}; код 0"
            )
        extra = f"; сверх глубины: {', '.join(self.over_quota)}" if self.over_quota else ""
        return f"вердикт {COPIES_OK}: {counts}{extra}; все классы на контрактной глубине; код 0"


def _age_days(moment: datetime, now: datetime) -> int:
    """Возраст копии в целых сутках вниз: 47 часов — это ещё вторые сутки, а не третьи.

    Метка берётся из имени копии (`ADR-029` п. 4). Будущая метка (расхождение часов площадки)
    даёт 0, а не отрицательный возраст: отрицательная глубина отката читалась бы как «копия из
    будущего», и вывод стал бы недостоверным вместо честного «свежей считаем».
    """
    delta = (now - moment).total_seconds()
    return 0 if delta <= 0 else int(delta // 86_400)


def _label_of(moment: datetime | None) -> str:
    """Метка копии в форме имени; пустое место печатается прочерком, а не пустой строкой."""
    return moment.strftime(_UTC_FMT) if moment is not None else "—"


#: Голова схемы в манифесте копии названа тем же именем, что и запись реестра
#: `deploy/backup/control_queries.toml`. Второго имени у этой величины быть не может: манифест
#: хранит ровно те значения, которые снял реестр, и разопись расхождения «реестр ↔ схема» держится
#: на том, что оба места зовут одну и ту же величину одинаково.
CONTROL_HEAD_KEY: Final = "alembic_head"


@dataclass(frozen=True)
class CopyControl:
    """Снимок контрольных значений копии дампа: имя копии, её метка и перечень величин."""

    copy: str
    moment: str
    values: Mapping[str, str]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self.values))

    @property
    def head(self) -> str | None:
        value = self.values.get(CONTROL_HEAD_KEY)
        return value or None


@dataclass(frozen=True)
class ControlProbe:
    """Что удалось снять с последней копии, и почему не удалось — если не удалось."""

    control: CopyControl | None
    reasons: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.control is not None and self.control.head is not None


def newest_dump_control(carrier_dir: Path) -> ControlProbe:
    """Контрольные значения самой свежей копии дампа на носителе (`ADR-078`).

    Значения берутся из манифеста `*.dump.meta` — того же файла, который пишет `backup.sh` и по
    которому сверяет копию `restore-verify.sh` (`ADR-029` п. 26). Содержимое самой копии не
    читается: чтобы назвать голову схемы и перечень снятых величин, манифеста достаточно, а
    расшифровка — отдельная церемония с ключом (`ADR-029` п. 13). Метка времени — из имени
    копии, а не из `mtime` (`ADR-029` п. 4).

    Каждый отказ назван словами, а не сведён к пустому значению: «каталога дампов нет», «копий
    нет», «копий нет, но файлы с чужими именами лежат», «у копии нет манифеста», «манифест не
    читается», «манифест не содержит раздела control», «раздел control пуст», «в манифесте нет
    головы схемы» — восемь разных положений площадки, и ни одно из них не равно «значения
    совпали» (восемь же держит проверка `test_восемь_отказов_разбора_названы_разными_причинами`).
    """
    if not carrier_dir.exists():
        raise CatalogError(
            EXIT_USAGE,
            f"каталог носителя {carrier_dir} не существует: контрольные значения спрашивать "
            "не о чём (каталог заводит хозяйский порядок, ADR-002 п. 1)",
        )
    if carrier_dir.is_symlink() or not carrier_dir.is_dir():
        raise CatalogError(
            EXIT_USAGE,
            f"{carrier_dir} — симлинк или не каталог: каталог резервных копий не должен вести "
            "наружу (ADR-005)",
        )
    dumps = carrier_dir / CARRIER_DUMPS
    if dumps.is_symlink() or not dumps.is_dir():
        return ControlProbe(
            control=None,
            reasons=(f"каталога {CARRIER_DUMPS} на носителе нет — копий дампов не видно",),
        )
    try:
        snapshot = scan_catalog(dumps)
    except CatalogError as error:
        return ControlProbe(control=None, reasons=(error.detail,))
    if not snapshot.entries:
        hint = ""
        if snapshot.unknown:
            shown = ", ".join(sorted(snapshot.unknown)[:5])
            tail = "…" if len(snapshot.unknown) > 5 else ""
            hint = (
                f" — при этом в {CARRIER_DUMPS} лежат файлы с именами вне грамматики целости: "
                f"{shown}{tail}"
            )
        return ControlProbe(
            control=None,
            reasons=(f"в {CARRIER_DUMPS} нет ни одной копии дампа{hint}",),
        )
    newest = snapshot.entries[0]
    parsed = parse_dump_name(newest.name)
    if parsed is None:
        return ControlProbe(control=None, reasons=(f"имя копии {newest.name} не разбирается",))
    meta_path = dumps / parsed.meta_file
    if not meta_path.is_file():
        return ControlProbe(
            control=None,
            reasons=(f"у копии {newest.name} нет манифеста {parsed.meta_file}",),
        )
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return ControlProbe(
            control=None,
            reasons=(f"манифест {parsed.meta_file} копии {newest.name} не читается: {error}",),
        )
    if not isinstance(raw, dict):
        return ControlProbe(
            control=None,
            reasons=(f"манифест {parsed.meta_file} обязан быть объектом JSON",),
        )
    section = raw.get("control")
    if "control" not in raw:
        return ControlProbe(
            control=None,
            reasons=(
                f"манифест копии {newest.name} не содержит раздела control — контрольные "
                "значения этой копией не измерялись",
            ),
        )
    if not isinstance(section, dict) or not section:
        return ControlProbe(
            control=None,
            reasons=(
                f"раздел control манифеста копии {newest.name} пуст или не является объектом — "
                "копия снята без перечня величин (реестр читается до снятия дампа)",
            ),
        )
    values = {
        str(key): str(value)
        for key, value in section.items()
        if isinstance(value, str | int | float | bool)
    }
    control = CopyControl(
        copy=newest.name,
        moment=newest.when.strftime(_UTC_FMT),
        values=values,
    )
    reasons: tuple[str, ...] = ()
    if control.head is None:
        reasons = (f"в манифесте копии {newest.name} нет значения {CONTROL_HEAD_KEY}",)
    return ControlProbe(control=control, reasons=reasons)


def copy_census(
    carrier_dir: Path,
    *,
    now: datetime | None = None,
    keep: int = BASE_KEEP_DEFAULT,
) -> CopyCensus:
    """Собрать состав копий: что лежит в `dumps` и `bases`, и до какой границы WAL хватает архива.

    Отсутствие целого каталога — не отказ инструмента, а содержательный вердикт
    `COPIES_UNMEASURED`: счёт по тем каталогам, которые видны, всё равно печатается, но зелёным
    он не становится (тот же приём, что у `ARCHIVE_PARTIAL` в `ADR-034`). Несуществующий корень
    носителя — отказ по аргументам (`EXIT_USAGE`): спрашивать не о чём, и это видно по коду 2
    (набор кодов замкнут, `ADR-029` п. 8).

    `keep` — та же глубина копий-основ, что у `plan_base_retention` и `wal_boundary`: одно число на
    ретенцию, границу и сводку. Развести его на два места значило бы получить сводку, которая
    считает по одному набору копий, а уборка архива — по другому.
    """
    if not carrier_dir.exists():
        raise CatalogError(
            EXIT_USAGE,
            f"каталог носителя {carrier_dir} не существует: состава копий не о чем спрашивать "
            "(каталог заводит хозяйский порядок, ADR-002 п. 1)",
        )
    if carrier_dir.is_symlink() or not carrier_dir.is_dir():
        raise CatalogError(
            EXIT_USAGE,
            f"{carrier_dir} — симлинк или не каталог: каталог резервных копий не должен вести "
            "наружу (ADR-005)",
        )
    if keep < 1:
        raise CatalogError(EXIT_USAGE, f"глубина копий-основ обязана быть не меньше 1; {keep}")
    moment = now if now is not None else datetime.now(UTC)

    directories: list[CensusDir] = []
    notes: list[str] = []
    for label in CARRIER_DIRS:
        path = carrier_dir / label
        if path.is_symlink():
            directories.append(
                CensusDir(
                    label=label,
                    path=path,
                    present=False,
                    reason="это симлинк — он ведёт наружу каталога (ADR-005)",
                )
            )
        elif not path.is_dir():
            directories.append(
                CensusDir(
                    label=label,
                    path=path,
                    present=False,
                    reason="каталога нет, или это не каталог, или нет права на чтение",
                )
            )
        else:
            directories.append(CensusDir(label=label, path=path, present=True, reason=""))
    missing = [directory.label for directory in directories if not directory.present]
    for directory in directories:
        if not directory.present:
            notes.append(f"{directory.label}: {directory.reason} — состав по нему не считается")

    classes: list[ClassCount] = []
    base = ClassCount(label=BASE_CLASS_FULL, stored=0, quota=keep, newest=None, oldest=None)
    dump_orphans = dump_unknown = dump_links = 0
    base_orphans = base_unknown = base_links = 0
    boundary: str | None = None
    boundary_alert: str | None = None
    rollback_moment: datetime | None = None

    if CARRIER_DUMPS not in missing:
        try:
            snapshot = scan_catalog(carrier_dir / CARRIER_DUMPS)
        except (CatalogError, OSError) as error:
            missing.append(CARRIER_DUMPS)
            reason = error.detail if isinstance(error, CatalogError) else str(error)
            notes.append(f"dumps: каталог не прочитан ({reason}) — состав по нему не считается")
        else:
            dump_orphans, dump_unknown, dump_links = (
                len(snapshot.orphans),
                len(snapshot.unknown),
                len(snapshot.links),
            )
            for kind in KINDS:
                same = tuple(entry for entry in snapshot.entries if entry.kind == kind)
                classes.append(
                    ClassCount(
                        label=kind,
                        stored=len(same),
                        quota=KEEP_BY_KIND[kind],
                        newest=same[0].when if same else None,
                        oldest=same[-1].when if same else None,
                    )
                )
            for orphan in snapshot.orphans:
                notes.append(f"{orphan.name}: {orphan.why}")

    if CARRIER_BASES not in missing:
        try:
            bases_snapshot = scan_bases(carrier_dir / CARRIER_BASES)
        except (CatalogError, OSError) as error:
            missing.append(CARRIER_BASES)
            reason = error.detail if isinstance(error, CatalogError) else str(error)
            notes.append(f"bases: каталог не прочитан ({reason}) — состав по нему не считается")
        else:
            base_orphans, base_unknown, base_links = (
                len(bases_snapshot.orphans),
                len(bases_snapshot.unknown),
                len(bases_snapshot.links),
            )
            base = replace(
                base,
                stored=len(bases_snapshot.entries),
                newest=bases_snapshot.entries[0].when if bases_snapshot.entries else None,
                oldest=bases_snapshot.entries[-1].when if bases_snapshot.entries else None,
            )
            for orphan in bases_snapshot.orphans:
                notes.append(f"{orphan.name}: {orphan.why}")
            bounds = wal_boundary(carrier_dir / CARRIER_BASES, keep=keep)
            boundary, boundary_alert = bounds.boundary, bounds.alert
            kept_names = set(bounds.kept)
            kept_entries = [entry for entry in bases_snapshot.entries if entry.name in kept_names]
            rollback_moment = kept_entries[-1].when if kept_entries else None
            for note in bounds.notes:
                notes.append(note)

    deficits: list[str] = []
    over_quota: list[str] = []
    empty_groups: list[str] = []
    if CARRIER_DUMPS not in missing and not any(counter.stored for counter in classes):
        empty_groups.append("дампов")
    if CARRIER_BASES not in missing and base.stored == 0:
        empty_groups.append("копий-основ")
    for counter in classes:
        if counter.stored < counter.quota:
            deficits.append(
                f"{counter.label}: лежит {counter.stored}, контракт требует {counter.quota}"
            )
        elif counter.stored > counter.quota:
            over_quota.append(f"{counter.label}: {counter.stored} против {counter.quota}")
    if CARRIER_BASES not in missing and base.stored > base.quota:
        over_quota.append(f"основы: {base.stored} против {base.quota}")
        notes.append(
            "копий-основ сверх глубины: граница уборки WAL и глубина отката считаются по "
            f"{base.quota} свежайшим, возраст остальных на глубину не влияет (`ADR-029` п. 28)"
        )
    if CARRIER_BASES not in missing and 0 < base.stored < base.quota:
        deficits.append(f"основы: лежит {base.stored}, храним {base.quota}")
    if CARRIER_DUMPS not in missing and dump_orphans:
        deficits.append(f"дампы: копий без боковых файлов {dump_orphans}")
    if CARRIER_BASES not in missing and base_orphans:
        deficits.append(f"основы: копий без боковых файлов {base_orphans}")
    if dump_unknown:
        deficits.append(f"дампы: имён вне грамматики {dump_unknown}")
    if base_unknown:
        deficits.append(f"основы: имён вне грамматики {base_unknown}")
    if dump_links:
        deficits.append(f"дампы: симлинков {dump_links}")
    if base_links:
        deficits.append(f"основы: симлинков {base_links}")
    if boundary is None and base.stored > 0:
        deficits.append(f"граница WAL не вычисляется ({boundary_alert or 'BOUNDARY_UNKNOWN'})")
    if over_quota:
        notes.append(
            "копий сверх контрактной глубины: ретенция не исполнялась или копии приносили вручную — "
            "удаляет их только ретенция (`plan_retention`, `plan_base_retention`)"
        )
    if boundary is None and base.stored == 0 and CARRIER_BASES not in missing:
        notes.append(
            "копий-основ нет: нижняя граница архива WAL не вычисляется, уборка архива не удаляет "
            "ни одного сегмента (`ADR-029` п. 23)"
        )

    if missing:
        verdict = COPIES_UNMEASURED
    elif empty_groups:
        verdict = COPIES_MISSING
    elif deficits:
        verdict = COPIES_INCOMPLETE
    else:
        verdict = COPIES_OK

    return CopyCensus(
        carrier=carrier_dir,
        now=moment,
        directories=tuple(directories),
        classes=tuple(classes),
        base=base,
        rollback_moment=rollback_moment,
        dump_orphans=dump_orphans,
        dump_unknown=dump_unknown,
        dump_links=dump_links,
        base_orphans=base_orphans,
        base_unknown=base_unknown,
        base_links=base_links,
        boundary=boundary,
        boundary_alert=boundary_alert,
        verdict=verdict,
        missing_dirs=tuple(missing),
        empty_groups=tuple(empty_groups),
        deficits=tuple(deficits),
        over_quota=tuple(over_quota),
        notes=tuple(notes),
    )


# ─── вывод ────────────────────────────────────────────────────────────────────────────────────


def print_snapshot(snapshot: Snapshot, plan: Plan, out: TextIO) -> None:
    for entry in snapshot.entries:
        mark = "храним"
        for removal in plan.remove:
            if removal.entry.name == entry.name:
                mark = f"удаляем: {removal.reason}"
                break
        sides = "+".join(
            side.name.removeprefix(entry.name.removesuffix(_DUMP_SUFFIX)) for side in entry.sidecars
        )
        print(f"{entry.name} {entry.kind:<10} {entry.size:>12} [{sides}] {mark}", file=out)
    for note in plan.notes:
        print(f"замечание: {note}", file=out)
    print(plan.verdict, file=out)


def print_observation(observation: CarrierObservation, out: TextIO, prefix: str = "") -> None:
    """Печать наблюдения: строка на каталог, строка совокупного объёма, замечания, вердикт.

    Вердикт — последняя строка, как у плана уборки: «последняя строка вывода» и
    `awk 'END {print}'` остаются способом достать вердикт, не разбирая таблицу.

    `prefix` нужен второму носителю вывода: `scripts/wal_catalog.py` печатает наблюдение рядом с
    планом уборки, и две строки «вердикт …» в одном выводе должен различать и человек, и проба.
    """
    for component in observation.components:
        state = "измерен" if component.measured else "не измерен"
        print(
            f"{prefix}каталог\t{component.label}\t{state}\t{component.total_bytes}\t"
            f"{component.files}\t{component.tmp_files}\t{component.path}",
            file=out,
        )
    print(
        f"{prefix}носитель\t{observation.total_bytes}\t{observation.cap_bytes}\t"
        f"{observation.percent}",
        file=out,
    )
    for note in observation.notes:
        print(f"{prefix}замечание: {note}", file=out)
    print(f"{prefix}{observation.verdict_line}", file=out)


def print_census(census: CopyCensus, out: TextIO, prefix: str = "") -> None:
    """Печать состава копий: каталоги, счёт по классам, брак, граница WAL, замечания, вердикт.

    Вердикт — последняя строка, как у наблюдения и плана уборки: «последняя строка вывода» и
    `awk 'END {print}'` остаются способом достать вердикт, не разбирая таблицы. Поля разделены
    табуляцией, пустое место — прочерк: пустое поле в машинном разборе неотличимо от нуля, а
    «копий нет» и «копий ноль» — как раз тот случай, где ноль правдив, но не про то же.
    """
    for directory in census.directories:
        state = "есть" if directory.present else f"нет ({directory.reason})"
        print(
            f"{prefix}копии\tкаталог\t{directory.label}\t{state}\t{directory.path}",
            file=out,
        )
    for counter in census.classes:
        age = "—" if counter.newest is None else _age_days(counter.newest, census.now)
        print(
            f"{prefix}копии\tдамп\t{counter.label}\tлежит={counter.stored}\t"
            f"контракт={counter.quota}\t"
            f"свежайшая={_label_of(counter.newest)}\tвозраст_сут={age}",
            file=out,
        )
    rollback = "—" if census.rollback_days is None else census.rollback_days
    oldest_age = "—" if census.base.oldest is None else _age_days(census.base.oldest, census.now)
    print(
        f"{prefix}копии\tоснова\t{census.base.label}\tлежит={census.base.stored}\t"
        f"контракт={census.base.quota}\tсвежайшая={_label_of(census.base.newest)}\t"
        f"старейшая={_label_of(census.base.oldest)}\tвозраст_старейшей_сут={oldest_age}",
        file=out,
    )
    print(
        f"{prefix}копии\tбрак\tдампы\tсироты={census.dump_orphans}\t"
        f"чужих_имён={census.dump_unknown}\tсимлинков={census.dump_links}",
        file=out,
    )
    print(
        f"{prefix}копии\tбрак\tосновы\tсироты={census.base_orphans}\t"
        f"чужих_имён={census.base_unknown}\tсимлинков={census.base_links}",
        file=out,
    )
    print(
        f"{prefix}копии\tграница\tWAL\t{census.boundary or '—'}\t{census.boundary_alert or '—'}\t"
        f"глубина_отката_сут={rollback}",
        file=out,
    )
    for note in census.notes:
        print(f"{prefix}замечание: {note}", file=out)
    print(f"{prefix}{census.verdict_line}", file=out)


# ─── CLI ──────────────────────────────────────────────────────────────────────────────────────


def cap_bytes_from_args(args: argparse.Namespace) -> int:
    """Потолок в байтах из аргументов прогона: один пересчёт на все инструменты.

    `--cap-bytes` нужен проверкам политики (маленький потолок дешевле потолка площадки),
    `--cap-gib` —
    человеку. Две формулировки одной величины в двух местах разошлись бы при первой правке, а
    расхождение здесь означает «ретенция считает потолок по одному числу, наблюдение — по другому».
    """
    if args.cap_bytes is not None:
        return int(args.cap_bytes)
    if args.cap_gib is not None:
        return int(args.cap_gib * 1024**3)
    return CAP_BYTES_DEFAULT


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Каталог дампов: имена, манифест, контрольные запросы, ретенция (T-702, ADR-029)."
    )
    parser.add_argument(
        "--tool",
        required=True,
        choices=(
            "name",
            "queries",
            "control-from-tsv",
            "meta",
            "verify",
            "list",
            "retention",
            "compare",
            "base-name",
            "base-meta",
            "base-verify",
            "base-facts",
            "base-list",
            "base-retention",
            "base-boundary",
            "observe",
            "copies",
        ),
        help="какую часть политики исполнить",
    )
    parser.add_argument("--kind", help="класс копии: daily, weekly, pre-deploy")
    parser.add_argument(
        "--utc", help="метка времени копии (ISO-8601 или форма имени); по умолчанию сейчас"
    )
    parser.add_argument("--catalog", type=Path, help="каталог дампов")
    parser.add_argument("--cap-gib", type=float, help="потолок объёма в ГиБ (по умолчанию 20)")
    parser.add_argument(
        "--cap-bytes", type=int, help="то же в байтах (для репетиций политики и проверок)"
    )
    parser.add_argument("--apply", action="store_true", help="удалить то, что разрешила политика")
    parser.add_argument("--registry", type=Path, help="файл реестра контрольных запросов")
    parser.add_argument("--out", type=Path, help="куда записать манифест")
    parser.add_argument(
        "--control-tsv", type=Path, help="файл с парами имя<TAB>значение (или '-' из stdin)"
    )
    parser.add_argument("--expected-meta", type=Path, help="манифест дампа (для --tool compare)")
    parser.add_argument(
        "--actual-tsv", type=Path, help="значения контрольных запросов восстановленной копии"
    )
    parser.add_argument("--dump-name", help="имя файла дампа (для --tool meta и --tool verify)")
    parser.add_argument("--plain-bytes", type=int, help="размер открытого дампа")
    parser.add_argument("--cipher-bytes", type=int, help="размер шифртекста")
    parser.add_argument("--cipher-sha256", help="sha256 шифртекста в hex")
    parser.add_argument(
        "--plain-sha256", help="sha256 открытого дампа в hex (после круговой расшифровки на месте)"
    )
    # Копия-основа (`ADR-029` пп. 24–29): свой каталог, своё имя, свои границы WAL. `--class`
    # разводится в `base_class`, потому что `args.class` — зарезервированное слово. `--keep` — и
    # глубина ретенции копий-основ, и сколько копий учитывать при вычислении границы WAL: это одно и
    # то же число, и развести его на два аргумента значило бы получить две границы.
    parser.add_argument("--bases-dir", type=Path, help="каталог копий-основ (`bases`)")
    # Наблюдение спрашивает про весь носитель: три каталога одним прогоном, а не «дампы плюс
    # ещё что-то отдельно». Отдельные замеры трёх каталогов складываются в уме оператора, а
    # складывание в уме — это то место, где 20-ГиБ потолок и обходят.
    parser.add_argument(
        "--carrier-dir",
        type=Path,
        help="корень носителя (`/var/backups/tbot`): наблюдение мерит dumps, bases и wal одним "
        "замером, сводка состава читает dumps и bases и смотрит наличие wal (`ADR-035`)",
    )
    parser.add_argument("--base-name", help="имя шифртекста копии-основы")
    parser.add_argument("--class", dest="base_class", help="подкласс копии-основы: full")
    parser.add_argument("--keep", type=int, help="сколько копий-основ хранить (по умолчанию 2)")
    parser.add_argument("--start-wal-file", help="первый сегмент WAL, нужный копии")
    parser.add_argument("--stop-wal-file", help="последний сегмент WAL, закрытый pg_switch_wal()")
    parser.add_argument("--system-identifier", help="идентификатор кластера из pg_control_system()")
    # `type=Path` обязателен, как у прочих `--*-tsv`: `_read_text` работает с путём (и с "-" как
    # stdin), а не со строкой. Замер CI 46566773790: без `type=Path` аргумент приезжал строкой,
    # `--tool base-meta` падал `AttributeError: 'str' object has no attribute 'read_text'` уже после
    # того, как копия была снята, зашифрована и записана, — то есть портил готовую копию вместо
    # отказа на разборе аргументов.
    parser.add_argument(
        "--recovery-tsv",
        type=Path,
        help="пачка recovery-параметров источника (имя<TAB>значение) из pg_settings",
    )
    parser.add_argument("--pgbb-version", default="", help="версия pg_basebackup, снявшая копию")
    parser.add_argument("--label", default="", help="метка копии, переданная pg_basebackup")
    parser.add_argument("--checkpoint", default="fast", help="режим чекпойнта копии: fast/spread")
    parser.add_argument(
        "--wal-included",
        default="no",
        help="вошёл ли WAL в архив копии (ожидалось no: копия снимается с --wal-method=none)",
    )
    parser.add_argument("--pg-version", default="", help="версия сервера, снятая дампом")
    parser.add_argument("--gpg-version", default="", help="версия gpg, которая шифровала")
    parser.add_argument(
        "--note", action="append", default=[], help="строка замечания в манифест (повторяемо)"
    )
    return parser


def _read_text(path: Path | None) -> str:
    if path is None:
        raise CatalogError(EXIT_USAGE, "не указан файл ввода")
    if str(path) == "-":
        return sys.stdin.read()
    return path.read_text(encoding="utf-8")


def run(args: argparse.Namespace) -> int:
    registry = (
        args.registry
        or Path(__file__).resolve().parent.parent / "deploy" / "backup" / "control_queries.toml"
    )
    if args.tool == "name":
        if not args.kind:
            raise CatalogError(EXIT_USAGE, "--tool name требует --kind")
        # Три имени подряд (дамп, чек-сумма, манифест): грамматика боковых файлов живёт только
        # здесь. Если бы оркестратор дописывал суффиксы сам, правка суффикса рассинхронизировала
        # бы «что записали» и «что удаляет ретенция» — а это ровно тот класс дефекта, где
        # проверка остаётся зелёной, а копия лежит без манифеста.
        name = new_name(args.kind, parse_moment(args.utc))
        print(name.dump_file)
        print(name.sha_file)
        print(name.meta_file)
        return EXIT_OK

    if args.tool == "queries":
        print(emit_sql(load_registry(registry)))
        return EXIT_OK

    if args.tool == "control-from-tsv":
        queries = load_registry(registry)
        values = control_from_tsv(_read_text(args.control_tsv), queries)
        for control_name in sorted(values):
            print(f"{control_name}\t{values[control_name]}")
        return EXIT_OK

    if args.tool == "meta":
        if not (args.out and args.kind and args.dump_name and args.control_tsv):
            raise CatalogError(
                EXIT_USAGE, "--tool meta требует --out, --kind, --dump-name, --control-tsv"
            )
        if args.plain_bytes is None or args.cipher_bytes is None:
            raise CatalogError(
                EXIT_USAGE, "--tool meta требует размеры открытого дампа и шифртекста"
            )
        if not args.cipher_sha256 or not args.plain_sha256:
            raise CatalogError(
                EXIT_USAGE, "--tool meta требует sha256 и шифртекста, и открытого дампа"
            )
        queries = load_registry(registry)
        values = control_from_tsv(_read_text(args.control_tsv), queries)
        parsed = DumpName(kind=parse_kind(args.kind), when=parse_moment(args.utc))
        if parsed.dump_file != args.dump_name:
            raise CatalogError(
                EXIT_USAGE,
                f"имя дампа {args.dump_name!r} не соответствует классу/метке ({parsed.dump_file})",
            )
        meta = build_meta(
            name=parsed,
            plain_bytes=args.plain_bytes,
            cipher_bytes=args.cipher_bytes,
            cipher_sha256=args.cipher_sha256,
            plain_sha256=args.plain_sha256,
            pg_version=args.pg_version,
            gpg_version=args.gpg_version,
            control=values,
            notes=tuple(args.note),
        )
        write_meta(args.out, meta)
        print(f"манифест {args.out.name} записан (контрольных значений {len(values)})")
        return EXIT_OK

    if args.tool == "compare":
        if not (args.expected_meta and args.actual_tsv):
            raise CatalogError(EXIT_USAGE, "--tool compare требует --expected-meta и --actual-tsv")
        queries = load_registry(registry)
        # Сверка читает из манифеста только `control`, поэтому набор обязательных полей здесь — общий
        # для обеих грамматик (дампа и копии-основы): с дамповым списком манифест копии отказывал бы
        # на отсутствующем `dump_file`, и PITR-репетиция теряла сверку ещё до сравнения значений.
        expected_meta = read_meta(args.expected_meta, keys=("meta_version", "kind", "control"))
        raw_control = expected_meta["control"]
        if not isinstance(raw_control, dict):
            raise CatalogError(
                EXIT_UNEXPECTED,
                f"в манифесте {args.expected_meta} поле control обязано быть объектом",
            )
        expected = {str(k): str(v) for k, v in raw_control.items()}
        actual = control_from_tsv(_read_text(args.actual_tsv), queries)
        verdict = compare_control(expected, actual, queries)
        for note in verdict.notes:
            print(note)
        if verdict.alert == "CONTROL_MISMATCH":
            print("вердикт: контрольные значения hard-яруса не совпали — копия не годится; код 3")
            return EXIT_ALERT
        if verdict.alert == "CONTROL_ADVISED":
            print(
                "вердикт: совпало всё, кроме advisory-яруса (между дампом и сверкой вошли строки); код 0"
            )
            return EXIT_OK
        print("вердикт: контрольные значения совпали; код 0")
        return EXIT_OK

    if args.tool == "verify":
        if args.catalog is None or not args.dump_name:
            raise CatalogError(
                EXIT_USAGE, "--tool verify требует --catalog и --dump-name (или вывод --tool list)"
            )
        queries = load_registry(registry)
        report = verify_copy(
            args.catalog,
            args.dump_name,
            queries,
            plain_bytes=args.plain_bytes,
            plain_sha256=args.plain_sha256,
        )
        for note in report.notes:
            print(f"замечание: {note}")
        print(report.verdict)
        if not report.ok:
            print("вердикт: копия не годится для восстановления (COPY_UNUSABLE); код 3")
            return EXIT_ALERT
        return EXIT_OK

    if args.tool == "list":
        if args.catalog is None:
            raise CatalogError(EXIT_USAGE, "--tool list требует --catalog")
        snapshot = scan_catalog(args.catalog)
        # Порядок «свежие вперёд» — тот же, что у ретенции: оркестратор берёт первую строку и
        # получает самую свежую копию, не пересобирая сортировку в оболочке.
        for entry in snapshot.entries:
            print(
                f"{entry.when.strftime(_UTC_FMT)}\t{entry.kind}\t{entry.name}\t{entry.size}",
                file=sys.stdout,
            )
        for orphan in snapshot.orphans:
            print(f"сирота: {orphan.name}: {orphan.why}", file=sys.stderr)
        for foreign in snapshot.unknown:
            print(f"имя вне грамматики: {foreign}", file=sys.stderr)
        if not snapshot.entries:
            print("в каталоге нет ни одной копии по грамматике", file=sys.stderr)
            return EXIT_ALERT
        return EXIT_OK

    # ─── копия-основа: имена, манифест, проверка, границы WAL (`ADR-029` пп. 24–29) ────────
    if args.tool == "base-name":
        bname = BaseName.new(parse_moment(args.utc), args.base_class or BASE_CLASS_FULL)
        print(bname.base_file)
        print(bname.sha_file)
        print(bname.meta_file)
        return EXIT_OK

    if args.tool == "base-meta":
        if not (args.out and args.base_name and args.control_tsv):
            raise CatalogError(
                EXIT_USAGE,
                "--tool base-meta требует --out, --base-name и --control-tsv (`ADR-029` п. 25)",
            )
        absent = [
            flag
            for flag, value in (
                ("--plain-bytes", args.plain_bytes),
                ("--cipher-bytes", args.cipher_bytes),
                ("--cipher-sha256", args.cipher_sha256),
                ("--plain-sha256", args.plain_sha256),
                ("--start-wal-file", args.start_wal_file),
                ("--stop-wal-file", args.stop_wal_file),
                ("--system-identifier", args.system_identifier),
                ("--recovery-tsv", args.recovery_tsv),
            )
            if value is None or value == ""
        ]
        if absent:
            raise CatalogError(
                EXIT_USAGE,
                "--tool base-meta требует " + ", ".join(absent) + ": манифест копии-основы без "
                "границ WAL и без круговой проверки шифртекста бесполезен — именно по нему "
                "инструмент решает, какой WAL нельзя удалять (`ADR-029` п. 25)",
            )
        parsed_base = parse_base_artifact_name(args.base_name)
        if parsed_base is None:
            raise CatalogError(
                EXIT_USAGE,
                f"имя {args.base_name!r} не соответствует грамматике копии-основы "
                "(tbot-base-<UTC>-full.base.tar.gpg)",
            )
        expect = BaseName.new(parse_moment(args.utc), parsed_base[0].cls)
        if expect.base_file != args.base_name:
            # Тот же контроль, что у дампа: имя — не украшение, а ключ ретенции и ключ границы WAL.
            raise CatalogError(
                EXIT_USAGE,
                f"имя копии-основы {args.base_name!r} не соответствует классу/метке "
                f"({expect.base_file})",
            )
        queries = load_registry(registry)
        values = control_from_tsv(_read_text(args.control_tsv), queries)
        meta = build_base_meta(
            name=expect,
            plain_bytes=args.plain_bytes,
            cipher_bytes=args.cipher_bytes,
            cipher_sha256=args.cipher_sha256,
            plain_sha256=args.plain_sha256,
            pg_version=args.pg_version,
            pgbb_version=args.pgbb_version,
            gpg_version=args.gpg_version,
            control=values,
            start_wal_file=args.start_wal_file,
            stop_wal_file=args.stop_wal_file,
            system_identifier=args.system_identifier,
            recovery=recovery_from_tsv(_read_text(args.recovery_tsv)),
            label=args.label,
            checkpoint=args.checkpoint,
            wal_included=args.wal_included,
            notes=tuple(args.note),
        )
        write_meta(args.out, meta, BASE_META_KEYS)
        return EXIT_OK

    if args.tool == "base-verify":
        if not (args.bases_dir and args.base_name):
            raise CatalogError(EXIT_USAGE, "--tool base-verify требует --bases-dir и --base-name")
        queries = load_registry(registry)
        bverify = verify_base(
            args.bases_dir,
            args.base_name,
            queries,
            plain_bytes=args.plain_bytes,
            plain_sha256=args.plain_sha256,
        )
        for note in bverify.notes:
            print(f"замечание: {note}")
        print(bverify.verdict)
        if not bverify.ok:
            print(
                "вердикт: копия-основа не годится для восстановления (COPY_UNUSABLE); код 3",
                file=sys.stderr,
            )
            return EXIT_ALERT
        return EXIT_OK

    if args.tool == "base-facts":
        if not (args.bases_dir and args.base_name):
            raise CatalogError(EXIT_USAGE, "--tool base-facts требует --bases-dir и --base-name")
        facts = base_facts(args.bases_dir, args.base_name)
        # Пары «ключ<TAB>значение» в закрытом порядке: оркестратор вытаскивает нужное `awk`-ом и не
        # разбирает JSON (`ADR-029` п. 17).
        for key in BASE_FACT_KEYS:
            print(f"{key}\t{facts[key]}")
        return EXIT_OK

    if args.tool == "base-list":
        if args.bases_dir is None:
            raise CatalogError(EXIT_USAGE, "--tool base-list требует --bases-dir")
        bsnapshot = scan_bases(args.bases_dir)
        for bentry in bsnapshot.entries:
            print(
                f"{bentry.when.strftime(_UTC_FMT)}\t{bentry.cls}\t{bentry.name}\t"
                f"{bentry.size}\t{bentry.start_wal_file or ''}",
                file=sys.stdout,
            )
        for orphan in bsnapshot.orphans:
            print(f"сирота: {orphan.name}: {orphan.why}", file=sys.stderr)
        for foreign in bsnapshot.unknown:
            print(f"имя вне грамматики: {foreign}", file=sys.stderr)
        for link in bsnapshot.links:
            print(f"симлинк: {link}: не удаляется (`ADR-005`)", file=sys.stderr)
        if not bsnapshot.entries:
            print("в каталоге нет ни одной копии-основы по грамматике", file=sys.stderr)
            return EXIT_ALERT
        return EXIT_OK

    if args.tool == "base-retention":
        if args.bases_dir is None:
            raise CatalogError(EXIT_USAGE, "--tool base-retention требует --bases-dir")
        blimit = BASE_KEEP_DEFAULT if args.keep is None else args.keep
        bsnapshot = scan_bases(args.bases_dir)
        bplan = plan_base_retention(bsnapshot, keep=blimit)
        for bentry in bplan.keep:
            print(f"храним\t{bentry.name}\t{bentry.size}")
        for removal in bplan.remove:
            print(
                f"удаляем\t{removal.entry.name}\t{removal.entry.size}\t{removal.reason}",
                file=sys.stdout,
            )
        for note in bplan.notes:
            print(f"замечание: {note}", file=sys.stderr)
        print(bplan.verdict)
        if args.apply and bplan.remove:
            removed = apply_base_plan(bplan)
            print(f"удалено файлов: {removed}, освобождено байт: {bplan.freed_bytes}")
        return EXIT_ALERT if bplan.alert else EXIT_OK

    if args.tool == "base-boundary":
        if args.bases_dir is None:
            raise CatalogError(EXIT_USAGE, "--tool base-boundary требует --bases-dir")
        blimit = BASE_KEEP_DEFAULT if args.keep is None else args.keep
        bnd = wal_boundary(args.bases_dir, keep=blimit)
        for bnote in bnd.notes:
            print(f"замечание: {bnote}", file=sys.stderr)
        print(bnd.verdict, file=sys.stderr)
        if bnd.boundary is None:
            return EXIT_ALERT
        print(bnd.boundary)
        return EXIT_OK

    if args.tool == "observe":
        if args.carrier_dir is None:
            raise CatalogError(
                EXIT_USAGE,
                "--tool observe требует --carrier-dir: порог роста считается по всему носителю "
                "(dumps + bases + wal), а не по одному каталогу",
            )
        observation = observe_carrier(args.carrier_dir, cap_bytes=cap_bytes_from_args(args))
        print_observation(observation, sys.stdout)
        return EXIT_ALERT if observation.alert else EXIT_OK

    if args.tool == "copies":
        if args.carrier_dir is None:
            raise CatalogError(
                EXIT_USAGE,
                "--tool copies требует --carrier-dir: состав копий читается по носителю целиком "
                "(dumps + bases + wal), а не по одному каталогу",
            )
        # `--keep` здесь то же число, что у ретенции копий-основ и у границы WAL: сводка, которая
        # считает по одному набору хранимых копий, а уборка архива — по другому, врала бы про
        # глубину отката (`ADR-029` п. 28).
        depth = BASE_KEEP_DEFAULT if args.keep is None else args.keep
        census = copy_census(args.carrier_dir, keep=depth)
        print_census(census, sys.stdout)
        return EXIT_ALERT if census.alert else EXIT_OK

    # --tool retention
    if args.catalog is None:
        raise CatalogError(EXIT_USAGE, "--tool retention требует --catalog")
    snapshot = scan_catalog(args.catalog)
    plan = plan_retention(snapshot, cap_bytes=cap_bytes_from_args(args))
    print_snapshot(snapshot, plan, sys.stdout)
    if args.apply and plan.remove:
        removed = apply_plan(plan)
        print(f"удалено файлов: {removed}, освобождено байт: {plan.freed_bytes}")
    return EXIT_ALERT if plan.alert else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except CatalogError as error:
        print(f"отказ: {error.detail}", file=sys.stderr)
        return error.code
    except OSError as error:
        print(f"отказ: {error}", file=sys.stderr)
        return EXIT_UNEXPECTED


if __name__ == "__main__":
    raise SystemExit(main())
