#!/usr/bin/env python3
"""Каталог дампов: имена, манифест, контрольные запросы и ретенция (TZ §14.10, `ADR-002`, `ADR-029`, `T-702` R1).

Модуль — единый источник истины про содержимое `/var/backups/tbot/dumps`: какую копию считать
ежедневной, как она называется, что записано в манифесте и какие копии удаляет ретенция. Оркестратор
`deploy/backup/backup.sh` имена не вычисляет и файлы не выбирает — он спрашивает здесь. Причина ровно
та же, что с `scripts/ca_policy.py`: значение или правило, продублированные в двух местах, расходятся
при первой же правке, а расхождение здесь означает «удалили не ту копию».

Модуль исполняется **штатным `python3` хоста площадки** (замер 2026-11-30: Python 3.12.3) и потому не
импортирует `packages.*` и не тянет `_bootstrap`: зависимостей приложения на хосте нет, состав
работает в контейнерах. Отсюда второе следствие — здесь нет `subprocess` (уровень подавлений 14,
добавлять `nosec` запрещено): вся работа с процессами остаётся в shell-оркестраторе.

Три решения, закреплённые явно:

* **контрактный набор копий не вырезается никогда.** `ADR-002` п. 3 и TZ §14.10 дают глубину
  «3 ежедневных + 2 еженедельных + 3 pre-deploy» и потолок 20 ГиБ. Порог не означает «удалить что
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
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from collections.abc import Sequence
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
#: Вердикт вынесен, но требует действия: потолок 20 ГиБ не покрывается контрактным набором.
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

#: Потолок на все дампы (TZ §14.10 «жёсткий потолок 20 ГиБ»). ГиБ, а не ГБ — как в контракте.
CAP_BYTES_DEFAULT: Final = 20 * 1024**3

_DUMP_SUFFIX: Final = ".dump.gpg"
_SHA_SUFFIX: Final = ".dump.sha256"
_META_SUFFIX: Final = ".dump.meta"

#: Грамматика имени. Дата в имени — UTC (TZ §2.7 «хранение в UTC»); по ней же ретенция
#: упорядочивает копии, поэтому метка времени файла (mtime) в политике не участвует вовсе:
#: `cp -p`, перенос тома и rsync меняют mtime, а возраст копии менять не должны.
_NAME_RE: Final = re.compile(
    r"^tbot-(?P<utc>\d{8}T\d{6}Z)-(?P<kind>daily|weekly|pre-deploy)"
    r"\.dump\.(?P<ext>gpg|sha256|meta)$"
)
_NAME_FMT: Final = "tbot-{utc}-{kind}"
_UTC_FMT: Final = "%Y%m%dT%H%M%SZ"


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
    """Один проход по каталогу дампов. Подкаталоги не обходятся: `wal/` и `base/` — другие ярусы."""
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
                Removal(entry=entry, reason="потолок 20 ГиБ: старейшая еженедельная сверх одной")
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


def write_meta(path: Path, meta: dict[str, object]) -> None:
    missing = [key for key in _META_KEYS if key not in meta]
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


def read_meta(path: Path) -> dict[str, object]:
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
    missing = [key for key in _META_KEYS if key not in meta]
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
) -> VerifyReport:
    """Собрать все находки по копии одним прогоном: файлы, хэши, размеры, перечень значений.

    Порядок не случаен: сначала наличие тройки (осиротевший манифест обязан читаться только вместе
    с дампом), затем манифест (он источник ожиданий), затем шифртекст против ожиданий. Значения
    круговой расшифровки (`plain_bytes`/`plain_sha256`) передаёт оркестратор: посчитать их здесь
    нечем — расшифровывает `gpg`, а процессов модуль не запускает.
    """
    if (plain_bytes is None) != (plain_sha256 is None):
        raise CatalogError(
            EXIT_USAGE, "размер и sha256 расшифрованного дампа передаются только парой"
        )
    parsed = parse_dump_name(dump_name)
    if parsed is None:
        raise CatalogError(EXIT_USAGE, f"имя {dump_name!r} не соответствует грамматике копии")
    cipher = catalog / dump_name
    sha_path = catalog / parsed.sha_file
    meta_path = catalog / parsed.meta_file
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

    meta = read_meta(meta_path)
    if str(meta["dump_file"]) != dump_name:
        notes.append(f"в манифесте имя {str(meta['dump_file'])!r}, проверяется {dump_name!r}")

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


# ─── CLI ──────────────────────────────────────────────────────────────────────────────────────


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
        expected_meta = read_meta(args.expected_meta)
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

    # --tool retention
    if args.catalog is None:
        raise CatalogError(EXIT_USAGE, "--tool retention требует --catalog")
    cap = CAP_BYTES_DEFAULT
    if args.cap_bytes is not None:
        cap = args.cap_bytes
    elif args.cap_gib is not None:
        cap = int(args.cap_gib * 1024**3)
    snapshot = scan_catalog(args.catalog)
    plan = plan_retention(snapshot, cap_bytes=cap)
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
