#!/usr/bin/env python3
"""Уборка архива WAL: нижняя граница задаётся копией-основой, а не возрастом файлов
(TZ §14.10, `ADR-002`, `ADR-029` пп. 23, 26, 28, 29, `T-702` R2b).

Правила уборки и грамматика имён — здесь; оркестратор (`deploy/backup/base-backup.sh`) просит план и
исполняет его, сам файлов не выбирает. Причина та же, что с `scripts/backup_catalog.py`: ошибка здесь
не в «копия не снялась», а в «восстановление не доиграло до нужной точки», и обнаруживается это только
на восстановлении — то есть тогда, когда возвращаться уже некуда.

Чем WAL не похож на дампы и копии-основы. У дампа и копии-основы есть собственный мандат возраста:
копия старше `keep` штук снята затем, чтобы её удалить. Сегменты WAL — не копии, а продолжение
копии-основы (`ADR-029` п. 28): каждый сегмент нужен ровно до позиции, за которой начинается
воспроизведение самой старой из хранимых копий-основ (п. 26). Отсюда четыре следствия, и все четыре
проверяются тестами:

*   пока граница не вычислена — не удаляется **ничего**: нет копии-основы (`NO_BASE_COPY`) или её
    манифест не отвечает на вопрос «какой WAL ей нужен» (`BOUNDARY_UNKNOWN`) — это отказ убирать,
    а не «раз нечего беречь, так всё и стереть»;
*   сегменты **не моложе** границы не удаляются никогда, сколько бы их ни было: «старше всех» для
    сегмента означает «он нужен оставшейся копии»;
*   имена, которые архиватор принимает, но ретенция не удаляет никогда: метки копий
    (`<сегмент>.<tli>[.backup|historybackup]`) и файлы истории линии времени (п. 28): весят
    килобайты, а удаление history-файла ломает восстановление на всём интервале прежней линии
    времени и лишает объяснения саму развилку — какой WAL где кончается;
*   имя вне грамматики и симлинк не удаляются никогда (`ADR-005`), а `.tmp.*` архиватора — файл,
    который пишется прямо сейчас: удалить его значило бы испортить сегмент, который база уже считает
    заархивированным;
*   сегмент БЕЗ постфикса `.gpg` — это открытый сегмент на носителе, то есть уже нарушенный
    инвариант `ADR-029` п. 3. Молча убирать его нельзя (уйдёт и сегмент, и улика, и следующий прогон
    стал бы зелёным): отдельный вердикт, отдельный код, и уборка останавливается целиком.

Порог `--keep-segments` держит несколько сегментов **под** границей. Это не «запас на всякий случай»,
а страховка от скачка: при удалении старейшей копии-основы граница прыгает вперёд разом, и без хвоста
единственный сбой в вычислении границы (перепутанные манифесты, копия снята на другой линии времени)
обнуляет архив одним движением. Хвост дешёвый: 4 сегмента по 16 МиБ.

Потолок носителя (`ADR-002` п. 4 в редакции `ADR-084` — 100 ГиБ) здесь не переснимается: объём WAL ограничен правилом
границы, а не возрастом, и попытка вырезать сегменты «чтобы вписаться в потолок» удалила бы WAL,
нужный оставшейся копии. Сверка потолка — у дампов и копий-основ (`backup_catalog --tool retention`,
`--tool base-retention`), а объём всего носителя одним замером — `--tool observe`.

Коды возврата замкнуты `{0, 2, 3, 4}`: `UNEXPECTED = 1` занят `scripts/audit_verify.py`.

Наблюдение за ростом носителя (`ADR-034`, `T-702` хвост `R2c`) печатается рядом с планом уборки и
правилом уборки не является: пороги `ARCHIVE_OK` / `ARCHIVE_WARN` / `ARCHIVE_CRITICAL` измеряют
совокупный объём `dumps` + `bases` + `wal` против потолка носителя, а право выбирать файлы даёт
граница копии-основы (п. 23). Отсюда два следствия, и оба проверяются тестами: код возврата этого
инструмента наблюдение не меняет (иначе «носитель переполнен» остановило бы уборку диапазона,
нужный оставшейся копии, — то есть тихо уменьшило бы RPO), и молча зелёного ответа о неполном
измерении не бывает: если одного из трёх каталогов нет, выносится `ARCHIVE_PARTIAL` без вердикта о
коридоре. Порог отвечает кодом там, где его спрашивают отдельно, — `--tool observe` в
`scripts/backup_catalog.py`.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TextIO

import backup_catalog
from backup_catalog import (
    BASE_KEEP_DEFAULT,
    CAP_BYTES_DEFAULT,
    CarrierObservation,
    CatalogError,
    cap_bytes_from_args,
    observe_carrier,
    print_observation,
    wal_boundary,
)

# Коды возврата. 1 — занят `scripts/audit_verify.py`: один и тот же код не может означать «всё хорошо» в одном инструменте и «сбой сверки» в другом.
EXIT_OK: int = backup_catalog.EXIT_OK
EXIT_USAGE: int = backup_catalog.EXIT_USAGE
EXIT_ALERT: int = backup_catalog.EXIT_ALERT
EXIT_UNEXPECTED: int = backup_catalog.EXIT_UNEXPECTED

# Сколько сегментов остаётся строго под границей. См. шапку: это страховка от скачка границы при
# удалении старейшей копии-основы, а не «запас WAL на случай потери архива».
KEEP_SEGMENTS_DEFAULT: int = 4

KIND_SEGMENT: str = "segment"
KIND_HISTORY: str = "history"
KIND_BACKUP: str = "backup"
KIND_HISTORY_BACKUP: str = "historybackup"
KIND_LABEL: str = "label"
KIND_TMP: str = "tmp"
KIND_PLAIN: str = "plain"
KIND_UNKNOWN: str = "unknown"

#: Архиватор пишет не голое имя Postgres, а `<имя сегмента>.gpg` (`ADR-029` п. 15: открытый сегмент
#: на носителе не появляется). Поэтому грамматика каталога — «имя Postgres плюс `.gpg`», и живёт она
#: здесь, а не в `wal-archive-command.sh`: правилу уборки нужно видеть ровно те имена, которые лежат
#: на носителе, а не те, что когда-то подавались archiver'у.
CARRIER_SUFFIX: str = ".gpg"

#: Файлы, которые архиватор принимает, но ретенция не удаляет никогда (`ADR-029` п. 28): метки копий
#: и история линии времени. Весят килобайты, а потеря history-файла ломает разбор всей прежней линии.
_LABEL_KINDS: frozenset[str] = frozenset(
    {KIND_BACKUP, KIND_HISTORY_BACKUP, KIND_LABEL, KIND_HISTORY}
)

#: Временные файлы архиватора: `.tmp.<сегмент>.XXXXXXXX` (атомарная запись в `ADR-029` п. 15 —
#: `.tmp.*` → `sync` → `mv`). Удалять нельзя: база уже поставила этот сегмент в очередь повторного
#: прогона и считает его доставленным.
_TMP_RE = ".tmp."


@dataclass(frozen=True)
class WalEntry:
    name: str
    path: Path
    size: int
    kind: str
    #: Нормализованное имя сегмента (верхний регистр) для сравнения позиций; у не-сегментов пустое.
    key: str

    @property
    def removable(self) -> bool:
        return self.kind == KIND_SEGMENT


@dataclass(frozen=True)
class WalSnapshot:
    """Снимок каталога архива WAL: сегменты по возрастанию позиции плюс всё, что не сегмент."""

    segments: tuple[WalEntry, ...]
    others: tuple[WalEntry, ...]
    links: tuple[str, ...]

    @property
    def total_bytes(self) -> int:
        return sum(entry.size for entry in self.segments) + sum(entry.size for entry in self.others)

    @property
    def segment_bytes(self) -> int:
        return sum(entry.size for entry in self.segments)

    @property
    def newest(self) -> str:
        return self.segments[-1].key if self.segments else ""


@dataclass(frozen=True)
class WalRemoval:
    entry: WalEntry
    reason: str


@dataclass(frozen=True)
class WalPlan:
    boundary: str
    keep_segments: int
    keep: tuple[WalEntry, ...]
    remove: tuple[WalRemoval, ...]
    kept_bytes: int
    freed_bytes: int
    alert: str | None
    notes: tuple[str, ...]

    @property
    def verdict(self) -> str:
        """Строка вердикта обязана содержать машинное имя (`NO_BASE_COPY`, `BOUNDARY_UNKNOWN`,
        `PLAIN_SEGMENT_ON_CARRIER`): и оркестратор, и пробы сверяют токен, а не пересказ. Замер CI
        `46569272852`: проба ретенции искала `NO_BASE_COPY` в выводе, инструмент печатал только
        пересказ — отказ пробы выглядел как «политики границы нет», хотя политика отработала.
        """
        if self.alert == "NO_BASE_COPY":
            return (
                "вердикт NO_BASE_COPY: копий-основ нет — нижняя граница WAL не вычисляется, "
                "ни один сегмент не удалён (ADR-029 п. 23); код 3"
            )
        if self.alert == "BOUNDARY_UNKNOWN":
            return (
                "вердикт BOUNDARY_UNKNOWN: граница не вычисляется по манифестам копий-основ — "
                "ни один сегмент не удалён; код 3"
            )
        if self.alert == "PLAIN_SEGMENT_ON_CARRIER":
            return (
                "вердикт PLAIN_SEGMENT_ON_CARRIER: на носителе лежат открытые сегменты WAL (без .gpg) — "
                "инвариант `ADR-029` п. 3 нарушен, уборка архива остановлена, ничего не "
                "удаляется; код 3"
            )
        base = (
            f"сегментов: храним {len(self.keep)}, удаляем {len(self.remove)}, "
            f"объём хранимых сегментов {self.kept_bytes} Б"
        )
        if not self.remove:
            base += "; удалять нечего: весь архив лежит не ниже границы"
        return base


def classify_wal_name(name: str) -> tuple[str, str]:
    """Разобрать имя из каталога архива: вид файла и ключ позиции.

    Порядок разбора важнее грамматики. `.tmp.` проверяется раньше всех: имя временного файла содержит
    внутри настоящее имя сегмента и оканчивается точкой с 8 hex-символами — последнее похоже на
    `<сегмент>.<tli>`, которого архиватор на постоянной основе не оставляет. Затем снимается постфикс
    `.gpg`: без него всё содержимое носителя оказалось бы «именами вне грамматики», и ретенция не
    удалила бы никогда ничего.

    Имя сегмента БЕЗ `.gpg` — открытый сегмент на носителе, то есть нарушение `ADR-029` п. 3. Такой
    файл не удаляется и не переименовывается молча: это улика, а не мусор, и решает её человек.
    """
    if name.startswith(_TMP_RE):
        return KIND_TMP, ""
    encrypted = name.endswith(CARRIER_SUFFIX)
    core = name[: -len(CARRIER_SUFFIX)] if encrypted else name
    if backup_catalog.SEGMENT_RE.fullmatch(core):
        if not encrypted:
            return KIND_PLAIN, core.upper()
        return KIND_SEGMENT, core.upper()
    if backup_catalog.HISTORY_RE.fullmatch(core):
        return (KIND_HISTORY if encrypted else KIND_UNKNOWN), ""
    if core.endswith(".historybackup"):
        return (KIND_HISTORY_BACKUP if encrypted else KIND_UNKNOWN), ""
    if core.endswith(".backup"):
        return (KIND_BACKUP if encrypted else KIND_UNKNOWN), ""
    if backup_catalog.BACKUP_HISTORY_RE.fullmatch(core):
        # `<сегмент>.<tli>` — метка копии без суффикса `backup`: архиватор R2a её принимает (в имени
        # есть опциональный `.8hex`), а ретенция не трогает: по таким файлам `pg_archivecleanup`
        # понимает, где начинается нужный диапазон WAL.
        return (KIND_LABEL if encrypted else KIND_UNKNOWN), ""
    if backup_catalog.SEGMENT_RE.fullmatch(core.upper()):
        # Lowercase-имя — то же самое с точки зрения позиции: база таких файлов не пишет, но порядок
        # сравнения для них общий, иначе «лишнее» имя ещё и испортит сверку хвоста архива.
        return (KIND_SEGMENT if encrypted else KIND_PLAIN), core.upper()
    return KIND_UNKNOWN, ""


def scan_wal(archive_dir: Path) -> WalSnapshot:
    if not archive_dir.exists():
        raise CatalogError(
            EXIT_USAGE, f"каталог архива WAL {archive_dir} не существует (срез R2c не активен?)"
        )
    if not archive_dir.is_dir():
        raise CatalogError(EXIT_USAGE, f"{archive_dir} не является каталогом")
    segments: list[WalEntry] = []
    others: list[WalEntry] = []
    links: list[str] = []
    for item in sorted(archive_dir.iterdir(), key=lambda p: p.name):
        if item.is_symlink():
            links.append(item.name)
            continue
        if not item.is_file():
            continue
        kind, key = classify_wal_name(item.name)
        entry = WalEntry(name=item.name, path=item, size=item.stat().st_size, kind=kind, key=key)
        if kind == KIND_SEGMENT:
            segments.append(entry)
        else:
            others.append(entry)
    ordered = sorted(segments, key=lambda e: (e.key, e.name))
    return WalSnapshot(
        segments=tuple(ordered),
        others=tuple(sorted(others, key=lambda e: e.name)),
        links=tuple(links),
    )


def plan_wal_retention(
    snapshot: WalSnapshot,
    boundary: str,
    *,
    keep_segments: int = KEEP_SEGMENTS_DEFAULT,
) -> WalPlan:
    """Убрать сегменты строго ниже границы, оставив `keep_segments` шт. прямо под ней.

    Граница — начало воспроизведения самой старой из хранимых копий-основ. Сравнение имён даёт
    правильный порядок по ЛСН: имя сегмента = `<линия времени><сегмент журнада><номер сегмента>`, все
    части фиксированной длины и в hex. Сегменты другой линии времени с меньшим именем оказываются
    ниже границы закономерно: копии-основы на прежней линии на носителе больше нет, а history-файл
    (который остаётся) объясняет, где кончился прежний отрезок.
    """
    if keep_segments < 0:
        raise CatalogError(
            EXIT_USAGE, f"--keep-segments обязан быть не меньше 0; получено {keep_segments}"
        )
    notes: list[str] = []
    if not backup_catalog.SEGMENT_RE.fullmatch(boundary.upper()):
        raise CatalogError(
            EXIT_USAGE,
            f"граница {boundary!r} не является именем сегмента WAL (24 hex-символа): "
            "убирать сегменты по такой границе нельзя",
        )
    limit = boundary.upper()
    if not snapshot.segments:
        notes.append(
            "в архиве нет ни одного сегмента — убирать нечего (срез R2a обязан был их писать)"
        )
        return WalPlan(
            boundary=limit,
            keep_segments=keep_segments,
            keep=(),
            remove=(),
            kept_bytes=0,
            freed_bytes=0,
            alert=None,
            notes=tuple(notes),
        )
    below = tuple(e for e in snapshot.segments if e.key < limit)
    at_or_above = tuple(e for e in snapshot.segments if e.key >= limit)
    plain = tuple(other for other in snapshot.others if other.kind == KIND_PLAIN)
    if plain:
        # Открытый сегмент на носителе — нарушенный инвариант, а не «ещё один файл». Убирать в таком
        # каталоге автоматически нельзя: вместе с сегментом уйдёт и улика, а следующий прогон стал бы
        # зелёным. Вердикт и код — человек (`ADR-029` п. 3).
        notes.append(
            f"на носителе {len(plain)} открытый(х) сегмент(ов) WAL без .gpg — инвариант `ADR-029` "
            "п. 3 нарушен: " + ", ".join(entry.name for entry in plain[:5])
        )
        return WalPlan(
            boundary=limit,
            keep_segments=keep_segments,
            keep=snapshot.segments,
            remove=(),
            kept_bytes=snapshot.segment_bytes,
            freed_bytes=0,
            alert="PLAIN_SEGMENT_ON_CARRIER",
            notes=tuple(notes),
        )
    if not below:
        notes.append(
            f"ни один сегмент не лежит ниже границы {limit}: архив целиком нужен хранимым копиям"
        )
        return WalPlan(
            boundary=limit,
            keep_segments=keep_segments,
            keep=snapshot.segments,
            remove=(),
            kept_bytes=snapshot.segment_bytes,
            freed_bytes=0,
            alert=None,
            notes=tuple(notes),
        )
    tail = below[len(below) - min(keep_segments, len(below)) :] if keep_segments else ()
    doomed = below[: len(below) - len(tail)]
    remove = tuple(
        WalRemoval(entry=e, reason=f"ниже границы {limit} и дальше хвоста в {len(tail)} сегм.")
        for e in doomed
    )
    keep = tail + at_or_above
    if keep_segments and len(below) <= keep_segments:
        notes.append(
            f"под границей всего {len(below)} сегм.: весь хвост сохранён как страховка от скачка "
            "границы"
        )
    for entry in snapshot.links:
        notes.append(f"{entry}: симлинк в архиве — политика его не трогает (ADR-005)")
    for other in snapshot.others:
        if other.kind == KIND_UNKNOWN:
            notes.append(f"{other.name}: имя вне грамматики архива — не удаляется")
        elif other.kind == KIND_TMP:
            notes.append(f"{other.name}: пишется архиватором сейчас — удаление испортит сегмент")
        elif other.kind == KIND_PLAIN:
            notes.append(
                f"{other.name}: открытый сегмент без .gpg — на носителе его быть не должно "
                "(`ADR-029` п. 3), и убирает его человек, а не политика"
            )
        elif other.kind in _LABEL_KINDS:
            notes.append(
                f"{other.name}: метка копии или история линии времени — ретенция WAL их не удаляет "
                f"({other.kind}); `ADR-029` п. 28"
            )
    gap = _gap_note(snapshot.newest, limit)
    if gap:
        notes.append(gap)
    return WalPlan(
        boundary=limit,
        keep_segments=keep_segments,
        keep=keep,
        remove=remove,
        kept_bytes=sum(e.size for e in keep),
        freed_bytes=sum(r.entry.size for r in remove),
        alert=None,
        notes=tuple(notes),
    )


def _gap_note(newest: str, limit: str) -> str | None:
    """Заметить, что архив обрывается раньше границы: копия воспроизводимая, а WAL под неё не дошёл."""
    if not newest or newest < limit:
        return (
            f"самый свежий сегмент архива {newest or '(нет сегментов)'} ниже границы {limit}: "
            "копию-основу нельзя доиграть до её конца — архив отстаёт (или границу записала другая "
            "копия)"
        )
    return None


def apply_wal_plan(plan: WalPlan) -> int:
    """Удалить файлы, которые уже выбрал план; выбора здесь нет — только исполнение."""
    removed = 0
    for removal in plan.remove:
        removal.entry.path.unlink()
        removed += 1
    return removed


def plan_from_carrier(
    archive_dir: Path,
    bases_dir: Path | None,
    *,
    keep_bases: int = BASE_KEEP_DEFAULT,
    keep_segments: int = KEEP_SEGMENTS_DEFAULT,
    boundary: str | None = None,
) -> WalPlan:
    """Собрать план, взяв границу либо из аргумента, либо из копий-основ на носителе.

    Второй вариант — обычный путь оркестратора: он не знает, какая копия сейчас самая старая, и не
    должен этого знать. Первый нужен проверке (CI-проба задаёт границу явно, чтобы исчислить
    ожидаемое множество заранее), и именно поэтому граница всё равно проходит ту же грамматику.
    """
    snapshot = scan_wal(archive_dir)
    boundary_notes: list[str] = []
    if boundary is None:
        if bases_dir is None:
            raise CatalogError(
                EXIT_USAGE,
                "нужен либо --boundary, либо --bases-dir: план уборки WAL без границы не строится",
            )
        limit_report = wal_boundary(bases_dir, keep_bases)
        boundary_notes = list(limit_report.notes)
        if limit_report.boundary is None:
            alert = limit_report.alert or "BOUNDARY_UNKNOWN"
            return WalPlan(
                boundary="",
                keep_segments=keep_segments,
                keep=snapshot.segments,
                remove=(),
                kept_bytes=snapshot.segment_bytes,
                freed_bytes=0,
                alert=alert,
                notes=tuple(limit_report.notes),
            )
        boundary = limit_report.boundary
        for name in limit_report.kept:
            boundary_notes.append(f"граница {boundary} задана копией {name} (`ADR-029` п. 28)")
    plan = plan_wal_retention(snapshot, boundary, keep_segments=keep_segments)
    return replace(plan, notes=plan.notes + tuple(boundary_notes))


def print_plan(
    plan: WalPlan,
    stream: TextIO | None = None,
    observation: CarrierObservation | None = None,
) -> None:
    """Печать плана: первая строка — граница, дальше хранимое, удаляемое, замечания, наблюдение и
    вердикт.

    Наблюдение печатается **до** вердикта и со своим префиксом: вердикт плана остаётся последней
    строкой вывода (её берут оркестратор и пробы), а две строки «вердикт …» в одном выводе без
    префикса различал бы только человек, внимательно читающий текст.

    Код возврата наблюдения здесь не участвует сознательно: уборка WAL считается границей копии-
    основы, а не потолком носителя (`ADR-029` п. 23), и «носитель переполнен» не имеет права ни
    остановить уборку нужного диапазона, ни превратиться в пятый код (`ADR-029` п. 8). Порог
    отвечает кодом там, где он спрашивается отдельно, — `backup_catalog.py --tool observe`.
    """
    out: TextIO = stream if stream is not None else sys.stdout
    print(f"граница\t{plan.boundary or '(не вычислена)'}", file=out)
    for entry in plan.keep:
        print(f"храним\t{entry.name}\t{entry.size}", file=out)
    for removal in plan.remove:
        print(f"удаляем\t{removal.entry.name}\t{removal.entry.size}", file=out)
    for note in plan.notes:
        print(f"замечание: {note}", file=out)
    if observation is not None:
        print_observation(observation, out, prefix="наблюдение: ")
    print(plan.verdict, file=out)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wal_catalog.py",
        description="План уборки архива WAL под нижней границей копии-основы.",
    )
    parser.add_argument("--archive-dir", type=Path, required=True, help="каталог wal/ на носителе")
    parser.add_argument("--bases-dir", type=Path, help="каталог bases/ — источник нижней границы")
    parser.add_argument(
        "--boundary", help="граница явно (имя сегмента); без неё граница берётся из копий-основ"
    )
    parser.add_argument(
        "--keep-bases",
        type=int,
        default=BASE_KEEP_DEFAULT,
        help="сколько копий-основ храним (граница считается по ним)",
    )
    parser.add_argument(
        "--keep-segments",
        type=int,
        default=KEEP_SEGMENTS_DEFAULT,
        help=f"сегментов под границей сохраняем (по умолчанию {KEEP_SEGMENTS_DEFAULT})",
    )
    parser.add_argument(
        "--apply", action="store_true", help="удалить выбранное (по умолчанию — только план)"
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="показать разбор содержимого архива без плана (диагностика площадки)",
    )
    parser.add_argument(
        "--carrier-dir",
        type=Path,
        help=(
            "корень носителя для наблюдения за ростом (по умолчанию — каталог выше --archive-dir); "
            "на код уборки он не влияет"
        ),
    )
    parser.add_argument(
        "--no-observe",
        action="store_true",
        help="не печатать наблюдение за носителем (порог роста — ADR-034)",
    )
    parser.add_argument(
        "--cap-gib",
        type=float,
        help=f"потолок носителя в ГиБ для наблюдения (по умолчанию {CAP_BYTES_DEFAULT // 1024**3})",
    )
    parser.add_argument(
        "--cap-bytes",
        type=int,
        help="то же в байтах: репетиция порога на маленьком потолке, тот же пересчёт, что у ретенции",
    )
    return parser


def run(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        snapshot = scan_wal(args.archive_dir)
        for entry in snapshot.segments:
            print(f"сегмент\t{entry.name}\t{entry.size}")
        for entry in snapshot.others:
            print(f"{entry.kind}\t{entry.name}\t{entry.size}")
        for link in snapshot.links:
            print(f"link\t{link}")
        print(
            f"сегментов {len(snapshot.segments)}, байт сегментов {snapshot.segment_bytes}, "
            f"всего {snapshot.total_bytes}"
        )
        return EXIT_OK
    plan = plan_from_carrier(
        args.archive_dir,
        args.bases_dir,
        keep_bases=args.keep_bases,
        keep_segments=args.keep_segments,
        boundary=args.boundary,
    )
    observation: CarrierObservation | None = None
    if not args.no_observe:
        # Корень носителя по умолчанию — каталог выше архива WAL: на площадке и в стенде это ровно
        # `/var/backups/tbot`. Путь печатается в каждой строке наблюдения, поэтому «мерили
        # разные каталоги» видно сразу, а не после того, как оператор сложит в уме два числа.
        carrier = args.carrier_dir if args.carrier_dir is not None else args.archive_dir.parent
        # Потолок пересчитывает общий с ретенцией функция: две формулы одной величины в двух
        # инструментах разошлись бы при первой правке, и «ретенция считает по одному числу, а
        # наблюдение — по другому» было бы видно только по расхождению вердиктов на площадке.
        observation = observe_carrier(carrier, cap_bytes=cap_bytes_from_args(args))
    print_plan(plan, observation=observation)
    if plan.alert:
        return EXIT_ALERT
    if args.apply and plan.remove:
        removed = apply_wal_plan(plan)
        print(f"удалено файлов: {removed}, освобождено байт: {plan.freed_bytes}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Обёрка вызова: штатный отказ — код из самой ошибки, прочие — отдельный код.

    Разделение нужно оркестратору: «границы нет» (`EXIT_ALERT`) — это ответ политики, его надо
    отличать от «не смогли прочитать каталог» (`EXIT_UNEXPECTED`): второе лечится правами и путями,
    первое — снятием копии-основы.
    """
    try:
        return run(argv)
    except CatalogError as error:
        print(f"отказ: {error.detail}", file=sys.stderr)
        return error.code
    except OSError as error:
        print(f"отказ: {error}", file=sys.stderr)
        return EXIT_UNEXPECTED


if __name__ == "__main__":
    raise SystemExit(main())
