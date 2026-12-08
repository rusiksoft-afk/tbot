#!/usr/bin/env python3
"""Переносчик шифрованных копий на off-site хранилище (`TZ` §14.10, `ADR-002`, `ADR-029`,
`ADR-083`, `ADR-085`, хвост `T-702`).

Модуль отвечает на один вопрос: **лежит ли на хранилище вне машины тот же шифртекст, что лежит на
носителе площадки, и тот ли это шифртекст.** Всё остальное — снятие дампа, шифрование, уборку WAL,
восстановление — делают другие программы (`deploy/backup/backup.sh`,
`deploy/postgres/wal-archive-command.sh`, `scripts/wal_catalog.py`,
`deploy/backup/restore-verify.sh`), и имена файлов, грамматику имён и границы ретенции этот модуль
**не вычисляет сам**, а берёт у `scripts/backup_catalog.py` и `scripts/wal_catalog.py`. Причина та
же, что у `ADR-031`: правило, продублированное в двух местах, расходится при первой же правке, а
расхождение здесь означает «перенесли не ту копию» или «назвали совпадением то, что разошлось».

Три инструмента одного модуля:

* `--tool report` — только перечни и размеры: есть ли у каждой локальной копии off-site двойник,
  хватает ли на хранилище копий каждого класса, сколько весят обе стороны. Содержимое не читается,
  поэтому зелёный ответ этого инструмента отвечает за **наличие**, а не за **тот же шифртекст**, и
  говорит об этом отдельной строкой;
* `--tool verify` — то же плюс сверка хэшей: значение из локального `.sha256`, значение из
  `.sha256` на хранилище, хэш шифртекста, перечитанного с хранилища, и (при `--remount`) хэш после
  снятия и повторного монтирования;
* `--tool transfer` — переносит то, чего на хранилище нет или что на хранилище не целое, и после
  записи исполняет ту же сверку. Запись атомарная (`.tmp.…` → `os.replace`), объём записанного
  измеряется, а не берётся из `df`: у `davfs2` ёмкость изнутри выглядит как `16E` (число FUSE), и
  доверять ей нельзя (`ADR-085` п. 5).

Границы, которые этот модуль сознательно не переступает (все четыре держатся проверками
`tests/contract/test_offsite_carrier_contract.py`, а не комментарием):

* **ключи и значения секретов не читаются и не переносятся.** В модуле нет ни одного имени
  каталога ключей, каталога секретов площадки, `kek.json`, файла ключа шифрования копий и файла
  учётных данных `davfs2`: переносчик оперирует только носителями копий, переданными аргументами
  (`ADR-085` п. 2, ответ заказчика `keys_offline_only`). Хранилище без значений вне машины
  неработоспособно, и это названа граница набора восстановления, а не недоделка;
* **на хранилище ничего не удаляется.** Удаление на чужом носителе — отдельное решение заказчика:
  off-site существует ровно для того случая, когда локальный носитель погиб вместе с машиной, и
  молча урезать историю там означает «единственная копия стала короче». Лишние, чужие и
  дополнительные копии докладываются числом и объёмом (`заметка`), а не вырезаются;
* **открытый сегмент WAL не переносится никогда.** Имя `<24 hex>` без `.gpg` — это нарушение
  `ADR-029` п. 3 на локальном носителе; вынести такое на off-site означало бы долговременную
  копию открытого журнала, поэтому файл докладывается вердиктом `OFFSITE_PLAIN_WAL` и не
  переносится;
* **планировщика нет.** Модуль запускает человек или будущий планировщик (`ADR-003`: расписание
  заводит только заказчик); сам он по расписанию не просыпается и ничего не настраивает.

Модуль исполняется **штатным `python3` хоста площадки** и потому, как `scripts/backup_catalog.py`,
не импортирует `packages.*` и не зовёт `subprocess` (уровень подавлений 14): перемонтирование для
четвёртой сверки делается системным вызовом и автосмонтированием `systemd` (`ADR-085` п. 6), а не
оболочкой.

Способ снять монтирование ищется, а не предполагается. Живой замер на площадке 2026-12-08:
боевой `python3` — 3.14, и в нём `os.umount` **нет** (функцию убрали из модуля `os`), поэтому
один только `os.umount` на боевой машине означает «четвёртая нога не исполняется никогда», причём
прогона этого виден не был: CI не поднимает `davfs2`. Второй способ — `umount2` из `libc` через
`ctypes`: тот же системный вызов, без оболочки и без второй реализации порядка действий. Если
нет ни одного способа, прогон называется несовершённым, а не зелёным.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import os
import sys
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, TextIO

import backup_catalog
import wal_catalog
from backup_catalog import CatalogError

# ─── коды возврата (набор замкнут, ADR-029 п. 8) ──────────────────────────────────────────────

EXIT_OK: Final = backup_catalog.EXIT_OK
#: `1` занят `scripts/audit_verify.py`; пятого кода не заводилось (`ADR-029` п. 8).
EXIT_USAGE: Final = backup_catalog.EXIT_USAGE
#: Вердикт вынесен и требует действия человека: покрытие thinner, двойник отсутствует, хэши
#: разошлись, запись не состоялась, часть совокупности не измерена, на носителе открытый сегмент.
EXIT_ALERT: Final = backup_catalog.EXIT_ALERT
EXIT_UNEXPECTED: Final = backup_catalog.EXIT_UNEXPECTED

# ─── раскладка хранилища ───────────────────────────────────────────────────────────────────────

#: Каталог off-site хранилища (`ADR-083`, `ADR-085`). Держатель числа — `scripts/deploy_policy`
#: (`OFFSITE_MOUNT_DIR`): у хозяйского входа гейта, у ранбука и у этой программы один путь, а не
#: три копии, иначе гейт сверял бы один каталог, а переносчик писал бы в другой.
STORE_DIRS: Final[tuple[str, ...]] = backup_catalog.CARRIER_DIRS

#: Каталог проб гейта готовности. Проба пишется здесь, а не в `dumps`/`bases`/`wal`, чтобы файл
#: проверки не попадал в перечни копий и не выглядел как «копия без бокового файла».
PROBE_DIR: Final = "probes"

#: Размер пробы на запись. Число маленькое сознательно: проба отвечает на вопрос «хранилище
#: принимает запись этим пользователем сейчас», а не «сколько там осталось»: ёмкость у `davfs2`
#: изнутри не измерима (`ADR-085` п. 5).
PROBE_BYTES: Final = 4096
PROBE_NAME_FMT: Final = "tbot-gate-probe-{utc}.bin"

#: Форма UTC-метки в имени пробы: та же, что держит имя копии (`scripts/backup_catalog.py`),
#: чтобы остаток пробы читался по имени без разбора и не отличался от копий календарём.
PROBE_UTC_FMT: Final = "%Y%m%dT%H%M%SZ"

#: Сколько имён более глубокой off-site истории печатается в заметке. Число — про вывод,
#: а не про правило: лишние копии не удаляются ни при каком их количестве (`ADR-085` п. 4).
_EXTRA_NAMES_SHOWN: Final = 8

#: Временная запись перед `os.replace` — тот же приём, что у архиватора WAL (`ADR-029` п. 15):
#: на носителе не должен появляться полускопированный файл с итоговым именем.
TMP_PREFIX: Final = ".tmp."

#: Сколько раз и как долго пробовать снять монтирование, если снятие отказывает (`EBUSY` —
#: точку держит процесс). Повторяется только само снятие: успешное снятие не повторяется.
REMOUNT_TRIES: Final = 10
REMOUNT_PAUSE_SECONDS: Final = 3.0

#: Как долго ждать возвращения хранилища после снятия монтажа и с каким шагом перечитывать
#: перечень монтирования. Число щедрое: `davfs2` поднимается через TLS и WebDAV, и живой замер
#: площадки показал секунды, а не мгновения.
AUTOMOUNT_WAIT_SECONDS: Final = 90
AUTOMOUNT_POLL_SECONDS: Final = 2.0

# ─── вердикты (закрытый набор) ─────────────────────────────────────────────────────────────────

OFFSITE_OK: Final = "OFFSITE_OK"
#: У локальной копии (или у свежайшей копии класса) нет off-site двойника.
OFFSITE_MISSING: Final = "OFFSITE_MISSING"
#: По какому-то классу на хранилище копий меньше, чем на носителе: ретенция off-site тоньше
#: локальной, а `ADR-085` требует обратного.
OFFSITE_THINNER: Final = "OFFSITE_THINNER"
#: Хэши одной и той же копии разошлись между собой: боковой файл на хранилище называет другой
#: шифртекст, или перечитанный с хранилища файл не совпал с ожиданием.
OFFSITE_UNVERIFIED: Final = "OFFSITE_UNVERIFIED"
#: Запись не состоялась: размер на хранилище не равен ожидаемому или запись вернула отказ. Квота
#: хранилища изнутри не измерима, поэтому отказ читается фактом записи, а не `df`.
OFFSITE_WRITE_FAILED: Final = "OFFSITE_WRITE_FAILED"
#: Монтаж недоступен, каталог не читается или третья/четвёртая сверка не исполнилась: про эту
#: часть совокупности не известно ничего, и зелёным это быть не может.
OFFSITE_UNMEASURED: Final = "OFFSITE_UNMEASURED"
#: На локальном носителе лежит открытый сегмент WAL (без `.gpg`): на хранилище он не переносится,
#: а сам факт — нарушение `ADR-029` п. 3, которое обязан разбирать человек.
OFFSITE_PLAIN_WAL: Final = "OFFSITE_PLAIN_WAL"

OFFSITE_VERDICTS: Final[tuple[str, ...]] = (
    OFFSITE_MISSING,
    OFFSITE_THINNER,
    OFFSITE_UNVERIFIED,
    OFFSITE_WRITE_FAILED,
    OFFSITE_UNMEASURED,
    OFFSITE_PLAIN_WAL,
)

#: Исход одной копии в отчёте (закрытый набор).
ROW_MATCHED: Final = "совпадает"
ROW_ABSENT: Final = "нет_на_хранилище"
ROW_WRITE_FAILED: Final = "запись_не_состоялась"
ROW_HASH_DIFFERS: Final = "хэш_разошёлся"
ROW_REFUSED: Final = "не_переносится"

ROW_OUTCOMES: Final[tuple[str, ...]] = (
    ROW_MATCHED,
    ROW_ABSENT,
    ROW_WRITE_FAILED,
    ROW_HASH_DIFFERS,
    ROW_REFUSED,
)

#: Что печатается в колонке хэша, когда хэша нет или он не измерялся. Три разных «нет» держатся
#: разными словами сознательно: «бокового файла нет» (у WAL его не бывает), «файл не читается»
#: (ошибка ввода-вывода или прав) и «не измеряется» (режим `report` не считает хэши) — это три
#: разных ответа, и свести их к одному значию значит позже прочитать отсутствие проверки как
#: отсутствие проблемы.
LEG_NO_SIDECAR: Final = "нет_бокового_файла"
LEG_UNREADABLE: Final = "не_читается"
LEG_NOT_MEASURED: Final = "не_измеряется"

#: Как получено значение колонки «источник»: из бокового файла `.sha256` или вычислено самим
#: модулем по локальному шифртексту (у сегментов WAL бокового файла нет).
SRC_SIDECAR: Final = "боковой_файл"
SRC_COMPUTED: Final = "вычислено_локально"

#: Виды WAL, которые переносятся. Открытый сегмент (`plain`), временный файл архиватора (`tmp`) и
#: имена вне грамматики — не переносятся; открытому сегменту соответствует отдельный вердикт.
WAL_TRANSFER_KINDS: Final[frozenset[str]] = frozenset(
    {
        wal_catalog.KIND_SEGMENT,
        wal_catalog.KIND_BACKUP,
        wal_catalog.KIND_HISTORY,
        wal_catalog.KIND_HISTORY_BACKUP,
        wal_catalog.KIND_LABEL,
    }
)


class OffsiteError(RuntimeError):
    """Штатный отказ с объяснением; код возврата держится в атрибуте `code`."""

    def __init__(self, code: int, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


# ─── единицы переноса ──────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Unit:
    """Один переносимый объект: копия дампа или основы (шифртекст плюс боковые файлы) либо файл
    архива WAL. `kind` — класс внутри категории: `daily`/`weekly`/`pre-deploy`, `full`, или вид
    файла WAL из `scripts/wal_catalog.py`."""

    category: str
    stem: str
    kind: str
    cipher: str
    cipher_size: int
    sidecar_sha: str | None
    meta: str | None
    when: datetime | None
    order: str

    @property
    def files(self) -> tuple[str, ...]:
        names = [self.cipher]
        if self.sidecar_sha is not None:
            names.append(self.sidecar_sha)
        if self.meta is not None:
            names.append(self.meta)
        return tuple(names)

    @property
    def complete(self) -> bool:
        """Полна ли тройка. У копий вне яруса WAL сирота не проверяется и не переносится: копию
        без `.sha256` нельзя ни проверить, ни сверить на хранилище (`ADR-035` считает их браком)."""
        if self.category == backup_catalog.CARRIER_WAL:
            return True
        return self.sidecar_sha is not None and self.meta is not None


@dataclass(frozen=True)
class CatScan:
    """Что видно в одном каталоге одной стороны: единицы, брак, симлинки, имена вне грамматики."""

    label: str
    path: Path
    present: bool
    reason: str
    units: tuple[Unit, ...]
    unknown: tuple[str, ...]
    links: tuple[str, ...]
    plain_wal: tuple[str, ...]
    tmp_wal: tuple[str, ...]

    @property
    def bytes_total(self) -> int:
        return sum(unit.cipher_size for unit in self.units)


def _dump_unit(entry: backup_catalog.DumpEntry, category: str) -> Unit:
    stem = entry.name.removesuffix(backup_catalog.DUMP_SUFFIX)
    sidecar = meta = None
    for side in entry.sidecars:
        if side.name.endswith(backup_catalog.SHA_SUFFIX):
            sidecar = side.name
        elif side.name.endswith(backup_catalog.META_SUFFIX):
            meta = side.name
    return Unit(
        category=category,
        stem=stem,
        kind=entry.kind,
        cipher=entry.name,
        cipher_size=entry.size,
        sidecar_sha=sidecar,
        meta=meta,
        when=entry.when,
        order=entry.name,
    )


def _base_unit(entry: backup_catalog.BaseEntry, category: str) -> Unit:
    stem = entry.name.removesuffix(backup_catalog.BASE_SUFFIX)
    sidecar = meta = None
    for side in entry.sidecars:
        if side.name.endswith(backup_catalog.BASE_SHA_SUFFIX):
            sidecar = side.name
        elif side.name.endswith(backup_catalog.BASE_META_SUFFIX):
            meta = side.name
    return Unit(
        category=category,
        stem=stem,
        kind=entry.cls,
        cipher=entry.name,
        cipher_size=entry.size,
        sidecar_sha=sidecar,
        meta=meta,
        when=entry.when,
        order=entry.name,
    )


def _wal_units(
    snapshot: wal_catalog.WalSnapshot,
) -> tuple[tuple[Unit, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Разобрать архив WAL на переносимые единицы и на три вида отказа: открытый сегмент,
    незавершённую запись архиватора и имя вне грамматики. Порядок разбора даёт
    `wal_catalog.classify_wal_name`, и каждый отказ называется своим словом: свести три
    отказа к одному значению значит перепутать «архиватор ещё пишет» с «архиватор пишет не то»."""
    units: list[Unit] = []
    plain: list[str] = []
    tmp: list[str] = []
    unknown: list[str] = []
    for entry in (*snapshot.segments, *snapshot.others):
        kind, key = wal_catalog.classify_wal_name(entry.name)
        if kind in WAL_TRANSFER_KINDS:
            units.append(
                Unit(
                    category=backup_catalog.CARRIER_WAL,
                    stem=entry.name,
                    kind=kind,
                    cipher=entry.name,
                    cipher_size=entry.size,
                    sidecar_sha=None,
                    meta=None,
                    when=None,
                    order=entry.name,
                )
            )
        elif kind == wal_catalog.KIND_PLAIN:
            plain.append(entry.name)
        elif kind == wal_catalog.KIND_TMP:
            tmp.append(entry.name)
        else:
            unknown.append(entry.name)
    return tuple(units), tuple(plain), tuple(tmp), tuple(unknown)


def scan_category(label: str, root: Path) -> CatScan:
    """Один проход по одному каталогу одной стороны. Отсутствующий каталог — не отказ программы,
    а содержательный факт (`OFFSITE_UNMEASURED` по этой части): у свежеподнятой площадки каталога
    `wal` на хранилище может ещё не быть, и «хранилища нет» обязан отличаться от «там пусто»."""
    path = root / label
    if path.is_symlink():
        return CatScan(
            label, path, False, "это симлинк — он ведёт наружу (ADR-005)", (), (), (), (), ()
        )
    if not path.is_dir():
        return CatScan(
            label,
            path,
            False,
            "каталога нет, это не каталог, или нет права на чтение",
            (),
            (),
            (),
            (),
            (),
        )
    try:
        if label == backup_catalog.CARRIER_DUMPS:
            snapshot = backup_catalog.scan_catalog(path)
            units = tuple(_dump_unit(entry, label) for entry in snapshot.entries)
            unknown, links = snapshot.unknown, snapshot.links
            plain: tuple[str, ...] = ()
            tmp: tuple[str, ...] = ()
        elif label == backup_catalog.CARRIER_BASES:
            bases = backup_catalog.scan_bases(path)
            units = tuple(_base_unit(entry, label) for entry in bases.entries)
            unknown, links = bases.unknown, bases.links
            plain = ()
            tmp = ()
        else:
            archive = wal_catalog.scan_wal(path)
            units, plain, tmp, unknown = _wal_units(archive)
            links = archive.links
    except (CatalogError, OSError) as error:
        reason = error.detail if isinstance(error, CatalogError) else str(error)
        return CatScan(label, path, False, f"каталог не прочитан ({reason})", (), (), (), (), ())
    return CatScan(
        label=label,
        path=path,
        present=True,
        reason="",
        units=units,
        unknown=unknown,
        links=links,
        plain_wal=plain,
        tmp_wal=tmp,
    )


def scan_side(root: Path) -> tuple[CatScan, ...]:
    return tuple(scan_category(label, root) for label in STORE_DIRS)


# ─── монтаж: меримся по /proc/mounts, а не по df ───────────────────────────────────────────────


def _mount_lines() -> tuple[tuple[str, str], ...]:
    """Пары (точка монтирования, тип файловой системы) из `/proc/mounts`.

    `df` и `statvfs` не подходят: у FUSE-монтирования они дают `16E` (`ADR-085` п. 5). Тип важен:
    точка `/mnt/offsite` существует и тогда, когда активен только automount-триггер `systemd`
    (`autofs`), а `davfs2` ещё не смонтирован. Считать такую заглушку смонтированным хранилищем
    значит получить зелёный ответ о недоступном носителе.
    """
    text = Path("/proc/mounts").read_text(encoding="utf-8")
    lines: list[tuple[str, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        point = parts[1].replace("\\040", " ").replace("\\011", "\t")
        lines.append((point, parts[2]))
    return tuple(lines)


def mount_state(target: Path) -> tuple[bool, str]:
    """Смонтировано ли в этот путь что-то, кроме automount-заглушки.

    Возвращает признак и пояснение: тип и точку. Пояснение печатается в отчёте — «не смонтировано»
    и «смонтировано, но это `autofs`-заглушка» для оператора разные причины.

    Путь обязан быть точкой монтирования ровно в этой строке перечня. Запись о родительском каталоге
    или о `/` за содержимое этого пути не отвечает: иначе неотмонтированный `/mnt/offsite` читается
    как смонтированный (`/` на ext4), а зелёный ответ выдаётся о недоступном носителе. Находка
    прогона CI 2026-12-08 (run 48120672945): проба «несмонтированное хранилище» на Linux оказалась
    зелёной именно на этом.
    """
    resolved = str(target)
    try:
        lines = _mount_lines()
    except OSError as error:
        return False, f"/proc/mounts не читается ({error})"
    hits = [(point, kind) for point, kind in lines if point == resolved]
    if not hits:
        return False, "в перечне монтирования нет записи об этом пути как о точке монтирования"
    real = [(point, kind) for point, kind in hits if kind != "autofs"]
    if not real:
        return False, (
            "активен только automount-триггер (тип `autofs`): хранилище ещё не смонтировано"
        )
    point, kind = real[-1]
    return True, f"{point} ({kind})"


def libc_umount2() -> Callable[[str], None] | None:
    """`umount2` из `libc` через `ctypes` — второй способ снять монтирование.

    Нужен ровно потому, что боевой интерпретатор площадки (`python3.14`) больше не отдаёт
    `os.umount`: живой замер 2026-12-08. Оболочки нет (шапка модуля): `subprocess` — это второй
    порядок действий, который расходится с первым при первой же правке. Ошибка возвращается
    исключениями того же класса, что у `os.umount`, чтобы вызывающий слой не различал способы.
    """
    try:
        lib = ctypes.CDLL(None, use_errno=True)
    except OSError:
        return None
    entry = getattr(lib, "umount2", None)
    if entry is None:
        return None
    entry.argtypes = [ctypes.c_char_p, ctypes.c_int]
    entry.restype = ctypes.c_int

    def call(target: str) -> None:
        result = int(entry(os.fsencode(target), 0))
        if result != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), target)

    return call


def umount_backends() -> tuple[Callable[[str], None], ...]:
    """Доступные способы снять монтирование, в порядке попытки.

    Порядок важен: сначала то, что отдаёт интерпретатор, затем `libc`. Пустой кортеж — это не
    «нечего пробовать, значит всё в порядке», а отдельный отказ вызывающего слоя: на машине без
    способов четвёртая нога сверки не исполняется, и прогон обязан это называть.
    """
    backends: list[Callable[[str], None]] = []
    native = getattr(os, "umount", None)
    if callable(native):
        backends.append(native)
    if os.name == "posix":
        fallback = libc_umount2()
        if fallback is not None:
            backends.append(fallback)
    return tuple(backends)


def remount_store(target: Path) -> tuple[bool, str]:
    """Снять монтаж и дождаться повторного. Четвёртая сверка без этого шага не исполняется.

    Снятие монтажа плюс **одно** обращение к точке: её поднимает automount-триггер, и это тот же
    путь, по которому хранилище поднимается при загрузке. Способ выбирается из доступных
    (`os.umount`, если интерпретатор его даёт, и `umount2` из `libc`); ни одного способа нет —
    отказ с названием причины, а не зелёная проба.

    Точка обязана состоять под automount-триггером: снятие монтажа у точки, поднятой напрямую,
    оставляет хранилище недоступным, а монтирование — не дело переносчика (состав и fstab
    поднимает хозяйский порядок). Живой замер 2026-12-08 показал и вторую половину правила:
    повторные обращения к несмонтированной точке плодят запросы монтирования, и `systemd`
    останавливает юнит по потолку запусков — после этого хранилище уже не поднимается само.
    Поэтому обращение одно, а дальше перечитывается только перечень монтирования.
    """
    point = target
    if not _is_mount_point(point):
        return False, (
            "путь не является точкой монтирования — снимать нечего; сначала `--tool report` "
            "называет состояние монтирования"
        )
    if not automount_armed(point):
        return False, (
            f"точка {point} смонтирована напрямую, automount-триггера в перечне монтирования нет: "
            "снятие монтажа оставит хранилище недоступным, а монтирование — не дело переносчика "
            "(его поднимает хозяйский порядок по fstab); четвёртая сверка в этом состоянии "
            "не исполняется"
        )
    backends = umount_backends()
    if not backends:
        return False, (
            "ни один способ снять монтирование недоступен (`os.umount` в интерпретаторе и `umount2` "
            "в `libc`): прогон называется несовершённым, а не зелёным"
        )
    # Сброс буферов перед снятием монтажа. Вызов берётся через getattr: на Windows его нет, и
    # прямое обращение к `os.sync` разбор типов отвергает на не-POSIX-машине, а ветвление по
    # `sys.platform` разбор считает недостижимым (`warn_unreachable`) — то есть контроль над
    # кодом теряется именно там, где он нужнее всего.
    sync = getattr(os, "sync", None)
    if sync is not None:
        sync()
    removed = False
    last = ""
    for attempt in range(1, REMOUNT_TRIES + 1):
        for backend in backends:
            try:
                backend(str(point))
                removed = True
                break
            except (OSError, AttributeError) as error:
                last = f"попытка {attempt}: {error}"
                time.sleep(REMOUNT_PAUSE_SECONDS)
        if removed:
            break
    if not removed:
        return False, f"снять монтаж не удалось ({last}) — сверка после перечтения не исполнена"
    return await_automount(target)


def await_automount(target: Path) -> tuple[bool, str]:
    """Дождаться повторного монтирования: точка поднимается automount-триггером при обращении.

    Обращение к точке — ровно одно: оно и есть спусковой крючок, и само по себе блокируется до
    окончания монтажа. Дальше перечитывается только `/proc/mounts`. Стучаться в точку в цикле
    нельзя: каждый неудачный доступ — новый запрос монтирования, и живой прогон на площадке
    упёрся в потолок запусков `systemd`, после чего юнит перешёл в `failed`, а хранилище
    осталось недоступным до ручного `mount`.
    """
    with contextlib.suppress(OSError):
        os.listdir(str(target))
    deadline = time.monotonic() + AUTOMOUNT_WAIT_SECONDS
    while time.monotonic() < deadline:
        mounted, note = mount_state(target)
        if mounted:
            return True, f"перемонтировано ({note})"
        time.sleep(AUTOMOUNT_POLL_SECONDS)
    return False, (
        "после снятия монтажа хранилище не появилось снова — сверка не исполнена; хранилище "
        "поднимает хозяйский порядок (`mount /mnt/offsite` по fstab, затем "
        "`systemctl reset-failed` при необходимости), повторных обращений к точке переносчик "
        "не делает"
    )


def automount_armed(path: Path) -> bool:
    """Состоит ли точка под automount-триггером: в перечне монтирования есть её autofs-запись.

    Единственный признак, по которому снятие монтажа безопасно: триггер поднимет точку обратно
    при первом обращении. Если записи нет, точка поднята напрямую и снятие оставит хранилище
    недоступным.
    """
    resolved = str(path)
    try:
        lines = _mount_lines()
    except OSError:
        # Перечень не читается — признака нет. Отказ обязан называться в разборе перемонтажа,
        # а не прятаться за разрешением снять монтаж вслепую.
        return False
    return any(point == resolved and kind == "autofs" for point, kind in lines)


def _is_mount_point(path: Path) -> bool:
    try:
        return os.path.ismount(str(path))
    except OSError:
        return False


# ─── хэши и боковые файлы ──────────────────────────────────────────────────────────────────────


def digest_of(path: Path) -> str:
    """sha256 шифртекста, посчитанный этой же программой.

    Проверять копию её же боковым файлом — это поверить надписи на файле: боковой файл и шифртекст
    расходятся, когда копию дописывали или обрывали. Поэтому значение из `.sha256` и вычисленный
    хэш — две разные колонки отчёта, и сверяются они между собой (`ADR-029` п. 12, `ADR-085` п. 3).
    """
    return backup_catalog.sha256_of_file(path)


def digest_or_token(path: Path) -> str:
    try:
        return digest_of(path)
    except OSError:
        return LEG_UNREADABLE


def sidecar_value(path: Path) -> tuple[str, str]:
    """Значение хэша из `*.sha256` и имя файла, которое оно называет.

    Имя проверяется обязательно: чек-сумма, которая называет другой файл, проверила бы не ту
    копию (тот же смысл, что у `backup_catalog.parse_sha_line`).
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return LEG_UNREADABLE, ""
    parsed = backup_catalog.parse_sha_line(text)
    if parsed is None:
        return LEG_UNREADABLE, ""
    return parsed[0], parsed[1]


def short(value: str) -> str:
    """Короткая форма хэша для отчёта: 12 знаков.

    Полный хэш в отчёте не нужен: оператору важно, что значения равны или различаются, а вывод
    попадает в публичный журнал прогона (`ADR-019`) и в терминал, где его сравнивают глазами.
    Равенство при этом сверяется по полным значениям, а не по короткой форме.
    """
    if len(value) == 64:
        return value[:12]
    return value


# ─── сводка покрытия ───────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Depth:
    category: str
    kind: str
    local: int
    store: int

    @property
    def thinner(self) -> bool:
        return self.local > 0 and self.store < self.local


@dataclass(frozen=True)
class Pairing:
    """Пара «локальная копия ↔ хранилище» для одной единицы: есть ли двойник и совпадают ли
    размеры. Хэши здесь не считаются — за них отвечает `verify_unit`."""

    category: str
    stem: str
    kind: str
    outcome: str
    local_size: int
    store_size: int
    note: str


@dataclass(frozen=True)
class OffsiteCensus:
    """Доклад о покрытии: что лежит на носителе, что лежит на хранилище, и что из этого следует."""

    carrier: Path
    store: Path
    now: datetime
    local: tuple[CatScan, ...]
    store_scan: tuple[CatScan, ...]
    mounted: bool
    mount_note: str
    pairings: tuple[Pairing, ...]
    depths: tuple[Depth, ...]
    probes_left: int
    verdicts: tuple[str, ...]
    findings: tuple[str, ...]
    notes: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.verdicts

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.ok else EXIT_ALERT

    @property
    def local_bytes(self) -> int:
        return sum(scan.bytes_total for scan in self.local)

    @property
    def store_bytes(self) -> int:
        return sum(scan.bytes_total for scan in self.store_scan)

    @property
    def verdict_line(self) -> str:
        if not self.verdicts:
            return (
                f"вердикт {OFFSITE_OK}: покрытие полное, глубина off-site не тоньше локальной, "
                f"объём носителя {self.local_bytes} Б, хранилища {self.store_bytes} Б; код 0"
            )
        return (
            "вердикт "
            + " ".join(self.verdicts)
            + ": "
            + "; ".join(self.findings)
            + f"; код {EXIT_ALERT}"
        )


def _pair_rows(local: Sequence[CatScan], store: Sequence[CatScan]) -> tuple[Pairing, ...]:
    """Пары «носитель ↔ хранилище» без остальной сводки: нужен только вердикт пары.

    Отдельная маленькая функция, а не вызов `assemble_census`: переносчику перед записью
    известно, каких копий нет, и строить ради этого весь доклад со сбором симлинков и проб
    значит читать хранилище дважды.
    """
    rows: list[Pairing] = []
    for left, right in zip(local, store, strict=True):
        if left.present:
            rows.extend(_pair_units(left, right))
    return tuple(rows)


def _depths(local: Sequence[CatScan], store: Sequence[CatScan]) -> tuple[Depth, ...]:
    lines: list[Depth] = []
    for label in STORE_DIRS:
        left = next(scan for scan in local if scan.label == label)
        right = next(scan for scan in store if scan.label == label)
        kinds = sorted({unit.kind for unit in left.units} | {unit.kind for unit in right.units})
        for kind in kinds:
            lines.append(
                Depth(
                    category=label,
                    kind=kind,
                    local=sum(1 for unit in left.units if unit.kind == kind),
                    store=sum(1 for unit in right.units if unit.kind == kind),
                )
            )
    return tuple(lines)


def _pair_units(local: CatScan, store: CatScan) -> tuple[Pairing, ...]:
    """Свести локальные единицы с хранилищем. Единица считается двойником, только если на
    хранилище лежат **все** её файлы (для дампа и основы — вся тройка) и размеры шифртекстов
    совпали: «копия есть» и «копия целая» — разные утверждения (`ADR-035`)."""
    by_stem = {unit.stem: unit for unit in store.units}
    rows: list[Pairing] = []
    for unit in local.units:
        if not unit.complete:
            rows.append(
                Pairing(
                    category=unit.category,
                    stem=unit.stem,
                    kind=unit.kind,
                    outcome=ROW_REFUSED,
                    local_size=unit.cipher_size,
                    store_size=0,
                    note="на носителе нет боковых файлов — копию нельзя проверить и нечем сверять",
                )
            )
            continue
        other = by_stem.get(unit.stem)
        if other is None:
            rows.append(
                Pairing(
                    category=unit.category,
                    stem=unit.stem,
                    kind=unit.kind,
                    outcome=ROW_ABSENT,
                    local_size=unit.cipher_size,
                    store_size=0,
                    note="на хранилище нет ни одного файла этой копии",
                )
            )
            continue
        missing = [name for name in other.files if not (store.path / name).is_file()]
        if missing:
            rows.append(
                Pairing(
                    category=unit.category,
                    stem=unit.stem,
                    kind=unit.kind,
                    outcome=ROW_ABSENT,
                    local_size=unit.cipher_size,
                    store_size=other.cipher_size,
                    note="на хранилище нет " + ", ".join(missing),
                )
            )
        elif other.cipher_size != unit.cipher_size:
            rows.append(
                Pairing(
                    category=unit.category,
                    stem=unit.stem,
                    kind=unit.kind,
                    outcome=ROW_WRITE_FAILED,
                    local_size=unit.cipher_size,
                    store_size=other.cipher_size,
                    note=f"размер на хранилище {other.cipher_size}, ожидался {unit.cipher_size}",
                )
            )
        else:
            rows.append(
                Pairing(
                    category=unit.category,
                    stem=unit.stem,
                    kind=unit.kind,
                    outcome=ROW_MATCHED,
                    local_size=unit.cipher_size,
                    store_size=other.cipher_size,
                    note="",
                )
            )
    return tuple(rows)


def _local_refusals(local: Sequence[CatScan]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Открытые сегменты и незавершённые записи архиватора на локальном носителе."""
    plain = [name for scan in local for name in scan.plain_wal]
    tmp = [name for scan in local for name in scan.tmp_wal]
    return tuple(plain), tuple(tmp)


def offsite_census(
    carrier: Path,
    store: Path,
    *,
    now: datetime | None = None,
    mounted: tuple[bool, str] | None = None,
) -> OffsiteCensus:
    """Собрать доклад о покрытии. Ничего не читается кроме боковых файлов, ничего не пишется.

    Несуществующий **локальный** носитель — отказ по аргументам (`EXIT_USAGE`: спрашивать не о
    чём, и это видно по коду 2). Отсутствие или недоступность **хранилища** — содержательный
    вердикт `OFFSITE_UNMEASURED`: «off-site не подключён» и «мы не смотрели» должны читаться
    строкой, а не зелёной пустотой (`ADR-034`, `ADR-035`).
    """
    moment, is_mounted, note, local = check_side(carrier, store, now=now, mounted=mounted)
    return assemble_census(
        carrier=carrier,
        store=store,
        now=moment,
        mounted=(is_mounted, note),
        local=local,
        store_scan=scan_side(store),
    )


def check_side(
    carrier: Path,
    store: Path,
    *,
    now: datetime | None = None,
    mounted: tuple[bool, str] | None = None,
) -> tuple[datetime, bool, str, tuple[CatScan, ...]]:
    """Проверить предпосылки и снять локальную сторону.

    Разделено на два шага потому, что переносчик обязан пересобрать сводку **после** записи на
    хранилище: вердикт прогона описывает состояние после переноса, а не то, что было до него,
    и держать в докладе старые перечни рядом со свежими — значит показать оператору две
    правды сразу (`ADR-085` п. 7).
    """
    if not carrier.exists():
        raise CatalogError(
            EXIT_USAGE,
            f"локальный носитель {carrier} не существует: покрытия не о чем спрашивать "
            "(каталог заводит хозяйский порядок, ADR-002 п. 1)",
        )
    if carrier.is_symlink() or not carrier.is_dir():
        raise CatalogError(
            EXIT_USAGE,
            f"{carrier} — симлинк или не каталог: корень носителя копий не должен вести наружу "
            "(ADR-005)",
        )
    moment = now if now is not None else datetime.now(UTC)
    is_mounted, note = mounted if mounted is not None else mount_state(store)
    return moment, is_mounted, note, scan_side(carrier)


def assemble_census(
    *,
    carrier: Path,
    store: Path,
    now: datetime,
    mounted: tuple[bool, str],
    local: tuple[CatScan, ...],
    store_scan: tuple[CatScan, ...],
) -> OffsiteCensus:
    """Собрать доклад о покрытии из уже снятых сторон.

    Ничего, кроме боковых файлов, не читается и не пишется.
    """
    is_mounted, note = mounted
    pairings: list[Pairing] = []
    for left, right in zip(local, store_scan, strict=True):
        if left.present:
            pairings.extend(_pair_units(left, right))

    plain, tmp = _local_refusals(local)
    depths = _depths(local, store_scan)
    probes_left = _probe_count(store)

    verdicts: list[str] = []
    findings: list[str] = []
    notes: list[str] = []

    if not is_mounted:
        verdicts.append(OFFSITE_UNMEASURED)
        findings.append(f"хранилище {store}: {note} — покрытие не измерялось")
    absent = [row for row in pairings if row.outcome == ROW_ABSENT]
    broken = [row for row in pairings if row.outcome == ROW_WRITE_FAILED]
    refused = [row for row in pairings if row.outcome == ROW_REFUSED]
    if absent:
        verdicts.append(OFFSITE_MISSING)
        findings.append(
            "нет off-site двойника: " + ", ".join(f"{row.category}/{row.stem}" for row in absent)
        )
    if broken:
        verdicts.append(OFFSITE_WRITE_FAILED)
        findings.append(
            "копия на хранилище не целая: "
            + ", ".join(f"{row.category}/{row.stem} ({row.note})" for row in broken)
        )
    if plain:
        verdicts.append(OFFSITE_PLAIN_WAL)
        findings.append(
            "на локальном носителе открытые сегменты WAL без .gpg: "
            + ", ".join(plain)
            + " — на off-site они не переносятся (`ADR-029` п. 3)"
        )
    if tmp:
        notes.append(
            "незавершённая запись архиватора (`.tmp.…`) в перенос не идёт: " + ", ".join(tmp)
        )
    if refused:
        notes.append(
            "в перенос не идут (нет боковых файлов — копию нельзя проверить): "
            + ", ".join(f"{row.category}/{row.stem}" for row in refused)
        )
    for depth in depths:
        if depth.thinner:
            verdicts.append(OFFSITE_THINNER)
            findings.append(
                f"off-site тоньше локального: {depth.category}/{depth.kind} — "
                f"на носителе {depth.local}, на хранилище {depth.store}"
            )
    for scan in local:
        if not scan.present:
            notes.append(f"локальный каталог {scan.label}: {scan.reason} — по нему сверки нет")
        if scan.links:
            notes.append(
                f"{scan.path}: симлинков {len(scan.links)} — на хранилище они не переносятся "
                "и не удаляются (`ADR-005`)"
            )
    for scan in store_scan:
        if scan.present and scan.unknown:
            notes.append(
                f"{scan.path}: имён вне грамматики {len(scan.unknown)} — переносчик их не "
                "трогает и не удаляет"
            )
        if scan.links:
            notes.append(f"{scan.path}: симлинков {len(scan.links)} — они не переносятся")
    extra = [
        unit.stem
        for right, left in zip(store_scan, local, strict=True)
        if right.present
        for unit in right.units
        if unit.stem not in {item.stem for item in left.units}
    ]
    if extra:
        # Имена печатаются, а не только число: оператор обязан видеть, *какая* копия лежит только
        # на хранилище, иначе «глубже на одну» неотличимо от «лежит чужая копия чужой площадки».
        shown = ", ".join(extra[:_EXTRA_NAMES_SHOWN])
        tail = (
            "" if len(extra) <= _EXTRA_NAMES_SHOWN else f" … ещё {len(extra) - _EXTRA_NAMES_SHOWN}"
        )
        notes.append(
            f"на хранилище копий глубже, чем на носителе: {len(extra)} ({shown}{tail}) — "
            "удаление на off-site не исполняется (`ADR-085` п. 4)"
        )
    if probes_left:
        notes.append(
            f"в каталоге {PROBE_DIR} осталось проб гейта: {probes_left} — проба обязана сниматься "
            "тем же прогоном, что её создал"
        )

    order = [token for token in OFFSITE_VERDICTS if token in set(verdicts)]
    return OffsiteCensus(
        carrier=carrier,
        store=store,
        now=now,
        local=local,
        store_scan=store_scan,
        mounted=is_mounted,
        mount_note=note,
        pairings=tuple(pairings),
        depths=depths,
        probes_left=probes_left,
        verdicts=tuple(order),
        findings=tuple(findings),
        notes=tuple(notes),
    )


def _probe_count(store: Path) -> int:
    directory = store / PROBE_DIR
    try:
        return sum(1 for item in directory.iterdir() if item.is_file())
    except OSError:
        return 0


# ─── сверка хэшей ──────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Legs:
    """Четыре значения одной копии: боковой файл носителя, боковой файл хранилища, хэш
    перечитанного шифртекста и хэш после перемонтирования."""

    category: str
    stem: str
    cipher: str
    kind: str
    source: str
    source_how: str
    sidecar: str
    reread: str
    remounted: str
    outcome: str
    note: str


def _source_leg(unit: Unit, local_cat: CatScan) -> tuple[str, str]:
    """Нога «источник»: значение из `.sha256` носителя либо хэш, вычисленный по локальному
    шифртексту (у сегментов WAL бокового файла нет, и это отдельное слово, а не пустое поле).

    Имя внутри `.sha256` проверяется: чек-сумма, которая называет другой файл, проверила бы не ту
    копию, и расхождение имён стоит читать отказом сверки, а не совпадением хэшей.
    """
    if unit.sidecar_sha is not None:
        value, named = sidecar_value(local_cat.path / unit.sidecar_sha)
        if named and named != unit.cipher:
            return LEG_UNREADABLE, SRC_SIDECAR
        return value, SRC_SIDECAR
    return digest_or_token(local_cat.path / unit.cipher), SRC_COMPUTED


def _sidecar_leg(unit: Unit, store_cat: Path) -> str:
    if unit.sidecar_sha is None:
        return LEG_NO_SIDECAR
    path = store_cat / unit.sidecar_sha
    if not path.is_file():
        return LEG_UNREADABLE
    value, named = sidecar_value(path)
    if named and named != unit.cipher:
        return LEG_UNREADABLE
    return value


def verify_unit(
    unit: Unit,
    local_cat: CatScan,
    store_cat: Path,
    *,
    remounted_hashes: dict[str, str] | None,
) -> Legs:
    """Собрать ноги сверки одной копии и вынести ей исход.

    Совпадением считается равенство **полных** значений всех измеренных ног. Незамеренная нога
    (`не_измеряется`, `нет_бокового_файла`) в сравнение не входит, но и не подставляется вместо
    совпадения: если измерить оказалось нечего, копия не считается сверенной. Нечитаемый файл на
    хранилище — отказ сверки, а не зелёная пустота: «прочитать не смогли» и «совпало» различаются
    исходом (`ADR-029` п. 12, `ADR-085` п. 3).
    """
    source, source_how = _source_leg(unit, local_cat)
    cipher_path = store_cat / unit.cipher
    sidecar = _sidecar_leg(unit, store_cat)
    reread = digest_or_token(cipher_path) if cipher_path.is_file() else LEG_UNREADABLE
    if remounted_hashes is None:
        after = LEG_NOT_MEASURED
    else:
        after = remounted_hashes.get(unit.cipher, LEG_UNREADABLE)

    if not cipher_path.is_file():
        return Legs(
            category=unit.category,
            stem=unit.stem,
            cipher=unit.cipher,
            kind=unit.kind,
            source=source,
            source_how=source_how,
            sidecar=sidecar,
            reread=reread,
            remounted=after,
            outcome=ROW_ABSENT,
            note=f"на хранилище нет файла {unit.cipher}",
        )

    measured = [
        value
        for value in (source, sidecar, reread, after)
        if value not in (LEG_NO_SIDECAR, LEG_NOT_MEASURED)
    ]
    unreadable = [value for value in measured if value == LEG_UNREADABLE]
    distinct = {value for value in measured if value != LEG_UNREADABLE}
    if unreadable:
        note = "шифртекст или боковой файл не читается"
    elif len(distinct) > 1:
        note = "значения ног сверки разошлись"
    elif not measured:
        note = "сверять оказалось нечего"
    else:
        return Legs(
            category=unit.category,
            stem=unit.stem,
            cipher=unit.cipher,
            kind=unit.kind,
            source=source,
            source_how=source_how,
            sidecar=sidecar,
            reread=reread,
            remounted=after,
            outcome=ROW_MATCHED,
            note="",
        )
    return Legs(
        category=unit.category,
        stem=unit.stem,
        cipher=unit.cipher,
        kind=unit.kind,
        source=source,
        source_how=source_how,
        sidecar=sidecar,
        reread=reread,
        remounted=after,
        outcome=ROW_HASH_DIFFERS,
        note=note,
    )


# ─── перенос ───────────────────────────────────────────────────────────────────────────────────


def _chunks(source: Path) -> Iterator[bytes]:
    """Читать источник порциями: копии-основы измеряются мегабайтами, в память их брать нечего."""
    with source.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            yield chunk


def write_chunks(chunks: Iterable[bytes], dst: Path, expected_bytes: int) -> tuple[int, str | None]:
    """Записать поток байтов на хранилище атомарно и вернуть количество записанных байтов.

    Полутри вещи держатся вместе, и все три существенны:

    * запись идёт во временное имя и переименовывается (`ADR-029` п. 15): на off-site не должен
      появляться оборванный файл с итоговым именем, иначе следующая сверка примет его за копию;
    * `os.fsync` до переименования: у `davfs2` есть локальный кэш, и без сброса «файл лежит»
      означает «файл лежит в кэше»; третья нога сверки после перемонтажа ловит именно это, а
      сброс сокращает окно;
    * размер проверяется по факту на хранилище, а не по объёму, переданному в запись: квоту
      хранилища изнутри измерить нельзя (`df` даёт `16E`), поэтому отказ читается размером и
      исключением записи (`ADR-085` п. 5).
    """
    tmp = dst.parent / f"{TMP_PREFIX}{dst.name}.{os.getpid()}"
    written = 0
    try:
        with tmp.open("wb") as writer:
            for chunk in chunks:
                writer.write(chunk)
                written += len(chunk)
            writer.flush()
            os.fsync(writer.fileno())
    except OSError as error:
        with contextlib.suppress(OSError):
            tmp.unlink()
        return written, f"запись прервана: {error}"
    try:
        tmp.replace(dst)
    except OSError as error:
        with contextlib.suppress(OSError):
            tmp.unlink()
        return written, f"переименование не состоялось: {error}"
    try:
        landed = dst.stat().st_size
    except OSError as error:
        return written, f"записанный файл не читается: {error}"
    if landed != expected_bytes:
        return written, f"на хранилище {landed} Б, ожидалось {expected_bytes} Б"
    if written != expected_bytes:
        return written, f"записано {written} Б, ожидалось {expected_bytes} Б"
    return written, None


def write_copy(src: Path, dst: Path, expected_bytes: int) -> tuple[int, str | None]:
    """Перенести файл на хранилище.

    Правил атомарности у переноса своей копии нет: они у `write_chunks`. Второй набор слов о том
    же самом был бы вторым источником правила, а расхождение двух наборов — ровно тот дефект,
    который запрещает `ADR-031`.
    """
    return write_chunks(_chunks(src), dst, expected_bytes)


def write_probe(store: Path) -> tuple[bool, str]:
    """Проба записи на хранилище: маленький файл пишется, перечитывается и снимается.

    Почему именно фактом записи. `df` и `statvfs` у FUSE-монтирования показывают `16E`
    (`ADR-085` п. 5), поэтому «место есть» и «хранилище принимает запись этим пользователем» из
    ёмкости не читаются вовсе. Проверка «точка смонтирована» этого тоже не доказывает: `davfs2`
    поднимает точку, когда сервер отвечает, а учётные данные подходят не до конца, и каталог при
    этом пустой и неписущий.

    Хэш записанного сравнивается с ожиданием: перечитывание сразу после `fsync` ловит отказ
    сервера и обрыв канала, а «то же содержимое на сервере, а не в кэше» доказывает нога после
    перемонтажа — её исполняет переносчик, и строка гейта говорит об этом отдельно.
    """
    directory = store / PROBE_DIR
    name = PROBE_NAME_FMT.format(utc=datetime.now(UTC).strftime(PROBE_UTC_FMT))
    target = directory / name
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        return False, f"каталог проб {directory} не создан: {error}"
    payload = bytes(PROBE_BYTES)
    written, failure = write_chunks((payload,), target, PROBE_BYTES)
    if failure is not None:
        return False, f"проба {target} не записана ({written} Б): {failure}"
    try:
        back = digest_of(target)
    except OSError as error:
        return False, f"проба {target} не перечитывается: {error}"
    expected = hashlib.sha256(payload).hexdigest()
    if back != expected:
        return False, f"проба {target} перечитана другой: {short(back)} вместо {short(expected)}"
    detail = f"проба {name}: записано {written} Б, перечитано совпало"
    with contextlib.suppress(OSError):
        target.unlink()
    if target.exists():
        detail += f"; снять пробу не удалось — в {directory} остались файлы"
    return True, detail


def newest_units(local: Sequence[CatScan]) -> tuple[Unit, ...]:
    """Свежайшая копия каждого класса каждой категории локального носителя.

    Класс — не только ярус дампа (`daily`/`weekly`/`pre-deploy`), но и вид файла архива WAL:
    «свежий сегмент» и `history`-файл — разные утверждения, и у каждого свой off-site двойник.
    Порядок даёт имя копии (метка UTC в нём, `ADR-029` п. 4), поэтому второго разбора времени
    здесь нет.
    """
    picked: list[Unit] = []
    for scan in local:
        if not scan.present:
            continue
        by_class: dict[str, Unit] = {}
        for unit in scan.units:
            current = by_class.get(unit.kind)
            if current is None or unit.order > current.order:
                by_class[unit.kind] = unit
        picked.extend(by_class.values())
    return tuple(picked)


def newest_legs(local: Sequence[CatScan], store: Sequence[CatScan]) -> tuple[Legs, ...]:
    """Ноги сверки только свежайших копий: то, что гейт готовности готов измерить перед окном.

    Считается по одному объекту на класс, а не все копии: полная сверка — работа переносчика
    (`--tool verify`, `--tool transfer`), а строка гейта обязана отвечать за актуальность, оставаясь
    дешёвой. Незамеренная нога «после перемонтажа» так и называется: гейт монтаж не снимает.
    """
    chosen = {id(unit) for unit in newest_units(local)}
    legs: list[Legs] = []
    for left, right in zip(local, store, strict=True):
        if not left.present:
            continue
        for unit in left.units:
            if id(unit) in chosen:
                legs.append(verify_unit(unit, left, right.path, remounted_hashes=None))
    return tuple(legs)


def transfer_units(
    local: Sequence[CatScan],
    store: Sequence[CatScan],
    pairings: Sequence[Pairing],
) -> tuple[int, int, tuple[str, ...], tuple[str, ...]]:
    """Перенести то, чего на хранилище нет или что на хранилище нецелое.

    Возвращает (записано байтов, ожидалось байтов, заметки, отказы). Единицы, которые переносить
    нельзя (открытый сегмент WAL, сирота без боковых файлов, имя вне грамматики, незавершённая
    запись архиватора), здесь не записываются: они уже названы вердиктами и заметками сводки.
    Ничего лишнего с хранилища не снимается: удаление на off-site — отдельное решение заказчика
    (`ADR-085` п. 4).
    """
    broken = {
        (row.category, row.stem)
        for row in pairings
        if row.outcome in (ROW_ABSENT, ROW_WRITE_FAILED)
    }
    written_total = 0
    expected_total = 0
    notes: list[str] = []
    failures: list[str] = []
    for left, right in zip(local, store, strict=True):
        if not left.present:
            continue
        for unit in left.units:
            if (left.label, unit.stem) not in broken or not unit.complete:
                continue
            sizes: dict[str, int] = {}
            unreadable = False
            for name in unit.files:
                try:
                    sizes[name] = (left.path / name).stat().st_size
                except OSError as error:
                    failures.append(f"{left.label}/{name}: источник не читается ({error})")
                    unreadable = True
                    break
            if unreadable:
                continue
            expected = sum(sizes.values())
            right.path.mkdir(parents=True, exist_ok=True)
            intact = True
            for name in unit.files:
                written, failure = write_copy(left.path / name, right.path / name, sizes[name])
                written_total += written
                if failure is not None:
                    failures.append(f"{left.label}/{name}: {failure}")
                    intact = False
                    break
            expected_total += expected
            if intact:
                notes.append(
                    f"{left.label}/{unit.stem}: перенесено {expected} Б ({len(unit.files)} файлов)"
                )
    return written_total, expected_total, tuple(notes), tuple(failures)


def remounted_digests(store: Sequence[CatScan]) -> dict[str, str]:
    """Хэши шифртекстов хранилища, вычисленные после перемонтажа.

    Несчитываемый файл в словарь не попадает: нога сверки по нему сама станет `не_читается`, и
    «нет значения» должно читаться отсутствием ключа, а не подставленным нулём.
    """
    digests: dict[str, str] = {}
    for scan in store:
        if not scan.present:
            continue
        for unit in scan.units:
            path = scan.path / unit.cipher
            if path.is_file():
                try:
                    digests[unit.cipher] = digest_of(path)
                except OSError:
                    continue
    return digests


# ─── прогон ────────────────────────────────────────────────────────────────────────────────────

TOOL_REPORT: Final = "report"
TOOL_VERIFY: Final = "verify"
TOOL_TRANSFER: Final = "transfer"
TOOLS: Final[tuple[str, ...]] = (TOOL_REPORT, TOOL_VERIFY, TOOL_TRANSFER)

#: Перемонтаж обязателен именно в переносе и не отключается ни одним флагом: `davfs2` пишет через
#: локальный кэш, и без снятия монтажа нельзя отличить «записано на сервер» от «записано в кэш».
#: Для `verify` перемонтаж запрашивается separately флагом, потому что офлайн-репетиции и CI-стенд
#: монтирования не имеют, и тогда нога честно называется `не_измеряется`.
REMOUNT_FORCED_TOOLS: Final[frozenset[str]] = frozenset({TOOL_TRANSFER})


def execute(
    carrier: Path,
    store: Path,
    tool: str,
    *,
    now: datetime | None = None,
    ask_remount: bool = False,
    mounted: tuple[bool, str] | None = None,
    remount: Callable[[Path], tuple[bool, str]] = remount_store,
) -> RunReport:
    """Один прогон: сводка покрытия, при необходимости перенос, затем сверка хэшей.

    Порядок ног важен: шифртексты перечитываются **до** перемонтажа (это нога «перечитано», тёплое
    чтение из кэша) и **после** него (нога «после перемонтажа» — то, что реально лежит на сервере).
    Совпадение этих двух и есть доказательство, что копия ушла за пределы машины, а не осталась в
    кэсе `davfs2` (`ADR-085` п. 3).
    """
    moment, is_mounted, mount_note, local = check_side(carrier, store, now=now, mounted=mounted)
    mounted_pair = (is_mounted, mount_note)
    store_scan = scan_side(store)
    written_bytes = 0
    expected_bytes = 0
    remount_note = "перемонтаж в этом режиме не запрашивался"
    remounted_done = False
    legs: tuple[Legs, ...] = ()
    transfer_notes: tuple[str, ...] = ()
    transfer_failures: tuple[str, ...] = ()

    if tool == TOOL_TRANSFER:
        if not is_mounted:
            remount_note = "перенос не исполнялся: хранилище не смонтировано"
        else:
            written_bytes, expected_bytes, transfer_notes, transfer_failures = transfer_units(
                local, store_scan, _pair_rows(local, store_scan)
            )
            store_scan = scan_side(store)

    census = assemble_census(
        carrier=carrier,
        store=store,
        now=moment,
        mounted=mounted_pair,
        local=local,
        store_scan=store_scan,
    )
    verdicts = set(census.verdicts)
    findings = list(census.findings)
    notes = list(census.notes)
    notes.extend(transfer_notes)
    if transfer_failures:
        verdicts.add(OFFSITE_WRITE_FAILED)
        findings.append("запись на хранилище не состоялась: " + "; ".join(transfer_failures))
    if tool == TOOL_TRANSFER and not is_mounted:
        verdicts.add(OFFSITE_UNMEASURED)
        findings.append(f"хранилище {store}: {mount_note} — перенос не исполнялся")

    if tool in (TOOL_VERIFY, TOOL_TRANSFER):
        legs = _legs_pass(local, store_scan, remounted_hashes=None)
        need_remount = tool in REMOUNT_FORCED_TOOLS or ask_remount
        if need_remount:
            if not is_mounted:
                remount_note = "хранилище не смонтировано — перемонтаж невозможен"
            else:
                ok, note = remount(store)
                remount_note = note
                if ok:
                    remounted_done = True
                    fresh = scan_side(store)
                    digests = remounted_digests(fresh)
                    legs = tuple(
                        replace(leg, remounted=digests.get(leg.cipher, LEG_UNREADABLE))
                        for leg in legs
                    )
                else:
                    notes.append(remount_note)
            if not remounted_done and tool == TOOL_TRANSFER:
                verdicts.add(OFFSITE_UNMEASURED)
                findings.append(f"сверка после перемонтажа не исполнена: {remount_note}")
        elif tool == TOOL_VERIFY:
            notes.append(
                "нога «после перемонтажа» не измерялась (--remount не задан): «перечитано» может "
                "значить чтение из локального кэша davfs2"
            )

    legs, leg_verdicts, leg_findings, leg_notes = _fold_legs(legs, tool)
    verdicts |= leg_verdicts
    findings.extend(leg_findings)
    notes.extend(leg_notes)
    findings = list(dict.fromkeys(findings))

    if tool == TOOL_REPORT:
        notes.append(
            "режим report хэши не считает: ответ отвечает за наличие и размер копий, а не за то, "
            "что шифртекст тот же (--tool verify)"
        )

    order = [token for token in OFFSITE_VERDICTS if token in verdicts]
    return RunReport(
        census=census,
        tool=tool,
        legs=legs,
        written_bytes=written_bytes,
        expected_bytes=expected_bytes,
        remount_note=remount_note,
        remounted=remounted_done,
        store_scan=store_scan,
        verdicts=tuple(order),
        findings=tuple(findings),
        notes=tuple(notes),
    )


def _legs_pass(
    local: Sequence[CatScan],
    store: Sequence[CatScan],
    *,
    remounted_hashes: dict[str, str] | None,
) -> tuple[Legs, ...]:
    """Ноги сверки по всем полным единицам носителя.

    Ноги считаются только в `verify` и `transfer`: в `report` вызова нет вовсе, и граница режима
    держится отсутствием ног, а не словом в колонке.

    Если двойника на хранилище нет, та же функция считает ноги по пустому месту: `is_file()` на
    несуществующем пути отвечает «нет», а итог единицы — «нет на хранилище». Второй ветки с другим
    набором полей здесь нет намеренно: единица без двойника обязана печататься той же строкой, что
    и единица с двойником, иначе «пропало» и «сверено» различались бы формой строки, а не смыслом.
    """
    pairs: list[Legs] = []
    for left, right in zip(local, store, strict=True):
        if not left.present:
            continue
        for unit in left.units:
            if not unit.complete:
                continue
            pairs.append(verify_unit(unit, left, right.path, remounted_hashes=remounted_hashes))
    return tuple(pairs)


def _fold_legs(
    legs: Sequence[Legs], tool: str
) -> tuple[tuple[Legs, ...], set[str], list[str], list[str]]:
    """Превратить исходы единиц в вердикты доклада.

    В режиме `report` ног нет — их не считают вовсе, — и из них ничего не следует: вердикты те,
    что дала сводка покрытия. Это и есть граница режима, и она названа заметкой, а не зелёной
    строкой.
    """
    verdicts: set[str] = set()
    findings: list[str] = []
    notes: list[str] = []
    if tool == TOOL_REPORT or not legs:
        return tuple(legs), verdicts, findings, notes
    differs = [leg for leg in legs if leg.outcome == ROW_HASH_DIFFERS]
    missing = [leg for leg in legs if leg.outcome == ROW_ABSENT]
    if differs:
        verdicts.add(OFFSITE_UNVERIFIED)
        findings.append(
            "сверка хэшей не подтвердилась: "
            + ", ".join(f"{leg.category}/{leg.stem} ({leg.note})" for leg in differs)
        )
    if missing:
        verdicts.add(OFFSITE_MISSING)
        findings.append(
            "после переноса на хранилище нет: "
            + ", ".join(f"{leg.category}/{leg.stem}" for leg in missing)
        )
    matched = sum(1 for leg in legs if leg.outcome == ROW_MATCHED)
    notes.append(
        f"сверка хэшей: подтверждено {matched}, разошлось {len(differs)}, без двойника {len(missing)}"
    )
    return tuple(legs), verdicts, findings, notes


@dataclass(frozen=True)
class RunReport:
    """Доклад одного прогона: сводка покрытия, ноги сверки, объём переноса и вердикт."""

    census: OffsiteCensus
    tool: str
    legs: tuple[Legs, ...]
    written_bytes: int
    expected_bytes: int
    remount_note: str
    remounted: bool
    store_scan: tuple[CatScan, ...]
    verdicts: tuple[str, ...]
    findings: tuple[str, ...]
    notes: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.verdicts

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.ok else EXIT_ALERT

    @property
    def verdict_line(self) -> str:
        local_bytes = sum(scan.bytes_total for scan in self.census.local)
        store_bytes = sum(scan.bytes_total for scan in self.store_scan)
        if not self.verdicts:
            return (
                f"вердикт {OFFSITE_OK}: режим {self.tool}, покрытие полное, глубина off-site не "
                f"тоньше локальной, носитель {local_bytes} Б, хранилище {store_bytes} Б, "
                f"перенесено {self.written_bytes} Б, {self.remount_note}; код 0"
            )
        return (
            "вердикт "
            + " ".join(self.verdicts)
            + ": "
            + "; ".join(self.findings)
            + f"; режим {self.tool}, {self.remount_note}; код {EXIT_ALERT}"
        )


# ─── вывод ─────────────────────────────────────────────────────────────────────────────────────


def print_report(report: RunReport, out: TextIO, prefix: str = "") -> None:
    """Печать доклада: монтаж, каталоги, глубина, единицы с ногами сверки, объёмы, вердикт.

    Вердикт — последняя строка, как у наблюдения и плана уборки: `awk 'END {print}'` остаётся
    способом достать вердикт, не разбирая таблицы. Поля разделены табуляцией; прочерк — это «нет
    значения», пустое поле в машинном разборе неотличимо от нуля.
    """
    mount_word = (
        f"смонтировано: {report.census.mount_note}"
        if report.census.mounted
        else f"нет ({report.census.mount_note})"
    )
    print(f"{prefix}хранилище\t{report.census.store}\t{mount_word}", file=out)
    for label in STORE_DIRS:
        left = next(scan for scan in report.census.local if scan.label == label)
        right = next(scan for scan in report.store_scan if scan.label == label)
        for side, scan in (("носитель", left), ("хранилище", right)):
            state = "есть" if scan.present else f"нет ({scan.reason})"
            print(
                f"{prefix}каталог\t{label}\t{side}\t{state}\t{len(scan.units)}\t"
                f"{scan.bytes_total}",
                file=out,
            )
    for depth in report.census.depths:
        print(
            f"{prefix}глубина\t{depth.category}\t{depth.kind}\tноситель={depth.local}\t"
            f"хранилище={depth.store}",
            file=out,
        )
    for row in report.census.pairings:
        if row.outcome == ROW_REFUSED or row.outcome == ROW_ABSENT:
            print(
                f"{prefix}пара\t{row.category}\t{row.stem}\t{row.kind}\t{row.outcome}\t"
                f"{row.local_size}\t{row.store_size}\t{row.note}",
                file=out,
            )
    for leg in report.legs:
        print(
            f"{prefix}сверка\t{leg.category}\t{leg.stem}\t{leg.kind}\t{leg.outcome}\t"
            f"{leg.source_how}\t{short(leg.source)}\t{short(leg.sidecar)}\t{short(leg.reread)}\t"
            f"{short(leg.remounted)}",
            file=out,
        )
    print(
        f"{prefix}перенос\t{report.tool}\tзаписано={report.written_bytes}\t"
        f"ожидалось={report.expected_bytes}\tперемонтировано={int(report.remounted)}",
        file=out,
    )
    for note in report.notes:
        print(f"{prefix}замечание: {note}", file=out)
    print(f"{prefix}{report.verdict_line}", file=out)


# ─── CLI ───────────────────────────────────────────────────────────────────────────────────────


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "переносчик шифрованных копий на off-site хранилище (ADR-085): перечень, сверка "
            "хэшей после перемонтажа, глубина off-site и вердикт"
        )
    )
    parser.add_argument("--tool", choices=TOOLS, required=True)
    parser.add_argument(
        "--carrier-dir",
        type=Path,
        required=True,
        help="локальный носитель копий (тот же корень, что у `--carrier-dir` у "
        "`backup_catalog.py` и у `TBOT_BACKUP_DIR` в deploy/backup/*.sh)",
    )
    parser.add_argument(
        "--offsite-dir",
        type=Path,
        required=True,
        help="каталог off-site хранилища (тот же путь, что у `OFFSITE_MOUNT_DIR` в "
        "scripts/deploy_policy.py и у точки монтирования в /etc/fstab)",
    )
    parser.add_argument(
        "--remount",
        action="store_true",
        help=(
            "снять и повторно поднять монтаж ради ноги «после перемонтажа»; у --tool transfer "
            "эта сверка обязательна и отключить её нельзя"
        ),
    )
    return parser


def run(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        report = execute(
            carrier=args.carrier_dir,
            store=args.offsite_dir,
            tool=args.tool,
            ask_remount=bool(args.remount),
        )
    except CatalogError as error:
        print(f"отказ: {error.detail}", file=sys.stderr)
        return error.code
    except OffsiteError as error:
        print(f"отказ: {error.detail}", file=sys.stderr)
        return error.code
    except OSError as error:
        print(f"отказ: {error}", file=sys.stderr)
        return EXIT_UNEXPECTED
    print_report(report, sys.stdout)
    return report.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    return run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
