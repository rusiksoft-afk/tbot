#!/usr/bin/env python3
"""Переносчик шифрованных копий на off-site хранилище (`TZ` §14.10, `ADR-002`, `ADR-029`,
`ADR-083`, `ADR-085`, хвост `T-702`).

Модуль отвечает на один вопрос: **лежит ли на хранилище вне машины тот же шифртекст, что лежит на
носителе площадки, и тот ли это шифртекст.** Вторая половина вопроса снята срезом 2026-12-10:
**поднимается ли копия с хранилища обратно** (`ADR-085` раздел 14, ответ заказчика `check_on_host`)
— её измеряет `--tool retrieve`, и отвечает за неё не отпечаток на сервере, а четыре счёта подъёма. Всё остальное — снятие дампа, шифрование, уборку WAL,
восстановление — делают другие программы (`deploy/backup/backup.sh`,
`deploy/postgres/wal-archive-command.sh`, `scripts/wal_catalog.py`,
`deploy/backup/restore-verify.sh`), и имена файлов, грамматику имён и границы ретенции этот модуль
**не вычисляет сам**, а берёт у `scripts/backup_catalog.py` и `scripts/wal_catalog.py`. Причина та
же, что у `ADR-031`: правило, продублированное в двух местах, расходится при первой же правке, а
расхождение здесь означает «перенесли не ту копию» или «назвали совпадением то, что разошлось».

Четыре инструмента одного модуля:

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
  доверять ей нельзя (`ADR-085` п. 5);
* `--tool retrieve` — **обратное направление**: поднимает свежайшую полную копию каждого класса
  каждого каталога с хранилища в отдельный каталог (`--staging-dir`) и доказывает подъём **четырьмя**
  счётами: что утверждает локальный носитель, что прочитано с хранилища до подъёма, что легло в
  каталог поднятых копий и что лежит на сервере после снятия и повторного монтирования. Перемонтаж
  здесь обязателен и не отключается флагом, как у переноса: без четвёртого счёта поднятый файл мог
  быть прочитан из локального кэша `davfs2`, а не с сервера. Это оффлайн-половина проверки «копию с
  хранилища можно поднять» (`ADR-085` раздел 14, ответ заказчика `check_on_host`); поднятая тройка
  — вход для `deploy/backup/restore-verify.sh`, а расшифровку и подъём базы этот модуль не исполняет
  и не изображает: ключи не читает (граница ниже).

Поднятые копии **не стираются**: программа пишет в каталог, который назван аргументом, и ничего там
не удаляет — каталог снимает оператор (`docs/runbook/offsite-store.md`), как и решение о стирании
копии вне машины принадлежит только заказчику (`ADR-085` п. 2.3).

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

Снять монтаж — не значит отпустить точку. Живой замер площадки 2026-12-10, измеренный **дважды**
в одном окне (`docs/acceptance/t-702-r5-offsite-retrieve-live-run-2026-12-10.md` и
`docs/acceptance/t-704-window-2026-12-10-deploy-build-stamp.md`): демон `mount.davfs` переживает
снятие монтирования, его pid-файл остаётся в `/var/run/mount.davfs`, и **следующий** подъём точки
отказывает ещё до всякого переноса — четвёртая нога сводится к `OFFSITE_UNMEASURED`, код `3`, а
оператору приходится поднимать хранилище руками и сбрасывать состояние юнитов. Поэтому переносчик
завершает демон **своей** точки до единственного обращения к autofs-триггеру (`ADR-085` поправка 2).
Тот же замер назвал вторую половину: каталоги подъёма создавались в `755`, а
`deploy/backup/restore-verify.sh` требует `700/750` и на `755` отказывает — сегодня каталогу
выставляли `750` хозяйским действием, и это была правка состояния площадки, а не программы.

Того демона ищут **два независимых счёта**: pid-файл, имя которого выводит сам `davfs2`, и
перечень процессов, где демон назван своей точкой монтирования. По одному счёту решение не
принимается: имя pid-файла — догадка о грамматике чужой программы, а процесс, который никто не
привязал к этой точке, убивать нельзя. Если два счёта разошлись или процесс не привязан, переносчик
отказывает и называет, что делать человеку, — он не монтирует, не стирает чужие файлы и не трогает
чужие процессы.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import os
import signal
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

# ─── демон davfs2 этой точки (находка 2026-12-10, `ADR-085` поправка 2) ────────────────────────

#: Каталог pid-файлов `mount.davfs`: единственное место, где записано, кто держит точку после
#: снятия монтирования. Живой замер площадки 2026-12-10 (дважды): демон пережил снятие, его
#: pid-файл остался здесь, и следующий подъём точки отказал ещё до переноса. Путь назван литералом
#: и внесён в закрытый перечень абсолютных литералов переносчика: новое абсолютное начало обязано
#: появляться на виду у ревью (`ADR-085` п. 2).
DAVFS_RUN_DIR: Final = "/var/run/mount.davfs"

#: Каталог процессов — второй счёт того же свойства, независимый от имени pid-файла: имя pid-файла
#: выводит чужая программа, и полагаться на одну догадку о его грамматике нельзя.
PROC_DIR: Final = "/proc"

#: Перечень монтирований. Путь — константа, а не литерал внутри разбора, ровно ради одного:
#: границы разбора (число полей строки, раскодировка `\040` и `\011`) обязаны измеряться офлайн
#: подставным перечнём. Без константы их измерял бы только живой `/proc/mounts`, которого нет на
#: машине разработчика, а подмена самой функции проверяла бы подмену, а не разбор.
#: Значение не менялось: тот же путь, что читала боевая сборка.
MOUNTS_PATH: Final = "/proc/mounts"

#: Имя программы демона (замер площадки: снятие монтажа пережил именно `mount.davfs`).
DAVFS_HELPER_NAME: Final = "mount.davfs"
DAVFS_HELPER_NAMES: Final[tuple[str, ...]] = (DAVFS_HELPER_NAME,)

#: Как `davfs2` пишет путь точки в имени pid-файла: разделители становятся дефисом, начального
#: дефиса нет. Замер площадки: `/mnt/offsite` → `mnt-offsite.pid`.
DAVFS_NAME_SEP: Final = "-"
DAVFS_PID_SUFFIX: Final = ".pid"

#: Имена сигналов завершения в порядке строгости. Окна ожидания после каждого шага и шаг опроса
#: названы оформлением (`ADR-085` раздел 15): демон, отказывающийся умирать, не должен держать
#: переносчик вечно, а тесный цикл опроса — тот же дефект, что черёда обращений к autofs-точке.
HELPER_SIGNAL_NAMES: Final[tuple[str, ...]] = ("SIGTERM", "SIGKILL")
HELPER_GRACE_SECONDS: Final = 2.0
HELPER_TERM_WAIT_SECONDS: Final = 12.0
HELPER_KILL_WAIT_SECONDS: Final = 6.0
HELPER_POLL_SECONDS: Final = 0.25

#: Живость процесса проверяется сигналом `0` только там, где этот сигнал ничего не разрушает:
#: на Windows `os.kill(pid, 0)` вызывает `TerminateProcess`, то есть «дознаться, жив ли»
#: превратилось бы в «убить». Признак держится перечнем, а не строкой в условии, и снятая
#: проверка красит контракт (`ADR-085` раздел 15).
POSIX_NAMES: Final[tuple[str, ...]] = ("posix",)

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

#: Исход одного подъёма копии с хранилища (закрытый набор). Ноги подъёма — **другой домен**, чем
#: ноги сверки: сверка отвечает на вопрос «тот же ли шифртекст лежит на сервере», подъём — на
#: вопрос «тот же ли шифртекст оказался у нас в руках». Зелёный исход здесь собственный, и он не
#: имеет права совпасть со словом `совпадает`: склеить два домена в один набор значит прочитать
#: «сверено» как «поднято».
PULL_MATCHED: Final = "поднято_совпало"
#: На хранилище нет шифртекста или нет одного из боковых файлов тройки — поднимать нечего.
PULL_ABSENT: Final = "не_поднимается"
#: Поднятое не записалось в каталог поднятых копий: отказ записи или оборванный удалённый файл.
#: Расхождение размера с тем, что утверждает носитель, — не здесь, а у расхождения отпечатков:
#: род «запись не состоялась» и род «копия расходится» отвечают за разные решения человека.
PULL_WRITE_FAILED: Final = "не_записывается"
#: Четыре счёта подъёма не сошлись, либо один из них не является отпечатком (`не_читается`).
PULL_DIFFERS: Final = "поднятое_разошлось"
#: Копия поднята, но счёт «после перемонтажа» не измерен: доказано лишь то, что мог дать локальный
#: кэш `davfs2`. Для подъёма это не зелёный исход: четвёртый счёт здесь обязателен (`ADR-085` п. 3).
PULL_STALE: Final = "поднято_без_сверки_после_перемонтажа"

PULL_OUTCOMES: Final[tuple[str, ...]] = (
    PULL_MATCHED,
    PULL_ABSENT,
    PULL_WRITE_FAILED,
    PULL_DIFFERS,
    PULL_STALE,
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

# ─── слова двух счётов демона davfs2 и исходов его завершения (`ADR-085` раздел 15) ────────────

#: Первый счёт: что сказал pid-файл `davfs2` об этой точке. Девять состояний — это не девять
#: «возможных ошибок», а девять разных ответов на один вопрос; свести их к двум значило бы
#: прочитать «файл не прочитан» как «демона нет».
HELPER_PIDFILE_LIVES: Final = "pid-файл: демон жив"
HELPER_PIDFILE_DEAD: Final = "pid-файл: процесс мёртв"
HELPER_PIDFILE_ABSENT: Final = "pid-файла этой точки нет"
HELPER_PIDFILE_NO_DIR: Final = "каталога pid-файлов нет"
HELPER_PIDFILE_UNPARSED: Final = "pid-файл не разобран"
HELPER_PIDFILE_UNREADABLE: Final = "pid-файл не читается"
HELPER_PIDFILE_FOREIGN: Final = "pid-файл называет процесс, не привязанный к этой точке"
HELPER_PIDFILE_UNCONFIRMED: Final = "pid жив, но аргументы процесса не читаются"
HELPER_PIDFILE_NO_LIVENESS: Final = "живость процесса не измеряется"
HELPER_PIDFILE_COUNTS: Final[tuple[str, ...]] = (
    HELPER_PIDFILE_LIVES,
    HELPER_PIDFILE_DEAD,
    HELPER_PIDFILE_ABSENT,
    HELPER_PIDFILE_NO_DIR,
    HELPER_PIDFILE_UNPARSED,
    HELPER_PIDFILE_UNREADABLE,
    HELPER_PIDFILE_FOREIGN,
    HELPER_PIDFILE_UNCONFIRMED,
    HELPER_PIDFILE_NO_LIVENESS,
)

#: Второй счёт: что сказал перечень процессов. Он не знает про pid-файлы и ищет процесс, у
#: которого эта точка названа в аргументах запуска, — поэтому он ловит и случай «pid-файл
#: называется по грамматике, которой davfs2 не использует».
HELPER_SCAN_FOUND: Final = "перечень процессов: демон найден"
HELPER_SCAN_NONE: Final = "перечень процессов: демона нет"
HELPER_SCAN_NO_DIR: Final = "каталога процессов нет"
HELPER_SCAN_UNREADABLE: Final = "перечень процессов не читается"
HELPER_SCAN_COUNTS: Final[tuple[str, ...]] = (
    HELPER_SCAN_FOUND,
    HELPER_SCAN_NONE,
    HELPER_SCAN_NO_DIR,
    HELPER_SCAN_UNREADABLE,
)

#: Вывод из двух счётов (закрытый набор). `демон жив` — единственное состояние, разрешающее
#: завершение, и оно требует, чтобы **оба** счётца назвали один и тот же процесс: решение по одному
#: счётцу — это либо догадка об имени pid-файла, либо решение о чужом процессе. Остальное —
#: отказ трогать процесс: честность держит последующая нога «после перемонтажа», а не домысел о
#: демоне (`ADR-085` раздел 15).
HELPER_NONE: Final = "демона нет"
HELPER_LIVES: Final = "демон жив"
HELPER_FOREIGN: Final = "демон не наш"
HELPER_UNMEASURED: Final = "демон не измерен"
HELPER_VERDICTS: Final[tuple[str, ...]] = (
    HELPER_NONE,
    HELPER_LIVES,
    HELPER_FOREIGN,
    HELPER_UNMEASURED,
)

#: Исход попытки завершить демон (закрытый набор). «Пережил SIGKILL» и «сигнал запрещён правами»
#: называют два разных отказа, и обоим человеку нужно разное действие.
HELPER_NOT_NEEDED: Final = "завершать нечего"
HELPER_EXITED: Final = "демон завершился сам"
HELPER_TERMINATED: Final = "демон завершён SIGTERM"
HELPER_KILLED: Final = "демон завершён SIGKILL"
HELPER_STUCK: Final = "демон пережил SIGKILL"
HELPER_DENIED: Final = "сигнал запрещён правами"
HELPER_REFUSED: Final = "завершать отказано"
HELPER_OUTCOMES: Final[tuple[str, ...]] = (
    HELPER_NOT_NEEDED,
    HELPER_EXITED,
    HELPER_TERMINATED,
    HELPER_KILLED,
    HELPER_STUCK,
    HELPER_DENIED,
    HELPER_REFUSED,
)

#: Исход ступени, соответствующий сигналу из ``HELPER_SIGNAL_NAMES``: первый шаг — ``SIGTERM``,
#: второй — ``SIGKILL``. Оба перечня обязаны быть одной длины, чтобы снятая ступень не могла
#: выдать ``SIGKILL`` за «завершён SIGTERM» (`ADR-085` раздел 15).
HELPER_SIGNAL_OUTCOMES: Final[tuple[str, ...]] = (HELPER_TERMINATED, HELPER_KILLED)

#: Окна ожидания после каждого сигнала — по одному на ступень. Числа названы оформлением
#: (`ADR-085` раздел 15) и сверяются с ним на равенство длине перечня сигналов.
HELPER_WAIT_WINDOWS: Final[tuple[float, ...]] = (HELPER_TERM_WAIT_SECONDS, HELPER_KILL_WAIT_SECONDS)

#: Права каталога поднятых копий до переносчика — словом из закрытого набора (`ADR-085` раздел 15).
#: Три разных «не так» названы тремя словами сознательно: «посторонние читают» — это дыра
#: (`ADR-005`), «группа пишет» — чужая запись в каталог шифртекстов, «вне пары» — режим, который
#: `restore-verify.sh` не примет, но который не является дырой.
STAGING_MODE_WORLD: Final = "посторонние читают каталог поднятых копий"
STAGING_MODE_GROUP: Final = "группа пишет в каталог поднятых копий"
STAGING_MODE_OTHER: Final = "режим каталога вне пары 700/750"
STAGING_MODE_PROBLEMS: Final[tuple[str, ...]] = (
    STAGING_MODE_WORLD,
    STAGING_MODE_GROUP,
    STAGING_MODE_OTHER,
)

#: Отказ меры прав, при котором подъём не исполняется (закрытый набор). У каждого отказа у человека
#: есть своё действие: `chmod`/`chown`, перечитать права, или перенести каталог подъёма на носитель,
#: который POSIX-бит держит.
STAGING_MODE_UNSET: Final = "режим каталога поднятых копий не выставлен"
STAGING_MODE_UNREADABLE: Final = "права каталога поднятых копий не прочитаны"
STAGING_MODE_PARTIAL: Final = "права изменены, но остались вне пары 700/750"
STAGING_MODE_REFUSALS: Final[tuple[str, ...]] = (
    STAGING_MODE_UNSET,
    STAGING_MODE_UNREADABLE,
    STAGING_MODE_PARTIAL,
)

#: Слово находки, а не отказа: POSIX-бит прав тут не бывает в принципе, потому что их не даёт сам
#: носитель (замер на Windows-машине разработчика: `chmod` не отказывает и ничего не меняет).
#: Подъём при этом исполним и полезен, а действия человека на этой машине нет; следующий хозяйский
#: `restore-verify.sh` этот каталог не примет и назовёт права сам. Граница названа оформлением:
#: превратить её в отказ — значит запретить подъём там, где он доказателен; промолчать — значит
#: потерять находку (`ADR-085` раздел 15).
STAGING_MODE_UNSUPPORTED: Final = "этот носитель не выставляет POSIX-бит прав каталога"
STAGING_MODE_FINDINGS: Final[tuple[str, ...]] = (STAGING_MODE_UNSUPPORTED,)

#: Норма прав каталога, куда поднимают копию. Пара, а не одно число: `restore-verify.sh` принимает
#: 700 и 750 (замер площадки 2026-12-10: каталог, созданный переносчиком с `umask` печати `755`,
#: хозяйский прогон отверг), а `mkdir` без явного `chmod` печатает именно `755`, потому что `mode`
#: у `mkdir` фильтруется `umask`. Переносчик обязан выставлять права сам: оператор не обязан помнить
#: про `umask`.
STAGING_DIR_MODE: Final = 0o750
STAGING_MODE_PAIR: Final[tuple[int, ...]] = (0o700, 0o750)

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
    text = Path(MOUNTS_PATH).read_text(encoding="utf-8")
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

    Между снятием монтажа и спусковым обращением завершается демон `davfs2` этой точки
    (`finish_davfs_helper`): живой замер площадки 2026-12-10 дважды показал, что снятие монтирования
    переживает `mount.davfs` со своим pid-файлом, а следующее монтирование той же точки отказывает
    ещё до переноса («found PID file … make sure no other process is using the directory»).
    Исход завершения вписан в строку перемонтажа: если демона не измерили или не удалось
    завершить, несовершённая четвёртая сверка остаётся несовершённой, а не зелёной.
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
    helper_outcome, helper_note = finish_davfs_helper(point)
    ok, note = await_automount(target)
    return ok, f"{note}; демон davfs2: {helper_outcome} ({helper_note})"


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


# ─── демон davfs2 этой точки: два счёта и одно решение (`ADR-085` раздел 15) ──────────────────


@dataclass(frozen=True)
class HelperCounts:
    """Два независимых счёта демона `davfs2` этой точки и вывод, который из них следует.

    Счётцы держатся словами из закрытых наборов, а не числами: «pid-файла нет» и «pid-файл не
    прочитан» для человека значат разное, а третье («каталога нет») неотлично от первого только до
    тех пор, пока не выяснится, что каталог есть, но не читается.
    """

    point: str
    #: Все имена pid-файла, которые даёт грамматика `davfs2` для написаний этой точки.
    pidfile_names: tuple[str, ...]
    #: Какое из имён реально попалось (пусто, если не попалось).
    pidfile_found: str
    pidfile: str
    pid: int | None
    scan: str
    scan_pids: tuple[int, ...]
    verdict: str
    note: str

    @property
    def targets(self) -> tuple[int, ...]:
        """Pid, которые **оба** счётца называют демоном этой точки (по возрастанию).

        Пересечение, а не объединение: решение о сигнале чужому процессу не имеет права дать один
        счётчик (`ADR-085` раздел 15).
        """
        if self.verdict != HELPER_LIVES:
            return ()
        if self.pidfile != HELPER_PIDFILE_LIVES or self.pid is None:
            return ()
        return tuple(pid for pid in self.scan_pids if pid == self.pid)


def point_spellings(point: Path) -> tuple[str, ...]:
    """Написания этой точки, которыми процесс может называть её в аргументах запуска.

    Одно написание — это догадка о том, как точку передали монтированию: утилита монтирования
    разворачивает путь, `fstab` держит его без конечного разделителя, а вызвать переносчик мог и
    относительный путь. Перебор закрыт одной функцией, чтобы оба счётца и имя pid-файла сверялись
    с одним и тем же набором, а не с тремя половинками правила.
    """
    words = [str(point), str(point).rstrip("/")]
    with contextlib.suppress(OSError):
        words.append(os.path.realpath(str(point)))
    return tuple(dict.fromkeys(word for word in words if word))


def davfs_pid_names(point: Path) -> tuple[str, ...]:
    """Имена pid-файла, которые `davfs2` обязан дать для этих написаний точки.

    Грамматика измерена на площадке: `/mnt/offsite` → `mnt-offsite.pid`. Она выводится из
    написаний, а не переписана литералом, потому что точка — аргумент вызова, а не константа
    (`ADR-085` п. 2). Проверка сверяет эту функцию с измеренной парой из оформления.
    """
    names: list[str] = []
    for word in point_spellings(point):
        stem = word.replace("/", DAVFS_NAME_SEP).lstrip(DAVFS_NAME_SEP)
        if stem:
            names.append(f"{stem}{DAVFS_PID_SUFFIX}")
    return tuple(dict.fromkeys(names))


def proc_cmdline(pid: int, proc_dir: Path) -> tuple[str, ...] | None:
    """Аргументы запуска процесса, разобранные по нулевым разделителям; `None` — не читается."""
    if pid <= 0:
        return None
    try:
        raw = (proc_dir / str(pid) / "cmdline").read_bytes()
    except OSError:
        return None
    return tuple(part for part in raw.decode("utf-8", "replace").split("\0") if part)


def helper_argv_matches(argv: Sequence[str], spellings: Sequence[str]) -> bool:
    """Называет ли этот набор аргументов демон `davfs2` именно этой точки.

    Нужны оба признака сразу: имя программы (иначе подойдёт любой процесс, у которого в аргументах
    попался путь) и сама точка как один из аргументов (иначе подойдёт демон другой точки). Сравнение
    — точное совпадение аргумента, а не подстрока: процесс с `/mnt/offsite/secret` внутри аргумента
    завершать нельзя.
    """
    if not argv:
        return False
    if Path(argv[0]).name not in DAVFS_HELPER_NAMES:
        return False
    return any(argument in spellings for argument in argv)


def helper_scan(point: Path, proc_dir: Path) -> tuple[str, tuple[int, ...]]:
    """Второй счёт: процессы `davfs2`, у которых эта точка названа в аргументах запуска.

    Он не знает про pid-файлы и потому ловит ровно тот случай, который первый счёт пропустит из-за
    догадки об имени: демон есть, а pid-файл под именем, которого грамматика не дала.
    """
    if not proc_dir.is_dir():
        return HELPER_SCAN_NO_DIR, ()
    spellings = point_spellings(point)
    try:
        entries = sorted(entry.name for entry in proc_dir.iterdir())
    except OSError:
        return HELPER_SCAN_UNREADABLE, ()
    found: list[int] = []
    for name in entries:
        if not name.isdigit():
            continue
        argv = proc_cmdline(int(name), proc_dir)
        if argv is not None and helper_argv_matches(argv, spellings):
            found.append(int(name))
    if found:
        return HELPER_SCAN_FOUND, tuple(sorted(found))
    return HELPER_SCAN_NONE, ()


def pid_alive(pid: int) -> bool | None:
    """Жив ли процесс; `None` — способ не проверяем (на Windows сигнал `0` разрушает процесс).

    `PermissionError` значит «процесс существует, но он не наш»: это живость, а не отказ дознаться.
    Отсутствие права послать сигнал завершение называет отдельно у себя, а не подменяет её «мёртв».
    """
    if pid <= 0:
        return False
    if os.name not in POSIX_NAMES:
        return None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None
    return True


def pidfile_state(
    point: Path, run_dir: Path, proc_dir: Path, alive: Callable[[int], bool | None]
) -> tuple[str, int | None, str]:
    """Первый счёт: что сказал pid-файл `davfs2` об этой точке.

    Разобранное число проверяется на живость, а живое — на принадлежность этой точке. Последнее
    нужно ровно потому, что pid переиспользуются: pid-файл, оставшийся после погибшего монтирования,
    может называть совершенно чужой процесс, и убить его по чужой записи было бы хуже, чем
    несовершённая четвёртая нога.
    """
    if not run_dir.is_dir():
        return HELPER_PIDFILE_NO_DIR, None, ""
    names = davfs_pid_names(point)
    hit = next((name for name in names if (run_dir / name).is_file()), "")
    if not hit:
        return HELPER_PIDFILE_ABSENT, None, ""
    try:
        raw = (run_dir / hit).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return HELPER_PIDFILE_UNREADABLE, None, hit
    text = raw.strip()
    if not text.isdigit():
        return HELPER_PIDFILE_UNPARSED, None, hit
    pid = int(text)
    state = alive(pid)
    if state is None:
        return HELPER_PIDFILE_NO_LIVENESS, pid, hit
    if not state:
        return HELPER_PIDFILE_DEAD, pid, hit
    argv = proc_cmdline(pid, proc_dir)
    if argv is None:
        return HELPER_PIDFILE_UNCONFIRMED, pid, hit
    if not helper_argv_matches(argv, point_spellings(point)):
        return HELPER_PIDFILE_FOREIGN, pid, hit
    return HELPER_PIDFILE_LIVES, pid, hit


def helper_verdict(pidfile: str, scan: str) -> str:
    """Единственное правило вывода из двух счётов (`ADR-085` раздел 15).

    `демон жив` — только когда живой процесс назван **обоими** счётцами: pid-файл этой точки (имя
    выведено из написания точки, а не угадан) назвал pid, перечень процессов назвал тот же pid и
    те же аргументы. Живой процесс, названный одним счётцем, — расхождение счётцев, а не
    разрешение: это либо догадка об имени pid-файла, либо демон, чьё имя файла никто не выводил.
    `демона нет` — только когда **оба** счётца ответили отрицательно и оба ответа состоялись.
    Всё остальное — не измерено, и переносчик не трогает процесс.
    """
    if pidfile not in HELPER_PIDFILE_COUNTS or scan not in HELPER_SCAN_COUNTS:
        return HELPER_UNMEASURED
    if pidfile == HELPER_PIDFILE_FOREIGN:
        return HELPER_FOREIGN
    if pidfile == HELPER_PIDFILE_LIVES and scan == HELPER_SCAN_FOUND:
        return HELPER_LIVES
    conclusive = pidfile in (HELPER_PIDFILE_DEAD, HELPER_PIDFILE_ABSENT, HELPER_PIDFILE_NO_DIR)
    if conclusive and scan == HELPER_SCAN_NONE:
        return HELPER_NONE
    return HELPER_UNMEASURED


def helper_state(
    point: Path,
    *,
    run_dir: Path = Path(DAVFS_RUN_DIR),
    proc_dir: Path = Path(PROC_DIR),
    alive: Callable[[int], bool | None] = pid_alive,
) -> HelperCounts:
    """Снять оба счёта и вынести из них одно из четырёх состояний.

    Расхождение счётцев называется словами в заметке, а не молча: «pid-файл есть, а перечень его не
    видит» и «перечень видит, а pid-файл называется по другой грамматике» — две разные находки про
    **грамматику davfs2**, и прятать их за одним вердиктом значит оставить следующую попытку на той
    же догадке.
    """
    pidfile, pid, hit = pidfile_state(point, run_dir, proc_dir, alive)
    scan, scan_pids = helper_scan(point, proc_dir)
    verdict = helper_verdict(pidfile, scan)
    names = ", ".join(davfs_pid_names(point))
    listed = ", ".join(str(item) for item in scan_pids)
    disagreement = ""
    if pidfile == HELPER_PIDFILE_LIVES and scan != HELPER_SCAN_FOUND:
        disagreement = (
            f"; счётцы разошлись: pid-файл назвал процесс живым ({hit}), а перечень процессов "
            f"его не назвал ({scan})"
        )
    if scan == HELPER_SCAN_FOUND and pidfile != HELPER_PIDFILE_LIVES:
        disagreement = (
            f"; счётцы разошлись: перечень назвал демона {listed}, а pid-файл ответил «{pidfile}» "
            f"при именах {names}"
        )
    who = f"pid-файл называет pid {pid}" if pid is not None else "pid-файл pid не называет"
    if scan_pids:
        who = f"{who}, перечень называет {', '.join(str(item) for item in scan_pids)}"
    names_note = f"; имя pid-файла: {hit}" if hit else ""
    note = f"{verdict} ({who}; {pidfile}; {scan}{names_note}{disagreement})"
    return HelperCounts(
        point=str(point),
        pidfile_names=davfs_pid_names(point),
        pidfile_found=hit,
        pidfile=pidfile,
        pid=pid,
        scan=scan,
        scan_pids=scan_pids,
        verdict=verdict,
        note=note,
    )


def shutdown_signals() -> tuple[int, ...]:
    """Сигналы завершения в порядке строгости — только те, что отдаёт этот интерпретатор.

    Список снимается по факту вызова, а не по имени платформы: тот же приём, что у `umount_backends`
    (`ADR-085` п. 2.5). Если вторая ступень недоступна, разбор обязан назвать это отказом, а не
    вечным ожиданием.
    """
    steps: list[int] = []
    for name in HELPER_SIGNAL_NAMES:
        value = getattr(signal, name, None)
        if isinstance(value, signal.Signals):
            steps.append(int(value))
    return tuple(steps)


def send_signal(pid: int, sig: int) -> None:
    """Послать сигнал. Процесс, исчезнувший между проверкой и сигналом, — не отказ."""
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, sig)


def wait_for_exit(
    pids: Sequence[int],
    seconds: float,
    alive: Callable[[int], bool | None] = pid_alive,
) -> bool:
    """Ждать завершения всех процессов с паузой; `False` — окно кончилось или живость не меряется."""
    if not pids:
        return True
    deadline = time.monotonic() + seconds
    while True:
        states = [alive(pid) for pid in pids]
        if all(state is False for state in states):
            return True
        if any(state is None for state in states):
            return False
        if time.monotonic() >= deadline:
            return False
        time.sleep(HELPER_POLL_SECONDS)


def finish_davfs_helper(
    point: Path,
    *,
    run_dir: Path = Path(DAVFS_RUN_DIR),
    proc_dir: Path = Path(PROC_DIR),
    alive: Callable[[int], bool | None] = pid_alive,
    send: Callable[[int, int], None] = send_signal,
    steps: tuple[int, ...] | None = None,
    grace: float | None = None,
    windows: tuple[float, ...] | None = None,
    state: HelperCounts | None = None,
) -> tuple[str, str]:
    """Завершить демон `davfs2` этой точки, если его оставило снятие монтирования.

    Порядок один для всех случаев: короткий промежуток естественного завершения (часть версий
    `davfs2` снимает демон сама, и будить его сигналами незачем), затем первый сигнал и окно, затем
    второй сигнал и окно. Окна и шаг опроса названы оформлением; после второго окна демон называется
    пережившим, и дальше действует человек — переносчик не ждёт вечно, не монтирует и не стирает
    pid-файл чужой программы.

    Возвращает исход из закрытого набора и строку для доклада. Отказ завершить не делает прогон
    зелёным: он попадает в строку перемонтажа, а там его ловит нога «после перемонтажа»
    (`ADR-085` п. 3) — то есть отказ измерить остаётся отказом измерить.

    `grace` и `windows` существуют ровно по той же причине, что и `alive`/`send`: без них проверка
    жила бы на настоящих окнах (2 + 12 + 6 с), а исход «окно кончилось» был бы непроверяемым
    обещанием. Сами окна задаёт только модуль: порядок строгости и потолок ожидания — часть
    правила, а не настройка оператора. `state` подаёт готовую пару счётов: без него нельзя показать
    исход, который на живом дереве не собирается (счётцы расходятся по pid), и это та же цена,
    что и `mode_gate` у подъёма.
    """
    wait_grace = HELPER_GRACE_SECONDS if grace is None else grace
    wait_windows = HELPER_WAIT_WINDOWS if windows is None else tuple(windows)
    if state is None:
        state = helper_state(point, run_dir=run_dir, proc_dir=proc_dir, alive=alive)
    if state.verdict == HELPER_NONE:
        return HELPER_NOT_NEEDED, state.note
    if state.verdict == HELPER_FOREIGN:
        return (
            HELPER_REFUSED,
            f"{state.note}; {HELPER_REFUSED}: убивать процесс, который к этой точке не привязан, "
            "переносчик не вправе, а pid-файл чужой программы он не стирает — разбирается человек "
            "(docs/runbook/offsite-store.md §6)",
        )
    if state.verdict == HELPER_UNMEASURED:
        return (
            HELPER_REFUSED,
            f"{state.note}; {HELPER_REFUSED}: живой демон назван не обоими счётцами, а решение о "
            "сигнале по одному счётцу — это сигнал вслепую; pid-файл переносчик не стирает "
            "(docs/runbook/offsite-store.md §6)",
        )
    targets = state.targets
    if not targets:
        return (
            HELPER_REFUSED,
            f"{state.note}; {HELPER_REFUSED}: оба счётца назвали демона живым, но в пересечение "
            "их ответов ни один pid не попал",
        )
    if any(alive(pid) is None for pid in targets):
        return (
            HELPER_REFUSED,
            f"{state.note}; {HELPER_REFUSED}: живость этих pid не измеряется, а сигнал, который "
            "нельзя ни подтвердить, ни отменить, — не проверка",
        )
    if wait_for_exit(targets, wait_grace, alive):
        return HELPER_EXITED, f"{state.note}; {HELPER_EXITED} за {wait_grace} с"
    signal_steps = shutdown_signals() if steps is None else steps
    if not signal_steps:
        return (
            HELPER_REFUSED,
            f"{state.note}; {HELPER_REFUSED}: этот интерпретатор не даёт ни одного сигнала "
            "завершения",
        )
    survivors = targets
    for index, sig in enumerate(signal_steps):
        try:
            for pid in survivors:
                send(pid, sig)
        except PermissionError as error:
            return (
                HELPER_DENIED,
                f"{state.note}; {HELPER_DENIED} (pid {survivors[0]}: {error}): переносчик "
                "исполняется без права послать сигнал этому процессу",
            )
        window = wait_windows[index] if index < len(wait_windows) else wait_windows[-1]
        if wait_for_exit(survivors, window, alive):
            outcome = (
                HELPER_SIGNAL_OUTCOMES[index]
                if index < len(HELPER_SIGNAL_OUTCOMES)
                else HELPER_STUCK
            )
            return outcome, f"{state.note}; {outcome}"
        survivors = tuple(pid for pid in survivors if alive(pid) is not False)
        if not survivors:
            return (
                HELPER_EXITED,
                f"{state.note}; {HELPER_EXITED} между окнами ожидания",
            )
    return (
        HELPER_STUCK,
        f"{state.note}; {HELPER_STUCK}: окна {wait_windows[0]} с и "
        f"{wait_windows[-1]} с кончились, живые pid "
        f"{', '.join(str(pid) for pid in survivors)}; переносчик не ждёт дальше и pid-файл не "
        "стирает",
    )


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


# ─── подъём копии с хранилища (обратное направление, `ADR-085` раздел 14) ──────────────────────


@dataclass(frozen=True)
class PullLeg:
    """Один подъём копии: четыре счёта и два размера.

    Счёты названы разными полями, потому что отвечают на разные вопросы: `source` — что утверждает
    локальный носитель (значение из `.sha256` носителя или хэш, вычисленный по локальному
    шифртексту), `store` — что прочитано с хранилища **до** подъёма, `staged` — что легло в каталог
    поднятых копий, `after_remount` — что лежит на сервере **после** снятия и поднятия монтажа.
    Последний счёт — единственный, который отличает «прочитали из кэша `davfs2`» от «прочитали с
    сервера» (`ADR-085` п. 3); у подъёма он обязателен, как у переноса.

    Пара размеров держится числами, а не словом: расхождение объёма при совпадении отпечатка
    физически невозможно, поэтому отдельного слова о размере нет — есть неравенство двух чисел,
    которое обязан показать разбор: `size_expected` — размер шифртекста, который утверждает
    локальный носитель, `size_staged` — размер поднятого шифртекста.
    """

    category: str
    stem: str
    cipher: str
    kind: str
    source: str
    source_how: str
    store: str
    staged: str
    after_remount: str
    size_expected: int
    size_staged: int
    outcome: str
    note: str


def _inside(inner: Path, outer: Path) -> bool:
    """Лежит ли путь внутри другого пути (или совпадает с ним).

    Сверка по `resolve()`, а не по строке: `../` и повторные разделители делают строковое сравнение
    бесполезным, а здесь на кону вопрос, не пишет ли подъём в перечень копий носителя.
    """
    return inner == outer or inner.is_relative_to(outer)


#: Мера прав каталога: путь на вход, результат меры наружу. Мера подаётся вызывающим слоем как
#: параметр по той же причине, что и `remount`: офлайн-набор проверяет порядок подъёма и на машине,
#: где POSIX-бит прав нет (замер на Windows-машине разработчика: `chmod` там молча не меняет
#: ничего), а на площадке мерит настоящая `ensure_dir_mode`.
ModeGate = Callable[[Path], "ModeFix"]


@dataclass(frozen=True)
class ModeFix:
    """Что мера прав сделала с каталогом подъёма и что из этого следует для прогона.

    Три слова различают три разных вещи, и свести их к одному было бы principal error этого
    среза: `problem` говорит, что с правами было не так **до** переносчика (это дыра по `ADR-005`,
    если читают посторонние); `refusal` говорит, что переносчик **не смог** привести права к норме и
    потому не пишет (у человека есть действие: `chmod`/`chown`); `finding` говорит, что праву тут
    вообще не бывать — сам носитель POSIX-бит не даёт, и действия человека на этой машине нет
    (следующий хозяйский `restore-verify.sh` откажет на этом же месте и назовёт права). Последнее
    названо границей сознательно: превратить его в отказ значило бы запретить подъём там, где
    подъём четырьмя счётами исполним и полезен, а превратить в молчание — потерять находку
    (`ADR-085` раздел 15).
    """

    path: Path
    #: Права до меры (`None` — каталога ещё не было или права не прочитаны).
    before: int | None
    #: Права после меры (`None` — прочесть не удалось).
    after: int | None
    #: Слово о том, что было не так, или пустое слово, если права уже из пары.
    problem: str
    #: Слово отказа, при котором подъём не исполняется, или пустое слово.
    refusal: str
    #: Слово находки, когда праву тут не бывать, или пустое слово.
    finding: str
    #: Строка для доклада: путь, права до и после, что именно сделано.
    note: str


def mode_pair_text() -> str:
    """Норма прав одним текстом: `700/750`. Числа берутся из константы, а не переписываются."""
    return "/".join(f"{mode:o}" for mode in STAGING_MODE_PAIR)


def dir_mode(dirpath: Path) -> int | None:
    """Права каталога нижними девятью битами; `None` — права не прочитаны (отказ `stat`)."""
    try:
        return dirpath.stat().st_mode & 0o777
    except OSError:
        return None


def mode_problem_word(mode: int) -> str:
    """Чем именно плохи эти права каталога поднятых копий — словом из закрытого набора.

    Порядок проверок решает строгость, а не косметику: мировые биты называются первыми, потому что
    `775` — это в первую очередь чтение наружу (`ADR-005`), а не «не тот режим».
    """
    if mode & 0o007:
        return STAGING_MODE_WORLD
    if mode & 0o070 == 0o070:
        return STAGING_MODE_GROUP
    return STAGING_MODE_OTHER


def ensure_dir_mode(dirpath: Path) -> ModeFix:
    """Создать каталог и привести его права к паре 700/750; вернуть результат меры словами.

    Зачем: `deploy/backup/restore-verify.sh` отвергает каталог, куда легли шифртексты, если его
    права шире `750` (`preflight`; замер площадки 2026-12-10: каталог, созданный переносчиком с
    `umask` печати, стоял в `755`, и хозяйский прогон это отверг), а `mkdir` без явного `chmod`
    печатает именно `755`, потому что `mode` у `mkdir` фильтруется `umask`. Без этой правки
    четвёртый счёт подъёма доказывал бы ровно для того каталога, который следующий же хозяйский
    прогон не примет: доказательство настоящее, но бесполезное.

    Правило одно для всех каталогов подъёма. Если права уже из пары — они **сохраняются**: сводить
    `700` к `750` значило бы выдать группе доступ, которого оператор не просил. Иначе каталог
    приводится к `STAGING_DIR_MODE`, а права **перечитываются**: проверка идёт по факту вызова, а не
    по ожиданию, — ровно тот же приём, что у `umount_backends` и `shutdown_signals` (`ADR-085`
    п. 2.5). Три исхода различимы словами: `chmod` отказал правами, права после выставления не
    читаются, и права не изменились, хотя `chmod` не отказывал (замер на Windows-машине
    разработчика: там `chmod` не меняет ничего) — последнее есть находка, а не отказ, потому что
    на этой машине каталога в норме не существует ни при каких действиях человека.
    """
    before = dir_mode(dirpath)
    if before is None:
        try:
            dirpath.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            return ModeFix(
                path=dirpath,
                before=None,
                after=None,
                problem="",
                refusal=STAGING_MODE_UNSET,
                finding="",
                note=f"каталог {dirpath} не создан: {error}",
            )
        before = dir_mode(dirpath)
        if before is None:
            return ModeFix(
                path=dirpath,
                before=None,
                after=None,
                problem="",
                refusal=STAGING_MODE_UNREADABLE,
                finding="",
                note=f"каталог {dirpath} создан, а его права не прочитаны",
            )
    if before in STAGING_MODE_PAIR:
        return ModeFix(
            path=dirpath,
            before=before,
            after=before,
            problem="",
            refusal="",
            finding="",
            note=(
                f"{dirpath}: права {before:o} уже из пары {mode_pair_text()} — не меняем "
                "(сужать 700 до 750 значит выдать группе доступ, которого не просили)"
            ),
        )
    problem = mode_problem_word(before)
    try:
        dirpath.chmod(STAGING_DIR_MODE)
    except OSError as error:
        return ModeFix(
            path=dirpath,
            before=before,
            after=None,
            problem=problem,
            refusal=STAGING_MODE_UNSET,
            finding="",
            note=(
                f"{problem}: у каталога {dirpath} права {before:o}, выставить "
                f"{STAGING_DIR_MODE:o} не удалось ({error})"
            ),
        )
    after = dir_mode(dirpath)
    if after is None:
        return ModeFix(
            path=dirpath,
            before=before,
            after=None,
            problem=problem,
            refusal=STAGING_MODE_UNREADABLE,
            finding="",
            note=(
                f"{problem}: у каталога {dirpath} права после выставления "
                f"{STAGING_DIR_MODE:o} не прочитаны"
            ),
        )
    if after in STAGING_MODE_PAIR:
        return ModeFix(
            path=dirpath,
            before=before,
            after=after,
            problem=problem,
            refusal="",
            finding="",
            note=f"{problem}: у каталога {dirpath} было {before:o}, приведено к {after:o}",
        )
    if after == before:
        return ModeFix(
            path=dirpath,
            before=before,
            after=after,
            problem=problem,
            refusal="",
            finding=STAGING_MODE_UNSUPPORTED,
            note=(
                f"{problem}: у каталога {dirpath} права {after:o}, `chmod` не отказал и ничего не "
                f"изменил: здесь каталог в паре {mode_pair_text()} не создать, а "
                "deploy/backup/restore-verify.sh этот каталог не примет"
            ),
        )
    return ModeFix(
        path=dirpath,
        before=before,
        after=after,
        problem=problem,
        refusal=STAGING_MODE_PARTIAL,
        finding="",
        note=(
            f"{problem}: у каталога {dirpath} после выставления {STAGING_DIR_MODE:o} получилось "
            f"{after:o} — вне пары {mode_pair_text()}"
        ),
    )


@dataclass(frozen=True)
class StagingDir:
    """Разрешённый каталог поднятых копий и результат меры его прав.

    Мера возвращается целиком, а не сводится к «да/нет», намеренно: каталог может быть назван и
    создан корректно, а права на нём — не из пары, и это две разные находки. Отказ меры не
    превращается в отказ прогона здесь же: настоящий отказ подъёма («хранилище не смонтировано»)
    обязан звучать, а не заглушаться находкой о правах. Решение писать или не писать принимает
    `prepare_staging_dirs` перед первой записанной парой файлов (`ADR-085` раздел 15).
    """

    path: Path
    mode: ModeFix


def check_staging(
    carrier: Path, store: Path, staging: Path | None, *, mode_gate: ModeGate = ensure_dir_mode
) -> StagingDir:
    """Проверить каталог, куда поднимают копию, и вернуть его разрешение вместе с мерой прав.

    Каталог обязан назвать человек: ровно так же переносчик не подставляет путей носителя и
    хранилища (`ADR-085` п. 2). Два запрета держатся словами:

    * поднятая копия не должна попасть в перечень копий локального носителя: `backup_catalog` и
      строка `backup_copies` (`ADR-035`) считают копии в `dumps`/`bases`/`wal`, и второй экземпляр
      той же копии начал бы выглядеть как «глубина больше плана», а при давлении потолка ретенция
      сняла бы не тот файл;
    * подъём не должен писать на само хранилище: «подняли» и «лежит там же» значат разные вещи, а
      второй экземпляр на чужом носителе переносчик сам доложил бы как лишнюю копию.

    Симлинк отказывает отдельно (`ADR-005`): поднятая копия не обязана читаться из чужого места.
    Несуществующий каталог создаётся: оператор обязан назвать пустое место, а не заранее
    подготовленное.

    Созданный каталог сразу приводится к паре 700/750 (находка площадки 2026-12-10: переносчик
    создавал `755` — то, что печатает `mkdir` под штатной `umask`, а `restore-verify.sh` такой
    каталог отвергает). Мера здесь **не** отказывает: каталог назван корректно, и настоящий отказ
    прогона не должен быть заглушён находкой о правах. Писать или не писать решает
    `prepare_staging_dirs` перед первой записанной парой файлов.
    """
    if staging is None:
        raise CatalogError(
            EXIT_USAGE,
            "для --tool retrieve обязателен --staging-dir: поднимать копию некуда, а путь «по "
            "умолчанию» — это способ положить шифртекст не туда",
        )
    if not STORE_DIRS:
        raise CatalogError(EXIT_UNEXPECTED, "нет ни одного каталога носителя: поднимать нечего")
    if staging.is_symlink():
        raise CatalogError(
            EXIT_USAGE,
            f"{staging} — симлинк: поднятая копия не должна читаться из чужого места (ADR-005)",
        )
    carrier_resolved = carrier.resolve()
    store_resolved = store.resolve()
    resolved = staging.resolve()
    if _inside(resolved, carrier_resolved):
        raise CatalogError(
            EXIT_USAGE,
            f"каталог поднятых копий {staging} лежит внутри локального носителя {carrier}: "
            "поднятая копия попала бы в перечень копий носителя и под уборку ретенции (ADR-035)",
        )
    if _inside(resolved, store_resolved):
        raise CatalogError(
            EXIT_USAGE,
            f"каталог поднятых копий {staging} лежит внутри хранилища {store}: поднимать копию "
            "на то же хранилище нельзя — «подняли» и «лежит там же» значат разные вещи",
        )
    if _inside(carrier_resolved, resolved):
        raise CatalogError(
            EXIT_USAGE,
            f"каталог поднятых копий {staging} накрывает локальный носитель {carrier}: подъём "
            "писал бы поверх перечня копий носителя",
        )
    if _inside(store_resolved, resolved):
        raise CatalogError(
            EXIT_USAGE,
            f"каталог поднятых копий {staging} накрывает точку монтирования хранилища {store}",
        )
    if staging.exists() and not staging.is_dir():
        raise CatalogError(EXIT_USAGE, f"{staging} — не каталог: поднятые копии пишутся файлами")
    if not staging.exists():
        try:
            staging.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise CatalogError(
                EXIT_UNEXPECTED, f"каталог поднятых копий {staging} не создан: {error}"
            ) from error
    return StagingDir(path=resolved, mode=mode_gate(staging))


def _pull_fold(leg: PullLeg, after: str) -> PullLeg:
    """Достроить исход ноги подъёма по хэшу хранилища после перемонтажа.

    Правило одно для всех ног: совпадением считается равенство **полных** значений всех четырёх
    счётов плюс равенство размеров. Несовпадением покрывается и случай, когда один из счётов
    оказался не отпечатком, а словом (`не_читается`): «измерить оказалось нечем» обязано читаться
    находкой, а не зелёной пустотой, поэтому отдельного шестого исхода под «не измерено» здесь нет —
    нога называется `поднятое_разошлось` с заметкой о том, какой счёт не измерен.
    """
    if leg.outcome in (PULL_ABSENT, PULL_WRITE_FAILED):
        return leg
    if after == LEG_NOT_MEASURED:
        return replace(
            leg,
            after_remount=after,
            outcome=PULL_STALE,
            note="счёт «после перемонтажа» не измерен: поднятое могло быть прочитано из кэша davfs2",
        )
    counts = (leg.source, leg.store, leg.staged, after)
    words = ("носитель", "хранилище", "поднятое", "после перемонтажа")
    unmeasured = [name for name, value in zip(words, counts, strict=True) if len(value) != 64]
    if unmeasured:
        return replace(
            leg,
            after_remount=after,
            outcome=PULL_DIFFERS,
            note="не все четыре счёта подъёма измерены: " + ", ".join(unmeasured),
        )
    if len(set(counts)) != 1:
        return replace(
            leg,
            after_remount=after,
            outcome=PULL_DIFFERS,
            note="четыре счёта подъёма разошлись: "
            + ", ".join(
                f"{name}={short(value)}" for name, value in zip(words, counts, strict=True)
            ),
        )
    if leg.size_staged != leg.size_expected:
        return replace(
            leg,
            after_remount=after,
            outcome=PULL_DIFFERS,
            note=f"размер поднятого шифртекста {leg.size_staged} Б, носитель утверждает "
            f"{leg.size_expected} Б",
        )
    return replace(leg, after_remount=after, outcome=PULL_MATCHED, note="")


@dataclass(frozen=True)
class StagingModes:
    """Итог меры прав для всех каталогов подъёма: заметки о том, что поправлено, и находки.

    Две строки разведены намеренно: «было 755, приведено к 750» — это отчёт о сделанном,
    а «этот носитель не выставляет POSIX-бит прав каталога» — это находка, которую оператор обязан
    увидеть. Отказ при этом не возвращается вовсе: он поднимается исключением до первой записанной
    пары файлов (`ADR-085` раздел 15).
    """

    notes: tuple[str, ...]
    findings: tuple[str, ...]


def prepare_staging_dirs(
    staging: Path, labels: Sequence[str], *, mode_gate: ModeGate = ensure_dir_mode
) -> StagingModes:
    """Привести к норме прав каталог подъёма и каталоги классов, куда лягут копии.

    Отказ звучит **до первой записанной пары файлов** (`ADR-085` раздел 14): подъём, оставивший на
    диске каталог, который отвергает `restore-verify.sh`, был бы половиной доказательства.
    Возвращает заметки о том, что пришлось поправить: «было 755, приведено к 750» обязано быть
    напечатано, иначе оператор не узнает, что переносчик менял права на созданном им каталоге.
    Заметок о каталогах, которые трогать не пришлось, здесь нет: они забивали бы доклад на каждом
    повторном прогоне, а своё свойство пара 700/750 держит отказом, а не строкой.

    Каталог подъёма и каталоги классов меряются одним правилом: `restore-verify.sh` смотрит права на
    каталог `dumps` внутри названного человеком корня, то есть ему важны оба уровня, а не только
    верхний.
    """
    notes: list[str] = []
    findings: list[str] = []
    refusals: list[str] = []
    for directory in (staging, *(staging / label for label in labels)):
        fix = mode_gate(directory)
        if fix.refusal:
            refusals.append(f"{fix.refusal}: {fix.note}")
        elif fix.finding:
            findings.append(f"{fix.finding}: {fix.note}")
        elif fix.problem:
            notes.append(fix.note)
    if refusals:
        raise CatalogError(
            EXIT_UNEXPECTED,
            f"каталог поднятых копий не готов по правам (норма {mode_pair_text()} — её требует "
            "deploy/backup/restore-verify.sh, ADR-085 раздел 15): " + "; ".join(refusals),
        )
    return StagingModes(notes=tuple(notes), findings=tuple(findings))


def pull_units(
    local: Sequence[CatScan],
    store: Sequence[CatScan],
    staging: Path,
    *,
    mode_gate: ModeGate = ensure_dir_mode,
) -> tuple[tuple[PullLeg, ...], int, int, StagingModes]:
    """Поднять свежайшую полную копию каждого класса каждого каталога с хранилища.

    Отбор тот же, что у строки гейта и у переноса: `newest_units` (`ADR-085` п. 3). Второй
    грамматики отбора здесь нет намеренно: «свежайшая копия» не обязана значить разное в двух
    местах одного прогона. Имена файлов берутся из разбора носителя (`unit.files`), а не из
    аргумента оператора: подъём не получает имён от человека.

    Запись идёт тем же `write_chunks`, что и перенос: временное имя, `flush`, `fsync`, затем
    переименование. Ожиданием размера служит размер самого файла хранилища: запись обязана
    ответить на вопрос «весь ли удалённый файл лёг», а не «совпадает ли он с локальным» — второе
    считают отпечатки и пара размеров ноги. То, что запись не состоялась, и то, что отпечатки
    разошлись, — разные исходы и разные роды находки (`ADR-085` поправка 1): отказ записи — это
    предпосылка, а расхождение шифртекста — расхождение копии.

    Права каталога подъёма и каталогов классов проверяются до первой записанной пары
    (`prepare_staging_dirs`, находка площадки 2026-12-10): хозяйский `restore-verify.sh` не примет
    каталог, созданный `mkdir` с `umask` печати (`755`), и подъём четырьмя счётами для него ничего
    не доказывает.
    """
    chosen = {id(unit) for unit in newest_units(local)}
    ready_labels = [
        left.label
        for left in local
        if left.present
        and left.label in STORE_DIRS
        and any(id(unit) in chosen and unit.complete for unit in left.units)
    ]
    modes = prepare_staging_dirs(staging, ready_labels, mode_gate=mode_gate)
    legs: list[PullLeg] = []
    pulled_bytes = 0
    pulled_files = 0
    for left, right in zip(local, store, strict=True):
        if not left.present or left.label not in STORE_DIRS:
            continue
        target_dir = staging / left.label
        for unit in left.units:
            if id(unit) not in chosen or not unit.complete:
                continue
            source, source_how = _source_leg(unit, left)
            absent = [name for name in unit.files if not (right.path / name).is_file()]
            if absent:
                legs.append(
                    PullLeg(
                        category=unit.category,
                        stem=unit.stem,
                        cipher=unit.cipher,
                        kind=unit.kind,
                        source=source,
                        source_how=source_how,
                        store=LEG_UNREADABLE,
                        staged=LEG_NOT_MEASURED,
                        after_remount=LEG_NOT_MEASURED,
                        size_expected=unit.cipher_size,
                        size_staged=0,
                        outcome=PULL_ABSENT,
                        note="на хранилище нет: " + ", ".join(absent),
                    )
                )
                continue
            failures: list[str] = []
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
            except OSError as error:
                failures.append(f"каталог {target_dir} не создан: {error}")
            for name in unit.files:
                try:
                    remote_bytes = (right.path / name).stat().st_size
                except OSError as error:
                    failures.append(f"{name}: размер на хранилище не читается ({error})")
                    break
                written, failure = write_chunks(
                    _chunks(right.path / name), target_dir / name, remote_bytes
                )
                if failure is not None:
                    failures.append(f"{name}: {failure}")
                    break
                pulled_bytes += written
                pulled_files += 1
            staged_digest = digest_or_token(target_dir / unit.cipher)
            try:
                staged_size = (target_dir / unit.cipher).stat().st_size
            except OSError:
                staged_size = 0
            legs.append(
                PullLeg(
                    category=unit.category,
                    stem=unit.stem,
                    cipher=unit.cipher,
                    kind=unit.kind,
                    source=source,
                    source_how=source_how,
                    store=digest_or_token(right.path / unit.cipher),
                    staged=staged_digest,
                    after_remount=LEG_NOT_MEASURED,
                    size_expected=unit.cipher_size,
                    size_staged=staged_size,
                    outcome=PULL_WRITE_FAILED if failures else PULL_MATCHED,
                    note="; ".join(failures),
                )
            )
    return tuple(legs), pulled_bytes, pulled_files, modes


def _fold_pull(
    pulls: Sequence[PullLeg], tool: str, attempted: bool
) -> tuple[set[str], list[str], list[str]]:
    """Превратить исходы подъёма в вердикты доклада.

    Пустой перечень ног в `retrieve` — не зелёный ответ, а «замер не состоялся»: если на носителе
    нет ни одной полной копии, подъём ничего не доказал, а молчаливый ноль читался бы как «копии
    поднимаются». Другая пустая подборка — подъём, которого не было (`attempted` ложно при
    несмонтированной точке): там находку называет режим, и врать про перечень копий этот разбор не
    вправе. В остальных режимах ног подъёма нет вовсе, и граница режима названа отсутствием
    строк, а не словом в колонке (тот же приём, что у `_fold_legs`). Род находки — не здесь:
    вердикты эти попадают в разбор хозяйского входа теми же родами, что и вердикты сверки
    (`ADR-085` поправка 1), и уровни им назначает политика, а не этот модуль.
    """
    verdicts: set[str] = set()
    findings: list[str] = []
    notes: list[str] = []
    if tool != TOOL_RETRIEVE:
        return verdicts, findings, notes
    if attempted and not pulls:
        verdicts.add(OFFSITE_UNMEASURED)
        findings.append(
            "поднимать оказалось нечего: полных копий ни в одном каталоге носителя нет — проверка "
            "«копию с хранилища можно поднять» не состоялась, а не прошла"
        )
        return verdicts, findings, notes
    differs = [leg for leg in pulls if leg.outcome == PULL_DIFFERS]
    absent = [leg for leg in pulls if leg.outcome == PULL_ABSENT]
    failed = [leg for leg in pulls if leg.outcome == PULL_WRITE_FAILED]
    stale = [leg for leg in pulls if leg.outcome == PULL_STALE]
    if differs:
        verdicts.add(OFFSITE_UNVERIFIED)
        findings.append(
            "поднятое с хранилища не равно тому, что лежит на носителе: "
            + ", ".join(f"{leg.category}/{leg.stem} ({leg.note})" for leg in differs)
        )
    if absent:
        verdicts.add(OFFSITE_MISSING)
        findings.append(
            "поднимать нечего: "
            + ", ".join(f"{leg.category}/{leg.stem} ({leg.note})" for leg in absent)
        )
    if failed:
        verdicts.add(OFFSITE_WRITE_FAILED)
        findings.append(
            "поднятое не записалось в каталог поднятых копий: "
            + ", ".join(f"{leg.category}/{leg.stem} ({leg.note})" for leg in failed)
        )
    if stale:
        verdicts.add(OFFSITE_UNMEASURED)
        findings.append(
            "поднято без счёта «после перемонтажа»: "
            + ", ".join(f"{leg.category}/{leg.stem}" for leg in stale)
        )
    matched = sum(1 for leg in pulls if leg.outcome == PULL_MATCHED)
    notes.append(
        f"подъём копий: совпало {matched}, разошлось {len(differs)}, не поднимается {len(absent)}, "
        f"не записывается {len(failed)}, без четвёртого счёта {len(stale)}"
    )
    return verdicts, findings, notes


# ─── прогон ────────────────────────────────────────────────────────────────────────────────────

TOOL_REPORT: Final = "report"
TOOL_VERIFY: Final = "verify"
TOOL_TRANSFER: Final = "transfer"
#: Обратное направление: поднять копию с хранилища и доказать подъём четырьмя счётами
#: (`ADR-085` раздел 14, ответ заказчика `check_on_host`).
TOOL_RETRIEVE: Final = "retrieve"
TOOLS: Final[tuple[str, ...]] = (
    TOOL_REPORT,
    TOOL_VERIFY,
    TOOL_TRANSFER,
    TOOL_RETRIEVE,
)

#: Перемонтаж обязателен именно в переносе и в подъёме и не отключается ни одним флагом: `davfs2`
#: пишет и читает через локальный кэш, и без снятия монтажа нельзя отличить «записано на сервер»
#: от «записано в кэш» и «прочитано с сервера» от «прочитано из кэша». Для `verify` перемонтаж
#: запрашивается отдельно флагом, потому что офлайн-репетиции и CI-стенд монтирования не имеют, и
#: тогда нога честно называется `не_измеряется`.
REMOUNT_FORCED_TOOLS: Final[frozenset[str]] = frozenset({TOOL_TRANSFER, TOOL_RETRIEVE})


def execute(
    carrier: Path,
    store: Path,
    tool: str,
    *,
    now: datetime | None = None,
    ask_remount: bool = False,
    mounted: tuple[bool, str] | None = None,
    remount: Callable[[Path], tuple[bool, str]] = remount_store,
    staging: Path | None = None,
    mode_gate: ModeGate = ensure_dir_mode,
) -> RunReport:
    """Один прогон: сводка покрытия, при необходимости перенос или подъём, затем сверка хэшей.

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
    pulls: tuple[PullLeg, ...] = ()
    pulled_bytes = 0
    pulled_files = 0
    staging_dir: Path | None = None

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

    if tool == TOOL_RETRIEVE:
        # Каталог поднятых копий проверяется до всякого чтения хранилища и до первой записанной
        # пары файлов: отказ по аргументам обязан произноситься до побочных эффектов.
        ready = check_staging(carrier, store, staging, mode_gate=mode_gate)
        staging_dir = ready.path
        if ready.mode.refusal:
            findings.append(f"права каталога поднятых копий {staging}: {ready.mode.note}")
        elif ready.mode.finding:
            findings.append(f"{ready.mode.finding}: {ready.mode.note}")
        if not is_mounted:
            remount_note = "хранилище не смонтировано — подъём не исполнялся, перемонтаж невозможен"
            verdicts.add(OFFSITE_UNMEASURED)
            findings.append(f"хранилище {store}: {mount_note} — копии не поднимались")
        else:
            # Тот же порядок, что у переноса со сверкой: подъём, затем снятие и повторный подъём
            # монтажа, затем четвёртый счёт по тому, что читается с сервера заново.
            pulls, pulled_bytes, pulled_files, modes = pull_units(
                local, store_scan, staging_dir, mode_gate=mode_gate
            )
            notes.extend(modes.notes)
            findings.extend(modes.findings)
            ok, note = remount(store)
            remount_note = note
            if ok:
                remounted_done = True
                digests = remounted_digests(scan_side(store))
                pulls = tuple(
                    _pull_fold(leg, digests.get(leg.cipher, LEG_UNREADABLE)) for leg in pulls
                )
            else:
                pulls = tuple(_pull_fold(leg, LEG_NOT_MEASURED) for leg in pulls)
        notes.append(
            "ноги подъёма не сверяют тройки и не расшифровывают копию: содержимое .meta, перечень "
            "контрольных значений и подъём базы проверяет deploy/backup/restore-verify.sh (`ADR-029`)"
        )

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
    pull_verdicts, pull_findings, pull_notes = _fold_pull(
        pulls, tool, attempted=bool(tool == TOOL_RETRIEVE and is_mounted)
    )
    verdicts |= pull_verdicts
    findings.extend(pull_findings)
    notes.extend(pull_notes)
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
        pulls=pulls,
        pulled_bytes=pulled_bytes,
        pulled_files=pulled_files,
        staging=staging_dir,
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
    #: Ноги подъёма (`--tool retrieve`): четыре счёта на одну свежайшую копию класса. В других
    #: режимах их нет вовсе — граница режима держится отсутствием строк, а не словом в колонке.
    pulls: tuple[PullLeg, ...] = ()
    pulled_bytes: int = 0
    pulled_files: int = 0
    staging: Path | None = None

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
        pulled = (
            f", поднято {self.pulled_bytes} Б ({self.pulled_files} файлов) в {self.staging}"
            if self.tool == TOOL_RETRIEVE
            else ""
        )
        if not self.verdicts:
            return (
                f"вердикт {OFFSITE_OK}: режим {self.tool}, покрытие полное, глубина off-site не "
                f"тоньше локальной, носитель {local_bytes} Б, хранилище {store_bytes} Б, "
                f"перенесено {self.written_bytes} Б{pulled}, {self.remount_note}; код 0"
            )
        return (
            "вердикт "
            + " ".join(self.verdicts)
            + ": "
            + "; ".join(self.findings)
            + f"; режим {self.tool}, поднято {self.pulled_bytes} Б, {self.remount_note}; "
            f"код {EXIT_ALERT}"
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
    for pull in report.pulls:
        print(
            f"{prefix}подъём\t{pull.category}\t{pull.stem}\t{pull.kind}\t{pull.outcome}\t"
            f"{pull.source_how}\t{short(pull.source)}\t{short(pull.store)}\t{short(pull.staged)}\t"
            f"{short(pull.after_remount)}\t{pull.size_expected}\t{pull.size_staged}",
            file=out,
        )
    if report.staging is not None:
        print(
            f"{prefix}поднято\t{report.tool}\tбайт={report.pulled_bytes}\t"
            f"файлов={report.pulled_files}\tкуда={report.staging}",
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
            "хэшей после перемонтажа, глубина off-site, подъём свежайших копий и вердикт"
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
            "снять и повторно поднять монтаж ради ноги «после перемонтажа»; у --tool transfer и "
            "у --tool retrieve эта сверка обязательна и отключить её нельзя"
        ),
    )
    parser.add_argument(
        "--staging-dir",
        type=Path,
        help=(
            "каталог поднятых копий (обязателен у --tool retrieve): состав такой же, как у "
            "носителя (dumps/bases/wal), чтобы deploy/backup/restore-verify.sh принял его через "
            "TBOT_BACKUP_DIR; внутрь носителя и внутрь хранилища подъём не пишет"
        ),
    )
    return parser


def run(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.staging_dir is not None and args.tool != TOOL_RETRIEVE:
        # Лишний каталог без подъёма: оператор мог описаться в `--tool`, а молчаливое
        # игнорирование прочиталось бы как «копии куда-то легли». Отказ — код 2, как у всех
        # остальных отказов по аргументам.
        print(
            "отказ: --staging-dir принимается только вместе с --tool retrieve: каталог поднятых "
            "копий без подъёма — это способ положить шифртекст в нечаянное место",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        report = execute(
            carrier=args.carrier_dir,
            store=args.offsite_dir,
            tool=args.tool,
            ask_remount=bool(args.remount),
            staging=args.staging_dir,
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
