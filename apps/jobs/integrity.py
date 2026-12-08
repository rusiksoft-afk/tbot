"""Ежедневная `integrity-check` процесса `jobs` (TZ §8.7, `ADR-025` п. 7 и п. 9 с
поправками `ADR-026`, `T-109` `R3.2`).

Задача делает ровно две вещи §8.7 и делает их в одном порядке: **сначала читает журнал и выносит
вердикт, потом дописывает строку о проверке**. Порядок жёсткий (`ADR-025` п. 9): строка,
вставленная до пересчёта, оборвала бы цепочку, которую проверяет сам чекер, и ежедневная проверка
стала бы единственным источником ложных срабатываний.

Что читается и что происходит при отказе:

* **разбор цепочки** — тот же запрос и те же наборы кодов находок, что у ручной
  `make audit-verify` (`packages.storage.audit_store:read_audit_journal`,
  `packages.identity.audit:FINDING_KINDS`). Ручная сверка копии дампа и автоматическая проверка
  обязаны видеть один и тот же набор колонок и одинаково трактовать `missing_prefix`: иначе
  «проверка сказала „цело“, а команда — „нарушено“» на одних и тех же строках. Чтение идёт
  отдельным соединением вне любой писавшей транзакции: ORM-сессия отдаёт атрибуты из identity map,
  и проверка «цепочка цела» на уже испорченной строке ничего бы не проверяла (`ADR-025` п. 7,
  замер `CI 45163930282`);
* **свободное место** — `shutil.disk_usage` по корню файловой системы процесса и две метрики
  (§12.4: `tbot_disk_free_bytes < 15%` / `< 8%` → `SYSTEM`). Пороги §12.4 выражены процентами и
  относятся к алертам, а не к журналу: нового имени события в закрытом реестре §8.7 задача не
  заводила, поэтому след находки цепочки — `integrity.audit_chain`, а след нехватки места —
  метрика и уровень логирования. Внутри контейнера `jobs` корень смонтирован read-only поверх
  диска ВМ, и `statvfs` отдаёт статистику этого диска: цифры описывают машину, а не «слои
  контейнера»;
* **архивация WAL** — `pg_stat_archiver` (§14.10, `ADR-034`). Проба отвечает на вопрос «ломается
  ли архивация **сейчас**», которого нет ни у одной проверки содержимого: `ADR-029` п. 22 читает
  `last_failed_wal` при снятии дампа, и это верно, но поздно — дамп снимают раз в сутки, а
  архивация падает в момент записи сегмента. Незакрытым сбой считается по паре времён
  (`last_failed_time > last_archived_time`), а не по счётчику `failed_count`: счётчик не
  сбрасывается успехом, и «было один раз, потом три месяца исправно» выглядело бы поломкой.
  Отдельного имени события в закрытом реестре §8.7 не заводилось (`ADR-026`, `ADR-028`) — след
  лежит в `details` строки `integrity.audit_chain` и в уровне логирования. Роль `tbot_app` читает
  `pg_stat_archiver` без особых прав (в отличие от `pg_ls_waldir()`, которой нужен `pg_monitor`:
  `ADR-029` п. 22), а каталог `/var/backups/tbot` задаче не монтируется: право на файлы носителя
  держит хозяйский порядок (`TZ` §14.10, `ADR-005`);
* **строка о прогоне пишется при каждом запуске**, а не только при находке (решение заказчика от
  2026-11-23, ask `e98befe2-db98-499b-9307-4094e5114e75`). Иначе «проверка не запускалась»
  неотличима от «цепочка целая» — ровно ту опасность называет `ADR-025` п. 7. Вердикт лежит в
  `details`: `intact`, `empty` (журнал пуст — до первых событий так и есть) или `findings`.

**«Проверка не исполнилась» — не строка в журнале.** Если база недоступна или схема не развёрнута,
исключение уходит в `run_job` (`apps/jobs/main.py`), и в журнале появляется `job_failed`, а не
запись о целом журнале. Тот же смысл, что у кодов возврата `make audit-verify` (`ADR-025` п. 7):
сломанный чекер не должен выглядеть как корректный журнал. Находка цепочки при этом провалом
задачи не считается: задача исполнена, её результат — «цепочка нарушена», и он виден в
`integrity.audit_chain` и в тексте `job_done`.

Третья пара чисел — потолок носителя и свободное место (`ADR-034`): ретенция отвечает кодом 3,
когда сумма копий превышает потолок носителя (`ADR-084` — 100 ГиБ), но это видно только там,
где лежат файлы. Задача проверяет
отношение, доступное изнутри контейнера: если свободного места меньше всего потолка, ретенция
перестаёт быть защитой раздела, и сигнал появляется раньше, чем раздел исчерпан.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final
from uuid import uuid4

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from packages.common import metrics
from packages.common.clock import utc_now
from packages.common.logging import get_logger
from packages.identity.audit import (
    FINDING_KINDS,
    INFORMATIONAL_KINDS,
    AuditRecord,
    ChainReport,
    IssueKind,
    StoredRecord,
    findings_of,
    informational_of,
    make_record,
    verify_chain,
)
from packages.storage.audit_store import append_audit_record, read_audit_journal

log = get_logger("jobs.integrity")

#: Имя задачи: оно же — в `/readyz`, в логах и в тексте §8.7 («Ежедневная задача
#: `integrity-check`»). Менять можно только вместе с проверками реестра.
INTEGRITY_JOB_NAME: Final = "integrity-check"

#: Регламент §8.7: «ежедневная задача». Интервал — сутки, а не «раз в рабочий день»: цепочка
#: обязана пересчитываться и в выходные, потому что подделка не выбирает дату.
INTEGRITY_CHECK_INTERVAL_S: Final = 24 * 3600.0

#: Имя проверки в `details` и в `action` строки журнала. Имя события взято из закрытого реестра
#: §8.7 (`ADR-025` п. 10): имя вне реестра не записывается вовсе.
CHECK_NAME: Final = "audit_chain"
CHECK_ACTION: Final = "integrity.audit_chain"

#: Объект строки журнала: описывается журнал целиком, а не отдельная его строка, поэтому
#: `entity_id` остаётся пустым (§4.1: `entity`/`entity_id` — пара «тип объекта»/`id`).
ENTITY_AUDIT_LOG: Final = "audit_log"

#: Вердикты прогона. `empty` отделён от `intact` намеренно: «проверили пустой журнал» и
#: «проверили 40 тысяч строк, нарушений нет» — разные факты для человека, читающего журнал.
VERDICT_EMPTY: Final = "empty"
VERDICT_INTACT: Final = "intact"
VERDICT_FINDINGS: Final = "findings"

#: Состояния свободного места по порогам §12.4 (проценты занятого/свободного).
DISK_OK: Final = "ok"
DISK_WARN: Final = "warn"
DISK_CRIT: Final = "crit"

#: Состояния архивации WAL (`pg_stat_archiver`, `ADR-034`). `broken` — незакрытый сбой:
#: последний сбой архивации новее последнего успешного архивирования. `idle` — ни одной попытки:
#: архивация не активна или база поднята только что; это не поломка, но и не «работает».
#: `unavailable` — представление не прочитано (прав не хватило, представление недоступно, база
#: не отвечает): зелёного ответа о том, чего не видно, задача не выдаёт, а причина — в `reason`.
ARCHIVE_STATE_OK: Final = "ok"
ARCHIVE_STATE_BROKEN: Final = "broken"
ARCHIVE_STATE_IDLE: Final = "idle"
ARCHIVE_STATE_UNAVAILABLE: Final = "unavailable"

#: Запрос к `pg_stat_archiver` одним оператором. Набор колонок согласован с предпосылками дампа
#: (`ADR-029` п. 22): ежедневная задача и `backup.sh --check` обязаны видеть одни и те же числа,
#: иначе на одной площадке проверка сказала бы «работает», а снятие копии — «ломается».
ARCHIVER_SQL: Final = (
    "SELECT archived_count, failed_count, last_archived_wal, last_failed_wal, "
    "last_archived_time, last_failed_time, stats_reset FROM pg_stat_archiver"
)

#: Объём отношений схемы `public` — источник ряда `tbot_db_size_bytes{table}` (`TZ` §12.2,
#: `T-701` срез `R2`). Список даёт каталог базы, а не перечень имён из конфига: `ADR-039` п. 3
#: называет причиной держать позицию отклонённой «список, разросшийся или устаревший молча», и
#: ему отвечает только источник, который перечисляет отношения сам.
#: `pg_total_relation_size` — объём с индексами и TOAST (строка §12.2 «размер с индексом и
#: TOAST (байты)»). `pg_partition_tree` сворачивает части в родительскую таблицу: партициони-
#: рованных таблиц в схеме сейчас нет (`TZ` §4.4 обещает их для рыночных данных, и это задача
#: `T-031`), но выбор сделан заранее — иначе их появление дало бы по ряду на каждую партицию
#: плюс ряды нулевого размера у родителей, то есть раздуло бы метку `table` и показало бы
#: пустые таблицы. `relkind IN ('r','p')` отсекает представления и последовательности (объём
#: TOAST-таблиц уже входит в размер их владельца), `relpartbound IS NULL` отсекает сами части —
#: они посчитаны внутри родителя.
DB_SIZE_SQL: Final = (
    "SELECT c.relname AS table_name, "
    "COALESCE(pg_catalog.pg_total_relation_size(c.oid), 0) "
    "+ COALESCE(("
    "SELECT SUM(pg_catalog.pg_total_relation_size(part.relid)) "
    "FROM pg_catalog.pg_partition_tree(c.oid) AS part "
    "WHERE part.relid::oid <> c.oid"
    "), 0) AS total_bytes "
    "FROM pg_catalog.pg_class AS c "
    "JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace "
    "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relpartbound IS NULL "
    "ORDER BY c.relname"
)

#: Потолок носителя копий (§14.10, `ADR-002` п. 4 в редакции `ADR-084`) — 100 ГиБ. Число
#: здесь нужно не для того, чтобы
#: считать файлы (их задача не видит и не имеет права видеть), а чтобы проверить отношение
#: «свободное место меньше всего потолка»: с этого момента ретенция перестаёт быть защитой
#: раздела, и сигнал появляется раньше `CAP_EXCEEDED`.
WAL_CEILING_BYTES: Final = 100 * 1024**3

#: Ярусы потолка. Те же слова, что у свободного места §12.4: `crit` — уже порог §12.4,
#: `warn` — потолок целиком не помещается в свободное место.
CEILING_OK: Final = DISK_OK
CEILING_WARN: Final = DISK_WARN
CEILING_CRIT: Final = DISK_CRIT

#: Что измеряется из свободного места: корень файловой системы процесса. В составе это
#: оверлейный слой поверх диска ВМ, поэтому цифра описывает диск машины (§12.4, `ADR-002`).
DISK_PATH: Final = "/"
DISK_WARN_PERCENT: Final = 15
DISK_CRIT_PERCENT: Final = 8

#: Сколько идентификаторов строк уходит в `details`. Смысл ограничить — не экономия байт:
#: при массовой подделке длинный список вытеснил бы из строки остальные поля, а полное
#: число находок уже лежит счётчиками по кодам.
MAX_ISSUE_ROWS: Final = 20

#: Порядок и состав ключей-счётчиков в `details`: ровно четыре признака `IssueKind`, выведенные
#: из общих наборов (`ADR-025` п. 7). Новый код находки обязан попасть в один из наборов в
#: общем слое — и тогда он появится здесь сам, а не заведётся четвёртым перечнем в этом файле.
_KIND_ORDER: Final[tuple[IssueKind, ...]] = tuple(sorted(FINDING_KINDS | INFORMATIONAL_KINDS))

RowsReader = Callable[[Session], Sequence[StoredRecord]]
ArchiverReader = Callable[[Session], "ArchiverStat"]

#: Шов объёмов отношений (`TZ` §12.2, `T-701` срез `R2`): живая половинка теста подсовывает
#: настоящий каталог базы, оффлайновая — подставной, чтобы поведение при отказе замера
#: проверялось без базы.
SizesReader = Callable[[Session], "TableSizes"]

#: Явный список того, что модуль отдаёт наружу. Он нужен не ради `import *`: при `strict` mypy
#: не считает молча импортированное имя экспортом модуля, а оффлайновая проверка сверяет,
#: что задача вызывает **общий** протокол добавления записи и общий читатель журнала
#: (`packages.storage.audit_store`), а не завела копию порядка «замок → хвост → вставка».
__all__ = [
    "ARCHIVER_SQL",
    "ARCHIVE_STATE_BROKEN",
    "ARCHIVE_STATE_IDLE",
    "ARCHIVE_STATE_OK",
    "ARCHIVE_STATE_UNAVAILABLE",
    "CEILING_CRIT",
    "CEILING_OK",
    "CEILING_WARN",
    "CHECK_ACTION",
    "CHECK_NAME",
    "DB_SIZE_SQL",
    "DISK_CRIT",
    "DISK_OK",
    "DISK_PATH",
    "DISK_WARN",
    "ENTITY_AUDIT_LOG",
    "INTEGRITY_CHECK_INTERVAL_S",
    "INTEGRITY_JOB_NAME",
    "MAX_ISSUE_ROWS",
    "VERDICT_EMPTY",
    "VERDICT_FINDINGS",
    "VERDICT_INTACT",
    "WAL_CEILING_BYTES",
    "ArchiverReader",
    "ArchiverStat",
    "DiskUsage",
    "IntegrityOutcome",
    "RowsReader",
    "SizesReader",
    "TableSizes",
    "append_audit_record",
    "build_check_record",
    "publish_db_sizes",
    "publish_disk_usage",
    "read_archiver_stat",
    "read_audit_journal",
    "read_disk_usage",
    "read_table_sizes",
    "run_integrity_check",
    "verdict_of",
    "wal_ceiling_state",
]


@dataclass(frozen=True)
class DiskUsage:
    """Свободное место на файловой системе: пара байтов, а не процент.

    Проценты считаются от пары, поэтому держатся байты: порог §12.4 — про долю, а метрика
    Prometheus — про байты, и одно не должно терять другое из-за округления.
    """

    path: str
    total_bytes: int
    free_bytes: int

    @property
    def free_percent(self) -> int:
        """Целое вниз: 15.9 % свободного — это ещё 15 %, то есть не ниже порога §12.4."""
        if self.total_bytes <= 0:
            return 0
        return int(self.free_bytes * 100 // self.total_bytes)

    @property
    def severity(self) -> str:
        """Состояние по порогам §12.4; уровень алерта даёт Prometheus, здесь — только слово."""
        percent = self.free_percent
        if percent < DISK_CRIT_PERCENT:
            return DISK_CRIT
        if percent < DISK_WARN_PERCENT:
            return DISK_WARN
        return DISK_OK


def read_disk_usage(path: str = DISK_PATH) -> DiskUsage:
    """Замер свободного места (`shutil.disk_usage`).

    Та же функция, что в хозяйской проверке `scripts/prod_bootstrap_check.py`: размер берётся из
    `statvfs`, а не из `du` — проверка остаётся запускаемой без привилегий и без обхода дерева.
    """
    usage = shutil.disk_usage(path)
    return DiskUsage(path=path, total_bytes=int(usage.total), free_bytes=int(usage.free))


@dataclass(frozen=True)
class TableSizes:
    """Объём отношений базы: пары «имя → байты» плюс причина, если пар нет.

    Пустой список без причины — не «базы нет», а «схемы нет»: состояние разводится полем
    `reason`, потому что «измерили ноль отношений» и «измерить не смогли» — разные факты для
    человека, который смотрит на выгрузку (§8.4).
    """

    sizes: tuple[tuple[str, int], ...] = ()
    reason: str | None = None

    @property
    def measured(self) -> bool:
        return self.reason is None


@dataclass(frozen=True)
class ArchiverStat:
    """Состояние архивации WAL по `pg_stat_archiver`.

    Поля — ровно колонки представления, целые и строки: целое отдаётся целым, время — строкой
    ISO. В `details` строки журнала это обязательное требование политики
    `packages/identity/audit.py`: нецелое число вернулось бы из `jsonb` другой строкой, и
    канонический JSON перестал бы совпадать с отхэшированным материалом, а время уехало бы
    в журнал как объект, который JSON не описывает.

    `reason` заполняется только при `unavailable`: «почему не видно» — часть ответа, иначе
    зелёный вердикт неотличим от «мы не смотрели».
    """

    state: str
    archived_count: int | None = None
    failed_count: int | None = None
    last_archived_at: str | None = None
    last_failed_at: str | None = None
    last_archived_wal: str | None = None
    last_failed_wal: str | None = None
    stats_reset_at: str | None = None
    reason: str = ""

    @property
    def broken(self) -> bool:
        """Незакрытый сбой архивации — то, из-за чего глубина отката не растёт."""
        return self.state == ARCHIVE_STATE_BROKEN

    def state_verdict(self) -> str:
        """Короткая человеческая формулировка состояния архивации.

        Короткая, потому что `details` — machine-набор («идентификаторы, коды и целые
        счётчики», политики `packages/identity/audit.py`), и человек читает строку журнала
        глазами, а разбирает её проба. Полный текст собирает `verdict()`: он живёт в логе
        процесса и в `job_done`, где длина не мешает.
        """
        return {
            ARCHIVE_STATE_OK: "архивация WAL работает: незакрытых сбоев нет",
            ARCHIVE_STATE_BROKEN: (
                "архивация WAL ломается сейчас: последний сбой новее последней удачной "
                "архивации, глубина отката не растёт (`ADR-029` п. 22)"
            ),
            ARCHIVE_STATE_IDLE: (
                "архивация WAL не выполнялась ни разу: архив не активен или база поднята "
                "только что — про RPO `TZ` §4.13 это ничего не утверждает"
            ),
            ARCHIVE_STATE_UNAVAILABLE: (
                f"статистика архивации недоступна: {self.reason or 'причина не известна'}"
            ),
        }[self.state]

    def ceiling_verdict(self, ceiling_state: str) -> str:
        """Короткая формулировка яруса потолка носителя."""
        return {
            CEILING_OK: f", свободное место вмещает потолок носителя ({WAL_CEILING_BYTES} байт)",
            CEILING_WARN: (
                f", свободного места меньше потолка носителя ({WAL_CEILING_BYTES} байт): ретенция "
                "перестаёт быть защитой раздела"
            ),
            CEILING_CRIT: ", свободное место ниже порога 8 % (`TZ` §12.4)",
        }[ceiling_state]

    def verdict(self, ceiling_state: str) -> str:
        """Полная строка для лога и `job_done`: состояние архивации плюс ярус потолка.

        В `details` этот текст не попадает — machine-поля и две короткие формулировки.
        """
        return self.state_verdict() + self.ceiling_verdict(ceiling_state)


def _iso(moment: object) -> str | None:
    """Время из представления — строкой ISO или `None`.

    `None` отличим от нуля и от пустой строки: «сбоев не было вообще» и «сбой был в эпоху
    нулевого времени» — разные ответы, и смешивать их нельзя.
    """
    if moment is None:
        return None
    if isinstance(moment, datetime):
        return moment.isoformat()
    return str(moment)


def _name(value: object) -> str | None:
    """Имя сегмента из представления — строкой или `None` (`NULL` — «такого события не было»).

    Имя сегмента — не секрет: это имя файла WAL, и `ADR-029` п. 22 печатает `last_failed_wal`
    в предпосылках дампа ровно так же (`ADR-029` п. 22).
    """
    if value is None:
        return None
    return str(value)


def _as_int(value: object) -> int:
    """Счётчик из представления — целым; `NULL` трактуется как ноль попыток.

    Колонки `pg_stat_*` типизованы в каталоге сервера, а не в драйвере, поэтому значение приходит
    как «что угодно»; пересчёт идёт через строку: прямого преобразования времени или `None` в целое
    не существует, а молча превратить странное значение в ноль — значит потерять сбой архивации.
    """
    if value is None:
        return 0
    return int(str(value))


def read_archiver_stat(session: Session) -> ArchiverStat:
    """Прочитать `pg_stat_archiver` тем же соединением, что читает журнал.

    Незакрытым сбой считается по паре времён, а не по `failed_count` (`ADR-029` п. 22): счётчик
    не сбрасывается успехом, и единичный сбой месячной давности выглядел бы поломкой, из-за
    которой ежедневная проверка стала бы кричать постоянно — а постоянный ложный крик равен
    отключённому алерту.

    Отказ чтения (роли не дали прав, представление недоступно) — не прогон «с зелёным вердиктом»:
    возвращается состояние `unavailable` с причиной, и задача пишет об этом отдельно.
    """
    try:
        row = session.execute(text(ARCHIVER_SQL)).mappings().first()
    except SQLAlchemyError as error:
        # Класс исключения, а не его текст: сообщение SQLAlchemy способно содержать строку
        # соединения, а журналы прогонов — публичная поверхность (`ADR-019`). Состояние логирует
        # `_log_outcome` ровно один раз: одно и то же по смыслу событие не должно появляться в
        # двух местах с разными именами, иначе проба по имени события разойдётся с полем `details`.
        return ArchiverStat(
            state=ARCHIVE_STATE_UNAVAILABLE,
            reason=f"pg_stat_archiver не читается: {type(error).__name__}",
        )
    if row is None:
        return ArchiverStat(
            state=ARCHIVE_STATE_UNAVAILABLE,
            reason="pg_stat_archiver вернула пустой набор",
        )

    archived = _as_int(row["archived_count"])
    failed = _as_int(row["failed_count"])
    last_archived = row["last_archived_time"]
    last_failed = row["last_failed_time"]

    if last_failed is not None and (last_archived is None or last_failed > last_archived):
        state = ARCHIVE_STATE_BROKEN
    elif archived == 0 and failed == 0:
        state = ARCHIVE_STATE_IDLE
    else:
        state = ARCHIVE_STATE_OK

    return ArchiverStat(
        state=state,
        archived_count=archived,
        failed_count=failed,
        last_archived_at=_iso(last_archived),
        last_failed_at=_iso(last_failed),
        last_archived_wal=_name(row["last_archived_wal"]),
        last_failed_wal=_name(row["last_failed_wal"]),
        stats_reset_at=_iso(row["stats_reset"]),
    )


def wal_ceiling_state(disk: DiskUsage) -> str:
    """Ярус потолка носителя по свободному месту (§14.10, `ADR-034`).

    Задача не считает файлы носителя — права на него хозяйские (`ADR-005`), и mount каталога
    копий процессу `jobs` не выдавался (§14.10 прямо перечисляет право «не выдаётся» как
    ожидаемое). Проверяется отношение, доступное изнутри контейнера: если свободного места меньше
    всего разрешённого потолка, `CAP_EXCEEDED` наступит раньше, чем раздел исчерпан.
    """
    if disk.free_percent < DISK_CRIT_PERCENT:
        return CEILING_CRIT
    if disk.free_bytes < WAL_CEILING_BYTES:
        return CEILING_WARN
    return CEILING_OK


def publish_disk_usage(app: str, disk: DiskUsage) -> None:
    """Выложить замер в метрики §12.4.

    Метка `app` обязана быть: процессы поднимают общий реестр метрик, и число «свободно на диске»
    без метки приписывалось бы любому из них.
    """
    metrics.DISK_FREE_BYTES.labels(app=app).set(float(disk.free_bytes))
    metrics.DISK_TOTAL_BYTES.labels(app=app).set(float(disk.total_bytes))


def read_table_sizes(session: Session) -> TableSizes:
    """Прочитать объём отношений схемы `public` — ряд `tbot_db_size_bytes{table}`.

    Четыре решения держатся вместе:

    * Замер идёт тем же соединением и в том же снимке, что и разбор цепочки: метрика обязана
      описывать базу, которую задача осмотрела, а не базу на момент отдельного запроса (§8.4).
    * Роль — та, под которой процесс `jobs` держит соединение, то есть приложение
      (`ADR-006` п. 4). Отдельной роли наблюдения ряд не заводится: `ADR-006` п. 5 не оставляет
      свободных имён под новую модель прав без нового ADR.
    * Размер собственного отношения и сумма потомков партиции берутся раздельно.
      `pg_partition_tree` для непартиционированного отношения не возвращает ни строки, поэтому
      запрос, где размер — сумма только по дереву, показывает ноль у каждой таблицы схемы:
      первую версию этого запроса именно так и отвергла живая проба (`CI 46879010486`, шаг
      job'а `миграции`). Обычное отношение мерится своим `pg_total_relation_size`, родитель
      партиции — суммой потомков того же дерева, собственный размер партиционированного
      родителя равен нулю и в сумму не входит второй раз.
    * Отказ не превращается в нуль: без прав, без схемы или при закрытом соединении
      возвращается пустой список с причиной, а метрик не появляется вовсе — зелёного ответа о
      том, чего не видно, задача не выдаёт. Отношение, объём которого каталог вернул пустым,
      в ряд не попадает: отсутствующий ряд и ряд со значением 0 означают разные вещи.
    """
    try:
        rows = session.execute(text(DB_SIZE_SQL)).all()
    except SQLAlchemyError as exc:
        log.warning("integrity_db_size_unavailable", detail=f"{exc.__class__.__name__}: {exc}")
        return TableSizes(reason=f"каталог объёмов не прочитан: {exc.__class__.__name__}")
    if not rows:
        return TableSizes(reason="каталог объёмов пуст: схема public не найдена или без таблиц")
    measured_rows = tuple((str(row[0]), int(row[1])) for row in rows if row[1] is not None)
    if not measured_rows:
        return TableSizes(reason="каталог объёмов вернул только неизмеренные отношения")
    return TableSizes(sizes=measured_rows)


def publish_db_sizes(sizes: TableSizes) -> int:
    """Выложить объём отношений в реестр метрик; вернуть число выложенных рядов.

    При отказе замера не выкладывается ничего: отсутствие ряда и ряд со значением 0 — разные
    утверждения, а второе означало бы «базы нет», чего никто не измерял.
    """
    if not sizes.measured:
        log.warning("integrity_db_size_not_measured", detail=sizes.reason)
        return 0
    for name, total_bytes in sizes.sizes:
        metrics.record_db_size(table=name, total_bytes=total_bytes)
    return len(sizes.sizes)


def verdict_of(report: ChainReport) -> str:
    """Вердикт разбора: находками считаются три кода, `missing_prefix` вердикт не меняет.

    `missing_prefix` — норма после уборки по §2.8 и у ограниченной выборки (`ADR-025` п. 7 и
    п. 8): называть потерянное начало «цепочка нарушена» значило бы сделать ежедневную проверку
    красной навсегда сразу после первого служебного выреза.
    """
    if findings_of(report):
        return VERDICT_FINDINGS
    if report.rows == 0:
        return VERDICT_EMPTY
    return VERDICT_INTACT


def build_check_record(
    report: ChainReport,
    disk: DiskUsage,
    archiver: ArchiverStat,
    ceiling_state: str,
    *,
    at: datetime,
    run_id: str,
) -> AuditRecord:
    """Собрать запись `integrity.audit_chain` по итогам прогона.

    `actor` остаётся пустым, и это не недосмотр: колонка `audit_log.actor` ссылается на `users.id`
    с `RESTRICT` (`0002`), а проверки — не учётная запись. Служебная учётка в `users`
    накрутила бы счётчик живых администраторов (гейт «не закрыть последнего администратора», `ADR-020` п. 6) и
    показалась бы в `/admin/users`; решение заказчика от 2026-11-23 (ask
    `e98befe2-db98-499b-9307-4094e5114e75`) — `actor IS NULL`, а идентификатор проверки живёт в
    `action`, `entity` и `details` (`ADR-026` п. 2 — поправка к `ADR-025` п. 9).

    Значений учётных данных в `details` нет, как и везде: политики `packages/identity/audit.py`
    отклоняют ключи, похожие на секреты, и нецелые числа (нецелое число вернулось бы из `jsonb`
    другой строкой, и канонический JSON перестал бы совпадать с отхэшированным).
    """
    counts: dict[IssueKind, int] = {kind: 0 for kind in _KIND_ORDER}
    for issue in report.issues:
        counts[issue.kind] = counts.get(issue.kind, 0) + 1

    details: dict[str, object] = {
        "check": CHECK_NAME,
        "run_id": run_id,
        "verdict": verdict_of(report),
        "rows": report.rows,
        "from_id": report.first_row_id,
        "to_id": report.last_row_id,
        "issue_row_ids": [issue.row_id for issue in findings_of(report)][:MAX_ISSUE_ROWS],
        "disk_free_bytes": disk.free_bytes,
        "disk_total_bytes": disk.total_bytes,
        "disk_free_percent": disk.free_percent,
        "disk_state": disk.severity,
        # Проба архивации WAL (`ADR-034`): состояние, счётчики и время последнего сбоя. Имена
        # ключей не должны совпасть с запрещёнными подстроками политик журнала (§8.7) — «wal_...»
        # к ним не относится, и проверка `details` это сторожит.
        "wal_archiving_state": archiver.state,
        "wal_archiving_last_archived_wal": archiver.last_archived_wal,
        "wal_archiving_stats_reset_at": archiver.stats_reset_at,
        "wal_archiving_archived_count": archiver.archived_count,
        "wal_archiving_failed_count": archiver.failed_count,
        "wal_archiving_last_archived_at": archiver.last_archived_at,
        "wal_archiving_last_failed_at": archiver.last_failed_at,
        "wal_archiving_last_failed_wal": archiver.last_failed_wal,
        "wal_archiving_state_reason": archiver.reason,
        "wal_ceiling_state": ceiling_state,
        "wal_ceiling_bytes": WAL_CEILING_BYTES,
        "wal_ceiling_free_bytes": disk.free_bytes,
    }
    for kind in _KIND_ORDER:
        details[str(kind)] = counts.get(kind, 0)

    return make_record(
        action=CHECK_ACTION,
        at=at,
        entity=ENTITY_AUDIT_LOG,
        details=details,
    )


@dataclass(frozen=True)
class IntegrityOutcome:
    """Итог прогона: вердикт, разбор, замер места и строка, которая была добавлена."""

    verdict: str
    report: ChainReport
    disk: DiskUsage
    archiver: ArchiverStat
    ceiling_state: str
    record: AuditRecord
    journal_row_id: int

    def summary(self) -> str:
        """Одна строка в журнал процесса (`job_done` в `apps/jobs/main.py`)."""
        parts: list[str] = [f"вердикт: {self.verdict}"]
        if self.report.rows:
            parts.append(
                f"строк {self.report.rows} (id {self.report.first_row_id}."
                f".{self.report.last_row_id})"
            )
        else:
            parts.append("строк 0 (журнал пуст)")
        findings = findings_of(self.report)
        if findings:
            kinds = ", ".join(sorted({str(issue.kind) for issue in findings}))
            parts.append(f"находок {len(findings)} ({kinds})")
        notes = informational_of(self.report)
        if notes:
            parts.append("начало цепи не прочитано (норма для уборки §2.8 и выборки за период)")
        parts.append(
            f"место: {self.disk.free_percent}% свободно "
            f"({self.disk.free_bytes} из {self.disk.total_bytes} байт, {self.disk.severity})"
        )
        parts.append(f"архивация WAL: {self.archiver.verdict(self.ceiling_state)}")
        parts.append(f"строка журнала: {self.journal_row_id}")
        return "; ".join(parts)


def _log_outcome(outcome: IntegrityOutcome, run_id: str) -> None:
    """Записать итог в журнал процесса.

    Уровень выбирается по смыслу, а не по факту исключения: находка цепочки — `warning` (задача
    исполнилась, результат плохой), нехватка места по порогам §12.4 — `warning`/`error`, целый
    журнал — `info`. Отдельная запись про находку нужна потому, что алерты §12.4 читают метрики,
    а журнал `audit_log` человек читает руками.
    """
    findings = findings_of(outcome.report)
    fields = {
        "run_id": run_id,
        "verdict": outcome.verdict,
        "rows": outcome.report.rows,
        "findings": len(findings),
        "notes": len(informational_of(outcome.report)),
        "disk_free_percent": outcome.disk.free_percent,
        "disk_state": outcome.disk.severity,
        "wal_archiving_state": outcome.archiver.state,
        "wal_ceiling_state": outcome.ceiling_state,
        "journal_row_id": outcome.journal_row_id,
    }
    if outcome.verdict == VERDICT_FINDINGS:
        kinds = sorted({str(issue.kind) for issue in findings})
        log.warning("integrity_chain_findings", kinds=kinds, **fields)
    else:
        log.info("integrity_check", **fields)
    if outcome.disk.severity == DISK_CRIT:
        log.error("integrity_disk_low", threshold_percent=DISK_CRIT_PERCENT, **fields)
    elif outcome.disk.severity == DISK_WARN:
        log.warning("integrity_disk_low", threshold_percent=DISK_WARN_PERCENT, **fields)
    # Архивация WAL: повышенный уровень без исключения — задача исполнилась, её результат
    # «архивация ломается». Это ровно тот случай, который `ADR-029` п. 22 называет отказом
    # предпосылок дампа: Postgres копит WAL в `PGDATA`, и раздел кончится раньше, чем RPO:
    # копии продолжают появляться, а глубина отката за них не растёт.
    if outcome.archiver.broken:
        log.error(
            "integrity_wal_archiving_broken", failed_count=outcome.archiver.failed_count, **fields
        )
    elif outcome.archiver.state == ARCHIVE_STATE_UNAVAILABLE:
        log.warning("integrity_wal_archiving_unavailable", reason=outcome.archiver.reason, **fields)
    if outcome.ceiling_state == CEILING_CRIT:
        log.error("integrity_wal_ceiling", ceiling_bytes=WAL_CEILING_BYTES, **fields)
    elif outcome.ceiling_state == CEILING_WARN:
        log.warning("integrity_wal_ceiling", ceiling_bytes=WAL_CEILING_BYTES, **fields)


def run_integrity_check(
    engine: Engine,
    *,
    app: str,
    rows_reader: RowsReader = read_audit_journal,
    disk_reader: Callable[[str], DiskUsage] = read_disk_usage,
    archiver_reader: ArchiverReader = read_archiver_stat,
    sizes_reader: SizesReader = read_table_sizes,
    moment: datetime | None = None,
    run_id: str | None = None,
) -> IntegrityOutcome:
    """Один прогон: разбор цепочки, замер места, строка `integrity.audit_chain`.

    `rows_reader`, `disk_reader`, `archiver_reader` и `sizes_reader` — швы оффлайновой половинки (`tests/integration/
    test_jobs_integrity.py`): коды вердикта, набор `details` и порядок «чтение → запись»
    проверяются без базы, а живая половинка (`tests/integration/test_jobs_integrity_db.py`)
    проверяет то, чего память не показывает: пересчёт по `jsonb` и `INET`, привязку строки
    проверки к настоящему хвосту цепочки и отсутствие записи при недоступной базе.

    Сессия чтения закрывается **до** открытия пишущей: так гарантирован порядок `ADR-025` п. 9 и
    исключён соблазн дочитать изменённые тем же прогоном строки из identity map.

    `expect_genesis=True`: выборка не ограничена, значит начало цепи обязано быть внутри неё, и
    `missing_prefix` — находка, которая печатается, но вердикт не меняет (уборка §2.8).
    """
    at = moment if moment is not None else utc_now()
    marker = run_id if run_id is not None else uuid4().hex[:12]

    with Session(engine) as reader:
        records = list(rows_reader(reader))
        # Архивация WAL читается тем же чтением, что и журнал: и там, и там нужен снимок «до
        # любой нашей записи», а второе соединение на той же сессии вернуло бы состояние,
        # которое могло измениться между нашими же запросами.
        archiver = archiver_reader(reader)
        # Объём отношений — тоже снимок «до любой нашей записи»: ряд метрик обязан описывать ту
        # базу, которую задача осмотрела, а не ту, что сложилась после нашей строки проверки.
        sizes = sizes_reader(reader)
    report = verify_chain(records, expect_genesis=True)

    disk = disk_reader(DISK_PATH)
    publish_disk_usage(app, disk)
    publish_db_sizes(sizes)
    ceiling_state = wal_ceiling_state(disk)

    record = build_check_record(report, disk, archiver, ceiling_state, at=at, run_id=marker)

    with Session(engine) as writer:
        journal_row_id = append_audit_record(writer, record)
        writer.commit()

    outcome = IntegrityOutcome(
        verdict=verdict_of(report),
        report=report,
        disk=disk,
        archiver=archiver,
        ceiling_state=ceiling_state,
        record=record,
        journal_row_id=journal_row_id,
    )
    _log_outcome(outcome, marker)
    return outcome
