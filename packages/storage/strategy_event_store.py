"""Строка ленты событий стратегии в базе: отношения, строки и документ — один и тот же слой.

Задача `T-402`, срез `R6b`. Основание — `docs/adr/ADR-095-strategy-event-tape-postgres-carrier-and-tape-row-carrier-gate.md`:
`TZ` §4.7 (лента событий — единственный носитель состояния экземпляра, отношение
`strategy_events(id bigserial, strategy_id, ts, kind text, payload jsonb)`), `REQ-arch-05` (смена
контура не меняет идентификатор и историю) и `REQ-arch-06` (гейт `paper → production`).

Что этот модуль добавляет к слою ленты (`packages.strategy_engine.lifecycle`, `ADR-091`, `ADR-094`).

Слой ленты знает **документ** записи: форму `strategy-event/1`, закрытый перечень родов, свёртку
`fold_instance` и правило «одна публикация». Он не знает ни файловой системы, ни базы: файловый
носитель (`append_event`, `read_events`) и этот носитель значения — два равных читателя одного
документа, и второй счёт состояния между ними не заводится.

Здесь живут три вещи, которых у document-слоя быть не может:

1. **Отношение и его строки** — `StrategyEventRecord` (`packages/storage/models.py`, ревизия
   `0012`). Отношение входит в `packages.storage.base.APPEND_ONLY_TABLES`, поэтому `UPDATE`,
   `DELETE` и `TRUNCATE` отозваны у роли приложения (`deploy/postgres/roles.sql` п. 4.2):
   §4.7 говорит «состояние и лента правке не поддаются», а состояние этого экземпляра нигде
   больше не лежит — его перечитывает свёртка ленты.
2. **Сверка колонки с документом.** `payload` — документ целиком, а `strategy_id`, `seq`, `kind`
   и `ts` вынесены в колонки, потому что по ним лента читается (разбор §12.13, строка «последнее
   событие» §9.3 п. 12, счётчики копий). Вынесенная клетка обязана сверяться с документом:
   иначе правка колонки меняла бы порядок и принадлежность записи, не меняя её отпечатка. Это
   ровно та находка `R2` (`ADR-091` п. 10), которую файловый носитель закрывал именем файла
   («подмена клетки меняет имя, а не смысл»), а у базы имени файла нет.
3. **Два счёта числа записей.** `count_tape_rows` читает число строк отдельным запросом, а
   `event_count` считает свёртка по ленте; расхождение называется словом, а не тихой загрузкой
   неполной ленты (полупустая лента читалась бы как «состояние хуже, чем было»).

Слова отказа — закрытый перечень `TAPE_ROW_REFUSALS`; каждое достигается отдельной проверкой,
иначе снятая ветвь отказа остаётся зелёной:

- `TAPE_ROW_PAYLOAD_UNDECODABLE` — `payload` не является документом `strategy-event/1` (колонки
  при этом могут выглядеть правдоподобно: у базы нет способа отличить чужой документ без разбора);
- `TAPE_ROW_UID_DIVERGED` — колонка `strategy_id` называет не тот экземпляр, что документ
  (лента одного экземпляра не может содержать чужие записи — тот же контроль, что у
  `read_events` для каталога ленты);
- `TAPE_ROW_COLUMN_DIVERGED` — клетка `seq`/`kind`/`ts` не совпала с той же клеткой документа;
- `TAPE_ROW_DIGEST_DIVERGED` — `record_digest` не совпал с отпечатком, пересчитанным из документа
  (независимый счёт «строка не правлена», `ADR-025`);
- `TAPE_ROW_PUBLISHED` — строка под этим номером уже опубликована: отказ уникального индекса
  `(strategy_id, seq)` (`23505`), то есть повторная публикация той же записи;
- `TAPE_ROW_CONSTRAINT_UNRECOGNIZED` — отношение отказало по нарушению, имя которого не страж
  однократной публикации: подставлять под чужое нарушение слово «повтор» нельзя (`ADR-085`
  п. 12 — нераспознанный род называется отдельно, а не сворачивается в ближайший известный);
- `TAPE_ROW_COUNT_DIVERGED` — число строк, прочитанное запросом, и число записей, разобранное
  свёрткой, разошлись.

Чего этот срез **не** делает (и не изображает сделанным):

- **писатель не проверяет, что номер следующий.** Повтор ловит индекс, пропуск номера ловит
  свёртка (`TAPE_SEQUENCE_GAP` у `fold_instance`) при загрузке состояния. Собственный «край» по
  `max(seq)` вставке не предшествует намеренно: между чтением предела и вставкой два процесса
  контура `engine` дали бы гонку, а бесспорного контроля в этом нет — названо `ADR-095` п. 8;
- **загрузки состояния в память процесса `engine` нет**: контур `engine` не поднят, маршрута
  консоли §9.3 п. 12/п. 14 нет (`T-402` остаётся открытой), страницы не заводились;
- **подписчиков уведомлений и метрик лента не имеет**: рядов `§12.2` и имён `§8.7` этим срезом
  не заводилось — писатель строк журнала был срезом `R6a` (`ADR-094`), а доставка — `T-714`;
- **переноса файловых лент в базу нет**: оба носителя законны и существуют независимо, второй
  счёт состояния между ними не заводится (`ADR-095` п. 9); миграции данных нет, и это названо,
  а не «выравнивается молча»;
- **расшифровки, ключей и секретов здесь нет**: `payload` несёт `details` журнала и числа
  гейта, но не материал секретов, поэтому контрольные значения копии читают колонки-стражи, а
  не тело строки (`deploy/backup/control_queries.toml`, `ADR-029` п. 15).

Порядок решений при чтении строки заперт проверкой и менять его нельзя: сначала разбирается
документ (без него нечем проверить колонки), затем принадлежность экземпляру, затем вынесенные
клетки, затем отпечаток. Обратный порядок дал бы на повреждённом документе слово о расхождении
колонок вместо слова о том, что документа нет.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final

from sqlalchemy import func, insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packages.storage.models import StrategyEventRecord
from packages.strategy_engine.lifecycle import (
    InstanceFacts,
    StrategyEvent,
    StrategyEventRecordError,
    StrategyLifecycleError,
    decode_event,
    encode_event,
    fold_instance,
)
from packages.strategy_engine.params import require_strategy_uid

#: Код PostgreSQL «нарушение уникальности» — уже используется слоем журнала (`ADR-025` п. 6).
SQLSTATE_UNIQUE_VIOLATION: Final = "23505"

#: Имя стража однократной публикации. Одно имя у трёх мест: модели (`__table_args__`), ревизии
#: `0012` и разбора отказа здесь; второго написания быть не может, иначе разбор и отношение
#: разойдутся молча.
TAPE_GUARD_INDEX: Final = "ix_strategy_events_instance_seq"

#: Клетки, вынесенные в колонки и потому обязаны сверяться с документом. Закрытый перечень:
#: именно он говорит, какие колонки нельзя добавлять «для удобства» без второй сверки.
TAPE_ROW_COLUMNS: Final[tuple[str, ...]] = ("seq", "kind", "ts")

TAPE_ROW_PAYLOAD_UNDECODABLE: Final = "TAPE_ROW_PAYLOAD_UNDECODABLE"
TAPE_ROW_UID_DIVERGED: Final = "TAPE_ROW_UID_DIVERGED"
TAPE_ROW_COLUMN_DIVERGED: Final = "TAPE_ROW_COLUMN_DIVERGED"
TAPE_ROW_DIGEST_DIVERGED: Final = "TAPE_ROW_DIGEST_DIVERGED"
TAPE_ROW_PUBLISHED: Final = "TAPE_ROW_PUBLISHED"
TAPE_ROW_CONSTRAINT_UNRECOGNIZED: Final = "TAPE_ROW_CONSTRAINT_UNRECOGNIZED"
TAPE_ROW_COUNT_DIVERGED: Final = "TAPE_ROW_COUNT_DIVERGED"

TAPE_ROW_REFUSALS: Final[tuple[str, ...]] = (
    TAPE_ROW_PAYLOAD_UNDECODABLE,
    TAPE_ROW_UID_DIVERGED,
    TAPE_ROW_COLUMN_DIVERGED,
    TAPE_ROW_DIGEST_DIVERGED,
    TAPE_ROW_PUBLISHED,
    TAPE_ROW_CONSTRAINT_UNRECOGNIZED,
    TAPE_ROW_COUNT_DIVERGED,
)

MIN_TAPE_ROW_REFUSALS: Final = 7
MIN_TAPE_ROW_COLUMNS: Final = 3


class StrategyTapeRowError(StrategyEventRecordError):
    """Строка ленты в базе расходится с документом или отклонена отношением.

    Род — `StrategyEventRecordError`: находка носителя значения — это находка ленты, а не
    «поломка базы»: отказ обязан читаться тем же классом ошибок, что и отказ файлового носителя.
    """


@dataclass(frozen=True)
class TapeRow:
    """Одна строка отношения `strategy_events` без чтения её документа.

    Поля повторяют колонки, а не документ: свёрка колонок с документом — отдельный шаг
    (`event_from_row`), иначе «колонки есть» неотлично от «колонки верные».
    """

    strategy_id: str
    seq: int
    ts: datetime
    kind: str
    payload: Mapping[str, object]
    record_digest: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))


def row_from_event(event: StrategyEvent) -> TapeRow:
    """Собрать строку отношения из документа ленты: клетки берутся из документа, не из головы.

    `record_digest` — отпечаток, который вычислил документ (`StrategyEvent.__post_init__`), а не
    пересчёт здесь: пересчёт нужен при чтении, где отпечаток колонки и есть проверяемое.
    """
    return TapeRow(
        strategy_id=event.strategy_uid,
        seq=event.seq,
        ts=event.recorded_at,
        kind=event.kind,
        payload=encode_event(event),
        record_digest=event.digest,
    )


def event_from_row(row: TapeRow) -> StrategyEvent:
    """Разобрать строку в документ ленты и сверить с ней вынесенные колонки.

    Порядок решений — часть контракта (см. шапку модуля): документ → экземпляр → клетки →
    отпечаток.
    """
    try:
        event = decode_event(
            row.payload,
            where=(
                f"строка ленты `{row.strategy_id}` №{row.seq}: клетка `payload` "
                "отношения `strategy_events`"
            ),
        )
    except StrategyLifecycleError as error:
        raise StrategyTapeRowError(
            f"{TAPE_ROW_PAYLOAD_UNDECODABLE}: строка `{row.strategy_id}` №{row.seq} не содержит "
            f"документа ленты `strategy-event/1`: {error}"
        ) from error

    if row.strategy_id != event.strategy_uid:
        raise StrategyTapeRowError(
            f"{TAPE_ROW_UID_DIVERGED}: колонка `strategy_id` называет {row.strategy_id!r}, а "
            f"документ той же строки называет {event.strategy_uid!r}: лента одного экземпляра не "
            "может содержать чужие записи (`REQ-arch-05`)"
        )

    diverged: list[str] = []
    if row.seq != event.seq:
        diverged.append(f"`seq`: колонка {row.seq}, документ {event.seq}")
    if row.kind != event.kind:
        diverged.append(f"`kind`: колонка {row.kind!r}, документ {event.kind!r}")
    if row.ts != event.recorded_at:
        diverged.append(
            f"`ts`: колонка {row.ts.isoformat()}, документ {event.recorded_at.isoformat()}"
        )
    if diverged:
        raise StrategyTapeRowError(
            f"{TAPE_ROW_COLUMN_DIVERGED}: строка `{row.strategy_id}` №{event.seq} расходится с "
            "документом в вынесенных колонках — "
            + "; ".join(diverged)
            + ". У базы нет имени файла, которое менялось бы вместе с клеткой (приём `read_events`), "
            "поэтому вынесенная колонка обязана сверяться."
        )

    if row.record_digest != event.digest:
        raise StrategyTapeRowError(
            f"{TAPE_ROW_DIGEST_DIVERGED}: строка `{row.strategy_id}` №{row.seq} хранит отпечаток "
            f"{row.record_digest}, а каноническое тело её документа даёт {event.digest}: "
            f"{TAPE_ROW_DIGEST_DIVERGED} означает, что строку правили после публикации "
            "(`ADR-025`, §4.7 «лента правке не поддаётся»)"
        )

    return event


def append_tape_row(session: Session, event: StrategyEvent) -> int:
    """Опубликовать одну запись ленты: вставка без права правки, возврат — номер строки.

    `id` не подаётся: его выдаёт база (`§4.7 id bigserial`), а приложение назначало бы порядок
    вместо индекса. Число вставленных строк измеряется по `RETURNING id` — `rowcount` на ORM-пути
    отдаёт `-1` (замер слоя журнала, `ADR-025` п. 6), а «вставки нет без ошибки» иначе не видно.

    После отказа транзакт прерван базой: решение об откате у вызывающего слоя, второго отката
    внутри писателя нет намеренно — он не знает, что ещё входит в транзакт.
    """
    row = row_from_event(event)
    statement = (
        insert(StrategyEventRecord)
        .values(
            strategy_id=row.strategy_id,
            seq=row.seq,
            ts=row.ts,
            kind=row.kind,
            record_digest=row.record_digest,
            payload=dict(row.payload),
        )
        .returning(StrategyEventRecord.id)
    )
    try:
        inserted = session.execute(statement).scalars().all()
    except IntegrityError as error:
        sqlstate = str(getattr(error.orig, "sqlstate", ""))
        constraint = str(getattr(getattr(error.orig, "diag", None), "constraint_name", "") or "")
        if sqlstate == SQLSTATE_UNIQUE_VIOLATION and constraint == TAPE_GUARD_INDEX:
            raise StrategyTapeRowError(
                f"{TAPE_ROW_PUBLISHED}: строка `{row.strategy_id}` №{row.seq} уже опубликована — "
                f"`{TAPE_GUARD_INDEX}` отклонил вставку ({SQLSTATE_UNIQUE_VIOLATION}): у ленты "
                "одного экземпляра не может быть двух записей под одним номером (`ADR-091` п. 10, "
                "`REQ-arch-05`)"
            ) from error
        raise StrategyTapeRowError(
            f"{TAPE_ROW_CONSTRAINT_UNRECOGNIZED}: отношение `strategy_events` отклонило вставку "
            f"`{row.strategy_id}` №{row.seq} по нарушению {constraint or 'без имени'} "
            f"(код {sqlstate or 'неизвестен'}); ожидались только `{TAPE_GUARD_INDEX}` "
            f"({SQLSTATE_UNIQUE_VIOLATION}) и CHECK формы отпечатка — называть это повтором нельзя"
        ) from error
    if len(inserted) != 1:
        raise StrategyTapeRowError(
            f"{TAPE_ROW_COUNT_DIVERGED}: вставка записи `{row.strategy_id}` №{row.seq} вернула "
            f"{len(inserted)} идентификаторов вместо одного: строки нет, а отказа не было"
        )
    return int(inserted[0])


def read_tape_rows(session: Session, strategy_uid: object) -> tuple[TapeRow, ...]:
    """Прочитать строки ленты одного экземпляра в порядке номеров (не по `id`).

    Порядок задаёт `seq`: свёртка требует, чтобы номера шли подряд, а `id` — порядок вставки в
    отношение, который при восстановлении из копии обязан совпасть, но обещать это нельзя.
    """
    uid = require_strategy_uid(strategy_uid)
    rows = (
        session.execute(
            select(StrategyEventRecord)
            .where(StrategyEventRecord.strategy_id == uid)
            .order_by(StrategyEventRecord.seq)
        )
        .scalars()
        .all()
    )
    return tuple(
        TapeRow(
            strategy_id=item.strategy_id,
            seq=item.seq,
            ts=item.ts,
            kind=item.kind,
            payload=dict(item.payload),
            record_digest=item.record_digest,
        )
        for item in rows
    )


def count_tape_rows(session: Session, strategy_uid: object) -> int:
    """Число строк ленты одним запросом — второй счёт против `event_count` свёртки."""
    uid = require_strategy_uid(strategy_uid)
    value = session.execute(
        select(func.count())
        .select_from(StrategyEventRecord)
        .where(StrategyEventRecord.strategy_id == uid)
    ).scalar_one_or_none()
    if value is None:
        raise StrategyTapeRowError(
            f"{TAPE_ROW_COUNT_DIVERGED}: запрос числа строк ленты `{uid}` не вернул значения — "
            "счёт не состоялся, а не «ноль записей»"
        )
    return int(value)


def load_tape_events(session: Session, strategy_uid: object) -> tuple[StrategyEvent, ...]:
    """Лента одного экземпляра в терминах document-слоя: строки разобраны и сверены."""
    rows = read_tape_rows(session, strategy_uid)
    return tuple(event_from_row(row) for row in rows)


def load_instance_state(session: Session, strategy_uid: object) -> InstanceFacts:
    """Состояние экземпляра по базе: лента прочитана, свёрнута и сверена числом строк.

    Два счёта числа записей нужны оба: `count_tape_rows` отвечает на «сколько строк в
    отношении», `event_count` — на «сколько записей разобрала свёртка». Расхождение означает, что
    часть ленты не прочитана, а неполная лента читается как другое состояние экземпляра.
    """
    events = load_tape_events(session, strategy_uid)
    facts = fold_instance(events)
    counted = count_tape_rows(session, strategy_uid)
    if counted != facts.event_count:
        raise StrategyTapeRowError(
            f"{TAPE_ROW_COUNT_DIVERGED}: отношение `{StrategyEventRecord.__tablename__}` даёт "
            f"{counted} строк экземпляра `{facts.strategy_uid}`, а свёртка ленты разобрала "
            f"{facts.event_count} записей: часть ленты не прочитана, и состояние читалось бы по "
            "неполной ленте"
        )
    return facts


def newest_tape_row(session: Session, strategy_uid: object) -> TapeRow | None:
    """Последняя опубликованная запись ленты — строка §9.3 п. 12 («последнее событие»).

    Пустая лента — `None`, а не отказ: страница отвечает на «чего нет» словами, а свёртка ленты
    отказывает отдельно (`TAPE_CREATION_MISSING`), когда состояния нет вовсе.
    """
    uid = require_strategy_uid(strategy_uid)
    item = (
        session.execute(
            select(StrategyEventRecord)
            .where(StrategyEventRecord.strategy_id == uid)
            .order_by(StrategyEventRecord.seq.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    if item is None:
        return None
    return TapeRow(
        strategy_id=item.strategy_id,
        seq=item.seq,
        ts=item.ts,
        kind=item.kind,
        payload=dict(item.payload),
        record_digest=item.record_digest,
    )


__all__ = (
    "MIN_TAPE_ROW_COLUMNS",
    "MIN_TAPE_ROW_REFUSALS",
    "SQLSTATE_UNIQUE_VIOLATION",
    "TAPE_GUARD_INDEX",
    "TAPE_ROW_COLUMNS",
    "TAPE_ROW_COLUMN_DIVERGED",
    "TAPE_ROW_CONSTRAINT_UNRECOGNIZED",
    "TAPE_ROW_COUNT_DIVERGED",
    "TAPE_ROW_DIGEST_DIVERGED",
    "TAPE_ROW_PAYLOAD_UNDECODABLE",
    "TAPE_ROW_PUBLISHED",
    "TAPE_ROW_REFUSALS",
    "TAPE_ROW_UID_DIVERGED",
    "StrategyTapeRowError",
    "TapeRow",
    "append_tape_row",
    "count_tape_rows",
    "event_from_row",
    "load_instance_state",
    "load_tape_events",
    "newest_tape_row",
    "read_tape_rows",
    "row_from_event",
)
