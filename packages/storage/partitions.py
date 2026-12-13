"""Партиции отношения `candles`: месяц — и единица хранения, и единица ретенции.

Задача `T-204`, срез `R1`. Основание —
`docs/adr/ADR-098-candles-partitioned-rows-upsert-and-monthly-partition-carrier-gate.md`:
`TZ` §4.4 («разложение по месяцам: `PARTITION BY RANGE (ts)` … для таблицы, которая растёт
бесконечно, это критично для объёма»), `TZ` §4.12 («ряды старше `data_retention_months`
выгружаются в архив и удаляются партициями, **никогда не `DELETE` партициями**»), `ADR-018`
(права: `CREATE ON SCHEMA public` у роли приложения отозван, замер `42501` на площадке
2026-11-22).

Почему это отдельный носитель, а не часть `packages/storage/candles.py`. Носитель строк рядов
**не имеет права** менять форму отношения: он работает ролью приложения, и первая же попытка
`CREATE TABLE … PARTITION OF` под этой ролью — отказ `42501`. Партиции заводит роль-владелица
схемы (`tbot`), та же роль, что исполняет ревизии Alembic (`ADR-018`). Разделение ролей — не
стилистики: это единственное, что мешает писателю котировок незаметно плодить отношения.

Что здесь живёт:

1. **Месячная граница — одна функция.** `month_bounds` даёт полуюинтервал
   `[начало месяца, начало следующего)` с поясом UTC, `period_of` — метку месяца `ГГГГММ`,
   `partition_name` — имя `candles_<метка>`. Границы `FOR VALUES` и ожидаемая подпись каталога
   выводятся из одной метки: второго способа задать границы месяца в слое нет (`ADR-098` п. 6).
2. **Два счёта после DDL.** Оператор `CREATE TABLE … PARTITION OF` может «успешно
   не состояться»: имя занято ordinary-таблицей, месяц уже накрыт партицией с другим именем,
   родитель перестал быть партиционированным. Поэтому после DDL каталог перечитывается, и
   каждая заявленная партиция обязана найтись среди детей **с ожидаемыми границами**; иначе —
   `PARTITION_ATTACH_UNVERIFIED`, а не зелёный отчёт.
3. **Снятие партиции — `DETACH`, и только потом снятие таблицы.** §4.12 запрещает `DELETE`
   партициями. `detach_partition` отказывает, пока партиция содержит ряды, и до замера числа
   рядов не трогает ничего (`PARTITION_DETACH_NOT_EMPTY` — с этим числом в причине).
   `drop_detached_partition` отказывает снять отношение, которое всё ещё ребёнок `candles`:
   иначе «выгрузка архива» уничтожила бы активную партицию активного отношения.
4. **Имена — из закрытой грамматики.** Метка месяца: ровно шесть цифр, месяц 1…12; имя
   партиции: `candles_` + метка; идентификатор схемы: `[a-z_][a-z0-9_]{0,62}`. DDL строится
   подстановкой, и любой путь, где имя приходит извне, обязан отсека́ться грамматикой до
   подстановки (`ADR-098` п. 6).

Чего здесь сознательно нет:

- **расписания и срока ретенции**: `data_retention_months` (§4.12) — это отношение к `T-206`
  и решение заказчика о расписании; здесь есть механизм (`ensure_partitions`,
  `detach_partition`, `drop_detached_partition`), а срок назван остатком (`ADR-098` п. 9);
- **попыток выдать или проверить права**: признак проверяется фактом отказа базы
  (`PARTITION_PRIVILEGE_DENIED`), а не «предварительной проверкой роли» — второй источник
  истины о правах разошёлся бы с `deploy/postgres/roles.sql`. Права на новую партицию роль
  приложения получает из п. 5 файла прав (`ALTER DEFAULT PRIVILEGES` для роли-владельца):
  партиции заводит именно она, а живая проба читает каталог привилегий созданной партиции,
  а не верит комментарию (`ADR-098` п. 7);
- **создания индексов**: `ix_candles_interval_ts` определён у родителя и партициями
  наследуется автоматически (живая группа читает `pg_inherits`, `ADR-098` п. 4);
- **числа закрытых перечней `interval` и `source`, каталога инструментов, ряда метрик и имени
  события `§8.7`** — у среза этого нет (`ADR-098` п. 9).

Число рядов партиции читается запросом по **модели** отношения и границам месяца, а не
конкатенацией имени в SQL: имя партиции в текст `SELECT` не подставляется нигде в слое
(`ADR-098` п. 6).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.storage.models import CandleRecord

#: Отношение-родитель. Одно написание на слой: и в DDL, и в разборе каталога, и в модели.
CANDLE_RELATION: Final = "candles"

#: Пол ряда: раньше него свечей не бывает, а момент до него — почти всегда ошибка разрядности.
#: Держат два носителя: отказ здесь и `CANDLE_MOMENT_BEFORE_FLOOR` в носителе строк (импорт, а
#: не второе число; равенство проверяет контракт).
MIN_PARTITION_MOMENT: Final = datetime(1990, 1, 1, tzinfo=UTC)

#: Сколько месяцев вперёд покрывает вызов по умолчанию — **три**, и это число предписано
#: `TZ` §4.12 («Партиции создаются заранее задачей `ensure_partitions` (3 месяца вперёд)»), а не
#: выбрано срезом. Держится проверкой: «на месяц вперёд» означало бы, что писатель обязан успеть
#: дождаться DDL в полночь первого числа, а «на десять лет» означало бы пустые партиции на десять
#: лет вперёд (`ADR-098` п. 6).
DEFAULT_LOOKAHEAD_MONTHS: Final = 3

#: Потолок месяцев за один вызов — страж случайного `until` из чужого слоя (миллисекунды,
#: прочитанные как секунды, дают окно в десятки тысяч лет).
MAX_PARTITION_MONTHS_PER_CALL: Final = 480

#: Код PostgreSQL «недостаточно привилегий» — им отвечает база на `CREATE` под ролью приложения.
SQLSTATE_INSUFFICIENT_PRIVILEGE: Final = "42501"

PARTITION_PREFIX: Final = f"{CANDLE_RELATION}_"

#: Грамматика метки месяца и идентификатора схемы. `fullmatch` обязателен: `match` пропустил бы
#: хвост, который в DDL превратился бы в чужое отношение.
_PERIOD_RE: Final = re.compile(r"[0-9]{6}")
_IDENTIFIER_RE: Final = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_BOUND_RE: Final = re.compile(
    r"FOR VALUES FROM \('(?P<start>[^']+)'\) TO \('(?P<end>[^']+)'\)", re.IGNORECASE
)

# --- слова отказа -------------------------------------------------------------------------

PARTITION_MOMENT_NOT_AWARE: Final = "PARTITION_MOMENT_NOT_AWARE"
PARTITION_MOMENT_BEFORE_FLOOR: Final = "PARTITION_MOMENT_BEFORE_FLOOR"
PARTITION_WINDOW_REVERSED: Final = "PARTITION_WINDOW_REVERSED"
PARTITION_WINDOW_TOO_WIDE: Final = "PARTITION_WINDOW_TOO_WIDE"
PARTITION_PERIOD_FORM: Final = "PARTITION_PERIOD_FORM"
PARTITION_IDENTIFIER_FORM: Final = "PARTITION_IDENTIFIER_FORM"
PARTITION_PARENT_NOT_PARTITIONED: Final = "PARTITION_PARENT_NOT_PARTITIONED"
PARTITION_PRIVILEGE_DENIED: Final = "PARTITION_PRIVILEGE_DENIED"
PARTITION_DDL_UNRECOGNIZED: Final = "PARTITION_DDL_UNRECOGNIZED"
PARTITION_ATTACH_UNVERIFIED: Final = "PARTITION_ATTACH_UNVERIFIED"
PARTITION_DETACH_UNKNOWN_PERIOD: Final = "PARTITION_DETACH_UNKNOWN_PERIOD"
PARTITION_DETACH_NOT_EMPTY: Final = "PARTITION_DETACH_NOT_EMPTY"
PARTITION_DETACH_UNVERIFIED: Final = "PARTITION_DETACH_UNVERIFIED"
PARTITION_DROP_NOT_DETACHED: Final = "PARTITION_DROP_NOT_DETACHED"
PARTITION_DROP_UNVERIFIED: Final = "PARTITION_DROP_UNVERIFIED"

PARTITION_REFUSALS: Final[tuple[str, ...]] = (
    PARTITION_MOMENT_NOT_AWARE,
    PARTITION_MOMENT_BEFORE_FLOOR,
    PARTITION_WINDOW_REVERSED,
    PARTITION_WINDOW_TOO_WIDE,
    PARTITION_PERIOD_FORM,
    PARTITION_IDENTIFIER_FORM,
    PARTITION_PARENT_NOT_PARTITIONED,
    PARTITION_PRIVILEGE_DENIED,
    PARTITION_DDL_UNRECOGNIZED,
    PARTITION_ATTACH_UNVERIFIED,
    PARTITION_DETACH_UNKNOWN_PERIOD,
    PARTITION_DETACH_NOT_EMPTY,
    PARTITION_DETACH_UNVERIFIED,
    PARTITION_DROP_NOT_DETACHED,
    PARTITION_DROP_UNVERIFIED,
)

#: Каждый отказ обязан выставляться хотя бы одной ветвью — приём `HELPER_OUTCOMES` (`ADR-085`).
PARTITION_VERDICTS: Final[tuple[str, ...]] = (
    "PARTITION_CREATED",
    "PARTITION_EXISTS",
    "PARTITION_DETACHED",
    "PARTITION_DROPPED",
)
PARTITION_CREATED: Final = PARTITION_VERDICTS[0]
PARTITION_EXISTS: Final = PARTITION_VERDICTS[1]
PARTITION_DETACHED: Final = PARTITION_VERDICTS[2]
PARTITION_DROPPED: Final = PARTITION_VERDICTS[3]


class PartitionError(Exception):
    """Отказ носителя партиций: слово из закрытого перечня плюс разборчивая причина."""

    def __init__(self, reason: str, detail: str) -> None:
        if reason not in PARTITION_REFUSALS:
            raise ValueError(f"причина отказа вне закрытого перечня: {reason!r}")
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class PartitionInfo:
    """Партиция месяца так, как её показывает каталог: имя, метка, границы, статус ребёнка.

    `start`/`end` — границы, **перечитанные** из `pg_get_expr(relpartbound, oid)`, а не
    переданные вызовом: сверка с `month_bounds` и есть второй счёт после DDL. `rows` заполняет
    только тот, кто спросил (`detach_partition` обязан спросить); `list_partitions` числом
    строк не платит.
    """

    name: str
    period: str
    start: datetime
    end: datetime
    is_child: bool
    rows: int | None = None


@dataclass(frozen=True)
class PartitionCreation:
    """Итог одной ступени `ensure_partitions`: партиция месяца создана или уже была."""

    period: str
    name: str
    verdict: str
    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.verdict not in (PARTITION_CREATED, PARTITION_EXISTS):
            raise ValueError(f"вердикт создания партиции вне перечня: {self.verdict!r}")


# --- грамматика и границы месяца -----------------------------------------------------------


def period_of(moment: datetime) -> str:
    """Метка месяца партиции: `ГГГГММ` по UTC момента ряда."""
    _require_moment(moment, "moment")
    return f"{moment.year:04d}{moment.month:02d}"


def parse_period(period: object) -> tuple[int, int]:
    """Разобрать метку месяца: ровно шесть цифр, месяц 1…12.

    Отказ отдельный и до любой работы с базой: имя партиции подставляется в DDL, и грамматика
    обязана отсечь всё, что в него не входит (`ADR-098` п. 6).
    """
    if not isinstance(period, str) or not _PERIOD_RE.fullmatch(period):
        raise PartitionError(
            PARTITION_PERIOD_FORM,
            f"метка месяца {period!r} не разобрана: ожидается ровно шесть цифр `ГГГГММ`, "
            f"имена партиций строятся только из них ({PARTITION_PREFIX}…)",
        )
    year, month = int(period[:4]), int(period[4:])
    if not 1 <= month <= 12:
        raise PartitionError(
            PARTITION_PERIOD_FORM,
            f"метка месяца {period!r}: месяц {month} вне 1…12 — партиция с такой границей "
            "не накрывает ни один момент года, а база приняла бы её как пустое значение",
        )
    return year, month


def partition_name(period: str) -> str:
    """Имя партиции месяца: `candles_<метка>`. Одно написание на весь слой."""
    parse_period(period)
    name = f"{PARTITION_PREFIX}{period}"
    if not _IDENTIFIER_RE.fullmatch(name):
        raise PartitionError(
            PARTITION_IDENTIFIER_FORM,
            f"имя партиции {name!r} не проходит грамматику идентификатора PostgreSQL",
        )
    return name


def require_identifier(name: object, hint: str) -> str:
    """Имя отношения из вызова обязано быть идентификатором, а не произвольной строкой."""
    if not isinstance(name, str) or not _IDENTIFIER_RE.fullmatch(name):
        raise PartitionError(
            PARTITION_IDENTIFIER_FORM,
            f"{hint} = {name!r} не проходит грамматику идентификатора PostgreSQL: имена "
            "подставляются в DDL, и разбирать их обязан только этот слой",
        )
    return name


def month_bounds(period: str) -> tuple[datetime, datetime]:
    """Полуюинтервал месяца `[начало, начало следующего)` в UTC — единственные границы."""
    year, month = parse_period(period)
    start = datetime(year, month, 1, tzinfo=UTC)
    end = (
        datetime(year + 1, 1, 1, tzinfo=UTC)
        if month == 12
        else datetime(year, month + 1, 1, tzinfo=UTC)
    )
    return start, end


def periods_between(since: datetime, until: datetime) -> tuple[str, ...]:
    """Метки месяцев, которые накрывает полуюинтервал рядов `[since, until)`."""
    _require_moment(since, "since")
    _require_moment(until, "until")
    if until <= since:
        raise PartitionError(
            PARTITION_WINDOW_REVERSED,
            f"окно [{since.isoformat()}, {until.isoformat()}) пусто или перевёрнуто: набор "
            "месяцев не выводится, и «партиций не требуется» иначе неотлично от «ошибка окна»",
        )
    periods: list[str] = []
    cursor = datetime(since.year, since.month, 1, tzinfo=UTC)
    last = datetime(until.year, until.month, 1, tzinfo=UTC)
    while cursor < last:
        period = f"{cursor.year:04d}{cursor.month:02d}"
        periods.append(period)
        cursor = month_bounds(period)[1]
    periods.append(f"{last.year:04d}{last.month:02d}")
    return tuple(periods)


def _require_moment(value: object, column: str) -> None:
    if not isinstance(value, datetime):
        raise PartitionError(
            PARTITION_MOMENT_NOT_AWARE, f"{column} = {value!r}: ожидается `datetime`"
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise PartitionError(
            PARTITION_MOMENT_NOT_AWARE,
            f"{column} = {value!r}: момент без пояса. Границы партиций — `timestamptz`, и "
            "наивный момент получил бы пояс соединения: месяц партиции зависел бы от настройки "
            "сессии (TZ §2.7, §4 «общие правила»)",
        )
    if value < MIN_PARTITION_MOMENT:
        raise PartitionError(
            PARTITION_MOMENT_BEFORE_FLOOR,
            f"{column} = {value.isoformat()} раньше пола {MIN_PARTITION_MOMENT.isoformat()}:"
            " партиции раньше этого года не заводятся — тот же пол, что у "
            "`CANDLE_MOMENT_BEFORE_FLOOR` в носителе строк рядов",
        )


# --- каталог партиций ----------------------------------------------------------------------

_PARENT_SQL: Final = """
select c.oid, c.relkind
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
 where n.nspname = 'public'
   and c.relname = :parent
"""

_CHILDREN_SQL: Final = """
select c.relname::text as name,
       pg_get_expr(c.relpartbound, c.oid)::text as bounds,
       (i.inhrelid is not null) as is_child
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  left join pg_inherits i on i.inhrelid = c.oid and i.inhparent = :parent_oid
 where n.nspname = 'public'
   and c.relname like :name_pattern escape '\\'
 order by c.relname
"""

_TABLE_SQL: Final = """
select c.relname::text
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
 where n.nspname = 'public'
   and c.relname = :name
"""


def _parent_oid_and_kind(session: Session, parent: str) -> tuple[int, str]:
    """Отношение-родитель: его `oid` и `relkind` (`p` — партиционированное)."""
    row = session.execute(text(_PARENT_SQL), {"parent": parent}).first()
    if row is None:
        raise PartitionError(
            PARTITION_PARENT_NOT_PARTITIONED,
            f"отношения `{parent}` в схеме `public` нет: партиции заводятся только у него, а "
            "не у одноимённого отношения другой схемы или чужой последовательности",
        )
    return int(row[0]), str(row[1])


def _parse_bounds(bounds: str) -> tuple[datetime, datetime] | None:
    """Разобрать подпись границ партиции; `None` — если это не партиция диапазона."""
    match = _BOUND_RE.search(bounds)
    if match is None:
        return None
    try:
        start = datetime.fromisoformat(match.group("start"))
        end = datetime.fromisoformat(match.group("end"))
    except ValueError:
        return None
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return start, end


def list_partitions(session: Session, parent: str = CANDLE_RELATION) -> tuple[PartitionInfo, ...]:
    """Партиции отношения так, как их показывает каталог: имя, границы, признак ребёнка.

    Отношение-ребёнок с именем вида `candles_…`, у которого границы не разобрались или разошлись
    с меткой имени, — отказ `PARTITION_PERIOD_FORM`, а не пропуск: иначе «партиции нет» и «в схеме
    мусор, похожий на партицию» читались бы одинаково.

    Отношение с тем же именем, но **не** ребёнок, пропускается молча: так выглядит уже отцеплённая
    партиция (`relpartbound` у неё пустой), а снять её — обязанность
    `drop_detached_partition`, которая спрашивает отдельный запрос. Отличить отцеплённую партицию
    от ручной ordinary-таблицы с тем же именем каталог не может, поэтому ручная таблица всплывает
    на следующем `CREATE` отказом «already exists» (`PARTITION_DDL_UNRECOGNIZED`), а не молчанием.
    """
    require_identifier(parent, "parent")
    parent_oid, kind = _parent_oid_and_kind(session, parent)
    if kind != "p":
        raise PartitionError(
            PARTITION_PARENT_NOT_PARTITIONED,
            f"отношение `{parent}` имеет relkind = {kind!r}, а не `p`: `PARTITION OF` невозможен"
            " — это признак отношения, созданного без `postgresql_partition_by` (ревизия"
            " `0013`, `ADR-098` п. 3)",
        )
    rows = session.execute(
        text(_CHILDREN_SQL), {"parent_oid": parent_oid, "name_pattern": f"{parent}\\_%"}
    ).fetchall()
    out: list[PartitionInfo] = []
    for row in rows:
        name = str(row[0])
        raw_bounds = str(row[1] or "")
        bounds = _parse_bounds(raw_bounds)
        is_child = bool(row[2])
        if not name.startswith(PARTITION_PREFIX) or not is_child:
            continue
        period = name[len(PARTITION_PREFIX) :]
        if bounds is None:
            raise PartitionError(
                PARTITION_PERIOD_FORM,
                f"отношение `{name}` носит имя партиции `{PARTITION_PREFIX}…`, но его "
                f"`relpartbound` не разобран ({raw_bounds!r}): покрытие окна по каталогу "
                "иначе читается неверно, а такое отношение чаще всего осталось от ручных правок",
            )
        year, month = parse_period(period)
        if bounds[0].year != year or bounds[0].month != month:
            raise PartitionError(
                PARTITION_PERIOD_FORM,
                f"партиция `{name}` названа месяцем {period}, а её граница — "
                f"{bounds[0].isoformat()}: имя и `FOR VALUES` разошлись. По имени такую "
                "партицию писатель не найдёт, а по границам она накрывает ряды — держать её "
                "молча нельзя",
            )
        out.append(
            PartitionInfo(
                name=name,
                period=period,
                start=bounds[0],
                end=bounds[1],
                is_child=is_child,
            )
        )
    return tuple(out)


def _children_by_name(session: Session, parent: str) -> dict[str, PartitionInfo]:
    return {info.name: info for info in list_partitions(session, parent) if info.is_child}


def missing_periods(
    session: Session,
    *,
    since: datetime,
    until: datetime,
    parent: str = CANDLE_RELATION,
) -> tuple[str, ...]:
    """Каких месяцев окна не покрыто: пропуск предвещает `CANDLE_WRITE_NO_PARTITION`.

    Только чтение каталога — никакого DDL: функция обязана работать под ролью приложения, чтобы
    предпосылку можно было проверить перед загрузкой. Заводит партиции владелица схемы.
    """
    periods = periods_between(since, until)
    covered = {info.period for info in _children_by_name(session, parent).values()}
    return tuple(period for period in periods if period not in covered)


def ensure_partitions(
    session: Session,
    *,
    since: datetime,
    until: datetime,
    look_ahead_months: int = DEFAULT_LOOKAHEAD_MONTHS,
    parent: str = CANDLE_RELATION,
) -> tuple[PartitionCreation, ...]:
    """Завести партиции месяцев окна `[since, until)` плюс `look_ahead_months` вперёд.

    Окно выводится из моментов рядов, которые собираются писать, а не из «сегодня»: писатель
    обязан успеть принять ряд текущего месяца, не дожидаясь DDL.

    DDL и ожидаемые границы выводятся из одной метки месяца (`month_bounds`), а после DDL
    каталог перечитывается: каждая заявленная партиция обязана найтись среди детей с теми же
    границами, иначе `PARTITION_ATTACH_UNVERIFIED`.

    Транзакт не открывается и не коммитится: решение за вызывающим слоем. В PostgreSQL DDL
    транзакционен, поэтому откат снимает созданную партицию целиком — это и есть откат шага.
    """
    require_identifier(parent, "parent")
    if isinstance(look_ahead_months, bool) or not isinstance(look_ahead_months, int):
        raise PartitionError(
            PARTITION_PERIOD_FORM,
            f"look_ahead_months = {look_ahead_months!r}: ожидается целое число месяцев",
        )
    if look_ahead_months < 0:
        raise PartitionError(
            PARTITION_WINDOW_REVERSED,
            f"look_ahead_months = {look_ahead_months}: отрицательное опережение обрезает окно "
            "и прячет месяц, в который пишется текущий ряд",
        )
    periods = list(periods_between(since, until))
    cursor = month_bounds(periods[-1])[1]
    for _ in range(look_ahead_months):
        periods.append(f"{cursor.year:04d}{cursor.month:02d}")
        cursor = month_bounds(f"{cursor.year:04d}{cursor.month:02d}")[1]
    if len(periods) > MAX_PARTITION_MONTHS_PER_CALL:
        raise PartitionError(
            PARTITION_WINDOW_TOO_WIDE,
            f"окно требует {len(periods)} месяцев при потолке "
            f"{MAX_PARTITION_MONTHS_PER_CALL} за вызов: почти всегда момент пришёл из ошибочной"
            " разрядности (миллисекунды, прочитанные как секунды), а не из календаря",
        )

    parent_oid, kind = _parent_oid_and_kind(session, parent)
    if kind != "p":
        raise PartitionError(
            PARTITION_PARENT_NOT_PARTITIONED,
            f"отношение `{parent}` имеет relkind = {kind!r}, а не `p`: партиции нельзя "
            "заводить у непартиционированного отношения (ревизия `0013`, `ADR-098` п. 3)",
        )
    del parent_oid

    existing = _children_by_name(session, parent)
    pending: list[tuple[str, str, datetime, datetime]] = []
    verdicts: list[PartitionCreation] = []
    for period in periods:
        name = partition_name(period)
        start, end = month_bounds(period)
        info = existing.get(name)
        if info is not None and info.start == start and info.end == end:
            verdicts.append(
                PartitionCreation(
                    period=period, name=name, verdict=PARTITION_EXISTS, start=start, end=end
                )
            )
            continue
        pending.append((period, name, start, end))

    for period, name, start, end in pending:
        statement = (
            f'create table if not exists "public"."{name}" partition of "{parent}" '
            f"for values from ('{start.isoformat()}') to ('{end.isoformat()}')"
        )
        try:
            session.execute(text(statement))
        except DBAPIError as error:
            raise _ddl_refusal(parent, name, start, end, error) from error
        verdicts.append(
            PartitionCreation(
                period=period, name=name, verdict=PARTITION_CREATED, start=start, end=end
            )
        )

    if pending:
        after = _children_by_name(session, parent)
        for period, name, start, end in pending:
            info = after.get(name)
            if info is None:
                raise PartitionError(
                    PARTITION_ATTACH_UNVERIFIED,
                    f"партиция `{name}` месяца {period} не найдена среди детей `{parent}` после "
                    f"DDL (окно {start.isoformat()}…{end.isoformat()}): оператор сообщил об "
                    "успехе, а каталог её не показывает",
                )
            if info.start != start or info.end != end:
                raise PartitionError(
                    PARTITION_ATTACH_UNVERIFIED,
                    f"партиция `{name}` найдена, но её границы "
                    f"{info.start.isoformat()}…{info.end.isoformat()} не совпали с "
                    f"{start.isoformat()}…{end.isoformat()}: месяц перекрыт чужой партицией "
                    "или запись каталога не та",
                )

    verdicts.sort(key=lambda item: item.period)
    return tuple(verdicts)


def _ddl_refusal(
    parent: str, name: str, start: datetime, end: datetime, error: DBAPIError
) -> PartitionError:
    """Разбор отказа DDL: привилегии и «прочее» — разные причины и разные слова."""
    sqlstate = str(getattr(error.orig, "sqlstate", "") or "")
    diag = getattr(error.orig, "diag", None)
    message = str(getattr(diag, "message_default", "") or "").strip()
    if sqlstate == SQLSTATE_INSUFFICIENT_PRIVILEGE:
        return PartitionError(
            PARTITION_PRIVILEGE_DENIED,
            f"`create table … partition of {parent}` для `{name}` "
            f"({start.isoformat()}…{end.isoformat()}) отклонён кодом "
            f"{SQLSTATE_INSUFFICIENT_PRIVILEGE}: у текущей роли нет права `CREATE` на схему "
            "`public`. Партиции заводит роль-владелица схемы `tbot` — та же, что исполняет "
            "ревизии (`ADR-018`); под ролью приложения этот шаг обязан отказывать",
        )
    return PartitionError(
        PARTITION_DDL_UNRECOGNIZED,
        f"DDL партиции `{name}` месяца окна {start.isoformat()}…{end.isoformat()} отклонён "
        f"(код {sqlstate or 'неизвестен'}{f': {message}' if message else ''}): ожидались только"
        " «уже существует» и перекрытие границ; подставлять под чужой отказ слово «привилегии»"
        " нельзя (`ADR-085` п. 12)",
    )


def _rows_of_month(session: Session, start: datetime, end: datetime) -> int:
    """Число рядов месяца — запрос по модели и границам, без имени партиции в тексте SQL."""
    value = session.execute(
        select(func.count())
        .select_from(CandleRecord)
        .where(CandleRecord.ts >= start, CandleRecord.ts < end)
    ).scalar_one_or_none()
    if value is None:
        raise PartitionError(
            PARTITION_DETACH_NOT_EMPTY,
            f"число рядов месяца {start.isoformat()}…{end.isoformat()} не прочитано: снятие "
            "не состоялось, и «пусто» иначе неотлично от «не измерили»",
        )
    return int(value)


def detach_partition(session: Session, period: str) -> PartitionInfo:
    """Отцепить партицию месяца — законный путь ретенции `TZ` §4.12 (`DETACH`, не `DELETE`).

    Отказывает, пока партиция содержит ряды: detach без выгрузки потерял бы данные, а §4.12
    требует сначала выгрузить месяц в архив. До замера числа рядов не трогается ничего.
    """
    name = partition_name(period)
    children = _children_by_name(session, CANDLE_RELATION)
    info = children.get(name)
    if info is None:
        raise PartitionError(
            PARTITION_DETACH_UNKNOWN_PERIOD,
            f"партиции `{name}` среди детей `{CANDLE_RELATION}` нет: отцеплять нечего, и "
            "«отцепили» иначе неотлично от «её уже отцепили или никогда не заводили»",
        )
    rows = _rows_of_month(session, info.start, info.end)
    if rows:
        raise PartitionError(
            PARTITION_DETACH_NOT_EMPTY,
            f"партиция `{name}` содержит {rows} рядов: §4.12 требует сначала выгрузить месяц "
            "в архив и только потом `DETACH`; снятие с рядами потеряло бы их вместе с "
            "отношением",
        )
    try:
        session.execute(text(f'alter table "{CANDLE_RELATION}" detach partition "public"."{name}"'))
    except DBAPIError as error:
        raise _ddl_refusal(CANDLE_RELATION, name, info.start, info.end, error) from error
    if name in _children_by_name(session, CANDLE_RELATION):
        raise PartitionError(
            PARTITION_DETACH_UNVERIFIED,
            f"партиция `{name}` осталась среди детей `{CANDLE_RELATION}` после `DETACH`: "
            "оператор сообщил об успехе, а каталог показывает прежнее состояние",
        )
    return replace(info, is_child=False, rows=0)


def drop_detached_partition(session: Session, period: str) -> str:
    """Снять уже отцеплённую партицию — второй шаг ретенции, после выгрузки месяца.

    Отказывает, если отношение всё ещё ребёнок `candles`: `DROP` активной партиции убрал бы
    месяц из живого отношения — ровно то, что §4.12 запрещает делать с данными.
    """
    name = partition_name(period)
    if name in _children_by_name(session, CANDLE_RELATION):
        raise PartitionError(
            PARTITION_DROP_NOT_DETACHED,
            f"`{name}` всё ещё партиция `{CANDLE_RELATION}`: сначала `DETACH` и выгрузка "
            "месяца, затем снятие; `DROP` живой партиции потерял бы месяц рядов без архива "
            "(TZ §4.12)",
        )
    if session.execute(text(_TABLE_SQL), {"name": name}).first() is None:
        raise PartitionError(
            PARTITION_DETACH_UNKNOWN_PERIOD,
            f"отцеплённой таблицы `{name}` в схеме `public` нет: снимать нечего — она могла "
            "быть снята раньше или никогда не создавалась",
        )
    start, end = month_bounds(period)
    try:
        session.execute(text(f'drop table "public"."{name}"'))
    except DBAPIError as error:
        raise _ddl_refusal(CANDLE_RELATION, name, start, end, error) from error
    if session.execute(text(_TABLE_SQL), {"name": name}).first() is not None:
        raise PartitionError(
            PARTITION_DROP_UNVERIFIED,
            f"таблица `{name}` осталась в каталоге после `DROP TABLE`: оператор сообщил об "
            "успехе, а каталог её показывает",
        )
    return name
