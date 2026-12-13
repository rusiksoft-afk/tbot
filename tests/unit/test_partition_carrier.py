"""Носитель партиций `candles` — оффлайн-половина: грамматика имён, каталог, DDL, два счёта.

Срез `R1` задачи `T-204` (`ADR-098` п. 6). Каталогу PostgreSQL подставлен вымысел: проверяется
**вывод границ, разбор каталога и порядок шагов**, а не поведение базы — живая половина держит
`tests/integration/test_candles_db.py` в job`е `миграции`.

Что держат эти проверки:

- месяц — единственная единица партиции: `period_of`/`month_bounds`/`partition_name` выводят имя,
  границы и ожидаемую подпись каталога **из одной метки**; второго способа задать границы нет;
- метка месяца и имя отношения проходят закрытые грамматики до подстановки в DDL (`fullmatch`):
  `20261`, `202613`, `candles; drop table users`, `Candles_202612` — отказ;
- родитель обязан быть партиционированным (`relkind = 'p'`): у ordinary-таблицы `PARTITION OF`
  невозможен, и это признак того, что ревизия `0013` неApplied;
- после DDL каталог перечитывается, и каждая заявленная партиция обязана найтись среди детей **с
  ожидаемыми границами** иначе `PARTITION_ATTACH_UNVERIFIED`, а не зелёный отчёт;
- ретенция — `DETACH` и только потом снятие таблицы (`TZ` §4.12: «никогда не `DELETE`
  партициями»): в слое нет ни одного `DELETE`, detach с рядами отказывает **до** любого DDL и
  называет число рядов, а `DROP` ребёнка активного отношения отказывает;
- отсутствующее право `CREATE` опознаётся кодом `42501` своим словом (`ADR-018`), а любое другое
  нарушение DDL — словом «не распознано», а не «привилегии»;
- окно ряда и опережение ограничены: `MAX_PARTITION_MONTHS_PER_CALL` измерен на самой границе.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast

import pytest
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.storage import partitions as carrier
from packages.storage.partitions import (
    MAX_PARTITION_MONTHS_PER_CALL,
    MIN_PARTITION_MOMENT,
    SQLSTATE_INSUFFICIENT_PRIVILEGE,
    PartitionError,
)

MOMENT: Final = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
JANUARY: Final = datetime(2027, 1, 20, 8, 30, tzinfo=UTC)

CARRIER_SOURCE: Final = Path(carrier.__file__).read_text(encoding="utf-8")
TEST_SOURCE: Final = Path(__file__).read_text(encoding="utf-8")


def as_session(подмена: object) -> Session:
    """Подмена сеанса передаётся носителю как `Session`: тип держит границу, а не заглушку.

    `cast`, а не подавление типов комментарием: подавление добавилось бы в реестр подавлений проекта
    (`scripts/count_suppressions.py`, база 19, job `quality / suppress-growth`), а `cast` остаётся
    видимым утверждением в одном месте файла — тот же приём, что `as_session` в
    `tests/unit/test_strategy_tape_store.py`.
    """
    return cast("Session", подмена)


def pg_bounds(period: str) -> str:
    """Подпись границ ровно в том написании, как её отдаёт `pg_get_expr(relpartbound)` в 16-й."""
    start, end = carrier.month_bounds(period)
    return f"FOR VALUES FROM ('{start:%Y-%m-%d %H:%M:%S}+00') " f"TO ('{end:%Y-%m-%d %H:%M:%S}+00')"


class _OrigError(Exception):
    def __init__(self, sqlstate: str, message: str) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(message_default=message, constraint_name="")


def db_error(sqlstate: str, message: str) -> DatabaseError:
    return DatabaseError("ddl", {}, _OrigError(sqlstate, message))


class _Result:
    def __init__(self, rows: tuple[object, ...] = (), scalar: object = None) -> None:
        self._rows = rows
        self._scalar = scalar

    def first(self) -> object:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> tuple[object, ...]:
        return self._rows

    def scalar_one_or_none(self) -> object:
        return self._scalar


class _Catalog:
    """Вымышленный каталог `public`: родитель, дети с подписями границ, отдельные таблицы, счёт рядов.

    Каталог мутируется только самими операторами носителя: так проверка видит и «оператор сообщил
    об успехе, а каталог не изменился» — ровно тот отказ, ради которого заведён второй счёт.
    """

    def __init__(
        self,
        *,
        parent_kind: str = "p",
        children: dict[str, str] | None = None,
        tables: tuple[str, ...] = (),
        rows: int = 0,
        ddl_error: DatabaseError | None = None,
        ddl_effect: str = "attach",
        extra_rows: tuple[tuple[str, str, bool], ...] = (),
    ) -> None:
        self.parent_kind = parent_kind
        self.extra_rows = extra_rows
        self.children = dict(children or {})
        self.tables = set(tables)
        self.rows = rows
        self.ddl_error = ddl_error
        self.ddl_effect = ddl_effect
        self.kinds: list[str] = []
        self.texts: list[str] = []

    @property
    def ddl_texts(self) -> tuple[str, ...]:
        return tuple(
            text for kind, text in zip(self.kinds, self.texts, strict=True) if kind == "ddl"
        )

    def execute(self, statement: ClauseElement, params: Mapping[str, Any] | None = None) -> _Result:
        text = " ".join(str(statement).split())
        lowered = text.lower()
        values = dict(params or {})
        if lowered.startswith(("create table", "alter table", "drop table")):
            kind = "ddl"
        elif "relpartbound" in lowered:
            kind = "children"
        elif "relkind" in lowered:
            kind = "parent"
        elif "count(" in lowered:
            kind = "count"
        elif "c.relname = :name" in lowered:
            kind = "table"
        else:
            kind = "прочее"
        self.kinds.append(kind)
        self.texts.append(text)

        if kind == "parent":
            if self.parent_kind == "absent" or str(values.get("parent")) != "candles":
                return _Result()
            return _Result(((700, self.parent_kind),))
        if kind == "children":
            детей = [(name, self.children[name], True) for name in sorted(self.children)]
            return _Result(tuple(детей) + self.extra_rows)
        if kind == "table":
            name = str(values.get("name"))
            return _Result(((name,),)) if name in self.tables else _Result()
        if kind == "count":
            return _Result(scalar=self.rows)
        # ddl
        if self.ddl_error is not None:
            raise self.ddl_error
        self._apply_ddl(text)
        return _Result()

    def _apply_ddl(self, text: str) -> None:
        lowered = text.lower()
        имена = re.findall(r'"([a-z0-9_]+)"', lowered)
        name = next((item for item in имена if item.startswith(carrier.PARTITION_PREFIX)), "")
        if lowered.startswith("create table"):
            if self.ddl_effect == "attach":
                period = name.removeprefix(carrier.PARTITION_PREFIX)
                self.children[name] = pg_bounds(period)
            elif self.ddl_effect == "wrong_bounds":
                # Месяц назван правильно, а накрыт им не весь месяц. `create table if not exists`
                # такого не замечает — ловит только перечитывание каталога (второй счёт).
                начало, _ = carrier.month_bounds(name.removeprefix(carrier.PARTITION_PREFIX))
                конец = начало + timedelta(days=30)
                self.children[name] = (
                    f"FOR VALUES FROM ('{начало:%Y-%m-%d %H:%M:%S}+00') "
                    f"TO ('{конец:%Y-%m-%d %H:%M:%S}+00')"
                )
            # "silent": каталог не меняется — оператор «успешен», но партиции нет
        elif lowered.startswith("alter table") and "detach partition" in lowered:
            self.children.pop(name, None)
            self.tables.add(name)
        elif lowered.startswith("drop table"):
            self.children.pop(name, None)
            self.tables.discard(name)


# --- грамматика имён и границ ---------------------------------------------------------------


def test_метка_и_границы_выводятся_из_одного_момента() -> None:
    assert carrier.period_of(MOMENT) == "202612"
    assert carrier.period_of(JANUARY) == "202701"
    assert carrier.partition_name("202612") == "candles_202612"
    начало, конец = carrier.month_bounds("202612")
    assert начало == datetime(2026, 12, 1, tzinfo=UTC)
    assert конец == datetime(2027, 1, 1, tzinfo=UTC)
    assert (
        конец.utcoffset() == начало.utcoffset() == __import__("datetime").timedelta(0)
    ), "границы без пояса: база подставила бы пояс сессии, и месяц партиции зависел бы от настроек"


def test_декабрь_переходит_в_следующий_год_а_не_в_месяц_ноль() -> None:
    начало, конец = carrier.month_bounds("202612")
    assert конец.year == 2027
    assert конец.month == 1
    assert carrier.month_bounds("202712")[1] == datetime(2028, 1, 1, tzinfo=UTC)
    assert carrier.period_of(datetime(2027, 12, 31, 23, 59, tzinfo=UTC)) == "202712"


@pytest.mark.parametrize(
    "метка", ["20261", "2026123", "202613", "202600", "abc123", "", "20 261", None]
)
def test_метка_месяца_разбирается_только_шестью_цифрами(метка: object) -> None:
    with pytest.raises(PartitionError) as caught:
        carrier.parse_period(метка)
    assert caught.value.reason == carrier.PARTITION_PERIOD_FORM


@pytest.mark.parametrize("метка", ["20261", "2026123", "202613", "202600", "abc123", ""])
def test_имя_партиции_не_строится_без_разбора_метки(метка: str) -> None:
    with pytest.raises(PartitionError) as caught:
        carrier.partition_name(метка)
    assert (
        caught.value.reason == carrier.PARTITION_PERIOD_FORM
    ), "имя партиции строилось бы без разбора метки: в DDL ушло бы чужое отношение"


@pytest.mark.parametrize(
    "имя",
    [
        "candles; drop table users",
        "Candles_202612",
        "candles 202612",
        "candles_202612;--",
        "public.candles_202612",
        'candles_2026_12"',
        "",
        None,
        "a" * 64,
    ],
)
def test_имя_отношения_проходит_грамматику_до_подстановки_в_ddl(имя: object) -> None:
    with pytest.raises(PartitionError) as caught:
        carrier.require_identifier(имя, "parent")
    assert caught.value.reason == carrier.PARTITION_IDENTIFIER_FORM
    assert carrier.require_identifier("candles", "parent") == "candles"


def test_окно_рядов_накрывает_месяцы_без_разрывов_и_без_лишних() -> None:
    assert carrier.periods_between(datetime(2026, 12, 5, tzinfo=UTC), JANUARY) == (
        "202612",
        "202701",
    )
    assert carrier.periods_between(
        datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 31, 23, 59, tzinfo=UTC)
    ) == ("202612",)
    длинное = carrier.periods_between(MIN_PARTITION_MOMENT, MOMENT)
    assert длинное[0] == "199001"
    assert длинное[-1] == "202612"
    assert len(длинное) == (2026 - 1990) * 12 + 12, (
        "месяцы считаются не из календаря: пропущенный месяц — это дыра покрытия, а лишний — пустое"
        " отношение"
    )


def test_окно_рядов_и_границы_месяцев_сверяются_вторым_счётом() -> None:
    """Каждая метка окна обязана совпасть с месяцем, который дают её собственные границы."""
    for период in carrier.periods_between(datetime(2026, 11, 30, tzinfo=UTC), JANUARY):
        начало, конец = carrier.month_bounds(период)
        assert carrier.period_of(начало) == период
        assert (
            carrier.period_of(end_минус_шаг(конец)) == период
        ), "конец полуинтервала попадает в тот же месяц: партиция накрывала бы два месяца"


def end_минус_шаг(moment: datetime) -> datetime:
    from datetime import timedelta

    return moment - timedelta(microseconds=1)


@pytest.mark.parametrize(
    ("since", "until", "слово"),
    [
        (JANUARY, MOMENT, carrier.PARTITION_WINDOW_REVERSED),
        (MOMENT, MOMENT, carrier.PARTITION_WINDOW_REVERSED),
        (datetime.fromisoformat("2026-12-14T12:00:00"), MOMENT, carrier.PARTITION_MOMENT_NOT_AWARE),
        (datetime(1989, 12, 31, tzinfo=UTC), MOMENT, carrier.PARTITION_MOMENT_BEFORE_FLOOR),
    ],
)
def test_окно_отказывается_до_всякой_работы_с_каталогом(
    since: datetime, until: datetime, слово: str
) -> None:
    каталог = _Catalog()
    with pytest.raises(PartitionError) as caught:
        carrier.periods_between(since, until)
    assert caught.value.reason == слово
    with pytest.raises(PartitionError) as caught:
        carrier.ensure_partitions(
            as_session(каталог),
            since=since,
            until=until,
        )
    assert caught.value.reason == слово
    assert каталог.kinds == [], "отказ окна обязан происходить до чтения каталога и до DDL"


def test_пол_момента_общий_с_носителем_строк_и_не_дублируется() -> None:
    tree = ast.parse(CARRIER_SOURCE)
    имена = sorted(
        {
            target.id
            for node in ast.walk(tree)
            for target in assign_targets(node)
            if isinstance(target, ast.Name) and target.id == "MIN_PARTITION_MOMENT"
        }
    )
    assert имена == [
        "MIN_PARTITION_MOMENT"
    ], "у носителя партиций не может быть своего пола момента"
    assert datetime(1990, 1, 1, tzinfo=UTC) == MIN_PARTITION_MOMENT


# --- каталог ------------------------------------------------------------------


def test_каталог_показывает_имена_метки_границы_и_признак_ребёнка() -> None:
    каталог = _Catalog(
        children={"candles_202612": pg_bounds("202612"), "candles_202701": pg_bounds("202701")}
    )
    части = carrier.list_partitions(as_session(каталог))
    assert tuple(item.name for item in части) == ("candles_202612", "candles_202701")
    assert tuple(item.period for item in части) == ("202612", "202701")
    assert all(item.is_child for item in части)
    assert all(
        item.rows is None for item in части
    ), "обзор каталога платит числом строк за каждую партицию: список обязан быть дешёвым"
    assert каталог.kinds == ["parent", "children"]


def test_родитель_без_партиционирования_отказывается_своим_словом() -> None:
    """`relkind = 'r'` — отношение создано без `postgresql_partition_by` (ревизия `0013`)."""
    for вид in ("r", "i", "v", "absent"):
        каталог = _Catalog(parent_kind=вид)
        with pytest.raises(PartitionError) as caught:
            carrier.list_partitions(as_session(каталог))
        assert caught.value.reason == carrier.PARTITION_PARENT_NOT_PARTITIONED
        assert каталог.kinds == ["parent"], "чтение детей после отказа родителя — лишнее обращение"


def test_отношение_с_именем_партиции_и_неразобранными_границами_это_находка() -> None:
    """`candles_…` без `FOR VALUES` — не «партиции нет», а сломанный каталог."""
    каталог = _Catalog(children={"candles_202612": ""})
    with pytest.raises(PartitionError) as caught:
        carrier.list_partitions(as_session(каталог))
    assert caught.value.reason == carrier.PARTITION_PERIOD_FORM
    assert "candles_202612" in caught.value.detail


def test_имя_партиции_и_её_границы_обязаны_совпасть() -> None:
    """Партиция `candles_202612` с границей января 2026 — отказ, а не «ещё одна партиция»."""
    каталог = _Catalog(children={"candles_202612": pg_bounds("202601")})
    with pytest.raises(PartitionError) as caught:
        carrier.list_partitions(as_session(каталог))
    assert caught.value.reason == carrier.PARTITION_PERIOD_FORM
    assert "202612" in caught.value.detail, "отказ обязан назвать метку имени"
    assert (
        "2026-01" in caught.value.detail
    ), "отказ обязан назвать фактическую границу: иначе причину не найти"


def test_отношение_с_именем_партиции_но_не_ребёнок_в_покрытие_не_входит() -> None:
    """Так выглядит уже отцеплённая партиция: `relpartbound` пустой, `pg_inherits` молчит.

    Молчание — осознанная граница: отличить отцеплённую партицию от ручной ordinary-таблицы с тем
    же именем каталог не может. Ручная таблица всплывает на следующем `CREATE` отказом
    «already exists» (`PARTITION_DDL_UNRECOGNIZED`), а не тихим «покрыто».
    """
    каталог = _Catalog(extra_rows=(("candles_202612", "", False), ("candles_archive", "", False)))
    assert carrier.list_partitions(as_session(каталог)) == ()
    with pytest.raises(PartitionError) as caught:
        carrier.ensure_partitions(
            as_session(
                _Catalog(
                    extra_rows=(("candles_202612", "", False),),
                    ddl_error=db_error("42P07", 'relation "candles_202612" already exists'),
                )
            ),
            since=MOMENT,
            until=JANUARY,
            look_ahead_months=0,
        )
    assert (
        caught.value.reason == carrier.PARTITION_DDL_UNRECOGNIZED
    ), "обычная таблица с именем партиции обязана всплыть отказом DDL, а не «покрыто»"


def test_непокрытое_окно_называется_до_загрузки_и_без_ddl() -> None:
    """`missing_periods` работает под ролью приложения: только чтение каталога (`ADR-018`)."""
    каталог = _Catalog(children={"candles_202612": pg_bounds("202612")})
    пропуски = carrier.missing_periods(
        as_session(каталог),
        since=datetime(2026, 12, 20, tzinfo=UTC),
        until=datetime(2027, 3, 1, tzinfo=UTC),
    )
    assert пропуски == ("202701", "202702", "202703")
    assert каталог.ddl_texts == (), "предпосылка не имеет права исполнять DDL"
    assert (
        carrier.missing_periods(
            as_session(_Catalog(children={"candles_202612": pg_bounds("202612")})),
            since=datetime(2026, 12, 1, tzinfo=UTC),
            until=datetime(2026, 12, 31, tzinfo=UTC),
        )
        == ()
    )


# --- заведение партиций ----------------------------------------------------------------------


def test_создаются_только_пропущенные_месяцы_а_существующие_называются_существующими() -> None:
    каталог = _Catalog(children={"candles_202612": pg_bounds("202612")})
    итог = carrier.ensure_partitions(
        as_session(каталог),
        since=datetime(2026, 12, 20, tzinfo=UTC),
        until=datetime(2027, 2, 1, tzinfo=UTC),
        look_ahead_months=0,
    )
    assert [(item.period, item.verdict) for item in итог] == [
        ("202612", carrier.PARTITION_EXISTS),
        ("202701", carrier.PARTITION_CREATED),
        ("202702", carrier.PARTITION_CREATED),
    ]
    assert len(каталог.ddl_texts) == 2, "DDL исполняется только для пропущенных месяцев"
    assert каталог.kinds[-1] == "children", (
        "после DDL каталог обязан быть перечитан: второй счёт — единственное доказательство, что "
        "оператор не «успешно не состоялся»"
    )


def test_ddl_держит_ровно_те_границы_что_выводит_слой() -> None:
    каталог = _Catalog()
    carrier.ensure_partitions(
        as_session(каталог),
        since=datetime(2026, 12, 20, tzinfo=UTC),
        until=datetime(2027, 1, 5, tzinfo=UTC),
        look_ahead_months=0,
    )
    месяцы = dict(ddl_parts(text) for text in каталог.ddl_texts)
    assert месяцы == {
        "candles_202612": carrier.month_bounds("202612"),
        "candles_202701": carrier.month_bounds("202701"),
    }, "DDL разошёлся с границами, которые читает каталог: второй счёт сверял бы не то, что создали"


def test_опережение_добавляет_три_месяца_вперёд_и_не_трогает_прошлое() -> None:
    """Опережение по умолчанию — **три** месяца: число предписано `TZ` §4.12, а не выбрано срезом.

    Проверка держит и состав месяцев, и конец хвоста: снятое опережение дало бы партицию только
    на месяц ряда, и писатель обязан был бы дождаться DDL в полночь первого числа.
    """
    assert carrier.DEFAULT_LOOKAHEAD_MONTHS == 3, (
        "`TZ` §4.12 предписывает `ensure_partitions` создавать партиции «3 месяца вперёд»; "
        "менять число можно только вместе с правкой ТЗ заказчиком"
    )
    каталог = _Catalog()
    итог = carrier.ensure_partitions(
        as_session(каталог),
        since=datetime(2026, 12, 20, tzinfo=UTC),
        until=datetime(2026, 12, 28, tzinfo=UTC),
        look_ahead_months=carrier.DEFAULT_LOOKAHEAD_MONTHS,
    )
    assert tuple(item.period for item in итог) == ("202612", "202701", "202702", "202703")
    assert итог[-1].start == datetime(2027, 3, 1, tzinfo=UTC)
    assert итог[-1].end == datetime(2027, 4, 1, tzinfo=UTC)


def test_граница_числа_месяцев_за_один_вызов_измерена_на_самой_границе() -> None:
    """`MAX_PARTITION_MONTHS_PER_CALL`: на единицу меньше — законно, на границе — отказ."""
    потолок = MAX_PARTITION_MONTHS_PER_CALL
    since = MIN_PARTITION_MOMENT
    законно = carrier.ensure_partitions(
        as_session(_Catalog()),
        since=since,
        until=_сдвинуть(since, потолок - 1),
        look_ahead_months=0,
    )
    assert len(законно) == потолок
    with pytest.raises(PartitionError) as caught:
        carrier.ensure_partitions(
            as_session(_Catalog()),
            since=since,
            until=_сдвинуть(since, потолок),
            look_ahead_months=0,
        )
    assert caught.value.reason == carrier.PARTITION_WINDOW_TOO_WIDE
    assert str(потолок) in caught.value.detail, "отказ обязан назвать потолок: без него не понять"


def _сдвинуть(moment: datetime, месяцев: int) -> datetime:
    """Момент через `месяцев` месяцев (граница окна, а не произвольный сдвиг)."""
    период = carrier.period_of(moment)
    год, месяц = carrier.parse_period(период)
    всего = (месяц - 1) + месяцев
    return carrier.month_bounds(f"{год + всего // 12:04d}{всего % 12 + 1:02d}")[0]


def test_отрицательное_опережение_и_не_число_отказывают_до_чтения_каталога() -> None:
    for значение in (-1, "2", 1.5, True):
        каталог = _Catalog()
        with pytest.raises(PartitionError) as caught:
            carrier.ensure_partitions(
                as_session(каталог),
                since=MOMENT,
                until=JANUARY,
                look_ahead_months=cast("int", значение),
            )
        assert caught.value.reason in (
            carrier.PARTITION_WINDOW_REVERSED,
            carrier.PARTITION_PERIOD_FORM,
        )
        assert каталог.kinds == []


def test_оператор_успешен_а_каталог_партиции_не_показывает_второй_счёт_красен() -> None:
    каталог = _Catalog(ddl_effect="silent")
    with pytest.raises(PartitionError) as caught:
        carrier.ensure_partitions(
            as_session(каталог),
            since=MOMENT,
            until=JANUARY,
            look_ahead_months=0,
        )
    assert caught.value.reason == carrier.PARTITION_ATTACH_UNVERIFIED
    assert "candles_202612" in caught.value.detail


def test_партиция_найдена_но_с_чужими_границами_второй_счёт_красен() -> None:
    каталог = _Catalog(ddl_effect="wrong_bounds")
    with pytest.raises(PartitionError) as caught:
        carrier.ensure_partitions(
            as_session(каталог),
            since=MOMENT,
            until=JANUARY,
            look_ahead_months=0,
        )
    assert caught.value.reason == carrier.PARTITION_ATTACH_UNVERIFIED
    assert "2026-12-31" in caught.value.detail, (
        "отказ обязан назвать фактические границы: месяц перекрыт чужой партицией, а `create"
        " table if not exists` этого не заметил"
    )


def test_отказ_привилегий_называется_своим_словом_и_зовёт_роль_владельца() -> None:
    каталог = _Catalog(
        ddl_error=db_error(SQLSTATE_INSUFFICIENT_PRIVILEGE, 'must be owner of table "candles"')
    )
    with pytest.raises(PartitionError) as caught:
        carrier.ensure_partitions(
            as_session(каталог),
            since=MOMENT,
            until=JANUARY,
            look_ahead_months=0,
        )
    assert caught.value.reason == carrier.PARTITION_PRIVILEGE_DENIED
    assert "ADR-018" in caught.value.detail, "отказ обязан назвать основание прав"
    assert (
        "tbot" in caught.value.detail
    ), "отказ обязан назвать, какой ролью заводить партиции: у роли приложения `CREATE` отозван"
    assert SQLSTATE_INSUFFICIENT_PRIVILEGE == "42501"


def test_иной_отказ_ddl_не_называется_привилегиями() -> None:
    """Порядок ветвей заперт: чужой код — «не распознано» (`ADR-085` п. 12)."""
    for код, фраза in [
        ("42P07", 'relation "candles_202612" already exists'),
        ("23505", 'overlap with partition "candles_202611"'),
        ("", "база ничего не сказала"),
    ]:
        каталог = _Catalog(ddl_error=db_error(код, фраза))
        with pytest.raises(PartitionError) as caught:
            carrier.ensure_partitions(
                as_session(каталог),
                since=MOMENT,
                until=JANUARY,
                look_ahead_months=0,
            )
        assert caught.value.reason == carrier.PARTITION_DDL_UNRECOGNIZED
        assert "privileg" not in caught.value.detail.lower()


# --- ретенция: DETACH и только потом DROP ----------------------------------------------------


def test_непустая_партиция_не_отцепляется_и_число_рядов_названо() -> None:
    каталог = _Catalog(children={"candles_202612": pg_bounds("202612")}, rows=12_345)
    with pytest.raises(PartitionError) as caught:
        carrier.detach_partition(
            as_session(каталог),
            "202612",
        )
    assert caught.value.reason == carrier.PARTITION_DETACH_NOT_EMPTY
    assert "12345" in caught.value.detail, "§4.12: отказ обязан назвать, сколько рядов мешает"
    assert каталог.ddl_texts == (), "до замера рядов не трогается ничего"
    assert "candles_202612" in каталог.children


def test_пустую_партицию_отцепляют_и_перепроверяют_каталог() -> None:
    каталог = _Catalog(children={"candles_202612": pg_bounds("202612")}, rows=0)
    итог = carrier.detach_partition(as_session(каталог), "202612")
    assert итог.is_child is False
    assert итог.rows == 0
    assert "candles_202612" in каталог.tables
    assert "candles_202612" not in каталог.children
    assert ddl_texts_lower(каталог) == [
        'alter table "candles" detach partition "public"."candles_202612"'
    ]
    assert каталог.kinds[-1] == "children", "после `DETACH` каталог перечитывается вторым счётом"


def ddl_texts_lower(каталог: _Catalog) -> list[str]:
    return [text.lower() for text in каталог.ddl_texts]


def ddl_parts(text: str) -> tuple[str, tuple[datetime, datetime]]:
    """Имя и оба момента из `FOR VALUES FROM (…) TO (…)` — разобранное, а не текстовое сравнение."""
    lowered = text.lower()
    имя = re.search(r'"(candles_\d{6})"', lowered)
    границы = re.findall(r"\('([^\']+)'\)", lowered)
    assert имя is not None, text
    assert len(границы) == 2, text
    return имя.group(1), (datetime.fromisoformat(границы[0]), datetime.fromisoformat(границы[1]))


def assign_targets(node: ast.AST) -> list[ast.expr]:
    """У `Assign` целей список, у `AnnAssign` — одна: обход обязан различать эти формы."""
    if isinstance(node, ast.Assign):
        return list(node.targets)
    if isinstance(node, ast.AnnAssign):
        return [node.target]
    return []


def test_отцепить_несуществующую_партицию_нельзя_и_это_отдельное_слово() -> None:
    каталог = _Catalog(children={"candles_202612": pg_bounds("202612")})
    with pytest.raises(PartitionError) as caught:
        carrier.detach_partition(as_session(каталог), "203001")
    assert caught.value.reason == carrier.PARTITION_DETACH_UNKNOWN_PERIOD
    assert (
        каталог.kinds[-1] != "count"
    ), "число рядов запрашивается только у найденной партиции: иначе отказ без причины"


def test_отцепление_сообщили_а_каталог_прежний_второй_счёт_красен() -> None:
    class _Silent(_Catalog):
        def _apply_ddl(self, text: str) -> None:  # оператор «успешен», каталог прежний
            if text.lower().startswith("drop table"):
                super()._apply_ddl(text)

    каталог = _Silent(children={"candles_202612": pg_bounds("202612")}, rows=0)
    with pytest.raises(PartitionError) as caught:
        carrier.detach_partition(as_session(каталог), "202612")
    assert caught.value.reason == carrier.PARTITION_DETACH_UNVERIFIED


def test_снять_активную_партицию_нельзя_даже_по_имени_месяца() -> None:
    """`DROP` ребёнка живого отношения потерял бы месяц без архива (§4.12)."""
    каталог = _Catalog(children={"candles_202612": pg_bounds("202612")}, tables=("candles_202612",))
    with pytest.raises(PartitionError) as caught:
        carrier.drop_detached_partition(as_session(каталог), "202612")
    assert caught.value.reason == carrier.PARTITION_DROP_NOT_DETACHED
    assert каталог.ddl_texts == ()


def test_отцеплённую_таблицу_снимают_и_перепроверяют_каталог() -> None:
    каталог = _Catalog(children={}, tables=("candles_202612",))
    assert carrier.drop_detached_partition(as_session(каталог), "202612") == "candles_202612"
    assert "candles_202612" not in каталог.tables
    assert ddl_texts_lower(каталог) == ['drop table "public"."candles_202612"']


def test_снятия_нет_если_отношения_уже_нет_или_оно_осталось() -> None:
    каталог = _Catalog(children={}, tables=())
    with pytest.raises(PartitionError) as caught:
        carrier.drop_detached_partition(as_session(каталог), "202612")
    assert caught.value.reason == carrier.PARTITION_DETACH_UNKNOWN_PERIOD

    class _Stubborn(_Catalog):
        def _apply_ddl(self, text: str) -> None:
            if not text.lower().startswith("drop table"):
                super()._apply_ddl(text)

    упрямый = _Stubborn(children={}, tables=("candles_202612",))
    with pytest.raises(PartitionError) as caught:
        carrier.drop_detached_partition(as_session(упрямый), "202612")
    assert caught.value.reason == carrier.PARTITION_DROP_UNVERIFIED


# --- границы слоя ---------------------------------------------------------------------------


def test_в_слое_нет_delete_и_нет_обещания_привилегий() -> None:
    """§4.12: ряды старше срока удаляются партициями, никогда не `DELETE` партициями.

    Разбор дерева: ни одна строковая константа носителя не начинается с `delete`, и `delete` не
    встречается среди исполняемых операторов. Проверка привилегий — только факт отказа базы
    (`PARTITION_PRIVILEGE_DENIED`), второго источника истины о правах нет.
    """
    tree = ast.parse(CARRIER_SOURCE)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert not re.match(
                r"\s*delete\b", node.value, re.IGNORECASE
            ), f"в носителе партиций появился DELETE: {node.value[:40]!r}"
    тексты = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    assert not any("has_table_privilege" in text or "pg_has_role" in text for text in тексты), (
        "появилась предварительная проверка роли: второй источник истины разошёлся бы с"
        " `deploy/postgres/roles.sql`"
    )
    assert (
        "information_schema" not in CARRIER_SOURCE
    ), "каталог прав читается через `information_schema`: он не совпадает с фактом отказа базы"


def test_закрытые_перечни_причин_и_вердиктов_полны_и_используются() -> None:
    """Каждое слово отказа выставляется хотя бы одной ветвью носителя, и каждый вердикт достижим."""
    tree = ast.parse(CARRIER_SOURCE)
    слова = set(carrier.PARTITION_REFUSALS)
    поднимаемые = {
        node.args[0].id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and getattr(node.func, "id", "") == "PartitionError"
        and node.args
        and isinstance(node.args[0], ast.Name)
    }
    мёртвые = sorted(слова - поднимаемые)
    assert not мёртвые, f"это слово не выставляет ни одна ветвь: {мёртвые}"
    имена_вердиктов: set[str] = set()
    for node in ast.walk(tree):
        имена_вердиктов.update(
            target.id
            for target in assign_targets(node)
            if isinstance(target, ast.Name) and target.id.startswith("PARTITION_")
        )
    assert set(carrier.PARTITION_VERDICTS) <= имена_вердиктов


def test_тесты_этого_файла_обращаются_ко_всем_словам_отказа() -> None:
    """Каждое слово закрытого перечня названо поведением, а не только константой носителя."""
    неназванные = sorted(word for word in carrier.PARTITION_REFUSALS if word not in TEST_SOURCE)
    assert not неназванные, f"это слово не названо ни одной проверкой: {неназванные}"


def test_слой_не_зависит_от_ревизии_и_не_управляет_процессами() -> None:
    """Форма отношения — зона ревизии Alembic, права — зона `deploy/postgres/roles.sql`.

    Разбор импортов дерева: у носителя партиций нет `subprocess`, `alembic`, `os` и `sessionmaker`
    — он работает с той сессией, которую дал вызывающий слой, и с той ролью, под которой его
    запустили. Второй источник истины о правах (проверка роли) закрыт отдельной проверкой выше.
    """
    tree = ast.parse(CARRIER_SOURCE)
    импорты: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            импорты.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            импорты.add(node.module.split(".")[0])
    дозволенные = {"__future__", "re", "dataclasses", "datetime", "typing", "sqlalchemy"}
    посторонние = sorted(импорты - дозволенные - {"packages"})
    assert not посторонние, f"у носителя партиций появилась чужая зависимость: {посторонние}"
    assert "subprocess" not in импорты
    assert "os" not in импорты
    верхнего_уровня = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "sqlalchemy"
        for alias in node.names
    }
    assert (
        "sessionmaker" not in верхнего_уровня
    ), "носитель партиций открывает собственное соединение: роль и транзакт решает вызывающий слой"
    assert "create_engine" not in верхнего_уровня
