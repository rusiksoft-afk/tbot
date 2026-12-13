"""Свечи, партиции по месяцам и повторная доставка на живой базе (`T-204` срез `R1`, `ADR-098`).

Оффлайновые половинки — `tests/unit/test_candle_rows.py` (проверка ряда до обращения к базе),
`tests/unit/test_candles_store.py` (какой оператор уходит в базу и как читается отказ) и
`tests/unit/test_partition_carrier.py` (носитель партиций на подставном каталоге: границы,
вердикты, отказ DDL). Здесь проверяется ровно то, что держит база, а не код приложения:

* **цены — `numeric(20,8)`, а не `double precision`** (`REQ-storage-02`): тип, точность и масштаб
  читаются из `information_schema.columns`, и ни одной вещественной колонки в отношении нет —
  оффлайн этот факт разбирает DDL ревизии, а живая половина сверяет то, что реально создало `upgrade head`;
* **родитель разложен по `ts`, а ключ партиции входит в ключ строки** — `relkind = 'p'`,
  `pg_partitioned_table` с одной колонкой диапазона (`ts`) и первичный ключ ровно
  `(uid, interval, ts)` из `REQ-market-data-03`: без этого сочетания `PARTITION BY RANGE` база
  просто не создала бы отношение;
* **партиции заводит роль-владелица схемы, а роль приложения — нет** (`ADR-018`): под ролью
  `tbot_app` вызов `ensure_partitions` отказывает словом `PARTITION_PRIVILEGE_DENIED` с кодом
  `42501`, и после отказа в каталоге не появляется новая партиция. Это тот же замер, что
  `42501 must be owner of table sessions` на площадке 2026-11-22, только на отношении свечей;
* **права новой партиции приходят из прав по умолчанию, а не из отдельной строки `GRANT`**:
  каталог привилегий созданной партиции под `grantee = tbot_app` обязан показать ровно четыре
  глагола (`roles.sql` п. 3.2 для родителя и п. 5 для будущих отношений). Комментарию в файле прав
  проверка не верит — она читает `information_schema.table_privileges`;
* **повторная доставка той же свечи не создаёт дублей** (`AC-market-data-03`): `ON CONFLICT
  DO UPDATE` по ключу §4.4, число рядов измеряется двумя счётами, а ряд лежит в партиции своего
  месяца (`tableoid`);
* **незакрытая свеча не понижает закрытую** и **незакрытая заменяется закрытой** — правило `WHERE`
  из `REQ-market-data-03` исполняет база, а исход носителя называет состояние своим словом;
* **ряд без партиции называется словом, а не текстом драйвера** — `CANDLE_WRITE_NO_PARTITION`, и
  предпосылка («какого месяца не хватает») читается ролью приложения до записи;
* **охраны схемы кусаются, а не висят комментарием**: `ck_candles_range_ordered`,
  `ck_candles_uid_not_blank`, `ck_candles_source_not_blank`, `ck_candles_volume_non_negative` и
  первичный ключ `pk_candles` — отказ по коду с **именем** ограничения из каталога;
* **ретенция идёт через `DETACH` и `DROP`, а не через `DELETE`** (`TZ` §4.12): снять партицию с
  рядами носитель отказывается до всякого DDL, пустую снимает и после этого удаляет, а `DROP`
  живой партиции отказывает словом `PARTITION_DROP_NOT_DETACHED`.

Чего здесь сознательно нет: producers строк (стрим котировок `T-205` и загрузчик истории `T-206`),
отношений `last_prices`/`orderbook_snapshots`/`market_data_lag`/`history_jobs` из эскиза §4.4,
выгрузки отцепленной партиции в Parquet (носителя выгрузки в срезе нет — `ADR-098` п. 8) и
метрик свежести `tbot_market_data_lag_ms` (`T-207`). Всё это названо остатком в `ADR-098`.

Запуск: та же `TBOT_DB_URL`, что у `test_strategy_events_db.py` (схема поднята шагами job'а
`миграции` до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине
PostgreSQL нет), при заданной, но недоступной базе — падает, а не пропускается. Уборка — по
маркеру `uid` этого файла и по партициям `candles_2017…`: строки снимает роль-владелец
(`DELETE` у роли приложения есть, но убирать «как приложение» значило бы проверить не то), а
партиции снимаются вместе с родителем этого среза не удаляются — их удаляет явно, потому что
следующие шаги job'а не должны увидеть отношения, заведённые этим файлом.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from decimal import Decimal
from functools import partial
from pathlib import Path
from typing import Any, Final

import psycopg
import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session

from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.storage import candles as rows
from packages.storage import partitions as carrier
from packages.storage.candles import CandleRow, CandleRowError
from packages.storage.partitions import PartitionError

_DB_URL = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"

#: Коды состояния PostgreSQL, которыми различаются причины отказа. Разбор по коду принципиален:
#: «нет партиции», «нарушение CHECK», «нарушение ключа» и «отказ по правам» — четыре разные причины.
_CHECK_VIOLATION: Final = "23514"
_UNIQUE_VIOLATION: Final = "23505"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

#: Имена охран и ключа — те же, что называет ревизия `0013`; каталог базы сверяется с ними.
_PK: Final = "pk_candles"
_CHECK_RANGE: Final = "ck_candles_range_ordered"
_CHECK_UID: Final = "ck_candles_uid_not_blank"
_CHECK_SOURCE: Final = "ck_candles_source_not_blank"
_CHECK_VOLUME: Final = "ck_candles_volume_non_negative"
_PRICE_COLUMNS: Final = ("open", "high", "low", "close")

#: Маркер рядов этого файла: уборка идёт по префиксу, а не «по всему, что нашли».
_UID_PREFIX: Final = "ci-t204-"
_INTERVAL: Final = "1h"
_PRICE: Final = Decimal("67.50000000")

#: Месяцы этого среза берутся из далёкого прошлого: они не пересекаются ни с каким живым окном
#: сбора котировок, а партиции этого файла убираются до того, как job перейдёт к следующему шагу.
_PERIODS: Final = ("201701", "201702", "201703")
_WINDOW_SINCE: Final = datetime(2017, 1, 1, tzinfo=UTC)
_WINDOW_UNTIL: Final = datetime(2017, 3, 31, tzinfo=UTC)
_MOMENT: Final = datetime(2017, 1, 15, 10, 0, tzinfo=UTC)
#: Месяц, для которого партиции нет намеренно: проверка отказа «нет партиции».
_ORPHAN_MOMENT: Final = datetime(2031, 2, 5, tzinfo=UTC)

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужны живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── эталонный ряд ─────────────────────────────────────────────────────────────────────────


def _uid() -> str:
    return f"{_UID_PREFIX}{uuid.uuid4().hex[:12]}"


def _candle(
    uid: str,
    *,
    ts: datetime = _MOMENT,
    close: Decimal = _PRICE,
    is_complete: bool = True,
    volume: int | None = 128,
    source: str | None = "probe",
) -> CandleRow:
    """Законная свеча: `low <= open <= close <= high`, объём и канал источника названы."""
    return CandleRow(
        uid=uid,
        interval=_INTERVAL,
        ts=ts,
        open=_PRICE,
        high=_PRICE + Decimal("1"),
        low=_PRICE - Decimal("1"),
        close=close,
        volume=volume,
        is_complete=is_complete,
        source=source,
    )


# ─── фикстуры: владелец схемы, роль приложения, сеансы носителей ──────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: читает каталог, применяет права, убирает за файлом.

    `autocommit=True` — как у `test_postgres_roles.py` и `test_strategy_events_db.py`: у файла
    прав собственные `BEGIN`/`COMMIT`, и без autocommit выданные права могли бы не дожить до
    следующей сессии.
    """
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture(scope="module", autouse=True)
def app_role(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> str:
    """Роль приложения создана и получила права — так же, как делает порядок площадки."""
    admin_connection.execute(_ROLES_SQL)
    return _APP_ROLE


@pytest.fixture(scope="module")
def engine(app_role: str) -> Iterator[Engine]:
    """Движок носителей: адрес прогоняется через `sqlalchemy_url` (`ADR-018`).

    `app_role` запрошен, чтобы права были применены до первого DDL: партиции, созданные до
    применения прав по умолчанию п. 5, не получили бы раздачу приложению, и проверка прав
    читала бы не то состояние, которое создаёт порядок разворота.
    """
    del app_role
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """Сеанс роли-владельца: им заводятся партиции и читаются носители строк."""
    current = Session(engine)
    try:
        yield current
    finally:
        current.rollback()
        current.close()


@pytest.fixture
def app_session(engine: Engine) -> Iterator[Session]:
    """Сеанс, в котором текущая роль — приложение: `SET ROLE`, а не вход с паролем.

    Отдельный вход не используется намеренно: пароля у роли приложения в тестовой базе нет
    (значения — секреты, `ADR-004`), а `SET ROLE` проверяет ровно те же объектные права.
    """
    connection = engine.connect()
    connection.exec_driver_sql(f'set role "{_APP_ROLE}"')
    current = Session(bind=connection)
    try:
        yield current
    finally:
        current.rollback()
        connection.close()


@pytest.fixture(scope="module", autouse=True)
def _partitions_and_rows_are_cleaned(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> Iterator[None]:
    """Партиции месяцев этого файла и его ряды убираются до и после группы.

    Месяцы этого файла не заводятся заранее: их создаёт первая же проверка носителя партиций, и
    она стоит до проверок записи намеренно — иначе «DDL отработал» показывала бы не самого
    создателя партиций, а уборку. Уборка снимает отношения целиком, поэтому исход группы не
    зависит от того, на какой проверке она остановилась.

    До группы — чтобы повторный прогон группы не начался с вердикта `PARTITION_EXISTS` и с чужих
    рядов. Убираются партиции `candles_2017…` целиком: `DROP TABLE` снимает и отношение, и его
    строки, а порядок ретенции (§4.12) проверяется отдельной пробой, а не уборкой.
    """
    _clean(admin_connection)
    yield
    _clean(admin_connection)


def _clean(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    connection.execute("delete from candles where uid like %s", (f"{_UID_PREFIX}%",))
    names = [
        str(row[0])
        for row in connection.execute(
            "select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace"
            " where n.nspname = 'public' and c.relname like 'candles\\_2017%' order by c.relname",
        ).fetchall()
    ]
    for name in names:
        connection.execute(f'drop table if exists "public"."{name}" cascade')


# ─── помощники замера ─────────────────────────────────────────────────────────────────────


def _scalar(connection: psycopg.Connection[tuple[Any, ...]], sql: str) -> object:
    row = connection.execute(sql).fetchone()
    assert row is not None, f"запрос `{sql}` не вернул ни строки — замер не состоялся"
    return row[0]


def _count(connection: psycopg.Connection[tuple[Any, ...]], sql: str) -> int:
    value = _scalar(connection, sql)
    assert isinstance(value, int), f"запрос `{sql}` вернул {type(value).__name__}, а не число"
    return value


def _catalog_partitions(
    connection: psycopg.Connection[tuple[Any, ...]],
) -> dict[str, str]:
    """Имена партиций родителя → подпись границ так, как их показывает каталог."""
    rows_ = connection.execute(
        "select c.relname::text, pg_get_expr(c.relpartbound, c.oid)::text"
        "  from pg_class c"
        "  join pg_namespace n on n.oid = c.relnamespace"
        "  join pg_inherits i on i.inhrelid = c.oid"
        "  join pg_class p on p.oid = i.inhparent and p.relname = 'candles'"
        " where n.nspname = 'public' order by c.relname"
    ).fetchall()
    return {str(row[0]): str(row[1]) for row in rows_}


def _raw_insert(
    connection: psycopg.Connection[tuple[Any, ...]],
    *,
    uid: str,
    ts: datetime,
    uid_value: str | None = None,
    high: Decimal = _PRICE + Decimal("1"),
    low: Decimal = _PRICE - Decimal("1"),
    volume: int | None = 1,
    source: str | None = "probe",
) -> None:
    """Вставка ряда прямым SQL — путь, которого нет у носителя (ручная правка, будущий загрузчик).

    Имена колонок перечислены явно: проверка должна показать, какое именно ограничение отработало,
    а не «insert не прошёл».
    """
    connection.execute(
        "insert into candles (uid, interval, ts, open, high, low, close, volume, source)"
        " values (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            uid_value if uid_value is not None else uid,
            _INTERVAL,
            ts,
            _PRICE,
            high,
            low,
            _PRICE,
            volume,
            source,
        ),
    )


def _rejected_raw(
    connection: psycopg.Connection[tuple[Any, ...]],
    what: str,
    sqlstate: str,
    constraint: str,
    run: Callable[[], None],
) -> None:
    """Ожидаем отказ ровно ожидаемого ограничения; попытка идёт внутри `SAVEPOINT`.

    Соединение владельца — в `autocommit=True`, а `SAVEPOINT` вне транзитного блока сервер
    отвергает `25P01`, поэтому вокруг попытки открывается явный транзит (приём
    `test_strategy_events_db.py`): без него вторая попытка ушла бы уже в другое состояние.
    """
    connection.execute("BEGIN")
    connection.execute("SAVEPOINT candles_probe")
    captured: psycopg.Error | None = None
    try:
        run()
    except psycopg.Error as error:
        captured = error
    finally:
        connection.execute("ROLLBACK TO SAVEPOINT candles_probe")
        connection.execute("RELEASE SAVEPOINT candles_probe")
        connection.execute("COMMIT")

    assert captured is not None, f"{what}: отказ не получен — запрос выполнился без ошибки"
    actual = getattr(captured, "sqlstate", None)
    assert actual == sqlstate, (
        f"{what}: ожидался sqlstate {sqlstate}, получено {type(captured).__name__} "
        f"sqlstate={actual}: {captured}"
    )
    named = getattr(getattr(captured, "diag", None), "constraint_name", None)
    assert named == constraint, (
        f"{what}: отказ называет ограничение {named!r}, а ожидание — `{constraint}`: проверка"
        " зелена при чужом ограничении с похожим текстом, если имя не сверять"
    )


# ─── форма отношения: номиналы и ключ партиционирования ───────────────────────────────────


def test_цены_не_вещественные_а_объём_целое_число(app_role: str) -> None:
    """`REQ-storage-02`: тип, точность и масштаб держит база, а не DDL ревизии на глазок.

    `numeric(20,8)` читается колонками `numeric_precision`/`numeric_scale`: «просто `numeric`»
    прошёл бы оффлайн-разбор текста, а на живой базе потеря разрядов проявилась бы только в
    арифметике индикаторов.
    """
    del app_role
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    try:
        for column in _PRICE_COLUMNS:
            row = connection.execute(
                "select data_type, numeric_precision, numeric_scale from information_schema.columns"
                " where table_schema = 'public' and table_name = 'candles' and column_name = %s",
                (column,),
            ).fetchone()
            assert row is not None, f"колонки `{column}` в отношении `candles` нет"
            data_type, precision, scale = str(row[0]), row[1], row[2]
            assert data_type == "numeric", (
                f"`candles.{column}` имеет тип {data_type!r}: `REQ-storage-02` запрещает "
                "`double precision` и `real` в ценовых колонках"
            )
            assert (precision, scale) == (20, 8), (
                f"`candles.{column}` — numeric({precision},{scale}), а `TZ` §4.4 предписывает "
                "numeric(20,8): масштаб меньше восьми терял бы копейку на дробных ценах"
            )
        volume_type = _scalar(
            connection,
            "select data_type from information_schema.columns where table_schema = 'public'"
            " and table_name = 'candles' and column_name = 'volume'",
        )
        assert (
            volume_type == "bigint"
        ), f"`candles.volume` имеет тип {volume_type!r}, а §4.4 — bigint"
        ts_type = _scalar(
            connection,
            "select data_type from information_schema.columns where table_schema = 'public'"
            " and table_name = 'candles' and column_name = 'ts'",
        )
        assert ts_type == "timestamp with time zone", (
            f"`candles.ts` имеет тип {ts_type!r}: §4.4 требует `timestamptz`, иначе граница "
            "месячной партиции зависела бы от пояса соединения"
        )
        floaty = _count(
            connection,
            "select count(*) from information_schema.columns where table_schema = 'public'"
            " and table_name = 'candles' and data_type in ('double precision', 'real')",
        )
        assert floaty == 0, f"в отношении `candles` появилось {floaty} вещественных колонок"
    finally:
        connection.close()


def test_родитель_разложен_а_ключом_партиции_остаётся_ts() -> None:
    """Ключ партиции входит в ключ строки: иначе база не создала бы отношение так, как §4.4.

    `relkind = 'p'`, одна колонка диапазона (`ts`) и первичный ключ ровно `(uid, interval, ts)` —
    три факта, из которых следует и `ON CONFLICT (uid, interval, ts)` носителя, и отсечение
    партиций предикатом по `ts`.
    """
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    try:
        relkind = _scalar(
            connection,
            "select c.relkind from pg_class c join pg_namespace n on n.oid = c.relnamespace"
            " where n.nspname = 'public' and c.relname = 'candles'",
        )
        assert relkind == "p", (
            f"`candles` имеет relkind {relkind!r}, а не `p`: партиционирование по месяцам "
            "теряется молча, и ретенция §4.12 становится недостижимой"
        )
        # `partstrat` — имя колонки каталога в PostgreSQL 16 (`partstrategy` сервер не знает и
        # подсказывает именно `partstrat`; находка `CI 49175819044`).
        part_columns = connection.execute(
            "select a.attname from pg_partitioned_table pt"
            "  join pg_class c on c.oid = pt.partrelid"
            "  join pg_attribute a on a.attrelid = c.oid and a.attnum = any (pt.partattrs)"
            " where c.relname = 'candles' and pt.partstrat = 'r'"
        ).fetchall()
        names = [str(row[0]) for row in part_columns]
        assert names == [
            "ts"
        ], f"ключ партиционирования — {names}: §4.4 разлагает отношение по `ts` (RANGE по месяцам)"
        pk_columns = connection.execute(
            "select a.attname from pg_index i"
            "  join pg_class c on c.oid = i.indrelid"
            "  join pg_attribute a on a.attrelid = c.oid and a.attnum = any (i.indkey)"
            " where c.relname = 'candles' and i.indisprimary"
            " order by array_position(i.indkey, a.attnum)"
        ).fetchall()
        order = [str(row[0]) for row in pk_columns]
        assert order == ["uid", "interval", "ts"], (
            f"первичный ключ — {order}, а `REQ-market-data-03` требует (uid, interval, ts): "
            "гарантии от дублей при другом наборе колонок нет"
        )
    finally:
        connection.close()


# ─── носитель партиций: DDL, права роли, права новой партиции ─────────────────────────────


def test_носитель_заводит_месяцы_а_второй_вызов_ничего_не_добавляет(session: Session) -> None:
    """`ensure_partitions` идемпотентен, а границы перечитаны из каталога вторым счётом.

    Число партиций измеряется двумя независимыми счётами — перечнем носителя и `count(*)` по
    `pg_inherits`: «оператор сообщил об успехе, а каталог не показывает» поймано именно парой.
    """
    итог = carrier.ensure_partitions(
        session, since=_WINDOW_SINCE, until=_WINDOW_UNTIL, look_ahead_months=0
    )
    session.commit()
    assert tuple(item.period for item in итог) == _PERIODS
    assert {item.verdict for item in итог} <= {carrier.PARTITION_CREATED, carrier.PARTITION_EXISTS}
    for item in итог:
        assert item.name == f"candles_{item.period}"
    ожидаемые = {period: carrier.month_bounds(period) for period in _PERIODS}

    каталог = carrier.list_partitions(session)
    прочитанные = {
        item.period: (item.start, item.end) for item in каталог if item.period in ожидаемые
    }
    assert прочитанные == ожидаемые, (
        "границы партиций в каталоге разошлись с `month_bounds`: второй счёт сверял бы не то, "
        "что создали"
    )

    повтор = carrier.ensure_partitions(
        session, since=_WINDOW_SINCE, until=_WINDOW_UNTIL, look_ahead_months=0
    )
    session.commit()
    assert {item.verdict for item in повтор} == {carrier.PARTITION_EXISTS}, (
        "второй вызов создал партицию заново: `create table … partition of` обязан находить "
        "существующую партицию, иначе DDL шага разворота нельзя повторять"
    )

    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    try:
        in_catalog = _catalog_partitions(connection)
        for period in _PERIODS:
            assert period in {
                name.split("_")[1] for name in in_catalog
            }, f"партиции `candles_{period}` нет среди детей `candles` после коммита"
        counted = _count(
            connection,
            "select count(*) from pg_inherits i join pg_class p on p.oid = i.inhparent"
            " where p.relname = 'candles'",
        )
        assert counted == len(
            carrier.list_partitions(session)
        ), "носитель показывает другое число партиций, чем каталог: два счёта разошлись"
    finally:
        connection.close()


def test_роль_приложения_не_создаёт_партицию_и_называет_причину(app_session: Session) -> None:
    """Под ролью приложения DDL партиции отказывает кодом `42501` и словом носителя.

    Это тот же замер, что `42501 must be owner of table sessions` на площадке 2026-11-22
    (`ADR-018`), только на отношении свечей: отказ обязан называть роль-владелицу `tbot`, потому
    что порядок разворота («миграции → `ensure_partitions` → приложение») держится именно этим
    разделением прав, а не договорённостью.
    """
    до = {info.name for info in carrier.list_partitions(app_session)}
    with pytest.raises(PartitionError) as caught:
        carrier.ensure_partitions(
            app_session,
            since=datetime(2031, 1, 1, tzinfo=UTC),
            until=datetime(2031, 1, 20, tzinfo=UTC),
            look_ahead_months=0,
        )
    assert caught.value.reason == carrier.PARTITION_PRIVILEGE_DENIED
    assert carrier.SQLSTATE_INSUFFICIENT_PRIVILEGE in caught.value.detail
    assert "ADR-018" in caught.value.detail, (
        "отказ не ссылается на основание разделения прав (`ADR-018`): читатель не узнает, каким"
        " шагом это лечится"
    )
    assert "tbot" in caught.value.detail, (
        "отказ называет код, но не называет роль-владелицу схемы, которая обязана заводить "
        "партиции: порядок «миграции → ensure_partitions → приложение» держится именем роли"
    )
    app_session.rollback()
    after = {info.name for info in carrier.list_partitions(app_session)}
    assert (
        after == до
    ), "под ролью приложения партиция всё-таки появилась: разграничение прав нарушено"


def test_новая_партиция_получает_права_приложения_из_каталога(app_role: str) -> None:
    """Права созданной партиции читаются каталогом, а не комментарием файла прав.

    Отдельной строки `GRANT … ON TABLE candles_201701` в `roles.sql` нет намеренно: партиции
    заводит роль-владелица, а п. 5 (`ALTER DEFAULT PRIVILEGES`) раздаёт полный DML её будущим
    отношениям. Если бы раздачу давал только родитель, приложение написало бы в партицию «через
    родителя», а прямое обращение к партиции отказало бы — и проверка каталога это различает.
    """
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    try:
        for period in _PERIODS:
            name = f"candles_{period}"
            values = connection.execute(
                "select privilege_type from information_schema.table_privileges"
                " where table_schema = 'public' and table_name = %s and grantee = %s"
                " order by privilege_type",
                (name, app_role),
            ).fetchall()
            granted = {str(row[0]) for row in values}
            assert granted == {"SELECT", "INSERT", "UPDATE", "DELETE"}, (
                f"права роли `{app_role}` на партицию `{name}` — {sorted(granted) or 'ничего'}: "
                "партиция месяца обязана получать ровно четыре глагола из п. 5 файла прав"
            )
    finally:
        connection.close()


# ─── повторная доставка: дублей нет, состояния различимы, ряд в своей партиции ─────────────


def test_повтор_доставки_не_плодит_дублей_а_ряд_лежит_в_своей_партиции(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`AC-market-data-03`: три доставки — одна строка и детерминированные значения.

    Три состояния одного ряда различимы живым прогоном: закрытый ряд не правится другой ценой
    (`…_NOT_REWRITTEN`), повтор ровно того же ряда оставлен со словом повтора
    (`…_EQUAL_REDELIVERY`), и ни одна доставка не добавила строк.

    Число рядов измеряется двумя счётами — `count_candle_rows` носителя и `count(*)` другим
    соединением, а `tableoid` показывает, что ряд ушёл в партицию своего месяца, а не в «прочее».
    """
    uid = _uid()
    first = rows.upsert_candle(session, _candle(uid))
    session.commit()
    assert first.verdict == rows.CANDLE_WRITTEN
    assert first.reason == rows.CANDLE_WRITTEN_NEW_ROW

    second = rows.upsert_candle(session, _candle(uid, close=Decimal("68.25")))
    session.commit()
    assert second.verdict == rows.CANDLE_KEPT
    assert second.reason == rows.CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN
    assert second.stored.close == _PRICE, (
        "правило `WHERE` не пропустило правку закрытой свечи, а исход вернул доставленную "
        "строку: значения перестали быть детерминированными"
    )

    # Третья доставка — ровно тот же ряд, что первый: `AC-market-data-03` отвечает именно на
    # «ту же свечу ещё раз», и это же состояние держит второе условие предиката `WHERE`
    # («значения различаются»). Без него оператор вернул бы строку, база записала новый виток тех
    # же значений, а слой назвал бы замену там, где замены не было (находка `CI 49178445267`).
    третий = rows.upsert_candle(session, _candle(uid))
    session.commit()
    assert третий.verdict == rows.CANDLE_KEPT
    assert третий.reason == rows.CANDLE_KEPT_EQUAL_REDELIVERY, (
        f"равный ряд назван причиной {третий.reason!r}: условие различия тела выпало из предиката"
        " `WHERE`, и повтор доставки выглядит как правка"
    )
    assert третий.stored.close == _PRICE, (
        "повтор равной доставки вернул другие значения: ряды отношения перестали быть"
        " детерминированными (`AC-market-data-03`)"
    )

    окно = carrier.month_bounds("201701")
    счёт = rows.count_candle_rows(
        session, uid=uid, interval=_INTERVAL, since=окно[0], until=окно[1]
    )
    session.commit()
    assert счёт == 1, f"повторная доставка дала {счёт} строк вместо одной"

    row = admin_connection.execute(
        "select count(*), max(tableoid::regclass::text) from candles"
        " where uid = %s and interval = %s and ts = %s",
        (uid, _INTERVAL, _MOMENT),
    ).fetchone()
    assert row is not None
    total, where = int(row[0]), str(row[1])
    assert total == 1, f"`count(*)` другим соединением даёт {total} — два счёта разошлись"
    assert where == "candles_201701", (
        f"ряд лежит в отношении `{where}`, а ожидание — партиция `candles_201701`: предикат "
        "по `ts` больше не отсекает месяц, и обзоры читали бы все партиции подряд"
    )


def test_незакрытая_свеча_заменяется_а_закрытая_не_понижается(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Правило `WHERE` из `REQ-market-data-03` исполняет база, а исход называет состояние.

    Две половины одного правила: незакрытая свеча заменяется закрытой (`CANDLE_REPLACED`),
    закрытая не понижается до незакрытой (`CANDLE_KEPT` + слово отказа), и живая строка после
    обеих попыток остаётся закрытой — иначе она попала бы в индикаторный слой.
    """
    uid = _uid()
    открытый = rows.upsert_candle(session, _candle(uid, close=Decimal("67.10"), is_complete=False))
    session.commit()
    assert открытый.verdict == rows.CANDLE_WRITTEN

    закрытая = rows.upsert_candle(session, _candle(uid, close=Decimal("67.90"), is_complete=True))
    session.commit()
    assert закрытая.verdict == rows.CANDLE_REPLACED
    assert закрытая.reason == rows.CANDLE_REPLACED_BY_SOURCE
    assert закрытая.stored.is_complete is True

    понижение = rows.upsert_candle(session, _candle(uid, close=Decimal("67.10"), is_complete=False))
    session.commit()
    assert понижение.verdict == rows.CANDLE_KEPT
    assert понижение.reason == rows.CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED, (
        "настоящее понижение закрытой свечи названо не тем словом: перечень состояний сходится "
        "только если каждое состояние имеет своё имя"
    )
    row = admin_connection.execute(
        "select is_complete::text, close::text from candles where uid = %s and interval = %s and ts = %s",
        (uid, _INTERVAL, _MOMENT),
    ).fetchone()
    assert row is not None, "живая строка ряда не читается после двух попыток записи"
    assert str(row[0]) == "true", (
        f"живая строка имеет is_complete = {row[0]!r}: закрытая свеча стала незакрытой и пошла бы "
        "в сигналы"
    )
    assert str(row[1]) == "67.90000000", (
        f"живая строка хранит close = {row[1]!r}: база сохранила не тот набор цен, а оффлайн-"
        "проверка этого не видит"
    )


def test_пустой_объём_остаётся_пустым_а_не_становится_нулём(session: Session) -> None:
    """§4.4 оставляет `volume` пустым: пустота не превращается в «торгов не было».

    Проверка читает живой ряд, а не ответ носителя: приведение `NULL` к нулю происходит в базах
    и в отображениях, а не в коде слоя.
    """
    uid = _uid()
    итог = rows.upsert_candle(session, _candle(uid, volume=None))
    session.commit()
    assert итог.verdict == rows.CANDLE_WRITTEN
    stored = rows.read_candle(session, uid=uid, interval=_INTERVAL, ts=_MOMENT)
    session.commit()
    assert stored is not None, "ряд не вернулся из носителя"
    assert (
        stored.volume is None
    ), f"носитель вернул volume = {stored.volume!r}: пустое значение стало нулём"
    row = session.execute(
        text(
            "select (volume is null)::text from candles"
            " where uid = :uid and interval = :interval and ts = :ts"
        ),
        {"uid": uid, "interval": _INTERVAL, "ts": _MOMENT},
    ).fetchone()
    assert row is not None, "живая строка ряда не читается"
    assert str(row[0]) == "true", "в живой строке `volume` не пустой"


def test_ряда_без_партиции_нет_и_отказ_назван_словом_а_не_текстом_базы(
    session: Session, app_session: Session
) -> None:
    """`CANDLE_WRITE_NO_PARTITION`: отсутствие партиции — отдельная причина отказа.

    Фраза диагностики («no partition of relation …») — `23514`, тот же код, что и у нарушения
    `CHECK`: различие держится разбором, и оффлайн оно смоделировано подставной ошибкой. Здесь
    тот же отказ приходит от настоящей базы. Предпосылка («какого месяца не хватает») читается
    ролью приложения **до** записи — это то, за что `missing_periods` существует.
    """
    uid = _uid()
    пропуск = carrier.missing_periods(
        app_session,
        since=_ORPHAN_MOMENT.replace(day=1),
        until=_ORPHAN_MOMENT.replace(day=2),
    )
    app_session.commit()
    assert пропуск == ("203102",), (
        f"предпосылка назвала другие месяцы: {пропуск} — приложение не узнает заранее, что "
        "запись не состоится"
    )

    with pytest.raises(CandleRowError) as caught:
        rows.upsert_candle(session, _candle(uid, ts=_ORPHAN_MOMENT, source=None))
    assert caught.value.reason == rows.CANDLE_WRITE_NO_PARTITION
    assert "2031" in caught.value.detail, (
        "отказ не называет месяц, для которого нет партиции: читатель не узнает, каким шагом "
        "это лечится"
    )
    session.rollback()
    assert rows.read_candle(session, uid=uid, interval=_INTERVAL, ts=_ORPHAN_MOMENT) is None
    session.commit()


# ─── охраны схемы кусаются, а не висят комментарием ───────────────────────────────────────


def test_охраны_базы_отклоняют_ряд_названным_ограничением(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Четыре `CHECK` и первичный ключ работают в базе, а не только в носителе.

    Ряд подаётся прямым SQL — так выглядит ручная правка или будущий загрузчик, у которого нет
    слоя. Имя ограничения в диагностике обязательно: иначе проверка зелена при чужом ограничении
    с похожим текстом (`ADR-051`, `ADR-095` приём).

    Имена `CHECK` у разложенного отношения наследуются партициями без изменения, а имя индекса
    первичного ключа база генерирует на каждой партиции своё — и в диагностике дубля показывает
    именно его. Поэтому для `CHECK` ожидание читается прямо, а для ключа — двумя счётчиками:
    имя индекса партиции из диагностики и имя родительского ограничения из каталога.
    """
    uid = _uid()
    случаи = (
        (
            "перевёрнутый диапазон цен",
            _CHECK_VIOLATION,
            _CHECK_RANGE,
            {"low": _PRICE + Decimal("5")},
        ),
        ("пустой идентификатор инструмента", _CHECK_VIOLATION, _CHECK_UID, {"uid_value": ""}),
        ("пустой канал источника", _CHECK_VIOLATION, _CHECK_SOURCE, {"source": ""}),
        ("отрицательный объём", _CHECK_VIOLATION, _CHECK_VOLUME, {"volume": -1}),
    )
    for what, sqlstate, constraint, overrides in случаи:
        _rejected_raw(
            admin_connection,
            what,
            sqlstate,
            constraint,
            partial(_raw_insert, admin_connection, uid=uid, ts=_MOMENT, **overrides),
        )

    дубль: psycopg.Error | None = None
    admin_connection.execute("BEGIN")
    admin_connection.execute("SAVEPOINT candles_pk")
    try:
        _raw_insert(admin_connection, uid=uid, ts=_MOMENT)
        _raw_insert(admin_connection, uid=uid, ts=_MOMENT)
    except psycopg.Error as error:
        дубль = error
    finally:
        admin_connection.execute("ROLLBACK TO SAVEPOINT candles_pk")
        admin_connection.execute("RELEASE SAVEPOINT candles_pk")
        admin_connection.execute("COMMIT")

    # Разбор собирается вне блока `except` — тот же приём, что `_rejected_raw` выше: вывод о том,
    # каким именно ограничением снят дубль, обязан относиться к первому наблюдению, а не к тому,
    # что успел напечатать интерпретатор отказа.
    assert (
        дубль is not None
    ), "второй ряд с тем же ключом не был отвергнут — гарантии от дублей в базе нет"
    assert getattr(дубль, "sqlstate", None) == _UNIQUE_VIOLATION, (
        f"дубль ключа снят не нарушением уникальности: {type(дубль).__name__} "
        f"sqlstate={getattr(дубль, 'sqlstate', None)}: {дубль}"
    )
    named = getattr(getattr(дубль, "diag", None), "constraint_name", None)
    # Разложенное отношение: индекс первичного ключа живёт на партиции, и база в диагностике
    # называет имя **индекса партиции** (`candles_201701_pkey`), а не имя родительского
    # ограничения `pk_candles`. Это находка первого живого прогона `CI 49175819044`: при
    # работающей защите от дублей ожидание `pk_candles` краснело. Имя родителя читается вторым
    # независимым счётчиком — иначе проверка перестала бы отвечать за имя, которое задал слой
    # миграции, и `ON CONFLICT` носителя остался бы без подтверждённого индекса.
    дети = [
        str(row[0])
        for row in admin_connection.execute(
            "select c.relname from pg_inherits h"
            "  join pg_class c on c.oid = h.inhrelid"
            "  join pg_class p on p.oid = h.inhparent"
            "  join pg_namespace n on n.oid = p.relnamespace"
            " where n.nspname = 'public' and p.relname = 'candles'"
        ).fetchall()
    ]
    assert named in {f"{child}_pkey" for child in дети}, (
        f"дубль ключа назван {named!r}: это не имя индекса партиции отношения `candles` "
        f"(партиции: {sorted(дети)}), значит ряд снят другой защитой"
    )
    assert named == f"{carrier.partition_name('201701')}_pkey", (
        f"дубль ряда {_MOMENT.isoformat()} назван {named!r}, а ряд лежит в партиции "
        f"{carrier.partition_name('201701')!r}: защита от дублей подтверждена не той партицией"
    )
    родительское_имя = _scalar(
        admin_connection,
        "select con.conname from pg_constraint con"
        "  join pg_class c on c.oid = con.conrelid"
        "  join pg_namespace n on n.oid = c.relnamespace"
        " where n.nspname = 'public' and c.relname = 'candles' and con.contype = 'p'",
    )
    assert str(родительское_имя) == _PK, (
        f"первичный ключ родителя называется {родительское_имя!r}, а срез задавал `{_PK}`: "
        "`ON CONFLICT (uid, interval, ts)` носителя привязан к этому ограничению"
    )


def test_окно_чтения_полуюинтервал_а_перевёрнутое_называется_отказом(session: Session) -> None:
    """Граница `until` не входит в окно, а перевёрнутое окно — отказ, а не пустой перечень.

    Ровно на границе месяца и на границе второй свечи ставится проба: полуюинтервал §4.4 должен
    отсекать верхнюю границу, иначе свеча попадает в два окна сразу и сумма по окнам расходится
    с числом строк отношения.
    """
    uid = _uid()
    a = _candle(uid, ts=datetime(2017, 1, 1, tzinfo=UTC), close=Decimal("67.10"))
    b = _candle(uid, ts=datetime(2017, 1, 2, tzinfo=UTC), close=Decimal("67.20"))
    for item in (a, b):
        assert rows.upsert_candle(session, item).verdict == rows.CANDLE_WRITTEN
    session.commit()

    набор = rows.read_candle_rows(
        session,
        uid=uid,
        interval=_INTERVAL,
        since=datetime(2017, 1, 1, tzinfo=UTC),
        until=datetime(2017, 1, 2, tzinfo=UTC),
    )
    счёт = rows.count_candle_rows(
        session,
        uid=uid,
        interval=_INTERVAL,
        since=datetime(2017, 1, 1, tzinfo=UTC),
        until=datetime(2017, 1, 2, tzinfo=UTC),
    )
    session.commit()
    assert [item.ts.isoformat() for item in набор] == [
        "2017-01-01T00:00:00+00:00"
    ], "верхняя граница окна попала в выборку: одна свеча учитывается в двух окнах"
    assert счёт == len(набор), f"счёт ({счёт}) разошёлся с выборкой ({len(набор)})"

    for функция in (rows.read_candle_rows, rows.count_candle_rows):
        with pytest.raises(CandleRowError) as caught:
            функция(
                session,
                uid=uid,
                interval=_INTERVAL,
                since=datetime(2017, 1, 5, tzinfo=UTC),
                until=datetime(2017, 1, 5, tzinfo=UTC),
            )
        assert caught.value.reason == rows.CANDLE_WINDOW_REVERSED
    session.rollback()


# ─── ретенция: DETACH пустой партиции, затем DROP; снятия с рядами нет ────────────────────


def test_ретенция_снимает_пустую_партицию_и_отказывается_снимать_с_рядами(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """§4.12: месяц снимается партицией, а не `DELETE`, и только после выгрузки.

    Порядок проверяется в обе стороны: партиция месяца с рядами не отцепляется до DDL (и строки
    остаются видимы), пустая партиция отцепляется и затем удаляется, `DROP` живой партиции
    отказывает словом `PARTITION_DROP_NOT_DETACHED`, а повторный `DETACH` называет, что отцеплять
    уже нечего.
    """
    uid = _uid()
    assert rows.upsert_candle(session, _candle(uid)).verdict == rows.CANDLE_WRITTEN
    session.commit()

    with pytest.raises(PartitionError) as caught:
        carrier.detach_partition(session, "201701")
    assert caught.value.reason == carrier.PARTITION_DETACH_NOT_EMPTY
    session.rollback()
    assert "candles_201701" in _catalog_partitions(admin_connection), (
        "отказ назвать не назвал, но партицию всё равно отцепил: данные месяца пропали из живого"
        " отношения до выгрузки"
    )
    assert (
        rows.count_candle_rows(
            session,
            uid=uid,
            interval=_INTERVAL,
            since=_WINDOW_SINCE,
            until=_WINDOW_UNTIL,
        )
        >= 1
    )
    session.commit()

    carrier.ensure_partitions(
        session,
        since=datetime(2017, 4, 1, tzinfo=UTC),
        until=datetime(2017, 4, 10, tzinfo=UTC),
        look_ahead_months=0,
    )
    session.commit()
    снята = carrier.detach_partition(session, "201704")
    session.commit()
    assert снята.period == "201704"
    assert снята.is_child is False, "исход назвал партицию снятой, а признак ребёнка оставил"
    assert "candles_201704" not in _catalog_partitions(admin_connection), (
        "каталог по-прежнему показывает партицию ребёнком после `DETACH`: оператор сообщил об"
        " успехе, а состояние не изменилось"
    )

    with pytest.raises(PartitionError) as caught:
        carrier.detach_partition(session, "201704")
    assert caught.value.reason == carrier.PARTITION_DETACH_UNKNOWN_PERIOD
    session.rollback()

    with pytest.raises(PartitionError) as caught:
        carrier.drop_detached_partition(session, "201703")
    assert (
        caught.value.reason == carrier.PARTITION_DROP_NOT_DETACHED
    ), "`DROP` живой партиции прошёл бы слишком далеко: §4.12 запрещает терять месяц без архива"
    session.rollback()

    assert carrier.drop_detached_partition(session, "201704") == "candles_201704"
    session.commit()
    assert (
        _count(
            admin_connection,
            "select count(*) from pg_class c join pg_namespace n on n.oid = c.relnamespace"
            " where n.nspname = 'public' and c.relname = 'candles_201704'",
        )
        == 0
    ), "отношение осталось в каталоге после `DROP TABLE`"


def test_опережение_из_тз_доходит_до_каталога_тремя_месяцами(session: Session) -> None:
    """`TZ` §4.12 («3 месяца вперёд») проверяется на живой базе, а не только в юните.

    Месяцы опережения читаются каталогом: число могло бы разойтись с предписанием ТЗ, если бы
    писатель подставлял своё опережение вместо значения по умолчанию.
    """
    итог = carrier.ensure_partitions(
        session,
        since=datetime(2017, 5, 20, tzinfo=UTC),
        until=datetime(2017, 5, 25, tzinfo=UTC),
        look_ahead_months=carrier.DEFAULT_LOOKAHEAD_MONTHS,
    )
    session.commit()
    assert tuple(item.period for item in итог) == ("201705", "201706", "201707", "201708"), (
        "опережение до каталога дошло другим набором месяцев: `TZ` §4.12 предписывает три месяца"
        " вперёд, и это же число держит проверка перечня"
    )
    каталог = {item.period for item in carrier.list_partitions(session)}
    assert {"201705", "201706", "201707", "201708"} <= каталог
