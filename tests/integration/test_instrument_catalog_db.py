"""Каталог инструментов и история карточки на живой базе (`T-203` срез `R2`, `ADR-107`).

Оффлайновые половинки — `tests/unit/test_instrument_card_store.py`,
`tests/unit/test_instrument_snapshot_store.py` (форма оператора, разборы отказа, закрытые
перечни на подставном `executed`) и
`tests/contract/test_instrument_catalog_stores_contract.py` (реестры слов, мест отказа, прав,
DDL ревизии `0015`, контрольные значения копий и шаг job'а `миграции`). Здесь проверяется ровно
то, что держит **база**, а не код приложения:

* **номиналы и типы**: двадцать одна колонка `instruments` и четыре у `instrument_snapshots`;
  `timestamptz` у трёх моментов карточки и у `captured_at`; `numeric(20,8)` у цены и шага цены;
  **вещественных колонок в двух отношениях нет** (`REQ-storage-02`); идентификатор снимка —
  `uuid` без последовательности и без `identity` (`§2.7`, прецеденты `credentials`,
  `history_jobs`, `risk_events`);
* **первичный ключ каталога — одна колонка `uid`**, а не суррогат: без него повторная доставка
  карточки создала бы второй ряд на тот же инструмент, и вопрос «сколько лотов у LKOH» отвечался
  бы двумя значениями;
* **охраны схемы кусаются, а не висят комментарием**: пустой `uid`, нулевая лотность и
  отрицательный шаг цены отказывают прямым запросом названным именем и кодом `23514`. Карточка
  слоя такие значения не пропускает раньше (`CATALOG_ROW_*_BLANK`, `CATALOG_ROW_LOT_INVALID` —
  `ADR-100` п. 3), поэтому прогон мерит **второй** контур: строку, записанную ролью-владельцем
  в обход приложения;
* **повторная доставка того же ряда не создаёт второго ряда** — вердикт «не трогали» с причиной
  `INSTRUMENT_KEPT_EQUAL_BODY`, а `count(*)` по `uid` остаётся единицей (тот же класс правила,
  что `ADR-098` п. 5, где обе дыры нашли именно живые прогоны);
* **хранимое подтверждение источника не стирается**: доставка карточки **без** `confirmed_at`
  (слой её допускает — `CATALOG_METADATA_CONFIRMATION_UNMEASURED`) не перекрывает подтверждённый
  ряд: вердикт «не трогали» с причиной `INSTRUMENT_KEPT_CONFIRMATION_ERASE`, `updated_at` и
  лотность остаются прежними. База такого правила не держит (`updated_at` — обычная колонка, и
  прямое `UPDATE` ролью владельца значение стёр бы): правило живёт предикатом оператора, и это
  разделено замером — тот же приём, что `ADR-099` п. 4 про понижение чекпойнта;
* **подтверждение старее хранимого — тоже «не трогали»**, а не «база не пустила»: причина
  `INSTRUMENT_KEPT_STALE_CONFIRMATION`, отказа нет;
* **свежее подтверждение меняет тело** (сплит: лотность 10 → 1): вердикт «заменено», новые
  значения в ряду, час подтверждения переснят;
* **снимок — пятая append-only таблица**: `UPDATE`, `DELETE` и `TRUNCATE` ролью приложения
  отказывают `42501`, а число строк истории при этом не меняется; каталог привилегий показывает
  ровно `SELECT` и `INSERT` — оптовая выдача п. 3 на таблицу реестра не распространяется;
* **дублей снимков никто не запрещал**: две строки одной пары `(uid, captured_at)` — законные две
  строки, счётчик по паре отвечает `2`, и ни одного ограничения уникальности на эту пару в
  каталоге нет (`ADR-107` п. 6: история — поток снимков, а не «по одному на час»); при этом
  **первичный ключ истории — одна колонка `id`** (второго ключа нет намеренно);
* **окно истории полуоткрыто**: строка на `since` входит, строка на `until` — нет, а два счёта
  (список и `count(*)`) сходятся; «свежайший снимок» детерминирован при равных `captured_at`
  (разрешающая колонка `id`, прецедент `ADR-049` п. 3);
* **половина чтения называет слова отказа на строках, которые база приняла законными**: ряд с
  чужим `kind` в `payload` и ряд, где час колонки разошёлся с часом внутри `payload`, оба
  читаются базой как обычные строки и оба отказывают слоем (`SNAPSHOT_ENVELOPE_SHAPE`,
  `SNAPSHOT_ENVELOPE_KIND_UNKNOWN`, `SNAPSHOT_ROW_DIVERGED`) — «ряд есть» неотлично от
  «ряд применим» (прецеденты `ADR-105` п. 14 п. 6 и `ADR-099` п. 4);
* **в истории нет колонок цепочки и нет внешнего ключа на каталог** — названный отказ: защита от
  правки держится правами базы, а не самовычислением хэшей (`ADR-095` п. 6), а история обязана
  переживать снятый ряд каталога (`ADR-107` п. 6);
* **роль приложения ведёт каталог четырьмя глаголами и не создаёт отношений**: `UPDATE` обязателен
  — без него повторное подтверждение карточки (`§3.4` «обновлять раз в 6 ч») отказало бы `42501`
  (тот же замер, что `ADR-098` п. 3.2 про свечи), а `CREATE TABLE` под той же ролью отказывает
  (`ADR-018`).

Чего здесь сознательно нет: загрузчика каталога и цикла «раз в 6 ч» (`R3` этой же задачи —
клиента брокера нет, `ADR-054`), отношений расписаний торгов и торговых статусов
(`trading_schedules`, `instrument_trading_status`: отношение без носителя строк означало бы
второй, не сверяемый ничем способ записи), страницы раздела `§9.3`, метрик и имён событий `§8.7`
(писателей в контуре нет). Всё это — названный остаток `ADR-107`.

Запуск: та же `TBOT_DB_URL`, что у `test_history_jobs_db.py` (схема поднята шагами job'а
`миграции` до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине
PostgreSQL нет), при заданной, но недоступной базе — падает, а не пропускается. Уборка — по
маркеру `uid` этого файла ролью-владельцем: снимаются и ряды каталога, и строки истории, чтобы
следующий шаг job'а не видел записей этого среза.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

import psycopg
import pytest
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.instrument_catalog.card import InstrumentCard
from packages.storage import instrument_snapshot_store as snapshots
from packages.storage import instrument_store as cards
from packages.storage.models import (
    INSTRUMENT_SNAPSHOT_WINDOW_INDEX_NAME,
    INSTRUMENT_SNAPSHOTS_RELATION_NAME,
    INSTRUMENT_UPDATED_AT_INDEX_NAME,
    INSTRUMENTS_RELATION_NAME,
)

_DB_URL = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"

_CHECK_VIOLATION: Final = "23514"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

_CARD_CHECKS: Final[tuple[str, ...]] = (
    "ck_instruments_uid_not_blank",
    "ck_instruments_ticker_not_blank",
    "ck_instruments_class_code_not_blank",
    "ck_instruments_instrument_type_not_blank",
    "ck_instruments_exchange_not_blank",
    "ck_instruments_real_exchange_not_blank",
    "ck_instruments_lot_positive",
    "ck_instruments_min_price_increment_positive",
)
_CARD_COLUMNS: Final[tuple[str, ...]] = (
    "uid",
    "figi",
    "ticker",
    "class_code",
    "name",
    "instrument_type",
    "exchange",
    "real_exchange",
    "currency",
    "lot",
    "min_price_increment",
    "price",
    "tradable",
    "status",
    "sector",
    "country",
    "liquidation",
    "first_one_min_trading",
    "is_in_default_portfolio",
    "deleted_at",
    "updated_at",
)
_SNAPSHOT_COLUMNS: Final[tuple[str, ...]] = ("id", "uid", "captured_at", "payload")
_FLOAT_TYPES: Final[tuple[str, ...]] = ("real", "double precision")

#: Маркер рядов этого среза: уборка идёт по префиксу, а не «по всему, что нашли».
_UID_PREFIX: Final = "ci-t203-"

#: Час подтверждения источника этого среза; окна истории берутся вокруг него. Маркерная уборка
#: работает и без расчёта на пустоту таблицы, поэтому дата намеренно далёкая от «сейчас».
_CONFIRMED: Final = datetime(2019, 3, 1, 12, 0, tzinfo=UTC)
_OLDER: Final = _CONFIRMED - timedelta(hours=6)
_NEWER: Final = _CONFIRMED + timedelta(hours=6)
_WINDOW_SINCE: Final = _CONFIRMED - timedelta(days=1)
_WINDOW_UNTIL: Final = _CONFIRMED + timedelta(days=1)

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── эталонная карточка --------------------------------------------------------------------


def _uid() -> str:
    return f"{_UID_PREFIX}{uuid.uuid4().hex[:12]}"


def _card(
    uid: str,
    *,
    lot: int | None = 10,
    tick: Decimal | None = Decimal("0.01"),
    price: Decimal | None = Decimal("61.20"),
    confirmed_at: datetime | None = _CONFIRMED,
) -> InstrumentCard:
    """Карточка источника: те же значения, что приносит `GetInstruments` (`§3.3`)."""
    return InstrumentCard(
        uid=uid,
        figi="BBG004D40KJ2",
        ticker="LKOH",
        class_code="EQNE",
        instrument_type="CS",
        exchange="MCX",
        real_exchange="MCX",
        currency="RUB",
        name="Лукойл",
        status="NORMAL_TRADING",
        sector="OIL",
        country="RU",
        liquidation=None,
        lot=lot,
        min_price_increment=tick,
        price=price,
        tradable=True,
        is_in_default_portfolio=False,
        first_one_min_trading=None,
        deleted_at=None,
        confirmed_at=confirmed_at,
    )


# ─── фикстуры: владелец схемы, роль приложения, сеансы носителей ---------------------------


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: применяет права, убирает за файлом, бьёт прямым SQL."""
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
    """Движок носителей: адрес прогоняется через `sqlalchemy_url` (`ADR-018`)."""
    del app_role
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """Сеанс роли-владельца: им ведутся строки каталога в этом стенде."""
    current = Session(engine)
    try:
        yield current
    finally:
        current.rollback()
        current.close()


@pytest.fixture
def app_session(engine: Engine) -> Iterator[Session]:
    """Сеанс, в котором текущая роль — приложение: `SET ROLE`, а не вход с паролем.

    Роль ставится слушателем события `connect` на **новом** соединении отдельного движка —
    находка живого прогона `49231776015` (`ADR-099`): `exec_driver_sql` на заранее взятом
    соединении, и `commit()` до базы не доходил — «носитель доложил запись, а владелец схемы
    насчитал ноль строк» оставалось невидимым.
    """
    app_engine = create_engine(engine.url, pool_pre_ping=True)

    def _set_app_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute(f'set role "{_APP_ROLE}"')
        cursor.close()

    event.listen(app_engine, "connect", _set_app_role)
    try:
        current = Session(bind=app_engine)
        try:
            yield current
        finally:
            current.rollback()
            current.close()
    finally:
        app_engine.dispose()


@pytest.fixture(scope="module", autouse=True)
def _rows_are_cleaned(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> Iterator[None]:
    """Ряды каталога и строки истории этого файла убираются до и после группы."""
    _clean(admin_connection)
    yield
    _clean(admin_connection)


def _clean(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    # У истории нет внешнего ключа на каталог (`ADR-107` п. 6), поэтому убираются оба отношения
    # независимо, а не каскадом.
    # Имена отношений — литералы: собранная строка SQL выглядит для ruff вектором внедрения,
    # а эти имена задаёт ревизия 0015 и их же сверяет контракт (приём `test_risk_gate_db.py`).
    connection.execute("delete from instrument_snapshots where uid like %s", (f"{_UID_PREFIX}%",))
    connection.execute("delete from instruments where uid like %s", (f"{_UID_PREFIX}%",))


def _grants(admin_connection: psycopg.Connection[tuple[Any, ...]], relation: str) -> list[str]:
    return sorted(
        row[0]
        for row in admin_connection.execute(
            "select distinct privilege_type from information_schema.role_table_grants "
            "where grantee = %s and table_name = %s",
            (_APP_ROLE, relation),
        ).fetchall()
    )


def _sqlstate(error: object) -> str | None:
    """Код состояния из драйверской ошибки: разбор строится **вне** блока `except`.

    Тот же приём, что `_rejected_raw` в `test_candles_db.py`: заключение о том, каким именно
    ограничением или какими именно правами снят запрос, обязано относиться к первому
    наблюдению, а не к тому, что успел напечатать интерпретатор отказа.
    """
    for holder in (getattr(error, "orig", None), error):
        code = getattr(holder, "sqlstate", None)
        if code is not None:
            return str(code)
    return None


def _rejected_raw(
    connection: psycopg.Connection[tuple[Any, ...]],
    what: str,
    sqlstate: str,
    constraint: str,
    statement: str,
) -> None:
    """Ожидаем отказ ровно ожидаемого ограничения; попытка идёт внутри `SAVEPOINT`.

    Соединение владельца — в `autocommit=True`, а `SAVEPOINT` вне транзитного блока сервер
    отвергает `25P01`, поэтому вокруг попытки открывается явный транзит (приём
    `test_candles_db.py`, `test_strategy_events_db.py`). Имя ограничения читается из `diag`:
    без него проверка зелена при чужом ограничении с похожим текстом (приём `ADR-051`).

    Запрос передаётся текстом и исполняется здесь: параметризовать его нечем, а значения этих
    попыток — часть ожидания (пустая строка, нулевая лотность, отрицательный шаг).
    """
    connection.execute("BEGIN")
    connection.execute("SAVEPOINT instruments_probe")
    captured: psycopg.Error | None = None
    try:
        connection.execute(statement)
    except psycopg.Error as error:
        captured = error
    finally:
        connection.execute("ROLLBACK TO SAVEPOINT instruments_probe")
        connection.execute("RELEASE SAVEPOINT instruments_probe")
        connection.execute("COMMIT")

    assert captured is not None, f"{what}: отказ не получен — запрос выполнился без ошибки"
    actual = getattr(captured, "sqlstate", None)
    assert actual == sqlstate, (
        f"{what}: ожидался sqlstate {sqlstate}, получено {type(captured).__name__} "
        f"sqlstate={actual}: {captured}"
    )
    named = getattr(getattr(captured, "diag", None), "constraint_name", None)
    assert named == constraint, (
        f"{what}: отказ называет ограничение {named!r}, а ожидание — `{constraint}`: проверка "
        "зелена при чужом ограничении с похожим текстом, если имя не сверять"
    )


# ─── форма отношения: что держит база ------------------------------------------------------


def test_каталог_держит_колонки_эскиза_и_ни_одной_вещественной(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Двадцать одна колонка, `numeric` вместо вещественного, `timestamptz` у моментов.

    Вещественная колонка в каталоге — это нарушенный `REQ-storage-02` на уровне носителя: цена
    `61.20` в `double precision` перестаёт быть той же ценой, что в заявке (`ADR-060` п. 4).
    """
    rows = admin_connection.execute(
        "select column_name, data_type, is_nullable, numeric_precision, numeric_scale "
        "from information_schema.columns where table_name = %s order by ordinal_position",
        (INSTRUMENTS_RELATION_NAME,),
    ).fetchall()
    assert (
        tuple(row[0] for row in rows) == _CARD_COLUMNS
    ), f"колонки каталога разошлись с эскизом §4.3: {[row[0] for row in rows]}"
    shape = {row[0]: row for row in rows}
    floats = sorted(name for name, row in shape.items() if row[1] in _FLOAT_TYPES)
    assert not floats, f"в каталоге появилась вещественная колонка: {floats}"
    assert shape["price"][1] == "numeric", shape["price"]
    assert shape["price"][3] == 20, shape["price"]
    assert shape["min_price_increment"][4] == 8, shape["min_price_increment"]
    assert shape["lot"][1] == "integer", shape["lot"]
    for moment in ("first_one_min_trading", "deleted_at", "updated_at"):
        assert shape[moment][1] == "timestamp with time zone", moment
    # Названное отступление от эскиза (`ADR-107` п. 4): `lot` и `min_price_increment` здесь
    # пустое значение допускают — карточка источника могла их не принести, и выдумывать лотность
    # ни слой, ни носитель не вправе. Пустое значение законно, неположительное — нет.
    assert shape["lot"][2] == "YES", "лотность обязана допускать пустое значение (ADR-107 п. 4)"
    assert shape["min_price_increment"][2] == "YES", "шаг цены обязан допускать пустое значение"
    for column in ("uid", "ticker", "class_code", "instrument_type", "exchange"):
        assert shape[column][2] == "NO", column


def test_первичный_ключ_каталога_одна_колонка_uid_и_восемь_охран(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Ключ — `uid`, а не суррогат: второй ряд на тот же инструмент дал бы два ответа.

    Порядок колонок читается по номерам столбцов (`pg_constraint.conkey`), а не по печати
    определения: кавычки по зарезервированному слову печатает база, а сверять надо состав и
    порядок (`ADR-099` п. 4, `ADR-105` п. 14 п. 3 — прежний разбор печати падал до сравнения).
    """
    row = admin_connection.execute(
        "select conname, conkey from pg_constraint "
        "where conrelid = 'instruments'::regclass and contype = 'p'"
    ).fetchone()
    assert row is not None, "у каталога нет первичного ключа"
    assert row[0] == "pk_instruments", row[0]
    attnum_row = admin_connection.execute(
        "select attnum from pg_attribute where attrelid = 'instruments'::regclass "
        "and attname = 'uid'"
    ).fetchone()
    assert attnum_row is not None, "у каталога нет колонки uid"
    uid_attnum = attnum_row[0]
    assert list(row[1]) == [
        uid_attnum
    ], f"ключ каталога обязан быть одной колонкой uid, получено {row}"

    checks = {
        item[0]
        for item in admin_connection.execute(
            "select conname from pg_constraint "
            "where conrelid = 'instruments'::regclass and contype = 'c'"
        ).fetchall()
    }
    assert checks == set(_CARD_CHECKS), (
        f"охраны каталога разошлись с ревизией 0015: лишние "
        f"{sorted(checks - set(_CARD_CHECKS))}, пропавшие {sorted(set(_CARD_CHECKS) - checks)}"
    )
    indexes = {
        item[0]
        for item in admin_connection.execute(
            "select indexname from pg_indexes where tablename = 'instruments'"
        ).fetchall()
    }
    assert INSTRUMENT_UPDATED_AT_INDEX_NAME in indexes, (
        f"нет индекса {INSTRUMENT_UPDATED_AT_INDEX_NAME}: `REQ-instrument-catalog-02` мерит "
        "возраст подтверждения, и обзор «кие карточки устарели» читал бы каталог целиком"
    )


_GUARD_INSERTS: Final = (
    (
        "пустой идентификатор инструмента",
        "ck_instruments_uid_not_blank",
        "insert into instruments (uid, ticker, class_code, instrument_type, exchange, "
        "real_exchange) values ('', 'T', 'C', 'CS', 'MCX', 'MCX')",
    ),
    (
        "нулевая лотность",
        "ck_instruments_lot_positive",
        "insert into instruments (uid, ticker, class_code, instrument_type, exchange, "
        "real_exchange, lot) values ('ci-t203-guard-lot', 'T', 'C', 'CS', 'MCX', 'MCX', 0)",
    ),
    (
        "отрицательный шаг цены",
        "ck_instruments_min_price_increment_positive",
        "insert into instruments (uid, ticker, class_code, instrument_type, exchange, "
        "real_exchange, min_price_increment) values ('ci-t203-guard-tick', 'T', 'C', 'CS', "
        "'MCX', 'MCX', -1)",
    ),
)


def test_охраны_каталога_отклоняют_прямой_запрос_названным_именем(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """База отказывает теми же именами, что называет `INSTRUMENT_CONSTRAINT_WORDS`.

    Карточка слоя такие значения не пропускает раньше (`CATALOG_ROW_*_BLANK`,
    `CATALOG_ROW_LOT_INVALID` — `ADR-100` п. 3), поэтому прогон мерит **второй** контур: строку,
    записанную ролью-владельцем в обход приложения. Имя ограничения из `diag` обязательно: без
    него прогон зелёный при чужом ограничении с похожим текстом.
    """
    for what, constraint, statement in _GUARD_INSERTS:
        _rejected_raw(admin_connection, what, _CHECK_VIOLATION, constraint, statement)


# ─── правило повторной доставки: три наблюдения --------------------------------------------


def test_первая_доставка_вставляет_ряд_а_перечитка_возвращает_карточку(
    session: Session,
) -> None:
    """Вердикт «вставлено», счёт оператора `1`, читающая половина возвращает **ту же** карточку."""
    uid = _uid()
    card = _card(uid)
    report = cards.write_instrument_card(session, card)
    session.commit()

    assert report.verdict == cards.INSTRUMENT_INSERTED, report
    assert report.reason == "", report
    assert report.touched == 1, report

    read_back = cards.read_instrument_card(session, uid)
    assert read_back is not None, "перечитка не нашла ряд, о котором спрашивает uid"
    assert (
        read_back == card
    ), "перечитка вернула другой ряд: час подтверждения или денежное значение разошлись"
    assert read_back is not card, "слой вернул тот же объект вместо строки отношения"
    assert isinstance(read_back.min_price_increment, Decimal), read_back
    assert cards.count_instrument_cards(session) >= 1


def test_повтор_той_же_карточки_не_плодит_второго_ряда(session: Session) -> None:
    """Тот же ряд, доставленный второй раз: «не трогали» с причиной «тело совпало».

    Без предиката `IS DISTINCT FROM` оператор доложил бы правку тех же значений, и слой назвал
    бы замену там, где замены не было; без `updated_at is null` в первой половине предиката
    ряд без подтверждения перекрывался бы первым же приходом (`ADR-098` п. 5 — ровно эти две
    дыры нашли живые прогоны свечей).
    """
    uid = _uid()
    first = cards.write_instrument_card(session, _card(uid))
    session.commit()
    assert first.verdict == cards.INSTRUMENT_INSERTED, first

    second = cards.write_instrument_card(session, _card(uid))
    session.commit()
    assert second.verdict == cards.INSTRUMENT_KEPT, second
    assert second.reason == cards.INSTRUMENT_KEPT_EQUAL_BODY, second
    assert second.touched == 0, second

    rows = session.execute(
        text("select count(*) from instruments where uid = :uid"), {"uid": uid}
    ).scalar_one()
    assert rows == 1, f"повторная доставка создала рядов: {rows}"


def test_доставка_без_подтверждения_не_стирает_хранимое(session: Session) -> None:
    """`updated_at` остаётся тем же часом: слой допускает карточку без подтверждения.

    База такого правила не держит — `updated_at` обычная колонка, и прямое `UPDATE` ролью
    владельца значение стёрла бы. Правило живёт предикатом оператора, и это названо разделением
    замеров (тот же приём, что `ADR-099` п. 4: «база принимает» и «слой не двигает» — разные
    утверждения).
    """
    uid = _uid()
    cards.write_instrument_card(session, _card(uid))
    session.commit()
    stored = session.execute(
        text("select updated_at, lot from instruments where uid = :uid"), {"uid": uid}
    ).one()
    assert stored[0] == _CONFIRMED, stored

    report = cards.write_instrument_card(session, _card(uid, lot=999, confirmed_at=None))
    session.commit()
    assert report.verdict == cards.INSTRUMENT_KEPT, report
    assert report.reason == cards.INSTRUMENT_KEPT_CONFIRMATION_ERASE, report

    after = session.execute(
        text("select updated_at, lot from instruments where uid = :uid"), {"uid": uid}
    ).one()
    assert after[0] == stored[0], "час подтверждения стёрт доставкой без момента"
    assert after[1] == 10, f"лотность изменена рядом без подтверждения: {after[1]}"


def test_подтверждение_старее_хранимого_не_меняет_тело(session: Session) -> None:
    """Причина «подтверждение старее», а не отказ: база правку не просила, её не дал предикат."""
    uid = _uid()
    cards.write_instrument_card(session, _card(uid))
    session.commit()
    report = cards.write_instrument_card(session, _card(uid, lot=55, confirmed_at=_OLDER))
    session.commit()
    assert report.verdict == cards.INSTRUMENT_KEPT, report
    assert report.reason == cards.INSTRUMENT_KEPT_STALE_CONFIRMATION, report
    lot = session.execute(
        text("select lot from instruments where uid = :uid"), {"uid": uid}
    ).scalar_one()
    assert lot == 10, f"старое подтверждение изменило лотность: {lot}"


def test_свежее_подтверждение_меняет_тело_и_час(session: Session) -> None:
    """Смена лотности (сплит) — законная правка: вердикт «заменено» и новые значения в ряду."""
    uid = _uid()
    cards.write_instrument_card(session, _card(uid, lot=10))
    session.commit()
    report = cards.write_instrument_card(
        session, _card(uid, lot=1, tick=Decimal("0.0001"), confirmed_at=_NEWER)
    )
    session.commit()
    assert report.verdict == cards.INSTRUMENT_REPLACED, report
    assert report.touched == 1, report

    row = session.execute(
        text("select lot, min_price_increment, updated_at from instruments where uid = :uid"),
        {"uid": uid},
    ).one()
    assert row[0] == 1, row
    assert row[1] == Decimal("0.0001"), row
    assert row[2] == _NEWER, row


def test_ряд_без_подтверждения_принимает_доставленное_подтверждение(
    session: Session,
) -> None:
    """Первая-half предиката (`updated_at is null`) достижима: пустое подтверждение не вечно.

    Снятие этого условия красит живой прогон: ряд, записанный без момента, остался бы без
    подтверждения навсегда, и `REQ-instrument-catalog-02` не имел бы о чём мерить возраст.
    """
    uid = _uid()
    first = cards.write_instrument_card(session, _card(uid, confirmed_at=None))
    session.commit()
    assert first.verdict == cards.INSTRUMENT_INSERTED, first
    stored = session.execute(
        text("select updated_at from instruments where uid = :uid"), {"uid": uid}
    ).one()
    assert stored[0] is None, stored

    report = cards.write_instrument_card(session, _card(uid, confirmed_at=_CONFIRMED))
    session.commit()
    assert report.verdict == cards.INSTRUMENT_REPLACED, report
    after = session.execute(
        text("select updated_at from instruments where uid = :uid"), {"uid": uid}
    ).one()
    assert after[0] == _CONFIRMED, after


def test_пустой_шаг_цены_и_лотность_законны_и_читаются_пустотой(
    session: Session,
) -> None:
    """Инструмент без лотности остаётся карточкой: пустое значение не подменяется нулём.

    `R09` риск-гейта отказывает расчёт при отсутствии или устаревании метаданных
    (`ADR-101`), поэтому пустое значение обязано доходить до читателя пустым.
    """
    uid = _uid()
    report = cards.write_instrument_card(session, _card(uid, lot=None, tick=None, price=None))
    session.commit()
    assert report.verdict == cards.INSTRUMENT_INSERTED, report
    read_back = cards.read_instrument_card(session, uid)
    assert read_back is not None, read_back
    assert read_back.lot is None, read_back
    assert read_back.min_price_increment is None, read_back
    assert read_back.price is None, "пустая цена свернулась нулём"


# ─── история карточки: append-only, дубли, окно ---------------------------------------------


def test_снимок_дописывается_а_идентификатор_выдаёт_приложение(session: Session) -> None:
    """`uuid` без последовательности и без `identity`: счётчика в базе нет (`§2.7`)."""
    uid = _uid()
    card = _card(uid)
    report = snapshots.append_instrument_snapshot(session, card, captured_at=_CONFIRMED)
    session.commit()

    assert report.verdict == snapshots.SNAPSHOT_APPENDED, report
    assert report.touched == 1, report
    assert isinstance(report.snapshot_id, uuid.UUID), report

    row = session.execute(
        text(
            "select id, uid, captured_at, pg_typeof(payload) from instrument_snapshots "
            "where uid = :uid"
        ),
        {"uid": uid},
    ).one()
    assert str(row[0]) == str(report.snapshot_id), row
    assert row[1] == uid, row
    assert row[2] == _CONFIRMED, row
    assert row[3] == "jsonb", row

    column = session.execute(
        text(
            "select column_default, is_identity, data_type from information_schema.columns "
            "where table_name = 'instrument_snapshots' and column_name = 'id'"
        )
    ).one()
    assert column[0] is None, column
    assert column[1] == "NO", column
    assert column[2] == "uuid", (
        f"идентификатор снимка выписан базой ({column}): в проекте значение выдаёт приложение "
        "(`uuid7`, §2.7 — прецеденты credentials, history_jobs, risk_events)"
    )

    window = snapshots.read_instrument_snapshot_rows(
        session, uid, since=_WINDOW_SINCE, until=_WINDOW_UNTIL
    )
    assert window.counted == len(window.rows) == 1, window
    assert window.rows[0].card == card, "снимок вернулся другой карточкой"
    assert window.rows[0].snapshot_id == report.snapshot_id, window
    assert isinstance(window.rows[0].card.min_price_increment, Decimal), window.rows[0]


def test_две_строки_одного_часа_законны_и_ограничения_на_пару_нет(session: Session) -> None:
    """История — поток снимков: повтор часа даёт **вторую** строку, а не отказ и не замену."""
    uid = _uid()
    first = snapshots.append_instrument_snapshot(session, _card(uid), captured_at=_CONFIRMED)
    second = snapshots.append_instrument_snapshot(
        session, _card(uid, lot=1), captured_at=_CONFIRMED
    )
    session.commit()

    assert first.snapshot_id != second.snapshot_id, (first, second)
    assert (
        snapshots.count_instrument_snapshots_at(session, uid, _CONFIRMED) == 2
    ), "повторный снимок того же часа не дал второй строки"

    unique_like = session.execute(
        text(
            "select conname, contype from pg_constraint where conrelid = "
            "'instrument_snapshots'::regclass and contype in ('u', 'p')"
        )
    ).fetchall()
    assert {(row[0], row[1]) for row in unique_like} == {("pk_instrument_snapshots", "p")}, (
        f"на истории появилось ограничение уникальности {unique_like}: повторный снимок того "
        "же часа перестал бы быть законной строкой (ADR-107 п. 6)"
    )

    window = snapshots.read_instrument_snapshot_rows(
        session, uid, since=_WINDOW_SINCE, until=_WINDOW_UNTIL
    )
    assert window.counted == 2, window
    assert {row.card.lot for row in window.rows} == {
        10,
        1,
    }, "окно истории вернуло одну карточку дважды: вторая строка часа потеряна при чтении"


def test_окно_истории_полуоткрыто_и_свежайший_снимок_однозначен(session: Session) -> None:
    """Строка на `since` входит, строка на `until` — нет; «свежайший» детерминирован."""
    uid = _uid()
    for moment in (_WINDOW_SINCE, _CONFIRMED, _WINDOW_UNTIL):
        snapshots.append_instrument_snapshot(session, _card(uid), captured_at=moment)
    session.commit()

    window = snapshots.read_instrument_snapshot_rows(
        session, uid, since=_WINDOW_SINCE, until=_WINDOW_UNTIL
    )
    assert tuple(row.captured_at for row in window.rows) == (_WINDOW_SINCE, _CONFIRMED), window
    assert window.counted == len(window.rows) == 2, window

    newest = snapshots.read_newest_instrument_snapshot(session, uid)
    assert newest is not None, "у ряда истории нет свежайшего снимка"
    assert newest.captured_at == _WINDOW_UNTIL, (
        "«свежайший снимок» читается по всем строкам инструмента, а полуоткрытое окно к нему не "
        f"относится: ожидание — самая поздняя метка ({_WINDOW_UNTIL}), а не середина окна"
    )
    # ничья по captured_at: вторая строка того же часа обязана читаться тем же порядком
    snapshots.append_instrument_snapshot(session, _card(uid, lot=3), captured_at=_WINDOW_UNTIL)
    session.commit()
    again = snapshots.read_newest_instrument_snapshot(session, uid)
    third = snapshots.read_newest_instrument_snapshot(session, uid)
    assert again is not None, newest
    assert third is not None, again
    assert (again.captured_at, again.snapshot_id) == (third.captured_at, third.snapshot_id), (
        "«свежайший снимок» зависит от плана: у равных captured_at нет разрешающей колонки "
        "порядка (ADR-049 п. 3)"
    )
    assert again.captured_at == _WINDOW_UNTIL, again

    # окно, целиком стоящее **за** последней строкой: пустой ответ назван числом, а не молчанием
    за = _WINDOW_UNTIL + timedelta(hours=1)
    outside = snapshots.read_instrument_snapshot_rows(
        session, uid, since=за, until=за + timedelta(hours=1)
    )
    assert outside.rows == (), outside
    assert outside.counted == 0, outside
    # строка ровно на границе `until` осталась за первым окном — см. window.rows выше:
    # полуоткрытый интервал [since, until) не включает верхнюю границу


def test_снимок_переживает_снятый_ряд_каталога(session: Session) -> None:
    """Внешнего ключа на каталог нет намеренно: инструмент снимают, история остаётся.

    Иначе `deleted_at`-ряд, удалённый из каталога, стёр бы доказательство «какой была карточка
    в названный час», по которому сверяют бэктест (`ADR-107` п. 6).
    """
    uid = _uid()
    cards.write_instrument_card(session, _card(uid))
    snapshots.append_instrument_snapshot(session, _card(uid), captured_at=_CONFIRMED)
    session.commit()

    session.execute(text("delete from instruments where uid = :uid"), {"uid": uid})
    session.commit()
    assert cards.read_instrument_card(session, uid) is None, "ряд каталога не удалён"
    window = snapshots.read_instrument_snapshot_rows(
        session, uid, since=_WINDOW_SINCE, until=_WINDOW_UNTIL
    )
    assert (
        window.counted == 1
    ), "строка истории пропала вместе с рядом каталога: появился внешний ключ или каскад"


# ─── половина чтения: база приняла, слой называет ------------------------------------------


def _insert_raw_snapshot(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    *,
    uid: str,
    captured_at: datetime,
    payload: str,
) -> None:
    admin_connection.execute(
        "insert into instrument_snapshots (id, uid, captured_at, payload) "
        "values (%s, %s, %s, %s::jsonb)",
        (str(uuid.uuid4()), uid, captured_at, payload),
    )


def test_ряд_с_чужим_конвертом_читается_базой_и_отказывается_слоем(
    session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`payload` — `jsonb`, и база принимает что угодно: форму держит носитель (`ADR-107` п. 7)."""
    uid = _uid()
    _insert_raw_snapshot(
        admin_connection,
        uid=uid,
        captured_at=_CONFIRMED,
        payload=json.dumps(
            {
                "kind": "instrument-snapshot/0",
                "card": {},
                "captured_at": _CONFIRMED.isoformat(),
            }
        ),
    )
    with pytest.raises(snapshots.InstrumentSnapshotDataError) as refusal:
        snapshots.read_instrument_snapshot_rows(
            session, uid, since=_WINDOW_SINCE, until=_WINDOW_UNTIL
        )
    message = str(refusal.value)
    assert (
        snapshots.SNAPSHOT_ENVELOPE_KIND_UNKNOWN in message
        or snapshots.SNAPSHOT_ENVELOPE_SHAPE in message
    ), message
    assert (
        snapshots.count_instrument_snapshots(session) >= 1
    ), "строка истории пропала: отказ половины чтения не имеет права выглядеть как «её нет»"


def test_ряд_где_час_колонки_и_час_документа_разошлись_отказывается_слоем(
    session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Канареечное расхождение: та же карточка, но колонка смотрит в другой час.

    Строка законна для базы — ограничений на согласие колонки и `jsonb` нет, — и только носитель
    называет её неприменимой: иначе «карточка на час X» отвечалась бы двумя часами (приём
    канарейки `ADR-098` п. 5, прецедент `ADR-105` п. 14 п. 6).
    """
    uid = _uid()
    document = snapshots.snapshot_document(_card(uid), captured_at=_CONFIRMED)
    _insert_raw_snapshot(
        admin_connection,
        uid=uid,
        captured_at=_CONFIRMED + timedelta(days=7),
        payload=json.dumps(document),
    )
    with pytest.raises(snapshots.InstrumentSnapshotDataError) as refusal:
        snapshots.read_instrument_snapshot_rows(
            session,
            uid,
            since=_WINDOW_SINCE - timedelta(days=9),
            until=_CONFIRMED + timedelta(days=9),
        )
    assert snapshots.SNAPSHOT_ROW_DIVERGED in str(refusal.value), refusal.value


# ─── права роли приложения ----------------------------------------------------------------


def test_роль_приложения_ведёт_каталог_четырьмя_глаголами_и_не_создаёт_отношений(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Права п. 3.5 названы явным перечнем; каталог привилегий показывает ровно их.

    `UPDATE` здесь обязателен: без него повторное подтверждение карточки (`§3.4` «обновлять раз
    в 6 ч») отказало бы `42501` — тот же замер, что `ADR-098` п. 3.2 про свечи.
    """
    assert _grants(admin_connection, INSTRUMENTS_RELATION_NAME) == [
        "DELETE",
        "INSERT",
        "SELECT",
        "UPDATE",
    ], "раздача п. 3.5 на каталог обязана быть этими четырьмя глаголами"

    uid = _uid()
    report = cards.write_instrument_card(app_session, _card(uid, lot=10))
    app_session.commit()
    assert report.verdict == cards.INSTRUMENT_INSERTED, report
    assert (
        cards.count_instrument_cards(app_session) >= 1
    ), "роль приложения ничего не видит: запись не дошла до базы"

    # `session.connection()` вместо `session.execute()`: описания SQLAlchemy дают
    # `CursorResult` только у соединения, а здесь нужен `rowcount` — единственным глаголом
    # нельзя доказать и «правку», и «ноль строк» (приём `test_audit_chain_db.py`).
    rows = (
        app_session.connection()
        .execute(
            text("update instruments set sector = :sector where uid = :uid"),
            {"sector": "GAS", "uid": uid},
        )
        .rowcount
    )
    app_session.commit()
    assert rows == 1, "роль приложения не может править карточку: UPDATE п. 3.5 потерян"

    deleted = (
        app_session.connection()
        .execute(text("delete from instruments where uid = :uid"), {"uid": uid})
        .rowcount
    )
    app_session.commit()
    assert deleted == 1, "роль приложения не может снять ряд каталога: DELETE п. 3.5 потерян"

    with pytest.raises(DBAPIError) as caught:
        app_session.execute(text("create table instruments_probe_t203 (id integer primary key)"))
    app_session.rollback()
    assert _sqlstate(caught.value) == _INSUFFICIENT_PRIVILEGE, (
        f"`CREATE TABLE` под ролью приложения дал {_sqlstate(caught.value)!r}, ожидалось 42501: "
        "раздача п. 3 превратилась бы в оптовую (`GRANT ALL`), и «приложение не строит схему» "
        "осталось бы комментарием (`ADR-018`)"
    )


def test_роль_приложения_не_может_править_или_стирать_историю_карточки(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`UPDATE`, `DELETE`, `TRUNCATE` отказывают `42501`, а число строк не меняется.

    Строка снимка — доказательство того, какой была карточка в названный час
    (`REQ-instrument-catalog-03`): правка подменила бы прошлое, по которому сверяют бэктест. Тот
    же контроль, что `strategy_events` (`ADR-095` п. 6) и `risk_events` (`ADR-105` п. 8).
    """
    assert _grants(admin_connection, INSTRUMENT_SNAPSHOTS_RELATION_NAME) == [
        "INSERT",
        "SELECT",
    ], "п. 4.4 обязан выдавать ролью приложения ровно SELECT и INSERT"

    uid = _uid()
    report = snapshots.append_instrument_snapshot(app_session, _card(uid), captured_at=_CONFIRMED)
    app_session.commit()
    assert report.verdict == snapshots.SNAPSHOT_APPENDED, report
    before = snapshots.count_instrument_snapshots_at(app_session, uid, _CONFIRMED)
    assert before == 1, before

    # у каждого глагола свой оператор: у DELETE нет SET, и база на «delete … set» отвечает
    # 42601 (ошибка синтаксиса), что маскировало бы отсутствие отзыва права
    запрет: tuple[tuple[str, str], ...] = (
        ("update", "update instrument_snapshots set captured_at = captured_at where uid = :uid"),
        ("delete", "delete from instrument_snapshots where uid = :uid"),
    )
    for verb, statement in запрет:
        with pytest.raises(DBAPIError) as caught:
            app_session.execute(text(statement), {"uid": uid})
        app_session.rollback()
        assert _sqlstate(caught.value) == _INSUFFICIENT_PRIVILEGE, (
            f"{verb.upper()} по истории карточки под ролью приложения дал "
            f"{_sqlstate(caught.value)!r}, ожидалось 42501 (п. 4.4)"
        )

    with pytest.raises(DBAPIError) as caught:
        app_session.execute(text("truncate instrument_snapshots"))
    app_session.rollback()
    assert _sqlstate(caught.value) == _INSUFFICIENT_PRIVILEGE, (
        f"TRUNCATE по истории карточки под ролью приложения дал {_sqlstate(caught.value)!r}, "
        "ожидалось 42501 (п. 4.4)"
    )

    after = snapshots.count_instrument_snapshots_at(app_session, uid, _CONFIRMED)
    assert after == before, (
        f"число строк истории изменилось ({before} → {after}) при отказавших правах: "
        "полуправка вместо отказа"
    )


def test_в_истории_нет_колонок_цепочки_и_внешнего_ключа_на_каталог(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Названный отказ среза: защиту от правки держат права базы, а не самовычисление хэшей.

    Пробы проверяют **отсутствие**: иначе читатель стал бы ждать `hash`/`hash_prev` и внешнего
    ключа, которых `§4.3` не объявляет (`ADR-095` п. 6 — тот же отказ у ленты стратегии).
    """
    columns = {
        row[0]
        for row in admin_connection.execute(
            "select column_name from information_schema.columns where table_name = %s",
            (INSTRUMENT_SNAPSHOTS_RELATION_NAME,),
        ).fetchall()
    }
    assert columns == set(_SNAPSHOT_COLUMNS), columns
    assert not [name for name in columns if name.startswith("hash")], columns

    foreign = admin_connection.execute(
        "select conname from pg_constraint "
        "where conrelid = 'instrument_snapshots'::regclass and contype = 'f'"
    ).fetchall()
    assert not foreign, (
        f"у истории появился внешний ключ {foreign}: снятие ряда каталога стёрло бы "
        "доказательство истории (ADR-107 п. 6)"
    )

    indexes = {
        row[0]
        for row in admin_connection.execute(
            "select indexname from pg_indexes where tablename = %s",
            (INSTRUMENT_SNAPSHOTS_RELATION_NAME,),
        ).fetchall()
    }
    assert INSTRUMENT_SNAPSHOT_WINDOW_INDEX_NAME in indexes, indexes
