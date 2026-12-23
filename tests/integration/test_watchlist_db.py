"""Набор наблюдения `watchlist` на живой базе (`T-208` срез `R1`, `ADR-132`, эскиз `TZ §4.3`).

Оффлайновые половинки — `tests/unit/test_watchlist_store.py` (форма оператора и глаголов,
разборы отказа базы, закрытые перечни на подставном `executed`) и
`tests/contract/test_watchlist_carrier_contract.py` (реестры слов и мест отказа, имена охран,
текст ревизии `0018`, раздача прав `deploy/postgres/roles.sql` п. 3.7, контрольные значения
копий, имена проб живой половины и шаг job'а `миграции`). Здесь проверяется ровно то, что держит
**база**, а не код приложения:

* **форма отношения**: четыре колонки эскиза `§4.3` плюс суррогатный `id` (`ADR-132` п. 1 названный
  отступ 1), `uuid` у двух идентификаторов, `text` у опознавателя, `timestamptz` у момента;
  **вещественных колонок нет** (`REQ-storage-02`); заводского значения нет ни у одной колонки, и
  у `added_at` в частности нет `now()` — момент выставляет приложение (`§2.7`, приём
  `confirmed_at` без заводского значения у `ADR-114` и `captured_at` у `ADR-107`);
* **охраны кусаются, а не висят комментарием**: пустой `uid` и вторая строка той же пары
  отказывают **названным именем** ограничения и кодами `23514`/`23505`; отсутствующая учётная
  запись — `23503`. Имена читаются из каталога знаком равенства с закрытым перечнем
  `packages/storage/watchlist_names.py` (`ADR-132` п. 8), а порядок колонок пары и индекса —
  **вторым счётом** по `pg_constraint.conkey` и `pg_index.indkey` через `pg_attribute`
  (прецеденты `ADR-105` п. 14 п. 3 и `ADR-114` п. 5 п. 3: печать определения имени зарезервированные
  слова кавычками, и по ней порядок не читается);
* **поведение ссылки названо**: `fk_watchlist_user_id_users` держит `ON DELETE CASCADE`
  (`pg_constraint.confdeltype = 'c'`) — названное отступление от `RESTRICT` у подтверждений
  оператора (`ADR-114` п. 4), обоснованное `ADR-132` п. 4: ряд наблюдения — рабочее состояние
  пользователя, и снятая учётная запись не имеет права оставлять набор без владельца; при этом
  **архивация** состояния (`state = archived`, `ADR-020`) набор не снимает: строка учётной записи
  остаётся, и освобождённый логин не получает чужой список;
* **носитель работает под ролью приложения** (`SET ROLE` слушателем `connect`, приём находки
  `ADR-099` п. 13): добавление, повтор доставки, снятие и два счёта числа строк проходят,
  `TRUNCATE` отказывает `42501`; каталог привилегий отвечает **ровно четыре глагола DML** —
  раздача п. 3.7 явным перечнем, отзыва нет, потому что снятие наблюдения законно
  (`ADR-132` п. 7);
* **повтор доставки — исход, а не ряд**: `ON CONFLICT ON CONSTRAINT uq_watchlist_user_id_uid`
  гасит вторую вставку, число строк остаётся **одним**, а предъявленный момент **не передвигает**
  хранимый (`ADR-132` п. 6) — страница раздела `§9.3` п. 18 печатает набор по этой колонке, и
  передвинуть порядок задним числом второй вызов не вправе;
* **набор читается упорядоченно и не смешивается между учётными записями**: `added_at` плюс
  разрешающий `id` (`ADR-049` п. 3), потолок задаёт носитель, а агрегатный счёт сходится с
  перечнем двумя независимыми счётами (свой и SQL-ом);
* **имён `§8.7` срез не заводил и отношения в журнал не превращал**: три глагола носителя не
  добавляют ни одной строки `audit_log`, `AUDIT_ACTIONS` остаётся **43**, а `watchlist` — вне
  `APPEND_ONLY_TABLES` (`ADR-132` п. 7).

Чего здесь сознательно нет: страницы `§9.3` п. 18, маршрута и допусков (это веб-срез `T-208 R2`,
он же поднимет вопрос носителя значения для каталога), внешнего ключа на `instruments.uid`
(названо `ADR-132` п. 5 и `ADR-107` п. 3: клиента брокера нет — `ADR-054`), `trading_schedules`,
`instrument_trading_status` и `market_data_lag` (ждут того же клиента, `OQ-7`). Всё это — названный
остаток `ADR-132`.

Имя отношения подставляется композицией `psycopg.sql`, как в `test_warning_closure_db.py` и
`test_kill_switch_db.py`, и это держит отсутствие `S608` в файле без единого подавления.

Ряды, на которых работает половина, — **наведённые ряды пробы**, а не боевой набор: страница
раздела ещё не существует, и боевого набора у наблюдения нет вовсе. Опознаватели пробы начинаются
с префикса `CIT208R1`, учётные записи — с лога `ci-t208-r1-*`; уборка идёт по этому префиксу и по
учётным записям пробы (внешний ключ снимает строки набора каскадом — тем же поведением, которое
здесь измеряется), а не «по всей таблице», чтобы не выдать чужие строки за мусор.

Запуск: та же `TBOT_DB_URL`, что у `test_kill_switch_db.py` (схема поднята шагами job'а `миграции`
до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине PostgreSQL нет), при
заданной, но недоступной базе — падает, а не пропускается. Носитель не коммитит: набор публикует
сеанс вызывающей пробы, и это та же грань, что у `ADR-105`, `ADR-114` и `ADR-127`.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, cast
from uuid import UUID

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import Session

from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.identity.audit import AUDIT_ACTIONS
from packages.storage.base import APPEND_ONLY_TABLES
from packages.storage.models import USER_STATES, WatchlistRecord
from packages.storage.watchlist_names import (
    WATCHLIST_ADDED_AT_INDEX_NAME,
    WATCHLIST_PAIR_UNIQUE_NAME,
    WATCHLIST_PRIMARY_KEY_NAME,
    WATCHLIST_RELATION_NAME,
    WATCHLIST_UID_CHECK_NAME,
    WATCHLIST_USER_FK_NAME,
)
from packages.storage.watchlist_store import (
    WATCHLIST_ABSENT_PAIR_NO_ROW,
    WATCHLIST_ACCOUNT_ROW_ABSENT,
    WATCHLIST_ADDED_NEW_ROW,
    WATCHLIST_ENTRY_ADDED,
    WATCHLIST_ENTRY_KEPT,
    WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN,
    WATCHLIST_KEPT_SAME_BODY,
    WATCHLIST_REMOVED_EXISTING_ROW,
    WATCHLIST_ROW_ABSENT,
    WATCHLIST_ROW_REMOVED,
    WATCHLIST_ROWS_LIMIT_MAX,
    WatchlistDataError,
    WatchlistSetupError,
    add_watchlist_entry,
    count_watchlist_rows,
    remove_watchlist_entry,
    watchlist_rows,
)

_DB_URL: Final = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"
_RELATION: Final = WATCHLIST_RELATION_NAME

_CHECK_VIOLATION: Final = "23514"
_UNIQUE_VIOLATION: Final = "23505"
_FOREIGN_VIOLATION: Final = "23503"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

#: Префикс опознавателей пробы. Уборка снимает набор по этому префиксу, а не «по всей таблице»:
#: чужую строку нельзя выдать за мусор, а своя обязана быть названной (`ADR-132` п. 11).
_PROBE_UID_PREFIX: Final = "CIT208R1"
_PROBE_UID_FIRST: Final = "CIT208R1-SBTC000"
_PROBE_UID_SECOND: Final = "CIT208R1-SGBL000"
_PROBE_UID_THIRD: Final = "CIT208R1-TKBR000"

#: Логины учётных записей пробы: внешний ключ `user_id` требует существующую запись `users`.
_OWNER_LOGIN: Final = "ci-t208-r1-owner@example.test"
_OTHER_LOGIN: Final = "ci-t208-r1-other@example.test"

#: Законный argon2id-хэш пробной записи — то же значение, что у `test_warning_closure_db.py` и
#: `test_kill_switch_db.py`: этот файл меряет внешний ключ и набор, а не церемониалы входа.
_ARGON2ID: Final = (
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb29sZA"
    "$0k3Z0m1aK1P0d1kQ2w3e4r5t6y7u8i9o0p1q2r3s4t5u"
)

#: Моменты добавления: далёкое прошлое и **разные** — часть замера. Порядок набора читается этой
#: колонкой, а заводского `now()` у неё нет (`§2.7`).
_MOMENT_FIRST: Final = datetime(2019, 4, 1, 12, 0, tzinfo=UTC)
_MOMENT_SECOND: Final = _MOMENT_FIRST + timedelta(minutes=7)
_MOMENT_THIRD: Final = _MOMENT_FIRST + timedelta(minutes=13)

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── фикстуры: владелец схемы, роль приложения, сеансы носителя ────────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: применяет права, убирает за файлом, бьёт прямым SQL.

    `autocommit=True` — как у `test_kill_switch_db.py` и `test_warning_closure_db.py`: у файла
    есть собственные `BEGIN`/`ROLLBACK`, и без autocommit выданные права могли бы не дойти до
    следующей пробы.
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


@pytest.fixture
def app_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение, в котором текущая роль — приложение: прямые запросы от имени `tbot_app`.

    Отдельное соединение, а не `SET ROLE` на соединении владельца: отзыв прав обязан мериться на
    соединении, которое **не может** его снять (приём `ADR-114`).
    """
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    connection.execute(sql.SQL("set role {}").format(sql.Identifier(_APP_ROLE)))
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def engine() -> Iterator[Engine]:
    """Движок носителя: адрес прогоняется через `sqlalchemy_url` (`ADR-018`)."""
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


def _app_engine(source: Engine) -> Engine:
    """Движок, где текущая роль — приложение: `SET ROLE` слушателем `connect` (приём `ADR-099`).

    Отдельное соединение обязательно: `SET ROLE` на заранее взятом соединении владельца схемы с
    `commit()` до базы не доходил, и носитель докладывал «вставлено», а счётчик владельца насчитывал
    ноль строк (находка живого прогона `ADR-099` п. 13).
    """
    created = create_engine(source.url, pool_pre_ping=True)

    def _set_app_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute(sql.SQL("set role {}").format(sql.Identifier(_APP_ROLE)))
        cursor.close()

    event.listen(created, "connect", _set_app_role)
    return created


@pytest.fixture
def app_session(engine: Engine) -> Iterator[Session]:
    """Сеанс носителя под ролью приложения."""
    app_engine = _app_engine(engine)
    current = Session(bind=app_engine)
    try:
        yield current
    finally:
        current.rollback()
        current.close()
        app_engine.dispose()


@pytest.fixture
def owner(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> UUID:
    """Учётная запись-владелец набора: внешний ключ `user_id` требует существующую запись."""
    return _make_account(admin_connection, _OWNER_LOGIN)


@pytest.fixture
def other(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> UUID:
    """Вторая учётная запись: набор одной не имеет права читаться другой."""
    return _make_account(admin_connection, _OTHER_LOGIN)


def _make_account(
    connection: psycopg.Connection[tuple[Any, ...]],
    login: str,
    state: str = "active",
) -> UUID:
    """Создать учётную запись пробы: только колонки `users`, без церемониалов входа (`ADR-023`)."""
    assert state in USER_STATES, f"состояние {state!r} вне закрытого набора `USER_STATES`"
    account_id = uuid.uuid4()
    connection.execute(
        "insert into users (id, login, role, state, password_hash) "
        "values (%s, %s, 'admin', %s, %s)",
        (str(account_id), login, state, _ARGON2ID),
    )
    return account_id


@pytest.fixture(autouse=True)
def _state_is_clean(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    """Ряды и учётные записи пробы снимаются до и после каждой пробы.

    Уборка идёт по префиксу опознавателя и по логинам пробы: страница `§9.3` п. 18 ещё не
    построена, и боевого набора у наблюдения нет, но «почистить таблицу целиком» всё равно
    означало бы стереть чужое состояние, если его заведёт следующий срез. Удаление учётной записи
    снимает её строки набора каскадом — ровно тем поведением, которое здесь измеряется.
    """
    _clean_probe_state(admin_connection)
    yield
    _clean_probe_state(admin_connection)


def _clean_probe_state(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    connection.execute(
        "delete from users where login = any(%s)",
        ([_OWNER_LOGIN, _OTHER_LOGIN],),
    )
    connection.execute(
        sql.SQL("delete from {} where uid like %s").format(sql.Identifier(_RELATION)),
        (f"{_PROBE_UID_PREFIX}%",),
    )


# ─── помощники замера ───────────────────────────────────────────────────────────────────────


def _columns(cursor: psycopg.Cursor[tuple[Any, ...]]) -> list[str]:
    """Имена колонок ответа: mypy видит `description | None`, отказ обязан быть назван."""
    description = cursor.description
    assert description is not None, "у ответа нет описания колонок"
    return [column.name for column in description]


def _scalar(
    connection: psycopg.Connection[tuple[Any, ...]],
    query: sql.SQL | sql.Composed | str,
    params: tuple[Any, ...] = (),
) -> object:
    row = connection.execute(query, params).fetchone()
    assert row is not None
    return row[0]


def _relation_count(connection: psycopg.Connection[tuple[Any, ...]]) -> int:
    """Независимый счёт строк набора — SQL, а не счётчик носителя."""
    value = _scalar(
        connection, sql.SQL("select count(*) from {}").format(sql.Identifier(_RELATION))
    )
    assert isinstance(value, int)
    return value


def _account_count(
    connection: psycopg.Connection[tuple[Any, ...]], account: UUID
) -> list[tuple[str, datetime]]:
    """Состояние набора одной учётной записи прямо из базы: опознаватель и момент, по порядку."""
    rows = connection.execute(
        sql.SQL("select uid, added_at from {} where user_id = %s order by added_at, uid").format(
            sql.Identifier(_RELATION)
        ),
        (account,),
    ).fetchall()
    return [(str(row[0]), row[1]) for row in rows]


def _raw_pair_insert(
    connection: psycopg.Connection[tuple[Any, ...]],
    account: UUID,
    uid: str,
    moment: datetime,
) -> None:
    """Прямая вставка пары в обход носителя: проверка того, что держит база, а не слой."""
    connection.execute(
        sql.SQL("insert into {} (id, user_id, uid, added_at) values (%s, %s, %s, %s)").format(
            sql.Identifier(_RELATION)
        ),
        (str(uuid.uuid4()), str(account), uid, moment),
    )


def _constraint_columns(
    connection: psycopg.Connection[tuple[Any, ...]], constraint_name: str
) -> tuple[str, str]:
    """Колонки ограничения **номерами столбцов** через `pg_attribute` (не печатью определения).

    `pg_constraint.conkey` печатается списком `{2,3}`; порядок читается по номерам, а кавычки по
    зарезервированному имени база добавляет сама (находки живых прогонов `ADR-105` п. 14 п. 3 и
    `ADR-099` п. 13).
    """
    row = connection.execute(
        "select con.contype, "
        "(select string_agg(att.attname, ',' order by k.ord) "
        "   from unnest(con.conkey) with ordinality as k(attnum, ord) "
        "   join pg_attribute att on att.attrelid = con.conrelid and att.attnum = k.attnum) "
        "from pg_constraint con "
        "join pg_class cls on cls.oid = con.conrelid "
        "where cls.relname = %s and cls.relnamespace = current_schema()::regnamespace "
        "and con.conname = %s",
        (_RELATION, constraint_name),
    ).fetchone()
    assert row is not None, f"ограничения {constraint_name} в каталоге нет"
    return str(row[0]), str(row[1])


def _index_columns(
    connection: psycopg.Connection[tuple[Any, ...]], index_name: str
) -> tuple[str, str, str]:
    """Колонки индекса так же вторым счётом: `pg_index.indkey` + `pg_attribute` (`ADR-114` п. 5)."""
    row = connection.execute(
        "select idx.indisunique::text, idx.indisprimary::text, "
        "(select string_agg(att.attname, ',' order by k.ord) "
        "   from unnest(idx.indkey) with ordinality as k(attnum, ord) "
        "   join pg_attribute att on att.attrelid = idx.indrelid and att.attnum = k.attnum) "
        "from pg_index idx "
        "join pg_class parent on parent.oid = idx.indrelid "
        "join pg_class child on child.oid = idx.indexrelid "
        "where parent.relname = %s and parent.relnamespace = current_schema()::regnamespace "
        "and child.relname = %s",
        (_RELATION, index_name),
    ).fetchone()
    assert row is not None, f"индекса {index_name} в каталоге нет"
    return str(row[0]), str(row[1]), str(row[2])


def _watchlist_journal_rows(connection: psycopg.Connection[tuple[Any, ...]]) -> list[str]:
    """Строки журнала, называющие наблюдение: своего имени `§8.7` у среза нет, список обязан пуст.

    Иска по всей таблице нет намеренно: соседние живые половины записывают законные строки
    журнала, и их отсутствие было бы ложным ожиданием.
    """
    rows = connection.execute(
        "select action from audit_log where action ilike %s or action ilike %s",
        ("%watch%", "%наблюд%"),
    ).fetchall()
    return [str(row[0]) for row in rows]


# ─── форма отношения и охраны: база, а не код приложения ─────────────────────────────────────


def test_форма_отношения_колонки_типы_и_отсутствие_заводских_значений(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Четыре колонки эскиза плюс суррогатный `id`; `added_at` без `now()` (`§2.7`)."""
    rows = admin_connection.execute(
        "select column_name, data_type, is_nullable, column_default, "
        "coalesce(identity_generation, '') "
        "from information_schema.columns where table_name = %s order by ordinal_position",
        (_RELATION,),
    ).fetchall()
    by_name = {row[0]: row for row in rows}
    assert set(by_name) == {"id", "user_id", "uid", "added_at"}, (
        f"состав колонок разошёлся с эскизом `§4.3` + названным суррогатным ключом "
        f"({sorted(by_name)})"
    )
    types = {name: by_name[name][1] for name in by_name}
    assert types == {
        "id": "uuid",
        "user_id": "uuid",
        "uid": "text",
        "added_at": "timestamp with time zone",
    }, f"типы колонок разошлись (`REQ-storage-02`: вещественных быть не должно): {types}"
    nullable = {name for name in by_name if by_name[name][2] == "YES"}
    assert not nullable, f"колонки строки наблюдения обязаны быть заполнены: {sorted(nullable)}"
    # Заводского значения нет ни у одной колонки: у `id` его не выдаёт база (`uuid7` выставляет
    # слой), у `added_at` нет `now()` — иначе «наблюдаю с момента X» держалось бы временем строки,
    # а не действиями пользователя (`§2.7`, приём `confirmed_at` у `ADR-114`).
    with_default = {name for name in by_name if by_name[name][3]}
    assert not with_default, f"заводские значения: {sorted(with_default)}"
    with_identity = {name for name in by_name if by_name[name][4]}
    assert not with_identity, f"у идентификатора ряда нет счёта-последовательности: {with_identity}"


def test_охраны_стоят_в_каталоге_под_именами_из_носителя(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Первичный ключ, уникальная пара, ссылка и `CHECK`: имена — знаком равенства с перечнем."""
    names = {
        row[0]
        for row in admin_connection.execute(
            "select con.conname, con.contype from pg_constraint con "
            "join pg_class cls on cls.oid = con.conrelid "
            "where cls.relname = %s and cls.relnamespace = current_schema()::regnamespace",
            (_RELATION,),
        ).fetchall()
    }
    assert names == {
        WATCHLIST_PRIMARY_KEY_NAME,
        WATCHLIST_PAIR_UNIQUE_NAME,
        WATCHLIST_USER_FK_NAME,
        WATCHLIST_UID_CHECK_NAME,
    }, f"охраны разошлись с закрытым перечнем носителя: {sorted(names)}"


def test_порядок_колонок_пары_первичного_ключа_и_индекса_мерится_вторым_счётом(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Порядок держат номера столбцов каталога, а не печать определения с кавычками."""
    pair_kind, pair_columns = _constraint_columns(admin_connection, WATCHLIST_PAIR_UNIQUE_NAME)
    assert pair_kind == "u", f"пара держится не уникальным ограничением: {pair_kind}"
    assert pair_columns == "user_id,uid", f"порядок колонок пары разошёлся: {pair_columns}"

    key_kind, key_columns = _constraint_columns(admin_connection, WATCHLIST_PRIMARY_KEY_NAME)
    assert key_kind == "p", f"первичный ключ ряда не первичный: {key_kind}"
    assert key_columns == "id", f"первичный ключ ряда не одиночный: {key_columns}"

    unique_flag, primary_flag, index_columns = _index_columns(
        admin_connection, WATCHLIST_ADDED_AT_INDEX_NAME
    )
    assert unique_flag == "false", f"индекс окна чтения стал уникальным: {index_columns}"
    assert primary_flag == "false", f"индекс окна чтения стал первичным ключом: {index_columns}"
    assert (
        index_columns == "user_id,added_at"
    ), f"порядок колонок индекса чтения разошёлся: {index_columns}"

    indexes = sorted(
        row[0]
        for row in admin_connection.execute(
            "select child.relname from pg_index idx "
            "join pg_class parent on parent.oid = idx.indrelid "
            "join pg_class child on child.oid = idx.indexrelid "
            "where parent.relname = %s and parent.relnamespace = current_schema()::regnamespace",
            (_RELATION,),
        ).fetchall()
    )
    assert indexes == sorted(
        [
            WATCHLIST_PRIMARY_KEY_NAME,
            WATCHLIST_PAIR_UNIQUE_NAME,
            WATCHLIST_ADDED_AT_INDEX_NAME,
        ]
    ), f"набор индексов разошёлся: {indexes}"


def test_ссылка_на_учётную_запись_держит_cascade_это_названное_отступление(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`pg_constraint.confdeltype = 'c'`: снятая учётная запись не оставляет набор без владельца.

    Эскиз `§4.3` пишет `REFERENCES users(id)` без слова о поведении удаления, и выбор `CASCADE`
    назван `ADR-132` п. 4 отдельно от `RESTRICT` у подтверждений оператора (`ADR-114` п. 4).
    Каталожное имя колонки типа удаления — `confdeltype`, а не `condeltype` (тот же род находки,
    что `partstrat` у `ADR-098` п. 15 и `rolcreaterole` у `ADR-108` п. 15).
    """
    row = admin_connection.execute(
        "select con.confdeltype, con.confrelid::regclass::text from pg_constraint con "
        "join pg_class cls on cls.oid = con.conrelid "
        "where cls.relname = %s and cls.relnamespace = current_schema()::regnamespace "
        "and con.conname = %s",
        (_RELATION, WATCHLIST_USER_FK_NAME),
    ).fetchone()
    assert row is not None, "внешнего ключа на `users` в каталоге нет"
    assert str(row[0]) == "c", f"поведение ссылки разошлось с `ADR-132` п. 4: {row[0]}"
    assert str(row[1]) == "users", f"ссылка ведёт не в `users`: {row[1]}"


def test_пустой_uid_отвергает_база_именем_охраны(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Прямой SQL без носителя: пустой опознаватель — `23514` именем `ck_watchlist_uid_not_blank`."""
    with pytest.raises(psycopg.errors.CheckViolation) as caught:
        _raw_pair_insert(admin_connection, owner, "", _MOMENT_FIRST)
    assert caught.value.sqlstate == _CHECK_VIOLATION
    assert WATCHLIST_UID_CHECK_NAME in str(caught.value), str(caught.value)
    assert _relation_count(admin_connection) == 0, "отказ оставил ряд наблюдения"


def test_второго_ряда_одной_пары_база_не_даёт_именем_ограничения(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Две прямые вставки той же пары — `23505` именем `uq_watchlist_user_id_uid`.

    Носитель повтор называет **исходом**, а отказом; база при этом остаётся единственным держателем
    правила: вставка в обход носителя тоже не создаёт второй ряд (`ADR-132` п. 3).
    """
    _raw_pair_insert(admin_connection, owner, _PROBE_UID_FIRST, _MOMENT_FIRST)
    with pytest.raises(psycopg.errors.UniqueViolation) as caught:
        _raw_pair_insert(admin_connection, owner, _PROBE_UID_FIRST, _MOMENT_SECOND)
    assert caught.value.sqlstate == _UNIQUE_VIOLATION
    assert WATCHLIST_PAIR_UNIQUE_NAME in str(caught.value), str(caught.value)
    assert _relation_count(admin_connection) == 1, "пара породила второй ряд"
    assert _account_count(admin_connection, owner) == [
        (_PROBE_UID_FIRST, _MOMENT_FIRST)
    ], "отказ всё же передвинул момент добавления: хранимое значение обязано остаться прежним"


def test_наблюдения_без_учётной_записи_база_не_принимает(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Чужой `user_id` — `23503`: ряд наблюдения обязана иметь хозяина (`ADR-132` п. 4)."""
    with pytest.raises(psycopg.errors.ForeignKeyViolation) as caught:
        _raw_pair_insert(admin_connection, uuid.uuid4(), _PROBE_UID_FIRST, _MOMENT_FIRST)
    assert caught.value.sqlstate == _FOREIGN_VIOLATION
    assert WATCHLIST_USER_FK_NAME in str(caught.value), str(caught.value)
    assert _relation_count(admin_connection) == 0


def test_разные_учётные_записи_добавляют_один_и_тот_же_инструмент(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
    other: UUID,
) -> None:
    """Пара содержит хозяина: один инструмент у двух записей — **два** законных ряда."""
    _raw_pair_insert(admin_connection, owner, _PROBE_UID_FIRST, _MOMENT_FIRST)
    _raw_pair_insert(admin_connection, other, _PROBE_UID_FIRST, _MOMENT_SECOND)
    assert _relation_count(admin_connection) == 2
    assert _account_count(admin_connection, owner) == [(_PROBE_UID_FIRST, _MOMENT_FIRST)]
    assert _account_count(admin_connection, other) == [(_PROBE_UID_FIRST, _MOMENT_SECOND)]


# ─── глаголы носителя под ролью приложения ─────────────────────────────────────────────────


def test_добавление_рядом_одного_вызова_и_перечитка_носителем(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Один вызов глагола — три счёта: ряд базы, перечитка слоя, независимый счётчик."""
    outcome = add_watchlist_entry(
        app_session, user_id=owner, uid=_PROBE_UID_FIRST, added_at=_MOMENT_FIRST
    )
    app_session.commit()
    assert outcome.verdict == WATCHLIST_ENTRY_ADDED
    assert outcome.reason == WATCHLIST_ADDED_NEW_ROW
    assert outcome.body() == (owner, _PROBE_UID_FIRST, _MOMENT_FIRST)
    assert outcome.entry is not None
    assert outcome.entry.id is not None

    stored = _account_count(admin_connection, owner)
    assert stored == [(_PROBE_UID_FIRST, _MOMENT_FIRST)], f"состояние набора разошлось: {stored}"
    assert _relation_count(admin_connection) == 1

    entries = watchlist_rows(app_session, user_id=owner)
    assert [(entry.uid, entry.added_at) for entry in entries] == [(_PROBE_UID_FIRST, _MOMENT_FIRST)]
    assert entries[0].id == outcome.entry.id
    assert count_watchlist_rows(app_session, user_id=owner) == 1

    # Срез не заводит имён `§8.7`: действие наблюдения страницей будет писаться журналом того
    # среза, а здесь носитель не имеет права добавлять ни одной строки.
    assert _watchlist_journal_rows(admin_connection) == []


def test_повтор_доставки_той_же_пары_не_плодит_дублей_и_не_двигает_момент(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Исход «набор не изменился» двумя причинами; ряд один, момент прежний (`ADR-132` п. 6)."""
    first = add_watchlist_entry(
        app_session, user_id=owner, uid=_PROBE_UID_FIRST, added_at=_MOMENT_FIRST
    )
    app_session.commit()
    assert first.verdict == WATCHLIST_ENTRY_ADDED

    same = add_watchlist_entry(
        app_session, user_id=owner, uid=_PROBE_UID_FIRST, added_at=_MOMENT_FIRST
    )
    app_session.commit()
    assert same.verdict == WATCHLIST_ENTRY_KEPT
    assert same.reason == WATCHLIST_KEPT_SAME_BODY
    assert same.body() == (owner, _PROBE_UID_FIRST, _MOMENT_FIRST)
    assert same.entry is not None
    assert first.entry is not None
    assert same.entry.id == first.entry.id, "повтор доставки подменил ряд"

    later = add_watchlist_entry(
        app_session, user_id=owner, uid=_PROBE_UID_FIRST, added_at=_MOMENT_SECOND
    )
    app_session.commit()
    assert later.verdict == WATCHLIST_ENTRY_KEPT
    assert later.reason == WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN
    # Тело в исходе — то, что лежит в базе, а не то, о чём просили (приём `ADR-114` п. 5).
    assert later.body() == (owner, _PROBE_UID_FIRST, _MOMENT_FIRST)

    assert _relation_count(admin_connection) == 1, "повтор доставки создал второй ряд"
    assert _account_count(admin_connection, owner) == [
        (_PROBE_UID_FIRST, _MOMENT_FIRST)
    ], "предъявленный момент передвинул хранимый порядок набора"
    assert count_watchlist_rows(app_session, user_id=owner) == 1


def test_гонка_двух_сеансов_не_плодит_второго_ряда(
    engine: Engine,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Два сеанса вносят одну пару: второй гасится `ON CONFLICT ON CONSTRAINT` и читается состоянием.

    Прямая вставка между чтением пары и вставкой — то же состояние, что гонка двух веб-запросов
    (`ADR-132` п. 6). Проверяется без ожидания: ряд вставляет владелец схемы, а глагол носителя
    приходит вторым.
    """
    _raw_pair_insert(admin_connection, owner, _PROBE_UID_SECOND, _MOMENT_FIRST)
    raced = _app_engine(engine)
    session = Session(bind=raced)
    try:
        outcome = add_watchlist_entry(
            session, user_id=owner, uid=_PROBE_UID_SECOND, added_at=_MOMENT_THIRD
        )
        session.commit()
    finally:
        session.close()
        raced.dispose()

    assert outcome.verdict == WATCHLIST_ENTRY_KEPT
    assert outcome.reason == WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN
    assert outcome.body() == (owner, _PROBE_UID_SECOND, _MOMENT_FIRST)
    assert _relation_count(admin_connection) == 1, "гонка породила второй ряд наблюдения"


def test_снятие_наблюдения_снимает_ряд_и_называет_его_тело(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """`DELETE` с `RETURNING`: исход «ряд снят», тело снятого ряда, независимый счёт после."""
    added = add_watchlist_entry(
        app_session, user_id=owner, uid=_PROBE_UID_FIRST, added_at=_MOMENT_FIRST
    )
    app_session.commit()
    assert added.entry is not None

    removed = remove_watchlist_entry(app_session, user_id=owner, uid=_PROBE_UID_FIRST)
    app_session.commit()
    assert removed.verdict == WATCHLIST_ROW_REMOVED
    assert removed.reason == WATCHLIST_REMOVED_EXISTING_ROW
    assert removed.body() == (owner, _PROBE_UID_FIRST, _MOMENT_FIRST)
    assert added.entry is not None
    assert removed.entry is not None
    assert removed.entry.id == added.entry.id, "снятие назвало чужой ряд"

    assert _relation_count(admin_connection) == 0
    assert watchlist_rows(app_session, user_id=owner) == []
    assert count_watchlist_rows(app_session, user_id=owner) == 0


def test_снятие_несуществующей_пары_вердикт_а_не_отказ(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """«Снимать нечего» — вердикт `WATCHLIST_ROW_ABSENT`, а не исключение (`ADR-132` п. 6)."""
    outcome = remove_watchlist_entry(app_session, user_id=owner, uid=_PROBE_UID_THIRD)
    app_session.commit()
    assert outcome.verdict == WATCHLIST_ROW_ABSENT
    assert outcome.reason == WATCHLIST_ABSENT_PAIR_NO_ROW
    assert outcome.entry is None
    assert outcome.body() is None
    assert _relation_count(admin_connection) == 0


def test_добавление_без_учётной_записи_отсекается_слоем_до_оператора(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Хозяина проверяет носитель: чужой `user_id` не доходит до `INSERT` (`ADR-132` п. 4)."""
    with pytest.raises(WatchlistDataError) as caught:
        add_watchlist_entry(
            app_session, user_id=uuid.uuid4(), uid=_PROBE_UID_FIRST, added_at=_MOMENT_FIRST
        )
    assert WATCHLIST_ACCOUNT_ROW_ABSENT in str(caught.value), str(caught.value)
    assert _relation_count(admin_connection) == 0


def test_носитель_отсекает_кривые_аргументы_до_обращения_к_базе(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Пустой опознаватель, наивный момент и потолок вне коридора — отказ до всякого оператора."""
    bad_uids: tuple[str, ...] = (
        cast("str", ""),
        cast("str", "   "),
        cast("str", None),
        cast("str", 7),
    )
    for bad_uid in bad_uids:
        with pytest.raises(WatchlistSetupError):
            add_watchlist_entry(
                app_session,
                user_id=owner,
                uid=bad_uid,
                added_at=_MOMENT_FIRST,
            )
    naive = _MOMENT_FIRST.replace(tzinfo=None)
    bad_moments: tuple[datetime, ...] = (
        naive,
        cast("datetime", None),
        cast("datetime", "2019-04-01T12:00:00+00:00"),
    )
    for bad_moment in bad_moments:
        with pytest.raises(WatchlistSetupError):
            add_watchlist_entry(
                app_session,
                user_id=owner,
                uid=_PROBE_UID_FIRST,
                added_at=bad_moment,
            )
    bad_limits: tuple[int, ...] = (
        0,
        WATCHLIST_ROWS_LIMIT_MAX + 1,
        cast("int", None),
    )
    for bad_limit in bad_limits:
        with pytest.raises(WatchlistSetupError):
            watchlist_rows(
                app_session,
                user_id=owner,
                limit=bad_limit,
            )
    assert _relation_count(admin_connection) == 0, "отказ аргументов всё же тронул набор"


def test_набор_одной_записи_не_виден_другой_и_читается_по_моменту(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
    other: UUID,
) -> None:
    """Порядок — `added_at` с разрешающим `id`; изоляция по хозяину; потолок задаёт носитель."""
    add_watchlist_entry(app_session, user_id=owner, uid=_PROBE_UID_THIRD, added_at=_MOMENT_THIRD)
    add_watchlist_entry(app_session, user_id=owner, uid=_PROBE_UID_FIRST, added_at=_MOMENT_FIRST)
    add_watchlist_entry(app_session, user_id=owner, uid=_PROBE_UID_SECOND, added_at=_MOMENT_SECOND)
    add_watchlist_entry(app_session, user_id=other, uid=_PROBE_UID_FIRST, added_at=_MOMENT_SECOND)
    app_session.commit()

    entries = watchlist_rows(app_session, user_id=owner)
    assert [entry.uid for entry in entries] == [
        _PROBE_UID_FIRST,
        _PROBE_UID_SECOND,
        _PROBE_UID_THIRD,
    ], f"порядок набора разошёлся: {[entry.uid for entry in entries]}"
    assert [entry.added_at for entry in entries] == [
        _MOMENT_FIRST,
        _MOMENT_SECOND,
        _MOMENT_THIRD,
    ]
    assert all(entry.user_id == owner for entry in entries)

    two = watchlist_rows(app_session, user_id=owner, limit=2)
    assert [entry.uid for entry in two] == [_PROBE_UID_FIRST, _PROBE_UID_SECOND]
    assert count_watchlist_rows(app_session, user_id=owner) == 3
    assert count_watchlist_rows(app_session, user_id=other) == 1
    assert [entry.uid for entry in watchlist_rows(app_session, user_id=other)] == [_PROBE_UID_FIRST]
    assert _relation_count(admin_connection) == 4


def test_агрегатный_счёт_носителя_сходится_с_счётом_базы(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Два независимых счёта одного числа: `count(*)` слоя и `count(*)` прям SQL-ом."""
    for uid, moment in (
        (_PROBE_UID_FIRST, _MOMENT_FIRST),
        (_PROBE_UID_SECOND, _MOMENT_SECOND),
    ):
        add_watchlist_entry(app_session, user_id=owner, uid=uid, added_at=moment)
    app_session.commit()

    assert count_watchlist_rows(app_session, user_id=owner) == 2
    direct = admin_connection.execute(
        sql.SQL("select count(*) from {} where user_id = %s").format(sql.Identifier(_RELATION)),
        (owner,),
    ).fetchone()
    assert direct is not None
    assert int(direct[0]) == count_watchlist_rows(app_session, user_id=owner)
    assert len(watchlist_rows(app_session, user_id=owner)) == 2


# ─── поведение ссылки и прав ───────────────────────────────────────────────────────────────


def test_архивация_учётной_записи_набор_не_снимает(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """`state = archived` — учётная запись живёт, и её набор остаётся (`ADR-020`, `ADR-132` п. 4)."""
    _raw_pair_insert(admin_connection, owner, _PROBE_UID_FIRST, _MOMENT_FIRST)
    admin_connection.execute("update users set state = 'archived' where id = %s", (owner,))
    assert _relation_count(admin_connection) == 1
    assert _account_count(admin_connection, owner) == [(_PROBE_UID_FIRST, _MOMENT_FIRST)]


def test_удаление_учётной_записи_снимает_набор_каскадом(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Освобождённый логин не получает чужой список: `ON DELETE CASCADE` исполняется базой."""
    _raw_pair_insert(admin_connection, owner, _PROBE_UID_FIRST, _MOMENT_FIRST)
    _raw_pair_insert(admin_connection, owner, _PROBE_UID_SECOND, _MOMENT_SECOND)
    assert _relation_count(admin_connection) == 2
    admin_connection.execute("delete from users where id = %s", (owner,))
    assert _relation_count(admin_connection) == 0, "ряды наблюдения пережили владельца"


def test_набор_правит_роль_приложения_четырьмя_глаголами_без_усечения(
    app_connection: psycopg.Connection[tuple[Any, ...]],
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    owner: UUID,
) -> None:
    """Строка наблюдения — рабочее состояние: четыре глагола выданы явным перечнем п. 3.7.

    Противоположность журнальным половинам (`ADR-105` п. 8, `ADR-114` п. 9, `ADR-127` п. 11):
    здесь `UPDATE` и `DELETE` **проходят**, а каталог привилегий отвечает ровно четыре глагола DML;
    `TRUNCATE` отказывает `42501`, потому что усечения набора носитель не заводит (`ADR-132` п. 7).
    """
    privileges = admin_connection.execute(
        "select privilege_type from information_schema.role_table_grants "
        "where table_name = %s and grantee = %s order by privilege_type",
        (_RELATION, _APP_ROLE),
    ).fetchall()
    assert [row[0] for row in privileges] == [
        "DELETE",
        "INSERT",
        "SELECT",
        "UPDATE",
    ], f"раздача прав разошлась с явным перечнем ролей: {privileges}"

    # Каждый глагол — своим набором параметров (находка живого прогона `ADR-114` п. 5 п. 3).
    app_connection.execute("begin")
    try:
        app_connection.execute(
            sql.SQL("insert into {} (id, user_id, uid, added_at) values (%s, %s, %s, %s)").format(
                sql.Identifier(_RELATION)
            ),
            (str(uuid.uuid4()), str(owner), _PROBE_UID_FIRST, _MOMENT_FIRST),
        )
        app_connection.execute(
            sql.SQL("select count(*) from {} where user_id = %s").format(sql.Identifier(_RELATION)),
            (owner,),
        )
        app_connection.execute(
            sql.SQL("update {} set added_at = %s where uid = %s").format(sql.Identifier(_RELATION)),
            (_MOMENT_SECOND, _PROBE_UID_FIRST),
        )
        app_connection.execute(
            sql.SQL("delete from {} where uid = %s").format(sql.Identifier(_RELATION)),
            (_PROBE_UID_FIRST,),
        )
    finally:
        app_connection.execute("rollback")

    with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
        app_connection.execute(sql.SQL("truncate table {}").format(sql.Identifier(_RELATION)))
    assert caught.value.sqlstate == _INSUFFICIENT_PRIVILEGE
    assert _RELATION in str(caught.value), str(caught.value)


def test_носитель_не_правит_журнал_и_отношение_не_append_only(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Ни своего имени `§8.7`, ни права на отзыв строк: журнал остаётся единственным журналом."""
    assert (
        WATCHLIST_RELATION_NAME not in APPEND_ONLY_TABLES
    ), "набор наблюдения попал в append-only: снятие наблюдения стало бы невозможным"
    assert len(AUDIT_ACTIONS) == 43, f"реестр §8.7 изменился: {len(AUDIT_ACTIONS)}"
    assert "backtest.warning_closed" in AUDIT_ACTIONS, "реестр §8.7 потерял имя предыдущего среза"
    assert (
        _watchlist_journal_rows(admin_connection) == []
    ), "в журнале появилось действие наблюдения: имени §8.7 срез не заводил"


def test_повторный_roles_sql_ролью_владельцем_не_теряет_раздачи(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Идемпотентность прав: второй прогон `roles.sql` оставляет четыре глагола и отказ усечения."""
    admin_connection.execute(_ROLES_SQL)
    granted = admin_connection.execute(
        "select privilege_type from information_schema.role_table_grants "
        "where table_name = %s and grantee = %s order by privilege_type",
        (_RELATION, _APP_ROLE),
    ).fetchall()
    assert [row[0] for row in granted] == ["DELETE", "INSERT", "SELECT", "UPDATE"]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_connection.execute(sql.SQL("truncate table {}").format(sql.Identifier(_RELATION)))


def test_модель_номера_и_колонки_совпадают_с_каталогом(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """ORM-модель и каталог сходятся именами: `ADR-107` п. 8 — второй список колонок не заводится."""
    assert WatchlistRecord.__tablename__ == _RELATION
    mapped = sorted(str(column.name) for column in WatchlistRecord.__table__.columns)
    catalog = sorted(
        row[0]
        for row in admin_connection.execute(
            "select column_name from information_schema.columns "
            "where table_name = %s and table_schema = current_schema()",
            (_RELATION,),
        ).fetchall()
    )
    assert mapped == catalog, f"колонки модели разошлись с каталогом: {mapped} vs {catalog}"
