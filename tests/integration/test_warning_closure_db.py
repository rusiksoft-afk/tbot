"""Подтверждения оператора, закрывающие предупреждения, на живой базе (`T-506` срез `R5`, `ADR-114`).

Оффлайновые половинки — `tests/unit/test_warning_closure_store.py` (форма оператора, разборы
отказа, закрытые перечни на подставном `executed`) и
оффлайн-гейт в `tests/contract/test_backtest_engine_contract.py` (реестры слов и мест отказа,
имена охран, текст ревизии `0016`, права `deploy/postgres/roles.sql`, контрольные значения копий,
имена проб живой половины и шаг job'а `миграции`). Здесь проверяется ровно то, что держит **база**, а не код приложения:

* **форма отношения**: девять колонок, `timestamptz` у двух моментов, `bigint` у ссылки на журнал,
  состав пары читается **двумя** каталожными счётами (`pg_constraint.conkey` и `pg_index.indkey`):
  номера столбцов переводит в имена `pg_attribute`, и счёта сверяются друг с другом — вычитание
  единицы из `indkey` красит пробу (замер первого живого прогона: база назвала ключ `2 3`,
  `ADR-114` п. 5.1);
  `uuid` у двух идентификаторов; **вещественных колонок нет** (`REQ-storage-02`); пустых колонок
  нет; заводское значение есть ровно у `created_at` — у `confirmed_at` его нет намеренно, иначе
  «снова закрытым» держалось бы временем, а не подтверждением (`§11.4` в редакции `ADR-113`,
  `ADR-114` п. 7 п. 2), а у `id` заводского значения нет вовсе: идентификатор выдаёт приложение
  (`§2.7`);
* **охраны кусаются, а не висят комментарием**: код вне домена `§11.4`, имя прогона вне окна
  грамматики, отпечаток не по форме, чужая строка журнала и чужая учётная запись отказывают
  **названным именем** ограничения и кодом состояния. Имена охран читаются из каталога, а состав
  уникальной пары — **вторым счётом** по `pg_constraint.conkey` и `pg_index`: порядок колонок в
  напечатанном определении — проза, а не доказательство (находка живого прогона `ADR-105` п. 14
  п. 3);
* **двух подтверждений одного кода не бывает**: `uq_backtest_warning_closures_run_uid_warning_code`
  отказывает второй ряд `23505`, а счётчик по паре остаётся единицей. Ветка перечитки после
  отказа (`CLOSURE_ROW_ALREADY_CLOSED_*` при гонке двух сессий) измерена оффлайновой пробой на
  подставном `IntegrityError`: на живой базе момент между чтением пары и вставкой не задать
  детерминированно, и это названная граница живой половины (`ADR-114` п. 12 п. 3), а не
  недосказанность;
* **повтор доставки не пишет ни ряда, ни события**: вердикт «уже закрыто тем же подтверждением»,
  `count(*)` по паре — один, число строк `backtest.warning_closed` этого прогона — одна;
* **другое подтверждение той же пары называется словом, а не вторым рядом**: иное содержимое
  записи и иной автор дают исход «закрыто другим подтверждением», хранимый ряд не меняется (ни
  автор, ни отпечатки) — append-only рядом с правами базы держит и предикат носителя;
* **состояние читается по содержимому прогона, а не по его имени**: `closed_warning_codes` отвечает
  `{код}` для разобранной записи с теми же отпечатками и пустым множеством — для записи с другим
  содержимым при том же `run_uid`; это и есть смысл двух отпечатков в ряду (`ADR-092`, `ADR-114`
  п. 5);
* **подтверждение не держится временем**: ряд с `confirmed_at` 2019 года читается закрытым, а
  `created_at` у него — позже момента подтверждения; две колонки моментов и есть ответ на вопрос
  «чем держится состояние» (`ADR-114` п. 7 п. 2, п. 3);
* **цепочка журнала не прерывается подтверждением**: строка `backtest.warning_closed`, порождённая
  вызовом носителя, продолжает хвост `hash_prev` (`ADR-025`), и ряд ссылается именно на неё;
* **отказ не оставляет полусостояния**: отказ аргумента не трогает ни отношения, ни журнала; при
  исходе «уже закрыто» журнал этого вызова не дописывается;
* **шестая таблица реестра append-only под ролью `tbot_app`**: `UPDATE`, `DELETE` и `TRUNCATE`
  отказывают `42501`, число строк не меняется; каталог привилегий отвечает ровно `SELECT` и
  `INSERT`; `CREATE TABLE` под той же ролью отказывает, а запись рядом с этим проходит; повторный
  идемпотентный `roles.sql` ролью-владельцем не теряет ни раздачи, ни отзыва (прецеденты
  `ADR-095` п. 5, `ADR-105` п. 8, `ADR-107` п. 8);
* **ссылка на журнал стоит, а ссылки на прогон нет намеренно**: ровно два внешних ключа — на
  `users` и на `audit_log`, оба `ON DELETE RESTRICT`; попытка снять строку журнала, на которую
  есть ряд, отказывает `23503` — удалить доказательство, оставив состояние, нельзя. Отношения со
  строками прогонов в схеме нет: значения лежат файловым носителем (`ADR-080`), а компенсирующие
  охраны записаны `ADR-114` п. 7 п. 4 — ряд получается только из разобранной записи, длина имени
  ограничена окном грамматики, половины сверяются отпечатками.

Чего здесь сознательно нет: страницы раздела `§9.3` п. 19 и кодов `§11.4` на ней, маршрута и
допуска раздела (охрана маршрута — `ADR-097`, ярус подтверждения решается заказчиком отдельно),
планировщика закрытий и метрик. Всё это — названный остаток `ADR-114`.

Имя отношения подставляется композицией `psycopg.sql` (`sql.SQL(…).format(sql.Identifier(…))`), а
не f-строкой: так же поступает `tests/integration/test_token_vault_dump_db.py`, и это держит
отсутствие `S608` в файле без единого подавления.

Запуск: та же `TBOT_DB_URL`, что у `test_risk_gate_db.py` (схема поднята шагами job'а `миграции`
до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине PostgreSQL нет), при
заданной, но недоступной базе — падает, а не пропускается. Носитель не коммитит: коммит делает
вызывающий слой (`_publish` ниже), и это та же грань, что у `ADR-105`. Уборка — по маркеру `run_uid`
этого файла ролью-владельцем до и после каждой пробы; строки журнала снимаются **после** рядов
подтверждений, потому что `ON DELETE RESTRICT` не даёт удалить доказательство раньше состояния.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Final, TypeVar
from uuid import UUID

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import Session

from packages.backtest.run_catalog import RunRecord
from packages.backtest.warnings import (
    WARNING_CODES,
    WARNING_FORCED_EXITS,
    WARNING_FRAGILE,
    WARNING_LOOKAHEAD_DISABLED,
)
from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.storage.base import APPEND_ONLY_TABLES
from packages.storage.models import (
    BACKTEST_WARNING_CLOSURES_RELATION_NAME,
    CLOSURE_ACTOR_FK_NAME,
    CLOSURE_AUDIT_FK_NAME,
    CLOSURE_CODE_DOMAIN_CHECK_NAME,
    CLOSURE_INPUTS_FORMAT_CHECK_NAME,
    CLOSURE_OUTCOME_FORMAT_CHECK_NAME,
    CLOSURE_RUN_UID_LENGTH_CHECK_NAME,
    CLOSURE_UNIQUE_KEY_NAME,
)
from packages.storage.warning_closure_store import (
    CLOSURE_JOURNAL_ACTION,
    CLOSURE_READ_ARG_UID,
    CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY,
    CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY,
    CLOSURE_ROW_PUBLISHED,
    CLOSURE_ROW_UNREADABLE,
    CLOSURE_RUN_UID_MAX_CHARS,
    CLOSURE_RUN_UID_MIN_CHARS,
    ClosureRow,
    ClosureWrite,
    WarningClosureDataError,
    closed_warning_codes,
    count_warning_closures,
    record_warning_closure,
    warning_closure_row,
    warning_closure_rows,
)
from tests.unit.backtest_rows import record_of

_DB_URL: Final = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"
_RELATION: Final = BACKTEST_WARNING_CLOSURES_RELATION_NAME

_CHECK_VIOLATION: Final = "23514"
_UNIQUE_VIOLATION: Final = "23505"
_FOREIGN_KEY_VIOLATION: Final = "23503"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

#: Маркер рядов этого файла: уборка идёт по маркеру, а не «по всему, что нашли». `run_uid`
#: подтверждений обязана оставаться внутри окна грамматики имени записи (`ADR-080`), иначе имя
#: отказало бы и в пробе, и в уборке.
_RUN_MARK: Final = "ci-t506-r5"
#: Логины учётных записей пробы: их обязана снимать уборка, иначе следующая проба найдёт занятый
#: уникальный индекс логина.
_ACTOR_LOGIN: Final = f"{_RUN_MARK}-actor@example.test"
_ACTOR2_LOGIN: Final = f"{_RUN_MARK}-actor2@example.test"
#: Значение хэша пароля пробной учётной записи — законный argon2id из `test_audit_notify_db.py`:
#: этот файл меряет внешний ключ `confirmed_by`, а не церемониалы входа (`ADR-023`).
_ARGON2ID: Final = (
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb29sZA"
    "$0k3Z0m1aK1P0d1kQ2w3e4r5t6y7u8i9o0p1q2r3s4t5u"
)

#: Момент подтверждения: далёкое прошлое, и это часть замера. Ряды этого файла не попадают ни в
#: одно живое окно перечня `§9.3`, а возраст не имеет права снимать закрытие (`ADR-114` п. 7 п. 2).
_MOMENT: Final = datetime(2019, 4, 1, 12, 0, tzinfo=UTC)

_T = TypeVar("_T")

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── фикстуры: владелец схемы, роль приложения, сеансы носителя ────────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: применяет права, убирает за файлом, бьёт прямым SQL.

    `autocommit=True` — как у `test_risk_gate_db.py` и `test_history_jobs_db.py`: у файла есть
    собственные `BEGIN`/`ROLLBACK`, и без autocommit выданные права могли бы не дойти до следующей
    сессии. Отказ отдельного запроса при autocommit не отравляет следующие запросы, поэтому
    «ожидаемый отказ» не требует `SAVEPOINT` вокруг вызова.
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
def engine() -> Iterator[Engine]:
    """Движок носителя: адрес прогоняется через `sqlalchemy_url` (`ADR-018`)."""
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture
def app_session(engine: Engine) -> Iterator[Session]:
    """Сеанс, в котором текущая роль — приложение: `SET ROLE`, а не вход с паролем.

    Роль ставится на **новом** соединении отдельного движка (приём находки живого прогона
    `49231776015`, `ADR-099`): иначе `commit()` сеанса не доходит до базы, носитель по `RETURNING`
    докладывает «опубликовано», а соединение владельца схемы насчитывает ноль строк.
    """
    app_engine = create_engine(engine.url, pool_pre_ping=True)

    def _set_app_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute(sql.SQL("set role {}").format(sql.Identifier(_APP_ROLE)))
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


@pytest.fixture
def app_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение, в котором текущая роль — приложение: прямые запросы от имени `tbot_app`.

    Отдельное соединение, а не `SET ROLE` на соединении владельца: отзыв прав обязан мериться на
    соединении, которое **не может** его снять.
    """
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    connection.execute(sql.SQL("set role {}").format(sql.Identifier(_APP_ROLE)))
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def actor(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> UUID:
    """Учётная запись пробы: внешний ключ `confirmed_by` требует существующую запись."""
    return _make_actor(admin_connection, _ACTOR_LOGIN)


def _make_actor(connection: psycopg.Connection[tuple[Any, ...]], login: str) -> UUID:
    probe_id = uuid.uuid4()
    connection.execute(
        "insert into users (id, login, role, state, password_hash) "
        "values (%s, %s, 'operator', 'active', %s)",
        (str(probe_id), login, _ARGON2ID),
    )
    return probe_id


@pytest.fixture(autouse=True)
def _markers_are_clean(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    """Ряды и строки журнала этого файла убираются до и после каждой пробы.

    Порядок удаления решает `ON DELETE RESTRICT`: сначала ряды подтверждений, только потом строки
    журнала и учётные записи пробы. Убирается только маркер этого файла.
    """
    _clean_markers(admin_connection)
    yield
    _clean_markers(admin_connection)


def _clean_markers(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    connection.execute(
        sql.SQL("delete from {} where run_uid like %s").format(_relation()),
        (f"{_RUN_MARK}%",),
    )
    connection.execute(
        "delete from audit_log where action = %s and entity = %s and entity_id like %s",
        (CLOSURE_JOURNAL_ACTION, "backtest_run", f"{_RUN_MARK}%"),
    )
    connection.execute("delete from users where login in (%s, %s)", (_ACTOR_LOGIN, _ACTOR2_LOGIN))


# ─── помощники замера ───────────────────────────────────────────────────────────────────────


def _relation() -> sql.Identifier:
    """Имя отношения как идентификатор `psycopg.sql` — единственный способ подставить его в SQL."""
    return sql.Identifier(_RELATION)


def _uid(tag: str) -> str:
    """Имя прогона этого файла: маркер плюс проба, внутри окна грамматики имени записи."""
    value = f"{_RUN_MARK}-{tag}"
    assert (
        CLOSURE_RUN_UID_MIN_CHARS <= len(value) <= CLOSURE_RUN_UID_MAX_CHARS
    ), f"маркерное имя {value!r} вышло за окно грамматики имени записи"
    return value


def _record(tag: str, *, equity: Decimal = Decimal("10")) -> RunRecord:
    """Законная запись прогона из общего носителя рядов (`tests/unit/backtest_rows.py`).

    `equity` меняет ровно одно значение входа — стартовый капитал, — и отпечаток половины входа
    разъезжается, не трогая `run_uid`: именно пару «то же имя, другое содержимое» и обязан
    различать ряд подтверждения (`ADR-114` п. 5). Второго способа собрать запись здесь нет
    намеренно (приём `ADR-101` про `risk_gate_rows.py`: второго набора значений быть не может).
    """
    return record_of(run_uid=_uid(tag), equity=equity)


def _publish(
    current: Session,
    record: RunRecord,
    actor_id: UUID,
    *,
    warning_code: str = WARNING_FRAGILE,
    confirmed_at: datetime = _MOMENT,
    reason: str = "подтверждение оператора пробы T-506 R5",
) -> ClosureWrite:
    """Вызов носителя плюс коммит вызывающего слоя.

    Носитель не коммитит сам: он держит транзакцию («ряд и событие — одним вызовом»), а край
    транзакта решает вызывающий слой (та же грань, что `ADR-105`). Без этого коммита ряд не дошёл
    бы до соединения владельца схемы, и второй счётчик насчитал бы ноль.
    """
    write = record_warning_closure(
        current,
        record,
        warning_code,
        confirmed_by=actor_id,
        confirmed_at=confirmed_at,
        reason=reason,
    )
    current.commit()
    return write


type _Statement = sql.SQL | sql.Composed | str
type _Params = Sequence[Any] | Mapping[str, Any] | None


def _scalar(
    connection: psycopg.Connection[tuple[Any, ...]],
    statement: _Statement,
    params: _Params = None,
) -> object:
    row = connection.execute(statement, params).fetchone()
    assert row is not None, f"запрос {str(statement)!r} не вернул ни строки — замер не состоялся"
    return row[0]


def _count(
    connection: psycopg.Connection[tuple[Any, ...]],
    statement: _Statement,
    params: _Params = None,
) -> int:
    """Число строк прямым SQL — второй счётчик, независимый от носителя."""
    value = _scalar(connection, statement, params)
    assert isinstance(value, int), f"запрос вернул {type(value).__name__}, а не число"
    return value


def _row_count(connection: psycopg.Connection[tuple[Any, ...]], run_uid: str) -> int:
    return _count(
        connection,
        sql.SQL("select count(*) from {} where run_uid = %s").format(_relation()),
        (run_uid,),
    )


def _journal_count(connection: psycopg.Connection[tuple[Any, ...]], run_uid: str) -> int:
    return _count(
        connection,
        "select count(*) from audit_log where action = %s and entity_id = %s",
        (CLOSURE_JOURNAL_ACTION, run_uid),
    )


def _columns_of(connection: psycopg.Connection[tuple[Any, ...]]) -> list[tuple[str, str]]:
    """Колонки по каталогу: имя, тип, порядок — вторым счётом, независимым от модели."""
    rows = connection.execute(
        "select a.attname, format_type(a.atttypid, a.atttypmod)"
        " from pg_attribute a join pg_class c on c.oid = a.attrelid"
        " where c.relname = %s and a.attnum > 0 and a.attinhcount = 0 and not a.attisdropped"
        " order by a.attnum",
        (_RELATION,),
    ).fetchall()
    return [(str(row[0]), str(row[1])) for row in rows]


def _privileges_of(connection: psycopg.Connection[tuple[Any, ...]]) -> set[str]:
    """Каталог привилегий роли приложения по этому отношению — второй счёт прав."""
    rows = connection.execute(
        "select privilege_type from information_schema.table_privileges"
        " where grantee = %s and table_name = %s",
        (_APP_ROLE, _RELATION),
    ).fetchall()
    return {str(row[0]) for row in rows}


def _journal_tail(connection: psycopg.Connection[tuple[Any, ...]]) -> tuple[int, str]:
    """Номер и хэш последней строки журнала — чтобы проверить продолжение цепи после закрытия."""
    row = connection.execute("select id, hash from audit_log order by id desc limit 1").fetchone()
    assert row is not None, "журнал пуст — замер цепи не состоялся"
    return int(row[0]), str(row[1])


def _expected_refusal(
    what: str,
    captured: psycopg.Error | None,
    sqlstate: str,
    constraint: str | None,
) -> None:
    """Разобрать ожидаемый отказ: код состояния и **имя** ограничения.

    `constraint=None` — случай `42501`, где отказа ограничения нет вовсе: сверяется, что
    диагностика не назвала никакого ограничения, иначе «отказ прав» мог бы оказаться отказом
    чужого ограничения с похожим текстом (приём `ADR-107` п. 8).
    """
    assert captured is not None, f"{what}: отказ не получен — запрос выполнился без ошибки"
    actual = getattr(captured, "sqlstate", None)
    assert actual == sqlstate, (
        f"{what}: ожидался sqlstate {sqlstate}, получено {type(captured).__name__} "
        f"sqlstate={actual}: {captured}"
    )
    named = getattr(getattr(captured, "diag", None), "constraint_name", None)
    assert named == constraint, (
        f"{what}: отказ называет ограничение {named!r}, а ожидание — {constraint!r}: проверка"
        " зелена при чужом ограничении с похожим текстом, если имя не сверять"
    )


def _rejected_raw(
    what: str,
    sqlstate: str,
    constraint: str | None,
    run: Callable[[], object],
) -> None:
    """Ожидаем отказ ровно ожидаемого ограничения (соединение — в `autocommit=True`)."""
    captured: psycopg.Error | None = None
    try:
        run()
    except psycopg.Error as error:
        captured = error
    _expected_refusal(what, captured, sqlstate, constraint)


def _rejected_under_app(
    app_connection: psycopg.Connection[tuple[Any, ...]],
    what: str,
    statement: _Statement,
    params: _Params = None,
) -> None:
    """Отказ `42501` под ролью приложения: попытка на соединении, которое не может снять роль."""
    _rejected_raw(
        what,
        _INSUFFICIENT_PRIVILEGE,
        None,
        lambda: app_connection.execute(statement, params),
    )


def _measured_then_rolled_back(
    connection: psycopg.Connection[tuple[Any, ...]],
    body: Callable[[psycopg.Connection[tuple[Any, ...]]], _T],
) -> _T:
    """Замер внутри транзита с откатом: состояние базы после пробы не меняется.

    Внутри `body` отказов быть не должно: отменённый запрос переводит транзит в состояние
    «отменён», и следующий запрос в нём отказывает `25P02`. Ожидаемые отказы меряются отдельно —
    `_rejected_raw`, где каждая попытка живёт в собственном автокоммит-транзите.
    """
    connection.execute("BEGIN")
    try:
        value = body(connection)
    finally:
        connection.execute("ROLLBACK")
    return value


_INSERT_SQL: Final = sql.SQL(
    "insert into {}"
    " (id, run_uid, warning_code, inputs_sha256, outcome_sha256, confirmed_by, confirmed_at,"
    " audit_id)"
    " values (%s, %s, %s, %s, %s, %s, %s, %s)"
).format(sql.Identifier(_RELATION))


def _raw_closure(
    connection: psycopg.Connection[tuple[Any, ...]],
    *,
    run_uid: str,
    inputs_sha256: str,
    outcome_sha256: str,
    confirmed_by: UUID,
    audit_id: int,
    warning_code: str = WARNING_FRAGILE,
    row_id: UUID | None = None,
) -> None:
    """Прямая вставка ряда ролью-владельцем: база принимает то, что слой не пропускает, и наоборот."""
    connection.execute(
        _INSERT_SQL,
        (
            str(row_id or uuid.uuid4()),
            run_uid,
            warning_code,
            inputs_sha256,
            outcome_sha256,
            str(confirmed_by),
            _MOMENT,
            audit_id,
        ),
    )


def _details_of(connection: psycopg.Connection[tuple[Any, ...]], run_uid: str) -> dict[str, Any]:
    """`details` строки закрытия как документ: колонка `jsonb`, psycopg отдаёт отображение."""
    value = _scalar(
        connection,
        "select details from audit_log where action = %s and entity_id = %s",
        (CLOSURE_JOURNAL_ACTION, run_uid),
    )
    if isinstance(value, Mapping):
        return {str(key): item for key, item in value.items()}
    raise AssertionError(f"`details` строки закрытия не разбирается: {type(value).__name__}")


# ─── пробы ──────────────────────────────────────────────────────────────────────────────────


def test_форма_отношения_колонок_типов_и_заводских_значений(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Колонки, типы и заводские значения читаются из каталога, а не из текста ревизии.

    Три отдельных смысла: у `confirmed_at` заводского значения нет (иначе состояние держалось бы
    временем), у `id` заводского значения нет (номер выдаёт приложение), а у `created_at` оно есть
    — и это ровно одна строка в каталоге значений по умолчанию.
    """
    expected: list[tuple[str, str]] = [
        ("id", "uuid"),
        ("run_uid", "text"),
        ("warning_code", "text"),
        ("inputs_sha256", "text"),
        ("outcome_sha256", "text"),
        ("confirmed_by", "uuid"),
        ("confirmed_at", "timestamp with time zone"),
        ("audit_id", "bigint"),
        ("created_at", "timestamp with time zone"),
    ]
    columns = _columns_of(admin_connection)
    assert columns == expected, f"форма отношения разошлась: {columns!r} против {expected!r}"

    defaults = _scalar(
        admin_connection,
        "select coalesce(string_agg(a.attname, ',' order by a.attnum), '<нет>')"
        " from pg_attribute a join pg_class c on c.oid = a.attrelid"
        " where c.relname = %s and a.attnum > 0 and a.attinhcount = 0 and a.atthasdef",
        (_RELATION,),
    )
    assert defaults == "created_at", (
        f"заводское значение у колонок {defaults!r}, а ожидание — ровно `created_at`: заводское"
        " `now()` у `confirmed_at` превратило бы час подтверждения в час записи ряда"
    )

    floats = _count(
        admin_connection,
        "select count(*) from information_schema.columns where table_name = %s"
        " and data_type in ('double precision', 'real')",
        (_RELATION,),
    )
    assert floats == 0, "в отношениях носителя появились вещественные колонки (`REQ-storage-02`)"

    nullable = _count(
        admin_connection,
        "select count(*) from information_schema.columns where table_name = %s"
        " and is_nullable = 'YES'",
        (_RELATION,),
    )
    assert nullable == 0, (
        "в отношении появились пустые колонки: у подтверждения нет законной пустой половины —"
        " автор, час, ссылка на журнал и обе половины прогона обязательны (`ADR-114` п. 4)"
    )


def test_имена_охран_лежат_в_каталоге_а_пара_названа_вторым_счетом(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Восемь именованных объектов и состав уникальной пары — по номерам столбцов, не по печати.

    Индексов ровно два: первичный ключ и уникальный индекс пары. Отдельного индекса по `audit_id`
    нет намеренно (`ADR-114` п. 6), а исключение индекса первичного ключа из разбора прячут бы
    пропажу окна перечня (находка живого прогона `ADR-105` п. 14 п. 4). Тип удаления ссылок
    читается каталожным `pg_constraint.confdeltype`: написания `condeltype` в каталоге нет, и
    запрос разбора падал `UndefinedColumn` ещё до сравнения `RESTRICT` (находка второго живого
    прогона, `ADR-114` п. 5.1 — тот же род, что `partstrat` у `ADR-098` и `rolcreaterole`
    у `ADR-108`), а порядок двух строк — алфавитный, потому что запрос упорядочен по имени охраны
    (находка третьего живого прогона, `ADR-114` п. 5.1: ссылка на журнал идёт раньше ссылки
    на автора).
    """
    rows = admin_connection.execute(
        "select con.conname, con.contype from pg_constraint con"
        " join pg_class c on c.oid = con.conrelid where c.relname = %s",
        (_RELATION,),
    ).fetchall()
    got = {str(row[0]): str(row[1]) for row in rows}
    expected = {
        "pk_backtest_warning_closures": "p",
        CLOSURE_UNIQUE_KEY_NAME: "u",
        CLOSURE_ACTOR_FK_NAME: "f",
        CLOSURE_AUDIT_FK_NAME: "f",
        CLOSURE_RUN_UID_LENGTH_CHECK_NAME: "c",
        CLOSURE_CODE_DOMAIN_CHECK_NAME: "c",
        CLOSURE_INPUTS_FORMAT_CHECK_NAME: "c",
        CLOSURE_OUTCOME_FORMAT_CHECK_NAME: "c",
    }
    assert got == expected, f"набор охран разошёлся: {got!r} против {expected!r}"

    attnum_of = {
        int(number): str(name)
        for number, name in admin_connection.execute(
            "select a.attnum, a.attname from pg_attribute a"
            " join pg_class c on c.oid = a.attrelid"
            " where c.relname = %s and a.attnum > 0 and not a.attisdropped",
            (_RELATION,),
        )
    }
    key_numbers = admin_connection.execute(
        "select con.conkey from pg_constraint con join pg_class c on c.oid = con.conrelid"
        " where c.relname = %s and con.conname = %s",
        (_RELATION, CLOSURE_UNIQUE_KEY_NAME),
    ).fetchone()
    assert key_numbers is not None, "охрана уникальности пары не найдена — второй счёт не состоялся"
    key_columns = [
        attnum_of.get(int(number), f"<столбца {number} нет>") for number in key_numbers[0]
    ]
    assert key_columns == ["run_uid", "warning_code"], (
        f"ключ пары назван номерами столбцов {list(key_numbers[0])!r}, каталог `pg_attribute`"
        " переводит их в "
        f"{key_columns!r}, а ожидание — `run_uid` + `warning_code`: порядок в напечатанном"
        " определении — проза"
    )

    index_rows = admin_connection.execute(
        "select ic.relname, i.indkey::text from pg_index i"
        " join pg_class c on c.oid = i.indrelid"
        " join pg_class ic on ic.oid = i.indexrelid"
        " where c.relname = %s order by ic.relname",
        (_RELATION,),
    ).fetchall()
    assert len(index_rows) == 2, (
        f"у отношения {len(index_rows)} индексов, а ожидание — два: первичный ключ и уникальный"
        " индекс пары (`ADR-114` п. 6)"
    )
    pair_index = [row for row in index_rows if str(row[0]) != "pk_backtest_warning_closures"]
    assert len(pair_index) == 1, (
        f"среди индексов {[str(row[0]) for row in index_rows]!r} уникального индекса пары"
        f" {CLOSURE_UNIQUE_KEY_NAME!r} нет — второй счёт не состоялся"
    )
    index_numbers = [int(number) for number in str(pair_index[0][1]).split()]
    index_columns = [attnum_of.get(number, f"<столбца {number} нет>") for number in index_numbers]
    assert index_columns == ["run_uid", "warning_code"], (
        f"уникальный индекс пары назван ключом {str(pair_index[0][1])!r}, каталог `pg_attribute`"
        " переводит его в "
        f"{index_columns!r}: `pg_index.indkey` печатает номера столбцов того же отсчёта, что"
        " `pg_constraint.conkey`, и ответ держат номера, а не печать определения"
    )
    assert index_numbers == list(key_numbers[0]), (
        f"два независимых счёта пары разошлись: `pg_constraint.conkey` даёт {list(key_numbers[0])!r},"
        f" `pg_index.indkey` — {index_numbers!r}"
    )

    fk_rows = admin_connection.execute(
        "select con.conname, con.confrelid::regclass::text, con.confdeltype from pg_constraint con"
        " join pg_class c on c.oid = con.conrelid"
        " where c.relname = %s and con.contype = 'f' order by con.conname",
        (_RELATION,),
    ).fetchall()
    assert [(str(r[0]), str(r[1]), str(r[2])) for r in fk_rows] == [
        (CLOSURE_AUDIT_FK_NAME, "audit_log", "r"),
        (CLOSURE_ACTOR_FK_NAME, "users", "r"),
    ], (
        "внешние ключи разошлись: ссылка на журнал и ссылка на автора обязаны быть `RESTRICT`,"
        " иначе доказательство удаляется, а состояние остаётся (`ADR-114` п. 4); порядок строк —"
        " по имени охраны, как его печатает `order by con.conname`"
    )

    assert (
        _RELATION in APPEND_ONLY_TABLES
    ), "отношение выпало из реестра append-only — отзыв прав теряет основание"


def test_домен_кода_предупреждения_кушается_названным_именем(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Пятого кода в `§11.4` нет: чужое написание отказывает, четыре законных принимаются.

    `SUSPECT_MISMATCH` — имя из `§11.5` (зона предупреждений карточки), а не код `§11.4`: оно
    обязано отказывать, иначе домен схемы разошёлся бы с закрытым перечнем слоя.
    """
    record = _record("domain")
    tail_id, _hash = _journal_tail(admin_connection)

    for illegal in ("SUSPECT_MISMATCH", "FRAGILE_2", ""):

        def attempt(illegal: str = illegal) -> None:
            _raw_closure(
                admin_connection,
                run_uid=_uid("domain"),
                warning_code=illegal,
                inputs_sha256=record.digest_inputs(),
                outcome_sha256=record.digest_outcome(),
                confirmed_by=actor,
                audit_id=tail_id,
            )

        _rejected_raw(f"код {illegal!r}", _CHECK_VIOLATION, CLOSURE_CODE_DOMAIN_CHECK_NAME, attempt)

    for legal in WARNING_CODES:

        def accept(connection: psycopg.Connection[tuple[Any, ...]], legal: str = legal) -> int:
            _raw_closure(
                connection,
                run_uid=_uid("domain"),
                warning_code=legal,
                inputs_sha256=record.digest_inputs(),
                outcome_sha256=record.digest_outcome(),
                confirmed_by=actor,
                audit_id=tail_id,
            )
            return _count(
                connection,
                sql.SQL("select count(*) from {} where run_uid = %s and warning_code = %s").format(
                    _relation()
                ),
                (_uid("domain"), legal),
            )

        accepted = _measured_then_rolled_back(admin_connection, accept)
        assert accepted == 1, f"законный код {legal!r} базой не принят"

    assert (
        _row_count(admin_connection, _uid("domain")) == 0
    ), "откат пробы не вернул отношение в пустоту"


def test_окно_длины_имени_прогона_держит_границы(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Границы окна измеряются на самой границе: `7` — отказ, `8` и `64` — приём, `65` — отказ.

    Тот же класс замера, что `ADR-089` про ровную сетку: правило, которое не измерено на границе,
    перестаёт быть правилом незаметно.
    """
    record = _record("length")
    tail_id, _hash = _journal_tail(admin_connection)

    for length in (CLOSURE_RUN_UID_MIN_CHARS - 1, CLOSURE_RUN_UID_MAX_CHARS + 1):

        def attempt(length: int = length) -> None:
            _raw_closure(
                admin_connection,
                run_uid="x" * length,
                inputs_sha256=record.digest_inputs(),
                outcome_sha256=record.digest_outcome(),
                confirmed_by=actor,
                audit_id=tail_id,
            )

        _rejected_raw(
            f"имя длины {length}", _CHECK_VIOLATION, CLOSURE_RUN_UID_LENGTH_CHECK_NAME, attempt
        )

    for length in (CLOSURE_RUN_UID_MIN_CHARS, CLOSURE_RUN_UID_MAX_CHARS):

        def accept(connection: psycopg.Connection[tuple[Any, ...]], length: int = length) -> int:
            _raw_closure(
                connection,
                run_uid="x" * length,
                inputs_sha256=record.digest_inputs(),
                outcome_sha256=record.digest_outcome(),
                confirmed_by=actor,
                audit_id=tail_id,
            )
            return _count(
                connection,
                sql.SQL("select count(*) from {} where run_uid = %s").format(_relation()),
                ("x" * length,),
            )

        accepted = _measured_then_rolled_back(admin_connection, accept)
        assert accepted == 1, (
            f"имя длины {length} не принято базой, окно {CLOSURE_RUN_UID_MIN_CHARS}…"
            f"{CLOSURE_RUN_UID_MAX_CHARS}"
        )


def test_форма_отпечатков_половин_держит_оба_поля(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Верхний регистр, чужие знаки и усечённый отпечаток отказывают названным ограничением.

    Охраны ровно две — по колонке. «Итогового» отпечатка нет намеренно: половины и есть те два
    значения, которыми носитель записей сверяет воспроизводимость (`ADR-092`, `ADR-114` п. 5).
    """
    record = _record("digest")
    tail_id, _hash = _journal_tail(admin_connection)
    broken = (
        (CLOSURE_INPUTS_FORMAT_CHECK_NAME, "zz" + record.digest_inputs()[2:], "inputs_sha256"),
        (CLOSURE_INPUTS_FORMAT_CHECK_NAME, record.digest_inputs().upper(), "inputs_sha256"),
        (CLOSURE_INPUTS_FORMAT_CHECK_NAME, record.digest_inputs()[:63], "inputs_sha256"),
        (CLOSURE_OUTCOME_FORMAT_CHECK_NAME, record.digest_outcome().upper(), "outcome_sha256"),
        (CLOSURE_OUTCOME_FORMAT_CHECK_NAME, "0" * 63, "outcome_sha256"),
    )
    for guard, value, column in broken:

        def attempt(column: str = column, value: str = value) -> None:
            _raw_closure(
                admin_connection,
                run_uid=_uid("digest"),
                inputs_sha256=value if column == "inputs_sha256" else record.digest_inputs(),
                outcome_sha256=value if column == "outcome_sha256" else record.digest_outcome(),
                confirmed_by=actor,
                audit_id=tail_id,
            )

        _rejected_raw(f"{column} = {value[:12]}…", _CHECK_VIOLATION, guard, attempt)


def test_ссылки_на_несуществующие_журнал_и_учетную_запись_отказывают(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """`audit_id` вне журнала и `confirmed_by` вне учётных записей — `23503` названным именем."""
    record = _record("foreign")
    tail_id, _hash = _journal_tail(admin_connection)

    def no_journal() -> None:
        _raw_closure(
            admin_connection,
            run_uid=_uid("foreign"),
            inputs_sha256=record.digest_inputs(),
            outcome_sha256=record.digest_outcome(),
            confirmed_by=actor,
            audit_id=tail_id + 10_000,
        )

    def no_account() -> None:
        _raw_closure(
            admin_connection,
            run_uid=_uid("foreign"),
            inputs_sha256=record.digest_inputs(),
            outcome_sha256=record.digest_outcome(),
            confirmed_by=uuid.uuid4(),
            audit_id=tail_id,
        )

    _rejected_raw(
        "ссылка на несуществующую строку журнала",
        _FOREIGN_KEY_VIOLATION,
        CLOSURE_AUDIT_FK_NAME,
        no_journal,
    )
    _rejected_raw(
        "ссылка на несуществующую учётную запись",
        _FOREIGN_KEY_VIOLATION,
        CLOSURE_ACTOR_FK_NAME,
        no_account,
    )


def test_второго_подтверждения_той_же_пары_не_бывает(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Охрана уникальности пары отказывает вторым рядом, а счётчик по паре остаётся единицей.

    `SAVEPOINT` здесь обязателен: после `23505` транзит отменён, и `count(*)` в нём отказал бы
    `25P02`. Откатив вторую попытку к её сохранной точке, мы оставляем первый ряд внутри транзита —
    и ровно это и есть ответ на вопрос «одна строка или две». Весь транзит затем откатывается.
    """
    record = _record("pair")
    tail_id, _hash = _journal_tail(admin_connection)
    capture: dict[str, psycopg.Error | None] = {"error": None}

    def body(connection: psycopg.Connection[tuple[Any, ...]]) -> int:
        connection.execute("SAVEPOINT closure_first")
        _raw_closure(
            connection,
            run_uid=_uid("pair"),
            inputs_sha256=record.digest_inputs(),
            outcome_sha256=record.digest_outcome(),
            confirmed_by=actor,
            audit_id=tail_id,
        )
        connection.execute("SAVEPOINT closure_second")
        try:
            _raw_closure(
                connection,
                run_uid=_uid("pair"),
                inputs_sha256=record.digest_inputs(),
                outcome_sha256=record.digest_outcome(),
                confirmed_by=actor,
                audit_id=tail_id,
            )
        except psycopg.Error as error:
            capture["error"] = error
        connection.execute("ROLLBACK TO SAVEPOINT closure_second")
        return _count(
            connection,
            sql.SQL("select count(*) from {} where run_uid = %s").format(_relation()),
            (_uid("pair"),),
        )

    rows = _measured_then_rolled_back(admin_connection, body)
    _expected_refusal(
        "второй ряд той же пары", capture["error"], _UNIQUE_VIOLATION, CLOSURE_UNIQUE_KEY_NAME
    )
    assert rows == 1, f"по паре {rows} строк, а ожидание — одна"
    assert _row_count(admin_connection, _uid("pair")) == 0, "откат пробы оставил ряд"


def test_носитель_пишет_ряд_и_событие_одним_вызовом_тремя_счетами(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Ряд, строка журнала и прочитанное отображение обязаны сойтись по одному вызову носителя."""
    record = _record("publish")
    write = _publish(app_session, record, actor)
    assert write.verdict == CLOSURE_ROW_PUBLISHED, f"исход носителя: {write.verdict!r}"
    closure_id = write.closure_id
    audit_id = write.audit_id
    assert closure_id is not None, "носитель доложил публикацию без идентификатора ряда"
    assert audit_id is not None, "носитель доложил публикацию без ссылки на журнал"

    assert _row_count(admin_connection, record.run_uid) == 1, "ряд не дошёл до базы"
    assert (
        _journal_count(admin_connection, record.run_uid) == 1
    ), "строка `backtest.warning_closed` не дошла до базы: состояние есть, события нет"

    joined = _scalar(
        admin_connection,
        sql.SQL(
            "select a.action = %s and a.actor = %s and c.inputs_sha256 = %s"
            " and c.outcome_sha256 = %s and c.audit_id = %s from {} c"
            " join audit_log a on a.id = c.audit_id where c.run_uid = %s"
        ).format(_relation()),
        (
            CLOSURE_JOURNAL_ACTION,
            str(actor),
            record.digest_inputs(),
            record.digest_outcome(),
            audit_id,
            record.run_uid,
        ),
    )
    assert joined is True, (
        "ряд ссылается не на ту строку журнала (или на строку с иными деталями), которую породил"
        " вызов"
    )

    document = _details_of(admin_connection, record.run_uid)
    assert document["warning_code"] == WARNING_FRAGILE, f"детали события: {document!r}"
    assert (
        document["inputs_sha256"] == record.digest_inputs()
    ), "событие описывает другое содержимое прогона, чем ряд"
    assert (
        document["outcome_sha256"] == record.digest_outcome()
    ), "событие описывает другой результат прогона, чем ряд"
    assert document["run_uid"] == record.run_uid, "событие называет иной прогон, чем ряд"


def test_перечитанный_ряд_совпадает_с_идентификаторами_оператора(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """`warning_closure_row` обязан вернуть тот же `id` и `audit_id`, что доложил вызов.

    Находка живого прогона `ADR-105` п. 5.1 учила: перечитка после оператора обновляет тот же
    объект, и «счёт до», снятый объектом, врёт. Здесь вторым счётом служит прямой SQL.
    """
    record = _record("reread")
    write = _publish(app_session, record, actor)
    row = warning_closure_row(app_session, record.run_uid, WARNING_FRAGILE)
    assert row is not None, "опубликованный ряд не перечитывается по паре"
    assert row.id == write.closure_id, "перечитанный ряд разошёлся с оператором по идентификатору"
    assert (
        row.audit_id == write.audit_id
    ), "перечитанный ряд разошёлся с оператором по ссылке на журнал"
    assert row.confirmed_by == actor, "автор подтверждения прочитался иным значением"
    assert row.confirmed_at == _MOMENT, "момент подтверждения прочитался иным значением"

    pair = admin_connection.execute(
        sql.SQL("select id, audit_id, created_at from {} where run_uid = %s").format(_relation()),
        (record.run_uid,),
    ).fetchone()
    assert pair is not None, "база не отвечает на запрос по имени прогона"
    assert UUID(str(pair[0])) == row.id, "база хранит иной ряд, чем отвечает носитель"
    assert int(pair[1]) == row.audit_id, "база хранит иную ссылку на журнал, чем отвечает носитель"
    created_at = pair[2]
    assert isinstance(
        created_at, datetime
    ), f"`created_at` прочитался как {type(created_at).__name__}, а колонка — `timestamptz`"
    assert created_at > _MOMENT, (
        "`created_at` обязан читаться часом появления ряда, а не часом подтверждения: два момента"
        " лежат в разных колонках (`ADR-114` п. 7 п. 3)"
    )


def test_повтор_доставки_не_плодит_ряда_и_не_пишет_события(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Второй вызов той же пары: исход «уже закрыто», счётчики не меняются, журнала не прибавилось."""
    record = _record("repeat")
    first = _publish(app_session, record, actor)
    second = _publish(app_session, record, actor)
    assert (
        second.verdict == CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY
    ), f"повтор доставки назван {second.verdict!r}"
    assert (
        second.closure_id is None
    ), "повтор доставки доложил идентификатор ряда — написан второй ряд"
    assert (
        second.audit_id is None
    ), "повтор доставки доложил ссылку на журнал — дописано второе событие"
    existing = second.existing
    assert existing is not None, "прочитанный ряд не возвращён при исходе «уже закрыто»"
    assert existing.id == first.closure_id, "прочитанный ряд не совпал с первым закрытием"
    assert (
        _row_count(admin_connection, record.run_uid) == 1
    ), "повтор доставки добавил ряд подтверждения"
    assert _journal_count(admin_connection, record.run_uid) == 1, (
        "повтор доставки добавил строку журнала: события «попытка закрытия» в закрытом реестре"
        " `§8.7` нет, и изобрести его срез не вправе (`ADR-113`)"
    )


def test_иное_содержимое_прогона_называется_расхождением_а_не_вторым_рядом(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Тот же `run_uid` и другой капитал записи: закрытие читается иным подтверждением.

    Ряд при этом не меняется: append-only держат и права базы, и предикат носителя, и отсутствие
    ветви замены в операторе (`ADR-114` п. 6).
    """
    base = _record("content")
    other = record_of(run_uid=base.run_uid, equity=Decimal("11"))
    assert (
        other.digest_inputs() != base.digest_inputs()
    ), "строитель записей не меняет отпечаток половины входа — проба ничего не меряет"
    _publish(app_session, base, actor)

    verdict = _publish(app_session, other, actor).verdict
    assert (
        verdict == CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY
    ), f"закрытие другим содержимым названо {verdict!r}"
    kept = warning_closure_row(app_session, base.run_uid, WARNING_FRAGILE)
    assert kept is not None, "хранимый ряд не перечитывается"
    assert (
        kept.inputs_sha256 == base.digest_inputs()
    ), "хранимый ряд сменил отпечатки — append-only нарушен"
    assert (
        _row_count(admin_connection, base.run_uid) == 1
    ), "закрытие другим содержимым добавило ряд"


def test_иной_автор_подтверждения_тоже_называется_расхождением(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Тело подтверждения включает автора: та же запись и другой оператор — не «тот же акт»."""
    record = _record("author")
    _publish(app_session, record, actor, warning_code=WARNING_FRAGILE)
    second_actor = _make_actor(admin_connection, _ACTOR2_LOGIN)
    verdict = _publish(app_session, record, second_actor, warning_code=WARNING_FRAGILE).verdict
    assert (
        verdict == CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY
    ), f"подтверждение другим оператором названо {verdict!r}"
    kept = warning_closure_row(app_session, record.run_uid, WARNING_FRAGILE)
    assert kept is not None, "хранимый ряд не перечитывается"
    assert kept.confirmed_by == actor, "первое подтверждение сменило автора"
    assert (
        _row_count(admin_connection, record.run_uid) == 1
    ), "подтверждение другим оператором добавило ряд"


def test_разные_коды_одного_прогона_закрываются_раздельно(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Пара «прогон + код», а не «прогон»: два кода — два ряда, третье закрытие — новое.

    Если бы ключ был по одному `run_uid`, закрытие одного кода выглядело бы закрытием всех
    предупреждений прогона — прямо против `§11.4` (каждое предупреждение закрывается своим
    подтверждением).
    """
    record = _record("codes")
    first = _publish(app_session, record, actor, warning_code=WARNING_FRAGILE)
    assert first.verdict == CLOSURE_ROW_PUBLISHED, f"первый код: {first.verdict!r}"
    second = _publish(app_session, record, actor, warning_code=WARNING_FORCED_EXITS)
    assert (
        second.verdict == CLOSURE_ROW_PUBLISHED
    ), f"второй код того же прогона назван {second.verdict!r}: ключ обязан включать `warning_code`"
    third = _publish(app_session, record, actor, warning_code=WARNING_LOOKAHEAD_DISABLED)
    assert third.verdict == CLOSURE_ROW_PUBLISHED, f"третий код: {third.verdict!r}"
    assert (
        _row_count(admin_connection, record.run_uid) == 3
    ), "разные коды одного прогона не разошлись по строкам"
    assert closed_warning_codes(app_session, record) == frozenset(
        {WARNING_FRAGILE, WARNING_FORCED_EXITS, WARNING_LOOKAHEAD_DISABLED}
    ), "множество закрытых кодов отвечает не тем числом"


def test_состояние_читается_по_содержимому_прогона_а_не_по_его_имени(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """`closed_warning_codes` отвечает `{код}` своей записи и пусто — записи с другим содержимым."""
    base = _record("identity")
    other = record_of(run_uid=base.run_uid, equity=Decimal("13"))
    _publish(app_session, base, actor, warning_code=WARNING_LOOKAHEAD_DISABLED)

    assert closed_warning_codes(app_session, base) == frozenset(
        {WARNING_LOOKAHEAD_DISABLED}
    ), "закрытие своей записи не прочиталось"
    assert closed_warning_codes(app_session, other) == frozenset(), (
        "закрытие прочиталось для прогона с другим содержимым: отпечатки половин в предикат не"
        " входят"
    )

    with pytest.raises(WarningClosureDataError) as half:
        warning_closure_rows(app_session, base.run_uid, inputs_sha256=base.digest_inputs())
    assert CLOSURE_READ_ARG_UID in str(half.value), (
        "половина пары отпечатков принята фильтром: носитель требует обе половины или ни одной, а"
        f" отказ назван {str(half.value)!r}"
    )
    named = warning_closure_rows(
        app_session,
        base.run_uid,
        inputs_sha256=base.digest_inputs(),
        outcome_sha256=base.digest_outcome(),
    )
    assert len(named) == 1, f"перечень по названной паре отпечатков отвечает {len(named)} рядами"
    assert (
        warning_closure_rows(
            app_session,
            base.run_uid,
            inputs_sha256=other.digest_inputs(),
            outcome_sha256=other.digest_outcome(),
        )
        == ()
    ), "перечень по чужому содержимому вернул ряды"

    counter = count_warning_closures(app_session, base.run_uid)
    assert counter == _row_count(
        admin_connection, base.run_uid
    ), "агрегат носителя разошёлся с `count(*)` по тому же имени прогона"


def test_подтверждение_не_держится_временем(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Ряд 2019 года читается закрытым, а `created_at` у него позже момента подтверждения.

    Это и есть ответ на «чем держится снова закрытое» в `§11.4` редакции `ADR-113`: не возрастом
    ряда, не перезапуском страницы и не повторным расчётом тех же кодов.
    """
    old = _record("time")
    _publish(app_session, old, actor, warning_code=WARNING_FRAGILE, confirmed_at=_MOMENT)
    closed = closed_warning_codes(app_session, old)
    assert closed == frozenset(
        {WARNING_FRAGILE}
    ), f"подтверждение семилетней давности не читается закрытым: {closed!r}"
    moments = admin_connection.execute(
        sql.SQL("select confirmed_at, created_at from {} where run_uid = %s").format(_relation()),
        (old.run_uid,),
    ).fetchone()
    assert moments is not None, "ряд не читается прямым SQL"
    confirmed_at, created_at = moments[0], moments[1]
    assert isinstance(confirmed_at, datetime), "`confirmed_at` прочитался не моментом"
    assert confirmed_at.year == 2019, "момент подтверждения прочитался иным годом"
    assert isinstance(created_at, datetime), "`created_at` прочитался не моментом"
    assert (
        created_at > confirmed_at
    ), "час появления ряда не позже момента подтверждения — колонки моментов перепутаны"


def test_цепочка_журнала_продолжается_после_подтверждения(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Строка закрытия обязана стоять в цепи: её `hash_prev` равен хэшу предыдущего хвоста."""
    tail_id, tail_hash = _journal_tail(admin_connection)
    record = _record("chain")
    write = _publish(app_session, record, actor)
    audit_id = write.audit_id
    assert audit_id is not None, "событие не доложил номер строки журнала"
    link = admin_connection.execute(
        "select hash_prev, hash from audit_log where id = %s", (audit_id,)
    ).fetchone()
    assert link is not None, "строка закрытия не читается из журнала"
    assert str(link[0]) == tail_hash, (
        f"цепь прервана: `hash_prev` строки закрытия {str(link[0])[:16]}… против хэша хвоста"
        f" {tail_hash[:16]}… (`ADR-025`)"
    )
    assert audit_id > tail_id, "номер строки закрытия не продолжает нумерацию журнала"


def test_приложение_не_правит_и_не_стирает_подтверждения(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    app_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """`UPDATE`, `DELETE`, `TRUNCATE` под `tbot_app` отказывают `42501`, а счётчик не меняется."""
    record = _record("append")
    _publish(app_session, record, actor, warning_code=WARNING_FRAGILE)
    before = _row_count(admin_connection, record.run_uid)
    assert before == 1, "закрытие не написано — замер прав теряет предмет"

    statements = (
        (
            sql.SQL("update {} set warning_code = %s where run_uid = %s").format(_relation()),
            (WARNING_LOOKAHEAD_DISABLED, record.run_uid),
        ),
        (sql.SQL("delete from {} where run_uid = %s").format(_relation()), (record.run_uid,)),
        (sql.SQL("truncate {}").format(_relation()), ()),
    )
    for statement, params in statements:
        _rejected_under_app(
            app_connection,
            f"под ролью приложения: {str(statement).split(maxsplit=1)[0]}",
            statement,
            params,
        )
    assert (
        _row_count(admin_connection, record.run_uid) == before
    ), "отказ прав изменил число строк — полуизменённое состояние"
    assert _privileges_of(admin_connection) == {"SELECT", "INSERT"}, (
        "привилегии приложения обязаны быть ровно SELECT и INSERT:"
        " `deploy/postgres/roles.sql` п. 4.5"
    )


def test_приложение_пишет_но_не_создаёт_отношений_и_не_правит_журнал(
    app_session: Session,
    app_connection: psycopg.Connection[tuple[Any, ...]],
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Грань п. 3 и п. 4 `roles.sql`: запись рядом с запретом DDL и запретом правки журнала."""
    journal_before = _scalar(admin_connection, "select count(*) from audit_log")

    _rejected_under_app(
        app_connection,
        "создание отношения ролью приложения",
        "create table t506_r5_probe (id int)",
    )
    _rejected_under_app(
        app_connection,
        "правка строки журнала ролью приложения",
        "update audit_log set action = %s",
        (CLOSURE_JOURNAL_ACTION,),
    )
    assert (
        _scalar(admin_connection, "select count(*) from audit_log") == journal_before
    ), "отказ прав изменил журнал"
    assert (
        _count(
            admin_connection,
            "select count(*) from pg_class where relname = %s",
            ("t506_r5_probe",),
        )
        == 0
    ), "роль приложения создала отношение — оптовая выдача п. 3 на DDL не распространяется"

    record = _record("writer")
    write = _publish(app_session, record, actor)
    assert (
        write.verdict == CLOSURE_ROW_PUBLISHED
    ), "носитель под ролью приложения не смог записать закрытие"


def test_повторный_прогон_файла_прав_не_теряет_ни_раздачи_ни_отзыва(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Идемпотентный `roles.sql` ролью-владельцем: набор прав обязан остаться прежним.

    Порядок площадки — «миграции → `roles.sql` → приложение» (`ADR-018`, `ADR-051` п. 12): файл
    прав прогоняется повторно при каждом окне, и потеря отзыва означала бы, что после окна
    приложение получило право править подтверждение оператора.
    """
    before = _privileges_of(admin_connection)
    admin_connection.execute(_ROLES_SQL)
    after = _privileges_of(admin_connection)
    assert (
        before == after == {"SELECT", "INSERT"}
    ), f"до: {sorted(before)}, после: {sorted(after)} — повторный прогон файла прав изменил набор"
    owner = _scalar(
        admin_connection,
        "select tableowner from pg_tables where tablename = %s",
        (_RELATION,),
    )
    assert isinstance(owner, str), f"владелец отношения прочитан как {type(owner).__name__}"
    assert owner == "tbot", (
        f"владелец отношения — {owner!r}, а роль-владелица схемы (`ADR-018`) обязана им быть:"
        " `ALTER TABLE … OWNER TO CURRENT_USER` в п. 2.1 файла прав"
    )


def test_доказательство_нельзя_удалить_оставив_состояние(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """`ON DELETE RESTRICT` у `audit_id`: снятие строки журнала при живом ряду отказывает `23503`."""
    record = _record("restrict")
    write = _publish(app_session, record, actor)
    audit_id = write.audit_id
    assert audit_id is not None, "событие не доложил номер строки журнала"

    def drop_journal_row() -> None:
        admin_connection.execute("delete from audit_log where id = %s", (audit_id,))

    _rejected_raw(
        "снятие строки журнала, на которую есть ряд",
        _FOREIGN_KEY_VIOLATION,
        CLOSURE_AUDIT_FK_NAME,
        drop_journal_row,
    )
    assert (
        _row_count(admin_connection, record.run_uid) == 1
    ), "отказ по внешнему ключу тронул ряд подтверждения"


def test_отказ_не_оставляет_ни_ряда_ни_события(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """Отказ аргумента до базы и отказ «уже закрыто»: ни ряда, ни лишней строки журнала.

    Первая половина мерит порядок ветвей (проверки аргументов до всякого обращения к базе),
    вторая — что проигравшая сторона не оставила события: журнал и ряд пишутся одним вызовом, и
    «событие есть, состояния нет» — ровно то полуизменённое состояние, которое запрещает `ADR-025`
    п. 6 и `ADR-114` п. 6.
    """
    record = _record("atomic")
    with pytest.raises(WarningClosureDataError) as caught:
        record_warning_closure(
            app_session,
            record,
            "SUSPECT_MISMATCH",
            confirmed_by=actor,
            confirmed_at=_MOMENT,
            reason="проба порядка ветвей",
        )
    assert "WARNING_CODES" in str(caught.value), f"отказ кода назван иначе: {caught.value}"
    assert _row_count(admin_connection, record.run_uid) == 0, "отказ аргумента тронул носитель"
    assert _journal_count(admin_connection, record.run_uid) == 0, "отказ аргумента написал событие"

    _publish(app_session, record, actor)
    other = record_of(run_uid=record.run_uid, equity=Decimal("14"))
    verdict = _publish(app_session, other, actor, reason="второе подтверждение").verdict
    assert verdict == CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY, f"исход назван {verdict!r}"
    assert _row_count(admin_connection, record.run_uid) == 1, "исход «уже закрыто» добавил ряд"
    assert (
        _journal_count(admin_connection, record.run_uid) == 1
    ), "исход «уже закрыто» дописал строку журнала"


def test_ряд_вне_домена_слоя_называется_при_чтении_а_не_уезжает_в_карточку(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Отображение обязано отказаться на ряду, которого слой не знает.

    База такого ряда не создаст (охрана домена кусается — проба выше), но **прочитать** его обязан
    назвать слой: «ряд есть» неотлично от «ряд применим» (прецеденты `ADR-105` п. 14 п. 6 и
    `ADR-107` п. 11 про половину чтения).
    """
    record = _record("unreadable")
    with pytest.raises(WarningClosureDataError) as caught:
        ClosureRow(
            id=uuid.uuid4(),
            run_uid=record.run_uid,
            warning_code="SUSPECT_MISMATCH",
            inputs_sha256=record.digest_inputs(),
            outcome_sha256=record.digest_outcome(),
            confirmed_by=actor,
            confirmed_at=_MOMENT,
            audit_id=1,
            created_at=_MOMENT,
        )
    message = str(caught.value)
    assert CLOSURE_ROW_UNREADABLE in message, f"отказ чтения назван иначе: {message}"
    assert "SUSPECT_MISMATCH" in message, f"отказ не называет само написание: {message}"
    assert _row_count(admin_connection, record.run_uid) == 0, "проба оставила ряд в носителе"


def test_номера_строк_выдаёт_база_а_счётчиков_у_носителя_нет(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: Session,
    actor: UUID,
) -> None:
    """`id` ряда — `uuid` без заводского значения, `audit_id` — число, которое выдала база.

    Тот же класс замера, что `ADR-105` п. 14 п. 2: тип и наличие заводского значения читаются из
    каталога, иначе счётчик подменил бы `uuid7`, а ссылка на журнал получила бы второй носитель.
    """
    record = _record("identifiers")
    write = _publish(app_session, record, actor)
    closure_id = write.closure_id
    assert isinstance(closure_id, UUID), "носитель доложил не UUID идентификатора ряда"
    shapes = _scalar(
        admin_connection,
        "select string_agg(a.attname || ':' || (case when a.atthasdef then 'def' else 'nodef' end)"
        ", ',' order by a.attnum) from pg_attribute a join pg_class c on c.oid = a.attrelid"
        " where c.relname = %s and a.attnum > 0 and a.attinhcount = 0 and not a.attisdropped",
        (_RELATION,),
    )
    expected = (
        "id:nodef,run_uid:nodef,warning_code:nodef,inputs_sha256:nodef,outcome_sha256:nodef,"
        "confirmed_by:nodef,confirmed_at:nodef,audit_id:nodef,created_at:def"
    )
    assert shapes == expected, f"заводские значения колонок: {shapes!r}"
    audit_shape = _scalar(
        admin_connection,
        "select atttypid::regtype::text from pg_attribute a"
        " join pg_class c on c.oid = a.attrelid"
        " where c.relname = %s and a.attname = %s",
        (_RELATION, "audit_id"),
    )
    assert audit_shape == "bigint", (
        f"`audit_id` имеет тип {audit_shape!r}: номер строки журнала выдаёт база (`§4.1`), и того"
        " же типа колонка у `web_audit_outbox.audit_id` (`ADR-028`)"
    )
