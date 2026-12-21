"""Строка рубильника `§6.3` и переходы на живой базе (`T-304` срез `R2`, `ADR-126`, `ADR-127`).

Оффлайновые половинки — `tests/unit/test_kill_switch_store.py` (форма оператора и глаголов,
разборы отказа базы, закрытые перечни на подставном `executed`) и
`tests/contract/test_kill_switch_store_contract.py` (реестры слов и мест отказа, имена охран,
текст ревизии `0017`, раздача прав `deploy/postgres/roles.sql`, контрольные значения копий,
имена проб живой половины и шаг job'а `миграции`). Здесь проверяется ровно то, что держит
**база**, а не код приложения:

* **форма отношения**: восемь колонок, `timestamptz` у двух моментов, `boolean` у состояния,
  `integer` у единственного идентификатора; **вещественных колонок нет** (`REQ-storage-02`);
  заводского значения нет ни у одной колонки, и `created_at` у отношения отсутствует намеренно:
  у `engaged_at`/`released_at` момента нет без глагола,
  момент перехода подаёт вызывающий слой, и он же стоит в строке журнала (эскиз `§4.8`), а у
  `id` заводского значения нет вовсе: `id int pk check (id = 1)` из эскиза, счётчика-
  последовательности у единственного ряда нет (`§2.7`);
* **охраны кусаются, а не висят комментарием**: вторая строка, уровень вне `§6.3`, включённый ряд
  без доказательства и половина пары снятия отказывают **названным именем** ограничения и кодом
  `23514`; имена охран читаются из каталога, и их ровно пять — первичный ключ плюс четыре `CHECK`
  из закрытого перечня `packages/storage/kill_switch_names.py` (`ADR-127` п. 10);
* **второй строки не бывает**: `ck_kill_switch_state_id_one` отсекает ряд `id = 2`, и «состояние
  рубильника» остаётся одним рядом (находка живого прогона `ADR-105` п. 14 про `UNIQUE`
  помнится здесь заранее: форма отношения переведена в `check (id = 1)`);
* **домен уровня живой**: три написания `§6.3` (`global`, `user`, `auto`) база принимает на
  единственном ряду, а `admin` отказывает именем `ck_kill_switch_state_level_domain` — колонку
  ввёл ответ заказчика `carrier_with_level` (ask
  `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`), третьего уровня `§6.3` не называет;
* **носитель пишет ряд и строку `risk.kill_switch_changed` одним вызовом глагола**, и это видно
  тремя счётами: ряд, число строк журнала этого имени и продолжение хвоста `hash_prev`
  (`ADR-025`); `details.action` различает включение и снятие при одном имени (`ADR-127` п. 5);
* **предикат базы не даёт второму включению пройти в обход слоя**: оператор `engage` при уже
  включённом ряду трогает **ноль** строк (`engaged IS NOT TRUE`), а повтор глагола отсекает слой
  словом `RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED` до всякого оператора — два независимых счёта
  на одно правило (приём `ADR-099` п. 5);
* **снятие заполняет пару и сохраняет причину включения**: ряд после `release` — `engaged=false`,
  `released_by`/`released_at` заполнены, `reason` прежний; второй переход дописывает вторую строку
  журнала с `details.action = release`;
* **«не измерено» не равно «включено»**: снятие при пустой таблице отказывает словом слоя
  `RISK_KILL_SWITCH_ROW_MISSING` (`ADR-126`), и ни ряда, ни строки журнала не появляется;
* **ряд не append-only, в отличие от журнала**: четыре глагола DML ролью `tbot_app` проходят,
  `TRUNCATE` отказывает `42501` (раздачи нет), каталог привилегий отвечает ровно четыре глагола;
  повторный идемпотентный `roles.sql` ролью-владельцем не теряет ни раздачи, ни отзыва
  (прецеденты `ADR-095` п. 5, `ADR-105` п. 8, `ADR-107` п. 8, `ADR-114` п. 9);
* **переход нельзя вырвать из журнала**: строку `risk.kill_switch_changed` приложение править и
  стирать не вправе (`APPEND_ONLY_TABLES`), попытка `DELETE` под ролью приложения отказывает
  `42501` при неизменном числе строк.

Чего здесь сознательно нет: маршрута и страницы раздела `§9.3`, допусков `TIER_ADMIN` на глагол
(это веб-срез `T-304 R3`), автоматического включения кодами `R22/R23/R19` (продовое включение
решает вызывающий контур, `ADR-126`), метрик и `strategy_counters` (отложены на `T-305`/`T-402`
по ответу пакета ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`). Всё это — названный остаток `ADR-127`.

Имя отношения подставляется композицией `psycopg.sql`, как в
`tests/integration/test_warning_closure_db.py`, и это держит отсутствие `S608` в файле без единого
подавления.

Запуск: та же `TBOT_DB_URL`, что у `test_warning_closure_db.py` (схема поднята шагами job'а
`миграции` до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине
PostgreSQL нет), при заданной, но недоступной базе — падает, а не пропускается. Носитель не
коммитит: переход публикуется сеансом вызывающей пробы, и это та же грань, что у `ADR-105` и
`ADR-114`. Уборка — по самому отношению и по действию журнала: ряд рубильника ровно один, и до
этого среза носителя значения у рубильника не было ни у кого; строки журнала снимаются по имени
перехода этого среза и актору пробы.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from uuid import UUID

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import Session

from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.identity.audit import AUDIT_ACTIONS
from packages.risk_gate.killswitch import (
    KILL_SWITCH_FACTOR_SECOND_ADMIN,
    KILL_SWITCH_FACTOR_TOTP,
    RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED,
    RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED,
    RISK_KILL_SWITCH_ROW_MISSING,
    KillSwitchDischarge,
    KillSwitchEngagement,
)
from packages.risk_gate.model import (
    KILL_SWITCH_LEVEL_GLOBAL,
    KILL_SWITCH_LEVEL_USER,
    KILL_SWITCH_LEVELS,
    KillSwitchRow,
    RiskSetupError,
)
from packages.storage.base import APPEND_ONLY_TABLES
from packages.storage.kill_switch_names import (
    KILL_SWITCH_ACTION_ENGAGE,
    KILL_SWITCH_ACTION_RELEASE,
    KILL_SWITCH_EVIDENCE_CHECK_NAME,
    KILL_SWITCH_GUARD_NAMES,
    KILL_SWITCH_ID_CHECK_NAME,
    KILL_SWITCH_JOURNAL_ACTION,
    KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME,
    KILL_SWITCH_LEVEL_UNIQUE_ID,
    KILL_SWITCH_RELEASE_PAIR_CHECK_NAME,
    KILL_SWITCH_STATE_RELATION_NAME,
)
from packages.storage.kill_switch_store import (
    KILL_SWITCH_ENGAGEMENT_PUBLISHED,
    KILL_SWITCH_RELEASE_PUBLISHED,
    KillSwitchStoreDataError,
    engage_kill_switch_state,
    engage_state_statement,
    kill_switch_state_row,
    release_kill_switch_state,
    release_state_statement,
)
from packages.storage.models import KillSwitchState

_DB_URL: Final = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"
_RELATION: Final = KILL_SWITCH_STATE_RELATION_NAME

_CHECK_VIOLATION: Final = "23514"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

#: Маркер учётной записи пробы: её обязана снимать уборка, иначе следующая проба найдёт занятый
#: уникальный индекс логина.
_ACTOR_LOGIN: Final = "ci-t304-r2-actor@example.test"
#: Значение хэша пароля пробной учётной записи — законный argon2id из
#: `test_warning_closure_db.py`: этот файл меряет внешний ключ `actor` журнала, а не церемониалы
#: входа (`ADR-023`).
_ARGON2ID: Final = (
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb29sZA"
    "$0k3Z0m1aK1P0d1kQ2w3e4r5t6y7u8i9o0p1q2r3s4t5u"
)

#: Момент перехода: далёкое прошлое, и это часть замера. Момент перехода задаёт вызывающий слой,
#: а не заводское `now()` (`ADR-114` п. 7 п. 2 — тот же приём).
_MOMENT: Final = datetime(2019, 4, 1, 12, 0, tzinfo=UTC)

#: Причина включения пробы: непустой текст, потому что `§6.3` требует указывать причину, и
#: включённому ряду её отсутствие отказывает и охраной базы, и рядом слоя.
_REASON: Final = "учебное включение rubilnik ci-t304-r2"
#: Причина снятия обязана отличаться: снятие сохраняет причину включения, и равенство двух причин
#: не отличалось бы от подмены.
_RELEASE_REASON: Final = "учебное снятие rubilnik ci-t304-r2"

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── фикстуры: владелец схемы, роль приложения, сеансы носителя ────────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: применяет права, убирает за файлом, бьёт прямым SQL.

    `autocommit=True` — как у `test_warning_closure_db.py` и `test_history_jobs_db.py`: у файла
    есть собственные `BEGIN`/`ROLLBACK`, и без autocommit выданные права могли бы не дойти до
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


@pytest.fixture
def app_session(engine: Engine) -> Iterator[Session]:
    """Сеанс, в котором текущая роль — приложение: `SET ROLE` слушателем `connect` (`ADR-099`)."""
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
def actor(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> UUID:
    """Учётная запись пробы: внешний ключ `actor` строки журнала требует существующую запись."""
    probe_id = uuid.uuid4()
    admin_connection.execute(
        "insert into users (id, login, role, state, password_hash) "
        "values (%s, %s, 'admin', 'active', %s)",
        (str(probe_id), _ACTOR_LOGIN, _ARGON2ID),
    )
    return probe_id


@pytest.fixture(autouse=True)
def _state_is_clean(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    """Ряд рубильника и строки журнала этого перехода убираются до и после каждой пробы.

    До `ADR-127` носителя значения рубильника в схеме не было, и кроме проб этого файла ряда
    здесь быть не может; уборка всё равно идёт по имени перехода и актору пробы, а не «по всему
    журналу». Отношение чистится полностью: ряд ровно один, второго носитель не заводит.
    """
    _clean_state(admin_connection)
    yield
    _clean_state(admin_connection)


def _clean_state(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    connection.execute(sql.SQL("delete from {}").format(sql.Identifier(_RELATION)))
    connection.execute(
        "delete from audit_log where action = %s",
        (KILL_SWITCH_JOURNAL_ACTION,),
    )
    connection.execute("delete from users where login = %s", (_ACTOR_LOGIN,))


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


def _journal_rows(
    connection: psycopg.Connection[tuple[Any, ...]],
) -> list[dict[str, Any]]:
    """Строки перехода рубильника в порядке номера строки (тот же счёт, что у `make audit-verify`)."""
    cursor = connection.execute(
        "select id, details ->> 'action' as action_line, details ->> 'level' as level_line, "
        "actor is not null as has_actor, hash, hash_prev "
        "from audit_log where action = %s order by id",
        (KILL_SWITCH_JOURNAL_ACTION,),
    )
    return [dict(zip(_columns(cursor), row, strict=True)) for row in cursor.fetchall()]


def _row_values(
    connection: psycopg.Connection[tuple[Any, ...]],
) -> dict[str, Any] | None:
    cursor = connection.execute(
        sql.SQL(
            "select id, level, engaged, reason, engaged_by, engaged_at, released_by, released_at "
            "from {} where id = %s"
        ).format(sql.Identifier(_RELATION)),
        (KILL_SWITCH_LEVEL_UNIQUE_ID,),
    )
    rows = cursor.fetchall()
    if not rows:
        return None
    assert len(rows) == 1, f"ряд рубильника не единственный: {len(rows)}"
    return dict(zip(_columns(cursor), rows[0], strict=True))


def _engagement(login: str, level: str = KILL_SWITCH_LEVEL_GLOBAL) -> KillSwitchEngagement:
    return KillSwitchEngagement(level=level, actor=login, reason=_REASON)


def _discharge(login: str, level: str = KILL_SWITCH_LEVEL_GLOBAL) -> KillSwitchDischarge:
    factors = (
        (KILL_SWITCH_FACTOR_TOTP, KILL_SWITCH_FACTOR_SECOND_ADMIN)
        if level == KILL_SWITCH_LEVEL_GLOBAL
        else (KILL_SWITCH_FACTOR_TOTP,)
    )
    return KillSwitchDischarge(level=level, actor=login, reason=_RELEASE_REASON, factors=factors)


def _raw_engage_row(login: str) -> KillSwitchRow:
    """Ряд слоя для прямого оператора — тот же текст предиката, что у глагола носителя."""
    return KillSwitchRow(
        engaged=True,
        level=KILL_SWITCH_LEVEL_GLOBAL,
        reason=_REASON,
        engaged_by=login,
        engaged_at=_MOMENT,
    )


def _raw_release_row(login: str) -> KillSwitchRow:
    """Снятый ряд для прямого оператора снятия: пара заполнена, причина включения прежняя."""
    return KillSwitchRow(
        engaged=False,
        level=KILL_SWITCH_LEVEL_GLOBAL,
        reason=_REASON,
        engaged_by=login,
        engaged_at=_MOMENT,
        released_by=login,
        released_at=_MOMENT,
    )


# ─── форма отношения и охраны: база, а не код ───────────────────────────────────────────────


def test_форма_отношения_колонки_типы_и_заводские_значения(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Восемь колонок, два момента `timestamptz`, у `id` нет ни заводского значения, ни счёта."""
    rows = admin_connection.execute(
        "select column_name, data_type, is_nullable, column_default, "
        "coalesce(identity_generation, '') "
        "from information_schema.columns where table_name = %s order by ordinal_position",
        (_RELATION,),
    ).fetchall()
    by_name = {row[0]: row for row in rows}
    assert set(by_name) == {
        "id",
        "level",
        "engaged",
        "reason",
        "engaged_by",
        "engaged_at",
        "released_by",
        "released_at",
    }, f"состав колонок разошёлся с эскизом `§4.8` + `level` ({sorted(by_name)})"
    types = {name: by_name[name][1] for name in by_name}
    assert types == {
        "id": "integer",
        "level": "text",
        "engaged": "boolean",
        "reason": "text",
        "engaged_by": "text",
        "engaged_at": "timestamp with time zone",
        "released_by": "text",
        "released_at": "timestamp with time zone",
    }, f"типы колонок разошлись (`REQ-storage-02`: вещественных быть не должно): {types}"
    # Заводского значения нет ни у одной колонки — и `created_at` у отношения нет намеренно
    # (`ADR-127` п. 2): рубильник включают и снимают решением с моментом вызывающего слоя,
    # «включён с момента X» обязано быть следствием глагола, а не времени строки (`§2.7`,
    # приём `confirmed_at` без `now()` у `ADR-114`); у `id` заводского нет — `check (id = 1)`.
    with_default = {name for name in by_name if by_name[name][3]}
    assert not with_default, f"заводские значения: {sorted(with_default)}"
    with_identity = {name for name in by_name if by_name[name][4]}
    assert not with_identity, f"у единственного ряда не счёта-последовательности: {with_identity}"


def test_охраны_стоят_в_каталоге_и_их_пять(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Первичный ключ плюс четыре `CHECK`: имена читаются из каталога знаком равенства."""
    names = {
        row[0]
        for row in admin_connection.execute(
            "select con.conname, con.contype from pg_constraint con "
            "join pg_class cls on cls.oid = con.conrelid "
            "where cls.relname = %s and cls.relnamespace = current_schema()::regnamespace",
            (_RELATION,),
        ).fetchall()
    }
    expected = {f"pk_{_RELATION}", *KILL_SWITCH_GUARD_NAMES}
    assert names == expected, f"охраны разошлись с закрытым перечнём: {sorted(names)}"
    assert len(KILL_SWITCH_GUARD_NAMES) == 4
    assert KILL_SWITCH_ID_CHECK_NAME in names
    # Домен уровня печатает все три написания `§6.3` — сверка в обе стороны с единственным
    # перечнем `model.KILL_SWITCH_LEVELS` (второго перечня уровней срез не заводил).
    domain_text = str(
        _scalar(
            admin_connection,
            "select pg_get_constraintdef(con.oid) from pg_constraint con "
            "join pg_class cls on cls.oid = con.conrelid "
            "where cls.relname = %s and cls.relnamespace = current_schema()::regnamespace "
            "and con.conname = %s",
            (_RELATION, KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME),
        )
    )
    for level in KILL_SWITCH_LEVELS:
        assert f"'{level}'" in domain_text, f"уровень {level} не в тексте охраны: {domain_text}"


def test_вторая_строка_отказывает_именем_охраны_единственного_ряда(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`check (id = 1)` из эскиза: вторую строку база отвергает до первичного ключа."""
    admin_connection.execute(
        sql.SQL("insert into {} (id, level, engaged) values (1, %s, false)").format(
            sql.Identifier(_RELATION)
        ),
        (KILL_SWITCH_LEVEL_GLOBAL,),
    )
    try:
        with pytest.raises(psycopg.errors.CheckViolation) as caught:
            admin_connection.execute(
                sql.SQL("insert into {} (id, level, engaged) values (2, %s, false)").format(
                    sql.Identifier(_RELATION)
                ),
                (KILL_SWITCH_LEVEL_GLOBAL,),
            )
        assert caught.value.sqlstate == _CHECK_VIOLATION
        assert KILL_SWITCH_ID_CHECK_NAME in str(caught.value), str(caught.value)
        assert (
            _scalar(
                admin_connection,
                sql.SQL("select count(*) from {}").format(sql.Identifier(_RELATION)),
            )
            == 1
        ), "рядов рубильника стало больше одного"
    finally:
        admin_connection.execute(sql.SQL("delete from {}").format(sql.Identifier(_RELATION)))


def test_домен_уровня_принимает_три_написания_и_отвергает_четвёртое(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`global`, `user`, `auto` законны на единственном ряду; `admin` называется именем охраны.

    Колонку `level` ввёл ответ заказчика `carrier_with_level` (ask
    `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`): три уровня `§6.3` живёт и охрана, и слой, и здесь
    видно, что база держит ровно их — третьего уровня (`admin`) текст `§6.3` не называет.
    """
    for level in KILL_SWITCH_LEVELS:
        admin_connection.execute(
            sql.SQL("insert into {} (id, level, engaged) values (1, %s, false)").format(
                sql.Identifier(_RELATION)
            ),
            (level,),
        )
        read_row = _row_values(admin_connection)
        assert read_row is not None
        assert read_row["level"] == level
        admin_connection.execute(sql.SQL("delete from {}").format(sql.Identifier(_RELATION)))
    with pytest.raises(psycopg.errors.CheckViolation) as caught:
        admin_connection.execute(
            sql.SQL("insert into {} (id, level, engaged) values (1, 'admin', false)").format(
                sql.Identifier(_RELATION)
            )
        )
    assert caught.value.sqlstate == _CHECK_VIOLATION
    assert KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME in str(caught.value), str(caught.value)


def test_включённому_ряду_без_доказательства_охрана_не_даёт_стать_законным(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Прямой SQL без носителя: `engaged=true` без причины/автора/ момента — отказ по имени."""
    admin_connection.execute(
        sql.SQL("insert into {} (id, level, engaged) values (1, %s, false)").format(
            sql.Identifier(_RELATION)
        ),
        (KILL_SWITCH_LEVEL_GLOBAL,),
    )
    try:
        with pytest.raises(psycopg.errors.CheckViolation) as caught:
            admin_connection.execute(
                sql.SQL("update {} set engaged = true where id = 1").format(
                    sql.Identifier(_RELATION)
                )
            )
        assert KILL_SWITCH_EVIDENCE_CHECK_NAME in str(caught.value), str(caught.value)
        # Полное доказательство — принято; пустая строка причины тоже отказывает (та же охрана
        # с `reason <> ''`, и оффлайновый счёт ряда слоя держит её вторым счётом).
        admin_connection.execute(
            sql.SQL(
                "update {} set engaged = true, reason = %s, engaged_by = %s, "
                "engaged_at = %s where id = 1"
            ).format(sql.Identifier(_RELATION)),
            (_REASON, _ACTOR_LOGIN, _MOMENT),
        )
        with pytest.raises(psycopg.errors.CheckViolation) as caught:
            admin_connection.execute(
                sql.SQL("update {} set reason = '' where id = 1").format(sql.Identifier(_RELATION))
            )
        assert KILL_SWITCH_EVIDENCE_CHECK_NAME in str(caught.value), str(caught.value)
    finally:
        admin_connection.execute(sql.SQL("delete from {}").format(sql.Identifier(_RELATION)))


def test_половина_пары_снятия_отказывает_именем_охраны_пары(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`released_at` без `released_by` — не «снято», а дыра: база её не принимает."""
    admin_connection.execute(
        sql.SQL(
            "insert into {} (id, level, engaged, reason, engaged_by, engaged_at) "
            "values (1, %s, true, %s, %s, %s)"
        ).format(sql.Identifier(_RELATION)),
        (KILL_SWITCH_LEVEL_GLOBAL, _REASON, _ACTOR_LOGIN, _MOMENT),
    )
    try:
        for column, value in (("released_at", _MOMENT), ("released_by", _ACTOR_LOGIN)):
            with pytest.raises(psycopg.errors.CheckViolation) as caught:
                admin_connection.execute(
                    sql.SQL("update {} set {} = %s where id = 1").format(
                        sql.Identifier(_RELATION), sql.Identifier(column)
                    ),
                    (value,),
                )
            assert KILL_SWITCH_RELEASE_PAIR_CHECK_NAME in str(caught.value), str(caught.value)
        # Оба — законное снятие прямого ряда; причина включения при этом сохраняется.
        admin_connection.execute(
            sql.SQL(
                "update {} set engaged = false, released_by = %s, released_at = %s " "where id = 1"
            ).format(sql.Identifier(_RELATION)),
            (_ACTOR_LOGIN, _MOMENT),
        )
        read_row = _row_values(admin_connection)
        assert read_row is not None
        assert read_row["engaged"] is False
        assert read_row["reason"] == _REASON
    finally:
        admin_connection.execute(sql.SQL("delete from {}").format(sql.Identifier(_RELATION)))


# ─── глаголы носителя на живой базе ─────────────────────────────────────────────────────────


def test_включение_рядом_одного_вызова_пишет_ряд_и_строку_журнала(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Один вызов глагола — три счёта: ряд, строка `risk.kill_switch_changed`, хвост цепочки."""
    outcome = engage_kill_switch_state(
        app_session,
        _engagement(_ACTOR_LOGIN),
        actor_account=actor,
        at=_MOMENT,
    )
    app_session.commit()
    assert outcome.verdict == KILL_SWITCH_ENGAGEMENT_PUBLISHED

    read_row = _row_values(admin_connection)
    assert read_row is not None
    assert read_row["id"] == KILL_SWITCH_LEVEL_UNIQUE_ID
    assert read_row["engaged"] is True
    assert read_row["level"] == KILL_SWITCH_LEVEL_GLOBAL
    assert read_row["reason"] == _REASON
    assert read_row["engaged_by"] == _ACTOR_LOGIN
    assert read_row["engaged_at"] == _MOMENT
    assert read_row["released_by"] is None
    assert read_row["released_at"] is None

    journal = _journal_rows(admin_connection)
    assert len(journal) == 1, f"строк перехода рубильника не одна: {len(journal)}"
    assert journal[0]["action_line"] == KILL_SWITCH_ACTION_ENGAGE
    assert journal[0]["level_line"] == KILL_SWITCH_LEVEL_GLOBAL
    assert journal[0]["has_actor"] is True
    assert journal[0]["hash"] is not None

    # Хвост цепочки (`ADR-025`): хэш предыдущей строки журнала прочитан — строка перехода
    # встроена в цепочку, а не лежит рядом с ней.
    assert (
        journal[0]["hash_prev"] is not None
        or _scalar(admin_connection, "select count(*) from audit_log") == 1
    ), "строка перехода выпала из цепочки хэшей журнала"

    # Второй независимый счёт числа рядов — каталог не спрашивает, SQL читает строки.
    assert (
        _scalar(
            admin_connection,
            sql.SQL("select count(*) from {}").format(sql.Identifier(_RELATION)),
        )
        == 1
    )

    # Перечитка носителем разворачивает живой ряд в форму слоя.
    layer_row = kill_switch_state_row(app_session)
    assert layer_row is not None
    assert layer_row.engaged is True
    assert layer_row.level == KILL_SWITCH_LEVEL_GLOBAL
    assert layer_row.engaged_by == _ACTOR_LOGIN
    assert layer_row.engaged_at == _MOMENT
    # Номер строки журнала, который доложил носитель, — живой номер базы.
    assert journal[0]["id"] == outcome.journal_row_id


def test_повтор_включения_отсекается_слоем_а_обход_отсекается_предикатом(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Два независимых счёта на «второго включения нет»: слово слоя и ноль строк предиката."""
    engage_kill_switch_state(
        app_session, _engagement(_ACTOR_LOGIN), actor_account=actor, at=_MOMENT
    )
    app_session.commit()

    with pytest.raises(RiskSetupError) as caught:
        engage_kill_switch_state(
            app_session, _engagement(_ACTOR_LOGIN), actor_account=actor, at=_MOMENT
        )
    assert RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED in str(caught.value), str(caught.value)
    assert len(_journal_rows(admin_connection)) == 1, "отказ дописал строку журнала"
    assert (
        _scalar(
            admin_connection,
            sql.SQL("select count(*) from {}").format(sql.Identifier(_RELATION)),
        )
        == 1
    )

    # Прямой оператор носителя в обход глагола: предикат `engaged IS NOT TRUE` трогает ноль
    # строк — база не даёт второму включению пройти, даже если слой обошли.
    # `.returning()` навешивает исполнитель (приём носителя, `ADR-127` п. 13 п. 3):
    # без него счётчик строк на psycopg3 отказывает `ResourceClosedError`.
    statement = engage_state_statement(_raw_engage_row(_ACTOR_LOGIN)).returning(KillSwitchState.id)
    second = app_session.execute(statement)
    assert len(second.fetchall()) == 0, "предикат включения тронул уже включённый ряд"
    app_session.rollback()

    # Симметрично предикату включения (`engaged IS TRUE`): при включённом ряду прямой оператор
    # снятия трогает ровно одну строку — предикат не «случайно ноль» с обеих сторон.
    release_read = _row_values(admin_connection)
    assert release_read is not None
    assert release_read["engaged"] is True
    discharge_statement = release_state_statement(_raw_release_row(_ACTOR_LOGIN)).returning(
        KillSwitchState.id
    )
    touched = app_session.execute(discharge_statement)
    assert len(touched.fetchall()) == 1, "ряд включён — снятие обязано тронуть ровно одну"
    app_session.rollback()
    after_rollback = _row_values(admin_connection)
    assert after_rollback is not None
    assert after_rollback["engaged"] is True, "откат пробы не вернул включённый ряд"


def test_снятие_заполняет_пару_сохраняет_причину_и_дописывает_журнал(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Переход `off`: `engaged=false`, пара снятия заполнена, причина включения прежняя."""
    engage_kill_switch_state(
        app_session, _engagement(_ACTOR_LOGIN), actor_account=actor, at=_MOMENT
    )
    app_session.commit()
    outcome = release_kill_switch_state(
        app_session, _discharge(_ACTOR_LOGIN), actor_account=actor, at=_MOMENT
    )
    app_session.commit()
    assert outcome.verdict == KILL_SWITCH_RELEASE_PUBLISHED

    read_row = _row_values(admin_connection)
    assert read_row is not None
    assert read_row["engaged"] is False
    assert read_row["reason"] == _REASON, "причина включения перезаписана снятием"
    assert read_row["released_by"] == _ACTOR_LOGIN
    assert read_row["released_at"] == _MOMENT

    journal = _journal_rows(admin_connection)
    assert [entry["action_line"] for entry in journal] == [
        KILL_SWITCH_ACTION_ENGAGE,
        KILL_SWITCH_ACTION_RELEASE,
    ], f"переходы журнала разошлись: {[e['action_line'] for e in journal]}"
    assert (
        journal[1]["hash_prev"] == journal[0]["hash"]
    ), "вторая строка перехода не продолжила цепочку хэшей"


def test_снятие_невключённого_и_снятие_без_ряда_называются_разными_словами(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Пустая таблица — `RISK_KILL_SWITCH_ROW_MISSING` («не измерено»), снятый ряд — `NOT_ENGAGED`."""
    assert kill_switch_state_row(app_session) is None
    with pytest.raises(KillSwitchStoreDataError) as caught:
        release_kill_switch_state(
            app_session, _discharge(_ACTOR_LOGIN), actor_account=actor, at=_MOMENT
        )
    assert RISK_KILL_SWITCH_ROW_MISSING in str(caught.value), str(caught.value)
    assert (
        _scalar(
            admin_connection,
            sql.SQL("select count(*) from {}").format(sql.Identifier(_RELATION)),
        )
        == 0
    )
    assert _journal_rows(admin_connection) == []

    admin_connection.execute(
        sql.SQL("insert into {} (id, level, engaged) values (1, %s, false)").format(
            sql.Identifier(_RELATION)
        ),
        (KILL_SWITCH_LEVEL_GLOBAL,),
    )
    with pytest.raises(RiskSetupError) as not_engaged:
        release_kill_switch_state(
            app_session, _discharge(_ACTOR_LOGIN), actor_account=actor, at=_MOMENT
        )
    assert RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED in str(not_engaged.value), str(not_engaged.value)


def test_актор_журнала_и_логин_ряда_разходятся_словом(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Чужой `actor` запроса против логина учётной записи — отказ до всякого перехода."""
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(
            app_session,
            _engagement("kem-to@example.test"),
            actor_account=actor,
            at=_MOMENT,
        )
    assert "KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED" in str(caught.value), str(caught.value)
    assert kill_switch_state_row(app_session) is None
    assert _journal_rows(admin_connection) == []


# ─── права роли приложения и повторный `roles.sql` ──────────────────────────────────────────


def test_ряд_рубильника_полный_dml_ролью_приложения_без_усечения(
    app_connection: psycopg.Connection[tuple[Any, ...]],
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Ряд — рабочее состояние, не доказательство: четыре глагола выданы явным перечнем.

    Противоположность журнальным половинам (`ADR-105` п. 8, `ADR-114` п. 9): здесь `UPDATE` и
    `DELETE` **проходят**, потому что рубильник обязан переключаться приложением, а каталог
    привилегий отвечает ровно четыре глагола DML — `TRUNCATE` и `REFERENCES` среди них нет.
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

    # Каждый глагол — своим набором (находка живого прогона `ADR-114` п. 5 п. 3: общий кортеж
    # на три глагола прикрывал отказ одного из них).
    app_connection.execute("begin")
    try:
        app_connection.execute(
            sql.SQL("insert into {} (id, level, engaged) values (1, %s, false)").format(
                sql.Identifier(_RELATION)
            ),
            (KILL_SWITCH_LEVEL_GLOBAL,),
        )
        app_connection.execute(sql.SQL("select count(*) from {}").format(sql.Identifier(_RELATION)))
        app_connection.execute(
            sql.SQL("update {} set level = %s where id = 1").format(sql.Identifier(_RELATION)),
            (KILL_SWITCH_LEVEL_USER,),
        )
        app_connection.execute(
            sql.SQL("delete from {} where id = 1").format(sql.Identifier(_RELATION))
        )
    finally:
        app_connection.execute("rollback")

    with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
        app_connection.execute(sql.SQL("truncate table {}").format(sql.Identifier(_RELATION)))
    assert caught.value.sqlstate == _INSUFFICIENT_PRIVILEGE
    assert KILL_SWITCH_STATE_RELATION_NAME in str(caught.value) or "kill_switch_state" in str(
        caught.value
    )


def test_приложение_не_правит_журнал_перехода_и_не_создаёт_отношений(
    app_connection: psycopg.Connection[tuple[Any, ...]],
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    actor: UUID,
) -> None:
    """Строка `§8.7` append-only: `UPDATE`/`DELETE` журнала перехода отказывают `42501`."""
    assert KILL_SWITCH_JOURNAL_ACTION in AUDIT_ACTIONS

    app_session_engine = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)

    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute(sql.SQL("set role {}").format(sql.Identifier(_APP_ROLE)))
        cursor.close()

    event.listen(app_session_engine, "connect", _set_role)
    session = Session(bind=app_session_engine)
    try:
        engage_kill_switch_state(
            session, _engagement(_ACTOR_LOGIN), actor_account=actor, at=_MOMENT
        )
        session.commit()
    finally:
        session.close()
        app_session_engine.dispose()

    journal = _journal_rows(admin_connection)
    assert len(journal) == 1
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_connection.execute(
            "update audit_log set details = details where action = %s",
            (KILL_SWITCH_JOURNAL_ACTION,),
        )
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_connection.execute(
            "delete from audit_log where action = %s",
            (KILL_SWITCH_JOURNAL_ACTION,),
        )
    assert len(_journal_rows(admin_connection)) == 1, "отказ всё же снял строку журнала"

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_connection.execute("create table tbot_probe_t304_r2 (id int primary key)")
    admin_connection.execute("drop table if exists tbot_probe_t304_r2")


def test_повторный_roles_sql_ролью_владельцем_не_теряет_ни_раздачи_ни_отзыва(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Идемпотентность прав: второй прогон `roles.sql` оставляет четыре глагола и отзыв усечения."""
    admin_connection.execute(_ROLES_SQL)
    granted = admin_connection.execute(
        "select privilege_type from information_schema.role_table_grants "
        "where table_name = %s and grantee = %s order by privilege_type",
        (_RELATION, _APP_ROLE),
    ).fetchall()
    assert [row[0] for row in granted] == ["DELETE", "INSERT", "SELECT", "UPDATE"]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_connection.execute(sql.SQL("truncate table {}").format(sql.Identifier(_RELATION)))


def test_носитель_не_заводит_новых_имён_журнала_реестр_остаётся_сорок_три() -> None:
    """Имя `risk.kill_switch_changed` уже в реестре `§8.7`; новых имён срез не заводил."""
    assert len(AUDIT_ACTIONS) == 43, f"реестр §8.7 изменился: {len(AUDIT_ACTIONS)}"
    assert KILL_SWITCH_JOURNAL_ACTION in AUDIT_ACTIONS
    assert "risk.limits_changed" in AUDIT_ACTIONS
    assert KILL_SWITCH_JOURNAL_ACTION not in APPEND_ONLY_TABLES
    assert "audit_log" in APPEND_ONLY_TABLES
