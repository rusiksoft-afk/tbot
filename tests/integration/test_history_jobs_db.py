"""Чекпойнт range-загрузки истории на живой базе (`T-206` срез `R1`, `ADR-099`).

Оффлайновые половинки — `tests/unit/test_history_jobs_store.py` (форма оператора, разборы отказа,
закрытые перечни на подставном executed) и `tests/contract/test_history_jobs_contract.py`
(реестры слов, мест отказа и прав, DDL ревизии, шаг job'а `миграции`). Здесь проверяется ровно
то, что держит **база**, а не код приложения:

* **номиналы и типы** — восемь колонок, `timestamptz` для моментов, `numeric`-нет (вещения нет),
  `uuid` у идентификатора, пустые значения законны только у `checkpoint_ts` и `error`, а
  `updated_at` имеет заводское значение `now()`;
* **уникальный ключ — четыре колонки строки эскиза §4.4**: `uid`,
  `interval`, `from_ts`, `to_ts`. В каталоге он обязан быть ограничением
  уникальности из этих четырёх колонок в этом порядке;
* **охраны схемы кусаются, а не висят комментарием**: девять ограничений из ревизии `0011`
  отклоняют прямые запросы названным именем и кодом `23514` — «готово» без доведённого чекпойнта,
  «встало» без причины, пустая причина, чекпойнт за диапазоном, перевёрнутый диапазон, пустой
  опознаватель, «не начинали» с позицией и состояние вне домена;
* **повтор объявления диапазона не сбрасывает пройденную позицию** — второй `INSERT … ON CONFLICT
  DO NOTHING` не трогает строку, и `checkpoint_ts` остаётся там же, где его оставил шаг загрузки
  (`AC-market-data-02`: «после прерывания загрузка продолжается с чекпойнта, а не начинается с
  начала»);
* **ссылка на строку задания идёт по натуральному ключу, а не по суррогату**: счётчики носителя и
  прямой SQL сходятся двумя независимыми счётами, а идентификатор выдаёт приложение (`uuid7`,
  §2.7) — счётчика в базе нет;
* **роль приложения ведёт эту строку и не может создать отношение** (`ADR-018`, `ADR-099` п. 8):
  `open`/шаг чекпойнта под `tbot_app` проходят (права п. 3.3 — четыре глагола явным перечнем),
  `CREATE TABLE` под той же ролью отказывает `42501`, а каталог привилегий показывает ровно четыре
  глагола и отсутствие `REFERENCES` — это названная граница, а не дыра (ссылку ведёт роль-владелец,
  прецедент `ADR-051` п. 5);
* **что держит база и что держит носитель — разделено замером**: прямое `UPDATE`, понижающее
  чекпойнт внутри `in_progress`, база принимает (в схеме такого запрета нет намеренно), а носитель
  после перечитывания докладывает «показано» с причиной — «равно» для повтора того же значения и
  «не впереди» для шага назад — и правки ряда не вносит (`updated_at` остаётся на месте). Отказ
  носителя (`HISTORY_JOB_PROGRESS_NOT_ALLOWED`) говорит о другом: о состоянии, которому чекпойнт
  не принадлежит. Молчание здесь означало бы, что «чекпойнт не понижается» — обещание носителя,
  которое нельзя выдать за обещание базы.

Чего здесь сознательно нет: самого загрузчика истории и producers строк (`T-205`, `T-206` `R2`),
истории выполненных диапазонов (это второй срез задачи `T-206`) и планировщика
загрузок (планировщика нет по `ADR-003`, ретенция и расписания — решение заказчика) и метрик
`tbot_history_job_*` (`T-207`). Всё это названо остатком в `ADR-099`.

Запуск: та же `TBOT_DB_URL`, что у `test_candles_db.py` (схема поднята шагами job'а `миграции` до
`upgrade head`). Без переменной группа пропускается целиком (на dev-машине PostgreSQL нет), при
заданной, но недоступной базе — падает, а не пропускается. Уборка — по маркеру `uid` этого файла
ролью-владельцем: строки задания снимаются целиком, потому что следующий шаг job'а не должен
видеть объявления этого среза.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import psycopg
import pytest
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.storage import history_jobs as carrier
from packages.storage.history_jobs import HistoryJobError, HistoryJobKey
from packages.storage.models import (  # имена состояний экспортирует модель (`ADR-099` п. 4)
    HISTORY_JOB_FAILED_STATE,
    HISTORY_JOB_FINISHED_STATE,
    HISTORY_JOB_IN_PROGRESS_STATE,
    HISTORY_JOB_PENDING_STATE,
    HISTORY_JOB_STATE_INDEX_NAME,
    HISTORY_JOB_UNIQUE_KEY_NAME,
)

_DB_URL = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"

_CHECK_VIOLATION: Final = "23514"
_UNIQUE_VIOLATION: Final = "23505"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

#: Имена охран и ключа — те же, что называет ревизия `0011`; каталог базы сверяется с ними.
_UNIQUE_KEY: Final = "uq_history_jobs_uid_interval_from_ts_to_ts"
_INDEX: Final = "ix_history_jobs_uid_interval_state"
#: Как каталог печати печатает тело ключа и определение индекса. `interval` — зарезервированное
#: слово, поэтому каталог обязан писать его в двойных кавычках: текст задаёт база, а не слой, и
#: порядок колонок сверяют вторым счётом — по каталогу, где кавычков нет (`ADR-098` п. 15).
_UNIQUE_KEY_DEFINITION: Final = 'UNIQUE (uid, "interval", from_ts, to_ts)'
_INDEX_DEFINITION: Final = (
    f'CREATE INDEX {_INDEX} ON public.history_jobs USING btree (uid, "interval", state)'
)
_CHECKS: Final = (
    "ck_history_jobs_uid_not_blank",
    "ck_history_jobs_interval_not_blank",
    "ck_history_jobs_range_ordered",
    "ck_history_jobs_checkpoint_inside_range",
    "ck_history_jobs_error_not_blank",
    "ck_history_jobs_failed_names_error",
    "ck_history_jobs_finished_has_progress",
    "ck_history_jobs_pending_has_no_progress",
    "ck_history_jobs_state",
)
_COLUMNS: Final = (
    "id",
    "uid",
    "interval",
    "from_ts",
    "to_ts",
    "checkpoint_ts",
    "state",
    "error",
    "updated_at",
)

#: Маркер рядов этого файла: уборка идёт по префиксу, а не «по всему, что нашли».
_UID_PREFIX: Final = "ci-t206-"
_INTERVAL: Final = "1d"

#: Интервалы этого среза берутся из далёкого прошлого: они не пересекаются ни с каким живым окном
#: сбора истории, а строки этого файла убираются до того, как job перейдёт к следующему шагу.
_SINCE: Final = datetime(2017, 1, 1, tzinfo=UTC)
_MIDDLE: Final = datetime(2017, 2, 15, tzinfo=UTC)
#: Позиция **позади** `_MIDDLE`, но внутри объявленного диапазона: проба «шаг назад» обязана
#: отказывать предикатом носителя, а не охраной `ck_history_jobs_checkpoint_inside_range`.
_BEFORE_MIDDLE: Final = datetime(2017, 2, 1, tzinfo=UTC)
_UNTIL: Final = datetime(2017, 3, 31, tzinfo=UTC)
_LATER: Final = datetime(2017, 3, 30, tzinfo=UTC)
_OUTSIDE: Final = datetime(2019, 5, 1, tzinfo=UTC)

#: Канареечное значение причины остановки: обязано остаться в колонке `error` и не уехать в текст
#: отказа носителя (`ADR-054` п. 6, канал утечки — `ADR-043` п. 10).
_CANARY: Final = "canary-source-reason-503"

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужны живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── эталонное объявление ──────────────────────────────────────────────────────────────────


def _uid() -> str:
    return f"{_UID_PREFIX}{uuid.uuid4().hex[:12]}"


def _key(
    uid: str,
    *,
    since: datetime = _SINCE,
    until: datetime = _UNTIL,
    interval: str = _INTERVAL,
) -> HistoryJobKey:
    """Объявленный диапазон этого файла: три месяца дневного интервала в далёком прошлом."""
    return HistoryJobKey(uid=uid, interval=interval, from_ts=since, to_ts=until)


# ─── фикстуры: владелец схемы, роль приложения, сеансы носителей ──────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: применяет права, убирает за файлом, бьёт прямым SQL.

    `autocommit=True` — как у `test_candles_db.py` и `test_strategy_events_db.py`: у файла прав
    собственные `BEGIN`/`COMMIT`, и без autocommit выданные права могли бы не дожить до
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
    """Движок носителей: адрес прогоняется через `sqlalchemy_url` (`ADR-018`)."""
    del app_role
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """Сеанс роли-владельца: им ведутся строки задания в этом стенде."""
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

    Роль ставится на **новом** соединении отдельного движка, а не `exec_driver_sql` на заранее
    взятом соединении общего движка. Находка первого живого прогона `49231776015`: во втором
    случае сеанс живёт внутри соединения и его `commit()` не доходит до базы — роль приложения
    вставила ряд, носитель по `RETURNING` доложил `вставлено` и сдвинутый чекпойнт, а соединение
    владельца схемы насчитало **ноль** строк. Разрыв «носитель сказал, что записал, а записи
    никто не видит» ловят именно два независимых счёта этого файла.
    """
    app_engine = create_engine(engine.url, pool_pre_ping=True)

    def _set_app_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        """`SET ROLE` на каждом новом соединении этого движка: роль живёт всё его время."""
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
    """Строки заданий этого файла убираются до и после группы.

    До группы — чтобы повторный прогон не начался с чужих состояний и с вердикта `already_open`
    там, где ожидается `inserted`. Убирается весь префикс этого файла, а не «весь мир»:
    объявления других шагов job'а эта уборка не трогает.
    """
    _clean(admin_connection)
    yield
    _clean(admin_connection)


def _clean(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    connection.execute("delete from history_jobs where uid like %s", (f"{_UID_PREFIX}%",))


# ─── помощники замера ─────────────────────────────────────────────────────────────────────


def _scalar(
    connection: psycopg.Connection[tuple[Any, ...]],
    sql: str,
    params: tuple[Any, ...] = (),
) -> object:
    row = connection.execute(sql, params).fetchone()
    assert row is not None, f"запрос `{sql}` не вернул ни строки — замер не состоялся"
    return row[0]


def _count(
    connection: psycopg.Connection[tuple[Any, ...]],
    sql: str,
    params: tuple[Any, ...] = (),
) -> int:
    """Число строк прямым SQL — второй счётчик, независимый от носителя.

    Значения подаются параметрами (`%s`), а не вписываются в текст: запрос проверки не должен
    зависеть от того, есть в значении кавычка или нет.
    """
    value = _scalar(connection, sql, params)
    assert isinstance(value, int), f"запрос `{sql}` вернул {type(value).__name__}, а не число"
    return value


def _rows_of(connection: psycopg.Connection[tuple[Any, ...]], uid: str) -> list[tuple[Any, ...]]:
    """Строки объявления этого инструмента — прямым SQL, независимо от носителя."""
    return connection.execute(
        "select state, checkpoint_ts, error from history_jobs where uid = %s order by id",
        (uid,),
    ).fetchall()


def _checkpoint_of(connection: psycopg.Connection[tuple[Any, ...]], uid: str) -> datetime | None:
    rows_ = _rows_of(connection, uid)
    assert len(rows_) == 1, f"ожидался один ряд объявления для {uid}, получено {len(rows_)}"
    значение = rows_[0][1]
    assert значение is None or isinstance(значение, datetime), (
        f"колонка `checkpoint_ts` вернула {type(значение).__name__}, а не момент: тип читается "
        "из каталога отдельной пробой, а здесь важен сам факт UTC-момента"
    )
    return значение


def _updated_at_of(connection: psycopg.Connection[tuple[Any, ...]], uid: str) -> datetime:
    """Свежесть ряда — третий счёт: исход «показано» не имеет права её двигать."""
    значение = _scalar(
        connection, "select updated_at from history_jobs where uid = %s order by id", (uid,)
    )
    assert isinstance(значение, datetime), (
        f"`updated_at` вернула {type(значение).__name__}, а не момент: мерить «правки строки не "
        "было» нечем"
    )
    return значение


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
    `test_candles_db.py`): без него вторая попытка ушла бы уже в другое состояние.
    """
    connection.execute("BEGIN")
    connection.execute("SAVEPOINT history_jobs_probe")
    captured: psycopg.Error | None = None
    try:
        run()
    except psycopg.Error as error:
        captured = error
    finally:
        connection.execute("ROLLBACK TO SAVEPOINT history_jobs_probe")
        connection.execute("RELEASE SAVEPOINT history_jobs_probe")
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


def _raw_open(
    connection: psycopg.Connection[tuple[Any, ...]],
    uid: str,
    *,
    uid_value: str | None = None,
    interval: str | None = None,
    since: datetime = _SINCE,
    until: datetime = _UNTIL,
    state: str = HISTORY_JOB_PENDING_STATE,
    checkpoint: datetime | None = None,
    error: str | None = None,
) -> None:
    """Вставка строки задания прямым SQL — путь, которого нет у носителя.

    Колонки перечислены явно: проверка обязана показать, какое ограничение отработало, а не
    «insert не прошёл».
    """
    connection.execute(
        "insert into history_jobs (id, uid, interval, from_ts, to_ts, checkpoint_ts, state,"
        " error) values (%s, %s, %s, %s, %s, %s, %s, %s)",
        (
            uuid.uuid4(),
            uid_value if uid_value is not None else uid,
            interval if interval is not None else _INTERVAL,
            since,
            until,
            checkpoint,
            state,
            error,
        ),
    )


# ─── форма отношения ───────────────────────────────────────────────────────────────────────


def test_номиналы_типы_и_пустые_значения_держит_база(
    app_role: str, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Девять колонок отношения: семь из строки эскиза §4.4 плюс `id` и `updated_at`.

    Типы, пустые значения и ширина читаются из `information_schema` пятью полями, а не из текста
    ревизии: оффлайновая сверка DDL показывает, что **написано**, этот шаг показывает, что
    **создалось** после `upgrade head`. Пустые значения законны только у `checkpoint_ts` и `error`,
    а пустая `character_maximum_length` у всех колонок доказывает, что база ничего не сузила до
    `varchar(n)`: предельные длины разбирает слой, а не схема (`ADR-099` п. 4).
    """
    del app_role
    found = {
        str(row[0]): (str(row[1]), str(row[4] or ""), str(row[2]), str(row[3] or ""))
        for row in admin_connection.execute(
            "select column_name, data_type, is_nullable, column_default,"
            "       character_maximum_length"
            "  from information_schema.columns"
            "  where table_schema = 'public' and table_name = 'history_jobs'"
        ).fetchall()
    }
    assert set(found) == set(
        _COLUMNS
    ), f"набор колонок разошёлся с §4.4 и `ADR-099` п. 4: {sorted(found)}"
    expected_types = {
        "id": "uuid",
        "uid": "text",
        "interval": "text",
        "from_ts": "timestamp with time zone",
        "to_ts": "timestamp with time zone",
        "checkpoint_ts": "timestamp with time zone",
        "state": "text",
        "error": "text",
        "updated_at": "timestamp with time zone",
    }
    for name, expected in expected_types.items():
        assert found[name][0] == expected, (
            f"колонка `{name}` имеет тип {found[name][0]!r}, ожидалось {expected!r}: моменты"
            " обязаны быть `timestamptz` (§4.4 — `timestamptz` у `from_ts`/`to_ts`/"
            "`checkpoint_ts`/`updated_at`), иначе позиция загрузки читалась бы без пояса"
        )
    nullable = {name for name, value in found.items() if value[2] == "YES"}
    assert nullable == {"checkpoint_ts", "error"}, (
        f"пустые значения разрешены у {sorted(nullable)}: законно отсутствие прогресса "
        "(`checkpoint_ts`) и отсутствие причины (`error`), всё остальное обязано быть названо"
    )
    widths = {имя: значение[1] for имя, значение in found.items() if значение[1]}
    assert not widths, (
        f"каталог показывает ширину у {sorted(widths)}: §4.4 называет `text` и `timestamptz`, а"
        " `varchar(n)` сузил бы домен молча — предельные длины разбирает слой (`ADR-099` п. 4)"
    )
    assert "now()" in found["updated_at"][3], (
        f"у `updated_at` нет заводского значения `now()` (получено {found['updated_at'][3]!r}): "
        "свежесть чекпойнта нечем измерить, а правка слоя обязана обновлять её сама (`onupdate`)"
    )


def test_уникальный_ключ_это_четыре_колонки_ключевого_назначения(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Ключ — четыре колонки строки эскиза §4.4; «уникальный индекс»
    требует `AC-market-data-02`. Одного поля `range` эскиз не перечисляет.
    Каталог сверяется в обе стороны: имя обязано быть ограничением уникальности (`contype = 'u'`),
    а не отдельным индексом, и обязано состоять ровно из четырёх колонок в ключевом порядке.
    Суррогат `id` ключом быть не может: загрузчик приходит со своим объявленным диапазоном.
    """
    signature = admin_connection.execute(
        "select conname, pg_get_constraintdef(oid) from pg_constraint"
        " where conrelid = 'history_jobs'::regclass and contype = 'u'"
    ).fetchall()
    assert len(signature) == 1, f"ожидался один уникальный ключ, получено {len(signature)}"
    имя, definition = str(signature[0][0]), str(signature[0][1])
    assert имя == _UNIQUE_KEY, f"уникальный ключ называется {имя!r}, ожидание — `{_UNIQUE_KEY}`"
    assert definition == _UNIQUE_KEY_DEFINITION, (
        f"уникальный ключ разобран как {definition!r}, а ожидание — четыре колонки натурального "
        "ключа из четырёх колонок строки эскиза §4.4 в этом порядке"
    )
    assert _UNIQUE_KEY == HISTORY_JOB_UNIQUE_KEY_NAME, (
        "имя ключа в проверке разошлось с именем из модели: каталог сверялся бы не с тем именем,"
        " которое заводит ревизия `0011`"
    )
    # второй счёт — сами колонки ключа по `conkey`: порядок без кавычков печати
    key_columns = [
        str(row[0])
        for row in admin_connection.execute(
            "select a.attname from pg_constraint c"
            "  cross join lateral unnest(c.conkey) with ordinality as k(attnum, ord)"
            "  join pg_attribute a on a.attrelid = c.conrelid and a.attnum = k.attnum"
            " where c.conrelid = 'history_jobs'::regclass and c.contype = 'u'"
            " order by k.ord"
        ).fetchall()
    ]
    assert tuple(key_columns) == carrier.HISTORY_JOB_KEY_COLUMNS, (
        f"натуральный ключ собран из колонок {key_columns}, ожидание — "
        f"{list(carrier.HISTORY_JOB_KEY_COLUMNS)} в этом порядке: `AC-market-data-02` требует"
        " уникальный индекс по объявленному диапазону, а не по суррогату"
    )
    # суррогат не может быть ключом: две вставки одного диапазона different id обязаны конфликтовать
    uid = _uid()
    _raw_open(admin_connection, uid)
    _rejected_raw(
        admin_connection,
        "повтор объявления того же диапазона с другим идентификатором",
        _UNIQUE_VIOLATION,
        _UNIQUE_KEY,
        lambda: _raw_open(admin_connection, uid),
    )
    assert (
        _count(admin_connection, "select count(*) from history_jobs where uid = %s", (uid,)) == 1
    ), "ключ не удержал дубль объявления"


def test_индекс_перечисления_инструмента_и_состояния(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ix_history_jobs_uid_interval_state` — то, чем держится цена выборки незавершённых.

    Единственная массовая выборка носителя фильтрует по `uid`, `interval` и состоянию
    (`ADR-099` п. 7); без индекса эта выборка деградировала бы в полный скан таблицы заданий,
    и «стоимость страницы» была бы обещанием без носителя.

    Текст определения печатает база: `CREATE INDEX` заглавными — так пишет ревизия, и `interval`
    в двойных кавычках, потому что это зарезервированное слово. Порядок колонок сверяется
    **вторым** счётом — по каталогу `pg_index`/`pg_attribute`, где кавычков нет; состав
    уникальных индексов показывает, что ключ §4.4 — ограничение, а не отдельный индекс.
    """
    определение = admin_connection.execute(
        "select indexdef from pg_indexes where schemaname = 'public'"
        " and tablename = 'history_jobs' and indexname = %s",
        (_INDEX,),
    ).fetchone()
    assert определение is not None, f"индекс `{_INDEX}` не найден в каталоге"
    assert str(определение[0]) == _INDEX_DEFINITION, (
        f"индекс разобран как {str(определение[0])!r}: порядок колонок обязан соответствовать "
        "предикату единственной массовой выборки носителя (uid, interval, state)"
    )
    assert _INDEX == HISTORY_JOB_STATE_INDEX_NAME, (
        "имя индекса в проверке разошлось с именем из модели: каталог сверялся бы не с тем именем,"
        " которое заводит ревизия `0011`"
    )
    columns = [
        str(row[0])
        for row in admin_connection.execute(
            "select a.attname from pg_index i"
            "  join pg_class c on c.oid = i.indexrelid"
            "  cross join lateral unnest(i.indkey::int4[]) with ordinality as k(attnum, ord)"
            "  join pg_attribute a on a.attrelid = i.indrelid and a.attnum = k.attnum::smallint"
            " where i.indrelid = 'history_jobs'::regclass and c.relname = %s"
            " order by k.ord",
            (_INDEX,),
        ).fetchall()
    ]
    assert tuple(columns) == ("uid", "interval", "state"), (
        f"порядок колонок индекса из каталога: {columns}: предикат единственной массовой выборки"
        " носителя — `uid`, `interval`, состояние; индекс по другому порядку её не держит"
    )
    unique_indexes = [
        str(row[0])
        for row in admin_connection.execute(
            "select c.relname from pg_index i join pg_class c on c.oid = i.indexrelid"
            " where i.indrelid = 'history_jobs'::regclass and i.indisunique"
            " order by c.relname"
        ).fetchall()
    ]
    assert unique_indexes == ["pk_history_jobs", _UNIQUE_KEY], (
        f"уникальные индексы отношения: {unique_indexes}: ключ §4.4 обязан быть ограничением"
        " уникальности со своим единственным индексом, а `id` — только первичным ключом"
    )


def test_девять_охран_формы_строки_прочитаны_из_каталога(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Ни одна охрана не потерялась при развороте копии: каталог называет их все девять именем."""
    names = {
        str(row[0])
        for row in admin_connection.execute(
            "select conname from pg_constraint where conrelid = 'history_jobs'::regclass"
            " and contype = 'c'"
        ).fetchall()
    }
    missing = [name for name in _CHECKS if name not in names]
    assert not missing, f"в каталоге нет охран {missing}: копия восстановилась без правил формы"


# ─── правила, которые держит база (прямые запросы) ────────────────────────────────────────


def test_готово_без_доведённого_чекпойнта_отказывает_базой(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ck_history_jobs_finished_has_progress`: «завершено» обязано быть доказано позицией.

    Это машинная половина `AC-market-data-02`: без ограничения состояние `finished` можно
    поставить при чекпойнте в середине диапазона, и перечисление незавершённых диапазонов
    перестало бы отвечать на вопрос «что осталось догрузить».
    """
    uid = _uid()

    def попытка() -> None:
        _raw_open(admin_connection, uid)
        admin_connection.execute(
            "update history_jobs set state = 'finished', checkpoint_ts = %s where uid = %s",
            (_MIDDLE, uid),
        )

    _rejected_raw(
        admin_connection,
        "переход в `finished` с чекпойнтом внутри диапазона",
        _CHECK_VIOLATION,
        "ck_history_jobs_finished_has_progress",
        попытка,
    )


def test_встало_без_причины_и_пустая_причина_отказывают_базой(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ck_history_jobs_failed_names_error` и `ck_history_jobs_error_not_blank`.

    «Загрузка встала» без названия причины неотлично от «причина теряется»: пустая строка
    выглядела бы как заполненное значение, а `null` — как отсутствующее состояние.
    """
    uid = _uid()

    def без_причины() -> None:
        _raw_open(admin_connection, uid)
        admin_connection.execute(
            "update history_jobs set state = 'failed', error = null where uid = %s", (uid,)
        )

    _rejected_raw(
        admin_connection,
        "`failed` без названия причины",
        _CHECK_VIOLATION,
        "ck_history_jobs_failed_names_error",
        без_причины,
    )

    uid = _uid()

    def пустая_причина() -> None:
        _raw_open(admin_connection, uid)
        admin_connection.execute(
            "update history_jobs set state = 'failed', error = '' where uid = %s", (uid,)
        )

    _rejected_raw(
        admin_connection,
        "`failed` с пустой строкой причины",
        _CHECK_VIOLATION,
        "ck_history_jobs_error_not_blank",
        пустая_причина,
    )


def test_состояние_вне_домена_отказывает_базой(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ck_history_jobs_state`: домен состояний записан в схему и не остаётся только в коде.

    Домен держит одна константа `HISTORY_JOB_STATES` (`packages/storage/models.py`), а база
    проверяет принадлежность значению: опечатка второго писателя (ручная правка, будущий
    загрузчик) не должна порождать состояние, которого нет в списке переходов.
    """
    uid = _uid()
    _rejected_raw(
        admin_connection,
        "вставка строки с состоянием вне домена",
        _CHECK_VIOLATION,
        "ck_history_jobs_state",
        lambda: _raw_open(admin_connection, uid, state="done", error=_CANARY),
    )


def test_перевёрнутый_диапазон_пустой_опознаватель_и_позиция_у_неначатого_отказывают_базой(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Четыре охраны формы объявления: `range_ordered`, две непустоты, `pending_has_no_progress`."""
    пробы: tuple[tuple[str, str, str, Callable[[], None]], ...] = (
        (
            "перевёрнутый диапазон",
            _CHECK_VIOLATION,
            "ck_history_jobs_range_ordered",
            lambda: _raw_open(admin_connection, _uid(), since=_UNTIL, until=_SINCE),
        ),
        (
            "пустой опознаватель инструмента",
            _CHECK_VIOLATION,
            "ck_history_jobs_uid_not_blank",
            lambda: _raw_open(admin_connection, _uid(), uid_value=""),
        ),
        (
            "пустое имя интервала",
            _CHECK_VIOLATION,
            "ck_history_jobs_interval_not_blank",
            lambda: _raw_open(admin_connection, _uid(), interval=""),
        ),
        (
            "позиция чекпойнта у объявленного, но не начатого диапазона",
            _CHECK_VIOLATION,
            "ck_history_jobs_pending_has_no_progress",
            lambda: _raw_open(admin_connection, _uid(), checkpoint=_MIDDLE),
        ),
    )
    for what, code, constraint, run in пробы:
        _rejected_raw(admin_connection, what, code, constraint, run)


def test_чекпойнт_за_объявленным_диапазоном_отказывает_базой(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ck_history_jobs_checkpoint_inside_range`: продолжать — только внутри договорённого окна.

    Без охраны «продолжить с чекпойнта» могло бы продолжить за конец диапазона и загрузить свечи,
    которые заказчик не просил (`REQ-market-data-02`: «итеративные окна с `from/to` и `limit`»).
    """
    uid = _uid()

    def попытка() -> None:
        _raw_open(admin_connection, uid)
        admin_connection.execute(
            "update history_jobs set state = 'in_progress', checkpoint_ts = %s where uid = %s",
            (_OUTSIDE, uid),
        )

    _rejected_raw(
        admin_connection,
        "чекпойнт вне объявленного диапазона",
        _CHECK_VIOLATION,
        "ck_history_jobs_checkpoint_inside_range",
        попытка,
    )


def test_понижение_чекпойнта_база_принимает_а_носитель_позицию_не_двигает(
    admin_connection: psycopg.Connection[tuple[Any, ...]], session: Session
) -> None:
    """Граница «что держит база, а что — носитель» измерена, а не описана словами.

    В схеме запрета понижать чекпойнт внутри `in_progress` нет намеренно (`ADR-099` п. 5):
    база хранит форму строки, а правило монотонности держит закрытый предикат `UPDATE … WHERE`
    носителя. Проверка обязана показать **обе** половины: иначе текст оформления про
    «чекпойнт не понижается» выглядел бы обещанием базы, которого она не даёт.

    Первая живая половина (`49231776015`) показала и вторую половину границы: на шаге назад
    носитель не поднимает отказа, а докладывает вердикт «показано» с причиной — «равно» для
    повтора того же значения и «не впереди» для шага назад. Отказ
    (`HISTORY_JOB_PROGRESS_NOT_ALLOWED`) у носителя про другое: состояние, которому чекпойнт не
    принадлежит. Замер читается после прямого `UPDATE` без правки ряда: перечитывание идёт с
    `populate_existing`, поэтому чужое понижение видно, а `updated_at` обязана остаться на месте
    — правки строки не было.
    """
    uid = _uid()
    key = _key(uid)
    assert carrier.open_history_job(session, key).verdict == carrier.HISTORY_JOB_OPENED
    assert carrier.begin_history_job(session, key).verdict == carrier.HISTORY_JOB_STATE_CHANGED
    session.commit()
    assert carrier.advance_history_job_checkpoint(session, key, _LATER).verdict == (
        carrier.HISTORY_JOB_PROGRESS_MOVED
    )
    session.commit()

    # база понижение принимает — это измеренная граница, а не допущение
    admin_connection.execute(
        "update history_jobs set checkpoint_ts = %s where uid = %s", (_MIDDLE, uid)
    )
    lowered = _checkpoint_of(admin_connection, uid)
    assert lowered == _MIDDLE, f"база не понизила чекпойнт ({lowered}): замер границы не состоялся"
    before = _updated_at_of(admin_connection, uid)

    # повтор того же значения, которое теперь лежит в базе: «показано» с причиной «равно»
    equal = carrier.advance_history_job_checkpoint(session, key, _MIDDLE)
    assert (equal.verdict, equal.reason) == (
        carrier.HISTORY_JOB_PROGRESS_KEPT,
        carrier.HISTORY_JOB_PROGRESS_KEPT_EQUAL,
    ), (
        f"повтор пониженного значения дал {equal.verdict}/{equal.reason}: перечитывание не увидело"
        " состояние, которое оставил прямой `UPDATE`, и «нас опередили» стало бы неотличимо от"
        " «мы сами понизили»"
    )
    # шаг назад: «показано» с причиной «не впереди» — предикат не пропустил правку
    behind = carrier.advance_history_job_checkpoint(session, key, _BEFORE_MIDDLE)
    assert (behind.verdict, behind.reason) == (
        carrier.HISTORY_JOB_PROGRESS_KEPT,
        carrier.HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
    ), (
        f"шаг назад дал {behind.verdict}/{behind.reason}: предикат `UPDATE … WHERE` обязан"
        " отказать в движении назад, не понижая хранимое значение"
    )
    session.commit()

    assert (
        _checkpoint_of(admin_connection, uid) == _MIDDLE
    ), "носитель всё-таки сдвинул чекпойнт: предикат охраны монотонность не держит"
    after = _updated_at_of(admin_connection, uid)
    assert after == before, (
        f"`updated_at` сдвинулась ({before} → {after}) при исходе «показано»: правки строки не"
        " было, а свежесть ряда изменилась — второй счёт не совпал с первым"
    )
    session.rollback()


# ─── поведение носителя на живой базе ──────────────────────────────────────────────────────


def test_объявление_вставляет_а_повтор_не_плодит_дублей(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`AC-market-data-02`: повторный вызов за тот же период не создаёт дублей.

    Исход читается **двумя** независимыми счётами: вердикт носителя (`вставлено` → `уже объявлено`)
    и число строк прямым SQL. Одно число не отличает «конфликт разрешён ключом» от «строки плодятся».
    """
    uid = _uid()
    key = _key(uid)
    first = carrier.open_history_job(session, key)
    session.commit()
    assert first.verdict == carrier.HISTORY_JOB_OPENED, first.verdict
    second = carrier.open_history_job(session, key)
    session.commit()
    assert second.verdict == carrier.HISTORY_JOB_KEPT_EXISTING, second.verdict

    assert _count(admin_connection, "select count(*) from history_jobs where uid = %s", (uid,)) == 1
    assert carrier.count_history_job_rows(session, uid=uid, interval=_INTERVAL) == 1

    row = second.row
    assert row is not None
    assert row.state == HISTORY_JOB_PENDING_STATE
    идентификатор = _scalar(admin_connection, "select id from history_jobs where uid = %s", (uid,))
    assert isinstance(идентификатор, uuid.UUID), (
        f"колонка `id` вернула {type(идентификатор).__name__}, а не UUID: §2.7 требует "
        "`id` новых отношений выдаёт приложение"
    )
    assert идентификатор.version == 7, (
        f"`id` имеет версию {идентификатор.version}, а §2.7 предписывает `uuid7`: счётчик или "
        "обычный `uuid4` превратили бы порядок вставки в порядок идентичности (прецедент "
        "`credentials.id` — `ADR-051` п. 4)"
    )
    assert (
        row.checkpoint_ts is None
    ), "у объявленного, но не начатого диапазона чекпойнт появился из ничего"
    assert row.error is None
    assert (
        _count(
            admin_connection,
            "select count(*) from pg_class where relkind = 'S' and relname like %s",
            ("history_jobs%",),
        )
        == 0
    ), (
        "у отношения появился счётчик (`relkind = 'S'`): §2.7 («колонок с `serial` в проекте "
        "нет») нарушается молча, если сверять только колонку `id`"
    )


def test_повтор_объявления_не_сбрасывает_пройденный_чекпойнт(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Смысл `DO NOTHING`, а не `DO UPDATE`: продолжение загрузки идёт с пройденной позиции.

    Если бы повтор объявления сбрасывал `checkpoint_ts`, `AC-market-data-02` («после прерывания
    загрузка продолжается с чекпойнта, а не начинается с начала») выполнялась бы ровно до первой
    повторной доставки того же диапазона.
    """
    uid = _uid()
    key = _key(uid)
    carrier.open_history_job(session, key)
    carrier.begin_history_job(session, key)
    carrier.advance_history_job_checkpoint(session, key, _MIDDLE)
    session.commit()
    before = _checkpoint_of(admin_connection, uid)
    assert before == _MIDDLE

    again = carrier.open_history_job(session, key)
    session.commit()
    assert again.verdict == carrier.HISTORY_JOB_KEPT_EXISTING
    assert (
        _checkpoint_of(admin_connection, uid) == before
    ), "повтор объявления диапазона тронул чекпойнт: продолжение загрузки началось бы с начала"
    row = _rows_of(admin_connection, uid)[0]
    assert row[0] == HISTORY_JOB_IN_PROGRESS_STATE, (
        "повтор объявления сбросил состояние: незавершённая загрузка перестала бы быть "
        "видимой перечислением недоведённых диапазонов"
    )


def test_полный_цикл_от_объявления_до_завершения(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Каждый переход исполнен, а «готово» совпадает с концом диапазона — обоими счётами."""
    uid = _uid()
    key = _key(uid)
    шаги = (
        (carrier.open_history_job, carrier.HISTORY_JOB_OPENED),
        (carrier.begin_history_job, carrier.HISTORY_JOB_STATE_CHANGED),
    )
    for вызов, verdict in шаги:
        assert вызов(session, key).verdict == verdict
        session.commit()
    assert carrier.advance_history_job_checkpoint(session, key, _MIDDLE).verdict == (
        carrier.HISTORY_JOB_PROGRESS_MOVED
    )
    session.commit()
    assert carrier.advance_history_job_checkpoint(session, key, _LATER).verdict == (
        carrier.HISTORY_JOB_PROGRESS_MOVED
    )
    session.commit()
    # «готово» только с чекпойнтом ровно на конце диапазона: доведение — отдельный шаг
    # носителя, а не следствие вызова `finish` (`ck_history_jobs_finished_has_progress`)
    assert carrier.advance_history_job_checkpoint(session, key, _UNTIL).verdict == (
        carrier.HISTORY_JOB_PROGRESS_MOVED
    )
    session.commit()
    assert carrier.finish_history_job(session, key).verdict == (carrier.HISTORY_JOB_STATE_CHANGED)
    session.commit()

    state, checkpoint, error = _rows_of(admin_connection, uid)[0]
    assert state == HISTORY_JOB_FINISHED_STATE
    assert checkpoint == _UNTIL, (
        f"`finished` с чекпойнтом {checkpoint}: база бы этого не допустила, а носитель обязан "
        "поставить ровно `to_ts`"
    )
    assert error is None
    assert (
        carrier.count_history_job_rows(session, uid=uid, interval=_INTERVAL, only_unfinished=False)
        == 1
    )
    assert carrier.count_history_job_rows(session, uid=uid, interval=_INTERVAL) == 0, (
        "завершённый диапазон остался в перечне недоведённых: второй заход за историей "
        "начинался бы заново уже по загруженному диапазону"
    )


def test_шаг_за_концом_диапазона_отказывается_словом_носителя_а_не_текстом_базы(
    session: Session,
) -> None:
    """Носитель отсекает чекпойнт вне диапазона до обращения к базе.

    Отказ базы (`23514`) здесь тоже законен, но он не называет **причину** для вызывающего слоя:
    «вне договорённого окна» обязано быть словом носителя, иначе загрузчик не отличил бы
    собственную ошибку границ от повреждения строки.
    """
    uid = _uid()
    key = _key(uid)
    carrier.open_history_job(session, key)
    carrier.begin_history_job(session, key)
    session.commit()
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(session, key, _OUTSIDE)
    assert ловушка.value.reason == carrier.HISTORY_JOB_PROGRESS_AFTER_RANGE
    session.rollback()


def test_остановка_пишет_причину_и_продолжение_возобновляет_диапазон(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`REQ-market-data-02`: отказ источника обрабатывается штатно — позиция остаётся.

    Переход в `failed` называет причину (значение остаётся в колонке `error`), а повторный заход
    возвращает диапазон в работу, **не трогая** чекпойнт: «продолжить» обязано означать
    продолжение, а не перезагрузку с нуля.
    """
    uid = _uid()
    key = _key(uid)
    carrier.open_history_job(session, key)
    carrier.begin_history_job(session, key)
    carrier.advance_history_job_checkpoint(session, key, _MIDDLE)
    stopped = carrier.fail_history_job(session, key, _CANARY)
    session.commit()
    assert stopped.verdict == carrier.HISTORY_JOB_STATE_CHANGED
    assert _rows_of(admin_connection, uid)[0][0] == HISTORY_JOB_FAILED_STATE, (
        "состояние `failed` не дошло до базы: «загрузка встала» осталось бы перечислимым "
        "как незавершённая, но не как остановленная"
    )
    assert stopped.row is not None
    assert stopped.row.error == _CANARY, (
        "причина остановки не дошла до колонки `error` (или уехала в другую колонку): "
        "`ck_history_jobs_failed_names_error` держит непустоту, а не достоверность значения"
    )
    assert _checkpoint_of(admin_connection, uid) == _MIDDLE

    again = carrier.begin_history_job(session, key)
    session.commit()
    assert again.verdict == carrier.HISTORY_JOB_STATE_CHANGED
    assert _checkpoint_of(admin_connection, uid) == _MIDDLE, (
        "возобновление сбросило чекпойнт: `AC-market-data-02` требует продолжения с позиции, "
        "а не перезагрузки диапазона"
    )
    state, checkpoint, error = _rows_of(admin_connection, uid)[0]
    assert state == HISTORY_JOB_IN_PROGRESS_STATE
    assert checkpoint == _MIDDLE
    assert error is None, (
        "возобновлённая загрузка сохранила причину старой остановки: состояние `in_progress` "
        "с чужой причиной неотлично от «встало снова»"
    )


def test_выборка_недоведённых_исключает_завершённые_и_упорядочена_по_концу(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Единственная массовая выборка: порядок по `to_ts`, а число — двумя счётами.

    Ряды заводятся в обратном порядке, чтобы порядок вставки не выглядел порядком выборки:
    загрузчик идёт по истории слева направо, и порядок обязан задавать конец диапазона.
    """
    uid = _uid()
    дальний = _key(
        uid, since=datetime(2017, 6, 1, tzinfo=UTC), until=datetime(2017, 8, 1, tzinfo=UTC)
    )
    ближний = _key(uid, since=_SINCE, until=_UNTIL)
    средний = _key(
        uid, since=datetime(2017, 4, 1, tzinfo=UTC), until=datetime(2017, 5, 1, tzinfo=UTC)
    )
    for key in (дальний, ближний, средний):
        carrier.open_history_job(session, key)
        session.commit()
    carrier.begin_history_job(session, ближний)
    carrier.advance_history_job_checkpoint(session, ближний, ближний.to_ts)
    carrier.finish_history_job(session, ближний)
    session.commit()

    выборка = carrier.open_history_job_rows(session, uid=uid, interval=_INTERVAL)
    assert [row.to_ts for row in выборка] == [средний.to_ts, дальний.to_ts], (
        f"порядок выборки {[row.to_ts.isoformat() for row in выборка]} не задан концом "
        "диапазона (ожидание: сначала конец 2017-05-01, потом 2017-08-01): загрузчик идёт по "
        "истории слева направо, а не в порядке вставки объявлений"
    )
    assert [row.state for row in выборка] == [
        HISTORY_JOB_PENDING_STATE,
        HISTORY_JOB_PENDING_STATE,
    ], "завершённый диапазон попал в перечень недоведённых"
    assert carrier.count_history_job_rows(session, uid=uid, interval=_INTERVAL) == 2
    second = _count(
        admin_connection,
        "select count(*) from history_jobs where uid = %s and state in "
        "('pending','in_progress','failed')",
        (uid,),
    )
    assert second == 2, f"прямой SQL насчитал {second}, носитель — 2: счётчики разошлись"


# ─── права роли приложения ────────────────────────────────────────────────────────────────


def test_роль_приложения_ведёт_строку_и_не_создаёт_отношений(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`ADR-099` п. 8: приложение правит чекпойнт (п. 3.3 `roles.sql`), но не строит схему.

    Без `UPDATE` первый же шаг чекпойнта отказал бы `42501`, и «загрузка продолжается с
    чекпойнта» превратилась бы в «загрузка не двигается». ОтсутствиеDDL у роли приложения —
    тот же замер, что `42501 must be owner of table sessions` на площадке 2026-11-22.
    """
    uid = _uid()
    key = _key(uid)
    assert carrier.open_history_job(app_session, key).verdict == carrier.HISTORY_JOB_OPENED
    assert carrier.begin_history_job(app_session, key).verdict == (
        carrier.HISTORY_JOB_STATE_CHANGED
    )
    assert carrier.advance_history_job_checkpoint(app_session, key, _MIDDLE).verdict == (
        carrier.HISTORY_JOB_PROGRESS_MOVED
    )
    app_session.commit()
    assert _checkpoint_of(admin_connection, uid) == _MIDDLE

    with pytest.raises(DBAPIError) as ловушка:
        app_session.execute(text("create table history_jobs_probe_t206 (id int primary key)"))
    app_session.rollback()
    код = getattr(ловушка.value.orig, "sqlstate", None) or getattr(ловушка.value, "sqlstate", None)
    assert код == _INSUFFICIENT_PRIVILEGE, (
        f"`CREATE TABLE` под ролью приложения дал код {код!r}, ожидалось 42501: раздача п. 3.3 "
        "превратилась бы в оптовую (`GRANT ALL`), и «приложение не строит схему» осталось бы "
        "комментарием"
    )


def test_каталог_привилегий_называет_четыре_глагола_и_отсутствие_references(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Права читаются из каталога, а не из комментария файла прав (`ADR-051` п. 5, `ADR-098` п. 3).

    `REFERENCES` в наборе нет — и это названная граница, а не дыра: внешний ключ снимка истории
    (`T-206` `R2`) создаёт роль-владелец схемы, поэтому праву ссылки у приложения неоткуда взяться;
    файл прав его не отзывает именно потому, что не выдаёт (`ADR-051` п. 5 — тот же замер на
    `credentials`).
    """
    verbs = {
        str(row[0])
        for row in admin_connection.execute(
            "select distinct privilege_type from information_schema.table_privileges"
            " where table_schema = 'public' and table_name = 'history_jobs'"
            " and grantee = %s",
            (_APP_ROLE,),
        ).fetchall()
    }
    assert verbs == {"SELECT", "INSERT", "UPDATE", "DELETE"}, (
        f"роль приложения имеет на `history_jobs` {sorted(verbs)}: раздача п. 3.3 обязана быть "
        "четырьмя глаголами явным перечнем, без `TRIGGER`/`TRUNCATE`/`REFERENCES`"
    )
