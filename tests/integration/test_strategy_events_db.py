"""Лента событий экземпляра стратегии на живой базе: охраны, права и круг записей (TZ §4.7, `T-402` срез `R6b`, `ADR-095`).

Оффлайновая половинка — `tests/unit/test_strategy_tape_store.py` (носитель строк без базы: какой
запрос уходит в базу, как читается отказ, как строка сверяется с документом) и
`tests/contract/test_strategy_events_tape_contract.py` (форма отношения, имена охран, границы).
Здесь проверяется ровно то, чего оффлайн показать нельзя, потому что держит это база, а не код
приложения:

* **охрана «одна публикация на номер» существует в базе и накрывает пару.** `ADR-091` п. 10
  оставил находку `R2` без машинного ответа: две записи экземпляра под одним номером меняют
  свёртку состояния. Проверка читает `pg_get_indexdef` — что индекс уникальный и что он ровно по
  (`strategy_id`, `seq`), а не «индекс с похожим именем»;
* **граничения ряда кусаются, а не висят комментарием.** `seq >= 1` (нулевой номер означал бы
  запись раньше первой), грамматика `record_digest` (64 знака `[0-9a-f]`) и непустой `kind` —
  отказ по коду `23514` с **именем** ограничения в диагностике: имена сверяются с каталогом,
  иначе проверка зелена при чужом ограничении с похожим текстом;
* **дубликат отклоняет именно охрана номера.** Разбор идёт по `sqlstate` (`23505`) и по
  `diag.constraint_name`: у носителя строк ветвь «повтор опубликован» включается только на этом
  сочетании. Отдельная проверка подставляет **другое** нарушение уникальности — `23505` от
  первичного ключа, — и оно обязано называться словом `TAPE_ROW_CONSTRAINT_UNRECOGNIZED`: иначе
  два разных отказа читались бы как одно;
* **тот же номер у другого экземпляра — не конфликт.** Охрана накрывает пару, а не `seq` в
  отрыве: иначе ленты двух экземпляров не сосуществовали бы, и это измеряется вставкой;
* **права ленты — append-only на деле.** Под ролью приложения (`SET ROLE`; пароля у роли в
  тестовой базе нет — `ADR-004`) проходят `INSERT` и `SELECT` и отказывают `UPDATE`, `DELETE` и
  `TRUNCATE` с кодом `42501`; файл прав применяется повторно, и после второго применения `UPDATE`
  остаётся отозванным, а охрана — на месте (прецеденты `ADR-025`, `ADR-028`, `ADR-051`);
* **номер строки выдаёт база.** Колонку `id` приложение не подаёт: два `INSERT` под ролью
  приложения дают различные положительные номера в порядке возрастания;
* **круг записей проходит без расхождений, а состояние поднимается из строк.** Три законные
  записи публикуются носителями строк, читаются обратно, сверяются с документами по всем
  вынесенным колонкам и по отпечатку, и `load_instance_state` даёт то же `InstanceFacts`, что
  `fold_instance` на тех же записях; число строк измеряется **двумя** счётами —
  `count_tape_rows` и `count(*)` другим соединением.

Чего здесь сознательно нет: сверки файлового каталога (`ADR-091`) с отношением — второго
положения одного правила этот срез не изобретает (`ADR-095` п. 9); страницы §9.3 п. 12 (её в
срезе нет — это остаток `R6b`); цепочки хэшей — у ленты свой независимый счёт (`record_digest`),
а не цепочка `ADR-025`, и смешивать два счёта в одном отношении нельзя; контура `engine` и
`tgbot` (`T-402` `R6c`).

Запуск: та же `TBOT_DB_URL`, что у `test_rate_buckets_db.py` (схема поднята шагами job'а
`миграции` до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине
PostgreSQL нет), при заданной, но недоступной базе — падает, а не пропускается. Уборка — по
маркеру экземпляров этого файла; строки ленты снимает роль-владелец, у роли приложения `DELETE`
отозван (`ADR-095` п. 5).
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, cast

import psycopg
import pytest
from sqlalchemy import Engine, Table, create_engine
from sqlalchemy.orm import Session

from packages.common.config import Contour
from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.storage import strategy_event_store as store
from packages.storage.models import StrategyEventRecord
from packages.storage.strategy_event_store import StrategyTapeRowError
from packages.strategy_engine import lifecycle as lc

_DB_URL = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"
#: Коды состояния PostgreSQL, которыми различаются причины отказа. Разбор по коду принципиален:
#: «охрана номера», «CHECK» и «отказ по правам» — три разные причины и три разных слова носителя.
_UNIQUE_VIOLATION: Final = "23505"
_CHECK_VIOLATION: Final = "23514"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

#: Имена охран и границ — те же, что называет ревизия `0012`; проверка сверяет каталог базы с
#: ними, а не с тем, что посчитал нужным назвать слой доступа.
_CHECK_SEQ: Final = "ck_strategy_events_seq_positive"
_CHECK_DIGEST: Final = "ck_strategy_events_record_digest_format"
_CHECK_KIND: Final = "ck_strategy_events_kind_not_blank"
_MOMENT_INDEX: Final = "ix_strategy_events_ts"
#: Имя первичного ключа даёт ревизия; оно нужно как «чужое нарушение уникальности» в проверке
#: различия слов.
_PRIMARY_KEY: Final = "pk_strategy_events"

#: Маркер экземпляров этого файла: `strategy_id` обязан проходить грамматику `st-<12 hex>` слоя
#: ленты, поэтому уборка идёт по префиксу, а не «по всему, что нашли».
_UID_PREFIX: Final = "st-7a"
_MOMENT: Final = datetime(2026, 12, 13, 6, 0, tzinfo=UTC)
_DIGEST_A: Final = "a1" * 32

#: Вставка строки ленты чистым SQL — путь восстановления из дампа и ручных правок, где приложения
#: нет. Колонки перечислены явно: `id` отсутствует намеренно, его выдаёт база.
_INSERT_SQL: Final = (
    "insert into strategy_events "
    "(strategy_id, seq, ts, kind, record_digest, payload) "
    "values (%s, %s, %s, %s, %s, %s::jsonb)"
)
#: Тот же набор с явным `id` — нужен только чтобы подставить нарушение первичного ключа.
_INSERT_WITH_ID_SQL: Final = (
    "insert into strategy_events "
    "(id, strategy_id, seq, ts, kind, record_digest, payload) "
    "values (%s, %s, %s, %s, %s, %s, %s::jsonb)"
)
_PAYLOAD: Final = json.dumps({"event_schema": "strategy-event/1"})

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужны живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── эталонная запись ленты: тот же объект, что пишет документный слой ────────────────────


def _uid() -> str:
    """Идентификатор экземпляра этого файла: `st-` и двенадцать шестнадцатеричных знаков."""
    return f"{_UID_PREFIX}{uuid.uuid4().hex[:10]}"


def _event(
    seq: int,
    kind: str,
    state: str,
    state_prev: str | None,
    uid: str,
    *,
    at: datetime = _MOMENT,
) -> lc.StrategyEvent:
    return lc.StrategyEvent(
        strategy_uid=uid,
        seq=seq,
        recorded_at=at,
        kind=kind,
        strategy_kind="ta",
        contour=Contour.SANDBOX.value,
        contour_prev=None,
        state=state,
        state_prev=state_prev,
        version=1,
        params_hash=_DIGEST_A,
        params_hash_prev=None,
        totp_confirmed=False,
        gate=None,
    )


def _tape(uid: str) -> tuple[lc.StrategyEvent, ...]:
    """Законная лента из трёх записей: `created → admitted → started` (свёртка проходит)."""
    return (
        _event(1, "created", "draft", None, uid),
        _event(2, "admitted", "armed", "draft", uid, at=datetime(2026, 12, 13, 7, 0, tzinfo=UTC)),
        _event(3, "started", "running", "armed", uid, at=datetime(2026, 12, 13, 8, 0, tzinfo=UTC)),
    )


def _values(
    uid: str,
    seq: int,
    *,
    kind: str = "created",
    digest: str = _DIGEST_A,
) -> tuple[object, ...]:
    return (uid, seq, _MOMENT, kind, digest, _PAYLOAD)


# ─── фикстуры: владелец схемы, роль приложения, сеанс носителя строк ──────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: читает каталог, применяет права, убирает строки файла.

    `autocommit=True` — как у `test_postgres_roles.py`: у файла прав собственные `BEGIN`/`COMMIT`,
    и без autocommit выданные права могли бы не дожить до следующей сессии — проверка осталась бы
    зелёной в одном соединении и красной на площадке.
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


@pytest.fixture(scope="module", autouse=True)
def _carrier_rows_are_cleaned(
    app_role: str,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> Iterator[None]:
    """Строки экземпляров этого файла убираются до и после группы.

    Убирает роль-владелец: `DELETE` у роли приложения отозван, и убирать «как приложение»
    значило бы либо не убрать ничего, либо проверить не то. `app_role` запрошен, чтобы права
    были применены до первой вставки.
    """
    del app_role
    marker = f"{_UID_PREFIX}%"
    admin_connection.execute("delete from strategy_events where strategy_id like %s", (marker,))
    yield
    admin_connection.execute("delete from strategy_events where strategy_id like %s", (marker,))


@pytest.fixture
def app_session(app_role: str) -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Сессия, в которой текущая роль — приложение: `SET ROLE`, а не вход с паролем.

    Отдельный вход не используется намеренно: пароля у роли приложения в тестовой базе нет
    (значения — секреты, `ADR-004`), а `SET ROLE` проверяет ровно те же объектные права.
    """
    connection = psycopg.connect(psycopg_dsn(_DB_URL), connect_timeout=10)
    try:
        connection.execute(f'SET ROLE "{app_role}"')
        yield connection
    finally:
        connection.rollback()
        connection.close()


@pytest.fixture(scope="module")
def engine() -> Iterator[Engine]:
    """Движок носителя строк: адрес прогоняется через `sqlalchemy_url` (`ADR-018`)."""
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """Сеанс того же движка; unpublished правки откатываются после каждой проверки."""
    current = Session(engine)
    try:
        yield current
    finally:
        current.rollback()
        current.close()


# ─── помощники замера ─────────────────────────────────────────────────────────────────────


def _scalar(
    connection: psycopg.Connection[tuple[Any, ...]],
    sql: str,
    params: tuple[object, ...] = (),
) -> object:
    row = connection.execute(sql, params).fetchone()
    assert row is not None, f"запрос `{sql}` не вернул ни строки — замер не состоялся"
    return row[0]


def _count(
    connection: psycopg.Connection[tuple[Any, ...]],
    sql: str,
    params: tuple[object, ...] = (),
) -> int:
    """Число из каталога или из `count(*)`: тип держится проверкой, а не приведением вслепую."""
    value = _scalar(connection, sql, params)
    assert isinstance(value, int), f"запрос `{sql}` вернул {type(value).__name__}, а не число"
    return value


def _rejected(
    connection: psycopg.Connection[tuple[Any, ...]],
    sql: str,
    what: str,
    sqlstate: str,
    constraint: str | None = None,
    params: tuple[object, ...] = (),
) -> None:
    """Ожидаем отказ ровно ожидаемого рода и, если названо, ровно ожидаемого объекта.

    Попытка идёт внутри `SAVEPOINT`: откат транзакта отменил бы и `SET ROLE`, и вторая попытка
    ушла бы уже под ролью владельца — отказ перестал бы проверяться (`ADR-051` приём).

    Соединение владельца схемы — в `autocommit=True` (файлу прав нужны собственные `BEGIN`/`COMMIT`),
    а `SAVEPOINT` вне транзактного блока сервер отвергает `25P01` (замер CI `49063597308`: пять проб
    этой группы падали на `psycopg.errors.NoActiveSQLTransaction`, а не на ожидаемом отказе). Для
    такого соединения вокруг попытки открывается явный транзит: `BEGIN`/`COMMIT` литеральные — тот же
    приём, что `BEGIN`/`ROLLBACK` в `test_postgres_roles.py`. Для обычной сессии (`SET ROLE` уже открыл
    транзит) лишних границ не появляется, и откат транзита по-прежнему не выполняется.
    """
    outer_transaction = bool(getattr(connection, "autocommit", False))
    if outer_transaction:
        connection.execute("BEGIN")
    connection.execute("SAVEPOINT tape_probe")
    captured: psycopg.Error | None = None
    try:
        connection.execute(sql, params)
    except psycopg.Error as error:
        captured = error
    finally:
        connection.execute("ROLLBACK TO SAVEPOINT tape_probe")
        connection.execute("RELEASE SAVEPOINT tape_probe")
        if outer_transaction:
            connection.execute("COMMIT")

    assert captured is not None, f"{what}: отказ не получен — запрос выполнился без ошибки"
    actual = getattr(captured, "sqlstate", None)
    assert actual == sqlstate, (
        f"{what}: ожидался sqlstate {sqlstate}, получено {type(captured).__name__} "
        f"sqlstate={actual}: {captured}"
    )
    if constraint is not None:
        named = getattr(getattr(captured, "diag", None), "constraint_name", None)
        assert named == constraint, (
            f"{what}: отказ называет ограничение {named!r}, а ожидание — `{constraint}`: "
            "носитель строк отнёс бы этот отказ к другому слову"
        )


def _publish(current: Session, events: tuple[lc.StrategyEvent, ...]) -> list[int]:
    """Опубликовать ленту носителя строк и зафиксировать: круг читается другим соединением."""
    identifiers = [store.append_tape_row(current, event) for event in events]
    current.commit()
    return identifiers


def _tape_count(admin_connection: psycopg.Connection[tuple[Any, ...]], uid: str) -> int:
    return _count(
        admin_connection,
        "select count(*) from strategy_events where strategy_id = %s",
        (uid,),
    )


# ─── что создаёт база: имена охран, их покрытие и тексты ограничений ──────────────────────


def test_охрана_номера_существует_в_базе_и_накрывает_пару(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Индекс охраны — уникальный и по паре; имя и покрытие читаются из каталога базы.

    «Индекс с нужным именем» — не то же самое, что «охрана номера»: читается `pg_get_indexdef`,
    иначе объявление в модели осталось бы зелёным при снятом `unique=True`.
    """
    definition = _scalar(
        admin_connection,
        "select indexdef from pg_indexes where schemaname = 'public' and indexname = %s",
        (store.TAPE_GUARD_INDEX,),
    )
    text = str(definition)
    assert "UNIQUE" in text, f"охрана номера перестала быть уникальной: {text}"
    assert "(strategy_id, seq)" in text, (
        f"охрана номера накрывает не пару экземпляра: {text} — ленты разных экземпляров "
        "перестали бы различаться, а «одна публикация на номер» нечем удержать"
    )


def test_охрана_момента_существует_и_не_уникальна(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ix_strategy_events_ts` есть и не уникальный: перечень записей за период читается им."""
    definition = str(
        _scalar(
            admin_connection,
            "select indexdef from pg_indexes where schemaname = 'public' and indexname = %s",
            (_MOMENT_INDEX,),
        )
    )
    assert "(ts)" in definition, f"индекс момента накрывает не `ts`: {definition}"
    assert "UNIQUE" not in definition, (
        f"индекс момента стал уникальным ({definition}): две записи экземпляра в один момент "
        "дали бы отказ, хотя лента различает их по `seq`"
    )


def test_граничения_ряда_названы_именами_из_носителя(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Три `CHECK` живут в каталоге базы под теми именами, что названы оформлением."""
    names = {
        str(item[0])
        for item in admin_connection.execute(
            "select conname from pg_constraint "
            "where conrelid = 'strategy_events'::regclass and contype = 'c'"
        ).fetchall()
    }
    expected = {_CHECK_SEQ, _CHECK_DIGEST, _CHECK_KIND}
    assert names == expected, (
        f"границы ряда в базе — {sorted(names)}, ожидание — {sorted(expected)}: снятое "
        "ограничение или чужое имя красят и проверку копии (`strategy_events_checks`), "
        "и разбор отказа"
    )


def test_комментарий_отношения_называет_охрану_номера(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Основание «строка публикуется один раз» читается с отношения, а не только из кода."""
    comment = str(
        _scalar(
            admin_connection,
            "select coalesce(obj_description('strategy_events'::regclass), '')",
        )
    )
    assert "(strategy_id, seq)" in comment, (
        f"комментарий отношения перестал называть охрану пары: {comment!r} — читатель площадки "
        "не узнал бы, чем удерживается «одна публикация на номер»"
    )


# ─── границы ряда кусаются ───────────────────────────────────────────────────────────────


def test_нулевой_номер_записи_отказывается_охраной_номера(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`seq = 0` — запись раньше первой; отказ называет `ck_strategy_events_seq_positive`."""
    _rejected(
        admin_connection,
        _INSERT_SQL,
        "номер 0",
        _CHECK_VIOLATION,
        _CHECK_SEQ,
        _values(_uid(), 0),
    )


def test_отрицательный_номер_записи_тоже_отказывается(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Отрицательный номер файловая грамматика имени ленты разобрала бы в другое число."""
    _rejected(
        admin_connection,
        _INSERT_SQL,
        "номер -1",
        _CHECK_VIOLATION,
        _CHECK_SEQ,
        _values(_uid(), -1),
    )


def test_отпечаток_вне_грамматики_отказывается_охраной_формы(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Границы грамматики — 64 знака своего алфавита: 63, 65, чужой алфавит и пустота отказывают.

    Граница держится **числом** (`ADR-073` приём): без пробы на 63 и 65 знаков поднятие
    `DIGEST_HEX_CHARS` в слое не покраснило бы здесь ничего.
    """
    for digest, what in (
        ("a1" * 31, "63 знака"),
        ("a1" * 32 + "f", "65 знаков"),
        ("zz" * 32, "чужой алфавит"),
        ("", "пустое значение"),
    ):
        _rejected(
            admin_connection,
            _INSERT_SQL,
            f"отпечаток «{what}»",
            _CHECK_VIOLATION,
            _CHECK_DIGEST,
            _values(_uid(), 1, digest=digest),
        )


def test_пустой_род_записи_отказывается_охраной_рода(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Перечень родов держит слой ленты, а база держит непустоту — пустая строка отказывает."""
    _rejected(
        admin_connection,
        _INSERT_SQL,
        "пустой `kind`",
        _CHECK_VIOLATION,
        _CHECK_KIND,
        _values(_uid(), 1, kind=""),
    )


# ─── охрана номера: что она отклоняет и чего не отклоняет ───────────────────────────────


def test_дубликат_номера_отклоняет_именно_охрана_номера(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Второй ряд той же пары — `23505` с именем индекса охраны: ветвь «повтор опубликован»."""
    uid = _uid()
    admin_connection.execute(_INSERT_SQL, _values(uid, 1))
    _rejected(
        admin_connection,
        _INSERT_SQL,
        "второй ряд той же пары",
        _UNIQUE_VIOLATION,
        store.TAPE_GUARD_INDEX,
        _values(uid, 1),
    )
    assert _tape_count(admin_connection, uid) == 1, "охрана пропустила дубль: рядов больше одного"


def test_тот_же_номер_у_другого_экземпляра_не_конфликтует(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Охрана накрывает пару, а не `seq`: ленты двух экземпляров сосуществуют под номером 1.

    Здесь стоят три разных приёма, и все три — из замеров:

    * порядок ожидания задаёт `order by strategy_id`, а не порядок вставки: идентификаторы
      случайны, и порядок имён по возрастанию им не принадлежит (замер CI `49066088865`: обе
      строки под номером `1` в базе остались, а отказало ожидание, построенное в порядке
      вставки);
    * строки читаются материализованными кортежами: `Row` драйвера не наследуется от `tuple`
      и со списком кортежных литералов не сравнивается (замер CI `49065160062`, где об этом же
      факте сообщило ложное «охрана сузилась до `seq`»);
    * число записей меряется длиной отдельно: именно длина отвечает на вопрос, сузилась ли
      охрана до одного `seq`, и не обязана зависеть от совпадения значений.
    """
    first, second = _uid(), _uid()
    for uid in (first, second):
        admin_connection.execute(_INSERT_SQL, _values(uid, 1))
    rows = admin_connection.execute(
        "select strategy_id, seq from strategy_events "
        "where strategy_id in (%s, %s) order by strategy_id",
        (first, second),
    ).fetchall()
    assert (
        len(rows) == 2
    ), f"под одним номером осталось {len(rows)} строк вместо двух: охрана сузилась до `seq`"
    pairs = [tuple(item) for item in rows]
    assert pairs == sorted(
        [(first, 1), (second, 1)]
    ), f"двух строк под номером `1` в порядке `strategy_id` не получилось: {pairs}"


def test_дубликат_пары_под_ролью_приложения_тоже_отказывается(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Охрана не зависит от роли: приложение натыкается на тот же отказ с тем же именем."""
    uid = _uid()
    admin_connection.execute(_INSERT_SQL, _values(uid, 4))
    _rejected(
        app_session,
        _INSERT_SQL,
        "дубль под `tbot_app`",
        _UNIQUE_VIOLATION,
        store.TAPE_GUARD_INDEX,
        _values(uid, 4),
    )


# ─── права ленты: append-only измеряется поведением роли ─────────────────────────────────


def test_роль_приложения_вставляет_и_читает_ленту(
    app_role: str,
    app_session: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`INSERT` и `SELECT` выдаёт `roles.sql`; проверяется и каталог прав, и настоящая вставка."""
    writable = _scalar(
        app_session,
        "select has_table_privilege(%s, 'strategy_events', 'INSERT')",
        (app_role,),
    )
    assert writable is True, "у роли приложения нет `INSERT` на ленту: публикация записи невозможна"
    readable = _scalar(
        app_session,
        "select has_table_privilege(%s, 'strategy_events', 'SELECT')",
        (app_role,),
    )
    assert readable is True, "у роли приложения нет `SELECT` на ленту: свёртка состояния невозможна"
    app_session.execute(_INSERT_SQL, _values(_uid(), 11))


def test_роль_приложения_не_правит_строку_ленты(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`UPDATE` отозван: «лента правке не поддаётся» (§4.7) держит база, а не вежливость кода."""
    uid = _uid()
    admin_connection.execute(_INSERT_SQL, _values(uid, 12))
    _rejected(
        app_session,
        "update strategy_events set kind = 'started' where strategy_id = %s and seq = %s",
        "`UPDATE` под `tbot_app`",
        _INSUFFICIENT_PRIVILEGE,
        None,
        (uid, 12),
    )


def test_роль_приложения_не_удаляет_строку_ленты(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_session: psycopg.Connection[tuple[Any, ...]],
) -> None:
    uid = _uid()
    admin_connection.execute(_INSERT_SQL, _values(uid, 13))
    _rejected(
        app_session,
        "delete from strategy_events where strategy_id = %s and seq = %s",
        "`DELETE` под `tbot_app`",
        _INSUFFICIENT_PRIVILEGE,
        None,
        (uid, 13),
    )


def test_роль_приложения_не_обрезает_ленту(
    app_session: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`TRUNCATE` отозван: иначе «единственный носитель состояния» снимался бы одним запросом."""
    _rejected(
        app_session,
        "truncate strategy_events",
        "`TRUNCATE` под `tbot_app`",
        _INSUFFICIENT_PRIVILEGE,
    )


def test_файл_прав_применяется_повторно_и_сохраняет_отзыв(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
    app_role: str,
) -> None:
    """Повторный `roles.sql` ролью-владельцем — часть порядка «миграции → права → приложение».

    Проверка держит ровно то, ради чего этот порядок существует: после второго применения права
    те же (`INSERT` выдан, `UPDATE` и `DELETE` отозваны), а охрана отношения на месте.
    """
    admin_connection.execute(_ROLES_SQL)
    probes = {
        "UPDATE": "select has_table_privilege(%s, 'strategy_events', 'UPDATE')",
        "DELETE": "select has_table_privilege(%s, 'strategy_events', 'DELETE')",
    }
    for privilege, sql in probes.items():
        granted = _scalar(admin_connection, sql, (app_role,))
        assert granted is False, f"после второго применения прав `{privilege}` снова выдан роли"
    guard = _count(
        admin_connection,
        "select count(*) from pg_indexes where schemaname = 'public' and indexname = %s",
        (store.TAPE_GUARD_INDEX,),
    )
    assert guard == 1, f"охраны номера после второго применения прав нет ({guard})"


def test_номер_строки_выдаёт_база_а_не_приложение(
    app_session: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Колонку `id` приложение не подаёт: два ряда получают разные положительные номера."""
    uid = _uid()
    numbers: list[int] = []
    for seq in (21, 22):
        row = app_session.execute(_INSERT_SQL + " returning id", _values(uid, seq)).fetchone()
        assert row is not None, "вставка не вернула `id` — номер строки не измерен"
        numbers.append(int(row[0]))
    assert all(number > 0 for number in numbers), f"номера строк не положительные: {numbers}"
    assert numbers[0] != numbers[1], f"оба ряда получили один номер {numbers}: `id` не выдаётся"
    assert numbers[1] > numbers[0], f"номера идут не по возрастанию: {numbers}"


# ─── носитель строк на живой схеме: круг записей и свёртка состояния ──────────────────────


def test_лента_проходит_круг_и_сверяется_по_вынесенным_колонкам(
    session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Опубликованные документы читаются обратно теми же; `id` возвращает вставка."""
    uid = _uid()
    events = _tape(uid)
    identifiers = _publish(session, events)
    assert len(set(identifiers)) == 3, f"номера строк не различаются: {identifiers}"

    rows = store.read_tape_rows(session, uid)
    assert [row.seq for row in rows] == [1, 2, 3], "порядок чтения задан не `seq`"
    back = store.load_tape_events(session, uid)

    written = [(event.seq, event.kind, event.strategy_uid, event.recorded_at) for event in events]
    read = [(row.seq, row.kind, row.strategy_id, row.ts) for row in rows]
    assert read == written, (
        f"вынесенные колонки прочитанных строк разошлись с опубликованными документом: "
        f"{read} против {written}"
    )
    assert [event.strategy_uid for event in back] == [
        uid
    ] * 3, "разбор вернул записи чужого экземпляра"
    assert [row.record_digest for row in rows] == [
        event.digest for event in events
    ], "отпечатки прочитанных строк разошлись с отпечатками опубликованных документов"
    assert _tape_count(admin_connection, uid) == 3


def test_состояние_экземпляра_поднимается_из_строк_базы(
    session: Session,
) -> None:
    """`load_instance_state` даёт то же `InstanceFacts`, что свёртка на тех же записях."""
    uid = _uid()
    events = _tape(uid)
    _publish(session, events)

    facts = store.load_instance_state(session, uid)
    assert facts.state == "running", f"свёртка базы дала состояние {facts.state!r}"
    assert facts.version == 1, f"версия параметров поднялась: {facts.version}"
    assert facts.event_count == 3, f"свёртка разобрала {facts.event_count} записей из трёх"
    assert facts == lc.fold_instance(
        events
    ), "состояние по строкам отношения разошлось со свёрткой тех же записей"


def test_число_строк_ленты_сверяется_двумя_независимыми_счётами(
    session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`count_tape_rows` и `count(*)` другим соединением сходятся с числом записей."""
    uid = _uid()
    events = _tape(uid)
    _publish(session, events)

    counted = store.count_tape_rows(session, uid)
    other = _tape_count(admin_connection, uid)
    assert counted == len(events) == other, (
        f"счёта строк ленты разошлись: носитель — {counted}, другое соединение — {other}, "
        f"записей — {len(events)}: неполная лента читается как другое состояние экземпляра"
    )


def test_последняя_запись_ленты_читается_по_номеру(session: Session) -> None:
    """`newest_tape_row` — строка «последнее событие» (§9.3 п. 12): ряд с наибольшим `seq`."""
    uid = _uid()
    _publish(session, _tape(uid))
    row = store.newest_tape_row(session, uid)
    assert row is not None, "лента из трёх записей не дала последней строки"
    assert (row.seq, row.kind) == (
        3,
        "started",
    ), f"последней названа запись №{row.seq} ({row.kind!r})"


def test_пустая_лента_не_даёт_ни_строки_ни_состояния(session: Session) -> None:
    """У экземпляра без записей нет ни последней строки, ни выдуманного состояния.

    `newest_tape_row` отвечает пустотой (страница печатает её словами), а свёртка отказывает
    своим словом `TAPE_CREATION_MISSING`: «ленты нет» отличается от «лента сломана».
    """
    uid = _uid()
    assert store.newest_tape_row(session, uid) is None, "пустая лента дала последнюю строку"
    assert store.count_tape_rows(session, uid) == 0, "пустая лента назвала ненулевое число строк"
    with pytest.raises(lc.StrategyLifecycleError) as refusal:
        store.load_instance_state(session, uid)
    assert lc.REFUSAL_TAPE_CREATION in str(
        refusal.value
    ), f"пустая лента названа не словом отсутствия записи создания: {refusal.value}"


def test_повтор_той_же_записи_носителем_назван_словом_публикации(session: Session) -> None:
    """`23505` от охраны номера превращается в `TAPE_ROW_PUBLISHED`, а не в «прочее нарушение»."""
    uid = _uid()
    events = _tape(uid)
    _publish(session, events)
    with pytest.raises(StrategyTapeRowError) as refusal:
        store.append_tape_row(session, events[1])
    session.rollback()
    message = str(refusal.value)
    assert store.TAPE_ROW_PUBLISHED in message, f"повтор записи назван иначе: {message}"
    assert (
        store.TAPE_GUARD_INDEX in message
    ), f"отказ не называет объект охраны `{store.TAPE_GUARD_INDEX}`: {message}"
    assert (
        store.count_tape_rows(session, uid) == 3
    ), "отказавшая публикация изменила число строк ленты"


def test_чужое_нарушение_уникальности_не_называется_повтором_ленты(
    session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`23505` от первичного ключа — другое слово носителя: `TAPE_ROW_CONSTRAINT_UNRECOGNIZED`.

    Подмена делается живым состоянием, а не подставным исключением: ряд ленты вставляется с явным
    `id`, последовательность откатывается на единицу, и следующая запись носителя получает
    нарушение первичного ключа. Смешать два отказа значило бы научить читателя чинить «дубль
    записи» там, где сломан порядок выдачи номеров.
    """
    uid = _uid()
    taken = 900_001
    admin_connection.execute(
        _INSERT_WITH_ID_SQL, (taken, uid, 1, _MOMENT, "created", _DIGEST_A, _PAYLOAD)
    )
    sequence = str(
        _scalar(
            admin_connection,
            "select pg_get_serial_sequence('strategy_events', 'id')",
        )
    )
    assert sequence, "у колонки `id` нет последовательности: подмена не состоялась"
    admin_connection.execute("select setval(%s, %s)", (sequence, taken - 1))
    try:
        with pytest.raises(StrategyTapeRowError) as refusal:
            store.append_tape_row(session, _event(2, "admitted", "armed", "draft", uid))
        message = str(refusal.value)
        assert (
            store.TAPE_ROW_CONSTRAINT_UNRECOGNIZED in message
        ), f"нарушение первичного ключа названо иначе: {message}"
        assert (
            store.TAPE_ROW_PUBLISHED not in message
        ), f"чужое нарушение уникальности названо повтором ленты: {message}"
        assert _PRIMARY_KEY in message, f"отказ не называет настоящий объект: {message}"
    finally:
        session.rollback()
        admin_connection.execute(
            "select setval(%s, (select coalesce(max(id), 1) from strategy_events))", (sequence,)
        )
    assert _tape_count(admin_connection, uid) == 1, "отказавшая публикация оставила строку ленты"


# ─── границы и уборка ────────────────────────────────────────────────────────────────────


def test_лента_не_ссылается_на_отношение_учётных_записей_стратегий(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Внешнего ключа на `strategies` нет намеренно (`ADR-095` п. 4): ссылка вела бы в пустоту.

    Отношения учётных записей стратегий этим срезом не заводятся, поэтому отсутствие ссылки —
    названная граница, а не недоделка. Проверка держит её, чтобы следующая ревизия не поставила
    ссылку «по умолчанию» и не сделала ленту непереносимой раньше самих учётных записей.
    """
    named = [
        str(item[0])
        for item in admin_connection.execute(
            "select conname from pg_constraint "
            "where conrelid = 'strategy_events'::regclass and contype = 'f'"
        ).fetchall()
    ]
    assert not named, f"у ленты появился внешний ключ: {named}"
    columns = {
        str(item[0])
        for item in admin_connection.execute(
            "select column_name from information_schema.columns "
            "where table_schema = 'public' and table_name = 'strategy_events'"
        ).fetchall()
    }
    assert columns == {
        "id",
        "strategy_id",
        "seq",
        "ts",
        "kind",
        "record_digest",
        "payload",
    }, f"набор колонок ленты изменился: {sorted(columns)}"


def test_модель_и_база_называют_одинаковый_набор_охран(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """ORM-модель и каталог базы сходятся именами: второй счёт против «модель одна, база другая».

    Проверка читает отношение модели (`StrategyEventRecord.__table__`) и каталог базы и требует
    совпадения имён индексов: расхождение значит, что ревизия разошлась с моделью, и следующий
    `upgrade` не добавил бы охрану.
    """
    table = cast("Table", StrategyEventRecord.__table__)
    from_model = sorted(str(index.name) for index in table.indexes)
    from_db = sorted(
        str(item[0])
        for item in admin_connection.execute(
            "select indexname from pg_indexes where schemaname = 'public' "
            "and tablename = 'strategy_events'"
        ).fetchall()
    )
    assert from_model, "у отношения модели нет ни одного индекса: сравнивать нечего"
    missing = sorted(set(from_model) - set(from_db))
    assert (
        not missing
    ), f"индексов модели нет в базе: {missing}; в базе — {from_db}: ревизия разошлась с моделью"
    guard = next(index for index in table.indexes if index.name == store.TAPE_GUARD_INDEX)
    assert bool(guard.unique) is True, "модель потеряла `unique=True` у охраны номера"
    assert tuple(column.name for column in guard.columns) == ("strategy_id", "seq")


def test_строки_этого_файла_убираются_ролью_владельцем(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Уборка работает: строки маркера существуют и снимаются владельцем схемы."""
    present = _count(
        admin_connection,
        "select count(*) from strategy_events where strategy_id like %s",
        (f"{_UID_PREFIX}%",),
    )
    assert present >= 1, "ни одной строки этого файла в базе нет: уборка нечем измеряется"
    admin_connection.execute(
        "delete from strategy_events where strategy_id like %s", (f"{_UID_PREFIX}%",)
    )
    left = _count(
        admin_connection,
        "select count(*) from strategy_events where strategy_id like %s",
        (f"{_UID_PREFIX}%",),
    )
    assert left == 0, f"после уборки осталось {left} строк маркера"


def test_порядок_чисел_ленты_не_зависит_от_порядка_вставки(
    session: Session,
) -> None:
    """`seq` — порядок ленты, `id` — порядок вставки: чтение идёт по `seq`.

    Записи публикуются в обратном порядке номеров, а читаются по возрастанию `seq`: иначе
    «последняя запись» зависела бы от того, в каком порядке дошла очередь вызова.
    """
    uid = _uid()
    tape = _tape(uid)
    _publish(session, (tape[2], tape[0], tape[1]))
    rows = store.read_tape_rows(session, uid)
    assert [row.seq for row in rows] == [
        1,
        2,
        3,
    ], f"чтение вернуло номера {tuple(row.seq for row in rows)} — порядок задан не `seq`"
    facts = store.load_instance_state(session, uid)
    assert facts.state == "running"
    assert facts.event_count == 3
