"""Ряды разрешений и журнал решений риск-гейта на живой базе (`T-303` срез `R4`, `ADR-105`).

Оффлайновые половинки — `tests/unit/test_risk_limit_store.py` и `tests/unit/test_risk_event_store.py`
(форма оператора, счёты, слова отказа и закрытые перечни на подставном executed) плюс
`tests/contract/test_risk_gate_contract.py`, `tests/contract/test_identity_schema.py` и
`tests/contract/test_db_roles.py` (набор отношения, тексты `CHECK`, раздачу прав п. 3.4 и п. 4.3).
Здесь проверяется ровно то, что держит **база**, а не код приложения:

* **форма двух отношений** — десять колонок `risk_limits` и восемь `risk_events`; пустые значения
  законны только у `ref_id`/`min_ok`/`max_ok`/`updated_by` (ряд разрешения) и у `ref_id`/`details`
  (строка журнала); `value`, `min_ok` и `max_ok` — `numeric` с шириной 24 и масштабом 8 (восемь
  знаков, как у цены свечи `§4.4`), `details` — `jsonb`, моменты — `timestamptz`, а заводские
  значения `scope`/`unit`/`severity`/`updated_at`/`ts` печатает каталог, а не слой;
* **имена охран и ключей лежат в каталоге** — `uq_risk_limits_scope_ref_id_key`, три `CHECK` ряда
  разрешения, `ck_risk_events_severity`, `ck_risk_events_code_not_blank` и три индекса окна
  перечня `§9.3` п. 7; состав ключа и колонок индексов сверяется **вторым счётом** —
  `pg_constraint.conkey` и `pg_index.indkey` через `pg_attribute`: кавычки в определении расставляет
  база (`key` — зарезервированное слово), и полагаться на её текст нельзя;
* **повтора одной и той же тройки `scope`/`ref_id`/`key` не бывает — в том числе на глобальном
  уровне**, где `ref_id` пуст. Это и есть носитель слова `RISK_ROW_LIMIT_DUPLICATE` (`ADR-101`).
  PostgreSQL по умолчанию считает `NULL` несовпадающими, поэтому ключ обязан быть
  `UNIQUE … NULLS NOT DISTINCT` (PostgreSQL 15+; площадка и CI — `postgres:16.4`). Причина
  измеряется отдельно: две временные таблицы принимают по два ряда (`UNIQUE`) и один ряд
  (`UNIQUE NULLS NOT DISTINCT`) при пустом среднем столбце;
* **носитель не плодит второго ряда на одну тройку** — повтор доставки того же ряда даётся
  вердиктом «сохранено», изменённое тело — «заменено», и ряд в таблице остаётся один с тем же
  `id`; число строк читается прямым SQL другим соединением — вторым счётом, независимым от отчёта
  носителя;
* **охраны кусаются, а не висят комментарием** — pairing уровня и идентификатора отклоняет обе
  половины и пустую строку идентификатора (названным именем, код `23514`), домен `scope` и непустой
  `key` — тоже; уровень строгости журнала вне `EVENT_SEVERITIES` и пустой `code` — тоже;
* **что держит база и что держит слой — разделено замером**: база принимает значение выше потолка
  коридора `§6.5`, перевёрнутую пару `min_ok`/`max_ok` и ключ, которого нет в реестре слоя, потому
  что второго перечня чисел и ключей в DDL нет намеренно (`ADR-105` п. 5). Тот же ряд носитель
  отказывается записывать (`RISK_LIMIT_ROW_ABOVE_CEILING` — вердикт слоя, а не sqlstate), а
  испорченный ряд при чтении называется словом слоя (`RISK_ROW_LIMIT_KEY_UNKNOWN`) и на страницу
  `§9.3` п. 8 не едет; `numeric(24,8)` **округляет** девятое число, и носитель обязан назвать
  расхождение (`RISK_LIMIT_BODY_DIVERGED`), а не принять округлённое значение как доставленное;
* **разбор держит и половина чтения**: кривой конверт в `details`, род `named` с кодом отказа `RNN`,
  вымышленное имя `§6.6` и код вне перечня `R01…R35` называются словами при чтении строк, которые
  база приняла как законные — `§6.4` прямо запрещает перенумерацию, поэтому непустота кода —
  единственная проверка кода в схеме;
* **права роли приложения измеряются поведением**: под `tbot_app` (`SET ROLE`, отдельного пароля у
  роли в тестовой базе нет — `ADR-004`) проходят запись и снятие ряда разрешения, публикация и
  чтение строки журнала; `UPDATE`, `DELETE` и `TRUNCATE` журнала отказывают `42501`, `CREATE TABLE`
  — `42501`; каталог привилегий называет ровно четыре глагола у ряда разрешения (п. 3.4) и ровно
  два — у журнала (п. 4.3), а `REFERENCES` и `TRIGGER` не выданы нигде; повторный `roles.sql`
  ролью-владельцем не теряет ни раздачи, ни отзыва (прецеденты `ADR-051` п. 6, `ADR-095` п. 5).

Чего здесь сознательно нет: страницы `§9.3` п. 7 (перечень строк журнала в консоли — следующий срез
раздела `T-303`), метрик носителя (ряда `§12.2` на журнал решений нет, позиция `ADR-039` не
расширялась) и самих проверок гейта (`packages/risk_gate/checks.py` решает по снимку, а не по этой
базе). Матрицу подмен исходного кода двух носителей срез `R3` назвал остатком — `ADR-105` п. 12.

Запуск: та же `TBOT_DB_URL`, что у `test_history_jobs_db.py` (схема поднята шагами job'а `миграции`
до `upgrade head`). Без переменной группа пропускается целиком (на dev-машине PostgreSQL нет), при
заданной, но недоступной базе — падает, а не пропускается. Уборка — по маркеру этого файла
(`updated_by` у ряда разрешения и префикс `message` у строки журнала) ролью-владельцем до и после
каждой пробы: следующий шаг job'а не должен видеть ни рядов этого среза, ни его строк журнала.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from decimal import Decimal
from functools import partial
from pathlib import Path
from typing import Any, Final, TypeVar

import psycopg
import pytest
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import Session

from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.risk_gate.limits import (
    LIMIT_ROW_ABOVE_CEILING,
    RISK_LIMIT_SPECS,
    EffectiveLimits,
    LimitRow,
)
from packages.risk_gate.model import (
    EVENT_SEVERITIES,
    LIMIT_SCOPES,
    MARGIN_ENABLED_EVENT,
    METRIC_UNMEASURED,
    RISK_ROW_EVENT_CODE_SHAPE,
    RISK_ROW_LIMIT_KEY_UNKNOWN,
    RULE_FAILED,
    UNIT_MILLISECONDS,
    UNIT_NONE,
    AppliedRelaxation,
    MetricReading,
    RiskDataError,
    RiskEventRow,
    RiskSnapshot,
    RuleVerdict,
)
from packages.storage.models import (
    RISK_EVENT_CODE_CHECK_NAME,
    RISK_EVENT_MOMENT_INDEX_NAME,
    RISK_EVENT_SCOPE_INDEX_NAME,
    RISK_EVENT_SEVERITY_CHECK_NAME,
    RISK_EVENT_SEVERITY_INDEX_NAME,
    RISK_EVENTS_RELATION_NAME,
    RISK_LIMIT_KEY_CHECK_NAME,
    RISK_LIMIT_PAIRING_CHECK_NAME,
    RISK_LIMIT_SCOPE_CHECK_NAME,
    RISK_LIMIT_UNIQUE_KEY_NAME,
    RISK_LIMITS_RELATION_NAME,
)
from packages.storage.risk_event_store import (
    EVENT_ENVELOPE,
    EVENT_KIND_DENIAL,
    EVENT_KIND_NAMED,
    EVENT_KIND_RELAXATION,
    RISK_EVENT_ENVELOPE_UNKNOWN,
    RISK_EVENT_NAMED_CODE_UNKNOWN,
    RISK_EVENT_PUBLISHED,
    RISK_EVENT_RECORD_CODE_MISMATCH,
    RISK_EVENT_RECORD_KIND_UNKNOWN,
    RISK_EVENT_RELAXATION_REQUIRED,
    RISK_EVENT_SNAPSHOT_REQUIRED,
    RiskEventDataError,
    RiskEventSetupError,
    RiskEventStoreError,
    document_of,
    event_to_document,
    named_event_present,
    named_event_row,
    publish_risk_event,
    read_risk_event,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_BODY_DIVERGED,
    RISK_LIMIT_INSERTED_CAUSE,
    RISK_LIMIT_KEPT_CAUSE,
    RISK_LIMIT_KEY_COLUMNS,
    RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL,
    RISK_LIMIT_REMOVED_CAUSE,
    RISK_LIMIT_REPLACED_CAUSE,
    RISK_LIMIT_ROW_ABSENT,
    RISK_LIMIT_ROW_INSERTED,
    RISK_LIMIT_ROW_KEPT_EQUAL,
    RISK_LIMIT_ROW_MISSING_ACTOR,
    RISK_LIMIT_ROW_REMOVED,
    RISK_LIMIT_ROW_REPLACED,
    RiskLimitDataError,
    delete_limit_row,
    read_effective_limits,
    read_limit_rows,
    write_limit_row,
)

_DB_URL: Final = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"
# Имена отношений в SQL этого файла — **литералы**: ruff считает собранную строку SQL вектором
# внедрения (`S608`), поэтому запрос печатается целиком. Риск того, что литерал разойдётся с
# моделью, закрывает первая проба: она сверяет оба литерала с константами модели.
_LIMITS: Final = RISK_LIMITS_RELATION_NAME
_EVENTS: Final = RISK_EVENTS_RELATION_NAME

_CHECK_VIOLATION: Final = "23514"
_UNIQUE_VIOLATION: Final = "23505"
_INSUFFICIENT_PRIVILEGE: Final = "42501"

#: Маркер рядов этого файла: уборка идёт по маркеру, а не «по всему, что нашли». У ряда
#: разрешения маркер живёт в колонке тела `updated_by`, у строки журнала — в префиксе `message`.
_LIMIT_MARK: Final = "ci-t303-r4"
_EVENT_MARK: Final = "ci-t303-r4"

#: Ключи берутся из реестра слоя, а не выдумываются: коридоры и единицы читаются из
#: `RISK_LIMIT_SPECS`, поэтому проба не разойдётся с правкой таблицы `§6.5`.
_KEY_CORRIDOR: Final = "max_position_pct"  # коридор §6.5: 1…10 percent
_KEY_SECOND: Final = "daily_loss_limit_pct"  # коридор §6.5: 1…5 percent

_USER_REF: Final = "ci-t303-r4-user"
_STRATEGY_REF: Final = "ci-t303-r4-strategy"

#: Момент решения: далёкое прошлое (строки этого файла не попадают ни в одно живое окно перечня
#: `§9.3` п. 7) и один час для всех проб — порядок строк журнала для этих проб не значим.
_MOMENT: Final = datetime(2019, 4, 1, 12, 0, tzinfo=UTC)

_T = TypeVar("_T")

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужен живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── фикстуры: владелец схемы, роль приложения, сеансы носителей ─────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение владельца схемы: применяет права, убирает за файлом, бьёт прямым SQL.

    `autocommit=True` — как у `test_history_jobs_db.py` и `test_strategy_events_db.py`: у файла
    есть собственные `BEGIN`/`COMMIT`, и без autocommit выданные права могли бы не дойти до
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
def engine() -> Iterator[Engine]:
    """Движок носителей: адрес прогоняется через `sqlalchemy_url` (`ADR-018`)."""
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """Сеанс роли-владельца: им читаются строки, записанные под ролью приложения."""
    current = Session(engine)
    try:
        yield current
    finally:
        current.rollback()
        current.close()


@pytest.fixture
def app_session(engine: Engine) -> Iterator[Session]:
    """Сеанс, в котором текущая роль — приложение: `SET ROLE`, а не вход с паролем.

    Роль ставится на **новом** соединении отдельного движка (приём находки живого прогона
    `49231776015`, `ADR-099`): иначе `commit()` сеанса не доходит до базы, носитель по `RETURNING`
    докладывает «вставлено», а соединение владельца схемы насчитывает ноль строк.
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


@pytest.fixture
def app_connection(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    """Соединение, в котором текущая роль — приложение: прямые запросы от имени `tbot_app`.

    Отдельное соединение, а не `SET ROLE` на соединении владельца: отзыв прав обязан мериться на
    соединении, которое **не может** его снять, а убирать за ним должен владелец.
    """
    del admin_connection
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    connection.execute(f'set role "{_APP_ROLE}"')
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture(autouse=True)
def _markers_are_clean(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    """Ряды и строки журнала этого файла убираются до и после каждой пробы.

    До пробы — чтобы следующая начиналась с пустого носителя: `read_effective_limits` считает
    **все** строки разрешений, и чужой ряд этого файла превратил бы «два счёта сходятся» в
    случайность. Убирается только маркер этого файла: объявления других шагов job'а эта уборка не
    трогает.
    """
    _clean_markers(admin_connection)
    yield
    _clean_markers(admin_connection)


def _clean_markers(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    connection.execute("delete from risk_limits where updated_by = %s", (_LIMIT_MARK,))
    connection.execute("delete from risk_events where message like %s", (f"{_EVENT_MARK}%",))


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
    """Число строк прямым SQL — второй счётчик, независимый от носителя."""
    value = _scalar(connection, sql, params)
    assert isinstance(value, int), f"запрос `{sql}` вернул {type(value).__name__}, а не число"
    return value


def _limit_count(connection: psycopg.Connection[tuple[Any, ...]]) -> int:
    return _count(
        connection,
        "select count(*) from risk_limits where updated_by = %s",
        (_LIMIT_MARK,),
    )


def _event_count(connection: psycopg.Connection[tuple[Any, ...]]) -> int:
    return _count(
        connection,
        "select count(*) from risk_events where message like %s",
        (f"{_EVENT_MARK}%",),
    )


def _limit_ids(connection: psycopg.Connection[tuple[Any, ...]]) -> list[uuid.UUID]:
    """Идентификаторы рядов этого файла из базы — вторым счётом, независимым от отчёта носителя."""
    return [
        uuid.UUID(str(row[0]))
        for row in connection.execute(
            "select id from risk_limits where updated_by = %s order by id", (_LIMIT_MARK,)
        ).fetchall()
    ]


def _event_view_row(
    *,
    code: str = "R07",
    scope: str = "global",
    ref_id: str | None = None,
    severity: str = "warn",
    message: str | None = None,
) -> RiskEventRow:
    """Ряд журнала слоя: причина обязана нести маркер файла, иначе её не уберёт уборка."""
    return RiskEventRow(
        ts=_MOMENT,
        scope=scope,
        code=code,
        message=message or f"{_EVENT_MARK} отказ заявки: позиция выше разрешения",
        severity=severity,
        ref_id=ref_id,
    )


def _exec(
    connection: psycopg.Connection[tuple[Any, ...]], sql: str, params: tuple[Any, ...] = ()
) -> None:
    """Выполнить запрос, не вернув результата: пробе нужен отказ, а не курсор.

    Помогает и типизации (`Callable[[], None]` вместо курса), и правилу `S608`: SQL здесь
    печатается литералом целиком.
    """
    connection.execute(sql, params)


def _rejected_raw(
    connection: psycopg.Connection[tuple[Any, ...]],
    what: str,
    sqlstate: str,
    constraint: str | None,
    run: Callable[[], object],
) -> None:
    """Ожидаем отказ ровно ожидаемого ограничения; попытка идёт внутри `SAVEPOINT`.

    Соединение владельца — в `autocommit=True`, а `SAVEPOINT` вне транзитного блока сервер
    отвергает `25P01`, поэтому вокруг попытки открывается явный транзит (приём
    `test_history_jobs_db.py`): без него вторая попытка ушла бы уже в другое состояние.

    `constraint=None` — случай, когда отказа ограничения нет вовсе (`42501`): сверяется, что
    диагностика не назвала никакого ограничения, иначе «отказ прав» мог бы оказаться отказом
    чужого ограничения с похожим текстом.
    """
    connection.execute("BEGIN")
    connection.execute("SAVEPOINT risk_gate_probe")
    captured: psycopg.Error | None = None
    try:
        run()
    except psycopg.Error as error:
        captured = error
    finally:
        connection.execute("ROLLBACK TO SAVEPOINT risk_gate_probe")
        connection.execute("RELEASE SAVEPOINT risk_gate_probe")
        connection.execute("COMMIT")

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


def _measured_then_rolled_back(
    connection: psycopg.Connection[tuple[Any, ...]],
    body: Callable[[psycopg.Connection[tuple[Any, ...]]], _T],
) -> _T:
    """Замер внутри транзита с откатом: состояние базы после пробы не меняется.

    Так измеряется «база этот ряд приняла»: строку видно до отката, и её нет после — иначе проба
    оставила бы в носителе ряд, которого срез не обещал убирать.
    """
    connection.execute("BEGIN")
    try:
        value = body(connection)
    finally:
        connection.execute("ROLLBACK")
    return value


_INSERT_LIMIT_SQL: Final = (
    'insert into risk_limits (id, scope, ref_id, "key", "value", unit, min_ok, max_ok,'
    " updated_by, updated_at)"
    " values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
)


def _raw_limit(
    connection: psycopg.Connection[tuple[Any, ...]],
    *,
    scope: str = "global",
    ref_id: str | None = None,
    key: str = _KEY_CORRIDOR,
    value: Decimal = Decimal("5"),
    unit: str = "percent",
    min_ok: Decimal | None = None,
    max_ok: Decimal | None = None,
    updated_by: str | None = _LIMIT_MARK,
) -> None:
    """Вставка ряда разрешения прямым SQL — путём, которого у носителя нет.

    Колонки перечислены явно: проверка обязана показать, какое ограничение отработало, а не
    «insert не прошёл».
    """
    connection.execute(
        _INSERT_LIMIT_SQL,
        (
            uuid.uuid4(),
            scope,
            ref_id,
            key,
            value,
            unit,
            min_ok,
            max_ok,
            updated_by,
            _MOMENT,
        ),
    )


def _row(
    *,
    key: str = _KEY_CORRIDOR,
    value: Decimal,
    scope: str = "global",
    ref_id: str | None = None,
    min_ok: Decimal | None = None,
    max_ok: Decimal | None = None,
) -> LimitRow:
    """Ряд слоя: единица берётся из реестра, чтобы проба не расходилась с `§6.5`."""
    return LimitRow(
        key=key,
        value=value,
        scope=scope,
        ref_id=ref_id,
        unit=RISK_LIMIT_SPECS[key].unit,
        min_ok=min_ok,
        max_ok=max_ok,
        updated_by=_LIMIT_MARK,
        updated_at=_MOMENT,
    )


def _snapshot() -> RiskSnapshot:
    """Снимок `§6.2` для рода `denial`: значение, отсутствие значения и исход проверки."""
    return RiskSnapshot(
        readings={
            "kill_switch_engaged": MetricReading("kill_switch_engaged", False, UNIT_NONE),
            "market_data_age_ms": MetricReading("market_data_age_ms", 1500, UNIT_MILLISECONDS),
            "reconcile_passed": MetricReading(
                "reconcile_passed", None, METRIC_UNMEASURED, "датчик сверки не отвечал"
            ),
        },
        limits={_KEY_CORRIDOR: Decimal("2")},
        rule_verdicts=(
            RuleVerdict(
                code="R07",
                verdict=RULE_FAILED,
                reason="позиция выше разрешения",
                metrics=("kill_switch_engaged",),
            ),
        ),
    )


def _relaxation() -> AppliedRelaxation:
    """Документ понижения строгости (`§6.4`): то же правило, тот же ключ, значение мягче."""
    return AppliedRelaxation(
        code="R12",
        limit_key="max_spread_bps",
        before=Decimal("30"),
        after=Decimal("45"),
    )


def _raw_event(
    connection: psycopg.Connection[tuple[Any, ...]],
    *,
    event_id: uuid.UUID,
    code: str,
    message: str,
    document: dict[str, object],
    scope: str = "global",
    severity: str = "warn",
    ref_id: str | None = None,
) -> None:
    """Вставка строки журнала прямым SQL: columns задаются словами, документ — не писатель.

    Ряд слоя здесь не участвует намеренно: `RiskEventRow` отказывает вымышленное имя и пустой код
    ещё до базы (`ADR-101`), а пробе нужен именно ряд, который база **приняла**, чтобы разбор
    половины чтения называл его словом.
    """
    connection.execute(
        "insert into risk_events (id, ts, scope, code, message, severity, ref_id, details)"
        " values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)",
        (event_id, _MOMENT, scope, code, message, severity, ref_id, json.dumps(document)),
    )


# ─── форма двух отношений ────────────────────────────────────────────────────────────────


_LIMIT_COLUMNS: Final = (
    "id",
    "scope",
    "ref_id",
    "key",
    "value",
    "unit",
    "min_ok",
    "max_ok",
    "updated_by",
    "updated_at",
)
_EVENT_COLUMNS: Final = ("id", "ts", "scope", "code", "message", "severity", "ref_id", "details")
_LIMIT_NULLABLE: Final = frozenset({"ref_id", "min_ok", "max_ok", "updated_by"})
_EVENT_NULLABLE: Final = frozenset({"ref_id", "details"})
#: Индекс первичного ключа журнала: имя даёт табличная конвенция, к окнам перечня `§9.3` п. 7
#: он отношения не имеет — сверка обязана называть его отдельно, а не исключать из разбора.
_PK_EVENTS_INDEX: Final = "pk_risk_events"


def _column_shapes(
    connection: psycopg.Connection[tuple[Any, ...]], relation: str
) -> dict[str, tuple[str, str, str]]:
    """Колонки отношения из `information_schema`: имя → (тип, пустота, заводское значение)."""
    rows = connection.execute(
        "select column_name, data_type, is_nullable, coalesce(column_default, '')"
        "  from information_schema.columns"
        "  where table_schema = 'public' and table_name = %s"
        "  order by ordinal_position",
        (relation,),
    ).fetchall()
    return {str(row[0]): (str(row[1]), str(row[2]), str(row[3])) for row in rows}


def test_набор_колонок_пустые_значения_и_заводские_держит_база(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Десять колонок `§4.8` у ряда разрешения и восемь — у строки журнала.

    Типы, пустые и заводские значения читаются из каталога, а не из текста ревизии: оффлайновая
    сверка показывает, что **написано** в ревизии `0014`, этот шаг — что **создалось** после
    `upgrade head`. Пустые значения законны только у четырёх колонок ряда разрешения (`ref_id`,
    `min_ok`, `max_ok`, `updated_by` — названное отступление эскиза, `ADR-105` п. 5) и у двух
    колонок журнала (`ref_id` без pairing-охраны — тоже названное).
    """
    limits = _column_shapes(admin_connection, _LIMITS)
    events = _column_shapes(admin_connection, _EVENTS)
    assert (_LIMITS, _EVENTS) == ("risk_limits", "risk_events"), (
        "SQL этого файла называет отношения литералами (`S608`), а не собранными строками:"
        f" литералы обязаны совпадать с константами модели ({_LIMITS!r}, {_EVENTS!r}), иначе"
        " пробы читали бы чужую таблицу"
    )
    assert set(limits) == set(
        _LIMIT_COLUMNS
    ), f"набор колонок `{_LIMITS}` разошёлся с §4.8: {sorted(limits)}"
    assert set(events) == set(
        _EVENT_COLUMNS
    ), f"набор колонок `{_EVENTS}` разошёлся с §4.8: {sorted(events)}"
    for name, (data_type, nullable, default) in limits.items():
        expected_nullable = "YES" if name in _LIMIT_NULLABLE else "NO"
        assert nullable == expected_nullable, (
            f"`{_LIMITS}.{name}`: пустое значение {nullable}, ожидание {expected_nullable} —"
            " «`updated_by` мягче, чем требует носитель» (`ADR-105` п. 5) не имеет права"
            " расползаться на другие колонки"
        )
        if name in ("value", "min_ok", "max_ok"):
            assert data_type == "numeric", f"`{name}`: ожидался numeric, получено {data_type}"
        elif name == "updated_at":
            assert (
                data_type == "timestamp with time zone"
            ), f"`{name}`: ожидался timestamptz, получено {data_type}"
            assert default.startswith("now()"), (
                f"`updated_at`: заводское значение {default!r} — прецедент"
                " `users`/`credentials`/`history_jobs` потерян"
            )
        elif name == "id":
            assert (
                data_type == "uuid"
            ), f"`{_LIMITS}.id`: ожидался uuid, получено {data_type} — номер выдаёт приложение (`§2.7`)"
            assert (
                default == ""
            ), f"`{_LIMITS}.id`: заводское значение {default!r} — счётчика у номера быть не должно"
        else:
            assert data_type == "text", f"`{name}`: ожидался text, получено {data_type}"
        if name == "scope":
            assert default.startswith(
                "'global'"
            ), f"`scope`: заводское значение {default!r} — `§4.8` называет `default 'global'`"
        if name == "unit":
            assert default.startswith(
                "''"
            ), f"`unit`: заводское значение {default!r} — `§4.8` называет `default ''`"
    for name, (data_type, nullable, default) in events.items():
        expected_nullable = "YES" if name in _EVENT_NULLABLE else "NO"
        assert (
            nullable == expected_nullable
        ), f"`{_EVENTS}.{name}`: пустое значение {nullable}, ожидание {expected_nullable}"
        if name == "details":
            assert (
                data_type == "jsonb"
            ), f"`details`: ожидался jsonb, получено {data_type} — снимок `§6.2` живёт в jsonb"
        elif name == "ts":
            assert (
                data_type == "timestamp with time zone"
            ), f"`ts`: ожидался timestamptz, получено {data_type}"
            assert default == "", (
                f"`ts`: заводское значение {default!r} — момент строки журнала это час РЕШЕНИЯ "
                "гейта, а не час записи: носитель требует его значением, а заводское `now()` "
                "позволило бы голому SQL подставить «час записи» вместо часа решения. Конвенция "
                "`now()` держится у `updated_at` (прецеденты `users`/`credentials`/"
                "`history_jobs`), у `ts` её нет намеренно, и эскиз `§4.8` заводского значения "
                "для него не называет (`ADR-105` п. 5)"
            )
        elif name == "id":
            assert (
                data_type == "uuid"
            ), f"`{_EVENTS}.id`: ожидался uuid, получено {data_type} — номер выдаёт приложение (`§2.7`)"
            assert (
                default == ""
            ), f"`{_EVENTS}.id`: заводское значение {default!r} — счётчика у номера быть не должно"
        else:
            assert data_type == "text", f"`{_EVENTS}.{name}`: ожидался text, получено {data_type}"
        if name == "severity":
            assert default.startswith(
                "'warn'"
            ), f"`severity`: заводское значение {default!r} — `§4.8` называет `default 'warn'`"


def test_ширина_числа_и_числовые_колонки_лежат_в_каталоге(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`numeric(24,8)` у трёх числовых колонок — те же восемь знаков, что у цены свечи `§4.4`.

    Ширину и масштаб читает каталог (`numeric_precision`/`numeric_scale`), а не слой: из этих чисел
    PostgreSQL округляет доставленное значение, и проба про округление (ниже по файлу) показывает,
    что расхождение называет носитель, а не схема.
    """
    widths = {
        str(row[0]): (row[1], row[2])
        for row in admin_connection.execute(
            "select column_name, numeric_precision, numeric_scale"
            "  from information_schema.columns"
            "  where table_schema = 'public' and table_name = %s and data_type = 'numeric'",
            (_LIMITS,),
        ).fetchall()
    }
    assert set(widths) == {
        "value",
        "min_ok",
        "max_ok",
    }, f"числовые колонки `{_LIMITS}` разошлись с `ADR-105` п. 5: {sorted(widths)}"
    for name, (precision, scale) in widths.items():
        assert (precision, scale) == (24, 8), (
            f"`{name}`: ширина {precision} и масштаб {scale}, ожидание 24 и 8 — восемь знаков"
            " после запятой держит база, и из них же вырастает округление"
        )


def test_имена_охран_и_ключа_лежат_в_каталоге_а_ключ_называет_три_колонки(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Каталог показывает имена из ревизии `0014`: уникальный ключ, три `CHECK` и два `CHECK`.

    Состав ключа сверяется **двумя** счётами: определением из каталога и `pg_constraint.conkey`.
    Каталог обязан цитировать `key` (слово, которое база раскрывает в кавычки), а второй счёт
    читает номера колонок и от раскладки кавычков не зависит.
    """
    checks = {
        str(row[0]): str(row[1])
        for row in admin_connection.execute(
            "select conname, conrelid::regclass::text from pg_constraint"
            "  where connamespace = 'public'::regnamespace and contype = 'c'"
            "    and conrelid in (%s::regclass, %s::regclass)",
            (_LIMITS, _EVENTS),
        ).fetchall()
    }
    expected_checks = {
        RISK_LIMIT_SCOPE_CHECK_NAME,
        RISK_LIMIT_PAIRING_CHECK_NAME,
        RISK_LIMIT_KEY_CHECK_NAME,
        RISK_EVENT_SEVERITY_CHECK_NAME,
        RISK_EVENT_CODE_CHECK_NAME,
    }
    missing = sorted(expected_checks - set(checks))
    assert not missing, f"охран из ревизии `0014` нет в каталоге: {missing}"
    foreign = sorted(set(checks) - expected_checks)
    assert not foreign, f"у носителей появились чужие `CHECK`: {foreign}"

    unique = admin_connection.execute(
        "select conname, pg_get_constraintdef(oid), conkey::text from pg_constraint"
        "  where connamespace = 'public'::regnamespace and contype = 'u'"
        "    and conrelid = %s::regclass",
        (_LIMITS,),
    ).fetchone()
    assert unique is not None, f"уникального ключа `{_LIMITS}` в каталоге нет"
    name, definition, conkey = str(unique[0]), str(unique[1]), str(unique[2])
    assert (
        name == RISK_LIMIT_UNIQUE_KEY_NAME
    ), f"уникальный ключ называется {name!r}, а ожидание — `{RISK_LIMIT_UNIQUE_KEY_NAME}`"
    assert "nulls not distinct" in definition.lower(), (
        f"`{name}`: определение `{definition}` — пустой `ref_id` глобального ряда не входит в"
        " ключ, и два глобальных ряда одного ключа пройдут молча (`ADR-105` п. 3)"
    )
    for column in ("scope", "ref_id", "key"):
        assert (
            column in definition
        ), f"`{name}`: определение `{definition}` не называет колонку `{column}` тройки `§4.8`"
    positions = [int(part) for part in conkey.strip("{}").split(",")]
    assert len(positions) == 3, f"ключ держит {len(positions)} колонок, ожидание три: {conkey}"
    # порядок колонок ключа читается вторым счётом по `attnum`, а не по печати определения:
    # кавычки по зарезервированному `key` расставляет база (`ADR-099` — тот же приём)
    key_columns = tuple(
        str(row[0])
        for row in admin_connection.execute(
            "select a.attname"
            "  from unnest(%s::int[]) with ordinality as k(attnum, ord)"
            "  join pg_attribute a on a.attrelid = %s::regclass and a.attnum = k.attnum"
            "  order by k.ord",
            (positions, _LIMITS),
        ).fetchall()
    )
    assert key_columns == RISK_LIMIT_KEY_COLUMNS, (
        f"`{name}`: порядок колонок ключа по каталогу {key_columns}, ожидание"
        f" {RISK_LIMIT_KEY_COLUMNS} — тройка `§4.8` держится этим порядком"
    )


def test_окна_перечня_журнала_держат_пары_колонок(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Три индекса страницы `§9.3` п. 7: по моменту, по паре уровня, по уровню со временем.

    Порядок колонок сверяется вторым счётом — по `pg_index.indkey` через `pg_attribute`, потому что
    текст `pg_get_indexdef` печатает база, и кавычки в нём её, а не слоя.
    """
    rows = admin_connection.execute(
        "select c.relname,"
        "       (select string_agg(a.attname, ',' order by k.ord)"
        "          from unnest(x.indkey) with ordinality as k(attnum, ord)"
        "          join pg_attribute a on a.attrelid = x.indrelid and a.attnum = k.attnum"
        "       ) as columns"
        "  from pg_index x"
        "  join pg_class c on c.oid = x.indexrelid"
        "  join pg_class t on t.oid = x.indrelid"
        "  where t.relname = %s and t.relnamespace = 'public'::regnamespace",
        (_EVENTS,),
    ).fetchall()
    found = {str(row[0]): str(row[1]) for row in rows}
    # индекс первичного ключа база создаёт по табличной конвенции; перечню окон `§9.3` п. 7 он
    # не принадлежит, и проба обязана отличать окна перечня от индекса ключа, а не делать вид,
    # что его нет (иначе «лишний индекс» прошёл бы молча в другую сторону)
    expected = {
        RISK_EVENT_MOMENT_INDEX_NAME: "ts",
        RISK_EVENT_SCOPE_INDEX_NAME: "scope,ref_id",
        RISK_EVENT_SEVERITY_INDEX_NAME: "severity,ts",
        _PK_EVENTS_INDEX: "id",
    }
    assert (
        found == expected
    ), f"окна перечня `{_EVENTS}` разошлись с `ADR-105` п. 7: {sorted(found.items())}"


def test_номера_строк_выдаёт_приложение_а_счётчиков_у_носителей_нет(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`id` обоих отношений — `uuid7` из приложения; последовательности (`relkind = 'S'`) — ноль.

    Эскиз `§4.8` у ряда разрешения `id` не указывает — названное отступление (`ADR-105` п. 5), а
    `§2.7` запрещает счётчики: проба читает номер из базы и `pg_class.relkind`, а не текст ревизии.
    """
    written = write_limit_row(app_session, _row(value=Decimal("4")))
    publish_risk_event(app_session, _event_view_row(), EVENT_KIND_DENIAL, snapshot=_snapshot())
    app_session.commit()
    assert (
        written.verdict == RISK_LIMIT_ROW_INSERTED
    ), f"первая доставка обязана назвать «вставлено», получено {written.verdict}"
    limit_ids = _limit_ids(admin_connection)
    assert len(limit_ids) == 1, f"ряд разрешения должен быть один, получено {len(limit_ids)}"
    assert (
        limit_ids[0].version == 7
    ), f"`id` ряда разрешения — {limit_ids[0]}: ожидание `uuid7` (`§2.7`)"
    event_ids = [
        uuid.UUID(str(row[0]))
        for row in admin_connection.execute(
            "select id from risk_events where message like %s", (f"{_EVENT_MARK}%",)
        ).fetchall()
    ]
    assert len(event_ids) == 1, f"строка журнала должна быть одна, получено {len(event_ids)}"
    assert (
        event_ids[0].version == 7
    ), f"`id` строки журнала — {event_ids[0]}: ожидание `uuid7` (`§2.7`)"
    sequences = _count(
        admin_connection,
        "select count(*) from pg_class"
        "  where relnamespace = 'public'::regnamespace and relkind = 'S'"
        "    and relname like %s",
        (f"%{_LIMITS}%seq%",),
    )
    assert sequences == 0, f"у носителей появился счётчик ({sequences}) — `§2.7` это запрещает"


# ─── уникальный ключ тройки: глобальный уровень тоже входит ─────────────────────────────


def test_повтора_глобального_ряда_одного_ключа_не_бывает(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Второй глобальный ряд того же `key` обязан отказывать уникальным ключом.

    Это и есть смысл слова `RISK_ROW_LIMIT_DUPLICATE` у `ADR-101`: «двойного ряда на одну тройку
    не может быть». У глобального уровня `ref_id` пуст, а PostgreSQL по умолчанию считает `NULL`
    несовпадающими, поэтому ключ обязан быть `NULLS NOT DISTINCT` (`ADR-105` п. 3). Причина
    замеряется отдельной пробой ниже, чтобы отказ ключа не выглядел случайностью.
    """
    _raw_limit(admin_connection, value=Decimal("5"))
    _rejected_raw(
        admin_connection,
        "второй глобальный ряд того же `key`",
        _UNIQUE_VIOLATION,
        RISK_LIMIT_UNIQUE_KEY_NAME,
        lambda: _raw_limit(admin_connection, value=Decimal("7")),
    )
    assert (
        _limit_count(admin_connection) == 1
    ), "первый ряд должен остаться: попытка дубля откатывается транзитом пробы"


def test_обычный_unique_считает_пустые_значения_разными_и_это_причина_охраны(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Две временные таблицы: `UNIQUE (a, b, c)` и `UNIQUE NULLS NOT DISTINCT (a, b, c)`.

    Проба показывает **причину**, по которой охрана обязана быть `NULLS NOT DISTINCT`: в обычной
    форме два ряда с пустым `b` проходят оба, в форме `NULLS NOT DISTINCT` второй ряд отказывает.
    Временные таблицы создаются внутри транзита пробы и исчезают вместе с его откатом, поэтому
    носитель этого среза их не видит ни до, ни после. Прецедент разговора об этой семантике —
    ревизия `0007`, где частичный уникальный индекс выбран ровно потому, что `NULLS NOT DISTINCT`
    там была бы слишком строго.
    """
    plain_rows, strict_rows = _measured_then_rolled_back(admin_connection, _contrast_null_semantics)
    assert plain_rows == 2, (
        f"`UNIQUE (scope, ref_id, key)` принял {plain_rows} глобальных ряда: ожидались оба —"
        " иначе вся причина охраны не измерена"
    )
    assert strict_rows == 1, (
        f"`UNIQUE NULLS NOT DISTINCT ...` принял {strict_rows} ряда: второй глобальный ряд должен"
        " отказывать"
    )


def _contrast_null_semantics(connection: psycopg.Connection[tuple[Any, ...]]) -> tuple[int, int]:
    """Замер внутри транзита вызывающей пробы: сколько рядов приняла каждая форма ключа."""
    connection.execute(
        "create temporary table plain_triple (scope text, ref_id text, key text,"
        " unique (scope, ref_id, key))"
    )
    connection.execute(
        "create temporary table strict_triple (scope text, ref_id text, key text,"
        " unique nulls not distinct (scope, ref_id, key))"
    )
    for _ in range(2):
        connection.execute(
            "insert into plain_triple (scope, ref_id, key) values ('global', null, 'k')"
        )
    connection.execute(
        "insert into strict_triple (scope, ref_id, key) values ('global', null, 'k')"
    )
    connection.execute("SAVEPOINT strict_second")
    try:
        connection.execute(
            "insert into strict_triple (scope, ref_id, key) values ('global', null, 'k')"
        )
    except psycopg.Error:
        pass
    finally:
        connection.execute("ROLLBACK TO SAVEPOINT strict_second")
        connection.execute("RELEASE SAVEPOINT strict_second")
    return (
        _count(connection, "select count(*) from plain_triple"),
        _count(connection, "select count(*) from strict_triple"),
    )


def test_носитель_не_плодит_второй_ряд_при_повторе_доставки(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Повторной доставки — один ряд и вердикт «сохранено».

    `ON CONFLICT (scope, ref_id, key)` обязан выводиться на ключ тройки и на глобальном уровне:
    иначе второй глобальный ряд вошёл бы в таблицу, а `ADR-101` называет это отношение словом.
    Число строк читается прямым SQL — вторым счётом, независимым от отчёта носителя.
    """
    first = write_limit_row(app_session, _row(value=Decimal("5")))
    app_session.commit()
    assert (
        first.verdict == RISK_LIMIT_ROW_INSERTED
    ), f"первая доставка: ожидалось «вставлено», получено {first.verdict}"
    assert (
        first.cause == RISK_LIMIT_INSERTED_CAUSE
    ), f"причина первой доставки: {first.cause}, ожидание {RISK_LIMIT_INSERTED_CAUSE}"
    assert first.pre_existing is False, f"счёт «до» первой доставки: {first.pre_existing}"
    assert first.body_equal is False, f"счёт тела первой доставки: {first.body_equal}"
    second = write_limit_row(app_session, _row(value=Decimal("5")))
    app_session.commit()
    assert second.verdict == RISK_LIMIT_ROW_KEPT_EQUAL, (
        f"повтор того же ряда: ожидалось «сохранено», получено {second.verdict}: при пустом"
        " `ref_id` конфликт обязан выводиться на тот же индекс, что и при непустом"
    )
    assert second.cause == RISK_LIMIT_KEPT_CAUSE, f"причина повтора: {second.cause}"
    assert second.pre_existing is True, f"счёт «до» повтора: {second.pre_existing}"
    assert second.body_equal is True, f"счёт тела повтора: {second.body_equal}"
    assert _limit_count(admin_connection) == 1, (
        f"прямой SQL насчитал {_limit_count(admin_connection)} ряда разрешения — повтор доставки"
        " породил второй"
    )


def test_изменённое_тело_заменяется_а_не_добавляется(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Ряд того же уровня, идентификатора и ключа меняется, а не удваивается.

    Тело (`value`, `unit`, `min_ok`, `max_ok`, `updated_by`) меняется, тройка остаётся: `DO UPDATE`
    обязан тронуть только колонки тела, а `id` строки обязан остаться прежним — иначе «снятие ряда
    по тройке» и «замена ряда» стали бы двумя разными строками. Значение и идентификатор читаются
    из базы вторым счётом.
    """
    write_limit_row(app_session, _row(value=Decimal("5"), min_ok=Decimal("1"), max_ok=Decimal("9")))
    app_session.commit()
    before_ids = _limit_ids(admin_connection)
    report = write_limit_row(
        app_session, _row(value=Decimal("6"), min_ok=Decimal("1"), max_ok=Decimal("9"))
    )
    app_session.commit()
    assert (
        report.verdict == RISK_LIMIT_ROW_REPLACED
    ), f"изменённое тело: ожидалось «заменено», получено {report.verdict}"
    assert report.cause == RISK_LIMIT_REPLACED_CAUSE, f"причина замены: {report.cause}"
    assert report.pre_existing is True, f"счёт «до» замены: {report.pre_existing}"
    assert report.body_equal is False, f"счёт тела замены: {report.body_equal}"
    stored = admin_connection.execute(
        'select id, "value", min_ok, max_ok from risk_limits where updated_by = %s',
        (_LIMIT_MARK,),
    ).fetchall()
    assert len(stored) == 1, f"рядов разрешения {len(stored)}, ожидание один"
    assert Decimal(str(stored[0][1])) == Decimal(
        "6.00000000"
    ), f"база хранит {stored[0][1]}, ожидание 6 — `DO UPDATE` не дошёл до значения"
    assert uuid.UUID(str(stored[0][0])) == before_ids[0], (
        f"`id` ряда изменился при замене ({before_ids[0]} → {stored[0][0]}): `DO UPDATE` тронул"
        " колонки ключа"
    )


def test_охрана_пары_уровня_и_идентификатора_кушается_на_обеих_половинах(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ck_risk_limits_ref_id_pairing` держит ровно ту половину, которую слой не знает.

    Половину «`user` без `ref_id`» отказывает слой словом `RISK_ROW_TEXT_BLANK` (`ADR-101`), а
    половину «`global` с `ref_id`» слой не знал вовсе — это находка съёмки среза `R3`, названная
    словом `RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL` и закрытая этой охраной (`ADR-105` п. 5).
    Третья попытка — пустая строка вместо идентификатора уровня.
    """
    for what, scope, ref_id in (
        ("`global` с `ref_id`", "global", _USER_REF),
        ("`user` без `ref_id`", "user", None),
        ("`user` с пустым `ref_id`", "user", ""),
    ):
        _rejected_raw(
            admin_connection,
            what,
            _CHECK_VIOLATION,
            RISK_LIMIT_PAIRING_CHECK_NAME,
            partial(
                _raw_limit,
                admin_connection,
                scope=scope,
                ref_id=ref_id,
                key=_KEY_SECOND,
                value=Decimal("4"),
            ),
        )
    assert _limit_count(admin_connection) == 0, "охрана отработала, но ряд остался в базе"


def test_домен_уровня_и_непустой_ключ_держит_база(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Уровень вне `LIMIT_SCOPES` и пустой `key` — отказ названным именем и кодом `23514`.

    Домен уровня собран из кортежа модели (оффлайн сверяет контракт), а непустота ключа —
    единственная проверка `key` в схеме: перечень ключей `§6.5` держит слой, и проба
    `test_кривой_ключ_в_базе_называется_при_чтении_носителем` это измеряет.
    """
    _rejected_raw(
        admin_connection,
        "уровень `org`",
        _CHECK_VIOLATION,
        RISK_LIMIT_SCOPE_CHECK_NAME,
        lambda: _raw_limit(admin_connection, scope="org", ref_id="x", key=_KEY_SECOND),
    )
    _rejected_raw(
        admin_connection,
        "пустой `key`",
        _CHECK_VIOLATION,
        RISK_LIMIT_KEY_CHECK_NAME,
        lambda: _raw_limit(admin_connection, key=""),
    )
    assert set(LIMIT_SCOPES) == {"global", "user", "strategy"}, (
        f"домен уровня слоя — {LIMIT_SCOPES}: охрана собрана из него, и расхождение перечней"
        " красит контракт"
    )


# ─── граница «что держит база, а что держит слой» ────────────────────────────────────────


def test_база_принимает_коридоры_а_носитель_отказывает_значение_выше_потолка(
    admin_connection: psycopg.Connection[tuple[Any, ...]], app_session: Session
) -> None:
    """Граница держится замером, а не объявлением: схема коридоров `§6.5` не знает.

    Прямая вставка принимает значение выше потолка коридора и перевёрнутую пару границ, потому что
    второго перечня чисел в DDL нет намеренно (`ADR-105` п. 5). Тот же ряд носитель отказывается
    записывать словом слоя `RISK_LIMIT_ROW_ABOVE_CEILING` — это вердикт `resolve_limits`, а не
    sqlstate, и в транзите носителя после отказа ряда нет.
    """
    spec = RISK_LIMIT_SPECS[_KEY_CORRIDOR]
    assert (
        spec.operator_max is not None
    ), f"у ключа `{_KEY_CORRIDOR}` нет потолка коридора — проба перестала измерять `§6.5`"
    above = spec.operator_max + Decimal("1")

    def probe(connection: psycopg.Connection[tuple[Any, ...]]) -> int:
        _raw_limit(connection, key=_KEY_CORRIDOR, value=above)
        _raw_limit(
            connection,
            key=_KEY_SECOND,
            value=Decimal("4"),
            min_ok=Decimal("9"),
            max_ok=Decimal("2"),
        )
        return _limit_count(connection)

    accepted = _measured_then_rolled_back(admin_connection, probe)
    assert accepted == 2, (
        f"база приняла {accepted} ряда из двух: коридор `§6.5` и пара границ — это не охраны"
        " схемы, и проба обязана это показать"
    )

    with pytest.raises(RiskLimitDataError, match=LIMIT_ROW_ABOVE_CEILING):
        write_limit_row(app_session, _row(value=above))
    app_session.rollback()
    assert (
        _limit_count(admin_connection) == 0
    ), "носитель отказал, но ряд остался в транзите: отказ слоя обязан случиться до оператора"


def test_кривой_ключ_в_базе_называется_при_чтении_носителем(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Ряд с ключом, которого нет в реестре слоя: база его приняла, читатель обязан назвать.

    Если бы такой ряд молча прошёл в `read_limit_rows`, на страницу `§9.3` п. 8 поехал бы набор,
    которого перечень `§6.5` не имеет. Строка вводится прямым SQL и убирается маркером: носитель
    такую не записал бы.
    """
    _raw_limit(admin_connection, key="zz_not_a_key", value=Decimal("1"), unit="percent")
    assert (
        _count(
            admin_connection,
            'select count(*) from risk_limits where "key" = %s',
            ("zz_not_a_key",),
        )
        == 1
    ), "база не приняла ряд с чужим ключом — проба мерит не то"
    with pytest.raises(RiskDataError, match=RISK_ROW_LIMIT_KEY_UNKNOWN):
        read_limit_rows(session)
    assert (
        _limit_count(admin_connection) == 1
    ), "отказ чтения обязан оставить строку: читатель не имеет права чинить носитель молча"


def test_носитель_отсекает_чужую_половину_pairing_и_ряд_без_автора_до_базы(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`global` с `ref_id` и ряд без автора — отказ носителя, и в базе ни одного ряда.

    Первая половина — pairing, который знает слой: охрана из пробы выше держит то же утверждение в
    базе, и это два независимых счёта одного правила. Вторая — требование автора (`§6.5`: у
    разрешения обязан быть тот, кто его выставил): схема `updated_by` не требует (названное
    отступление эскиза), поэтому отказ обязан случиться в носителе.
    """
    with pytest.raises(RiskLimitDataError, match=RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL):
        write_limit_row(app_session, _row(value=Decimal("5"), ref_id=_USER_REF))
    row_without_actor = LimitRow(
        key=_KEY_CORRIDOR,
        value=Decimal("5"),
        unit=RISK_LIMIT_SPECS[_KEY_CORRIDOR].unit,
        updated_at=_MOMENT,
    )
    with pytest.raises(RiskLimitDataError, match=RISK_LIMIT_ROW_MISSING_ACTOR):
        write_limit_row(app_session, row_without_actor)
    app_session.rollback()
    assert _limit_count(admin_connection) == 0, "отказанные до базы ряды всё-таки попали в носитель"


def test_число_базы_округляется_а_носитель_называет_расхождение(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Девятый знак после запятой: база округляет, носитель обязан назвать расхождение.

    `numeric(24,8)` округляет доставленное значение (`ADR-105` п. 6: `scale` слоем не проверяется),
    и «значение сохранено» при этом было бы неправдой: носитель сверяет шесть колонок тела
    перечитыванием и отказывает словом `RISK_LIMIT_BODY_DIVERGED`. Само округление измеряется
    внутри транзита до отката — иначе видно было бы только молчание носителя, а не причину.
    """
    nine = Decimal("1.000000004")
    captured: list[Decimal] = []

    def probe(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
        _raw_limit(connection, key=_KEY_CORRIDOR, value=nine)
        stored = connection.execute(
            'select "value" from risk_limits where updated_by = %s', (_LIMIT_MARK,)
        ).fetchone()
        assert stored is not None, "база не приняла ряд с девятью знаками — замер не состоялся"
        captured.append(Decimal(str(stored[0])))

    _measured_then_rolled_back(admin_connection, probe)
    assert captured, "база не вернула прочитанное значение — замер округа не состоялся"
    assert captured[0] == Decimal("1.00000000"), (
        f"база вернула {captured[0]}: округление девятого знака не измерено, и проба ниже"
        " теряет основание"
    )

    with pytest.raises(RiskLimitDataError, match=RISK_LIMIT_BODY_DIVERGED):
        write_limit_row(app_session, _row(key=_KEY_CORRIDOR, value=nine))
    app_session.rollback()
    assert _limit_count(admin_connection) == 0, (
        "носитель отказал, но ряд остался в транзите: «расхождение названо» неотлично от «ряд"
        " не записан»"
    )


# ─── разрешение значений: приоритет уровня и два счёта строк ─────────────────────────────


def test_приоритет_уровней_и_два_счёта_строк_даёт_слой_на_живых_рядах(
    app_session: Session, session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Три ряда одного ключа на трёх уровнях: значение отвечает уровень `strategy`.

    Приоритет `strategy` → `user` → `global` — одно разрешение значений (`resolve_limits` слоя,
    второй грамматики в носителе нет), и на живых рядах оно обязано работать так же, как оффлайн.
    Число строк — двумя счётами: перечнем и `count(*)`; снятие ряда уровня обязано откатить
    значение к следующему уровню приоритета.
    """
    for row in (
        _row(value=Decimal("5")),
        _row(value=Decimal("8"), scope="user", ref_id=_USER_REF),
        _row(value=Decimal("2"), scope="strategy", ref_id=_STRATEGY_REF),
    ):
        write_limit_row(app_session, row)
    app_session.commit()

    report = read_effective_limits(session)
    assert isinstance(
        report.effective, EffectiveLimits
    ), "разрешённые значения обязан собирать слой, а не носитель"
    assert report.row_count == report.total_count == 3, (
        f"счёта строк разошлись или рядов не три: перечень — {report.row_count}, счётчик —"
        f" {report.total_count}"
    )
    assert report.effective.value_of(_KEY_CORRIDOR) == Decimal("2.00000000"), (
        f"значение `{_KEY_CORRIDOR}` — {report.effective.value_of(_KEY_CORRIDOR)}: ряд уровня"
        " `strategy` обязан выигрывать у `user` и `global`"
    )
    assert _limit_count(admin_connection) == 3, "три уровня — три ряда прямого SQL"

    removed = delete_limit_row(
        app_session, scope="strategy", ref_id=_STRATEGY_REF, key=_KEY_CORRIDOR
    )
    app_session.commit()
    assert (
        removed.verdict == RISK_LIMIT_ROW_REMOVED
    ), f"снятие ряда: ожидалось «снято», получено {removed.verdict}"
    assert removed.cause == RISK_LIMIT_REMOVED_CAUSE, f"причина снятия: {removed.cause}"
    session.expire_all()
    after = read_effective_limits(session)
    assert after.effective.value_of(_KEY_CORRIDOR) == Decimal("8.00000000"), (
        f"после снятия ряда `strategy` значение — {after.effective.value_of(_KEY_CORRIDOR)}:"
        " разрешение обязано откатиться к уровню `user`"
    )


def test_снятие_ряда_отличается_от_его_отсутствия_двумя_счетами(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`DELETE` по тройке: «снято» — один ряд, «не было» — ноль, и перечитка подтверждает оба.

    `rowcount` без перечитки неотличим от «ряд снял сосед»: второй счёт — перечитывание тройки тем
    же предикатом (`ADR-105` п. 4). Прямой SQL — третий счёт, независимый от носителя.
    """
    write_limit_row(app_session, _row(key=_KEY_SECOND, value=Decimal("3")))
    app_session.commit()
    first = delete_limit_row(app_session, scope="global", ref_id=None, key=_KEY_SECOND)
    app_session.commit()
    assert first.verdict == RISK_LIMIT_ROW_REMOVED, f"первое снятие: {first.verdict}"
    assert first.rowcount == 1, f"первое снятие должно снять ровно одну строку: {first.rowcount}"
    second = delete_limit_row(app_session, scope="global", ref_id=None, key=_KEY_SECOND)
    app_session.commit()
    assert (
        second.verdict == RISK_LIMIT_ROW_ABSENT
    ), f"второе снятие обязано назвать «не было», получено {second.verdict}"
    assert second.rowcount == 0, f"второе снятие тронуло {second.rowcount} строк"
    assert _limit_count(admin_connection) == 0, "после снятия ряд остался в базе"


# ─── журнал решений: охраны, публикация, чтение ─────────────────────────────────────────


def test_домен_уровня_строгости_и_непустой_код_держит_база(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """`ck_risk_events_severity` и `ck_risk_events_code_not_blank` отклоняют прямой запрос.

    `§4.8` держит `severity text` без проверки перечня — `ADR-101` назвал это расхождением, а
    охрана заведена срезом `R3`, чтобы кривой уровень не оседал в базе (`ADR-105` п. 7); названное
    расхождение с текстом ТЗ остаётся позицией, правка ТЗ — только заказчик. Пустой `code` —
    единственная проверка кода в схеме: форму `RNN`, перечень `R01…R35` и имена `§6.6` держит слой
    (`§6.4` запрещает перенумерацию).
    """
    good = event_to_document(_event_view_row(), EVENT_KIND_DENIAL, snapshot=_snapshot())
    for what, code, severity, constraint in (
        ("уровень `critical`", "R07", "critical", RISK_EVENT_SEVERITY_CHECK_NAME),
        ("пустой `code`", "", "warn", RISK_EVENT_CODE_CHECK_NAME),
    ):
        _rejected_raw(
            admin_connection,
            what,
            _CHECK_VIOLATION,
            constraint,
            partial(
                _raw_event,
                admin_connection,
                event_id=uuid.uuid4(),
                code=code,
                message=f"{_EVENT_MARK} проверка охран строки журнала",
                document=good,
                severity=severity,
            ),
        )
    assert set(EVENT_SEVERITIES) == {
        "info",
        "warn",
        "error",
    }, f"домен строгости слоя — {EVENT_SEVERITIES}: охрана собрана из него"
    assert _event_count(admin_connection) == 0, "отклонённые строки остались в журнале"


def test_публикация_строки_журнала_перечитывается_носителем_тремя_счетами(
    app_session: Session, session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Публикация однократна: отчёт, `RETURNING` и `count(*)` другим соединением сходятся.

    Третий счёт — перечитывание строки по `id` с `populate_existing`: носитель сверяет шесть
    колонок и весь документ `details` (`ADR-105` п. 4). Род `denial` обязан нести снимок `§6.2`, и
    снимок обязан вернуться разобранным **тем же текстом писателя**: `document_of` собирает из
    разобранной строки тот же документ, что ушёл в `jsonb`, а само значение `jsonb` сверяется с
    эталонной точкой записи напрямую.
    """
    row = _event_view_row()
    snapshot = _snapshot()
    written = event_to_document(row, EVENT_KIND_DENIAL, snapshot=snapshot)
    report = publish_risk_event(app_session, row, EVENT_KIND_DENIAL, snapshot=snapshot)
    app_session.commit()
    assert (
        report.verdict == RISK_EVENT_PUBLISHED
    ), f"вердиктов публикации один, и он — «опубликовано», получено {report.verdict}"
    assert report.rowcount == 1, f"`rowcount` публикации — {report.rowcount}"
    assert (
        _event_count(admin_connection) == 1
    ), f"прямой SQL насчитал {_event_count(admin_connection)} строку журнала"
    stored_is_document = _scalar(
        admin_connection,
        "select details = %s::jsonb from risk_events where id = %s",
        (json.dumps(written), report.event_id),
    )
    assert (
        stored_is_document is True
    ), "`details` в базе — не тот документ, что собрала эталонная точка записи"
    view = read_risk_event(session, report.event_id)
    assert view.kind == EVENT_KIND_DENIAL, f"разбор вернул род {view.kind}"
    assert view.row.code == row.code, f"разбор вернул код {view.row.code}"
    assert (
        document_of(view) == written
    ), "разбор вернул другой документ: запись и чтение разошлись текстом"
    assert view.snapshot is not None, "снимок `§6.2` не вернулся вовсе"
    assert view.snapshot.limits[_KEY_CORRIDOR] == Decimal("2"), (
        "снимок `§6.2` вернулся другим значением разрешения: решение читалось бы по устаревшему"
        " снимку"
    )
    reading = view.snapshot.readings["reconcile_passed"]
    assert reading.value is None, f"отсутствие метрики вернулось как {reading.value!r}"
    assert (
        reading.unit == METRIC_UNMEASURED
    ), f"единица отсутствия метрики — {reading.unit}: «не измерено» неотлично от нуля"
    assert view.relaxation is None, "род denial не несёт документ понижения строгости"


def test_повтор_публикации_плодит_вторую_строку_и_это_смысл_журнала(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Натурального ключа у журнала нет: два одинаковых решения — две строки.

    `§4.8` не даёт журналу уникального ключа, и это названное состояние носителя (`ADR-105` п. 7):
    журнал отвечает на «почему не торговали», и повтор решения — второе событие, а не правка
    первого. Отличаются идентификаторы, а число строк читается прямым SQL.
    """
    row = _event_view_row()
    snapshot = _snapshot()
    first = publish_risk_event(app_session, row, EVENT_KIND_DENIAL, snapshot=snapshot)
    second = publish_risk_event(app_session, row, EVENT_KIND_DENIAL, snapshot=snapshot)
    app_session.commit()
    assert (
        first.event_id != second.event_id
    ), "две публикации одной и той же строки получили один идентификатор"
    assert (
        _event_count(admin_connection) == 2
    ), f"прямой SQL насчитал {_event_count(admin_connection)} строку: журнал обязан хранить обе"


def test_род_записи_журнала_сверяется_до_обращения_к_базе(
    app_session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Порядок кросс-охран заперт: род → «код ↔ род» → обязательность снимка (`ADR-105` п. 6).

    Отказ обязан называться до базы, а «строка журнала не записана» видно числом строк, а не только
    текстом отказа — иначе половинчатая запись выглядела бы успехом. Род `named` с кодом отказа
    `RNN` называется словом `RISK_EVENT_NAMED_CODE_UNKNOWN` (перечень `§6.6` шире грамматики `RNN`),
    а именованное имя с родом `denial` — грамматикой кода `RISK_ROW_EVENT_CODE_SHAPE`.
    """
    with pytest.raises(RiskEventDataError, match=RISK_EVENT_SNAPSHOT_REQUIRED):
        publish_risk_event(app_session, _event_view_row(), EVENT_KIND_DENIAL)
    with pytest.raises(RiskEventSetupError, match=RISK_EVENT_NAMED_CODE_UNKNOWN):
        publish_risk_event(app_session, _event_view_row(code="R07"), EVENT_KIND_NAMED)
    with pytest.raises(RiskEventDataError, match=RISK_ROW_EVENT_CODE_SHAPE):
        publish_risk_event(
            app_session,
            _event_view_row(code=MARGIN_ENABLED_EVENT),
            EVENT_KIND_DENIAL,
            snapshot=_snapshot(),
        )
    with pytest.raises(RiskEventDataError, match=RISK_EVENT_RELAXATION_REQUIRED):
        publish_risk_event(app_session, _event_view_row(code="R12"), EVENT_KIND_RELAXATION)
    with pytest.raises(RiskEventSetupError, match=RISK_EVENT_NAMED_CODE_UNKNOWN):
        named_event_row("made_up_event", ts=_MOMENT, scope="global", message="проверка порядка")
    app_session.rollback()
    assert _event_count(admin_connection) == 0, "отказанные до базы строки попали в журнал"


def test_документ_понижения_строгости_возвращается_разобранным(
    app_session: Session, session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Род `relaxation` (`§6.4`): пара «правило + ключ» и оба значения живут в `jsonb`.

    Снятие разрешения описывается только понижением строгости той же проверки, и журнал обязан
    вернуть эту пару целиком: если `relaxation` потеряется при чтении, «разрешение сняли» нельзя
    будет отличить от «разрешение изменили», а это ровно то, что `ADR-101` запрещает путать.
    """
    row = _event_view_row(code="R12", message=f"{_EVENT_MARK} снятие допуска: спред мягче")
    relaxation = _relaxation()
    report = publish_risk_event(app_session, row, EVENT_KIND_RELAXATION, relaxation=relaxation)
    app_session.commit()
    assert report.verdict == RISK_EVENT_PUBLISHED, f"публикация: {report.verdict}"
    view = read_risk_event(session, report.event_id)
    assert view.kind == EVENT_KIND_RELAXATION, f"род записи — {view.kind}"
    assert (
        view.relaxation == relaxation
    ), f"документ понижения вернулся другим: {view.relaxation} против {relaxation}"
    assert view.snapshot is None, "род relaxation не несёт снимок `§6.2`"
    assert (
        _count(
            admin_connection,
            "select count(*) from risk_events"
            " where jsonb_typeof(details -> 'relaxation') = 'object' and message like %s",
            (f"{_EVENT_MARK}%",),
        )
        == 1
    ), "документ понижения не лежит в `details` отдельным ключом"


def test_именованное_событие_маржи_пишется_и_отвечает_парой_счетов(
    app_session: Session, session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """`margin_enabled` (`§6.6`): ответ «было ли подтверждение» — парой `count` + `EXISTS`.

    Имя проверяется до конструктора ряда и до базы: вымышленным именем честный ноль получить
    нельзя (`ADR-105` п. 6). Пара счётцов обязана сойтись, а третий счёт — прямой SQL по колонке
    `code`: строка именованного события не должна прятаться в `details`.
    """
    before = named_event_present(session, name=MARGIN_ENABLED_EVENT, scope="global", ref_id=None)
    assert before == (False, 0), f"до публикации ответ обязан быть «не было», получено {before}"
    row, kind = named_event_row(
        MARGIN_ENABLED_EVENT,
        ts=_MOMENT,
        scope="global",
        message=f"{_EVENT_MARK} подтверждение маржи: двойной TOTP",
        severity="info",
    )
    assert kind == EVENT_KIND_NAMED, f"именованное событие обязано называться родом `named`: {kind}"
    report = publish_risk_event(app_session, row, kind)
    app_session.commit()
    after = named_event_present(session, name=MARGIN_ENABLED_EVENT, scope="global", ref_id=None)
    assert after == (True, 1), f"после публикации ответ обязан быть «было», получено {after}"
    assert (
        _count(
            admin_connection,
            "select count(*) from risk_events where code = %s and message like %s",
            (MARGIN_ENABLED_EVENT, f"{_EVENT_MARK}%"),
        )
        == 1
    ), "строка именованного события не лежит в колонке `code`"
    view = read_risk_event(session, report.event_id)
    assert view.kind == EVENT_KIND_NAMED, f"разбор вернул род {view.kind}"
    assert view.row.code == MARGIN_ENABLED_EVENT, f"разбор вернул код {view.row.code}"
    assert view.snapshot is None, f"род `named` не несёт снимок `§6.2`: {view.snapshot!r}"


def test_кривой_конверт_в_базе_назван_читателем_а_не_уезжает_решению(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Схема принимает `jsonb` любой формы: разбор обязана держать и половина чтения.

    Документ собирается эталонной точкой записи, а затем портится **только** конверт — иначе отказ
    мог бы случиться из-за другой охраны и проба молчала бы не о том.
    """
    row = _event_view_row()
    good = event_to_document(row, EVENT_KIND_DENIAL, snapshot=_snapshot())
    tampered = dict(good)
    tampered["envelope"] = "risk-event/0"
    assert (
        tampered["envelope"] != EVENT_ENVELOPE
    ), "подмена конверта совпала с эталонным конвертом — проба не измерила ничего"
    event_id = uuid.uuid4()
    _raw_event(
        admin_connection,
        event_id=event_id,
        code=row.code,
        message=row.message,
        document=tampered,
    )
    with pytest.raises(RiskEventStoreError, match=RISK_EVENT_ENVELOPE_UNKNOWN):
        read_risk_event(session, event_id)


def test_вымышленное_имя_чужой_род_и_именованное_имя_с_кодом_отказа_названы_при_чтении(
    session: Session, admin_connection: psycopg.Connection[tuple[Any, ...]]
) -> None:
    """Четыре строки журнала, которые база сочла законными: разбор называет каждую словом.

    `§6.4` прямо запрещает перенумерацию кодов, поэтому «выдуманное имя в базе выглядит законной
    строкой журнала» — это не метафора: непустота `code` — единственная проверка кода в схеме.
    Разбор половины чтения обязан называть (`ADR-105` п. 6): код, который не является ни
    именованным событием `§6.6`, ни написaniem `RNN`, отказывает грамматику —
    `RISK_ROW_EVENT_CODE_SHAPE`; род записи вне `EVENT_RECORD_KINDS` —
    `RISK_EVENT_RECORD_KIND_UNKNOWN`; род `named` с кодом `RNN` —
    `RISK_EVENT_NAMED_CODE_UNKNOWN`, потому что перечень `§6.6` закрыт и шире грамматики `RNN`.
    род `relaxation` с кодом правила, которого нет в `RELAXABLE_RULE_CODES` —
    `RISK_EVENT_RECORD_CODE_MISMATCH`: схема держит форму `code`, но не pairing «род из
    `details` ↔ правило, которое слой вообще позволяет понижать» (`ADR-105` раздел 14 п. 2).

    Документ собирается из **законной** строки и правятся только колонка `code` и ключ `kind`:
    ряд слоя с вымышленным именем не создаётся (`ADR-101`), поэтому единственный способ получить
    строку, которую база приняла, — собрать документ писателем и испортить его после.
    """
    base_document = event_to_document(
        _event_view_row(code="R07"), EVENT_KIND_DENIAL, snapshot=_snapshot()
    )
    named_document = dict(base_document)
    named_document["kind"] = EVENT_KIND_NAMED
    foreign_kind_document = dict(base_document)
    foreign_kind_document["kind"] = "mystery"
    relaxation_document = event_to_document(
        _event_view_row(code="R12"), EVENT_KIND_RELAXATION, relaxation=_relaxation()
    )
    assert relaxation_document["kind"] == EVENT_KIND_RELAXATION, "документ понижения собран криво"
    cases = (
        (
            "код `made_up_event` (ни `§6.6`, ни `RNN`)",
            "made_up_event",
            base_document,
            RISK_ROW_EVENT_CODE_SHAPE,
        ),
        ("род записи `mystery`", "R07", foreign_kind_document, RISK_EVENT_RECORD_KIND_UNKNOWN),
        ("род `named` с кодом `R07`", "R07", named_document, RISK_EVENT_NAMED_CODE_UNKNOWN),
        (
            "род `relaxation` с кодом `R05` (его понизить нельзя)",
            "R05",
            relaxation_document,
            RISK_EVENT_RECORD_CODE_MISMATCH,
        ),
    )
    for what, code, document, word in cases:
        event_id = uuid.uuid4()
        _raw_event(
            admin_connection,
            event_id=event_id,
            code=code,
            message=f"{_EVENT_MARK} проверка половины чтения",
            document=document,
        )
        with pytest.raises((RiskDataError, RiskEventStoreError)) as refusal:
            read_risk_event(session, event_id)
        assert word in str(refusal.value), f"{what}: разбор назвал {refusal.value}"


# ─── права роли приложения: разрешению полный DML, журналу — добавление ──────────────────


def _privilege(
    connection: psycopg.Connection[tuple[Any, ...]], relation: str, privilege: str
) -> object:
    return _scalar(
        connection, "select has_table_privilege(%s, %s, %s)", (_APP_ROLE, relation, privilege)
    )


def test_роль_приложения_ведёт_ряды_разрешений_и_не_создаёт_отношений(
    app_session: Session,
    app_connection: psycopg.Connection[tuple[Any, ...]],
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Полный DML п. 3.4 держит носитель под ролью приложения, а `CREATE TABLE` отказывает.

    Запись и снятие ряда разрешения исполняются **теми же операторами носителя** под `tbot_app`:
    явный перечень из четырёх глаголов (`ADR-105` п. 8) обязан покрывать и `INSERT … ON CONFLICT`,
    и `DELETE … RETURNING`, и `SELECT` — иначе молчание было бы «не проверено», а не «разрешено».
    Каталог привилегий — второй счёт: четыре глагола выданы, `REFERENCES` и `TRIGGER` — нет.
    """
    write_limit_row(app_session, _row(value=Decimal("5")))
    app_session.commit()
    removed = delete_limit_row(app_session, scope="global", ref_id=None, key=_KEY_CORRIDOR)
    app_session.commit()
    assert (
        removed.verdict == RISK_LIMIT_ROW_REMOVED
    ), f"под ролью приложения снятие ряда не прошло: {removed.verdict}"
    for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
        assert (
            _privilege(app_connection, _LIMITS, privilege) is True
        ), f"роли приложения не выдан `{privilege}` на `{_LIMITS}` — п. 3.4 `roles.sql`"
    for privilege in ("REFERENCES", "TRIGGER"):
        assert (
            _privilege(app_connection, _LIMITS, privilege) is False
        ), f"дополнительное право `{privilege}` на `{_LIMITS}` выдано сверх п. 3.4"
    _rejected_raw(
        app_connection,
        "`CREATE TABLE` под `tbot_app`",
        _INSUFFICIENT_PRIVILEGE,
        None,
        lambda: _exec(app_connection, "create table risk_gate_forbidden_t303 (id int)"),
    )
    assert (
        _count(
            admin_connection,
            "select count(*) from pg_class where relname = %s",
            ("risk_gate_forbidden_t303",),
        )
        == 0
    ), "роль приложения создала отношение"


def test_журнал_под_ролью_приложения_только_добавляется(
    app_connection: psycopg.Connection[tuple[Any, ...]],
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Append-only `risk_events` измеряется поведением: `UPDATE`, `DELETE`, `TRUNCATE` — `42501`.

    Тот же режим, что у `audit_log`, `web_audit_outbox` и `strategy_events` (`ADR-025` п. 6,
    `ADR-095` п. 5, `ADR-105` п. 8): журнал «почему не торговали» не имеет права правиться ни
    приложением, ни его ролью. Строка, от которой отказались, обязана остаться — число строк
    читается до и после попыток, а каталог привилегий — второй счёт раздачи и отзыва.
    """
    row = _event_view_row()
    document = event_to_document(row, EVENT_KIND_DENIAL, snapshot=_snapshot())
    event_id = uuid.uuid4()
    _raw_event(
        admin_connection,
        event_id=event_id,
        code=row.code,
        message=row.message,
        document=document,
    )
    before = _event_count(admin_connection)
    assert before == 1, f"эталонная строка не дошла до журнала ({before})"
    for what, sql in (
        ("`UPDATE` под `tbot_app`", "update risk_events set severity = 'info' where id = %s"),
        ("`DELETE` под `tbot_app`", "delete from risk_events where id = %s"),
    ):
        _rejected_raw(
            app_connection,
            what,
            _INSUFFICIENT_PRIVILEGE,
            None,
            partial(_exec, app_connection, sql, (event_id,)),
        )
    _rejected_raw(
        app_connection,
        "`TRUNCATE` под `tbot_app`",
        _INSUFFICIENT_PRIVILEGE,
        None,
        lambda: _exec(app_connection, "truncate risk_events"),
    )
    assert _event_count(admin_connection) == before, (
        f"после попыток роли приложения в журнале {_event_count(admin_connection)} строки —"
        " append-only держится текстом SQL, а не поведением"
    )
    for privilege in ("SELECT", "INSERT"):
        assert (
            _privilege(app_connection, _EVENTS, privilege) is True
        ), f"роли приложения не выдан `{privilege}` на `{_EVENTS}` — п. 4.3 `roles.sql`"
    for privilege in ("UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
        assert (
            _privilege(app_connection, _EVENTS, privilege) is False
        ), f"право `{privilege}` на `{_EVENTS}` не отозвано — п. 4.3 `roles.sql`"


def test_файл_прав_применяется_повторно_и_сохраняет_раздачу_и_отзыв(
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Повторный `roles.sql` ролью-владельцем — часть порядка «миграции → права → приложение».

    Проверка держит ровно то, ради чего этот порядок существует: после второго применения у ряда
    разрешения остаются четыре глагола, у журнала — выдача `SELECT`/`INSERT` и отзыв
    `UPDATE`/`DELETE`/`TRUNCATE`, а охраны и индексы на месте. Прецеденты — `ADR-051` п. 6 и
    `ADR-095` п. 5.
    """
    admin_connection.execute(_ROLES_SQL)
    admin_connection.execute(_ROLES_SQL)
    granted = (
        (_LIMITS, "SELECT"),
        (_LIMITS, "INSERT"),
        (_LIMITS, "UPDATE"),
        (_LIMITS, "DELETE"),
        (_EVENTS, "SELECT"),
        (_EVENTS, "INSERT"),
    )
    revoked = (
        (_LIMITS, "REFERENCES"),
        (_LIMITS, "TRIGGER"),
        (_EVENTS, "UPDATE"),
        (_EVENTS, "DELETE"),
        (_EVENTS, "TRUNCATE"),
        (_EVENTS, "REFERENCES"),
        (_EVENTS, "TRIGGER"),
    )
    for relation, privilege in granted:
        assert (
            _privilege(admin_connection, relation, privilege) is True
        ), f"после второго применения прав `{privilege}` на `{relation}` не выдано"
    for relation, privilege in revoked:
        assert (
            _privilege(admin_connection, relation, privilege) is False
        ), f"после второго применения прав `{privilege}` на `{relation}` снова выдано"
    guards = _count(
        admin_connection,
        "select count(distinct conname) from pg_constraint"
        "  where connamespace = 'public'::regnamespace"
        "    and conname in (%s, %s, %s, %s, %s, %s)",
        (
            RISK_LIMIT_UNIQUE_KEY_NAME,
            RISK_LIMIT_SCOPE_CHECK_NAME,
            RISK_LIMIT_PAIRING_CHECK_NAME,
            RISK_LIMIT_KEY_CHECK_NAME,
            RISK_EVENT_SEVERITY_CHECK_NAME,
            RISK_EVENT_CODE_CHECK_NAME,
        ),
    )
    assert guards == 6, f"охран после второго применения прав осталось {guards} из шести"
    windows = _count(
        admin_connection,
        "select count(distinct indexname) from pg_indexes"
        "  where schemaname = 'public' and indexname in (%s, %s, %s)",
        (
            RISK_EVENT_MOMENT_INDEX_NAME,
            RISK_EVENT_SCOPE_INDEX_NAME,
            RISK_EVENT_SEVERITY_INDEX_NAME,
        ),
    )
    assert windows == 3, f"окон перечня после второго применения прав осталось {windows} из трёх"
