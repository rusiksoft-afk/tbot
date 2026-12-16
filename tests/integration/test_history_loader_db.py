"""Range-загрузчик истории на живой базе (`T-206` срез `R2`, `ADR-109`).

Оффлайновая половина — `tests/unit/test_history_loader.py` (таблица решений загрузчика на
харнес-подменах носителей: порядок вызовов, род и слово остановки, атомарность окна через
отложенную запись, поля отчёта и выводимые сводки). Здесь проверяется ровно то, что держит
**база и живые носители**, а не решение загрузчика о подмене:

* загрузка идёт ролью приложения (`SET ROLE tbot_app` на новом соединении — находка
  `ADR-099` про `commit`, который не доходил до базы): ряды свечей пишутся носителем `ADR-098`
  по его правам п. 3.2, строка задания ведётся правами п. 3.3, и ни тот, ни другой глагол не
  подменяется ролью-владельцем;
* **инвариант «закоммиченные ряды покрыты закоммиченным чекпойнтом» измеряется вторым
  независимым счётом напрямую по базе**: для каждого замера `count(*)` ряда с `ts` **за**
  чекпойнтом обязан быть нулём — «ряды окна закоммичены, а чекпойнт нет» был бы тихим
  разрывом `AC-market-data-02`, и оффлайн-харнес этого не доказывает;
* остановка источника оставляет строку `failed` с классом отказа и канареечным текстом,
  закоммиченным только первое окно, а продолжение **стартует с чекпойнта**: границы второго
  прогона читаются из журнала вызовов порта и сверяются с планом;
* отвергнутый ответ порта не пишет **ни одного ряда** (счёт по базе нулевой, а не «почти
  ноль»), строка `failed` называет слово `LOAD_ANSWER_*`, а незакрытого окна в свечах нет;
* ряда в месяц вне наведённого окна партиций носитель свечей не принимает: остановка названа
  словом `CANDLE_WRITE_NO_PARTITION` (приём `ADR-098` п. 15: чинят партицию, а не ряд), и это
  **не** тихая потеря ряда — счётчик строк нулевой, а строка задания в `failed`;
* завершённая строка терминальна для загрузчика: второй прогон не дёргает порт вовсе
  (`LOAD_ALREADY_FINISHED`), и число свечей не меняется — повторная доставка уже отданных
  рядов невозможна не из вежливости, а из терминальности носителя;
* оконная атомарность видна и на остановке записи: отказ носителя свечей в середине окна
  откатывает **весь** набор рядов этого окна (второй счёт по базе), а первое окно остаётся.

Чего здесь сознательно нет: живого клиента брокера и ответа `GetCandlesHistory` (клиента нет,
`ADR-054` — порт подаёт тестовый скрипт с границами окна), планировщика загрузок (его нет по
`ADR-003`), метрик `tbot_history_job_*` и `tbot_api_*` этого срезa (`T-207`), бюджета `§3.2`
(`ADR-055` живёт своим слоем и в этот срез не входит). Всё это названо остатком `ADR-109`.

Запуск: та же `TBOT_DB_URL`, что у `test_history_jobs_db.py` и `test_candles_db.py` (схема
поднята шагами job'а `миграции` до `upgrade head`, окно партиций наведено шагом `ADR-108` —
месяцы этого файла наводит сам переносчик). Без переменной группа пропускается целиком
(на dev-машине PostgreSQL нет), при заданной, но недоступной базе — падает, а не пропускается.
Уборка — по маркеру `uid` этого файла ролью-владельцем: и строки задания, и ряды свечей
снимаются до того, как job перейдёт к следующему шагу; созданные этим файлом партиции
оставлены: чужие файлы читают каталог партиций, а removal-порядка у переносчика нет.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Final, cast

import psycopg
import pytest
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import Session

from packages.common.db import psycopg_dsn, sqlalchemy_url
from packages.market_data.history import (
    CandleWindowSource,
    LoadReport,
    load_history_range,
)
from packages.storage import partitions as partition_carrier
from packages.storage.candles import CANDLE_WRITE_NO_PARTITION, CandleRow
from packages.storage.history_jobs import HistoryJobKey
from packages.storage.models import (  # имена состояний экспортирует модель (`ADR-099` п. 4)
    HISTORY_JOB_FAILED_STATE,
    HISTORY_JOB_FINISHED_STATE,
    HISTORY_JOB_IN_PROGRESS_STATE,
)

_DB_URL = os.environ.get("TBOT_DB_URL", "")
_ROLES_SQL: Final = (
    Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "roles.sql"
).read_text(encoding="utf-8")

_APP_ROLE: Final = "tbot_app"

#: Маркер рядов этого файла: уборка идёт по префиксу, а не «по всему, что нашли».
_UID_PREFIX: Final = "ci-t206r2-"

#: Месяцы этого файла не пересекаются ни с рядом `test_candles_db.py` (`201701`, `203102`),
#: ни с наводкой `ADR-108` (текущий месяц плюс опережение). Партицу под загрузку наводит сам
#: переносчик этим файлом, а месяц вне наведённого окна остаётся ненаведенным намеренно —
#: на нём и проверяется остановка словом носителя, а не тихой потерей ряда.
_LOADED_START: Final = datetime(2017, 5, 1, tzinfo=UTC)
_LOADED_MONTH_END: Final = datetime(2017, 5, 31, tzinfo=UTC)
_NO_PARTITION_MOMENT: Final = datetime(2017, 9, 15, tzinfo=UTC)

#: Канареечное значение в тексте отказа порта: обязано дойти до колонки `error` строки задания
#: и не раствориться в слове класса (`REQ-market-data-02`: остановка называется причиной).
_CANARY: Final = "canary-t206r2-source-503"

pytestmark = pytest.mark.skipif(
    not _DB_URL,
    reason="нет TBOT_DB_URL: нужны живой PostgreSQL (группа исполняется в CI job `миграции`)",
)


# ─── двойник источника: скрипт ответов по окнам + журнал вызовов ─────────────────────────


class SourceFailure(Exception):
    """Штатный отказ источника для сценарной остановки (класс входит в текст `error`)."""


class ScriptSource(CandleWindowSource):
    """Порта-двойник: отвечает по окну и пишет вызовы — границы окна проверяются вторым счётом."""

    def __init__(self) -> None:
        self.answers: dict[tuple[datetime, datetime], object] = {}
        self.default: object = ()
        self.calls: list[tuple[str, str, str, datetime, datetime, int]] = []

    def fetch_window(
        self,
        uid: str,
        interval: str,
        source: str,
        since: datetime,
        until: datetime,
        limit: int,
    ) -> tuple[Any, ...]:
        self.calls.append((uid, interval, source, since, until, limit))
        answer = self.answers.get((since, until), self.default)
        if isinstance(answer, BaseException):
            raise answer
        return tuple(cast("Iterable[CandleRow]", answer))


def candle_rows(
    start: datetime, count: int, step: timedelta, uid: str, interval: str
) -> tuple[CandleRow, ...]:
    price = Decimal("100.0")
    return tuple(
        CandleRow(
            uid=uid,
            interval=interval,
            ts=start + index * step,
            open=price,
            high=price,
            low=price,
            close=price,
            volume=1,
            is_complete=True,
            source="EXCHANGE",
        )
        for index in range(count)
    )


def _uid() -> str:
    return f"{_UID_PREFIX}{uuid.uuid4().hex[:12]}"


def _key(uid: str, start: datetime, end: datetime, interval: str) -> HistoryJobKey:
    return HistoryJobKey(uid=uid, interval=interval, from_ts=start, to_ts=end)


# ─── фикстуры: владелец схемы, роль приложения, сеансы, партиции ──────────────────────────


@pytest.fixture(scope="module")
def admin_connection() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    connection = psycopg.connect(psycopg_dsn(_DB_URL), autocommit=True, connect_timeout=10)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture(scope="module", autouse=True)
def app_role(admin_connection: psycopg.Connection[tuple[Any, ...]]) -> str:
    """Права применены — как делает порядок площадки («миграции → `roles.sql` → приложение»)."""
    admin_connection.execute(_ROLES_SQL)
    return _APP_ROLE


@pytest.fixture(scope="module")
def owner_engine(app_role: str) -> Iterator[Engine]:
    """Движок роли-владельца схемы: им наводятся партиции и убираются ряды замера."""
    del app_role
    created = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)
    yield created
    created.dispose()


@pytest.fixture(scope="module")
def app_engine(app_role: str, owner_engine: Engine) -> Iterator[Engine]:
    """Движок загрузчика: роль приложения ставится слушателем `connect` (находка `ADR-099`).

    `app_role` в списке зависимостей обязателен: соединение приложения не должно открыться
    раньше, чем `roles.sql` выдал `tbot_app` права — иначе `set role` отказывает, и отказ
    выглядел бы дефектом носителя, а не порядком фикстур. `owner_engine` держит порядок
    создания движков: владелец схемы подключается первым.
    """
    del app_role, owner_engine
    engine = create_engine(sqlalchemy_url(_DB_URL), pool_pre_ping=True)

    def _set_app_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute(f'set role "{_APP_ROLE}"')
        cursor.close()

    event.listen(engine, "connect", _set_app_role)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def app_session(app_engine: Engine) -> Iterator[Session]:
    current = Session(bind=app_engine)
    try:
        yield current
    finally:
        current.rollback()
        current.close()


@pytest.fixture(scope="module", autouse=True)
def _partitions_and_rows_are_cleaned(
    owner_engine: Engine,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> Iterator[None]:
    """Партиции месяцев замера наводит переносчик; уборка рядов — по маркеру `uid`.

    Сеанс владельца здесь свой, а не `owner_session`: фикстура живёт уровнем модуля, и
    функциональная фикстура ей недоступна (pytest отказал бы на сборе).
    """
    setup = Session(owner_engine)
    partition_carrier.ensure_partitions(
        setup,
        since=_LOADED_START,
        until=_LOADED_MONTH_END,
        look_ahead_months=0,
    )
    setup.commit()
    setup.close()
    yield
    admin_connection.execute("delete from candles where uid like %s", (f"{_UID_PREFIX}%",))
    admin_connection.execute("delete from history_jobs where uid like %s", (f"{_UID_PREFIX}%",))


# ─── счётцы второй половины ------------------------------------------------------------------------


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
    """Число строк прямым SQL — второй счёт, независимый от носителя (`ADR-099` приём)."""
    value = _scalar(connection, sql, params)
    assert isinstance(value, int), f"запрос `{sql}` вернул {type(value).__name__}, а не число"
    return value


def _candle_count(connection: psycopg.Connection[tuple[Any, ...]], uid: str) -> int:
    return _count(connection, "select count(*) from candles where uid = %s", (uid,))


def _job_row(
    connection: psycopg.Connection[tuple[Any, ...]], key: HistoryJobKey
) -> tuple[str, object, str | None]:
    rows = connection.execute(
        "select state, checkpoint_ts, error from history_jobs"
        ' where uid = %s and "interval" = %s and from_ts = %s and to_ts = %s',
        (key.uid, key.interval, key.from_ts, key.to_ts),
    ).fetchall()
    assert len(rows) == 1, (
        f"строк под ключом задания {len(rows)}, а загрузчик ведёт одну: сверка состояния"
        " читала бы не тот ряд"
    )
    row = rows[0]
    return str(row[0]), row[1], None if row[2] is None else str(row[2])


def _beyond_checkpoint(
    connection: psycopg.Connection[tuple[Any, ...]], uid: str, interval: str, checkpoint: object
) -> int:
    """Ряды **за** чекпойнтом — инвариант `AC-market-data-02` вторым независимым счётом."""
    return _count(
        connection,
        'select count(*) from candles where uid = %s and "interval" = %s and ts >= %s',
        (uid, interval, checkpoint),
    )


# ─── живой прогон: полный диапазон ────────────────────────────────────────────────────────


def test_полный_диапазон_завершается_а_ряды_покрыты_чекпойнтом(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    uid = _uid()
    key = _key(uid, _LOADED_START, _LOADED_START + timedelta(days=9), "1DAY")
    source = ScriptSource()
    source.default = candle_rows(key.from_ts, 9, timedelta(days=1), uid, "1DAY")
    report: LoadReport = load_history_range(app_session, key, source, "EXCHANGE")
    assert report.verdict == "LOAD_COMPLETED"
    assert report.state_after == HISTORY_JOB_FINISHED_STATE
    assert report.delivered_rows == 9
    assert report.written_rows == 9
    assert source.calls == [(uid, "1DAY", "EXCHANGE", key.from_ts, key.to_ts, 2400)]
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FINISHED_STATE
    assert error is None
    assert checkpoint == key.to_ts
    assert _candle_count(admin_connection, uid) == 9
    assert _beyond_checkpoint(admin_connection, uid, "1DAY", checkpoint) == 0


def test_завершённая_строка_терминальна_второй_прогон_не_дёргает_порт(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    uid = _uid()
    key = _key(uid, _LOADED_START, _LOADED_START + timedelta(days=3), "1DAY")
    first = ScriptSource()
    first.default = candle_rows(key.from_ts, 3, timedelta(days=1), uid, "1DAY")
    assert load_history_range(app_session, key, first, "EXCHANGE").verdict == "LOAD_COMPLETED"
    second = ScriptSource()
    second.default = candle_rows(key.from_ts, 3, timedelta(days=1), uid, "1DAY")
    report = load_history_range(app_session, key, second, "EXCHANGE")
    assert report.verdict == "LOAD_ALREADY_FINISHED"
    assert second.calls == [], "терминальность строки держит не порт, а носитель"
    assert _candle_count(admin_connection, uid) == 3


def test_границы_окна_уходят_порту_по_реестру_глубины_запроса(
    app_session: Session,
) -> None:
    """`5SEC` режется глубиной 200 минут `§3.7`, а не рядовым потолком 2500 рядов."""
    uid = _uid()
    key = _key(uid, _LOADED_START, _LOADED_START + timedelta(seconds=12_500), "5SEC")
    source = ScriptSource()
    source.default = ()
    report = load_history_range(app_session, key, source, "INCLUDE_WEEKEND")
    assert report.verdict == "LOAD_COMPLETED"
    assert [(call[3], call[4]) for call in source.calls] == [
        (key.from_ts, key.from_ts + timedelta(seconds=12_000)),
        (key.from_ts + timedelta(seconds=12_000), key.to_ts),
    ]
    assert [call[5] for call in source.calls] == [2500, 2500]
    assert [call[2] for call in source.calls] == ["INCLUDE_WEEKEND", "INCLUDE_WEEKEND"]


def test_отказ_источника_оставляет_первое_окно_а_второе_не_записано(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    uid = _uid()
    key = _key(uid, _LOADED_START, _LOADED_START + timedelta(seconds=86_400), "30SEC")
    first_edge = key.from_ts + timedelta(seconds=72_000)  # потолок глубины запроса 20 ч
    source = ScriptSource()
    source.answers[(key.from_ts, first_edge)] = candle_rows(
        key.from_ts, 3, timedelta(seconds=30), uid, "30SEC"
    )
    source.answers[(first_edge, key.to_ts)] = SourceFailure(_CANARY)
    report = load_history_range(app_session, key, source, "EXCHANGE")
    assert report.verdict == "LOAD_STOPPED_SOURCE"
    assert report.refusal_kind == "LOAD_REFUSAL_SOURCE"
    assert report.refusal_reason == "SourceFailure"
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FAILED_STATE
    assert checkpoint == first_edge
    assert error is not None
    assert "SourceFailure" in error
    assert _CANARY in error
    assert _candle_count(admin_connection, uid) == 3
    assert _beyond_checkpoint(admin_connection, uid, "30SEC", checkpoint) == 0

    # продолжение — с чекпойнта, а не с начала; журнал вызовов обязан совпасть с планом.
    resume = ScriptSource()
    resume.default = candle_rows(first_edge, 2, timedelta(seconds=30), uid, "30SEC")
    again = load_history_range(app_session, key, resume, "EXCHANGE")
    assert again.verdict == "LOAD_COMPLETED"
    assert [(call[3], call[4]) for call in resume.calls] == [(first_edge, key.to_ts)]
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FINISHED_STATE
    assert error is None
    assert checkpoint == key.to_ts
    assert _candle_count(admin_connection, uid) == 5
    assert _beyond_checkpoint(admin_connection, uid, "30SEC", checkpoint) == 0


def test_отвергнутый_ответ_не_пишет_ни_одного_ряда(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    uid = _uid()
    key = _key(uid, _LOADED_START, _LOADED_START + timedelta(days=2), "1DAY")
    source = ScriptSource()
    wrong = candle_rows(
        key.from_ts, 2, timedelta(days=1), f"{_UID_PREFIX}не-тот-инструмент", "1DAY"
    )
    source.default = wrong
    report = load_history_range(app_session, key, source, "EXCHANGE")
    assert report.verdict == "LOAD_STOPPED_ANSWER"
    assert report.refusal_reason == "LOAD_ANSWER_UID_MISMATCH"
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FAILED_STATE
    assert checkpoint is None
    assert error is not None
    assert "LOAD_ANSWER_UID_MISMATCH" in error
    assert _candle_count(admin_connection, uid) == 0
    assert _candle_count(admin_connection, f"{_UID_PREFIX}не-тот-инструмент") == 0


def test_ряд_вне_наведённого_месяца_останавливает_словом_партиции_а_не_тихой_потерей(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    uid = _uid()
    key = _key(uid, _NO_PARTITION_MOMENT, _NO_PARTITION_MOMENT + timedelta(days=2), "1DAY")
    source = ScriptSource()
    source.default = candle_rows(key.from_ts, 2, timedelta(days=1), uid, "1DAY")
    report = load_history_range(app_session, key, source, "EXCHANGE")
    assert report.verdict == "LOAD_STOPPED_WRITE"
    assert report.refusal_reason == CANDLE_WRITE_NO_PARTITION
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FAILED_STATE
    assert checkpoint is None
    assert error is not None
    assert CANDLE_WRITE_NO_PARTITION in error
    assert _candle_count(admin_connection, uid) == 0


def test_отказ_записи_в_середине_окна_откатывает_всё_окно_целиком(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Одно окно поперёк месячной границы: мая коснулись, а коммита окна нет вовсе.

    Диапазон 2017-05-20 … 2017-06-05 для `1DAY` — **одно** окно (глубина запроса `DAY` —
    2400 рядов), а месяц `201706` этим файлом не наводится: это эталонное состояние «окно
    партиций под диапазон не наведено» (`ADR-108` наводит окно, а не каждый будущий месяц),
    а не подделка ряда. Ряды мая записываются **в том же окне**, что и июньские, значит
    откат обязан снять и майскую половину: атомарность окна — «всё окно или ничего».
    """
    uid = _uid()
    start = datetime(2017, 5, 20, tzinfo=UTC)
    end = datetime(2017, 6, 5, tzinfo=UTC)
    key = _key(uid, start, end, "1DAY")
    source = ScriptSource()
    source.default = candle_rows(start, 16, timedelta(days=1), uid, "1DAY")
    report = load_history_range(app_session, key, source, "EXCHANGE")
    assert report.verdict == "LOAD_STOPPED_WRITE"
    assert report.refusal_reason == CANDLE_WRITE_NO_PARTITION
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FAILED_STATE
    assert (
        checkpoint is None
    ), "окно откатано целиком: чекпойнт не мог сдвинуться за ненаписанные ряды"
    # ряды мая НЕ были закоммичены: они того же окна, что и июньские, — атомарность окна
    # означает «всё окно или ничего», включая майскую половину.
    assert _candle_count(admin_connection, uid) == 0


def test_пустые_ответы_двигают_чекпойнт_к_концу_диапазона(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """TradingGate-окна законны: чекпойнт двигается и без рядов, `AC-market-data-02` не требует рядом."""
    uid = _uid()
    key = _key(uid, _LOADED_START, _LOADED_START + timedelta(seconds=86_400), "30SEC")
    source = ScriptSource()
    source.default = ()
    report = load_history_range(app_session, key, source, "EXCHANGE")
    assert report.verdict == "LOAD_COMPLETED"
    assert report.delivered_rows == 0
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FINISHED_STATE
    assert error is None
    assert checkpoint == key.to_ts
    assert _candle_count(admin_connection, uid) == 0


def test_строка_в_работе_после_остановки_видна_ролью_приложения_и_не_правится_чужой_галкой(
    app_session: Session,
    admin_connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """После остановки источника строка `failed` читается тем же сеансом приложения без откатa."""
    uid = _uid()
    key = _key(uid, _LOADED_START, _LOADED_START + timedelta(days=1), "1MIN")
    source = ScriptSource()
    source.default = SourceFailure(_CANARY)
    report = load_history_range(app_session, key, source, "EXCHANGE")
    assert report.verdict == "LOAD_STOPPED_SOURCE"
    state, checkpoint, error = _job_row(admin_connection, key)
    assert state == HISTORY_JOB_FAILED_STATE
    assert checkpoint is None
    direct = app_session.execute(
        text(
            "select state from history_jobs where uid = :uid"
            ' and "interval" = :interval and from_ts = :from_ts and to_ts = :to_ts'
        ),
        {
            "uid": uid,
            "interval": key.interval,
            "from_ts": key.from_ts,
            "to_ts": key.to_ts,
        },
    ).scalar()
    assert direct == HISTORY_JOB_FAILED_STATE
    assert direct != HISTORY_JOB_IN_PROGRESS_STATE
