"""Носитель строк `risk_limits` — оффлайн-половина: форма оператора, решения слоя, слова отказа.

Срез `R3` задачи `T-303` (`ADR-105` п. 4, п. 5, п. 7). База здесь подставная: проверяется **форма
оператора** и **решение слоя**, а не поведение PostgreSQL. Живой половины в этом срезе
нет и она не подменена: пробы на живой базе (pairing-охрана глазами базы, `42501` под ролью
приложения, имена ограничений из `23514`) названы остатком следующего среза — `ADR-105`
раздел «что осталось названной границей».

Что держат эти проверки:

- доставка ряда — ровно один `INSERT … ON CONFLICT (scope, ref_id, key) DO UPDATE SET`: ключом
  разрешения конфликта обязан быть натуральный ключ `§4.8`, а не суррогат `id`, иначе повтор
  доставки той же тройки породил бы второй ряд на один `scope`/`ref_id`/`key`, и приоритет
  `strategy` → `user` → `global` начал бы зависеть от порядка строк;
- `DO UPDATE`, а не `DO NOTHING`: `ADR-101` требует, чтобы повтор доставки **обновлял** тело
  (`upsert`), и осесть в строке старому значению — значит принять решение гейта по устаревшему
  разрешению; `SET` трогает только колонки тела `RISK_LIMIT_BODY_COLUMNS` и никогда — колонки
  тройки: правка ключа переложила бы строку на другое разрешение;
- вердикты различимы состояниями до/после: новой тройки — `INSERTED`, тело изменилось —
  `REPLACED`, тело совпало — `KEPT_EQUAL`; паре «вердикт одной операции + причина другой»
  отказывает конструктор отчёта;
- «оператор вернул не одну строку» и «строка пропала после записи» — отказ
  (`RISK_LIMIT_WRITE_COUNT_DIVERGED`, `RISK_LIMIT_TRIPLE_VANISHED`), а не вердикт; расхождение
  семетила тела с доставленным — `RISK_LIMIT_BODY_DIVERGED` (оба счёта: перечитка с
  `populate_existing` независима от карты идентичности);
- снятие ряда различает «снято» и «не было» **двумя** счётами (`rowcount` `RETURNING` и
  перечитка тройки), и расхождение счётцев — отказ, а не молчаливый вердикт «снято»;
- пачка проходит слой целиком или не проходит вовсе: пустая пачка, ряд без автора, ряд без
  момента и ряд вне коридора `§6.5` называются **до** первого обращения к базе;
- разбор отказа базы различает гонку одной тройки (`RISK_LIMIT_ROW_DUPLICATE_RACE`), знакомую
  охрану (`RISK_LIMIT_CONSTRAINT_VIOLATION` с именем из диагностики), чужую охрану
  (`RISK_LIMIT_CONSTRAINT_UNRECOGNIZED` с кодом состояния) и неконстрактовый отказ
  (`RISK_LIMIT_WRITE_FAILED`) — подстановки чужого слова нет;
- чтение собирает ряды **конструктором слоя**: испорченная строка базы называется словом слоя,
  а не уезжает в решение; перечень и `count(*)` сходятся двумя независимыми счётами, расхождение
  — `RISK_LIMIT_READ_COUNT_DIVERGED` («разрешение прочитано неполностью»);
- значения разрешений собирает `resolve_limits` того же слоя — второй грамматики приоритета нет;
- закрытые перечни слов: каждое слово обязано встречаться в исходнике носителя вне своей
  строки определения (снятая ветвь отказа красит контракт), перечни собственных и
  переиспользованных слоем слов не пересекаются, пара «вердикт ↔ причина» замкнута;
- слой не исполняет DDL, не управляет транзактом и не делает `commit`/`flush` (разбор дерева
  исходника носителя): решение о границе транзакта — за вызывающим контуром.
"""

from __future__ import annotations

import ast
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import Insert
from sqlalchemy.sql.elements import ClauseElement

from packages.risk_gate.limits import (
    LIMIT_ROW_ABOVE_CEILING,
    LIMIT_ROW_OUT_OF_RANGE,
    RISK_ROW_LIMIT_DUPLICATE,
    RISK_ROW_LIMIT_KEY_UNKNOWN,
    RISK_ROW_LIMIT_UNIT_MISMATCH,
    LimitRow,
)
from packages.risk_gate.model import RISK_ROW_EVENT_SCOPE_UNKNOWN, RiskDataError
from packages.storage import risk_limit_store as carrier
from packages.storage.models import (
    RISK_LIMIT_KEY_CHECK_NAME,
    RISK_LIMIT_PAIRING_CHECK_NAME,
    RISK_LIMIT_SCOPE_CHECK_NAME,
    RISK_LIMIT_UNIQUE_KEY_NAME,
    RiskLimitRecord,
)
from packages.storage.risk_limit_store import (
    RISK_LIMIT_ABSENT_CAUSE,
    RISK_LIMIT_BODY_COLUMNS,
    RISK_LIMIT_CONSTRAINT_UNRECOGNIZED,
    RISK_LIMIT_CONSTRAINT_VIOLATION,
    RISK_LIMIT_INSERTED_CAUSE,
    RISK_LIMIT_KEPT_CAUSE,
    RISK_LIMIT_KEY_COLUMNS,
    RISK_LIMIT_REMOVED_CAUSE,
    RISK_LIMIT_REPLACED_CAUSE,
    RISK_LIMIT_ROW_ABSENT,
    RISK_LIMIT_ROW_DUPLICATE_RACE,
    RISK_LIMIT_ROW_INSERTED,
    RISK_LIMIT_ROW_KEPT_EQUAL,
    RISK_LIMIT_ROW_REMOVED,
    RISK_LIMIT_ROW_REPLACED,
    RISK_LIMIT_WRITE_COUNT_DIVERGED,
    RiskLimitDataError,
    RiskLimitDeleteReport,
    RiskLimitSetupError,
    RiskLimitWriteReport,
)

#: Моменты этого файла: далёкое прошлое, чтобы живые строки с ними не пересекались.
STAMP: Final = datetime(2017, 3, 20, 12, 0, tzinfo=UTC)
ACTOR: Final = "operator-ci-t303"

_DIALECT: Final = create_engine("postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot").dialect

CARRIER_SOURCE: Final = Path(carrier.__file__).read_text(encoding="utf-8")
_TREE: Final = ast.parse(CARRIER_SOURCE)


def as_session(подмена: object) -> Session:
    """Подмена сеанса передаётся носителю как `Session`: тип держит границу, а не заглушку.

    `cast`, а не подавление типов комментарием: подавление добавилось бы в реестр подавлений
    проекта (`scripts/count_suppressions.py`, база 19), а `cast` остаётся видимым утверждением
    в одном месте файла — тот же приём, что `as_session` в `tests/unit/test_history_jobs_store.py`.
    """
    return cast("Session", подмена)


# --- эталонный ряд -------------------------------------------------------------------------------


def row(
    key: str = "dedup_window_s",
    value: str = "5",
    *,
    scope: str = "global",
    ref_id: str | None = None,
    min_ok: str | None = "0",
    max_ok: str | None = "60",
    updated_by: str | None = ACTOR,
    updated_at: datetime | None = STAMP,
) -> LimitRow:
    return LimitRow(
        key=key,
        value=Decimal(value),
        scope=scope,
        ref_id=ref_id,
        unit=unit_of(key),
        min_ok=Decimal(min_ok) if min_ok is not None else None,
        max_ok=Decimal(max_ok) if max_ok is not None else None,
        updated_by=updated_by,
        updated_at=updated_at,
    )


def unit_of(key: str) -> str:
    from packages.risk_gate.limits import RISK_LIMIT_SPECS

    return RISK_LIMIT_SPECS[key].unit


def record(
    src: LimitRow,
    *,
    value: Decimal | None = None,
    updated_at: datetime | None = None,
) -> RiskLimitRecord:
    """Строка таблицы по ряду: перечитка обязана отвечать тем, что реально лежит."""
    return RiskLimitRecord(
        id=uuid.uuid4(),
        scope=src.scope,
        ref_id=src.ref_id,
        key=src.key,
        value=src.value if value is None else value,
        unit=src.unit,
        min_ok=src.min_ok,
        max_ok=src.max_ok,
        updated_by=src.updated_by,
        updated_at=src.updated_at if updated_at is None else updated_at,
    )


# --- подставная база -------------------------------------------------------------------------------


class _OrigError(Exception):
    """Диагностика psycopg: код состояния, сообщение и имя ограничения — как у живого отказа."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(message_default=message, constraint_name=constraint)


def db_error(sqlstate: str, message: str, constraint: str = "") -> DatabaseError:
    return DatabaseError("write risk_limits", {}, _OrigError(sqlstate, message, constraint))


class _Result:
    """Ответ `execute`: набор идентификаторов, прочитанная запись, набор или счётчик."""

    def __init__(
        self,
        *,
        ids: tuple[Any, ...] = (),
        record: RiskLimitRecord | None = None,
        records: tuple[RiskLimitRecord, ...] = (),
        count: int | None = None,
    ) -> None:
        self._ids = ids
        self._record = record
        self._records = records
        self._count = count

    def unique(self) -> _Result:
        return self

    def scalars(self) -> _Result:
        return self

    def all(self) -> list[Any]:
        if self._ids:
            return list(self._ids)
        return list(self._records)

    def scalar_one_or_none(self) -> RiskLimitRecord | None:
        return self._record

    def scalar_one(self) -> int:
        assert self._count is not None, "ответ не счётчик"
        return self._count


class _ScriptedSession:
    """Сеанс по скрипту: каждый `execute` берёт следующий ответ; порядок вызовов — часть пробы.

    Порядок ответов **и** есть проверка: носитель обязан сделать счёт до, оператор и счёт после
    ровно в этом порядке, а «прочитал то, что сам записал» неотличимо от независимой сверки без
    отдельного ответа скрипта.
    """

    def __init__(self, script: tuple[_Result | DatabaseError, ...]) -> None:
        self._script = list(script)
        self.statements: list[Any] = []

    def execute(self, statement: ClauseElement, *_args: object, **_kwargs: object) -> _Result:
        self.statements.append(statement)
        if not self._script:
            raise AssertionError("носитель сделал лишний вызов к базе")
        answer = self._script.pop(0)
        if isinstance(answer, DatabaseError):
            raise answer
        return answer

    def finished(self) -> bool:
        return not self._script


def run(statement: Insert) -> str:
    """SQL оператора под прогон — тот же текст, что увидит исполнитель (`ADR-098` п. 12)."""
    return str(statement.compile(dialect=_DIALECT, compile_kwargs={"literal_binds": True}))


class _MutatingOperatorResult(_Result):
    """Оператор, который правит **тот же** объект записи (`ADR-105` п. 5.1).

    Перечитка с `populate_existing` после `upsert` обновляет запись из identity map, а не
    создаёт вторую: живая база отвечает именно так, и проба обязана это воспроизвести,
    иначе «счёт до» переживёт оператора молча (находка живого прогона `T-303` `R4`).
    """

    def __init__(
        self, *, ids: tuple[Any, ...], stored: RiskLimitRecord, delivered: RiskLimitRecord
    ) -> None:
        super().__init__(ids=ids)
        self._stored = stored
        self._delivered = delivered

    def scalars(self) -> _Result:
        for column in RISK_LIMIT_BODY_COLUMNS:
            setattr(self._stored, column, getattr(self._delivered, column))
        return super().scalars()


# --- форма оператора -------------------------------------------------------------------------------


def test_доставка_это_on_conflict_по_тройке_и_do_update() -> None:
    statement = carrier.build_upsert_statement(row())
    sql = run(statement)
    assert "ON CONFLICT (scope, ref_id, key) DO UPDATE SET" in sql, sql
    assert "DO NOTHING" not in sql, "повтор доставки обязан обновлять тело (ADR-101)"
    # ключевые колонки не правятся: SET перечисляет только тело
    set_part = sql.split("DO UPDATE SET", 1)[1].split(" RETURNING", 1)[0]
    for column in RISK_LIMIT_KEY_COLUMNS:
        assert f"{column} = " not in set_part, f"ключевая колонка {column} правится SET-ом"
    for column in RISK_LIMIT_BODY_COLUMNS:
        assert f"{column} = " in set_part, f"колонок тела {column} в SET нет"


def test_ключ_конфликта_и_set_строятся_из_одного_места() -> None:
    """Тройка и тело берутся из кортежей носителя: второго перечня колонок нет намеренно."""
    sql = run(carrier.build_upsert_statement(row()))
    conflict = "(" + ", ".join(RISK_LIMIT_KEY_COLUMNS) + ")"
    assert f"ON CONFLICT {conflict} DO UPDATE SET" in sql, sql
    set_part = sql.split("DO UPDATE SET", 1)[1].split(" RETURNING", 1)[0]
    listed = {part.split("=")[0].strip().strip('"') for part in set_part.split(",")}
    assert listed == set(RISK_LIMIT_BODY_COLUMNS), sorted(listed)


def test_оператор_обязан_вернуть_идентификатор_строки() -> None:
    statement = carrier.build_upsert_statement(row()).returning(RiskLimitRecord.id)
    sql = run(statement)
    assert sql.rstrip().endswith("RETURNING risk_limits.id"), sql


# --- исходы записи -------------------------------------------------------------------------------


def test_новая_тройка_вставляется_отчёт_называет_это() -> None:
    src = row()
    session = _ScriptedSession(
        (_Result(), _Result(ids=(uuid.uuid4(),)), _Result(record=record(src)))
    )
    report = carrier.write_limit_row(as_session(session), src)
    assert report.verdict == RISK_LIMIT_ROW_INSERTED
    assert report.cause == RISK_LIMIT_INSERTED_CAUSE
    assert report.pre_existing is False
    assert report.body_equal is False
    assert report.rowcount == 1
    assert session.finished()


def test_повтор_той_же_тройки_с_тем_же_телом_не_плодит_дублей_и_называется_сохранено() -> None:
    src = row()
    delivered = record(src)
    session = _ScriptedSession(
        (
            _Result(record=delivered),
            _Result(ids=(delivered.id,)),
            _Result(record=delivered),
        )
    )
    report = carrier.write_limit_row(as_session(session), src)
    assert report.verdict == RISK_LIMIT_ROW_KEPT_EQUAL
    assert report.cause == RISK_LIMIT_KEPT_CAUSE
    assert report.pre_existing is True
    assert report.body_equal is True


def test_изменённое_тело_заменяется_а_не_добавляется() -> None:
    src = row(value="30")
    stored = record(row(value="5"))
    session = _ScriptedSession(
        (
            _Result(record=stored),
            _Result(ids=(stored.id,)),
            _Result(record=record(src)),
        )
    )
    report = carrier.write_limit_row(as_session(session), src)
    assert report.verdict == RISK_LIMIT_ROW_REPLACED
    assert report.cause == RISK_LIMIT_REPLACED_CAUSE
    assert report.body_equal is False


def test_счёт_до_снимается_значениями_а_не_объектом_записи() -> None:
    """Живая находка `T-303` `R4`: «счёт до» обязан пережить оператора.

    Прежняя проба замены подавала два **разных** объекта, и объект «до» оставался со старым
    телом. Живая база перечитывает ряд в ту же запись (`populate_existing`), и если
    носитель держит объект, а не значения, замена называется «тело совпало», а база при этом
    хранит новое значение — то есть исход доставки был бы назван неверно.
    """
    src = row(value="30")
    stored = record(row(value="5"))
    delivered = record(src)
    session = _ScriptedSession(
        (
            _Result(record=stored),
            _MutatingOperatorResult(ids=(stored.id,), stored=stored, delivered=delivered),
            _Result(record=stored),
        )
    )
    report = carrier.write_limit_row(as_session(session), src)
    assert report.verdict == RISK_LIMIT_ROW_REPLACED, (
        "замена названа «сохранено»: счёт до держится объектом записи, который "
        "populate_existing обновляет после оператора (ADR-105 п. 5.1)"
    )
    assert report.cause == RISK_LIMIT_REPLACED_CAUSE
    assert report.body_equal is False, "счёт тела повтора обязан считаться по значениям «до»"
    assert report.pre_existing is True
    assert session.finished()


def test_строка_пропала_между_оператором_и_перечиткой_это_отказ_а_не_вердикт() -> None:
    src = row()
    session = _ScriptedSession((_Result(), _Result(ids=(uuid.uuid4(),)), _Result()))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), src)
    assert carrier.RISK_LIMIT_TRIPLE_VANISHED in str(поймано.value)


def test_тело_после_записи_разошлось_с_доставленным_отказ_с_обоими_счетами() -> None:
    src = row(value="5")
    session = _ScriptedSession(
        (
            _Result(),
            _Result(ids=(uuid.uuid4(),)),
            _Result(record=record(src, value=Decimal("7"))),
        )
    )
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), src)
    text = str(поймано.value)
    assert carrier.RISK_LIMIT_BODY_DIVERGED in text
    assert "5" in text
    assert "7" in text, "отказ обязан назвать оба счёта"


@pytest.mark.parametrize(
    "ids",
    [(), (uuid.uuid4(), uuid.uuid4())],
    ids=["оператор вернул ноль строк", "оператор вернул две строки"],
)
def test_число_строк_оператора_не_единица_отказ_счисления(ids: tuple[Any, ...]) -> None:
    src = row()
    session = _ScriptedSession((_Result(), _Result(ids=ids)))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), src)
    assert RISK_LIMIT_WRITE_COUNT_DIVERGED in str(поймано.value)
    assert session.finished(), "лишнего перечитывания при отказе счисления быть не должно"


# --- снятие ряда -------------------------------------------------------------------------------


def test_снятие_существующего_ряда_называется_снято_двумя_счетами() -> None:
    session = _ScriptedSession((_Result(ids=(uuid.uuid4(),)), _Result()))
    report = carrier.delete_limit_row(
        as_session(session), scope="global", ref_id=None, key="dedup_window_s"
    )
    assert report.verdict == RISK_LIMIT_ROW_REMOVED
    assert report.cause == RISK_LIMIT_REMOVED_CAUSE
    assert report.rowcount == 1
    assert session.finished()


def test_снятие_несуществующего_отличается_от_снятия() -> None:
    session = _ScriptedSession((_Result(), _Result()))
    report = carrier.delete_limit_row(
        as_session(session), scope="global", ref_id=None, key="dedup_window_s"
    )
    assert report.verdict == RISK_LIMIT_ROW_ABSENT
    assert report.cause == RISK_LIMIT_ABSENT_CAUSE
    assert report.rowcount == 0


def test_ряд_вернулся_после_удаления_счетцы_расходятся_отказ() -> None:
    """`rowcount` без перечитки неотличим от «строку вернул сосед» — расхождение краснеет."""
    src = row()
    session = _ScriptedSession((_Result(ids=(uuid.uuid4(),)), _Result(record=record(src))))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.delete_limit_row(
            as_session(session), scope="global", ref_id=None, key="dedup_window_s"
        )
    assert RISK_LIMIT_WRITE_COUNT_DIVERGED in str(поймано.value)


def test_удаление_назвало_ноль_а_строка_есть_тот_же_отказ_в_обратную_сторону() -> None:
    src = row()
    session = _ScriptedSession((_Result(), _Result(record=record(src))))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.delete_limit_row(
            as_session(session), scope="global", ref_id=None, key="dedup_window_s"
        )
    assert RISK_LIMIT_WRITE_COUNT_DIVERGED in str(поймано.value)


# --- предпроверки пачки -------------------------------------------------------------------------------


def test_пустая_пачка_отказывает_до_обращения_к_базе() -> None:
    session = _ScriptedSession(())
    with pytest.raises(RiskLimitSetupError) as поймано:
        carrier.write_limit_rows(as_session(session), ())
    assert carrier.RISK_LIMIT_BATCH_EMPTY in str(поймано.value)


def test_ряд_без_автора_и_ряд_без_момента_названы_до_perвого_select() -> None:
    for broken, word in [
        (row(updated_by=None), carrier.RISK_LIMIT_ROW_MISSING_ACTOR),
        (row(updated_at=None), carrier.RISK_LIMIT_ROW_MISSING_MOMENT),
    ]:
        session = _ScriptedSession(())
        with pytest.raises(RiskLimitDataError) as поймано:
            carrier.write_limit_rows(as_session(session), (broken,))
        assert word in str(поймано.value)
        assert session.statements == [], "предпроверка обязана идти до базы"


def test_ряд_вне_коридора_называется_словом_слоя_а_не_своим() -> None:
    """Обе половины коридора `§6.5` называются **двумя** словами слоя (`ADR-101`)."""
    for bad, word in [
        (
            row(key="daily_loss_limit_pct", value="9", min_ok="1", max_ok="5"),
            LIMIT_ROW_ABOVE_CEILING,
        ),
        (
            row(key="max_position_pct", value="0.5", min_ok="1", max_ok="10"),
            LIMIT_ROW_OUT_OF_RANGE,
        ),
    ]:
        session = _ScriptedSession(())
        with pytest.raises(RiskLimitDataError) as поймано:
            carrier.write_limit_rows(as_session(session), (bad,))
        assert word in str(поймано.value)
        assert session.statements == []


def test_глобальный_ряд_с_ref_id_отказывает_словом_носителя() -> None:
    """Слой не ждёт `ck_risk_limits_ref_id_pairing`: отказ называется до записи."""
    broken = row(scope="global", ref_id="42")
    session = _ScriptedSession(())
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_rows(as_session(session), (broken,))
    assert carrier.RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL in str(поймано.value)
    assert RISK_LIMIT_PAIRING_CHECK_NAME in str(поймано.value), "отказ обязан упомянуть охрану базы"


def test_снятие_по_неполной_или_чужой_тройке_отказывает_до_базы() -> None:
    cases: list[tuple[dict[str, Any], str]] = [
        (
            {"scope": "cosmic", "ref_id": None, "key": "dedup_window_s"},
            RISK_ROW_EVENT_SCOPE_UNKNOWN,
        ),
        ({"scope": "global", "ref_id": None, "key": "  "}, carrier.RISK_LIMIT_TRIPLE_BLANK),
        (
            {"scope": "strategy", "ref_id": None, "key": "dedup_window_s"},
            carrier.RISK_LIMIT_TRIPLE_BLANK,
        ),
        (
            {"scope": "strategy", "ref_id": "   ", "key": "dedup_window_s"},
            carrier.RISK_LIMIT_TRIPLE_BLANK,
        ),
        (
            {"scope": "global", "ref_id": "42", "key": "dedup_window_s"},
            carrier.RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL,
        ),
    ]
    for kwargs, word in cases:
        session = _ScriptedSession(())
        with pytest.raises((RiskLimitSetupError, RiskLimitDataError)) as поймано:
            carrier.delete_limit_row(as_session(session), **kwargs)
        assert word in str(поймано.value)
        assert session.statements == []


def test_пара_двух_одинаковых_троек_в_пачке_называется_словом_слоя() -> None:
    """Детектор повтора тройки — один (`resolve_limits`, `RISK_ROW_LIMIT_DUPLICATE`)."""
    session = _ScriptedSession(())
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_rows(as_session(session), (row(), row()))
    assert RISK_ROW_LIMIT_DUPLICATE in str(поймано.value)
    assert session.statements == []


# --- разбор отказа базы -------------------------------------------------------------------------------


def test_гонка_одной_тройки_называется_своим_словом_и_именем_охраны() -> None:
    src = row()
    session = _ScriptedSession(
        (_Result(), db_error("23505", "duplicate key value", RISK_LIMIT_UNIQUE_KEY_NAME))
    )
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), src)
    text = str(поймано.value)
    assert RISK_LIMIT_ROW_DUPLICATE_RACE in text
    assert RISK_LIMIT_UNIQUE_KEY_NAME in text


def test_знакомая_охрана_называется_violation_с_именем_из_диагностики() -> None:
    src = row()
    session = _ScriptedSession(
        (_Result(), db_error("23514", "violates check constraint", RISK_LIMIT_SCOPE_CHECK_NAME))
    )
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), src)
    text = str(поймано.value)
    assert RISK_LIMIT_CONSTRAINT_VIOLATION in text
    assert RISK_LIMIT_SCOPE_CHECK_NAME in text
    assert RISK_LIMIT_CONSTRAINT_UNRECOGNIZED not in text, "чужое слово не подставляется"


def test_чужое_имя_охраны_не_подставляется_под_знакомое_и_называет_код() -> None:
    src = row()
    session = _ScriptedSession(
        (_Result(), db_error("23514", "violates", "ck_чего_то_совсем_другого"))
    )
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), src)
    text = str(поймано.value)
    assert RISK_LIMIT_CONSTRAINT_UNRECOGNIZED in text
    assert "код 23514" in text


def test_неконстрактовый_отказ_называется_write_failed_а_не_violation() -> None:
    src = row()
    session = _ScriptedSession((_Result(), db_error("42501", "insufficient privilege")))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), src)
    text = str(поймано.value)
    assert carrier.RISK_LIMIT_WRITE_FAILED in text
    assert RISK_LIMIT_CONSTRAINT_VIOLATION not in text
    assert RISK_LIMIT_CONSTRAINT_UNRECOGNIZED not in text


# --- чтение -------------------------------------------------------------------------------


def test_отказ_базы_при_счёте_до_называется_чтением_а_не_вердиктом() -> None:
    """Счёт до — тоже обращение к базе, и его отказ обязан быть назван чтением.

    Без ветви разбора (находка матрицы подмен `R012`, `ADR-105` п. 15.8) носитель продолжил бы
    работу со «строки нет»: ряд, который уже существовал, докладывался бы «вставлен», а
    оборванный канал прятался бы за вердиктом записи.
    """
    session = _ScriptedSession((db_error("57014", "канал оборвался"),))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.write_limit_row(as_session(session), row())
    текст = str(поймано.value)
    assert carrier.RISK_LIMIT_WRITE_FAILED in текст
    assert "чтение ряда" in текст, "отказ обязан назвать счёт до, а не вердикт записи"
    assert "до/после записи" in текст, "отказ обязан назвать место чтения"
    assert session.finished(), "носитель обязан остановиться на отказе чтения"


def test_отказ_базы_при_снятии_ряда_называется_снятием_а_не_отсутствием() -> None:
    """`DELETE` по предикату тройки: отказ канала — отказ, а не вердикт «ряда не было».

    Находка матрицы подмен `R017`: снятая ветвь оставляла `result` несвязанным, и второй счёт
    (перечитка тройки) не отвечал бы на вопрос «что стало с рядом».
    """
    session = _ScriptedSession((db_error("57014", "канал оборвался"),))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.delete_limit_row(
            as_session(session), scope="global", ref_id=None, key="dedup_window_s"
        )
    текст = str(поймано.value)
    assert carrier.RISK_LIMIT_WRITE_FAILED in текст
    assert "снятие ряда" in текст, "отказ обязан назвать глагол снятия, а не вердикт отсутствия"


def test_чтение_собирает_ряды_конструктором_слоя_испорченная_строка_названа() -> None:
    """Кривая строка базы не уезжает в решение: `LimitRow` — единственная точка валидности."""
    broken = RiskLimitRecord(
        id=uuid.uuid4(),
        scope="global",
        ref_id=None,
        key="dedup_window_s",
        value=Decimal("5"),
        unit=" свет ",
        min_ok=None,
        max_ok=None,
        updated_by=ACTOR,
        updated_at=STAMP,
    )
    session = _ScriptedSession((_Result(records=(broken,)),))
    with pytest.raises(RiskDataError) as поймано:
        carrier.read_limit_rows(as_session(session))
    assert RISK_ROW_LIMIT_UNIT_MISMATCH in str(поймано.value)


def test_чтение_не_знакомого_ключа_названо_словом_слоя() -> None:
    broken = RiskLimitRecord(
        id=uuid.uuid4(),
        scope="global",
        ref_id=None,
        key="made_up_key",
        value=Decimal("5"),
        unit="seconds",
        min_ok=None,
        max_ok=None,
        updated_by=ACTOR,
        updated_at=STAMP,
    )
    session = _ScriptedSession((_Result(records=(broken,)),))
    with pytest.raises(RiskDataError) as поймано:
        carrier.read_limit_rows(as_session(session))
    assert RISK_ROW_LIMIT_KEY_UNKNOWN in str(поймано.value)


def test_отказ_чтения_называется_read_failed() -> None:
    session = _ScriptedSession((db_error("42501", "insufficient privilege"),))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.read_limit_rows(as_session(session))
    assert carrier.RISK_LIMIT_READ_FAILED in str(поймано.value)


def test_разрешенные_значения_собираются_двумя_счетами_и_приоритет_одного_носителя() -> None:
    strategy = row(
        key="max_position_pct",
        value="8",
        scope="strategy",
        ref_id="instance-1",
        min_ok="1",
        max_ok="10",
    )
    user = row(
        key="max_position_pct",
        value="6",
        scope="user",
        ref_id="owner-1",
        min_ok="1",
        max_ok="10",
    )
    global_row = row(
        key="max_position_pct",
        value="5",
        scope="global",
        ref_id=None,
        min_ok="1",
        max_ok="10",
    )
    session = _ScriptedSession(
        (
            _Result(records=(record(strategy), record(user), record(global_row))),
            _Result(count=3),
        )
    )
    report = carrier.read_effective_limits(as_session(session))
    assert report.row_count == 3
    assert report.total_count == 3
    assert report.effective.value_of("max_position_pct") == Decimal(
        "8"
    ), "приоритет strategy → user → global обязан держаться resolve_limits"


def test_список_и_счетчик_разошлись_разрешение_прочитано_неполностью() -> None:
    src = row()
    session = _ScriptedSession((_Result(records=(record(src),)), _Result(count=2)))
    with pytest.raises(RiskLimitDataError) as поймано:
        carrier.read_effective_limits(as_session(session))
    assert carrier.RISK_LIMIT_READ_COUNT_DIVERGED in str(поймано.value)


def test_пустой_перечень_законен_и_отличается_от_отказа() -> None:
    session = _ScriptedSession((_Result(records=()), _Result(count=0)))
    report = carrier.read_effective_limits(as_session(session))
    assert report.row_count == 0
    assert report.total_count == 0
    # «разрешений нет» — это пустой набор, а не отказ: базовые значения берёт слой
    assert report.effective.value_of("dedup_window_s") == Decimal("5")


# --- отчёты: вердикт и причина замкнуты -------------------------------------------------------------------------------


def test_отчет_записи_не_примет_чужой_вердикт_или_чужую_причину() -> None:
    with pytest.raises(RiskLimitDataError) as вердикт:
        RiskLimitWriteReport(
            verdict="RISK_LIMIT_ROW_REMOVED",
            cause=RISK_LIMIT_REMOVED_CAUSE,
            scope="global",
            ref_id=None,
            key="dedup_window_s",
            rowcount=1,
            pre_existing=False,
            body_equal=False,
        )
    assert carrier.RISK_LIMIT_REPORT_VERDICT_UNKNOWN in str(вердикт.value)
    with pytest.raises(RiskLimitDataError) as причина:
        RiskLimitWriteReport(
            verdict=RISK_LIMIT_ROW_INSERTED,
            cause=RISK_LIMIT_REPLACED_CAUSE,
            scope="global",
            ref_id=None,
            key="dedup_window_s",
            rowcount=1,
            pre_existing=False,
            body_equal=False,
        )
    assert carrier.RISK_LIMIT_REPORT_CAUSE_UNKNOWN in str(причина.value)


def test_отчет_снятия_не_примет_вердикт_записи() -> None:
    with pytest.raises(RiskLimitDataError) as поймано:
        RiskLimitDeleteReport(
            verdict=RISK_LIMIT_ROW_INSERTED,
            cause=RISK_LIMIT_INSERTED_CAUSE,
            scope="global",
            ref_id=None,
            key="dedup_window_s",
            rowcount=1,
        )
    assert carrier.RISK_LIMIT_REPORT_VERDICT_UNKNOWN in str(поймано.value)


def test_таблица_вердикт_причина_замкнута_на_обоих_наборах_вердиктов() -> None:
    assert set(carrier.RISK_LIMIT_VERDICT_CAUSES) == set(
        carrier.RISK_LIMIT_WRITE_VERDICTS + carrier.RISK_LIMIT_DELETE_VERDICTS
    )
    for verdict, causes in carrier.RISK_LIMIT_VERDICT_CAUSES.items():
        assert causes, f"у вердикта {verdict} нет ни одной законной причины"


# --- закрытые перечни слов -------------------------------------------------------------------------------


def _слова_выставленные_ветвью(tree: ast.Module, prefixes: tuple[str, ...]) -> set[str]:
    """Имена слов отказа, которые носитель реально выставляет: `raise`, `return`, аргумент вызова.

    Подсчёт вхождений в текст файла для этой цели не годится (`ADR-105` раздел 14 п. 2):
    объявление константы и запись в закрытый перечень уже дают два вхождения, поэтому
    объявленное, но никем не выставляемое слово оставалось зелёным.
    """
    выставлено: set[str] = set()
    for node in ast.walk(tree):
        корни: list[ast.expr] = []
        if isinstance(node, ast.Raise) and node.exc is not None:
            корни = [node.exc]
        elif isinstance(node, ast.Return) and node.value is not None:
            корни = [node.value]
        elif isinstance(node, ast.Call):
            корни = [*node.args, *(kw.value for kw in node.keywords)]
        for корень in корни:
            for inner in ast.walk(корень):
                if isinstance(inner, ast.Name) and inner.id.startswith(prefixes):
                    выставлено.add(inner.id)
    return выставлено


def test_каждое_слово_отказа_равняется_своему_имени_и_выставлено_ветвью() -> None:
    """Свои слова: значение равняется имени (приём `ADR-099`) и выставлено хотя бы одной ветвью.

    Переиспользованные слоем слова проверяются в носителе только на упоминание в закрытом
    перечне: их выставляют ветви `resolve_limits`/`RiskEventRow`, а не этот носитель.
    """
    выставлено = _слова_выставленные_ветвью(_TREE, ("RISK_LIMIT_", "RISK_ROW_", "LIMIT_ROW_"))
    for word in carrier.RISK_LIMIT_WRITE_REFUSALS:
        assert word == word.upper(), word
        assert word in выставлено, f"слово {word} объявлено, но ни одной ветвью не выставлено"
    # слова, которые выставляет не этот носитель, а `resolve_limits`: в отказ они попадают
    # значением `note.verdict`, и каждый такой случай стоит отдельной поведенческой пробой
    # (`test_пара_двух_одинаковых_троек_в_пачке_называется_словом_слоя`,
    # `test_ряд_вне_коридора_...`). Отдельным словом, а не молчанием.
    переиспользованные = {
        RISK_ROW_LIMIT_DUPLICATE,
        LIMIT_ROW_OUT_OF_RANGE,
        LIMIT_ROW_ABOVE_CEILING,
    }
    assert set(carrier.RISK_LIMIT_REFUSALS) - выставлено == переиспользованные, (
        f"перечень слов без собственной ветви разошёлся: "
        f"{sorted(set(carrier.RISK_LIMIT_REFUSALS) - выставлено)}"
    )
    layer_names = {
        "RISK_ROW_LIMIT_DUPLICATE",
        "LIMIT_ROW_OUT_OF_RANGE",
        "LIMIT_ROW_ABOVE_CEILING",
        "RISK_ROW_EVENT_SCOPE_UNKNOWN",
    }
    for name in layer_names:
        assert name in CARRIER_SOURCE, f"слоем переиспользованное слово {name} не названо перечнем"
    assert set(carrier.RISK_LIMIT_LAYER_REFUSALS) == {
        RISK_ROW_LIMIT_DUPLICATE,
        LIMIT_ROW_OUT_OF_RANGE,
        LIMIT_ROW_ABOVE_CEILING,
        RISK_ROW_EVENT_SCOPE_UNKNOWN,
    }


def test_свои_и_переиспользованные_слоем_слова_не_пересекаются() -> None:
    """Находка `ADR-098` п. 15: подмена не должна прятаться за чужим словом."""
    assert not set(carrier.RISK_LIMIT_WRITE_REFUSALS) & set(carrier.RISK_LIMIT_LAYER_REFUSALS)
    assert set(carrier.RISK_LIMIT_REFUSALS) == set(carrier.RISK_LIMIT_WRITE_REFUSALS) | set(
        carrier.RISK_LIMIT_LAYER_REFUSALS
    )
    assert len(carrier.RISK_LIMIT_REFUSALS) == len(set(carrier.RISK_LIMIT_REFUSALS))


def test_охраны_базы_знакомые_носителю_это_имена_из_модели() -> None:
    assert (
        frozenset(
            {
                RISK_LIMIT_UNIQUE_KEY_NAME,
                RISK_LIMIT_SCOPE_CHECK_NAME,
                RISK_LIMIT_PAIRING_CHECK_NAME,
                RISK_LIMIT_KEY_CHECK_NAME,
            }
        )
        == carrier.RISK_LIMIT_GUARD_NAMES
    )


# --- чистота слоя -------------------------------------------------------------------------------


def test_носитель_не_управляет_транзактом_не_делает_ddl_и_не_берет_время_сам() -> None:
    forbidden_calls = {"commit", "flush", "now", "utcnow", "today"}
    for node in ast.walk(_TREE):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in forbidden_calls:
                raise AssertionError(f"носитель вызывает запрещённый метод {func.attr}")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            head = node.value.strip().upper()
            assert not head.startswith(
                (
                    "CREATE ",
                    "ALTER ",
                    "DROP ",
                    "GRANT ",
                    "REVOKE ",
                    "INSERT INTO",
                    "UPDATE ",
                    "DELETE FROM",
                )
            ), f"носитель содержит SQL-оператор {head[:24]!r}"


def test_носитель_не_импортирует_посторонних_и_не_читает_секреты() -> None:
    allowed_top = {
        "from __future__ import annotations",
        "ast",
        "collections.abc",
        "dataclasses",
        "datetime",
        "decimal",
        "typing",
        "sqlalchemy",
        "sqlalchemy.dialects.postgresql",
        "sqlalchemy.exc",
        "sqlalchemy.orm",
        "sqlalchemy.sql.expression",
        "packages.risk_gate.limits",
        "packages.risk_gate.model",
        "packages.storage.models",
    }
    imports: set[str] = set()
    for node in ast.walk(_TREE):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.level == 0
            and node.module != "__future__"
        ):
            imports.add(node.module)
    outside = {
        module
        for module in imports
        if module.split(".")[0] not in {"sqlalchemy", "packages"}
        and module not in allowed_top
        and not module.startswith("collections")
        and module not in {"ast", "dataclasses", "datetime", "decimal", "typing"}
    }
    assert not outside, f"носитель тянет посторонние импорты: {sorted(outside)}"


def test_предикат_тройки_одна_точка_на_три_оператора_и_чтение() -> None:
    """Обращения к колонкам тройки модели — ровно в одном построителе предиката.

    Второй предикат разъехался бы молча: конфликт разрешался бы по одному ключу, а правился
    ряд по другому. Ровно три обращения — по колонке — и всё.
    """
    hits: list[tuple[str, str]] = []
    for node in ast.walk(_TREE):
        if (
            isinstance(node, ast.Attribute)
            and node.attr in RISK_LIMIT_KEY_COLUMNS
            and isinstance(node.value, ast.Name)
            and node.value.id == "RiskLimitRecord"
        ):
            hits.append((node.value.id, node.attr))
    assert (
        len(hits) == 3
    ), f"обращений к колонкам тройки {len(hits)}, ожидалось 3 в одном предикате: {hits}"
