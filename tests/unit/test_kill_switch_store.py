"""Оффлайн-половина носителя единственного ряда рубильника (`ADR-127`, `T-304` `R2`).

Живая половина — `tests/integration/test_kill_switch_db.py` (шаг job'а `миграции`); здесь
носитель проверяется без базы: подставной сеанс отвечает закрытой очередью ответов и пишет
тексты исполненных операторов. Порядок вызовов — часть контракта (актор → счёт до → замок
цепочки → хвост → журнал → оператор → перечитка), потому что «ряд опубликован, а строки
журнала нет» и «журнал есть, а ряда нет» — одно и то же состояние, собранное в разном
порядке (`ADR-025` п. 6, находка `ADR-114` п. 5 п. 5).

Приёмы: подставной сеанс с очередью (`ADR-114`); текст оператора как общий свидетель
оффлайна и исполнителя (`ADR-098` п. 15); закрытые перечни пересчитываются деревом
(`ADR-100`); отказ базы различает «чтение» и «оператор» словами (`ADR-105` п. 14: снятая
половина отказа теряется за словом другой ветви — здесь `KILL_SWITCH_READ_FAILED` обязан
выставляться ветвью, а не только стоять в перечне).
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast
from uuid import UUID

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import DatabaseError, IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.identity.audit import AUDIT_ACTIONS
from packages.risk_gate import killswitch as killswitch_module
from packages.risk_gate import model as risk_model
from packages.risk_gate.killswitch import (
    KILL_SWITCH_FACTOR_SECOND_ADMIN,
    KILL_SWITCH_FACTOR_TOTP,
    RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED,
    RISK_KILL_SWITCH_ROW_FORM,
    RISK_KILL_SWITCH_ROW_MISSING,
    KillSwitchDischarge,
    KillSwitchEngagement,
    RiskSetupError,
)
from packages.risk_gate.model import (
    KILL_SWITCH_LEVEL_GLOBAL,
    KILL_SWITCH_LEVEL_USER,
    KILL_SWITCH_LEVELS,
    RISK_ARG_MOMENT_AS_TEXT,
    RISK_ROW_KILL_SWITCH_ID,
    RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN,
    RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE,
    KillSwitchRow,
)
from packages.storage import kill_switch_names as names
from packages.storage import kill_switch_store as store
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
    KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED,
    KILL_SWITCH_ACCOUNT_UNKNOWN,
    KILL_SWITCH_ARG_ACCOUNT_FORM,
    KILL_SWITCH_ARG_DISCHARGE_FORM,
    KILL_SWITCH_ARG_ENGAGEMENT_FORM,
    KILL_SWITCH_BODY_DIVERGED,
    KILL_SWITCH_CONSTRAINT_UNRECOGNIZED,
    KILL_SWITCH_ENGAGE_PREDICATE_TEXT,
    KILL_SWITCH_ENGAGEMENT_PUBLISHED,
    KILL_SWITCH_JOURNAL_NOT_LINKED,
    KILL_SWITCH_READ_FAILED,
    KILL_SWITCH_RELEASE_PREDICATE_TEXT,
    KILL_SWITCH_RELEASE_PUBLISHED,
    KILL_SWITCH_ROW_EVIDENCE_MISSING,
    KILL_SWITCH_ROW_VANISHED,
    KILL_SWITCH_STORE_OWN_REFUSALS,
    KILL_SWITCH_WRITE_COUNT_DIVERGED,
    KILL_SWITCH_WRITE_FAILED,
    KillSwitchStateWrite,
    KillSwitchStoreDataError,
    KillSwitchStoreSetupError,
    engage_kill_switch_state,
    kill_switch_state_row,
    release_kill_switch_state,
)
from packages.storage.models import KillSwitchState

MOMENT = datetime(2026, 12, 20, 6, 0, 0, tzinfo=UTC)

_DIALECT: Final = create_engine(
    "postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot"
).dialect  # компилятор диалекта: соединения нет, чистый оффлайн (приём `test_instrument_store`)

MOMENT2 = datetime(2026, 12, 20, 9, 30, 0, tzinfo=UTC)
ACTOR = UUID("2f1c48bc-9a3e-4c11-8f61-6c1f0d2a7b11")
OTHER_ACTOR = UUID("3f1c48bc-9a3e-4c11-8f61-6c1f0d2a7b11")
LOGIN = "operator-ops"
_REASON = "просадка портфеля превысила порог"
_RELEASE_REASON = "смена закончилась, рубильник опускаем"

_STORE_SOURCE = Path(store.__file__).read_text(encoding="utf-8")
_NAMES_SOURCE = Path(names.__file__).read_text(encoding="utf-8")
_STORE_TREE = ast.parse(_STORE_SOURCE)


def _record(
    *,
    engaged: bool = False,
    level: str = KILL_SWITCH_LEVEL_GLOBAL,
    reason: str | None = None,
    engaged_by: str | None = None,
    engaged_at: datetime | None = None,
    released_by: str | None = None,
    released_at: datetime | None = None,
) -> KillSwitchState:
    """Живой ORM-ряд единственного отношения — так же его собирает перечитка базы."""
    return KillSwitchState(
        id=KILL_SWITCH_LEVEL_UNIQUE_ID,
        level=level,
        engaged=engaged,
        reason=reason,
        engaged_by=engaged_by,
        engaged_at=engaged_at,
        released_by=released_by,
        released_at=released_at,
    )


class _Result:
    """Ответ `execute`: скаляр, идентификаторы `RETURNING` или строки оператора."""

    def __init__(
        self,
        *,
        scalar: object = None,
        ids: tuple[object, ...] = (),
        rows: list[tuple[object, ...]] | None = None,
        failure: Exception | None = None,
    ) -> None:
        self._scalar = scalar
        self._ids = ids
        self._rows = rows if rows is not None else [(KILL_SWITCH_LEVEL_UNIQUE_ID,)]
        self.failure = failure

    def scalars(self) -> _Result:
        return self

    def all(self) -> list[object]:
        return list(self._ids)

    def scalar_one_or_none(self) -> object:
        return self._scalar

    def fetchall(self) -> list[tuple[object, ...]]:
        return list(self._rows)


def as_session(fake: object) -> Session:
    """Подмена сеанса для строгой типизации носителя (приём `cast(\"Session\", подмена)`)."""
    return cast("Session", fake)


class _OrigFailure(Exception):
    """Диагностика драйвера: код состояния и имя охраны — как у живого отказа."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(
            message_default=message, constraint_name=constraint, sqlstate=sqlstate
        )


def db_failure(
    kind: str, sqlstate: str, message: str = "отказ базы", constraint: str = ""
) -> Exception:
    """Отказ того же класса, что поднимает драйвер: `IntegrityError` или `DatabaseError`."""
    cls = IntegrityError if kind == "integrity" else DatabaseError
    return cls(message, {}, _OrigFailure(sqlstate, message, constraint))


class _ScriptedSession:
    """Сеанс с очередью ответов; записывает тексты операторов и их печатаемые значения.

    Тексты компилируются диалектом `postgresql` — оффлайн видит тот же SQL, что исполнитель
    (приём `ADR-098` п. 15: предикат обязан собираться носителем, а не переписываться в
    проверке). Значения колонок читаются из `compile().params`: `values()` конструктора
    `INSERT` уезжают привязанными параметрами, поэтому уровень и момент видны числами.
    """

    def __init__(self, entries: list[_Result]) -> None:
        self.entries = list(entries)
        self.calls: list[str] = []
        self.params: list[dict[str, Any]] = []
        self.commits = 0
        self.rollbacks = 0

    def execute(self, statement: ClauseElement, params: object = None) -> _Result:
        if not self.entries:
            raise AssertionError(f"носитель сделал лишнее обращение: {str(statement)[:140]!r}")
        compiled = statement.compile(dialect=_DIALECT)
        self.calls.append(str(compiled))
        merged = dict(compiled.params)
        if isinstance(params, dict):
            merged.update(params)
        self.params.append(merged)
        entry = self.entries.pop(0)
        # Настоящий драйвер поднимает отказ на `execute`, а не на выборке: очередь держит
        # отказ именно там, иначе носитель мог бы ловить его не в той ветви.
        if entry.failure is not None:
            raise entry.failure
        return entry

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def index_of(self, fragment: str) -> int:
        for position, text in enumerate(self.calls):
            if fragment in text:
                return position
        raise AssertionError(f"обращение {fragment!r} не найдено в {self.calls}")

    def count_of(self, fragment: str) -> int:
        return sum(1 for text in self.calls if fragment in text)

    def params_of(self, fragment: str) -> dict[str, Any]:
        return self.params[self.index_of(fragment)]

    @property
    def remaining(self) -> int:
        return len(self.entries)


def _engage_queue(
    *,
    before: _Result | None = None,
    login: str = LOGIN,
    journal_id: int = 77,
    tail: str | None = None,
    op_rows: list[tuple[object, ...]] | None = None,
    after: _Result | None = None,
) -> list[_Result]:
    """Очередь включения: актор → счёт до → замок → хвост → журнал → оператор → перечитка."""
    return [
        _Result(scalar=login),
        before if before is not None else _Result(scalar=None),
        _Result(scalar=None),
        _Result(scalar=tail),
        _Result(ids=(journal_id,)),
        _Result(rows=op_rows),
        after if after is not None else _Result(scalar=None),
    ]


def _engagement(level: str = KILL_SWITCH_LEVEL_USER, actor: str = LOGIN) -> KillSwitchEngagement:
    return KillSwitchEngagement(level=level, actor=actor, reason=_REASON)


def _discharge(level: str = KILL_SWITCH_LEVEL_USER, actor: str = LOGIN) -> KillSwitchDischarge:
    factors = (
        (KILL_SWITCH_FACTOR_TOTP, KILL_SWITCH_FACTOR_SECOND_ADMIN)
        if level == KILL_SWITCH_LEVEL_GLOBAL
        else (KILL_SWITCH_FACTOR_TOTP,)
    )
    return KillSwitchDischarge(level=level, actor=actor, reason=_RELEASE_REASON, factors=factors)


def _engaged_record(level: str = KILL_SWITCH_LEVEL_USER) -> KillSwitchState:
    """Ряд, каким его вернёт перечитка после зелёного включения: тело = ряд глагола."""
    return _record(
        engaged=True,
        level=level,
        reason=_REASON,
        engaged_by=LOGIN,
        engaged_at=MOMENT,
    )


def _standing_record(level: str = KILL_SWITCH_LEVEL_USER) -> KillSwitchState:
    """Включённый ряд «до» — счёт до для зелёного снятия."""
    return _record(
        engaged=True,
        level=level,
        reason=_REASON,
        engaged_by=LOGIN,
        engaged_at=MOMENT,
    )


def _released_record(level: str = KILL_SWITCH_LEVEL_USER) -> KillSwitchState:
    return _record(
        engaged=False,
        level=level,
        reason=_REASON,
        engaged_by=LOGIN,
        engaged_at=MOMENT,
        released_by=LOGIN,
        released_at=MOMENT2,
    )


def _green_engage(level: str = KILL_SWITCH_LEVEL_USER) -> _ScriptedSession:
    session = _ScriptedSession(_engage_queue(after=_Result(scalar=_engaged_record(level))))
    outcome = engage_kill_switch_state(
        as_session(session), _engagement(level=level), actor_account=ACTOR, at=MOMENT
    )
    assert outcome.verdict == KILL_SWITCH_ENGAGEMENT_PUBLISHED
    return session


def _green_release(level: str = KILL_SWITCH_LEVEL_USER) -> _ScriptedSession:
    session = _ScriptedSession(
        [
            _Result(scalar=LOGIN),
            _Result(scalar=_standing_record(level)),
            _Result(scalar=None),
            _Result(scalar=None),
            _Result(ids=(78,)),
            _Result(),
            _Result(scalar=_released_record(level)),
        ]
    )
    outcome = release_kill_switch_state(
        as_session(session), _discharge(level=level), actor_account=ACTOR, at=MOMENT2
    )
    assert outcome.verdict == KILL_SWITCH_RELEASE_PUBLISHED
    return session


# --- порядок обращений ---------------------------------------------------------------------------


def test_включение_публикует_ряд_и_журнал_в_одном_порядке_без_лишних_обращений() -> None:
    session = _green_engage()
    assert session.remaining == 0, "носитель сделал меньше обращений, чем от него ждёт порядок"
    assert session.index_of("FROM users") == 0
    assert session.index_of("FROM kill_switch_state") == 1
    assert session.index_of("pg_advisory_xact_lock") == 2
    assert session.index_of("FROM audit_log") < session.index_of("INSERT INTO audit_log")
    assert session.index_of("INSERT INTO audit_log") < session.index_of("ON CONFLICT (id)")
    assert (
        session.count_of("FROM kill_switch_state") == 2
    ), "перечитка после оператора обязательна: без неё счёт до прикрывает чужой ряд"
    assert "FROM kill_switch_state" in session.calls[-1]
    # Строка журнала — те же значения, что читает глаз приёмки: имя `§8.7`, отметка перехода,
    # уровень колонкой, актор и **один момент** с рядом (`ADR-114` п. 5).
    journal_params = session.params_of("INSERT INTO audit_log")
    assert journal_params["action"] == KILL_SWITCH_JOURNAL_ACTION
    assert journal_params["actor"] == ACTOR
    assert journal_params["at"] == MOMENT
    assert journal_params["details"] == {
        "action": KILL_SWITCH_ACTION_ENGAGE,
        "level": KILL_SWITCH_LEVEL_USER,
        "reason": _REASON,
    }
    op_params = session.params_of("ON CONFLICT (id)")
    assert op_params["level"] == KILL_SWITCH_LEVEL_USER
    assert op_params["engaged"] is True
    assert op_params["engaged_at"] == MOMENT
    assert op_params["id"] == KILL_SWITCH_LEVEL_UNIQUE_ID
    # Носитель не фиксирует транзакцию: решение о `commit()` — за вызывающим слоем.
    assert session.commits == 0
    assert session.rollbacks == 0


def test_снятие_сохраняет_уровень_причину_включения_и_пару_снятия() -> None:
    session = _green_release()
    assert session.remaining == 0
    assert session.params_of("INSERT INTO audit_log")["details"] == {
        "action": KILL_SWITCH_ACTION_RELEASE,
        "level": KILL_SWITCH_LEVEL_USER,
        "reason": _REASON,
    }
    op_params = session.params_of("ON CONFLICT (id)")
    assert op_params["engaged"] is False
    assert op_params["level"] == KILL_SWITCH_LEVEL_USER
    assert op_params["released_by"] == LOGIN
    assert op_params["released_at"] == MOMENT2


def test_тексты_обоих_операторов_держат_свои_предикаты_и_только_свои() -> None:
    engage_session = _green_engage()
    engage_text = engage_session.calls[engage_session.index_of("ON CONFLICT (id)")]
    assert KILL_SWITCH_ENGAGE_PREDICATE_TEXT in engage_text
    assert KILL_SWITCH_RELEASE_PREDICATE_TEXT not in engage_text
    # Находка живого прогона (`ADR-127` п. 12): в `DO UPDATE … WHERE` голое имя колонки база
    # отвергает `42702` — предикат обязан быть квалифицирован именем отношения.
    assert "WHERE kill_switch_state.engaged IS NOT TRUE" in engage_text
    assert "WHERE engaged IS NOT TRUE" not in engage_text
    # Находка второго живого прогона (`ADR-127` п. 13): без `RETURNING` оператор на psycopg3
    # не возвращает строк, и счёт перехода отказывает `ResourceClosedError`.
    assert "RETURNING kill_switch_state.id" in engage_text

    release_session = _green_release()
    release_text = release_session.calls[release_session.index_of("ON CONFLICT (id)")]
    assert KILL_SWITCH_RELEASE_PREDICATE_TEXT in release_text
    assert KILL_SWITCH_ENGAGE_PREDICATE_TEXT not in release_text
    assert "WHERE kill_switch_state.engaged IS TRUE" in release_text
    assert "WHERE engaged IS TRUE" not in release_text
    assert "RETURNING kill_switch_state.id" in release_text


# --- счёт строк и перечитка ----------------------------------------------------------------------


def test_ноль_строк_оператора_называется_расхождением_счёта_а_не_тишиной() -> None:
    session = _ScriptedSession(_engage_queue(op_rows=[]))
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    assert KILL_SWITCH_WRITE_COUNT_DIVERGED in str(caught.value), str(caught.value)
    assert session.remaining == 1, "после нулевого счёта перечитка не исполняется"


def test_пропавшая_перечитка_и_расхождение_тела_названы_своими_словами() -> None:
    lost = _ScriptedSession(_engage_queue(after=_Result(scalar=None)))
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(lost), _engagement(), actor_account=ACTOR, at=MOMENT)
    assert KILL_SWITCH_ROW_VANISHED in str(caught.value), str(caught.value)

    diverged = _ScriptedSession(
        _engage_queue(
            after=_Result(
                scalar=_record(
                    engaged=True,
                    level=KILL_SWITCH_LEVEL_GLOBAL,
                    reason=_REASON,
                    engaged_by=LOGIN,
                    engaged_at=MOMENT,
                )
            )
        )
    )
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(
            as_session(diverged), _engagement(), actor_account=ACTOR, at=MOMENT
        )
    assert KILL_SWITCH_BODY_DIVERGED in str(caught.value), str(caught.value)


def test_подменённый_оператором_ряд_перечитывается_и_называется_расхождением(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Перечитка обязана читать **итог базы**, а не полагаться на счёт до.

    Подставной оператор правит тот же ORM-ряд, который сеанс отдаст перечиткой: сверка семи
    колонок (`KILL_SWITCH_BODY_COLUMNS`) обязана назвать расхождение тела, иначе «оператор
    тронул строку, но не ту» проходит как успех (приём находки `ADR-105` п. 5.1 — счёт до
    снимается значениями, а сравнение ведётся с перечитанным рядом).
    """
    session = _ScriptedSession(_engage_queue(after=_Result(scalar=None)))
    original_execute = session.execute

    def execute(statement: ClauseElement, params: object = None) -> _Result:
        result = original_execute(statement, params)
        if "ON CONFLICT (id)" in session.calls[-1]:
            tampered = _record(
                engaged=True,
                level=KILL_SWITCH_LEVEL_GLOBAL,
                reason=_REASON,
                engaged_by="saboteur",
                engaged_at=MOMENT,
            )
            session.entries[-1] = _Result(scalar=tampered)
        return result

    monkeypatch.setattr(session, "execute", execute)
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    assert KILL_SWITCH_BODY_DIVERGED in str(caught.value), str(caught.value)


# --- отказ актора и отсутствующий ряд ------------------------------------------------------------


def test_расхождение_актора_не_плодит_ни_журнала_ни_оператора() -> None:
    session = _ScriptedSession([_Result(scalar=LOGIN), _Result(scalar=None)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(
            as_session(session), _engagement(actor="someone-else"), actor_account=ACTOR, at=MOMENT
        )
    assert KILL_SWITCH_ACCOUNT_LOGIN_DIVERGED in str(caught.value), str(caught.value)
    assert session.remaining == 1, "после отказа актора носитель обязан остановиться"
    assert session.count_of("INSERT INTO audit_log") == 0
    assert session.count_of("ON CONFLICT (id)") == 0


def test_отсутствие_учётной_записи_называется_до_всякого_вердикта() -> None:
    session = _ScriptedSession([_Result(scalar=None)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(
            as_session(session), _engagement(), actor_account=OTHER_ACTOR, at=MOMENT
        )
    assert KILL_SWITCH_ACCOUNT_UNKNOWN in str(caught.value), str(caught.value)
    assert session.remaining == 0
    assert session.count_of("INSERT INTO audit_log") == 0


def test_снятие_без_ряда_отказывает_словом_слоя_о_числе_и_не_пишет_ничего() -> None:
    session = _ScriptedSession([_Result(scalar=LOGIN), _Result(scalar=None)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        release_kill_switch_state(as_session(session), _discharge(), actor_account=ACTOR, at=MOMENT)
    assert RISK_KILL_SWITCH_ROW_MISSING in str(caught.value), str(caught.value)
    assert RISK_KILL_SWITCH_ROW_MISSING in str(caught.value), str(caught.value)
    assert session.remaining == 0
    assert session.count_of("INSERT INTO audit_log") == 0
    assert session.count_of("ON CONFLICT (id)") == 0


def test_снятие_невключённого_ряда_отличается_от_команды_снятия() -> None:
    session = _ScriptedSession(
        [
            _Result(scalar=LOGIN),
            _Result(scalar=_record(engaged=False, level=KILL_SWITCH_LEVEL_USER)),
        ]
    )
    with pytest.raises(RiskSetupError) as caught:
        release_kill_switch_state(as_session(session), _discharge(), actor_account=ACTOR, at=MOMENT)
    assert RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED in str(caught.value), str(caught.value)
    assert RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED in str(caught.value), str(caught.value)
    assert session.remaining == 0, "слою принадлежит отказ, а не запись"
    assert session.count_of("INSERT INTO audit_log") == 0
    assert session.count_of("ON CONFLICT (id)") == 0


def test_чтение_без_ряда_отвечает_пустотой_а_не_вердиктом() -> None:
    session = _ScriptedSession([_Result(scalar=None)])
    assert kill_switch_state_row(as_session(session)) is None
    assert session.remaining == 0


# --- уровень несёт колонка -----------------------------------------------------------------------


def test_уровень_ряда_несёт_колонка_а_не_выбор_веба() -> None:
    """Зелёный ответ заказчика `carrier_with_level`: уровень — седьмая колонка тела.

    Оффлайн видит его **числом оператора**: `params_of` читает привязанные значения
    компилируемого `INSERT`, поэтому в базу уезжает значение из `KILL_SWITCH_LEVELS`, а
    подставленное веб-слоем значение проходило бы только вместе с правкой носителя.
    """
    for level in KILL_SWITCH_LEVELS:
        session = _green_engage(level=level)
        assert session.params_of("ON CONFLICT (id)")["level"] == level
        assert session.params_of("INSERT INTO audit_log")["details"]["level"] == level


def test_база_приняла_неизвестный_уровень_а_носитель_называет_форму_своим_словом() -> None:
    """Прецедент `ADR-105` п. 13: «база приняла» не обязывает слой молчать.

    Репер базы прежний при новой голове кода — ряд с уровнем вне перечня достижим. Половина
    чтения обязана обернуть отказ ряда **своим** словом поверх сохранённого слова слоя.
    """
    session = _ScriptedSession(
        [
            _Result(scalar=LOGIN),
            _Result(
                scalar=_record(
                    level="администратор",
                    engaged=True,
                    reason=_REASON,
                    engaged_by=LOGIN,
                    engaged_at=MOMENT,
                )
            ),
        ]
    )
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    assert RISK_KILL_SWITCH_ROW_FORM in str(caught.value), str(caught.value)
    assert RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN in str(
        caught.value
    ), "слово слоя обязано сохраниться внутри отказа носителя"
    assert session.count_of("INSERT INTO audit_log") == 0


def test_момент_не_по_форме_называется_до_всякого_обращения_к_базе() -> None:
    """Строка вместо момента — отказ слоя `ADR-110`, производный глаголом до базы.

    Проверка обращения стоит до `_account_login`: момент журнала и `engaged_at` ряда —
    одно значение, и дефект рода виден ещё до первого `SELECT`.
    """
    text_session = _ScriptedSession([_Result(scalar=LOGIN)])
    with pytest.raises(RiskSetupError) as caught:
        engage_kill_switch_state(
            as_session(text_session),
            _engagement(),
            actor_account=ACTOR,
            at=cast(Any, "2026-12-20T06:00:00Z"),
        )
    assert RISK_ARG_MOMENT_AS_TEXT in str(caught.value), str(caught.value)
    assert text_session.calls == [], "проверки обращения обязаны стоять до базы"


# --- разбор отказа базы ---------------------------------------------------------------------------


def test_отказ_базы_при_операторе_назван_словом_оператора_не_чтения() -> None:
    """`42P01` у оператора: пропавшее отношение теряет доказательство записи ряда.

    Половина `42P01` на чтении была покрыта, а на операторе — нет: снятая ветвь оператора
    докладывала бы пустой вердикт вместо отказа. Здесь та же ошибка ставится на **оператор
    записи** — и обязана назваться `KILL_SWITCH_WRITE_FAILED`, сохранив имя отношения.
    """
    failure = db_failure("database", "42P01", 'relation "kill_switch_state" does not exist')
    session = _ScriptedSession(
        [
            _Result(scalar=LOGIN),
            _Result(scalar=None),
            _Result(scalar=None),
            _Result(scalar=None),
            _Result(ids=(77,)),
            _Result(failure=failure),
        ]
    )
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    message = str(caught.value)
    assert KILL_SWITCH_WRITE_FAILED in message, message
    assert (
        KILL_SWITCH_READ_FAILED not in message
    ), "род отказа оператора не должен прятаться за словом чтения — `ADR-105` п. 14"
    assert (
        KILL_SWITCH_STATE_RELATION_NAME in message
    ), "диагностика базы обязана сохраниться в отказе"
    assert session.remaining == 0
    assert session.count_of("ON CONFLICT (id)") == 1
    assert (
        session.count_of("FROM kill_switch_state") == 1
    ), "после отказа оператора перечитка не исполняется: два чтения ряда были бы ложью"


def test_несущая_половина_отказа_базы_при_чтении_называется_словом_чтения() -> None:
    """`42P01` при чтении — `KILL_SWITCH_READ_FAILED`, выставленный **ветвью**, а не перечень.

    Находка среза: слово стояло в закрытом перечне, но ни одна ветвь его не произносила
    (тот же род, что `RISK_EVENT_RECORD_CODE_MISMATCH` у `ADR-105` п. 13). Проверка держит
    и слово, и то, что его порождает именно ветвь чтения ряда, а не разбор охраны.
    """
    failure = db_failure("database", "42P01", 'relation "kill_switch_state" does not exist')
    session = _ScriptedSession([_Result(scalar=LOGIN), _Result(failure=failure)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    message = str(caught.value)
    assert KILL_SWITCH_READ_FAILED in message, message
    assert KILL_SWITCH_WRITE_FAILED not in message, message
    assert KILL_SWITCH_STATE_RELATION_NAME in message, message
    assert session.remaining == 0


def test_несущая_половина_отказа_перечитки_тоже_называется_словом_чтения() -> None:
    failure = db_failure("database", "42P01", 'relation "kill_switch_state" does not exist')
    session = _ScriptedSession(
        [
            _Result(scalar=LOGIN),
            _Result(scalar=None),
            _Result(scalar=None),
            _Result(scalar=None),
            _Result(ids=(77,)),
            _Result(),
            _Result(failure=failure),
        ]
    )
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    message = str(caught.value)
    assert KILL_SWITCH_READ_FAILED in message, message
    assert (
        "перечитка" in message
    ), "отказ перечитки отличается от отказа чтения ряда — иначе гонка выглядит отсутствием"


def test_известные_имена_охран_разбираются_своими_словами_а_чужие_сохраняются() -> None:
    """Закрытый перечень имён и отображение «имя → слово»: снятая пара красна, чужое имя — текстом.

    Прежняя оффлайн-половина проверяла только имена охраны (и то не все) и не проверяла,
    **какое слово** порождает каждое имя; четыре пары отображения и исход «имя не из
    перечня» (`KILL_SWITCH_CONSTRAINT_UNRECOGNIZED`) раньше не имели производителя в
    оффлайне.
    """
    cases = (
        ("23514", KILL_SWITCH_ID_CHECK_NAME, RISK_ROW_KILL_SWITCH_ID),
        ("23514", KILL_SWITCH_LEVEL_DOMAIN_CHECK_NAME, RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN),
        ("23514", KILL_SWITCH_EVIDENCE_CHECK_NAME, KILL_SWITCH_ROW_EVIDENCE_MISSING),
        ("23514", KILL_SWITCH_RELEASE_PAIR_CHECK_NAME, RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE),
        ("23514", "ck_kill_switch_state_иное", KILL_SWITCH_CONSTRAINT_UNRECOGNIZED),
        ("23503", "fk_kill_switch_state_engaged_by_users", KILL_SWITCH_CONSTRAINT_UNRECOGNIZED),
        ("23505", "uq_risk_kill_switch_none", KILL_SWITCH_CONSTRAINT_UNRECOGNIZED),
        ("23502", "nn_kill_switch_state_none", KILL_SWITCH_CONSTRAINT_UNRECOGNIZED),
    )
    for sqlstate, constraint, expected_word in cases:
        failure = db_failure("database", sqlstate, f"отказ {sqlstate}", constraint)
        session = _ScriptedSession(
            [
                _Result(scalar=LOGIN),
                _Result(scalar=None),
                _Result(scalar=None),
                _Result(scalar=None),
                _Result(ids=(77,)),
                _Result(failure=failure),
            ]
        )
        with pytest.raises(KillSwitchStoreDataError) as caught:
            engage_kill_switch_state(
                as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT
            )
        message = str(caught.value)
        assert expected_word in message, f"{constraint} ({sqlstate}): {message}"
        assert constraint in message, f"имя охраны потеряно в разборе: {message}"
        assert sqlstate in message, f"код состояния потерян в разборе: {message}"


def test_текст_базы_в_отказе_несёт_сообщение_диагностики_а_не_кортеж_аргументов_128() -> None:
    """Находка `B0024`: `message_default or args` → `and` проходило молча.

    Прежние пробы сверяли диагностику подстрокой (`relation … does not exist`), а подстрока
    сидит и внутри `repr` кортежа `args`: при переводе знака несущей становится половина
    `orig.args`, и отказ печатал бы `('relation …',)` вместо сообщения диагностики —
    доказательство «что именно сказала база» стало бы несвериваемым (тот же род находки,
    что `ADR-099` п. 11 про подставляемое слово вместо текста базы). Половина `args` здесь
    намеренно отличается от `message_default`, иначе обе ветви печатали бы одно и то же.
    """

    class _OrigSplitMessages(_OrigFailure):
        """`args` и `diag.message_default` названы разными текстами — иначе ряд не измерим."""

        def __init__(self, sqlstate: str, diag_text: str, args_text: str) -> None:
            super().__init__(sqlstate, diag_text)
            self.args = (args_text,)

    diag_text = 'relation "kill_switch_state" does not exist'
    args_text = "текст аргументов орига"
    failure = DatabaseError(
        "служебный текст драйвера", {}, _OrigSplitMessages("42P01", diag_text, args_text)
    )
    session = _ScriptedSession([_Result(scalar=LOGIN), _Result(failure=failure)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    message = str(caught.value)
    assert KILL_SWITCH_READ_FAILED in message, message
    assert (
        f"код 42P01: {diag_text}" in message
    ), f"несущей обязана быть сообщение диагностики, а не кортеж аргументов: {message}"
    assert (
        args_text not in message
    ), f"ветвь `or` потерялась и отказ печатает аргументы драйвера: {message}"
    assert session.remaining == 0


def test_чужое_имя_охраны_в_отказе_не_по_охране_сохраняется_текстом_128() -> None:
    """Находка `B0027`: `constraint or "без имени"` → `and` проходило молча.

    В ветви «отказ не по охране» (`sqlstate` вне `CONSTRAINT_SQLSTATES`) имя ограничения
    обязано сохраниться текстом: при `and` на месте имени печаталось бы `без имени`, и
    доказательство «какая охрана или какой индекс отказали» терялось бы именно там, где
    имени нет в закрытом перечне (прецедент `ADR-127` п. 9: чужое имя сохраняется текстом,
    а не подменяется ближайшим словом). Прежние пробы подавали пустое имя и потому не
    различали две половины высказывания.
    """
    constraint = "ix_kill_switch_state_external"
    failure = db_failure(
        "database", "42P01", 'index "kill_switch_state_external" does not exist', constraint
    )
    session = _ScriptedSession([_Result(scalar=LOGIN), _Result(failure=failure)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    message = str(caught.value)
    assert KILL_SWITCH_READ_FAILED in message, message
    assert constraint in message, f"имя ограничения потеряно в ветви отказа не по охране: {message}"
    assert (
        "без имени" not in message
    ), f"при `and` имя ограничения подменяется служебным словом: {message}"
    assert session.remaining == 0


# --- входные грамматики глаголов ------------------------------------------------------------------


def test_номер_строки_журнала_один_принят_а_ноль_назван_разрывом_пары() -> None:
    """Граница «номер строки журнала не меньше единицы» измеряется на самой границе.

    Находка матрицы `ADR-128` (ряд `K0003`): ослабление `journal_row_id < 1` до `<= 1` проходило
    молча: зелёные прогоны глаголов подавали номер `77`, а пробы с `journal_row_id=1` отваливались
    на более ранней охране вердикта или формы ряда и до границы не доходили (приём `ADR-120`
    `K0132`: ряд ровно на границе обязан быть принят, а не «проверен косвенно»). Ноль при этом
    обязан называться разрывом пары «ряд ↔ событие», а не формой ряда.
    """
    good_row = KillSwitchRow(
        engaged=True,
        level=KILL_SWITCH_LEVEL_USER,
        reason=_REASON,
        engaged_by=LOGIN,
        engaged_at=MOMENT,
    )
    written = KillSwitchStateWrite(
        verdict=KILL_SWITCH_ENGAGEMENT_PUBLISHED, row=good_row, journal_row_id=1
    )
    assert written.journal_row_id == 1, "единица — законное начало нумерации журнала (§2.7)"
    for bad_journal in (0, -1):
        with pytest.raises(KillSwitchStoreSetupError) as caught:
            KillSwitchStateWrite(
                verdict=KILL_SWITCH_ENGAGEMENT_PUBLISHED, row=good_row, journal_row_id=bad_journal
            )
        assert KILL_SWITCH_JOURNAL_NOT_LINKED in str(caught.value), str(caught.value)


def test_отказ_чтения_учётной_записи_актора_называется_словом_чтения_и_ролью_актора() -> None:
    """Ветвь `users` отказывает раньше чтения ряда: отказ обязан назваться словом чтения.

    Находка матрицы `ADR-128` (ряд `X0077`): снятие вызова разбора отказа базы в
    `_account_login` не красило ничего — отказа на этом чтении никто не подавал, а две прежние
    пробы ставили отказ на чтении ряда и на перечитке (тот же род, что находка `ADR-105` п. 5.1
    «счёт до держался объектом, а не значениями»: свидетель был не в той ветви).
    """
    failure = db_failure("database", "42P01", 'relation "users" does not exist')
    session = _ScriptedSession([_Result(failure=failure)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    message = str(caught.value)
    assert KILL_SWITCH_READ_FAILED in message, message
    assert (
        KILL_SWITCH_WRITE_FAILED not in message
    ), "отказ чтения актора не обязан прятаться за словом оператора"
    assert (
        "учётной записи актора" in message
    ), "отказ чтения актора отличается от отказа чтения ряда — иначе пустой актор выглядел бы отсутствием ряда"
    assert (
        session.remaining == 0
    ), "после отказа акторный глагол не делает ни одного лишнего обращения"


def test_пустое_имя_ограничения_и_код_с_оригинала_названы_текстом() -> None:
    """Две половины разбора отказа базы, раньше не читавшиеся оффлайном: «имени нет» и «код у оригинала».

    Находки матрицы `ADR-128` (`B0027`, `B0024`): `constraint or "без имени"` и
    `getattr(diag, "sqlstate", None) or getattr(orig, "sqlstate", None)` — перевод `or` в `and`
    не менял ни вердикта, ни числа обращений, потому что пробы всегда подавали и имя охраны, и код
    у диагностики. Первый отказ: имя пустое, код у диагностики есть. Второй: у диагностики кода нет
    вовсе — код обязан дочитаться с оригинала драйвера.
    """
    failure = db_failure("database", "23505", "duplicate key value violates unique constraint")
    session = _ScriptedSession([_Result(scalar=LOGIN), _Result(failure=failure)])
    with pytest.raises(KillSwitchStoreDataError) as caught:
        engage_kill_switch_state(as_session(session), _engagement(), actor_account=ACTOR, at=MOMENT)
    message = str(caught.value)
    assert "без имени" in message, f"пустое имя охраны обязано быть названо словом: {message}"
    assert "код 23505" in message, message

    class _OrigWithoutDiagSqlstate(Exception):
        def __init__(self) -> None:
            super().__init__("permission denied for table kill_switch_state")
            self.sqlstate = "42501"
            self.diag = SimpleNamespace(
                message_default="permission denied for table kill_switch_state",
                constraint_name=None,
            )

    failure2 = DatabaseError(
        "permission denied for table kill_switch_state", {}, _OrigWithoutDiagSqlstate()
    )
    session2 = _ScriptedSession([_Result(scalar=LOGIN), _Result(failure=failure2)])
    with pytest.raises(KillSwitchStoreDataError) as caught2:
        engage_kill_switch_state(
            as_session(session2), _engagement(), actor_account=ACTOR, at=MOMENT
        )
    message2 = str(caught2.value)
    assert (
        "код 42501" in message2
    ), f"код состояния обязан дочитываться с оригинала, когда у диагностики его нет: {message2}"
    assert KILL_SWITCH_READ_FAILED in message2, message2


def test_оба_глагола_отверяют_чужую_форму_запроса_до_базы() -> None:
    empty = _ScriptedSession([])
    for verb, word in (
        (engage_kill_switch_state, KILL_SWITCH_ARG_ENGAGEMENT_FORM),
        (release_kill_switch_state, KILL_SWITCH_ARG_DISCHARGE_FORM),
    ):
        with pytest.raises(KillSwitchStoreSetupError) as caught:
            verb(as_session(empty), cast(Any, {"actor": LOGIN}), actor_account=ACTOR, at=MOMENT)
        assert word in str(caught.value), str(caught.value)
    assert empty.calls == []


def test_актор_не_uuid_отвергается_до_обращения_к_базе() -> None:
    empty = _ScriptedSession([])
    with pytest.raises(KillSwitchStoreSetupError) as caught:
        engage_kill_switch_state(
            as_session(empty), _engagement(), actor_account=cast(Any, LOGIN), at=MOMENT
        )
    assert KILL_SWITCH_ARG_ACCOUNT_FORM in str(caught.value), str(caught.value)
    assert empty.calls == []


def test_конструктор_итога_держит_вердикт_форму_ряда_и_связь_с_журналом() -> None:
    good_row = KillSwitchRow(
        engaged=True,
        level=KILL_SWITCH_LEVEL_USER,
        reason=_REASON,
        engaged_by=LOGIN,
        engaged_at=MOMENT,
    )
    for bad_journal in (0, -1, None, "7"):
        with pytest.raises(KillSwitchStoreSetupError) as caught:
            KillSwitchStateWrite(
                verdict=KILL_SWITCH_ENGAGEMENT_PUBLISHED,
                row=good_row,
                journal_row_id=cast(Any, bad_journal),
            )
        assert KILL_SWITCH_JOURNAL_NOT_LINKED in str(caught.value), str(caught.value)
    with pytest.raises(KillSwitchStoreSetupError) as caught:
        KillSwitchStateWrite(verdict="опубликован", row=good_row, journal_row_id=1)
    assert KILL_SWITCH_ARG_ENGAGEMENT_FORM in str(caught.value), str(caught.value)
    with pytest.raises(KillSwitchStoreSetupError) as caught:
        KillSwitchStateWrite(
            verdict=KILL_SWITCH_ENGAGEMENT_PUBLISHED,
            row=cast(Any, {"engaged": True}),
            journal_row_id=1,
        )
    assert RISK_KILL_SWITCH_ROW_FORM in str(caught.value), str(caught.value)


# --- закрытые перечни пересчитываются деревом ------------------------------------------------------


def test_закрытый_перечень_отказов_носителя_совпадает_с_деревом_модуля() -> None:
    """Второй счёт: собственные слова снимаются из AST файла носителя по конвенции «значение = имя».

    Слова, пришедшие импортом из `kill_switch_names` и из слоя, в собственный перечень не
    входят — иначе снятое слово носителя можно было бы «починить» импортом (приём `ADR-120`:
    перечень отказов модели запирается закрытым составом, а не числом объединения).
    """
    assigned: set[str] = set()
    for node in _STORE_TREE.body:
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id.startswith("KILL_SWITCH_"):
                assigned.add(target.id)
    own_words = {name for name in assigned if getattr(store, name, object()) == name}
    assert own_words == set(
        KILL_SWITCH_STORE_OWN_REFUSALS
    ), "перечень собственных отказов разошёлся с деревом модуля"
    # Пересечение со словами слоя пусто: разные префиксы — два счёта (приём `ADR-100`).
    for word in KILL_SWITCH_STORE_OWN_REFUSALS:
        assert word.startswith("KILL_SWITCH_")
    assert not (set(KILL_SWITCH_STORE_OWN_REFUSALS) & set(store.KILL_SWITCH_STORE_LAYER_WORDS))


def test_каждое_собственное_слово_произносится_хотя_бы_одной_ветвью() -> None:
    """Второй счёт — AST: каждое имя Own-перечня загружается в коде не менее двух раз.

    Одно загруженное вхождение — это только элемент `KILL_SWITCH_STORE_OWN_REFUSALS`:
    слово объявлено, но ни одна ветвь его не произносит. Ровно этот дефект был у
    `KILL_SWITCH_READ_FAILED` до починки среза (находка, закрытая ветвью разбора отказа
    чтения; прецедент `ADR-105` п. 13 `RISK_EVENT_RECORD_CODE_MISMATCH`).
    """
    for word in KILL_SWITCH_STORE_OWN_REFUSALS:
        loads = sum(
            1
            for node in ast.walk(_STORE_TREE)
            if isinstance(node, ast.Name) and node.id == word and isinstance(node.ctx, ast.Load)
        )
        assert loads >= 2, f"{word}: имя загружается один раз — ветви, произносящей слово, нет"


def test_слова_слоя_оборачиваются_а_не_подменяются_и_снятое_не_возвращается() -> None:
    declared_layer = {
        value
        for name, value in vars(risk_model).items()
        if name.startswith("RISK_ROW_KILL_SWITCH_") and isinstance(value, str)
    }
    declared_kb = {
        value
        for name, value in vars(killswitch_module).items()
        if name.startswith("RISK_KILL_SWITCH_") and isinstance(value, str)
    }
    reused = set(store.KILL_SWITCH_STORE_LAYER_WORDS)
    assert reused <= (
        declared_layer | declared_kb
    ), "носитель переиспользует слово, которое ни один слой не производит"
    for path_source, label in ((_STORE_SOURCE, "носитель"), (_NAMES_SOURCE, "имена охран")):
        assert "UNCARRIED" not in path_source, f"{label}: снятое слово уровня вернулось в код"


def test_имена_охран_базы_лежат_в_ревизии_и_в_носителях_одним_перечнем() -> None:
    migration = Path("migrations/versions/0017_kill_switch_state_single_level_row.py").read_text(
        encoding="utf-8"
    )
    assert len(KILL_SWITCH_GUARD_NAMES) == 4, "состав имён охран переснят деревом"
    for guard in KILL_SWITCH_GUARD_NAMES:
        assert guard in migration, f"ревизия не называет охрану {guard}"
        assert guard in _NAMES_SOURCE, f"носитель имён не называет охрану {guard}"
    mapped = set(store.KILL_SWITCH_GUARD_WORD_BY_NAME)
    assert mapped == set(
        KILL_SWITCH_GUARD_NAMES
    ), "отображение «имя охраны → слово» разошлось с перечнем охран"


def test_имя_журнала_и_отметки_переходов_заперты_реестром_и_переходом() -> None:
    assert KILL_SWITCH_JOURNAL_ACTION in AUDIT_ACTIONS
    assert (
        len(AUDIT_ACTIONS) == 43
    ), "новое имя `§8.7` писателю рубильника не заводилось — реестр остаётся 43"
    transitions = dict(store.KILL_SWITCH_JOURNAL_TRANSITIONS)
    assert set(transitions) == {"engage", "release"}
    assert transitions["engage"][0] == KILL_SWITCH_ACTION_ENGAGE
    assert transitions["release"][0] == KILL_SWITCH_ACTION_RELEASE
    assert transitions["engage"][1] == KILL_SWITCH_ENGAGEMENT_PUBLISHED
    assert transitions["release"][1] == KILL_SWITCH_RELEASE_PUBLISHED


def test_носитель_не_заводит_второго_носителя_и_не_фиксирует_сам() -> None:
    for banned in (
        "session.commit",
        "session.rollback",
        "psycopg.connect",
        "import subprocess",
        "KILL_SWITCH_LEVEL_UNCARRIED",
    ):
        assert banned not in _STORE_SOURCE, f"носитель содержит запрещённое написание {banned!r}"
    # Разрешённые отношения — ровно два своих: ряд рубильника и актор; журнал — примитивом.
    touched = sorted(
        name
        for name in dir(store)
        if isinstance(getattr(store, name, None), type)
        and getattr(getattr(store, name), "__module__", "") == "packages.storage.models"
    )
    assert touched == [
        "KillSwitchState",
        "User",
    ], "у носителя рубильника не должно появляться четвёртое отношение"
