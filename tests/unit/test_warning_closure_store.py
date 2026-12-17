"""Оффлайн-проверки носителя подтверждений оператора (`ADR-114`, срез `T-506` `R5`).

Отношение `backtest_warning_closures` — append-only, и оффлайн-половина обязана отвечать на те же
вопросы, что живая: пара читается **до** записи, строка журнала пишется **до** ряда, гонка
уникальности разбирается по **имени охраны**, а расхождение счётцев называется словом, а не
молчанием. Здесь нет базы: `Session` подставлен сценарием, и **порядок ответов сценария и есть
проверка** — тот же приём, что у носителей рядов разрешений и журнала риск-гейта (`ADR-105` п. 9)
и каталога инструментов (`ADR-107` п. 9).

Живая половина (`tests/integration/test_warning_closure_db.py`) заглушкой не подменяется:
каталог ограничений, права роли приложения и приём ряда базой меряются только в job'е `миграции`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import fields
from datetime import UTC, datetime, tzinfo
from decimal import Decimal
from types import SimpleNamespace
from typing import Final, cast
from uuid import UUID, uuid4

import pytest
from sqlalchemy.exc import DatabaseError, IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.backtest.run_catalog import RUN_UID_MAX_CHARS, RUN_UID_MIN_CHARS, RunRecord
from packages.backtest.warnings import (
    WARNING_FORCED_EXITS,
    WARNING_FRAGILE,
    WARNING_GAPS_IN_DATA,
    WARNING_LOOKAHEAD_DISABLED,
)
from packages.identity.audit import AuditRecordError
from packages.storage.audit_store import AuditAppendError, AuditChainConflictError
from packages.storage.instrument_snapshot_store import SNAPSHOT_ALL_REFUSALS
from packages.storage.instrument_store import INSTRUMENT_ALL_REFUSALS
from packages.storage.models import (
    CLOSURE_ACTOR_FK_NAME,
    CLOSURE_AUDIT_FK_NAME,
    CLOSURE_CODE_DOMAIN_CHECK_NAME,
    CLOSURE_INPUTS_FORMAT_CHECK_NAME,
    CLOSURE_OUTCOME_FORMAT_CHECK_NAME,
    CLOSURE_RUN_UID_LENGTH_CHECK_NAME,
    CLOSURE_UNIQUE_KEY_NAME,
    BacktestWarningClosure,
)
from packages.storage.risk_event_store import RISK_EVENT_LAYER_REFUSALS, RISK_EVENT_REFUSALS
from packages.storage.risk_limit_store import RISK_LIMIT_REFUSALS
from packages.storage.warning_closure_store import (
    CLOSURE_ALL_REFUSALS,
    CLOSURE_ARG_ACTOR_MISSING,
    CLOSURE_ARG_CODE_UNKNOWN,
    CLOSURE_ARG_MOMENT_MISSING,
    CLOSURE_ARG_MOMENT_NOT_AWARE,
    CLOSURE_ARG_REASON_BLANK,
    CLOSURE_ARG_REASON_RANGE,
    CLOSURE_ARG_RECORD_TYPE,
    CLOSURE_BODY_COLUMNS,
    CLOSURE_CONSTRAINT_UNRECOGNIZED,
    CLOSURE_CONSTRAINT_WORDS,
    CLOSURE_GUARD_NAMES,
    CLOSURE_JOURNAL_ACTION,
    CLOSURE_JOURNAL_NOT_LINKED,
    CLOSURE_KEY_COLUMNS,
    CLOSURE_READ_ARG_UID,
    CLOSURE_READ_COUNT_DIVERGED,
    CLOSURE_REASON_MAX_CHARS,
    CLOSURE_REASON_MIN_CHARS,
    CLOSURE_ROW_ACTOR_UNKNOWN,
    CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY,
    CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY,
    CLOSURE_ROW_AUDIT_LINK_BROKEN,
    CLOSURE_ROW_CODE_OUTSIDE_DOMAIN,
    CLOSURE_ROW_DIGEST_FORM,
    CLOSURE_ROW_DIVERGED,
    CLOSURE_ROW_NAME_WINDOW,
    CLOSURE_ROW_PUBLISHED,
    CLOSURE_ROW_UNREADABLE,
    CLOSURE_ROW_VANISHED,
    CLOSURE_ROWS_MAX,
    CLOSURE_RUN_UID_MAX_CHARS,
    CLOSURE_RUN_UID_MIN_CHARS,
    CLOSURE_WRITE_COUNT_DIVERGED,
    CLOSURE_WRITE_FAILED,
    ClosureRow,
    ClosureWrite,
    WarningClosureDataError,
    WarningClosureSetupError,
    closed_warning_codes,
    closure_insert_statement,
    closure_pair_statement,
    count_warning_closures,
    record_warning_closure,
    warning_closure_row,
    warning_closure_rows,
)
from tests.unit.backtest_rows import record_of

# --- эталонные значения -----------------------------------------------------------------------

ACTOR: Final = UUID("22222222-2222-5222-8222-222222222222")
OTHER_ACTOR: Final = UUID("33333333-3333-5333-8333-333333333333")
MOMENT: Final = datetime(2026, 12, 17, 6, 0, tzinfo=UTC)
NAIVE_MOMENT: Final = MOMENT.replace(tzinfo=None)
REASON: Final = "код разобран вручную, ряд покрыт без разрывов"
RECORD: Final[RunRecord] = record_of()
JOURNAL_ROW_ID: Final = 101

#: Охрана, знакомая носителю по составу, но без своего слова:pairing-ограничение `CHECK` на номер
#: журнала. Срез называет её `CLOSURE_CONSTRAINT_UNRECOGNIZED`, а не подставляет чужое слово.
AUDIT_ID_POSITIVE_CHECK: Final = "ck_backtest_warning_closures_audit_id_positive"


#: Сколько раз сворачивается транзакция, когда база отвергла **вставку строки журнала**: откат
#: делает и примитив (`append_audit_record`, `packages/storage/audit_store.py`), и носитель. Замер
#: — два вызова; второй на уже свёрнутой транзакции безвреден, а ответ за то, что полуизменённого
#: состояния не осталось, держит носитель, а не чужая функция (`ADR-114` п. 5).
ROLLBACKS_AT_JOURNAL_STAGE: Final = 2


class _Absent:
    """Тип знака «ряда нет»: перечитка пары отвечает пустотой.

    `None` для этого не годится: `None` у параметра означает «перечитать тот же ряд, что
    вставили», а не «ряда нет» — два разных состояния сценария.
    """


_ABSENT: Final = _Absent()


def as_session(подмена: object) -> Session:
    """Тип держит границу подмены (`cast`-приём `ADR-099`/`ADR-105` без подавлений `type: ignore`)."""
    return cast("Session", подмена)


def other_record() -> RunRecord:
    """Запись того же прогонового имени, но с другим содержимым половины входа.

    `initial_equity` входит в половину входа, поэтому отпечатки расходятся: ряд подтверждения
    привязан к содержимому, а не к имени прогона (`ADR-114` п. 3).
    """
    return record_of(equity=Decimal("11"))


class _OffsetlessZone(tzinfo):
    """Пояс, у которого `utcoffset()` отвечает `None` (приём `ADR-111`):

    наивный момент отвергает первая половина охраны (`tzinfo is None`), и только этот
    пояс делает различимой вторую половину (`utcoffset() is None`) — перевод знака в
    связке краснеет пробой, а не остаётся зелёной эквивалентностью.
    """

    def utcoffset(self, dt: datetime | None) -> None:
        return None

    def tzname(self, dt: datetime | None) -> str:
        return "offsetless"

    def dst(self, dt: datetime | None) -> None:
        return None


OFFSETLESS_MOMENT: Final = MOMENT.replace(tzinfo=_OffsetlessZone())


def forged_record(run_uid: str) -> RunRecord:
    """Запись, испорченная на уровне своего носителя: имя вне грамматики имени прогона.

    Поля копируются из эталонной записи мимо `__init__` (`ADR-080` отвергает такое имя
    на входе в каталог, а носитель подтверждений обязан отсечь его до базы — проба
    подаёт ровно тот дефект, который охрана описывает).
    """
    record = object.__new__(RunRecord)
    for field in fields(RECORD):
        object.__setattr__(record, field.name, getattr(RECORD, field.name))
    object.__setattr__(record, "run_uid", run_uid)
    return record


class _TamperedRecord(RunRecord):
    """Запись, чей отпечаток половины не по грамматике: носитель обязан отсечь до базы."""

    def digest_inputs(self) -> str:
        return "не-отпечаток"


# --- подставная база ---------------------------------------------------------------------------


class _OrigFailure(Exception):
    """Диагностика драйвера: код состояния и имя охраны — как у живого отказа (`ADR-107` п. 9)."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(
            message_default=message, constraint_name=constraint, sqlstate=sqlstate
        )


def db_failure(
    kind: str, sqlstate: str, message: str = "отказ базы", constraint: str = ""
) -> Exception:
    """Отказ того же класса, что поднимает драйвер: `IntegrityError` или `DBAPIError`."""
    cls = IntegrityError if kind == "integrity" else DatabaseError
    return cls(message, {}, _OrigFailure(sqlstate, message, constraint))


class _RowsResult:
    """Ответ перечня: набор строк отношения так, как его отдаёт `scalars().all()`."""

    def __init__(self, rows: list[BacktestWarningClosure]) -> None:
        self._rows = rows

    def scalars(self) -> _RowsResult:
        return self

    def all(self) -> list[BacktestWarningClosure]:
        return list(self._rows)


class _Result:
    """Ответ `execute`: идентификаторы `RETURNING`, прочитанный ряд или счётчик."""

    def __init__(
        self,
        *,
        ids: tuple[object, ...] = (),
        record: BacktestWarningClosure | None = None,
        count: int | None = None,
    ) -> None:
        self._ids = ids
        self._record = record
        self._count = count

    def scalars(self) -> _Result:
        return self

    def all(self) -> list[object]:
        return list(self._ids)

    def scalar_one_or_none(self) -> BacktestWarningClosure | None:
        return self._record

    def scalar_one(self) -> int:
        assert self._count is not None, "этот ответ не является счётчиком"
        return self._count


class _ScriptedSession:
    """Сеанс по скрипту: каждый `execute` берёт следующий ответ; порядок вызовов — часть пробы.

    Откат и фиксация считаются отдельно: «журнал откатан» и «отката не было» — два разных
    состояния, и оба читаются пробой, а не выводятся из вердикта.
    """

    def __init__(self, script: tuple[object, ...]) -> None:
        self._script = list(script)
        self.statements: list[ClauseElement] = []
        self.rollbacks = 0
        self.commits = 0

    def execute(self, statement: ClauseElement, *_args: object, **_kwargs: object) -> object:
        self.statements.append(statement)
        item = self._script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def rollback(self) -> None:
        self.rollbacks += 1

    def commit(self) -> None:
        self.commits += 1

    def arm(self, position: int, item: object) -> None:
        """Подменить ответ на позиции: проба подаёт отказ конкретного оператора, не переписывая сценарий."""
        self._script[position] = item

    # --- удобство разбора пробами ---

    def texts(self) -> list[str]:
        return [" ".join(str(item).split()) for item in self.statements]

    def index_of(self, fragment: str) -> int:
        for position, text in enumerate(self.texts()):
            if fragment in text:
                return position
        raise AssertionError(f"обращения вида {fragment!r} не было: {self.texts()}")

    def params_of(self, fragment: str) -> dict[str, object]:
        """Значения привязки исполненного обращения: оператор читается параметрами, не текстом."""
        for item in self.statements:
            if fragment in " ".join(str(item).split()):
                params: object = item.compile().params
                if isinstance(params, Mapping):
                    return {str(key): value for key, value in params.items()}
                if isinstance(params, Sequence):
                    first: object = params[0]
                    if isinstance(first, Mapping):
                        return {str(key): value for key, value in first.items()}
                raise AssertionError(f"привязка обращения {fragment!r} не разбирается: {params!r}")
        raise AssertionError(f"обращения вида {fragment!r} не было")


def nested(values: dict[str, object], key: str) -> dict[str, object]:
    """Вложенный документ привязки (`details` строки журнала) тем же разбором, что и верхний слой."""
    value: object = values[key]
    if isinstance(value, Mapping):
        return {str(name): item for name, item in value.items()}
    raise AssertionError(f"привязка `{key}` не является документом: {value!r}")


class _ForbiddenSession:
    """Сеанс, который обязан не понадобиться: отказ аргумента не касается базы (`ADR-114` п. 2)."""

    def __init__(self) -> None:
        self.calls = 0

    def execute(self, statement: ClauseElement, *_args: object, **_kwargs: object) -> object:
        self.calls += 1
        raise AssertionError(f"база тронута до проверки аргументов: {str(statement)[:80]}")

    def rollback(self) -> None:
        raise AssertionError("откат без обращения к базе")


def closure_row(
    *,
    row_id: UUID | None = None,
    warning_code: str = WARNING_FRAGILE,
    run_uid: str = RECORD.run_uid,
    inputs_sha256: str | None = None,
    outcome_sha256: str | None = None,
    confirmed_by: UUID = ACTOR,
    confirmed_at: datetime = MOMENT,
    audit_id: int = JOURNAL_ROW_ID,
) -> BacktestWarningClosure:
    """Строка отношения так, как её вернула бы база: и для перечня, и для перечитки пары."""
    return BacktestWarningClosure(
        id=row_id or uuid4(),
        run_uid=run_uid,
        warning_code=warning_code,
        inputs_sha256=inputs_sha256 if inputs_sha256 is not None else RECORD.digest_inputs(),
        outcome_sha256=outcome_sha256 if outcome_sha256 is not None else RECORD.digest_outcome(),
        confirmed_by=confirmed_by,
        confirmed_at=confirmed_at,
        audit_id=audit_id,
        created_at=MOMENT,
    )


def write_session(
    *,
    existing: BacktestWarningClosure | None = None,
    journal_row_id: int = JOURNAL_ROW_ID,
    inserted: tuple[UUID, ...] = (),
    rereread: BacktestWarningClosure | _Absent | None = None,
    extra: tuple[object, ...] = (),
) -> _ScriptedSession:
    """Сценарий полного вызова: пара, замок, хвост цепочки, журнал, ряд, перечитка пары."""
    written = inserted or (uuid4(),)
    after: BacktestWarningClosure | None
    if isinstance(rereread, _Absent):
        after = None
    elif rereread is not None:
        after = rereread
    else:
        # перечитка ряда, который только что вставили: ряд есть, и он тот же
        after = closure_row(row_id=written[0], audit_id=journal_row_id)
    script: list[object] = [
        _Result(record=existing),  # чтение пары до записи
        _Result(),  # advisory-замок цепочки
        _Result(),  # хвост цепочки (`hash_prev`)
        _Result(ids=(journal_row_id,)),  # INSERT в журнал
        _Result(ids=written),  # INSERT ряда подтверждения
        _Result(record=after),  # перечитка пары
    ]
    script.extend(extra)
    return _ScriptedSession(tuple(script))


def call(
    session: object,
    record: object = RECORD,
    code: object = WARNING_FRAGILE,
    *,
    confirmed_by: object = ACTOR,
    confirmed_at: object = MOMENT,
    reason: object = REASON,
) -> ClosureWrite:
    """Вызов носителя с эталонными аргументами; спорное значение подаётся именованным параметром.

    Тип держит границу подмены (`cast`, тот же приём, что `as_session`): проба подаёт значение
    **чужого типа** — строку вместо учётной записи, наивный момент вместо знающего, — и это
    аргумент пробы, а не обещание носителя.
    """
    return record_warning_closure(
        as_session(session),
        cast("RunRecord", record),
        cast("str", code),
        confirmed_by=cast("UUID", confirmed_by),
        confirmed_at=cast("datetime", confirmed_at),
        reason=cast("str", reason),
    )


def refused(
    call_session: object,
    record: object = RECORD,
    code: object = WARNING_FRAGILE,
    *,
    confirmed_by: object = ACTOR,
    confirmed_at: object = MOMENT,
    reason: object = REASON,
) -> str:
    """Текст отказа носителя: проба обязана читать слово, а не только род исключения."""
    with pytest.raises(WarningClosureDataError) as caught:
        call(
            call_session,
            record,
            code,
            confirmed_by=confirmed_by,
            confirmed_at=confirmed_at,
            reason=reason,
        )
    return str(caught.value)


# --- проверки обращения: до всякого обращения к базе -------------------------------------------


def test_носитель_требует_разобранную_запись_а_не_тройку_значений() -> None:
    """Тройка значений открывает второй способ описать подтверждение и расходится с носителем."""
    session = _ForbiddenSession()
    message = refused(session, "run-2026-12-17-a1")
    assert CLOSURE_ARG_RECORD_TYPE in message
    assert session.calls == 0


def test_код_вне_домена_предупреждений_отказывается() -> None:
    for code in ("SUSPECT_MISMATCH", "fragile", ""):
        session = _ForbiddenSession()
        message = refused(session, RECORD, code=code)
        assert CLOSURE_ARG_CODE_UNKNOWN in message
        # ветвь писателя отличается от ветви предиката текстом ссылки на слой домена
        # (закрытие ряда `R101` матрицы подмен `ADR-115`): снятый отказ писателя иначе
        # прикрывается тем же словом из предиката пары
        assert "packages/backtest/warnings.py" not in message, (
            "отказ назвал ветвь предиката пары, а не писателя: снятая охрана писателя"
            "прикрыта чужой ветвью"
        )
        assert session.calls == 0


def test_подтверждение_без_автора_не_является_подтверждением() -> None:
    session = _ForbiddenSession()
    message = refused(session, RECORD, confirmed_by=str(ACTOR))
    assert CLOSURE_ARG_ACTOR_MISSING in message


def test_момент_подтверждения_обязан_быть_предъявлен() -> None:
    session = _ForbiddenSession()
    message = refused(session, RECORD, confirmed_at=None)
    assert CLOSURE_ARG_MOMENT_MISSING in message
    # три ветви охраны момента различаются текстом, иначе снятая первая ветвь
    # прикрывается второй ветвью того же слова (закрытие `R084`, `ADR-115`)
    assert "предъявлен" in message, "отказ не назвал ветвь «момента нет»"
    assert "не разбирается" not in message


def test_текстовый_момент_отсекается_до_писателя() -> None:
    """Тот же род дефекта, что у моментных слов риск-гейта (`ADR-110`): форма, а не значение."""
    session = _ForbiddenSession()
    message = refused(session, RECORD, confirmed_at=MOMENT.isoformat())
    assert CLOSURE_ARG_MOMENT_MISSING in message
    assert "не разбирается" in message, "отказ не назвал ветвь «момент не datetime`»"
    assert "предъявлен" not in message


def test_момент_без_пояса_отказывается_своим_словом() -> None:
    session = _ForbiddenSession()
    assert CLOSURE_ARG_MOMENT_NOT_AWARE in refused(session, RECORD, confirmed_at=NAIVE_MOMENT)


def test_пустое_пояснение_не_является_явным_подтверждением() -> None:
    for reason in ("", "   ", "\n"):
        session = _ForbiddenSession()
        assert CLOSURE_ARG_REASON_BLANK in refused(session, RECORD, reason=reason)
        assert session.calls == 0


def test_пояснение_вне_окна_называет_это_окно() -> None:
    for reason in ("ок", "о" * (CLOSURE_REASON_MAX_CHARS + 1)):
        session = _ForbiddenSession()
        message = refused(session, RECORD, reason=reason)
        assert CLOSURE_ARG_REASON_RANGE in message
        assert f"{CLOSURE_REASON_MAX_CHARS}" in message, "число окна обязано читаться из текста"


# --- предикаты и операторы: границы и закрытость -----------------------------------------------


def test_предикат_пары_отказывается_на_имени_вне_окна_грамматики() -> None:
    with pytest.raises(WarningClosureDataError) as caught:
        closure_pair_statement("run", WARNING_FRAGILE)
    assert CLOSURE_READ_ARG_UID in str(caught.value)


def test_предикат_пары_отказывается_на_коде_вне_домена() -> None:
    with pytest.raises(WarningClosureDataError) as caught:
        closure_pair_statement(RECORD.run_uid, "WARNING_UNKNOWN")
    assert CLOSURE_ARG_CODE_UNKNOWN in str(caught.value)


def test_оператор_вставки_не_содержит_замены() -> None:
    """У append-only ряда нет ветви замены: `ON CONFLICT DO UPDATE` отменил бы чужое согласие."""
    statement = closure_insert_statement(
        run_uid=RECORD.run_uid,
        warning_code=WARNING_FRAGILE,
        inputs_sha256=RECORD.digest_inputs(),
        outcome_sha256=RECORD.digest_outcome(),
        confirmed_by=ACTOR,
        confirmed_at=MOMENT,
        audit_id=JOURNAL_ROW_ID,
    )
    text = " ".join(str(statement).split()).upper()
    assert "ON CONFLICT" not in text
    assert "DO UPDATE" not in text
    assert "DO NOTHING" not in text


def test_оператор_вставки_пишет_половины_и_автора_значением() -> None:
    statement = closure_insert_statement(
        run_uid=RECORD.run_uid,
        warning_code=WARNING_FRAGILE,
        inputs_sha256=RECORD.digest_inputs(),
        outcome_sha256=RECORD.digest_outcome(),
        confirmed_by=ACTOR,
        confirmed_at=MOMENT,
        audit_id=JOURNAL_ROW_ID,
    )
    text = " ".join(str(statement).split())
    for column in ("run_uid", "warning_code", "inputs_sha256", "outcome_sha256", "confirmed_by"):
        assert column in text, column


def test_номера_строк_журнала_и_подтверждения_выдаёт_база() -> None:
    """Своих счётчиков у подтверждения нет (`TZ §2.7`), и пустого заводского значения тоже нет."""
    statement = closure_insert_statement(
        run_uid=RECORD.run_uid,
        warning_code=WARNING_FRAGILE,
        inputs_sha256=RECORD.digest_inputs(),
        outcome_sha256=RECORD.digest_outcome(),
        confirmed_by=ACTOR,
        confirmed_at=MOMENT,
        audit_id=JOURNAL_ROW_ID,
    )
    text = " ".join(str(statement).split())
    assert "DEFAULT" not in text.split("VALUES", 1)[1]
    # номера выдаёт база: исполнитель навешивает `RETURNING` в точке вызова
    session = write_session()
    call(session)
    written = session.texts()[
        session.index_of(f"INSERT INTO {BacktestWarningClosure.__tablename__}")
    ]
    assert "RETURNING" in written.upper(), written
    assert "id" in written.split("RETURNING", 1)[1]


# --- успешная запись ----------------------------------------------------------------------------


def test_запись_пишет_журнал_до_ряда_а_пару_перечитывает_после() -> None:
    row_id = uuid4()
    session = write_session(inserted=(row_id,), rereread=closure_row(row_id=row_id))
    outcome = call(session)
    assert outcome.verdict == CLOSURE_ROW_PUBLISHED
    assert outcome.closure_id == row_id
    assert outcome.audit_id == JOURNAL_ROW_ID
    assert outcome.existing is None
    assert session.rollbacks == 0
    journal_at = session.index_of("INSERT INTO audit_log")
    row_at = session.index_of(f"INSERT INTO {BacktestWarningClosure.__tablename__}")
    assert journal_at < row_at, session.texts()
    assert session.index_of("pg_advisory_xact_lock") < journal_at
    assert session.texts()[-1] == session.texts()[0], "перечитка идёт предикатом пары"


def test_число_обращений_к_базе_у_одного_закрытия_фиксировано() -> None:
    """Шесть обращений и ни одним больше: лишнее чтение означало бы второй счёт состояния."""
    session = write_session()
    call(session)
    assert len(session.statements) == 6, session.texts()


def test_строка_журнала_описывает_то_же_согласие_что_и_ряд() -> None:
    """Момент события и момент подтверждения — одно значение: пара не может разойтись по часам."""
    session = write_session()
    call(session, RECORD, WARNING_FORCED_EXITS)
    params = session.params_of("INSERT INTO audit_log")
    assert params["action"] == CLOSURE_JOURNAL_ACTION
    assert params["actor"] == ACTOR
    assert params["at"] == MOMENT
    assert params["entity_id"] == RECORD.run_uid
    details = nested(params, "details")
    assert details["warning_code"] == WARNING_FORCED_EXITS
    assert details["run_uid"] == RECORD.run_uid
    assert details["inputs_sha256"] == RECORD.digest_inputs()
    assert details["outcome_sha256"] == RECORD.digest_outcome()
    assert details["confirmed_at"] == MOMENT.isoformat()
    assert details["reason"] == REASON


def test_ряд_привязан_к_содержимому_а_не_к_имени_прогона() -> None:
    session = write_session()
    call(session)
    params = session.params_of(f"INSERT INTO {BacktestWarningClosure.__tablename__}")
    assert params["inputs_sha256"] == RECORD.digest_inputs()
    assert params["outcome_sha256"] == RECORD.digest_outcome()
    assert params["audit_id"] == JOURNAL_ROW_ID
    assert params["confirmed_by"] == ACTOR


def test_подтверждение_обязано_ссылаться_на_свою_строку_журнала() -> None:
    """Значение `audit_id` ряда — номер только что записанного события, а не прочитанный ранее."""
    session = write_session(journal_row_id=777)
    outcome = call(session)
    assert outcome.audit_id == 777
    assert (
        session.params_of(f"INSERT INTO {BacktestWarningClosure.__tablename__}")["audit_id"] == 777
    )


@pytest.mark.parametrize(
    "code",
    [WARNING_FRAGILE, WARNING_GAPS_IN_DATA, WARNING_FORCED_EXITS, WARNING_LOOKAHEAD_DISABLED],
)
def test_носитель_подтверждает_каждый_код_домена(code: str) -> None:
    """Домен кодов `§11.4` замкнут четырьмя написаниями: у каждого — своё подтверждение."""
    row_id = uuid4()
    session = write_session(
        inserted=(row_id,), rereread=closure_row(row_id=row_id, warning_code=code)
    )
    outcome = call(session, RECORD, code)
    assert outcome.verdict == CLOSURE_ROW_PUBLISHED
    assert outcome.warning_code == code
    assert session.index_of("INSERT INTO audit_log") < session.index_of(
        f"INSERT INTO {BacktestWarningClosure.__tablename__}"
    )


# --- повтор доставки: состояния, а не ошибки ----------------------------------------------------


def test_повтор_того_же_подтверждения_не_пишет_ни_ряда_ни_журнала() -> None:
    """Тело ряда совпало: состояние уже закрыто, и второй строки журнала не будет."""
    existing = closure_row()
    session = _ScriptedSession((_Result(record=existing),))
    outcome = call(session)
    assert outcome.verdict == CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY
    assert outcome.existing is not None
    assert outcome.existing.id == existing.id
    assert outcome.closure_id is None
    assert outcome.audit_id is None
    assert len(session.statements) == 1, session.texts()
    assert session.rollbacks == 0


def test_чужое_подтверждение_называет_другое_тело_и_отвечает_прочитанным_рядом() -> None:
    existing = closure_row(confirmed_by=OTHER_ACTOR)
    session = _ScriptedSession((_Result(record=existing),))
    outcome = call(session)
    assert outcome.verdict == CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY
    assert outcome.existing is not None
    assert outcome.existing.confirmed_by == OTHER_ACTOR


def test_то_же_имя_прогона_с_другим_содержимым_не_есть_тот_же_акт() -> None:
    """Ряд записан отпечатками половин: другое содержимое — другой акт, а не повтор."""
    session = _ScriptedSession((_Result(record=closure_row()),))
    assert call(session, other_record()).verdict == CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY


def test_то_же_содержимое_другим_автором_тоже_другой_акт() -> None:
    session = _ScriptedSession((_Result(record=closure_row(confirmed_by=OTHER_ACTOR)),))
    assert call(session).verdict == CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY


# --- гонка и расхождение счётцев ----------------------------------------------------------------


def _race_session(
    raced: BacktestWarningClosure | None, constraint: str = CLOSURE_UNIQUE_KEY_NAME
) -> _ScriptedSession:
    return _ScriptedSession(
        (
            _Result(),
            _Result(),
            _Result(),
            _Result(ids=(JOURNAL_ROW_ID,)),
            db_failure("integrity", "23505", "duplicate key value", constraint),
            _Result(record=raced),
        )
    )


def test_гонка_уникальности_откатывает_журнал_и_перечитывает_пару() -> None:
    raced = closure_row(confirmed_by=OTHER_ACTOR, audit_id=202)
    session = _race_session(raced)
    outcome = call(session)
    assert outcome.verdict == CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY
    assert outcome.existing is not None
    assert outcome.existing.confirmed_by == OTHER_ACTOR
    assert session.rollbacks == 1, "строка журнала откатана — журнал остаётся непрерывным"
    assert session.texts()[-1] == session.texts()[0], "перечитка идёт предикатом пары"
    assert len(session.statements) == 6, session.texts()


def test_гонка_того_же_акта_называется_повтором_а_не_чужим_решением() -> None:
    session = _race_session(closure_row())
    assert call(session).verdict == CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY


def test_гонка_без_перечитываемого_ряда_называет_исчезновение_пары() -> None:
    session = _race_session(None)
    message = refused(session)
    assert CLOSURE_ROW_VANISHED in message
    assert session.rollbacks == 1


def test_перечитанный_ряд_разошёлся_с_тем_что_вернул_оператор() -> None:
    """Ряд есть, но тело не то: счётцы носителя и исполнителя расходятся, ряд откатывается."""
    session = write_session(rereread=closure_row(audit_id=JOURNAL_ROW_ID + 1))
    message = refused(session)
    assert CLOSURE_ROW_DIVERGED in message
    assert session.rollbacks == 1


def test_оператор_вернул_два_идентификатора_и_журнал_откатан() -> None:
    session = write_session(inserted=(uuid4(), uuid4()), rereread=closure_row())
    message = refused(session)
    assert CLOSURE_WRITE_COUNT_DIVERGED in message
    assert session.rollbacks == 1


# --- разбор отказа базы: по имени охраны, а не по прозе -----------------------------------------


@pytest.mark.parametrize(
    ("sqlstate", "constraint", "word"),
    [
        ("23503", CLOSURE_ACTOR_FK_NAME, CLOSURE_ROW_ACTOR_UNKNOWN),
        ("23503", CLOSURE_AUDIT_FK_NAME, CLOSURE_ROW_AUDIT_LINK_BROKEN),
        ("23514", CLOSURE_CODE_DOMAIN_CHECK_NAME, CLOSURE_ROW_CODE_OUTSIDE_DOMAIN),
        ("23514", CLOSURE_RUN_UID_LENGTH_CHECK_NAME, CLOSURE_ROW_NAME_WINDOW),
        ("23514", CLOSURE_INPUTS_FORMAT_CHECK_NAME, CLOSURE_ROW_DIGEST_FORM),
        ("23514", CLOSURE_OUTCOME_FORMAT_CHECK_NAME, CLOSURE_ROW_DIGEST_FORM),
        ("23514", AUDIT_ID_POSITIVE_CHECK, CLOSURE_CONSTRAINT_UNRECOGNIZED),
        ("23503", "fk_some_other_relation", CLOSURE_CONSTRAINT_UNRECOGNIZED),
        ("42501", "", CLOSURE_WRITE_FAILED),
        ("23505", "uq_another_relation", CLOSURE_CONSTRAINT_UNRECOGNIZED),
    ],
)
def test_охрана_базы_называется_своим_словом(sqlstate: str, constraint: str, word: str) -> None:
    """`CHECK` и внешний ключ приходят одним кодом — различает их имя охраны (`ADR-107` п. 6)."""
    session = write_session()
    session.arm(4, db_failure("integrity", sqlstate, f"отказ {sqlstate}", constraint))
    message = refused(session)
    assert word in message, (sqlstate, constraint, message)
    assert session.rollbacks == 1


def test_отказ_роли_приложения_не_выглядит_нарушением_ограничения() -> None:
    """`42501` — предпосылка сломана, а не «охрана сработала»: слова разные намеренно."""
    session = write_session()
    session.arm(4, db_failure("dbapi", "42501", "permission denied for table", ""))
    message = refused(session)
    assert CLOSURE_WRITE_FAILED in message
    assert CLOSURE_CONSTRAINT_UNRECOGNIZED not in message


def test_имя_охраны_ищется_в_тексте_если_диагностика_его_не_выставила() -> None:
    """Драйвер законно не заполняет `constraint_name` — имя ищется в тексте отказа базы."""
    failure = _OrigFailure("23503", f'нарушение "{CLOSURE_ACTOR_FK_NAME}"', "")
    failure.diag = SimpleNamespace(message_default="", constraint_name="", sqlstate="23503")
    error = IntegrityError("insert", {}, failure)
    session = write_session()
    session.arm(4, error)
    assert CLOSURE_ROW_ACTOR_UNKNOWN in refused(session)


def test_разбор_содержит_код_состояния_и_имя_охраны() -> None:
    session = write_session()
    session.arm(4, db_failure("integrity", "23503", "ряд не подошёл", CLOSURE_AUDIT_FK_NAME))
    message = refused(session)
    assert "23503" in message
    assert CLOSURE_AUDIT_FK_NAME in message


def test_отказ_внутри_примитива_журнала_не_называется_словом_ряда() -> None:
    """Стадия отличает «событие не записано» от «ряд не подошёл» (`ADR-114` п. 5)."""
    session = _ScriptedSession(
        (
            _Result(),
            _Result(),
            _Result(),
            db_failure("integrity", "40001", "серилизация не состоялась", ""),
        )
    )
    message = refused(session)
    assert CLOSURE_JOURNAL_NOT_LINKED in message
    assert CLOSURE_WRITE_FAILED not in message
    assert session.rollbacks == ROLLBACKS_AT_JOURNAL_STAGE
    assert len(session.statements) == 4, session.texts()


def test_страж_развилки_цепочки_не_порождает_ряда_подтверждения() -> None:
    """Отказ примитива журнала (`AuditChainConflictError`) — тот же род: ряда нет, откат есть."""
    session = _ScriptedSession(
        (
            _Result(),
            _Result(),
            _Result(),
            AuditChainConflictError("хвост цепочки уже занят другой строкой"),
        )
    )
    with pytest.raises(WarningClosureDataError) as caught:
        call(session)
    assert CLOSURE_JOURNAL_NOT_LINKED in str(caught.value)
    assert not isinstance(
        caught.value, AuditRecordError | AuditAppendError
    ), "носитель не отдаёт наружу чужой класс отказа"
    assert session.rollbacks == 1
    assert len(session.statements) == 4, session.texts()


@pytest.mark.parametrize(
    ("sqlstate", "constraint"),
    [("23503", "fk_audit_log_actor_users"), ("23505", "ix_audit_log_hash_prev_linked")],
)
def test_отказ_вставки_журнала_по_охране_не_называется_словом_ряда(
    sqlstate: str, constraint: str
) -> None:
    """Стадия решает род слова: база отвергла событие — слова записываемого ряда не произносятся."""
    session = write_session()
    session.arm(3, db_failure("integrity", sqlstate, f"охрана {constraint}", constraint))
    message = refused(session)
    assert CLOSURE_JOURNAL_NOT_LINKED in message
    assert CLOSURE_ROW_ACTOR_UNKNOWN not in message
    assert CLOSURE_WRITE_FAILED not in message
    assert session.rollbacks == ROLLBACKS_AT_JOURNAL_STAGE


def test_журнал_не_назвал_натуральный_номер_строки() -> None:
    session = write_session(journal_row_id=0)
    message = refused(session)
    assert CLOSURE_JOURNAL_NOT_LINKED in message
    assert session.rollbacks == 1
    assert len(session.statements) == 4, session.texts()


# --- чтение состояния ---------------------------------------------------------------------------


def test_чтение_пары_отвечает_ряд_или_пустоту() -> None:
    stored = closure_row()
    filled = _ScriptedSession((_Result(record=stored),))
    read = warning_closure_row(as_session(filled), RECORD.run_uid, WARNING_FRAGILE)
    assert read is not None
    assert read.id == stored.id
    assert read.warning_code == WARNING_FRAGILE
    assert read.body()[:2] == (RECORD.digest_inputs(), RECORD.digest_outcome())
    empty = _ScriptedSession((_Result(),))
    assert warning_closure_row(as_session(empty), RECORD.run_uid, WARNING_FRAGILE) is None


def test_чтение_пары_не_меняет_состояние() -> None:
    session = _ScriptedSession((_Result(),))
    warning_closure_row(as_session(session), RECORD.run_uid, WARNING_FRAGILE)
    assert session.commits == 0
    assert session.rollbacks == 0
    assert len(session.statements) == 1


def test_перечень_рядов_прогона_и_его_счётчик_сверяются() -> None:
    rows = [
        closure_row(warning_code=WARNING_FRAGILE),
        closure_row(warning_code=WARNING_FORCED_EXITS),
    ]
    session = _ScriptedSession((_RowsResult(rows), _Result(count=len(rows))))
    read = warning_closure_rows(as_session(session), RECORD.run_uid)
    assert {item.warning_code for item in read} == {WARNING_FRAGILE, WARNING_FORCED_EXITS}


def test_расхождение_перечня_и_счётчика_называется_словом() -> None:
    """Перечень короче счётчика по тому же условию — расхождение, а не «закрыта половина кодов»."""
    session = _ScriptedSession(
        (_RowsResult([closure_row(warning_code=WARNING_FRAGILE)]), _Result(count=5))
    )
    with pytest.raises(WarningClosureDataError) as caught:
        warning_closure_rows(as_session(session), RECORD.run_uid)
    assert CLOSURE_READ_COUNT_DIVERGED in str(caught.value)


def test_полный_до_потолка_перечень_законен_а_недоведённый_называется() -> None:
    """Усечение перечня прикрыто вторым счётом: молча усечённый перечень выглядел бы «закрыто всё»."""
    full_rows = [closure_row() for _ in range(CLOSURE_ROWS_MAX)]
    full = _ScriptedSession((_RowsResult(full_rows), _Result(count=CLOSURE_ROWS_MAX + 3)))
    assert len(warning_closure_rows(as_session(full), RECORD.run_uid)) == CLOSURE_ROWS_MAX
    broken = _ScriptedSession((_RowsResult(full_rows[:-1]), _Result(count=CLOSURE_ROWS_MAX + 1)))
    with pytest.raises(WarningClosureDataError) as caught:
        warning_closure_rows(as_session(broken), RECORD.run_uid)
    assert CLOSURE_READ_COUNT_DIVERGED in str(caught.value)


def test_половины_отпечатка_передаются_парой() -> None:
    """Одна половина — усечённое условие: второй отпечаток обязан быть предъявлен."""
    session = _ForbiddenSession()
    with pytest.raises(WarningClosureDataError) as caught:
        warning_closure_rows(
            as_session(session), RECORD.run_uid, inputs_sha256=RECORD.digest_inputs()
        )
    assert CLOSURE_READ_ARG_UID in str(caught.value)
    assert session.calls == 0


def test_отпечаток_не_по_грамматике_отказывается_до_базы() -> None:
    session = _ForbiddenSession()
    digest = "zz" + RECORD.digest_inputs()[2:]
    with pytest.raises(WarningClosureDataError) as caught:
        warning_closure_rows(
            as_session(session), RECORD.run_uid, inputs_sha256=digest, outcome_sha256=digest
        )
    assert CLOSURE_READ_ARG_UID in str(caught.value)


def test_имя_прогона_для_чтения_обязано_быть_в_окне_грамматики() -> None:
    for name in ("run", "r" * 65):
        session = _ForbiddenSession()
        with pytest.raises(WarningClosureDataError) as caught:
            warning_closure_rows(as_session(session), name)
        assert CLOSURE_READ_ARG_UID in str(caught.value)
        counter = _ForbiddenSession()
        with pytest.raises(WarningClosureDataError) as caught:
            count_warning_closures(as_session(counter), name)
        assert CLOSURE_READ_ARG_UID in str(caught.value)
        assert session.calls == 0
        assert counter.calls == 0


def test_закрытые_коды_выводятся_по_содержимому_записи() -> None:
    rows = [closure_row(warning_code=WARNING_FRAGILE)]
    session = _ScriptedSession((_RowsResult(rows), _Result(count=1)))
    assert closed_warning_codes(as_session(session), RECORD) == frozenset({WARNING_FRAGILE})
    text = session.texts()[0]
    assert "inputs_sha256" in text, "в предикате перечня половина входа"
    assert "outcome_sha256" in text, "в предикате перечня половина результата"


def test_закрытые_коды_пусты_когда_подтверждений_нет() -> None:
    session = _ScriptedSession((_RowsResult([]), _Result(count=0)))
    assert closed_warning_codes(as_session(session), RECORD) == frozenset()


def test_закрытые_коды_ищутся_по_содержимому_записи_а_не_по_имени_прогона() -> None:
    """В предикате перечня обе половины отпечатка: иначе «закрыто» относилось бы к другой записи."""
    session = _ScriptedSession((_RowsResult([]), _Result(count=0)))
    closed_warning_codes(as_session(session), RECORD)
    params = session.params_of("SELECT backtest_warning_closures")
    assert params["inputs_sha256_1"] == RECORD.digest_inputs()
    assert params["outcome_sha256_1"] == RECORD.digest_outcome()
    assert session.commits == 0
    assert session.rollbacks == 0


def test_состояние_закрытия_требует_разобранную_запись() -> None:
    session = _ForbiddenSession()
    with pytest.raises(WarningClosureDataError) as caught:
        # граница подмены: проба предъявляет голое имя прогона вместо разобранной записи
        closed_warning_codes(as_session(session), cast("RunRecord", RECORD.run_uid))
    assert CLOSURE_ARG_RECORD_TYPE in str(caught.value)


def test_число_подтверждений_одним_агрегатом() -> None:
    session = _ScriptedSession((_Result(count=2),))
    assert count_warning_closures(as_session(session), RECORD.run_uid) == 2
    assert len(session.statements) == 1
    assert "count(" in session.texts()[0]


# --- отображение прочитанного ряда ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("warning_code", "SUSPECT_MISMATCH"),
        ("inputs_sha256", "not-a-digest"),
        ("outcome_sha256", "Z" * 64),
        ("run_uid", "run"),
        ("confirmed_at", NAIVE_MOMENT),
        ("audit_id", 0),
        ("confirmed_at", MOMENT.isoformat()),
    ],
)
def test_отображение_ряда_отвергает_расхождение_со_схемой(field: str, value: object) -> None:
    """Ряд, который база приняла, а слой не узнаёт, называется при чтении, а не в карточке.

    Значение ставится `object.__setattr__` (приём `tests/unit/test_instrument_store.py`): ряд
    пришёл из базы, где его записали в обход приложения, и правится то поле, которое проверяется.
    """
    broken = closure_row()
    object.__setattr__(broken, field, value)
    session = _ScriptedSession((_Result(record=broken),))
    with pytest.raises(WarningClosureDataError) as caught:
        warning_closure_row(as_session(session), RECORD.run_uid, WARNING_FRAGILE)
    assert CLOSURE_ROW_UNREADABLE in str(caught.value)


def test_прочитанный_ряд_обязан_иметь_номер_строки() -> None:
    row = closure_row()
    # Номер строки убирается так, как его убрал бы носитель, правивший ряд в обход приложения
    # (приём `tests/unit/test_instrument_store.py`: значение ставится `object.__setattr__`).
    object.__setattr__(row, "id", None)
    session = _ScriptedSession((_Result(record=row),))
    with pytest.raises(WarningClosureDataError) as caught:
        warning_closure_row(as_session(session), RECORD.run_uid, WARNING_FRAGILE)
    assert CLOSURE_ROW_UNREADABLE in str(caught.value)


def test_пустота_пары_не_есть_отказ_чтения() -> None:
    """«Кода не закрывали» отличается от «мы не посмотрели»: предикат исполнен, ответ пуст."""
    session = _ScriptedSession((_Result(),))
    assert warning_closure_row(as_session(session), RECORD.run_uid, WARNING_GAPS_IN_DATA) is None
    assert len(session.statements) == 1


# --- тело вызова: вердикт обязан отвечать за идентификаторы ---------------------------------------


def _row_value() -> ClosureRow:
    return ClosureRow(
        id=uuid4(),
        run_uid=RECORD.run_uid,
        warning_code=WARNING_FRAGILE,
        inputs_sha256=RECORD.digest_inputs(),
        outcome_sha256=RECORD.digest_outcome(),
        confirmed_by=ACTOR,
        confirmed_at=MOMENT,
        audit_id=JOURNAL_ROW_ID,
        created_at=MOMENT,
    )


def test_вердикт_вне_закрытого_перечня_отказывается() -> None:
    with pytest.raises(WarningClosureSetupError):
        ClosureWrite(
            verdict="CLOSURE_ROW_REPLACED",
            run_uid=RECORD.run_uid,
            warning_code=WARNING_FRAGILE,
            closure_id=None,
            audit_id=None,
            existing=None,
        )


def test_опубликованный_ряд_обязан_назвать_оба_номера() -> None:
    """«Опубликовано» без номера журнала означало бы событие, которого нет, и наоборот."""
    for closure_id, audit_id in ((None, JOURNAL_ROW_ID), (uuid4(), None)):
        with pytest.raises(WarningClosureDataError) as caught:
            ClosureWrite(
                verdict=CLOSURE_ROW_PUBLISHED,
                run_uid=RECORD.run_uid,
                warning_code=WARNING_FRAGILE,
                closure_id=closure_id,
                audit_id=audit_id,
                existing=None,
            )
        assert CLOSURE_WRITE_COUNT_DIVERGED in str(caught.value)


def test_отказ_уже_закрыто_обязан_назвать_каким_подтверждением() -> None:
    with pytest.raises(WarningClosureDataError) as caught:
        ClosureWrite(
            verdict=CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY,
            run_uid=RECORD.run_uid,
            warning_code=WARNING_FRAGILE,
            closure_id=None,
            audit_id=None,
            existing=None,
        )
    assert CLOSURE_ROW_VANISHED in str(caught.value)


def test_отказ_уже_закрыто_не_имеет_идентификаторов_записи() -> None:
    with pytest.raises(WarningClosureDataError) as caught:
        ClosureWrite(
            verdict=CLOSURE_ROW_ALREADY_CLOSED_OTHER_BODY,
            run_uid=RECORD.run_uid,
            warning_code=WARNING_FRAGILE,
            closure_id=uuid4(),
            audit_id=None,
            existing=_row_value(),
        )
    assert CLOSURE_WRITE_COUNT_DIVERGED in str(caught.value)


def test_пара_отвечает_на_тот_же_прогон_и_тот_же_код() -> None:
    write = ClosureWrite(
        verdict=CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY,
        run_uid=RECORD.run_uid,
        warning_code=WARNING_FRAGILE,
        closure_id=None,
        audit_id=None,
        existing=_row_value(),
    )
    assert write.existing is not None
    assert write.existing.run_uid == write.run_uid
    assert write.existing.warning_code == write.warning_code


def test_тело_ряда_описано_одной_точкой() -> None:
    """Повтор доставки сверяется кортежем тела; второго описания тела в модуле быть не может."""
    body = _row_value().body()
    assert len(body) == len(CLOSURE_BODY_COLUMNS)
    assert body[:2] == (RECORD.digest_inputs(), RECORD.digest_outcome())
    assert CLOSURE_BODY_COLUMNS[:2] == ("inputs_sha256", "outcome_sha256")


def test_ряд_отличается_только_номером_журнала_и_это_то_же_подтверждение() -> None:
    """Тело ряда не включает номер события: то же согласие, записанное один раз, — повтор.

    Названная граница: различает подтверждения содержимое и автор, а не номер строки журнала,
    потому что номер ряд получает от той же транзакции, что его породила.
    """
    existing = closure_row(audit_id=999)
    session = _ScriptedSession((_Result(record=existing),))
    assert call(session).verdict == CLOSURE_ROW_ALREADY_CLOSED_SAME_BODY


# --- закрытость перечней и пар «имя охраны ↔ слово» ----------------------------------------------


def test_каждая_знакомая_охрана_называет_слово_из_перечня_отказов() -> None:
    assert set(CLOSURE_CONSTRAINT_WORDS) == set(CLOSURE_GUARD_NAMES) - {CLOSURE_UNIQUE_KEY_NAME}
    for word in CLOSURE_CONSTRAINT_WORDS.values():
        assert word in CLOSURE_ALL_REFUSALS


def test_охране_ключевой_пары_не_соответствует_слово_отказа() -> None:
    """Её срабатывание — состояние «уже закрыто», а не отказ: вердикт, а не слово.

    Мёртвое слово отказа для этой охраны было бы находкой `ADR-105` п. 14 (перечень без
    производителя), поэтому словарь её не содержит, а имя остаётся знакомым токену разбора.
    """
    assert CLOSURE_UNIQUE_KEY_NAME not in CLOSURE_CONSTRAINT_WORDS
    assert CLOSURE_UNIQUE_KEY_NAME in CLOSURE_GUARD_NAMES


def test_имя_охраны_уникально_и_попадает_в_каталог_схемы() -> None:
    assert len(set(CLOSURE_GUARD_NAMES)) == len(CLOSURE_GUARD_NAMES)
    assert set(CLOSURE_GUARD_NAMES) == {
        CLOSURE_UNIQUE_KEY_NAME,
        CLOSURE_ACTOR_FK_NAME,
        CLOSURE_AUDIT_FK_NAME,
        CLOSURE_CODE_DOMAIN_CHECK_NAME,
        CLOSURE_RUN_UID_LENGTH_CHECK_NAME,
        CLOSURE_INPUTS_FORMAT_CHECK_NAME,
        CLOSURE_OUTCOME_FORMAT_CHECK_NAME,
    }


def test_имя_события_журнала_совпадает_с_константой_носителя() -> None:
    assert CLOSURE_JOURNAL_ACTION == "backtest.warning_closed"


def test_каждое_слово_отказа_производится_хотя_бы_одной_пробой() -> None:
    """Закрытый перечень без производителя — находка `ADR-105` п. 14: здесь её быть не может."""
    produced = {
        CLOSURE_ARG_RECORD_TYPE,
        CLOSURE_ARG_CODE_UNKNOWN,
        CLOSURE_ARG_ACTOR_MISSING,
        CLOSURE_ARG_MOMENT_MISSING,
        CLOSURE_ARG_MOMENT_NOT_AWARE,
        CLOSURE_ARG_REASON_BLANK,
        CLOSURE_ARG_REASON_RANGE,
        CLOSURE_ROW_NAME_WINDOW,
        CLOSURE_ROW_DIGEST_FORM,
        CLOSURE_ROW_ACTOR_UNKNOWN,
        CLOSURE_ROW_AUDIT_LINK_BROKEN,
        CLOSURE_ROW_CODE_OUTSIDE_DOMAIN,
        CLOSURE_ROW_VANISHED,
        CLOSURE_ROW_DIVERGED,
        CLOSURE_WRITE_COUNT_DIVERGED,
        CLOSURE_JOURNAL_NOT_LINKED,
        CLOSURE_CONSTRAINT_UNRECOGNIZED,
        CLOSURE_WRITE_FAILED,
        CLOSURE_READ_ARG_UID,
        CLOSURE_ROW_UNREADABLE,
        CLOSURE_READ_COUNT_DIVERGED,
    }
    assert produced == set(CLOSURE_ALL_REFUSALS), sorted(set(CLOSURE_ALL_REFUSALS) - produced)


def test_перечни_слов_не_пересекаются_с_носителями_каталога_и_риск_гейта() -> None:
    """Одно слово у двух носителей — два разных утверждения в одном тексте отказа."""
    foreign = (
        set(RISK_LIMIT_REFUSALS)
        | set(RISK_EVENT_REFUSALS)
        | set(RISK_EVENT_LAYER_REFUSALS)
        | set(INSTRUMENT_ALL_REFUSALS)
        | set(SNAPSHOT_ALL_REFUSALS)
    )
    assert set(CLOSURE_ALL_REFUSALS) & foreign == set()


# --- закрытия дыр, найденных матрицей подмен (`ADR-115`) ---------------------------------------

#: Начертания операторов, сверяемые **текстом целиком** (приём `ADR-098` п. 15 и `ADR-107`:
#: «оффлайн и исполнитель видят один текст»). Подмена знака в предикате или порядка колонок
#: меняет начертание, и ряд матрицы краснеет здесь, а не остаётся зелёным потому, что
#: оффлайн-нога никогда не исполняла SQL.
_PAIR_SQL_115: Final = (
    "SELECT backtest_warning_closures.id, backtest_warning_closures.run_uid, "
    "backtest_warning_closures.warning_code, backtest_warning_closures.inputs_sha256, "
    "backtest_warning_closures.outcome_sha256, backtest_warning_closures.confirmed_by, "
    "backtest_warning_closures.confirmed_at, backtest_warning_closures.audit_id, "
    "backtest_warning_closures.created_at FROM backtest_warning_closures "
    "WHERE backtest_warning_closures.run_uid = :run_uid_1 AND "
    "backtest_warning_closures.warning_code = :warning_code_1"
)
_ROWS_SQL_115: Final = (
    "SELECT backtest_warning_closures.id, backtest_warning_closures.run_uid, "
    "backtest_warning_closures.warning_code, backtest_warning_closures.inputs_sha256, "
    "backtest_warning_closures.outcome_sha256, backtest_warning_closures.confirmed_by, "
    "backtest_warning_closures.confirmed_at, backtest_warning_closures.audit_id, "
    "backtest_warning_closures.created_at FROM backtest_warning_closures "
    "WHERE backtest_warning_closures.run_uid = :run_uid_1 AND "
    "backtest_warning_closures.inputs_sha256 = :inputs_sha256_1 AND "
    "backtest_warning_closures.outcome_sha256 = :outcome_sha256_1 "
    "ORDER BY backtest_warning_closures.warning_code LIMIT :param_1"
)
_COUNT_SQL_115: Final = (
    "SELECT count(*) AS count_1 FROM backtest_warning_closures "
    "WHERE backtest_warning_closures.run_uid = :run_uid_1 AND "
    "backtest_warning_closures.inputs_sha256 = :inputs_sha256_1 AND "
    "backtest_warning_closures.outcome_sha256 = :outcome_sha256_1"
)
_ROWS_UID_SQL_115: Final = (
    "SELECT backtest_warning_closures.id, backtest_warning_closures.run_uid, "
    "backtest_warning_closures.warning_code, backtest_warning_closures.inputs_sha256, "
    "backtest_warning_closures.outcome_sha256, backtest_warning_closures.confirmed_by, "
    "backtest_warning_closures.confirmed_at, backtest_warning_closures.audit_id, "
    "backtest_warning_closures.created_at FROM backtest_warning_closures "
    "WHERE backtest_warning_closures.run_uid = :run_uid_1 "
    "ORDER BY backtest_warning_closures.warning_code LIMIT :param_1"
)
_COUNT_UID_SQL_115: Final = (
    "SELECT count(*) AS count_1 FROM backtest_warning_closures "
    "WHERE backtest_warning_closures.run_uid = :run_uid_1"
)
_INSERT_SQL_115: Final = (
    "INSERT INTO backtest_warning_closures (id, run_uid, warning_code, inputs_sha256, "
    "outcome_sha256, confirmed_by, confirmed_at, audit_id) VALUES (%(id)s::UUID, "
    "%(run_uid)s, %(warning_code)s, %(inputs_sha256)s, %(outcome_sha256)s, "
    "%(confirmed_by)s::UUID, %(confirmed_at)s, %(audit_id)s)"
)


def mapped_row(*, run_uid: str = RECORD.run_uid, confirmed_at: datetime = MOMENT) -> ClosureRow:
    """Прочитанный ряд (`ClosureRow`) с охраныами `__post_init__` — то, что строит `_row_of`."""
    return ClosureRow(
        id=uuid4(),
        run_uid=run_uid,
        warning_code=WARNING_FRAGILE,
        inputs_sha256=RECORD.digest_inputs(),
        outcome_sha256=RECORD.digest_outcome(),
        confirmed_by=ACTOR,
        confirmed_at=confirmed_at,
        audit_id=JOURNAL_ROW_ID,
        created_at=MOMENT,
    )


def test_тексты_предиката_пары_выборки_и_вставки_сверяются_полностью() -> None:
    """Знаки `=` и порядок колонок в операторах держатся текстом, а не парной.self-сверкой.

    Прежде пробы сравнивали обращения друг с другом (`texts()[-1] == texts()[0]`) — подмена
    `==` на `!=` или перестановка колонок в обоих местах проходила молча (ряды `K031`/`K032`/
    `K055`/`K057`/`K059`/`K065` матрицы `ADR-115`). Теперь начертание заперто литералом,
    а потолок перечня — значением привязки.
    """
    pair = " ".join(str(closure_pair_statement(RECORD.run_uid, WARNING_FRAGILE)).split())
    assert pair == _PAIR_SQL_115
    session = _ScriptedSession((_RowsResult([]), _Result(count=0)))
    rows = warning_closure_rows(
        as_session(session),
        RECORD.run_uid,
        inputs_sha256=RECORD.digest_inputs(),
        outcome_sha256=RECORD.digest_outcome(),
    )
    assert rows == ()
    assert session.texts()[0] == _ROWS_SQL_115, session.texts()[0]
    assert session.texts()[1] == _COUNT_SQL_115, session.texts()[1]
    assert (
        session.params_of("LIMIT :param_1")["param_1"] == CLOSURE_ROWS_MAX
    ), "потолок перечня читается не из константы: сдвиг лимита не назван"
    insert = closure_insert_statement(
        run_uid=RECORD.run_uid,
        warning_code=WARNING_FRAGILE,
        inputs_sha256=RECORD.digest_inputs(),
        outcome_sha256=RECORD.digest_outcome(),
        confirmed_by=ACTOR,
        confirmed_at=MOMENT,
        audit_id=JOURNAL_ROW_ID,
    )
    assert " ".join(str(insert).split()) == _INSERT_SQL_115


def test_тексты_запросов_без_половин_отпечатка_тоже_заперты() -> None:
    """Пара без половин отпечатка — отдельное начертание: `==` в нём держится текстом (K065).

    Прежняя проба сверяла только пару с половинами (оба счётчика с предикатами отпечатков),
    и одиночный предикат `run_uid` в счётчике без половин инвертировался молча: счётчик
    разошёлся бы с перечнем, не изменив ни одного проверяемого текста.
    """
    session = _ScriptedSession((_RowsResult([]), _Result(count=0)))
    assert warning_closure_rows(as_session(session), RECORD.run_uid) == ()
    assert session.texts()[0] == _ROWS_UID_SQL_115, session.texts()[0]
    counter = _ScriptedSession((_Result(count=0),))
    assert count_warning_closures(as_session(counter), RECORD.run_uid) == 0
    assert counter.texts()[0] == _COUNT_UID_SQL_115, counter.texts()[0]


@pytest.mark.parametrize(
    ("run_uid", "position"),
    [
        ("a" * CLOSURE_RUN_UID_MIN_CHARS, "внутри окна"),
        ("a" * CLOSURE_RUN_UID_MAX_CHARS, "на верхнем краю окна"),
    ],
)
def test_окно_длины_имени_принимает_оба_своих_края(run_uid: str, position: str) -> None:
    """`<=` у краёв окна — часть правила: строгое сравнение отсекло бы законный край.

    Прежние пробы подавали только заведомо внеоконные имена (`"run"`), и подмена `<=` на `<`
    в окнах носителя оставалась зелёной (ряды `K013`/`K014`/`K028`/`K029`/`K060`/`K061`/
    `K063`/`K064` матрицы `ADR-115`). Здесь тот же приём, что `ADR-109` про границы
    полуинтервала месяца: граница меряется на самой границе.
    """
    assert position
    statement = closure_pair_statement(run_uid, WARNING_FRAGILE)
    assert "run_uid = :run_uid_1" in " ".join(str(statement).split())
    session = _ScriptedSession((_RowsResult([]), _Result(count=0)))
    assert warning_closure_rows(as_session(session), run_uid) == ()
    assert count_warning_closures(as_session(_ScriptedSession((_Result(count=0),))), run_uid) == 0
    row = mapped_row(run_uid=run_uid)
    assert row.run_uid == run_uid


@pytest.mark.parametrize(
    "run_uid", ["a" * (CLOSURE_RUN_UID_MIN_CHARS - 1), "a" * (CLOSURE_RUN_UID_MAX_CHARS + 1)]
)
def test_окно_длины_имени_отвергает_оба_чужих_края(run_uid: str) -> None:
    """Снимок с обоих краёв: снятая нижняя или верхняя половина окна красна пробой."""
    with pytest.raises(WarningClosureDataError) as caught:
        closure_pair_statement(run_uid, WARNING_FRAGILE)
    assert CLOSURE_READ_ARG_UID in str(caught.value)
    with pytest.raises(WarningClosureDataError) as caught:
        mapped_row(run_uid=run_uid)
    assert CLOSURE_ROW_UNREADABLE in str(caught.value)


@pytest.mark.parametrize("reason", ["о" * CLOSURE_REASON_MIN_CHARS, "о" * CLOSURE_REASON_MAX_CHARS])
def test_окно_длины_пояснения_принимает_оба_своих_края(reason: str) -> None:
    """Та же граница у окна пояснения: на краю оно законно (ряды `K038`/`K039`)."""
    session = write_session()
    assert call(session, reason=reason).verdict == CLOSURE_ROW_PUBLISHED


def test_окна_носителя_и_грамматики_записи_это_одни_и_те_же_числа() -> None:
    """Запертая посылка названной границы: имя, законное для каталога, законно носителю.

    Если константы разъедутся, ветвь `CLOSURE_ROW_NAME_WINDOW` станет достижимой на законной
    записи — и тогда её обязан закрывать поведенческий пробой, а не молчание (ряд `R105`).
    """
    assert CLOSURE_RUN_UID_MIN_CHARS == RUN_UID_MIN_CHARS
    assert CLOSURE_RUN_UID_MAX_CHARS == RUN_UID_MAX_CHARS


def test_числа_окон_и_потолка_перечня_заперты_значениями() -> None:
    """Числа границ — часть правила: сдвиг константы красен числом, а не адаптацией пробы.

    Поведенческие пробы подают длины **из констант**, поэтому сдвиг самой константы им не
    виден (ряды `M240`/`M241` матрицы `ADR-115`: `CLOSURE_REASON_MAX_CHARS` 500→501 и
    `CLOSURE_ROWS_MAX` 64→63 оставались зелёными). Тот же приём, что `MAX_INHERIT_GAP_CHARS`
    у `ADR-067`: число стоит в оформлении и сверяется равенством.
    """
    assert CLOSURE_REASON_MIN_CHARS == 3
    assert CLOSURE_REASON_MAX_CHARS == 500
    assert CLOSURE_ROWS_MAX == 64
    assert CLOSURE_RUN_UID_MIN_CHARS == 8
    assert CLOSURE_RUN_UID_MAX_CHARS == 64


def test_перечни_ключевых_и_телесных_колонок_сверяются_составом_и_порядком() -> None:
    """Пара и тело — один описанный перечень: снятый элемент красен начертанием (N158…N164).

    Повтор доставки и сравнение тела читают `CLOSURE_BODY_COLUMNS` — снятая колонка не меняет
    текст SQL и не видна поведенческой пробой, но меняет **тело**: сверка пары пройдёт для
    ряда с чужой `confirmed_at`. Перечни заперты кортежами целиком, вторым счётом — тот же
    состав печатает `ClosureRow.body`.
    """
    assert CLOSURE_KEY_COLUMNS == ("run_uid", "warning_code")
    assert CLOSURE_BODY_COLUMNS == (
        "inputs_sha256",
        "outcome_sha256",
        "confirmed_by",
        "confirmed_at",
        "audit_id",
    )
    assert mapped_row().body() == (
        RECORD.digest_inputs(),
        RECORD.digest_outcome(),
        ACTOR,
        MOMENT,
        JOURNAL_ROW_ID,
    )


@pytest.mark.parametrize(
    "run_uid", ["a" * CLOSURE_RUN_UID_MIN_CHARS, "a" * CLOSURE_RUN_UID_MAX_CHARS]
)
def test_окно_имени_записи_проходит_на_обоих_своих_краях(run_uid: str) -> None:
    """Запись с именем на краю окна обязана публиковаться (ряды `K013`/`K014`).

    Окно носителя шире грамматики каталога: каталожное имя — 36 знаков, и на нём перевод
    `<=` в `<` не виден. Пробой подаёт имя ровно на краю окна — законный пропуск обязан
    быть измерен, а не прикрыт средним значением.
    """
    session = write_session()
    assert call(session, record=forged_record(run_uid)).verdict == CLOSURE_ROW_PUBLISHED


@pytest.mark.parametrize(
    "run_uid", ["run", "a" * (CLOSURE_RUN_UID_MAX_CHARS + 1)], ids=["ниже окна", "выше окна"]
)
def test_повреждённое_имя_записи_отсекается_писателем_до_базы(run_uid: str) -> None:
    """Запись, испорченная на уровне своего носителя: ветвь имени названа своим словом.

    Прежние пробы не доходили до этой ветви (ряды `R105`/`S141` матрицы `ADR-115`), и снятый
    отказ краснел только в живой половине — чего оффлайн обязано доказывать и без базы.
    """
    session = _ForbiddenSession()
    message = refused(session, forged_record(run_uid))
    assert CLOSURE_ROW_NAME_WINDOW in message
    assert session.calls == 0


def test_кривая_половина_отпечатка_отсекается_писателем_до_базы() -> None:
    """Отпечаток половины обязан читаться формой до всякого обращения (ряды `R106`/`S142`)."""
    session = _ForbiddenSession()
    tampered = _TamperedRecord(**{f.name: getattr(RECORD, f.name) for f in fields(RECORD)})
    message = refused(session, cast(RunRecord, tampered))
    assert CLOSURE_ROW_DIGEST_FORM in message
    assert "inputs" in message, "отказ обязан назвать, какая половина не по форме"
    assert session.calls == 0


def test_пояс_без_смещения_не_есть_момент_с_поясом() -> None:
    """Вторая половина охраны пояса достижима только таким поясом (приём `ADR-111`).

    Наивный момент отвергает `tzinfo is None`, и перевод `or` в `and` на одном лишь наивном
    моменте не виден: различие даёт пояс, у которого `utcoffset()` отвечает `None` — ряды
    `B068`/`B071` матрицы `ADR-115`.
    """
    session = _ForbiddenSession()
    message = refused(session, RECORD, confirmed_at=OFFSETLESS_MOMENT)
    assert CLOSURE_ARG_MOMENT_NOT_AWARE in message
    assert session.calls == 0
    with pytest.raises(WarningClosureDataError) as caught:
        mapped_row(confirmed_at=OFFSETLESS_MOMENT)
    assert CLOSURE_ROW_UNREADABLE in str(caught.value)
    assert "часового пояса" in str(caught.value)


def test_ряд_опубликован_и_не_перечитывается_своим_словом() -> None:
    """Гонка «опубликован и исчез»: site `CLOSURE_ROW_VANISHED` у записи назван пробой.

    Прежде слово предъявлялось только на читательских ветвях, и подмена слова у писательской
    перечитки (`S150`) оставалась зелёной: ряд опубликован, перечитка пуста — это отдельная
    ветвь, и она обязана называть то же слово.
    """
    session = write_session(inserted=(uuid4(),), rereread=_Absent())
    message = refused(session)
    assert CLOSURE_ROW_VANISHED in message
    assert session.rollbacks == 1


def test_база_отвергла_строку_события_своим_словом_стадии() -> None:
    """Отказ базы внутри журнального примитива: стадия названа, ряда подтверждения нет (R113/S148).

    Ветвь `DBAPIError` с несостоявшейся журнальной строкой раньше не имела пробы: снятый
    `_raise` проваливал записъ дальше и докладывал `опубликован`, а подмена слова ничего
    не меняла в проверяемых текстах. Проба меряет и откат, и отсутствие вставки ряда.
    """
    failure = DatabaseError(
        "посредник журнала", {}, _OrigFailure("23505", "страж цепочки отверг хвост", "")
    )
    session = write_session()
    session.arm(3, failure)  # INSERT в журнал (пара, замок, хвост — до него)
    message = refused(session)
    assert CLOSURE_JOURNAL_NOT_LINKED in message
    assert "база отвергла строку события" in message
    assert "страж цепочки отверг хвост" in message, "разбор не предъявил диагностику драйвера"
    assert session.rollbacks == 1
    assert len(session.statements) == 4, session.texts()
    assert not any(
        "backtest_warning_closures" in t and t.startswith("INSERT") for t in session.texts()
    )


def test_отказ_примитива_строки_события_назван_стадией_журнала() -> None:
    """Ветвь `AuditRecordError` названа своим текстом, а не общей ссылкой на базу.

    Прежняя проба подавала отказ стража цепочки (`AuditAppendError`), и ветвь примитива
    записи оставалась без производителя (ряды `R111`/`S146` матрицы `ADR-115`).
    """
    session = _ScriptedSession(
        (
            _Result(),
            _Result(),
            _Result(),
            AuditRecordError("строка события не разобрана примитивом"),
        )
    )
    message = refused(session)
    assert CLOSURE_JOURNAL_NOT_LINKED in message
    assert "примитив журнала отверг" in message
    assert session.rollbacks == 1
    assert len(session.statements) == 4, session.texts()


def test_диагностика_базы_читается_из_первопричины_а_не_из_обёртки() -> None:
    """`str(orig)` обязано выставляться в разбор: иначе текст отказа берётся из посредника.

    Драйвер и посредник названы разными сообщениями; снятая половина тернарника даёт в
    отказе прозу обёртки (ряд `K009` матрицы `ADR-115` — тот же приём, что `ADR-098` п. 6).
    """
    failure = IntegrityError(
        "обёртка посредника", {}, _OrigFailure("42501", "первопричина: отказа права", "")
    )
    session = write_session()
    session.arm(4, failure)
    message = refused(session)
    assert CLOSURE_WRITE_FAILED in message
    assert "первопричина" in message, "разбор прочитал прозу обёртки вместо диагностики драйвера"
    assert "обёртка посредника" not in message


def test_разошёлся_только_номер_события_при_том_же_номере_ряда() -> None:
    """Вторая половина сверки перечитки достижима отдельно (ряд `B080` матрицы `ADR-115`).

    Прежняя проба расхождения меняла и номер ряда, и номер события сразу — перевод `or` в
    `and` оставался зелёным, потому что первая половина и так отвечала «разошёлся».
    """
    written = uuid4()
    session = write_session(
        inserted=(written,),
        rereread=closure_row(row_id=written, audit_id=JOURNAL_ROW_ID + 1),
    )
    message = refused(session)
    assert CLOSURE_ROW_DIVERGED in message
    assert f"audit_id {JOURNAL_ROW_ID + 1!r}" in message, (
        "отказ обязан назвать обе половины сверки числом: иначе проба не отличает расхождение"
        " ссылки от расхождения номера ряда"
    )
    assert session.rollbacks == 1
