"""Оффлайн-половина носителя набора наблюдения (`ADR-132`, `T-208` `R1`).

Живая половина — `tests/integration/test_watchlist_db.py` (шаг job'а `миграции`); здесь
носитель проверяется **без базы**: подставной сеанс отвечает закрытой очередью ответов и
пишет тексты исполненных операторов, скомпилированные диалектом `postgresql` (приём
`ADR-098` п. 15: предикат обязан собираться носителем, а не переписываться в проверке, —
оффлайн и исполнитель видят один текст).

Что доказывает именно оффлайн:

- **порядок обращений** — часть правила: чтение пары до оператора, оператор, перечитка ряда,
  независимый счётчик. Повтор пары обязан читаться **без оператора** (ни `INSERT`, ни `DELETE`
  не исполняются), иначе «набор не изменился» стало бы утверждением о несделанном действии;
- **момент не переписывается**: повтор той же пары с другим `added_at` даёт причину
  `WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN` и хранимый момент в теле исхода, а не предъявленный
  (`ADR-132` п. 6);
- **счёт «до» снимается до оператора** (находка `ADR-105` п. 5.1: перечитка мутирует тот же
  объект), а счёт ряда читается из `RETURNING`, а не из `rowcount` (находка `ADR-127` п. 13:
  `ResourceClosedError`);
- **род отказа**: «база отказала при чтении» не подменяется словом оператора и наоборот
  (`ADR-127` п. 9), имя незнакомой охраны не подменяется знакомым словом (`ADR-114` п. 4), а
  диагностика базы несёт текст `diag.message_default`, а не кортеж `orig.args` (находка
  `ADR-128` про `B0024`);
- **исход замкнут**: вердикт ↔ причина ↔ есть ли прочитанный ряд — закрытым правилом
  `__post_init__`, и каждая страховка этого правила измерена пробой (`ADR-109` приём `R3156`);
- **порядок ветвей момента**: `str → не datetime → нет пояса` (приём `ADR-110`) — форма дефекта
  называется своим словом, а текстовый момент не «конвертируется» молча.

Приёмы подставного сеанса и подставного отказа базы — `tests/unit/test_warning_closure_store.py`
(`ADR-114`) и `tests/unit/test_kill_switch_store.py` (`ADR-127`); `_OffsetlessZone` —
оффлайн-половина карточки каталога (`ADR-111`: у `datetime` пояс есть, а `utcoffset()` отвечает
`None`, и различие даёт только такой пояс).
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast
from uuid import UUID

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import DatabaseError, IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.storage import watchlist_store as store
from packages.storage.models import WatchlistRecord
from packages.storage.watchlist_names import (
    WATCHLIST_PAIR_UNIQUE_NAME,
    WATCHLIST_PRIMARY_KEY_NAME,
    WATCHLIST_UID_CHECK_NAME,
    WATCHLIST_USER_FK_NAME,
)
from packages.storage.watchlist_store import (
    WATCHLIST_ABSENT_PAIR_NO_ROW,
    WATCHLIST_ACCOUNT_ROW_ABSENT,
    WATCHLIST_ADDED_NEW_ROW,
    WATCHLIST_ARG_ACCOUNT_FORM,
    WATCHLIST_ARG_LIMIT_FORM,
    WATCHLIST_ARG_LIMIT_RANGE,
    WATCHLIST_ARG_MOMENT_MISSING,
    WATCHLIST_ARG_MOMENT_NOT_AWARE,
    WATCHLIST_ARG_MOMENT_NOT_DATETIME,
    WATCHLIST_ARG_UID_BLANK,
    WATCHLIST_ARG_UID_FORM,
    WATCHLIST_CONSTRAINT_UNRECOGNIZED,
    WATCHLIST_ENTRY_ADDED,
    WATCHLIST_ENTRY_KEPT,
    WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN,
    WATCHLIST_KEPT_SAME_BODY,
    WATCHLIST_PAIR_CONFLICT_AT_OPERATOR,
    WATCHLIST_PAIR_ROWS_MULTIPLIED,
    WATCHLIST_READ_FAILED,
    WATCHLIST_READ_ROW_FORM,
    WATCHLIST_READ_ROW_OWNER_DIVERGED,
    WATCHLIST_READ_ROW_UID_BLANK,
    WATCHLIST_REMOVE_ROW_STILL_THERE,
    WATCHLIST_REMOVED_EXISTING_ROW,
    WATCHLIST_ROW_ABSENT,
    WATCHLIST_ROW_BODY_DIVERGED,
    WATCHLIST_ROW_ID_CONFLICT,
    WATCHLIST_ROW_REMOVED,
    WATCHLIST_ROW_UID_BLANK,
    WATCHLIST_ROW_VANISHED,
    WATCHLIST_ROWS_LIMIT_MAX,
    WATCHLIST_ROWS_LIMIT_MIN,
    WATCHLIST_WRITE_COUNT_DIVERGED,
    WATCHLIST_WRITE_FAILED,
    WATCHLIST_WRITE_OUTCOME_FORM,
    WatchlistDataError,
    WatchlistSetupError,
    WatchlistWrite,
    add_watchlist_entry,
    count_watchlist_rows,
    remove_watchlist_entry,
    watchlist_rows,
)

_DIALECT: Final = create_engine(
    "postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot"
).dialect  # компилятор диалекта: соединения нет, чистый оффлайн (приём `ADR-127`)

USER = UUID("2f1c48bc-9a3e-4c11-8f61-6c1f0d2a7b11")
OTHER = UUID("3f1c48bc-9a3e-4c11-8f61-6c1f0d2a7b11")
ROW_ID: Final = UUID("01918e58-4c2f-7000-8000-0000000000a1")
OTHER_ROW_ID: Final = UUID("01918e58-4c2f-7000-8000-0000000000a2")
UID: Final = "XMMTF000000"
MOMENT: Final = datetime(2026, 12, 20, 6, 0, 0, tzinfo=UTC)
#: Наивный момент: пояс снят **явным** `tzinfo=None`, а не молчанием конструктора — иначе
#: линтер законно требует пояс и проба отказа пояса (`ADR-110`) исчезла бы вместе с форматированием.
_NAIVE_MOMENT: Final = datetime(2026, 12, 20, 6, 0, 0, tzinfo=UTC).replace(tzinfo=None)
MOMENT2: Final = MOMENT + timedelta(minutes=25)
TOKYO: Final = timezone(timedelta(hours=9))


class _OffsetlessZone(tzinfo):
    """Пояс без смещения: `tzinfo` задан, а `utcoffset()` отвечает `None` (`ADR-111`)."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str:
        return "offsetless"

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


def _rec(
    *,
    uid: str = UID,
    user_id: UUID = USER,
    added_at: object = MOMENT,
    row_id: UUID = ROW_ID,
) -> WatchlistRecord:
    """Живой ORM-ряд — так же его возвращает перечитка базы."""
    return WatchlistRecord(id=row_id, user_id=user_id, uid=uid, added_at=added_at)


class _OrigFailure(Exception):
    """Диагностика драйвера: код состояния, имя охраны и текст — как у живого отказа."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(
            message_default=message, constraint_name=constraint, sqlstate=sqlstate
        )


def _failure(
    kind: str, sqlstate: str, message: str = "отказ базы", constraint: str = ""
) -> Exception:
    """Отказ того же класса, что поднимает драйвер: `IntegrityError` или `DatabaseError`."""
    cls = IntegrityError if kind == "integrity" else DatabaseError
    return cls(message, {}, _OrigFailure(sqlstate, message, constraint))


class _Result:
    """Ответ `execute`: ряды `scalars().all()` или скаляр `scalar_one()`."""

    def __init__(
        self,
        *,
        rows: tuple[object, ...] = (),
        scalar: object = None,
        failure: Exception | None = None,
    ) -> None:
        self._rows = rows
        self._scalar = scalar
        self.failure = failure

    def scalars(self) -> _Result:
        return self

    def all(self) -> list[object]:
        return list(self._rows)

    def scalar_one(self) -> object:
        return self._scalar


def _kind_of(text: str) -> str:
    if text.startswith("SELECT count("):
        return "count"
    if text.startswith("INSERT INTO watchlist"):
        return "insert"
    if text.startswith("DELETE FROM watchlist"):
        return "delete"
    if "LIMIT" in text:
        return "rows"
    if text.startswith("SELECT watchlist.id"):
        return "pair"
    return "unknown"


class _ScriptedSession:
    """Сеанс с очередью ответов; записывает тексты операторов и их привязанные значения."""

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
        # Настоящий драйвер поднимает отказ на `execute`, а не на выборке (приём `ADR-127`).
        if entry.failure is not None:
            raise entry.failure
        return entry

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def kinds(self) -> list[str]:
        return [_kind_of(text) for text in self.calls]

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


def _entry_of(outcome: store.WatchlistWrite) -> store.WatchlistEntry:
    """Прочитанный рядом ряд исхода: у исхода ряд может отсутствовать, и проба обязана это знать."""
    entry = outcome.entry
    assert entry is not None, "исход не назвал прочитанный ряд — клетка состояния пуста"
    return entry


def _session(fake: object) -> Session:
    """Подмена сеанса для строгой типизации носителя (`cast`, приём `ADR-099`)."""
    return cast("Session", fake)


def _add(
    fake: _ScriptedSession,
    *,
    uid: object = UID,
    user_id: object = USER,
    added_at: object = MOMENT,
) -> WatchlistWrite:
    return add_watchlist_entry(
        _session(fake),
        user_id=cast("UUID", user_id),
        uid=cast("str", uid),
        added_at=cast("datetime", added_at),
    )


def _remove(fake: _ScriptedSession, *, uid: object = UID, user_id: object = USER) -> WatchlistWrite:
    return remove_watchlist_entry(
        _session(fake), user_id=cast("UUID", user_id), uid=cast("str", uid)
    )


def _word(call: pytest.ExceptionInfo[Exception]) -> str:
    """Первое токен-имя текста отказа: род выбирается текстом `СЛОВО: причина`."""
    return str(call.value).split(":", 1)[0].strip()


# --- вставка: первая доставка, повтор, гонка -----------------------------------------


def test_первая_доставка_публикует_ряд_и_держит_порядок_обращений() -> None:
    fake = _ScriptedSession(
        [
            _Result(),  # чтение пары до оператора — ряда нет
            _Result(rows=(ROW_ID,)),  # `RETURNING id` вставки
            _Result(rows=(_rec(),)),  # перечитка пары
            _Result(scalar=1),  # независимый счётчик рядов пары
        ]
    )
    outcome = _add(fake)
    assert outcome.verdict == WATCHLIST_ENTRY_ADDED
    assert outcome.reason == WATCHLIST_ADDED_NEW_ROW
    assert fake.kinds() == ["pair", "insert", "pair", "count"]
    assert fake.remaining == 0
    assert fake.commits == 0
    assert fake.rollbacks == 0
    assert outcome.body() == (USER, UID, MOMENT)
    assert (
        _entry_of(outcome).user_id,
        _entry_of(outcome).uid,
        _entry_of(outcome).added_at,
    ) == (
        USER,
        UID,
        MOMENT,
    )
    assert _entry_of(outcome).id == ROW_ID
    assert outcome.body() == (USER, UID, MOMENT)


def test_оператор_вставки_целеуказывается_охраной_пары_и_не_допускает_дубля() -> None:
    fake = _ScriptedSession(
        [_Result(), _Result(rows=(ROW_ID,)), _Result(rows=(_rec(),)), _Result(scalar=1)]
    )
    _add(fake)
    text = fake.calls[fake.index_of("INSERT INTO watchlist")]
    assert f"ON CONFLICT ON CONSTRAINT {WATCHLIST_PAIR_UNIQUE_NAME} DO NOTHING" in text
    assert "RETURNING watchlist.id" in text
    # Голого `ON CONFLICT DO NOTHING` без цели в операторе быть не может: иначе `DO NOTHING`
    # пропустил бы нарушение другой охраны, а вердикт «набор не изменился» оказался бы
    # правдой про другой отказ.
    assert "ON CONFLICT DO NOTHING" not in text
    params = fake.params_of("INSERT INTO watchlist")
    assert params["user_id"] == USER
    assert params["uid"] == UID
    assert params["added_at"] == MOMENT
    assert isinstance(params["id"], UUID)


def test_повтор_той_же_пары_не_пишет_оператор_вообще() -> None:
    fake = _ScriptedSession([_Result(rows=(_rec(),))])
    outcome = _add(fake)
    assert outcome.verdict == WATCHLIST_ENTRY_KEPT
    assert outcome.reason == WATCHLIST_KEPT_SAME_BODY
    assert fake.kinds() == ["pair"]
    assert fake.remaining == 0  # ни вставки, ни перечитки, ни счёта
    assert fake.count_of("INSERT INTO watchlist") == 0
    assert (_entry_of(outcome).added_at, _entry_of(outcome).id) == (MOMENT, ROW_ID)


def test_повтор_пары_с_другим_моментом_не_передвигает_порядок_набора() -> None:
    fake = _ScriptedSession([_Result(rows=(_rec(added_at=MOMENT),))])
    outcome = _add(fake, added_at=MOMENT2)
    assert outcome.verdict == WATCHLIST_ENTRY_KEPT
    assert outcome.reason == WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN
    assert fake.kinds() == ["pair"]
    assert fake.count_of("INSERT INTO watchlist") == 0
    # Тело исхода — хранимый момент, а не предъявленный: страница раздела показывает набор по
    # хранимой колонке (`ADR-132` п. 6).
    assert _entry_of(outcome).added_at == MOMENT


def test_гонка_другой_сессии_гасится_охраной_и_не_плодит_второй_ряд() -> None:
    fake = _ScriptedSession(
        [
            _Result(),  # «до» ряда нет
            _Result(),  # `ON CONFLICT DO NOTHING` → `RETURNING` пусто
            _Result(rows=(_rec(added_at=MOMENT, row_id=OTHER_ROW_ID),)),
            _Result(scalar=1),
        ]
    )
    outcome = _add(fake, added_at=MOMENT2)
    assert outcome.verdict == WATCHLIST_ENTRY_KEPT
    assert outcome.reason == WATCHLIST_KEPT_MOMENT_NOT_REWRITTEN
    assert fake.kinds() == ["pair", "insert", "pair", "count"]
    assert _entry_of(outcome).id == OTHER_ROW_ID
    assert _entry_of(outcome).added_at == MOMENT
    assert outcome.body() == (USER, UID, MOMENT)
    assert fake.rollbacks == 0
    assert fake.commits == 0


def test_гонка_с_тем_же_телом_называется_совпадением_значений() -> None:
    fake = _ScriptedSession(
        [_Result(), _Result(), _Result(rows=(_rec(added_at=MOMENT),)), _Result(scalar=1)]
    )
    outcome = _add(fake, added_at=MOMENT)
    assert outcome.verdict == WATCHLIST_ENTRY_KEPT
    assert outcome.reason == WATCHLIST_KEPT_SAME_BODY


def test_вставка_вернула_ряд_а_перечитка_показала_другое_тело() -> None:
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(rows=(ROW_ID,)),
            _Result(rows=(_rec(added_at=MOMENT2),)),
            _Result(scalar=1),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_ROW_BODY_DIVERGED
    assert fake.rollbacks == 1


def test_ряд_исчезает_между_оператором_и_перечиткой() -> None:
    fake = _ScriptedSession([_Result(), _Result(rows=(ROW_ID,)), _Result(), _Result(scalar=0)])
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_ROW_VANISHED
    assert fake.rollbacks == 1


def test_счётчик_говорит_ряд_есть_а_перечитка_показала_пустоту() -> None:
    fake = _ScriptedSession([_Result(), _Result(rows=(ROW_ID,)), _Result(), _Result(scalar=1)])
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_ROW_VANISHED
    assert "1" in str(caught.value)
    assert fake.rollbacks == 1, (
        "ветвь «счётчик называет ряд, а самого ряда перечитать не удалось» обязана откатывать"
        " попытку так же, как соседняя ветвь «рядов ноль»: без этого свидетеля снятый откат"
        " (ряд `X0020` матрицы `ADR-135`) оставался зелёным — остаток `ADR-135` п. 10,"
        " закрыт `ADR-136`"
    )
    assert fake.kinds() == ["pair", "insert", "pair", "count"]
    assert fake.remaining == 0


def test_у_пары_два_ряда_при_снятом_ограничении_называется_своим_словом() -> None:
    # Охрана пары снята (репер базы отстаёт от головы кода): молча показать первую строку
    # означало бы выдать дефект отношения за состояние пользователя.
    fake = _ScriptedSession(
        [_Result(), _Result(rows=(ROW_ID,)), _Result(rows=(_rec(),)), _Result(scalar=2)]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_PAIR_ROWS_MULTIPLIED
    assert fake.rollbacks == 1


def test_второй_ряд_виден_и_в_одиночном_чтении_пары() -> None:
    fake = _ScriptedSession([_Result(rows=(_rec(), _rec(row_id=OTHER_ROW_ID)))])
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_PAIR_ROWS_MULTIPLIED
    assert fake.kinds() == ["pair"]


# --- снятие: удаление ряда, а не строка-отмена ---------------------------------------


def test_снятие_несуществующей_пары_это_вердикт_а_не_отказ() -> None:
    fake = _ScriptedSession([_Result()])
    outcome = _remove(fake)
    assert outcome.verdict == WATCHLIST_ROW_ABSENT
    assert outcome.reason == WATCHLIST_ABSENT_PAIR_NO_ROW
    assert outcome.entry is None
    assert fake.kinds() == ["pair"]
    assert fake.remaining == 0  # `DELETE` по несуществующей паре не исполняется
    assert fake.count_of("DELETE FROM watchlist") == 0
    assert fake.commits == 0
    assert fake.rollbacks == 0


def test_снятие_публикует_удаление_а_пустоту_подтверждает_счётчик() -> None:
    fake = _ScriptedSession([_Result(rows=(_rec(),)), _Result(rows=(ROW_ID,)), _Result(scalar=0)])
    outcome = _remove(fake)
    assert outcome.verdict == WATCHLIST_ROW_REMOVED
    assert outcome.reason == WATCHLIST_REMOVED_EXISTING_ROW
    assert fake.kinds() == ["pair", "delete", "count"]
    assert fake.remaining == 0
    text = fake.calls[fake.index_of("DELETE FROM watchlist")]
    assert "RETURNING watchlist.id" in text
    assert (
        "WHERE watchlist.user_id = %(user_id_1)s::UUID" " AND watchlist.uid = %(uid_1)s::VARCHAR"
    ) in text
    # Доказательство того, что снято: тело исхода — прочитанный до оператора ряд.
    assert (_entry_of(outcome).user_id, _entry_of(outcome).uid, _entry_of(outcome).added_at) == (
        USER,
        UID,
        MOMENT,
    )


def test_снятие_не_оставившее_пустоту_называется_своим_словом() -> None:
    fake = _ScriptedSession([_Result(rows=(_rec(),)), _Result(rows=(ROW_ID,)), _Result(scalar=1)])
    with pytest.raises(WatchlistDataError) as caught:
        _remove(fake)
    assert _word(caught) == WATCHLIST_REMOVE_ROW_STILL_THERE
    assert fake.rollbacks == 1


def test_оператор_снятия_тронул_два_ряда_это_расхождение_счёта() -> None:
    fake = _ScriptedSession(
        [_Result(rows=(_rec(),)), _Result(rows=(ROW_ID, OTHER_ROW_ID)), _Result(scalar=0)]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _remove(fake)
    assert _word(caught) == WATCHLIST_WRITE_COUNT_DIVERGED
    assert fake.rollbacks == 1


def test_снятие_обращается_только_к_своей_паре() -> None:
    fake = _ScriptedSession([_Result()])
    _remove(fake, uid="SBMTF000000")
    params = fake.params_of("SELECT watchlist.id")
    assert params["uid_1"] == "SBMTF000000"
    assert params["user_id_1"] == USER


# --- отказы базы: имя охраны называет слово, а не наоборот ---------------------------


def test_внешний_ключ_учётной_записи_называется_своим_словом() -> None:
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(
                failure=_failure(
                    "integrity",
                    "23503",
                    'insert or update on table "watchlist"',
                    WATCHLIST_USER_FK_NAME,
                )
            ),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_ACCOUNT_ROW_ABSENT
    assert WATCHLIST_USER_FK_NAME in str(caught.value)
    assert fake.rollbacks == 1


def test_охрана_непустого_uid_в_базе_называется_словом_записи() -> None:
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(
                failure=_failure(
                    "integrity",
                    "23514",
                    "new row violates check constraint",
                    WATCHLIST_UID_CHECK_NAME,
                )
            ),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_ROW_UID_BLANK
    assert fake.rollbacks == 1


def test_дубль_идентификатора_ряда_называется_своим_словом() -> None:
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(
                failure=_failure(
                    "integrity", "23505", "duplicate key value", WATCHLIST_PRIMARY_KEY_NAME
                )
            ),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_ROW_ID_CONFLICT
    assert fake.rollbacks == 1, "отказ базы обязан откатывать попытку (ряды X матрицы ADR-135)"
    assert "набор не изменился" not in str(caught.value)


def test_охрана_пары_на_операторе_это_расхождение_цели_а_не_имя_из_перечня() -> None:
    # Обычный повтор гасится `ON CONFLICT ... DO NOTHING` и до базы не доходит. Если же охрана
    # пары всё-таки сработала на операторе, цель разошлась с её именем — и это называется своим
    # словом, а не «имя вне закрытого перечня».
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(
                failure=_failure(
                    "integrity",
                    "23505",
                    "duplicate key value violates unique constraint",
                    WATCHLIST_PAIR_UNIQUE_NAME,
                )
            ),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_PAIR_CONFLICT_AT_OPERATOR
    assert WATCHLIST_PAIR_UNIQUE_NAME in str(caught.value)
    assert fake.rollbacks == 1


def test_чужое_имя_охраны_не_подменяется_знакомым_словом() -> None:
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(failure=_failure("integrity", "23505", "duplicate key", "watchlist_other_key")),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_CONSTRAINT_UNRECOGNIZED
    assert fake.rollbacks == 1, "отказ базы обязан откатывать попытку (ряды X матрицы ADR-135)"
    assert "watchlist_other_key" in str(caught.value)
    assert WATCHLIST_PAIR_CONFLICT_AT_OPERATOR not in str(caught.value)


def test_отказ_базы_без_охраны_называет_оператор_а_не_чтение() -> None:
    fake = _ScriptedSession(
        [_Result(), _Result(failure=_failure("db", "42601", "syntax error at end of input"))]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_WRITE_FAILED
    assert fake.rollbacks == 1, "отказ базы обязан откатывать попытку (ряды X матрицы ADR-135)"
    assert WATCHLIST_READ_FAILED not in str(caught.value)
    # Отказ не по охране: у него нет имени охраны, и разбор обязан назвать это запасным
    # написанием, а не пустой клеткой `()`. Сдвоенное правило держится двумя высказываниями
    # (приём `A216` `ADR-117`): снятие любого из двух красит матрицу.
    assert "без имени" in str(caught.value), (
        "пустое имя охраны называется запасным написанием: снятая ветвь «имени нет»"
        " (ряд `B0012` матрицы `ADR-135`) оставалась зелёной — остаток `ADR-135` п. 10,"
        " закрыт `ADR-136`"
    )
    assert "syntax error at end of input" in str(
        caught.value
    ), "диагностика базы сохраняется текстом, а не пустой клеткой имени"


def test_отказ_базы_при_снятии_разбирается_той_же_точкой_и_откатывает_попытку() -> None:
    # Ветвь «отказ не по охране пары» у глагола снятия (`except DBAPIError`) до `ADR-136`
    # не исполнялась ни одной пробой: снятые откат, вызов разбора и имена его результата
    # (ряды `X0036`, `X0037`, `C0028`…`C0030` матрицы `ADR-135`) оставались зелёными.
    # Отказ обязан называть имя охраны и текст базы тем же разборщиком, что и ветвь
    # `IntegrityError`, и обязан откатывать попытку.
    fake = _ScriptedSession(
        [
            _Result(rows=(_rec(),)),
            _Result(
                failure=_failure(
                    "db",
                    "23503",
                    'update or delete on table "users" violates a foreign key constraint',
                    WATCHLIST_USER_FK_NAME,
                )
            ),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _remove(fake)
    assert _word(caught) == WATCHLIST_ACCOUNT_ROW_ABSENT
    assert WATCHLIST_USER_FK_NAME in str(caught.value)
    assert "violates a foreign key constraint" in str(caught.value)
    assert fake.kinds() == ["pair", "delete"]
    assert fake.remaining == 0
    assert fake.rollbacks == 1, (
        "отказ базы при снятии обязан откатывать попытку: снятый откат в этой ветви"
        " (ряд `X0036` матрицы `ADR-135`) оставался зелёным — остаток `ADR-135` п. 10,"
        " закрыт `ADR-136`"
    )


def test_отказ_чтения_не_подменяется_словом_оператора() -> None:
    fake = _ScriptedSession(
        [_Result(failure=_failure("db", "42P01", 'relation "watchlist" does not exist'))]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_READ_FAILED
    assert fake.rollbacks == 0, (
        "отказ чтения/счётчика не производит откат на стороне носителя:"
        " чтение ничего не меняет, а контур закрывает внешний слой — названо `ADR-135`"
    )
    assert WATCHLIST_WRITE_FAILED not in str(caught.value)


def test_отказ_счётчика_рядов_тоже_называется_чтением() -> None:
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(rows=(ROW_ID,)),
            _Result(rows=(_rec(),)),
            _Result(failure=_failure("db", "42P01", 'relation "watchlist" does not exist')),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_READ_FAILED
    assert fake.rollbacks == 0, (
        "отказ чтения/счётчика не производит откат на стороне носителя:"
        " чтение ничего не меняет, а контур закрывает внешний слой — названо `ADR-135`"
    )


def test_отказ_базы_несёт_текст_диагностики_а_не_кортеж_аргументов() -> None:
    message = 'insert or update on table "watchlist" violates foreign key constraint'
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(failure=_failure("integrity", "23503", message, WATCHLIST_USER_FK_NAME)),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert message in str(caught.value)
    assert "OrigFailure" not in str(caught.value)


def test_снятие_не_подставляет_знакомое_слово_чужому_нарушению() -> None:
    fake = _ScriptedSession(
        [
            _Result(rows=(_rec(),)),
            _Result(
                failure=_failure(
                    "integrity", "23503", "update or delete is referenced", "fk_future_reference"
                )
            ),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _remove(fake)
    assert _word(caught) == WATCHLIST_CONSTRAINT_UNRECOGNIZED
    assert fake.rollbacks == 1, "отказ базы обязан откатывать попытку (ряды X матрицы ADR-135)"
    assert "fk_future_reference" in str(caught.value)


# --- проверки аргументов: до всякого обращения к базе --------------------------------


def test_пустой_uid_отказывается_до_обращения_к_базе() -> None:
    for blank in ("", "   ", "\t"):
        fake = _ScriptedSession([])
        with pytest.raises(WatchlistSetupError) as caught:
            _add(fake, uid=blank)
        assert _word(caught) == WATCHLIST_ARG_UID_BLANK
        assert fake.calls == []


def test_пустой_uid_отказывается_и_при_снятии() -> None:
    fake = _ScriptedSession([])
    with pytest.raises(WatchlistSetupError) as caught:
        _remove(fake, uid="")
    assert _word(caught) == WATCHLIST_ARG_UID_BLANK
    assert fake.calls == []


def test_аргументы_не_той_формы_отказываются_своими_словами() -> None:
    fake = _ScriptedSession([])
    with pytest.raises(WatchlistSetupError) as caught:
        _add(fake, uid=123)
    assert _word(caught) == WATCHLIST_ARG_UID_FORM
    with pytest.raises(WatchlistSetupError) as caught:
        _add(fake, user_id="2f1c48bc")
    assert _word(caught) == WATCHLIST_ARG_ACCOUNT_FORM
    with pytest.raises(WatchlistSetupError) as caught:
        _remove(fake, user_id=None)
    assert _word(caught) == WATCHLIST_ARG_ACCOUNT_FORM
    assert fake.calls == []


def test_снятие_охраны_называется_словом_этой_охраны_и_откатывает_попытку() -> None:
    # Матрица `ADR-135`: в `remove_watchlist_entry` снятые
    # вызовы разбора (`X0037`) и элементы кортежа
    # `word, name, text = _db_error_words(...)` (`C0028`…`C0030`) проходили молча,
    # потому что у отказа «нарушение охраны» в снятии
    # не было пробы на слове самой охраны.
    fake = _ScriptedSession(
        [
            _Result(rows=(_rec(),)),
            _Result(
                failure=_failure(
                    "integrity",
                    "23514",
                    'new row violates check constraint "watchlist_uid_not_blank"',
                    WATCHLIST_UID_CHECK_NAME,
                )
            ),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _remove(fake)
    assert _word(caught) == WATCHLIST_ROW_UID_BLANK
    assert fake.rollbacks == 1


def test_отказ_базы_при_чтении_перечня_рядов_называется_словом_чтения() -> None:
    # Глагол `watchlist_rows` не был ни в одной пробе с отказом
    # базы: снятие его `except` (`X0038`) и элементов разбора
    # (`C0031`…`C0033`) не красили оффлайн.
    fake = _ScriptedSession(
        [_Result(failure=_failure("db", "42P01", 'relation "watchlist" does not exist'))]
    )
    with pytest.raises(WatchlistDataError) as caught:
        watchlist_rows(_session(fake), user_id=USER)
    assert _word(caught) == WATCHLIST_READ_FAILED
    assert fake.rollbacks == 0, (
        "отказ чтения/счётчика не производит откат на стороне носителя:"
        " чтение ничего не меняет, а контур закрывает внешний слой — названо `ADR-135`"
    )


def test_отказ_базы_при_подсчёте_строк_называется_словом_чтения() -> None:
    # То же для глагола-счётчика (`X0039`).
    fake = _ScriptedSession(
        [_Result(failure=_failure("db", "42P01", 'relation "watchlist" does not exist'))]
    )
    with pytest.raises(WatchlistDataError) as caught:
        count_watchlist_rows(_session(fake), user_id=USER)
    assert _word(caught) == WATCHLIST_READ_FAILED
    assert fake.rollbacks == 0, (
        "отказ чтения/счётчика не производит откат на стороне носителя:"
        " чтение ничего не меняет, а контур закрывает внешний слой — названо `ADR-135`"
    )


def test_два_идентификатора_возвращённые_вставкой_это_расхождение_счёта() -> None:
    # Граница `len(inserted) > 1` (ряд `W0001`): сдвиг числа на
    # два превращал «вставка вернула два ряда» в штатный
    # путь — второй ряд просто терялся.
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(rows=(ROW_ID, OTHER_ROW_ID)),
            _Result(rows=(_rec(),)),
            _Result(scalar=1),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_WRITE_COUNT_DIVERGED
    assert fake.rollbacks == 1


def test_нарушение_без_имени_охраны_сохраняет_адрес_в_причине() -> None:
    # Страховка `constraint or "без имени"` (ряды
    # `X0011`/`X0012`) и предпосылка разбора слова (ряд
    # `W0046`): текст отказа имеет вид `SЛОВО: причина`,
    # поэтому ни в одном слове носителя двоеточия нет.
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(failure=_failure("integrity", "23514", "violates check constraint", "")),
        ]
    )
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_CONSTRAINT_UNRECOGNIZED
    assert "без имени" in str(caught.value)
    assert all(
        ":" not in value
        for name, value in vars(store).items()
        if name.startswith("WATCHLIST_") and isinstance(value, str)
    )


def test_момент_текстом_отсекается_раньше_ветви_не_datetime() -> None:
    fake = _ScriptedSession([])
    with pytest.raises(WatchlistSetupError) as caught:
        _add(fake, added_at="2026-12-20T06:00:00+00:00")
    assert _word(caught) == WATCHLIST_ARG_MOMENT_NOT_DATETIME
    assert fake.calls == []


def test_момент_числом_отсекается_ветвью_не_datetime() -> None:
    fake = _ScriptedSession([])
    with pytest.raises(WatchlistSetupError) as caught:
        _add(fake, added_at=1766217600)
    assert _word(caught) == WATCHLIST_ARG_MOMENT_NOT_DATETIME
    assert fake.calls == []


def test_момента_нет_отказывается_своим_словом() -> None:
    fake = _ScriptedSession([])
    with pytest.raises(WatchlistSetupError) as caught:
        _add(fake, added_at=None)
    assert _word(caught) == WATCHLIST_ARG_MOMENT_MISSING
    assert fake.calls == []


def test_наивный_момент_и_пояс_без_смещения_отказываются_словом_пояса() -> None:
    for naive in (
        _NAIVE_MOMENT,
        MOMENT.replace(tzinfo=_OffsetlessZone()),
    ):
        fake = _ScriptedSession([])
        with pytest.raises(WatchlistSetupError) as caught:
            _add(fake, added_at=naive)
        assert _word(caught) == WATCHLIST_ARG_MOMENT_NOT_AWARE
        assert fake.calls == []


def test_иной_пояс_не_отказывается_и_уезжает_привязанным_значением() -> None:
    moment = datetime(2026, 12, 20, 15, 0, 0, tzinfo=TOKYO)  # тот же час в поясе +9
    assert moment.astimezone(UTC) == MOMENT
    fake = _ScriptedSession(
        [
            _Result(),
            _Result(rows=(ROW_ID,)),
            _Result(rows=(_rec(added_at=moment),)),
            _Result(scalar=1),
        ]
    )
    outcome = _add(fake, added_at=moment)
    assert outcome.verdict == WATCHLIST_ENTRY_ADDED
    assert fake.params_of("INSERT INTO watchlist")["added_at"] == moment


# --- чтение набора -------------------------------------------------------------------


def test_порядок_набора_и_потолок_задаёт_носитель() -> None:
    fake = _ScriptedSession(
        [
            _Result(
                rows=(
                    _rec(uid="XMMTF000000"),
                    _rec(uid="SBMTF000000", row_id=OTHER_ROW_ID),
                )
            )
        ]
    )
    rows = watchlist_rows(_session(fake), user_id=USER)
    assert [row.uid for row in rows] == ["XMMTF000000", "SBMTF000000"]
    assert fake.kinds() == ["rows"]
    assert "ORDER BY watchlist.added_at ASC, watchlist.id ASC" in fake.calls[0]
    assert fake.params_of("LIMIT")["param_1"] == WATCHLIST_ROWS_LIMIT_MAX
    assert rows[0].id == ROW_ID
    assert rows[1].added_at == MOMENT
    assert [row.body() for row in rows] == [
        (USER, "XMMTF000000", MOMENT),
        (USER, "SBMTF000000", MOMENT),
    ]


def test_число_строк_набора_мерится_агрегатом_без_фильтра_uid() -> None:
    fake = _ScriptedSession([_Result(scalar=3)])
    assert count_watchlist_rows(_session(fake), user_id=USER) == 3
    assert fake.kinds() == ["count"]
    assert "count(*)" in fake.calls[0]
    assert (
        fake.calls[0].count("WHERE") == 1
    ), "предпосылка: в счётчике ровно один WHERE — иначе срез [1] прикрывает сдвиг границы (ряд `W0045` матрицы `ADR-135`)"
    assert "uid" not in fake.calls[0].split("WHERE", 1)[1]
    assert fake.params_of("count(")["user_id_1"] == USER


def test_потолок_чтения_вне_коридора_отказывается_без_обращения_к_базе() -> None:
    for bad in (0, -1, WATCHLIST_ROWS_LIMIT_MAX + 1):
        fake = _ScriptedSession([])
        with pytest.raises(WatchlistSetupError) as caught:
            watchlist_rows(_session(fake), user_id=USER, limit=bad)
        assert _word(caught) == WATCHLIST_ARG_LIMIT_RANGE
        assert fake.calls == []
    fake = _ScriptedSession([])
    with pytest.raises(WatchlistSetupError) as caught:
        watchlist_rows(_session(fake), user_id=USER, limit=cast("int", "20"))
    assert _word(caught) == WATCHLIST_ARG_LIMIT_FORM
    assert fake.calls == []
    fake = _ScriptedSession([])
    with pytest.raises(WatchlistSetupError) as caught:
        watchlist_rows(_session(fake), user_id=USER, limit=True)
    assert _word(caught) == WATCHLIST_ARG_LIMIT_FORM
    assert fake.calls == []


def test_границы_коридора_чтения_разрешены_на_самом_краю() -> None:
    for edge in (WATCHLIST_ROWS_LIMIT_MIN, WATCHLIST_ROWS_LIMIT_MAX):
        fake = _ScriptedSession([_Result()])
        assert watchlist_rows(_session(fake), user_id=USER, limit=edge) == []
        assert fake.params_of("LIMIT")["param_1"] == edge


def test_прочитанный_ряд_чужой_учётной_записи_называется_расхождением() -> None:
    fake = _ScriptedSession([_Result(rows=(_rec(user_id=OTHER),))])
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_READ_ROW_OWNER_DIVERGED
    assert str(OTHER) in str(caught.value)


def test_прочитанный_ряд_с_пустым_uid_называется_словом_чтения() -> None:
    fake = _ScriptedSession([_Result(rows=(_rec(uid=""),))])
    with pytest.raises(WatchlistDataError) as caught:
        _add(fake)
    assert _word(caught) == WATCHLIST_READ_ROW_UID_BLANK


def test_прочитанный_ряд_без_момента_или_наивный_называется_формой_чтения() -> None:
    for bad in (
        None,
        _NAIVE_MOMENT,
        MOMENT.replace(tzinfo=_OffsetlessZone()),
    ):
        fake = _ScriptedSession([_Result(rows=(_rec(added_at=bad),))])
        with pytest.raises(WatchlistDataError) as caught:
            _add(fake)
        assert _word(caught) == WATCHLIST_READ_ROW_FORM


# --- замкнутость ряда исхода ---------------------------------------------------------


def test_ряд_исхода_противоречащий_вердикту_отказывается() -> None:
    entry = store.WatchlistEntry(id=ROW_ID, user_id=USER, uid=UID, added_at=MOMENT)
    with pytest.raises(WatchlistDataError) as caught:
        store.WatchlistWrite(
            verdict=WATCHLIST_ROW_ABSENT,
            reason=WATCHLIST_ABSENT_PAIR_NO_ROW,
            user_id=USER,
            uid=UID,
            entry=entry,
        )
    assert _word(caught) == WATCHLIST_WRITE_OUTCOME_FORM
    with pytest.raises(WatchlistDataError) as caught:
        store.WatchlistWrite(
            verdict=WATCHLIST_ENTRY_ADDED,
            reason=WATCHLIST_ADDED_NEW_ROW,
            user_id=USER,
            uid=UID,
            entry=None,
        )
    assert _word(caught) == WATCHLIST_WRITE_OUTCOME_FORM


def test_исход_обязан_называть_причину_своего_вердикта() -> None:
    entry = store.WatchlistEntry(id=ROW_ID, user_id=USER, uid=UID, added_at=MOMENT)
    with pytest.raises(WatchlistDataError) as caught:
        store.WatchlistWrite(
            verdict=WATCHLIST_ENTRY_KEPT,
            reason=WATCHLIST_REMOVED_EXISTING_ROW,
            user_id=USER,
            uid=UID,
            entry=entry,
        )
    assert _word(caught) == WATCHLIST_WRITE_OUTCOME_FORM
    with pytest.raises(WatchlistDataError) as caught:
        store.WatchlistWrite(
            verdict="WATCHLIST_ENTRY_MAYBE",
            reason=WATCHLIST_ADDED_NEW_ROW,
            user_id=USER,
            uid=UID,
            entry=entry,
        )
    assert _word(caught) == WATCHLIST_WRITE_OUTCOME_FORM
    with pytest.raises(WatchlistDataError) as caught:
        store.WatchlistWrite(
            verdict=WATCHLIST_ENTRY_ADDED,
            reason="WATCHLIST_ADDED_MAYBE",
            user_id=USER,
            uid=UID,
            entry=entry,
        )
    assert _word(caught) == WATCHLIST_WRITE_OUTCOME_FORM


def test_ряд_исхода_со_снятием_пары_законен_и_тело_его_пусто() -> None:
    outcome = store.WatchlistWrite(
        verdict=WATCHLIST_ROW_ABSENT,
        reason=WATCHLIST_ABSENT_PAIR_NO_ROW,
        user_id=USER,
        uid=UID,
        entry=None,
    )
    assert outcome.entry is None
    assert outcome.body() is None
    assert outcome.user_id == USER
    assert outcome.uid == UID


WL_SQL_SCAN_MODULES: Final[frozenset[str]] = frozenset(
    {"sqlalchemy", "sqlalchemy.dialects.postgresql"}
)
#: Поспевные имена этих двух модулей у носителя — закрытый состав: снятие элемента из
#: просмотра красит равенство состава (ряды `C0167`/`C0168` матрицы `ADR-135`).
WL_SQL_SCAN_ALIASES: Final[frozenset[str]] = frozenset(
    {"Select", "delete", "func", "insert", "select"}
)
#: Все модули, которые импортирует носитель, — закрытый перечень (приём `ADR-128`/`ADR-131`:
#: инертный скан запрещён; снятие ветви `ast.Import` или условия `is not None` красит
#: равенство состава — ряды `I0035`/`I20006` матрицы `ADR-135`).
WL_CARRIER_IMPORT_MODULES: Final[frozenset[str]] = frozenset(
    {
        "__future__",
        "dataclasses",
        "datetime",
        "packages.common.ids",
        "packages.storage.models",
        "packages.storage.watchlist_names",
        "sqlalchemy",
        "sqlalchemy.dialects.postgresql",
        "sqlalchemy.exc",
        "sqlalchemy.orm",
        "sqlalchemy.sql.dml",
        "typing",
        "uuid",
    }
)


def test_у_носителя_нет_оператора_правки_строки() -> None:
    """Повтор доставки читается вердиктом, а не `UPDATE` (`ADR-132` п. 6).

    Право `UPDATE` у роли выдано по конвенции п. 3.5 (`ADR-098`/`ADR-105`), поэтому мёртвое
    право не должно превращаться в написанный «на будущее» оператор правки: в слое нет ни
    `update()`, ни `on_conflict_do_update`.
    """
    source = Path(store.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    carrier_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            carrier_modules.add(node.module)
            if node.module in WL_SQL_SCAN_MODULES:
                imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            carrier_modules.update(alias.name for alias in node.names)
    assert carrier_modules == WL_CARRIER_IMPORT_MODULES, (
        "набор модулей-импортов носителя разошёлся с закрытым перечнем: "
        + str(sorted(carrier_modules ^ WL_CARRIER_IMPORT_MODULES))
    )
    assert imported == WL_SQL_SCAN_ALIASES, (
        "имена sqlalchemy, просматриваемые на `update`, разошлись с перечнем: "
        + str(sorted(imported ^ WL_SQL_SCAN_ALIASES))
    )
    assert "update" not in imported
    assert "on_conflict_do_update" not in source
    assert "UPDATE watchlist" not in source
