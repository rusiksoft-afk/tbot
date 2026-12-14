"""Носитель строк `history_jobs` — оффлайн-половина: форма оператора, решения слоя, слова отказа.

Срез `R1` задачи `T-206` (`ADR-099` п. 5, п. 6, п. 7). База здесь подставная: проверяется **форма
оператора** и **решение слоя**, а не поведение PostgreSQL — живая половина держит
`tests/integration/test_history_jobs_db.py` в job'е `миграции`.

Что держат эти проверки:

- объявление диапазона — ровно один `INSERT … ON CONFLICT (uid, interval, from_ts, to_ts) DO
  NOTHING RETURNING id`: ключом разрешения конфликта обязан быть натуральный ключ §4.4, а не
  суррогат `id`, иначе повторный вызов за тот же период (`AC-market-data-02`) породил бы вторую
  строку задания;
- шаг чекпойнта — `UPDATE … SET checkpoint_ts … WHERE` с **текстом охраны, запертым целиком**:
  состояние обязано быть «взято в работу», а новая позиция — строго впереди хранимой. Подмена `<`
  на `<=` превращала бы повтор того же значения в запись и двигала бы `updated_at` без прогресса;
  снятие сравнения состояния разрешала бы правку завершённого или остановленного диапазона;
- `SET` перехода трогает только колонки тела `HISTORY_JOB_PAYLOAD_COLUMNS` (+ служебный
  `updated_at` модели) и никогда — ключевые колонки: правка ключа переложила бы строку на другое
  объявление диапазона, и «повторный запуск прерванной загрузки не создаёт дублей (уникальный индекс) и продолжает с последнего чекпойнта» перестал бы быть тем же периодом;
- предикат натурального ключа **один** на три оператора и на чтение: два предикта разошлись бы
  молча, и конфликт разрешался бы по одному ключу, а правился ряд по другому;
- перечитывание идёт с `populate_existing`: второй счёт обязан быть независим от карты
  идентичности того же процесса, иначе «прочитали то, что сами записали» выглядело бы второй
  независимой проверкой;
- вердикты различимы исходами оператора и перечитыванием, а «оператор сказал „изменено“, а в
  строке другое значение» и «охрана не пропустила, но значение уже лежит» — отказ
  (`HISTORY_JOB_WRITE_COUNT_DIVERGED`), а не вердикт;
- переход состояния разбирается **замкнутой таблицей** `HISTORY_JOB_TRANSITIONS`: все шестнадцать
  пар домена либо в таблице, либо названы словом `HISTORY_JOB_STATE_TRANSITION_REFUSED`; «готово»
  без доведенного до конца диапазона и «встало» без причины — отдельные слова, а не одно;
- отказ базы разбирается словом: известное ограничение называется именем из диагностики
  (`HISTORY_JOB_CONSTRAINT_VIOLATED`), неизвестное — своим словом
  (`HISTORY_JOB_CONSTRAINT_UNRECOGNIZED`), и ни то ни другое не печатает значение колонки `error`
  (текст отказа источника в вывод не переносится — `ADR-054` п. 6, канал утечки `ADR-043` п. 10);
- границы значений меряются **на самой границе**: `NAME_MAX_CHARS` и `REASON_MAX_CHARS` — ровно
  предельное значение законно, на один знак больше — отказ;
- слой не исполняет DDL, не управляет транзактом и не делает `commit`/`flush` (разбор дерева
  исходника носителя): решение о границе транзакта — за вызывающим контуром.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import fields, replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.storage import history_jobs as carrier
from packages.storage import models
from packages.storage.history_jobs import HistoryJobError, HistoryJobKey, HistoryJobRow
from packages.storage.models import HistoryJobRecord

#: Границы диапазона этого файла: далёкое прошлое, чтобы ни одна живая загрузка с ним не
#: пересеклась (те же месяцы, что у свечей `tests/integration/test_candles_db.py`).
SINCE: Final = datetime(2017, 1, 1, tzinfo=UTC)
UNTIL: Final = datetime(2017, 3, 31, tzinfo=UTC)
MIDDLE: Final = datetime(2017, 2, 15, tzinfo=UTC)
LATER: Final = datetime(2017, 3, 1, tzinfo=UTC)
#: Момент правки прочитанной строки: у ряда он обязан быть, иначе `updated_at` нечем измерить.
STAMP: Final = datetime(2017, 3, 20, 12, 0, tzinfo=UTC)

#: Канареечное значение колонки `error`: отказ базы обязан назвать ограничение, но не напечатать
#: причину — текст отказа источника в вывод не переносится (`ADR-054` п. 6).
CANARY_REASON: Final = "КАНАРЕЙКА-отказ-источника-42"

UID: Final = "ci-t206-probe"
INTERVAL: Final = "1d"

_DIALECT: Final = create_engine("postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot").dialect

CARRIER_SOURCE: Final = Path(carrier.__file__).read_text(encoding="utf-8")
_TREE: Final = ast.parse(CARRIER_SOURCE)


def as_session(подмена: object) -> Session:
    """Подмена сеанса передаётся носителю как `Session`: тип держит границу, а не заглушку.

    `cast`, а не подавление типов комментарием: подавление добавилось бы в реестр подавлений
    проекта (`scripts/count_suppressions.py`, база 19), а `cast` остаётся видимым утверждением в
    одном месте файла — тот же приём, что `as_session` в `tests/unit/test_candles_store.py`.
    """
    return cast("Session", подмена)


# --- подставная база ---------------------------------------------------------------------------


class _OrigError(Exception):
    """Диагностика psycopg: код состояния, сообщение и имя ограничения — как у живого отказа."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(message_default=message, constraint_name=constraint)


def db_error(sqlstate: str, message: str, constraint: str = "") -> DatabaseError:
    return DatabaseError("write history_jobs", {}, _OrigError(sqlstate, message, constraint))


class _FakeRows:
    """Ответ `scalars()`/`all()`: одна прочитанная запись или их набор."""

    def __init__(self, rows: tuple[object, ...]) -> None:
        self._rows = rows

    def one_or_none(self) -> object | None:
        if len(self._rows) > 1:
            raise AssertionError(f"подмена вернула больше одной записи: {len(self._rows)}")
        return self._rows[0] if self._rows else None

    def all(self) -> tuple[object, ...]:
        return self._rows


class _FakeResult:
    """Ответ вымышленного `execute`: строки оператора, скаляр счёта или набор записей чтения."""

    def __init__(self, rows: tuple[object, ...] = (), scalar: object = None) -> None:
        self._rows = rows
        self._scalar = scalar

    def fetchall(self) -> tuple[object, ...]:
        return self._rows

    def unique(self) -> _FakeResult:
        """`Result.unique()` у чтения сущностей: подмена обязана держать ту же цепочку, что база."""
        return self

    def scalar_one_or_none(self) -> object:
        return self._scalar

    def scalars(self) -> _FakeRows:
        return _FakeRows(self._rows)


class _FakeSession:
    """Сессия по скрипту ответов; записывает род каждого обращения, его SQL-текст и опции чтения."""

    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.kinds: list[str] = []
        self.texts: list[str] = []
        self.options: list[dict[str, object]] = []
        self.statements: list[ClauseElement] = []

    def execute(self, statement: ClauseElement, params: object = None) -> object:
        text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
        lowered = text.lower()
        if "insert into" in lowered:
            kind = "вставка"
        elif lowered.startswith("update"):
            kind = "правка"
        elif "count(" in lowered:
            kind = "счёт"
        elif "select" in lowered:
            kind = "чтение"
        else:
            kind = "прочее"
        self.kinds.append(kind)
        self.texts.append(text)
        self.statements.append(statement)
        self.options.append(dict(getattr(statement, "_execution_options", {}) or {}))
        if not self._responses:
            raise AssertionError(f"лишнее обращение слоя к базе ({kind}): {text[:120]}")
        response = self._responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response

    def commit(self) -> None:
        raise AssertionError("носитель строк сам делает commit: решение за вызывающим слоем")

    def rollback(self) -> None:
        raise AssertionError("носитель строк сам делает rollback: решение за вызывающим слоем")

    def flush(self) -> None:
        raise AssertionError("носитель строк сам делает flush: транзакт — не его уровень")


# --- эталонные значения -------------------------------------------------------------------------


def key_of(**changes: object) -> HistoryJobKey:
    """Объявленный диапазон этого файла; правки — только через `replace`, второй копии нет."""
    base = HistoryJobKey(uid=UID, interval=INTERVAL, from_ts=SINCE, to_ts=UNTIL)
    return replace(base, **cast("Any", changes)) if changes else base


def row_of(**changes: object) -> HistoryJobRow:
    """Прочитанная строка задания: по умолчанию «взята в работу, чекпойнт в середине»."""
    base = HistoryJobRow(
        uid=UID,
        interval=INTERVAL,
        from_ts=SINCE,
        to_ts=UNTIL,
        checkpoint_ts=MIDDLE,
        state=models.HISTORY_JOB_IN_PROGRESS_STATE,
        error=None,
        updated_at=STAMP,
    )
    return replace(base, **cast("Any", changes)) if changes else base


def record_of(row: HistoryJobRow) -> SimpleNamespace:
    """Строка отношения в том виде, как её отдаёт `select(HistoryJobRecord)`: набор атрибутов."""
    return SimpleNamespace(**{name: getattr(row, name) for name in carrier.HISTORY_JOB_ROW_FIELDS})


def read_response(row: HistoryJobRow | None) -> _FakeResult:
    return _FakeResult(rows=() if row is None else (record_of(row),))


def updated_response(count: int = 1) -> _FakeResult:
    """Сколько строк оператор счёл изменёнными (охрана `WHERE` законно даёт ноль)."""
    return _FakeResult(rows=tuple(SimpleNamespace(id=n) for n in range(count)))


def insert_response(count: int = 1) -> _FakeResult:
    return _FakeResult(rows=tuple(SimpleNamespace(id=n) for n in range(count)))


def text_of(session: _FakeSession, kind: str) -> str:
    index = session.kinds.index(kind)
    return session.texts[index]


#: Приведения типов, которые ставит диалект `psycopg` в текстах параметров. Список закрытый:
#: обезличивать надо параметр вместе с его приведением, а не «всё, что похоже на заглавные буквы»,
#: иначе `::VARCHAR AND` съедал бы союз предиката и сравнение двух текстов теряло смысл.
_CASTS: Final = (
    "VARCHAR",
    "UUID",
    "TIMESTAMP WITH TIME ZONE",
    "TIMESTAMP",
    "INTEGER",
    "BIGINT",
    "NUMERIC",
    "BOOLEAN",
)


def normalize(text: str) -> str:
    """Параметры обезличены (`%(uid_1)s::VARCHAR` → `?`): сравнивать надо предикат, а не имена слотов."""
    pattern = r"%\(\w+\)s(?:::(?:" + "|".join(_CASTS) + r"))?"
    return " ".join(re.sub(pattern, "?", text).split())


def where_of(text: str) -> str:
    """Кусок `WHERE …` с обезличенными параметрами — чтобы сравнить предикаты двух запросов."""
    match = re.search(r"\bWHERE\b(.*?)(\bRETURNING\b|\bORDER BY\b|$)", text, re.DOTALL)
    assert match is not None, f"в запросе нет WHERE: {text[:120]}"
    return normalize(match.group(1).strip())


def set_of(text: str) -> str:
    match = re.search(r"\bSET\b(.*?)\bWHERE\b", text, re.DOTALL)
    assert match is not None, f"в запросе нет SET: {text[:120]}"
    return match.group(1).strip()


def set_columns(text: str) -> frozenset[str]:
    return frozenset(part.split("=")[0].strip().split(".")[-1] for part in set_of(text).split(","))


# --- форма оператора ----------------------------------------------------------------------------


def test_объявление_диапазона_конфликт_разрешает_натуральным_ключом_и_не_правит_ничего() -> None:
    """`INSERT … ON CONFLICT (uid, interval, from_ts, to_ts) DO NOTHING RETURNING id`.

    Ключом конфликта обязан быть натуральный ключ §4.4 («уникальный индекс» (`AC-market-data-02`), а четыре колонки — `uid`, `interval`, `from_ts`, `to_ts` — названы эскизом §4.4),
    а не суррогат `id`: загрузчик приходит со своим объявленным диапазоном, а не с чужим
    идентификатором (`AC-market-data-02`). `DO NOTHING`, а не `DO UPDATE`: повтор объявления не
    имеет права сбрасывать уже пройденный чекпойнт — продолжение загрузки именно в том, что его
    не трогает.
    """
    statement = carrier.build_open_statement(key_of()).returning(HistoryJobRecord.id)
    text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
    assert "insert into history_jobs" in text.lower(), text
    assert "returning history_jobs.id" in text.lower(), (
        "`RETURNING` навешивает исполнитель (`open_history_job`): без него исход вставки — "
        "«вставлено» против «конфликт» — пришлось бы угадывать по коду отказа"
    )
    assert (
        "on conflict (uid, interval, from_ts, to_ts) do nothing" in text.lower()
    ), f"конфликт разрешается не натуральным ключом: {text}"
    assert "do update" not in text.lower(), (
        "повтор объявления диапазона правит строку: чекпойнт уже пройденной загрузки был бы "
        f"сброшен — {text}"
    )
    assert "returning" in text.lower(), "нет `RETURNING`: исход вставки придётся угадывать"
    возвращаемое = text.lower().split("returning", 1)
    assert len(возвращаемое) == 2, text
    assert "state" not in возвращаемое[1], (
        "`RETURNING` обязан называть только идентификатор: набор возвращаемых колонок "
        "используется как счётчик, а не как значение"
    )


def test_шаг_чекпойнта_несёт_охрану_текстом_которая_заперта_целиком() -> None:
    """Текст охраны `WHERE` сверяется целиком, а не по признакам.

    Прежняя оффлайновая проба перечисляла признаки («есть `WHERE`», «упомянуто состояние») и
    оставалась зелёной, когда правило замены разошлось с носителем, — это поймала только живая
    проба (`ADR-098` п. 15, находка второго живого прогона). Здесь оператор собирает
    `build_advance_statement`, поэтому оффлайн и исполнитель видят один текст.
    """
    guard_text = " ".join(
        str(carrier.build_advance_guard(MIDDLE).compile(dialect=_DIALECT)).split()
    )
    assert guard_text == (
        "history_jobs.state = %(state_1)s::VARCHAR AND (history_jobs.checkpoint_ts IS NULL "
        "OR history_jobs.checkpoint_ts < %(checkpoint_ts_1)s::TIMESTAMP WITH TIME ZONE)"
    ), guard_text
    statement = carrier.build_advance_statement(key_of(), MIDDLE)
    text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
    assert where_of(text).endswith(f"AND {normalize(guard_text)}"), (
        f"охрана оператора не совпала с охраной носителя: {where_of(text)!r} против "
        f"{normalize(guard_text)!r}"
    )
    for forbidden in (" <= ", "checkpoint_ts <> ", " or 1=1 ", " or true"):
        assert (
            forbidden not in text
        ), f"в операторе появилась запрещённая форма {forbidden!r}: {text}"


def test_охрана_шага_отказывается_на_подменах_сравнения_и_состояния() -> None:
    """Точечные подмены охраны: `<` → `<=`, снятое сравнение состояния — текст меняется.

    Проверка держит, что оффлайновый эталон текста не является эквивалентностью: любая из двух
    подмен красит сравнение целиком, а не остаётся «похожей».
    """
    reference = " ".join(str(carrier.build_advance_guard(MIDDLE).compile(dialect=_DIALECT)).split())
    weaker = reference.replace("checkpoint_ts < ", "checkpoint_ts <= ")
    assert weaker != reference, "эталон текста охраны не различает `<` и `<=`"
    no_state = reference.split(" AND ", 1)[1]
    assert no_state != reference, "эталон текста охраны не различает снятое условие состояния"


def test_переход_правит_только_колонки_тела_и_никогда_ключ() -> None:
    """`SET` перехода — `state`, `error` (+ служебный `updated_at` модели) и никаких ключевых колонок.

    Правка ключевой колонки переложила бы строку на другое объявление диапазона: «повторный запуск прерванной загрузки не создаёт дублей (уникальный индекс) и продолжает с последнего чекпойнта»
    перестал бы быть тем же периодом, а `AC-market-data-02` («повторный вызов не создаёт дублей»)
    стал бы про другую строку.
    """
    text = " ".join(
        str(
            carrier.build_state_statement(
                key_of(),
                models.HISTORY_JOB_PENDING_STATE,
                models.HISTORY_JOB_IN_PROGRESS_STATE,
                None,
            ).compile(dialect=_DIALECT)
        ).split()
    )
    columns = set_columns(text)
    assert columns == {"state", "error", "updated_at"}, columns
    leaked = [name for name in carrier.HISTORY_JOB_KEY_COLUMNS if name in columns]
    assert not leaked, f"в `SET` перехода появились ключевые колонки {leaked}: {text}"


def test_шаг_чекпойнта_правит_только_позицию() -> None:
    """`SET` шага — ровно `checkpoint_ts` (+ `updated_at`): состояние переходом не двигается."""
    text = " ".join(
        str(carrier.build_advance_statement(key_of(), MIDDLE).compile(dialect=_DIALECT)).split()
    )
    columns = set_columns(text)
    assert columns == {"checkpoint_ts", "updated_at"}, columns


def test_предикат_ключа_один_на_операторы_и_чтение() -> None:
    """Один предикат натурального ключа на вставку, два `UPDATE` и чтение.

    Два предикта разошлись бы молча: конфликт разрешался бы по одному набору колонок, а правился
    ряд по другому, и «строка найдена» перестало бы значить «та же строка».
    """
    key = key_of()
    read_text = " ".join(
        str(
            select(HistoryJobRecord).where(*carrier.key_conditions(key)).compile(dialect=_DIALECT)
        ).split()
    )
    expected = where_of(read_text)
    for statement in (
        carrier.build_advance_statement(key, MIDDLE),
        carrier.build_state_statement(key, "pending", "failed", "текст"),
    ):
        text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
        predicate = where_of(text) if "where" in text.lower() else normalize(text)
        assert (
            expected in predicate
        ), f"предикат ключа в операторе разошёлся с чтением: {expected!r} против {predicate!r}"


# --- объявление диапазона -----------------------------------------------------------------------


def test_первое_объявление_диапазона_открывает_строку_и_не_делает_второй_вставки() -> None:
    session = _FakeSession([insert_response(1), read_response(row_of())])
    result = carrier.open_history_job(as_session(session), key_of())
    assert result.verdict == carrier.HISTORY_JOB_OPENED
    assert result.reason == carrier.HISTORY_JOB_OPENED_NEW_ROW
    assert result.row.state == models.HISTORY_JOB_IN_PROGRESS_STATE
    assert session.kinds == ["вставка", "чтение"], session.kinds


def test_повтор_объявления_того_же_диапазона_не_создаёт_дублей() -> None:
    """`AC-market-data-02`: второй вызов за тот же период — исход «строка уже есть», один оператор.

    Оператор возвращает ноль строк (`DO NOTHING`), а итог читается перечитыванием: «конфликт,
    ничего не вставлено» и «вставили, но строку сняли» выглядят одинаково, если не перечитать.
    """
    stored = row_of(state=models.HISTORY_JOB_FINISHED_STATE, checkpoint_ts=UNTIL)
    session = _FakeSession([insert_response(0), read_response(stored)])
    result = carrier.open_history_job(as_session(session), key_of())
    assert result.verdict == carrier.HISTORY_JOB_KEPT_EXISTING
    assert result.reason == carrier.HISTORY_JOB_KEPT_EXISTING_ROW
    assert result.row.state == models.HISTORY_JOB_FINISHED_STATE
    assert session.kinds == ["вставка", "чтение"], session.kinds


def test_объявление_закончилось_но_строка_не_читается_отказом_а_не_вердиктом() -> None:
    session = _FakeSession([insert_response(1), read_response(None)])
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.open_history_job(as_session(session), key_of())
    assert ловушка.value.reason == carrier.HISTORY_JOB_OPEN_ROW_VANISHED


def test_объявление_вернувшее_две_строки_считается_расхождением_счётов() -> None:
    session = _FakeSession([insert_response(2), read_response(row_of())])
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.open_history_job(as_session(session), key_of())
    assert ловушка.value.reason == carrier.HISTORY_JOB_OPEN_COUNT_DIVERGED


# --- шаг чекпойнта ------------------------------------------------------------------------------


def test_шаг_чекпойнта_вперёд_двигает_позицию_и_называет_это_своим_словом() -> None:
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            updated_response(1),
            read_response(row_of(checkpoint_ts=LATER)),
        ]
    )
    result = carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert result.verdict == carrier.HISTORY_JOB_PROGRESS_MOVED
    assert result.reason == carrier.HISTORY_JOB_PROGRESS_MOVED_FORWARD
    assert result.row.checkpoint_ts == LATER
    assert session.kinds == ["чтение", "правка", "чтение"], session.kinds


def test_повтор_той_же_позиции_не_правит_строку_и_называется_повтором() -> None:
    """Охрана не пропускает равное значение: это повтор доставки, а не проигранная гонка.

    Если бы сравнение было `<=`, база изменила бы строку (и сдвинула бы `updated_at`) при нулевом
    прогрессе, а следующий контекст прочитал бы «загрузка двигалась».
    """
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            updated_response(0),
            read_response(row_of(checkpoint_ts=MIDDLE)),
        ]
    )
    result = carrier.advance_history_job_checkpoint(as_session(session), key_of(), MIDDLE)
    assert result.verdict == carrier.HISTORY_JOB_PROGRESS_KEPT
    assert result.reason == carrier.HISTORY_JOB_PROGRESS_KEPT_EQUAL
    assert result.row.checkpoint_ts == MIDDLE


def test_отставшая_позиция_не_понижает_чекпойнт() -> None:
    """Главная половина `REQ-market-data-02`: перезапуск загрузчика с ранней границы не откатывает прогресс."""
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=LATER)),
            updated_response(0),
            read_response(row_of(checkpoint_ts=LATER)),
        ]
    )
    result = carrier.advance_history_job_checkpoint(as_session(session), key_of(), MIDDLE)
    assert result.verdict == carrier.HISTORY_JOB_PROGRESS_KEPT
    assert result.reason == carrier.HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD
    assert result.row.checkpoint_ts == LATER


def test_шаг_у_остановленного_диапазона_отказывается_до_оператора() -> None:
    """`failed` — остановка: чекпойнт не двигается, и оператор до базы не уходит вовсе."""
    session = _FakeSession(
        [read_response(row_of(state=models.HISTORY_JOB_FAILED_STATE, error="503"))]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_PROGRESS_NOT_ALLOWED
    assert models.HISTORY_JOB_FAILED_STATE in str(ловушка.value)
    assert session.kinds == ["чтение"], session.kinds


def test_охрана_не_пропустила_а_состояние_сменилось_причину_называет_второй_счёт() -> None:
    """Между предпроверкой и оператором состояние успели изменить: слово берётся из перечитывания.

    Без второго счёта «правку не приняли» неотлично от «нас опередили» и от «строки нет»: здесь
    причина называется прочитанным состоянием, а не догадкой по коду оператора.
    """
    session = _FakeSession(
        [
            read_response(row_of(state=models.HISTORY_JOB_IN_PROGRESS_STATE)),
            updated_response(0),
            read_response(row_of(state=models.HISTORY_JOB_FINISHED_STATE, checkpoint_ts=UNTIL)),
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_PROGRESS_NOT_ALLOWED
    assert models.HISTORY_JOB_FINISHED_STATE in str(ловушка.value)


def test_шаг_без_строки_отказывается_до_обращения_с_правкой() -> None:
    session = _FakeSession([read_response(None)])
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_WRITE_ROW_VANISHED
    assert session.kinds == ["чтение"], session.kinds


def test_шаг_у_невзятого_в_работу_диапазона_отказывается_до_оператора() -> None:
    """`pending` не имеет чекпойнта (`ck_history_jobs_pending_has_no_progress`) — до всякого `UPDATE`."""
    session = _FakeSession(
        [read_response(row_of(state=models.HISTORY_JOB_PENDING_STATE, checkpoint_ts=None))]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), MIDDLE)
    assert ловушка.value.reason == carrier.HISTORY_JOB_PROGRESS_NOT_ALLOWED
    assert session.kinds == ["чтение"], session.kinds


def test_оператор_сказал_изменено_а_значения_не_совпали_это_расхождение_счётов() -> None:
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            updated_response(1),
            read_response(row_of(checkpoint_ts=MIDDLE)),
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_WRITE_COUNT_DIVERGED


def test_охрана_не_пропустила_но_значение_уже_лежит_это_расхождение_счётов() -> None:
    """Ноль изменённых строк при уже хранимом новом значении — не «повтор» и не «нас опередили».

    Единственный законный исход нуля — «значение не продвинулось» или «повтор равного». Здесь же
    позиция новая, а правки не было: счётчики разошлись, и объяснить это переходом нельзя.
    """
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            updated_response(0),
            read_response(row_of(checkpoint_ts=LATER)),
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_WRITE_COUNT_DIVERGED


def test_после_оператора_строка_исчезла_отказ_а_не_вердикт() -> None:
    session = _FakeSession(
        [read_response(row_of(checkpoint_ts=MIDDLE)), updated_response(1), read_response(None)]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_WRITE_ROW_VANISHED


def test_позиция_вне_объявленного_диапазона_отказывается_без_обращения_к_базе() -> None:
    """Два разных слова на две разные причины, и база не трогается: `CHECK` не должен быть первым."""
    for moment, word in (
        (datetime(2016, 12, 31, tzinfo=UTC), carrier.HISTORY_JOB_PROGRESS_BEFORE_RANGE),
        (datetime(2017, 4, 1, tzinfo=UTC), carrier.HISTORY_JOB_PROGRESS_AFTER_RANGE),
    ):
        session = _FakeSession([])
        with pytest.raises(HistoryJobError) as ловушка:
            carrier.advance_history_job_checkpoint(as_session(session), key_of(), moment)
        assert ловушка.value.reason == word
        assert session.kinds == [], session.kinds


def test_перечитывание_идёт_независимо_от_карты_идентичности() -> None:
    """Второй счёт обязан быть значением из базы, а не из сессии этого же процесса.

    После `UPDATE` объект с тем же первичным ключом уже лежит в сессии, и обычное чтение вернуло
    бы его атрибуты — «прочитали то, что сами записали». `populate_existing` заставляет чтение
    взять строку заново; без него второй счёт перестал бы быть независимым.
    """
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            updated_response(1),
            read_response(row_of(checkpoint_ts=LATER)),
        ]
    )
    carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    reads = [index for index, kind in enumerate(session.kinds) if kind == "чтение"]
    assert len(reads) == 2, session.kinds
    for index in reads:
        assert session.options[index].get("populate_existing") is True, (
            "чтение идёт без `populate_existing`: второй счёт читается из карты идентичности "
            "того же процесса и перестает быть независимой проверкой"
        )


# --- переходы состояния -------------------------------------------------------------------------


def _state_session(
    before: HistoryJobRow | None, changed: int, after: HistoryJobRow | None
) -> _FakeSession:
    return _FakeSession([read_response(before), updated_response(changed), read_response(after)])


def test_диапазон_берут_в_работу_из_ожидания() -> None:
    """`pending → in_progress` — `AC-market-data-02`: загрузчик объявил период и начал его."""
    session = _state_session(
        row_of(state=models.HISTORY_JOB_PENDING_STATE, checkpoint_ts=None),
        1,
        row_of(state=models.HISTORY_JOB_IN_PROGRESS_STATE, checkpoint_ts=None),
    )
    result = carrier.begin_history_job(as_session(session), key_of())
    assert result.verdict == carrier.HISTORY_JOB_STATE_CHANGED
    assert result.reason == carrier.HISTORY_JOB_STATE_CHANGED_BY_TRANSITION
    assert session.kinds == ["чтение", "правка", "чтение"], session.kinds


def test_повторный_заход_после_отказа_снимает_причину_и_оставляет_чекпойнт() -> None:
    """`failed → in_progress`: «снова в работе» отличается от «снова встали по той же причине».

    Чекпойнт при этом не трогается: `AC-market-data-02` требует продолжения с чекпойнта, а не
    начала с нуля, и `resume_moment` читает ровно это значение.
    """
    before = row_of(
        state=models.HISTORY_JOB_FAILED_STATE, checkpoint_ts=MIDDLE, error=CANARY_REASON
    )
    after = row_of(state=models.HISTORY_JOB_IN_PROGRESS_STATE, checkpoint_ts=MIDDLE, error=None)
    session = _state_session(before, 1, after)
    result = carrier.begin_history_job(as_session(session), key_of())
    assert result.row.state == models.HISTORY_JOB_IN_PROGRESS_STATE
    assert result.row.error is None
    assert result.row.checkpoint_ts == MIDDLE
    text = text_of(session, "правка")
    assert "checkpoint_ts" not in set_columns(
        text
    ), "повторный заход трогает чекпойнт: продолжение загрузки превращается в начало"


def test_завершение_требует_доведённого_до_конца_диапазона() -> None:
    """`AC-market-data-02`: «готово» — это позиция на конце диапазона, а не напечатанное слово.

    То же утверждение держит `ck_history_jobs_finished_has_progress` в схеме; здесь отказ
    называется до обращения к базе, чтобы читатель увидел причину нашего уровня, а не код `23514`.
    """
    session = _state_session(row_of(checkpoint_ts=MIDDLE), 0, None)
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.finish_history_job(as_session(session), key_of())
    assert ловушка.value.reason == carrier.HISTORY_JOB_FINISH_WITHOUT_PROGRESS
    assert session.kinds == ["чтение"], session.kinds


def test_завершение_с_позицией_на_конце_диапазона_закрывает_строку() -> None:
    session = _state_session(
        row_of(checkpoint_ts=UNTIL),
        1,
        row_of(state=models.HISTORY_JOB_FINISHED_STATE, checkpoint_ts=UNTIL),
    )
    result = carrier.finish_history_job(as_session(session), key_of())
    assert result.verdict == carrier.HISTORY_JOB_STATE_CHANGED
    assert result.row.state == models.HISTORY_JOB_FINISHED_STATE


def test_завершённый_диапазон_нельзя_снова_взять_в_работу() -> None:
    session = _state_session(
        row_of(state=models.HISTORY_JOB_FINISHED_STATE, checkpoint_ts=UNTIL), 0, None
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.begin_history_job(as_session(session), key_of())
    assert ловушка.value.reason == carrier.HISTORY_JOB_STATE_FINISHED_IS_FINAL
    assert session.kinds == ["чтение"], session.kinds


def test_остановка_требует_названной_причины() -> None:
    """`ck_history_jobs_failed_names_error` здесь называется до оператора, а не кодом базы."""
    session = _state_session(row_of(), 0, None)
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.set_history_job_state(
            as_session(session), key_of(), models.HISTORY_JOB_FAILED_STATE, None
        )
    assert ловушка.value.reason == carrier.HISTORY_JOB_FAILED_WITHOUT_REASON
    assert session.kinds == ["чтение"], session.kinds


def test_остановка_с_причиной_пишет_её_и_называет_исход() -> None:
    after = row_of(state=models.HISTORY_JOB_FAILED_STATE, error="источник вернул 503")
    session = _state_session(row_of(), 1, after)
    result = carrier.fail_history_job(as_session(session), key_of(), "источник вернул 503")
    assert result.row.state == models.HISTORY_JOB_FAILED_STATE
    assert result.row.error == "источник вернул 503"
    assert set_columns(text_of(session, "правка")) == {"state", "error", "updated_at"}, (
        "переход состояния трогает чекпойнт: остановка или завершение диапазона не имеют права "
        "двигать пройденную позицию (`AC-market-data-02`)"
    )


def test_то_же_состояние_это_исход_а_не_отказ_и_правка_не_уходит() -> None:
    """Идемпотентность повторного захода: повтор не обязан быть ошибкой.

    Отказ на «уже в этом состоянии» заставил бы контур лечения ошибок считать повтор поломкой и
    крутить цикл загрузки (`REQ-market-data-02`: «устойчивость к перезапуску»).
    """
    session = _state_session(row_of(state=models.HISTORY_JOB_FAILED_STATE, error="503"), 0, None)
    result = carrier.fail_history_job(as_session(session), key_of(), "503")
    assert result.verdict == carrier.HISTORY_JOB_STATE_KEPT
    assert result.reason == carrier.HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE
    assert session.kinds == ["чтение"], session.kinds


def test_нас_опередили_охрана_перехода_называет_это_словом_а_не_молчанием() -> None:
    """Охрана `WHERE state = <исходное>` не пропустила правку: состояние менял кто-то ещё.

    Молчаливая перезапись стёрла бы чужой переход; выбор единственного держателя строки — контур
    `engine` (`T-402` `R7`), и здесь носитель обязан отказаться, а не выиграть гонку (`ADR-099` п. 6).
    """
    session = _state_session(
        row_of(state=models.HISTORY_JOB_PENDING_STATE, checkpoint_ts=None),
        0,
        row_of(state=models.HISTORY_JOB_FAILED_STATE, checkpoint_ts=None, error="503"),
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.begin_history_job(as_session(session), key_of())
    assert ловушка.value.reason == carrier.HISTORY_JOB_STATE_CONCURRENT_CHANGE


def test_охрана_перехода_называет_исходное_состояние_параметром() -> None:
    """Оптимистичная блокировка значением: `WHERE state = ?` с тем значением, из которого выходим.

    Если бы в охрану попало целевое состояние, условие всегда выполнялось бы после собственной
    правки, и «нас опередили» перестало бы различаться.
    """
    session = _state_session(
        row_of(state=models.HISTORY_JOB_PENDING_STATE, checkpoint_ts=None),
        1,
        row_of(state=models.HISTORY_JOB_IN_PROGRESS_STATE, checkpoint_ts=None),
    )
    carrier.begin_history_job(as_session(session), key_of())
    index = session.kinds.index("правка")
    text = session.texts[index]
    assert "history_jobs.state = %(" in text, text
    params = session.statements[index].compile(dialect=_DIALECT).params
    guard_values = [значение for имя, значение in params.items() if имя.endswith("state_1")]
    assert guard_values == [
        models.HISTORY_JOB_PENDING_STATE
    ], f"в охрану перехода попало не исходное состояние: {params}"
    assert params["state"] == models.HISTORY_JOB_IN_PROGRESS_STATE, params


@pytest.mark.parametrize(
    ("from_state", "to_state"),
    [(а, б) for а in carrier.HISTORY_JOB_STATES for б in carrier.HISTORY_JOB_STATES],
)
def test_каждая_пара_состояний_либо_в_таблице_либо_названа_отказом(
    from_state: str, to_state: str
) -> None:
    """Замкнутость таблицы переходов измеряется перебором, а не перечислением пяти пар.

    Шестнадцать пар домена: пять разрешены, четыре — «уже там» (исход, а не отказ), три ведут из
    терминального состояния в иное (своё слово), и оставшиеся — «перехода нет». Любая новая пара
    обязана попасть в один из этих четырёх исходов, и молча разрешённой пары быть не может.
    """
    key = key_of()
    if from_state == models.HISTORY_JOB_PENDING_STATE:
        checkpoint: datetime | None = None
    elif to_state == models.HISTORY_JOB_FINISHED_STATE:
        checkpoint = UNTIL
    else:
        checkpoint = MIDDLE
    before = row_of(state=from_state, checkpoint_ts=checkpoint)
    after = row_of(
        state=to_state,
        checkpoint_ts=checkpoint,
        error=None if to_state != models.HISTORY_JOB_FAILED_STATE else "503",
    )
    session = _state_session(before, 1, after)
    разрешён = (from_state, to_state) in carrier.HISTORY_JOB_TRANSITIONS
    if from_state == to_state:
        result = carrier.set_history_job_state(as_session(session), key, to_state, "503")
        assert result.verdict == carrier.HISTORY_JOB_STATE_KEPT
    elif from_state == models.HISTORY_JOB_FINISHED_STATE:
        with pytest.raises(HistoryJobError) as ловушка:
            carrier.set_history_job_state(as_session(session), key, to_state, "503")
        assert ловушка.value.reason == carrier.HISTORY_JOB_STATE_FINISHED_IS_FINAL
    elif not разрешён:
        with pytest.raises(HistoryJobError) as ловушка:
            carrier.set_history_job_state(as_session(session), key, to_state, "503")
        assert ловушка.value.reason == carrier.HISTORY_JOB_STATE_TRANSITION_REFUSED
    else:
        result = carrier.set_history_job_state(as_session(session), key, to_state, "503")
        assert result.verdict == carrier.HISTORY_JOB_STATE_CHANGED


def test_переход_которого_нет_называет_разрешённые_варианты() -> None:
    """Отказ обязан назвать, куда из этого состояния идти можно, иначе он бесполезен для читателя."""
    session = _state_session(
        row_of(state=models.HISTORY_JOB_FAILED_STATE, checkpoint_ts=MIDDLE, error="503"), 0, None
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.set_history_job_state(
            as_session(session), key_of(), models.HISTORY_JOB_FINISHED_STATE, None
        )
    assert ловушка.value.reason == carrier.HISTORY_JOB_STATE_TRANSITION_REFUSED
    assert models.HISTORY_JOB_IN_PROGRESS_STATE in str(ловушка.value)


def test_чужое_имя_состояния_отказывается_без_обращения_к_базе() -> None:
    session = _FakeSession([])
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.set_history_job_state(as_session(session), key_of(), "done")
    assert ловушка.value.reason == carrier.HISTORY_JOB_STATE_UNKNOWN
    assert session.kinds == [], session.kinds


def test_строка_для_перехода_должна_быть_объявлена_сначала() -> None:
    session = _FakeSession([read_response(None)])
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.begin_history_job(as_session(session), key_of())
    assert ловушка.value.reason == carrier.HISTORY_JOB_WRITE_ROW_VANISHED
    assert session.kinds == ["чтение"], session.kinds


# --- разбор отказов базы ------------------------------------------------------------------------


def test_известное_ограничение_называется_своим_словом_и_именем_из_диагностики() -> None:
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            db_error(
                "23514", "нарушение ограничения проверки", "ck_history_jobs_finished_has_progress"
            ),
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_CONSTRAINT_VIOLATED
    assert "ck_history_jobs_finished_has_progress" in str(ловушка.value)


def test_неизвестное_нарушение_не_получает_слово_известного_ограничения() -> None:
    """Порядок ветвей разбора заперт: чужое нарушение — своё слово (`ADR-085` п. 12, `ADR-098` п. 7).

    Подставить под незнакомое нарушение слово «ограничение формы строки» — значит заставить
    читателя искать причину, которой не было.
    """
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            db_error("23514", "нарушение ограничения проверки", "ck_history_jobs_иного_рода"),
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_CONSTRAINT_UNRECOGNIZED
    assert "ck_history_jobs_иного_рода" in str(ловушка.value)
    assert carrier.HISTORY_JOB_KNOWN_CONSTRAINTS[-1] in str(
        ловушка.value
    ) or "pk_history_jobs" in str(ловушка.value)


def test_нарушение_уникального_ключа_называется_известным_ограничением() -> None:
    session = _FakeSession(
        [
            db_error(
                "23505",
                "дубликат ключа нарушает уникальное ограничение",
                models.HISTORY_JOB_UNIQUE_KEY_NAME,
            )
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.open_history_job(as_session(session), key_of())
    assert ловушка.value.reason == carrier.HISTORY_JOB_CONSTRAINT_VIOLATED
    assert models.HISTORY_JOB_UNIQUE_KEY_NAME in str(ловушка.value)


def test_отказ_без_кода_состояния_называется_что_замер_не_состоялся() -> None:
    session = _FakeSession([read_response(row_of()), db_error("", "соединение оборвано", "")])
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert ловушка.value.reason == carrier.HISTORY_JOB_CONSTRAINT_UNRECOGNIZED
    assert "неизвестен" in str(ловушка.value)


def test_отказ_базы_не_печатает_значение_причины_остановки() -> None:
    """Текст отказа источника не переносится в вывод: значение колонки `error` остаётся в базе.

    Канареечное значение проверяет, что разбор отказа называет ограничение, а не пересказывает
    строку (`ADR-054` п. 6, канал утечки `ADR-043` п. 10).
    """
    session = _FakeSession(
        [
            read_response(row_of()),
            db_error("23514", "нарушение ограничения проверки", "ck_history_jobs_state"),
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.fail_history_job(as_session(session), key_of(), CANARY_REASON)
    assert ловушка.value.reason == carrier.HISTORY_JOB_CONSTRAINT_VIOLATED
    assert "ck_history_jobs_state" in str(ловушка.value)
    assert CANARY_REASON not in str(ловушка.value), (
        "разбор отказа пересказал значение колонки `error`: текст отказа источника в вывод "
        "не переносится (`ADR-054` п. 6, `ADR-043` п. 10)"
    )


# --- значения, граница которых измеряется ------------------------------------------------------


@pytest.mark.parametrize(
    ("uid", "интервал", "слово"),
    [
        ("  ", INTERVAL, carrier.HISTORY_JOB_UID_BLANK),
        (UID, "", carrier.HISTORY_JOB_INTERVAL_BLANK),
    ],
)
def test_пустой_опознаватель_отказывается_на_ключе_и_на_выборке(
    uid: str, интервал: str, слово: str
) -> None:
    """Отказ наступает и на сборке ключа, и на выборке по значению — до обращения к базе.

    Если бы пустое значение доходило до `WHERE`, выборка вернула бы пустой перечень и «диапазона
    нет» было бы неотлично от «строк нет» (`ADR-073` п. 1, `ADR-098` п. 11).
    """
    with pytest.raises(HistoryJobError) as ловушка:
        key_of(uid=uid, interval=интервал)
    assert ловушка.value.reason == слово

    session = _FakeSession([])
    with pytest.raises(HistoryJobError) as ловушка2:
        carrier.open_history_job_rows(as_session(session), uid=uid, interval=интервал)
    assert ловушка2.value.reason == слово
    with pytest.raises(HistoryJobError) as ловушка3:
        carrier.count_history_job_rows(as_session(session), uid=uid, interval=интервал)
    assert ловушка3.value.reason == слово
    assert session.kinds == [], session.kinds


def test_граница_длины_опознавателя_измеряется_на_самой_границе() -> None:
    """Ровно `NAME_MAX_CHARS` знаков — законно, на один больше — отказ тем же словом."""
    ровно = "и" * carrier.NAME_MAX_CHARS
    key_of(uid=ровно)
    with pytest.raises(HistoryJobError) as ловушка:
        key_of(uid="и" * (carrier.NAME_MAX_CHARS + 1))
    assert ловушка.value.reason == carrier.HISTORY_JOB_NAME_TOO_LONG


def test_граница_длины_причины_измеряется_на_самой_границе() -> None:
    """Ровно `REASON_MAX_CHARS` знаков — законно, на один больше — отказ, и база тут ни при чём.

    Потолок назван, потому что в колонку должны помещаться код и короткая фраза нашего слоя, а не
    дамп отказа источника (`ADR-054` п. 6).
    """
    session = _state_session(row_of(), 1, row_of(state=models.HISTORY_JOB_FAILED_STATE))
    carrier.fail_history_job(as_session(session), key_of(), "x" * carrier.REASON_MAX_CHARS)
    session2 = _state_session(row_of(), 0, None)
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.fail_history_job(
            as_session(session2), key_of(), "x" * (carrier.REASON_MAX_CHARS + 1)
        )
    assert ловушка.value.reason == carrier.HISTORY_JOB_REASON_TOO_LONG
    assert session2.kinds == ["чтение"], session2.kinds


def test_причина_отказывает_на_пробеле_а_не_на_пустой_строке_одной() -> None:
    session = _state_session(row_of(), 0, None)
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.fail_history_job(as_session(session), key_of(), "   ")
    assert ловушка.value.reason == carrier.HISTORY_JOB_REASON_BLANK


def test_момент_без_пояса_и_момент_до_пола_отказывают_разными_словами() -> None:
    for moment, word in (
        (SINCE.replace(tzinfo=None), carrier.HISTORY_JOB_MOMENT_NOT_AWARE),
        (datetime(1960, 1, 1, tzinfo=UTC), carrier.HISTORY_JOB_MOMENT_BEFORE_FLOOR),
    ):
        with pytest.raises(HistoryJobError) as ловушка:
            key_of(from_ts=moment, to_ts=UNTIL)
        assert ловушка.value.reason == word


def test_перевёрнутый_и_пустой_диапазон_отказывают_одним_словом_развёрнутого_диапазона() -> None:
    """`ck_history_jobs_range_ordered`: пустой диапазон дал бы «завершено» из пропуска."""
    for changes in (
        {"from_ts": UNTIL, "to_ts": SINCE},
        {"from_ts": SINCE, "to_ts": SINCE},
    ):
        with pytest.raises(HistoryJobError) as ловушка:
            key_of(**changes)
        assert ловушка.value.reason == carrier.HISTORY_JOB_RANGE_REVERSED


def test_прочитанная_строка_за_пределами_домена_или_диапазона_не_проходит_конструктор() -> None:
    """Чтение обязано проверять то же, что и запись: иначе «значение из базы» неотлично от «мусор».

    Три находки одного класса: состояние вне домена, пустая строка причины (база её не допускает)
    и чекпойнт вне диапазона — все три означают, что значение потерялось между базой и читателем.
    """
    with pytest.raises(ValueError, match="вне закрытого домена"):
        row_of(state="done")
    with pytest.raises(ValueError, match="ck_history_jobs_error_not_blank"):
        row_of(error="   ")
    with pytest.raises(ValueError, match="ck_history_jobs_checkpoint_inside_range"):
        row_of(checkpoint_ts=UNTIL.replace(year=2019))


def test_пара_вердикт_причина_замкнута_конструктором_исхода() -> None:
    """Вердикт одной операции с причиной другой — отказ, а не напечатанная пара.

    Перебор всех пар перечней: законны ровно те, что названы `HISTORY_JOB_VERDICT_REASONS`.
    """
    законно = {
        (вердикт, причина)
        for вердикт, причины in carrier.HISTORY_JOB_VERDICT_REASONS.items()
        for причина in причины
    }
    pairs = [
        (вердикт, причина)
        for вердикт in carrier.HISTORY_JOB_ALL_VERDICTS
        for причина in carrier.HISTORY_JOB_ALL_REASONS
    ]
    row = row_of()
    for verdict, reason in pairs:
        if (verdict, reason) in законно:
            carrier.HistoryJobResult(verdict=verdict, reason=reason, row=row)
            continue
        with pytest.raises(ValueError, match="не пара вердикту"):
            carrier.HistoryJobResult(verdict=verdict, reason=reason, row=row)
    assert len(pairs) == len(carrier.HISTORY_JOB_ALL_VERDICTS) * len(
        carrier.HISTORY_JOB_ALL_REASONS
    )


def test_причина_отказа_вне_закрытого_перечня_не_может_быть_подставлена() -> None:
    with pytest.raises(ValueError, match="вне закрытого перечня"):
        HistoryJobError("HISTORY_JOB_ВСЁ_ХОРОШО", "текст")


# --- продолжение и выборка ----------------------------------------------------------------------


def test_точка_продолжения_читается_из_чекпойнта_а_его_отсутствие_с_начала_диапазона() -> None:
    """Машинная половина `AC-market-data-02`: «продолжается с чекпойнта, а не начинается с начала».

    Отсутствие чекпойнта — не ноль и не `updated_at`: это «прогресса ещё нет» (тот же приём, что
    «пустоту не подменять нулём» у `ADR-060` п. 4).
    """
    assert carrier.resume_moment(row_of(checkpoint_ts=MIDDLE)) == MIDDLE
    assert carrier.resume_moment(row_of(checkpoint_ts=None)) == SINCE


def test_выборка_недоведённых_диапазонов_исключает_завершённые_и_упорядочена_по_концу() -> None:
    session = _FakeSession([_FakeResult(rows=(record_of(row_of()),))])
    rows = carrier.open_history_job_rows(as_session(session), uid=UID, interval=INTERVAL)
    assert len(rows) == 1
    text = session.texts[0]
    assert "order by history_jobs.to_ts" in text.lower(), text
    assert "history_jobs.state in (" in text.lower(), text
    # `IN` компилируется постскриптом: значения уходят в параметры, и читать надо их, а не текст
    params = session.statements[0].compile(dialect=_DIALECT).params
    состояния = tuple(params["state_1"])
    assert состояния == tuple(carrier.HISTORY_JOB_UNFINISHED_STATES), состояния
    assert (
        models.HISTORY_JOB_FINISHED_STATE not in состояния
    ), "завершённое состояние попало в предикат «не доведено»: набор обязан отличаться от домена"


def test_выборка_и_счёт_используют_один_предикат() -> None:
    session = _FakeSession([_FakeResult(rows=()), _FakeResult(scalar=0)])
    carrier.open_history_job_rows(as_session(session), uid=UID, interval=INTERVAL)
    carrier.count_history_job_rows(as_session(session), uid=UID, interval=INTERVAL)
    read_where = where_of(session.texts[0])
    count_where = where_of(session.texts[1])
    assert (
        read_where == count_where
    ), f"предикаты выборки и счёта разошлись: {read_where!r} против {count_where!r}"


def test_пустой_ответ_счёта_это_отказ_а_не_ноль() -> None:
    session = _FakeSession([_FakeResult(scalar=None)])
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.count_history_job_rows(as_session(session), uid=UID, interval=INTERVAL)
    assert ловушка.value.reason == carrier.HISTORY_JOB_READ_COUNT_UNMEASURED


def test_счёт_завершённых_отличается_от_счёта_недоведённых() -> None:
    """`only_unfinished=False` обязан снять предикат состояния, а не второй запрос завести."""
    session = _FakeSession([_FakeResult(scalar=3), _FakeResult(scalar=5)])
    assert carrier.count_history_job_rows(as_session(session), uid=UID, interval=INTERVAL) == 3
    assert (
        carrier.count_history_job_rows(
            as_session(session), uid=UID, interval=INTERVAL, only_unfinished=False
        )
        == 5
    )
    assert models.HISTORY_JOB_FINISHED_STATE not in where_of(session.texts[1]), session.texts[1]
    assert "count(" in session.texts[0].lower(), session.texts[0]
    assert "count(" in session.texts[1].lower(), session.texts[1]


# --- чистота слоя -------------------------------------------------------------------------------


def _assignments(name: str) -> ast.expr:
    for node in _TREE.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    return node.value
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
            and node.value is not None
        ):
            return node.value
    raise AssertionError(f"в носителе нет присваивания {name}")


def test_носитель_не_исполняет_ddl_и_не_управляет_транзактом() -> None:
    """Ни `CREATE`/`ALTER`/`DROP`, ни `commit`/`rollback`/`begin`, ни `text()`, ни `sessionmaker`.

    Граница того же класса, что у `ADR-098` п. 7: переносчик партиций (`packages/storage/
    partitions.py`) — единственная точка DDL, а граница транзакта принадлежит вызывающему контуру.
    Молчаливый `commit` внутри носителя разорвал бы атомарность «оператор + перечитывание».
    """
    запрещённые_вызовы = {"commit", "rollback", "begin", "execute_ddl", "sessionmaker", "text"}
    found_calls = sorted(
        {
            node.func.attr
            for node in ast.walk(_TREE)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in запрещённые_вызовы
        }
        | {
            node.func.id
            for node in ast.walk(_TREE)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in запрещённые_вызовы
        }
    )
    assert not found_calls, f"носитель лезет в транзакт или в DDL: {found_calls}"
    for запрещённое in ("CREATE TABLE", "ALTER TABLE", "DROP TABLE", "op.create_table"):
        assert запрещённое not in CARRIER_SOURCE, (
            f"в исходнике носителя появился текст DDL {запрещённое!r}: переносчик партиций — "
            "единственная точка DDL (`packages/storage/partitions.py`)"
        )


def test_носитель_не_заводит_второго_написания_состояний() -> None:
    """Домен состояния держит одна константа модели: в носителе нет строковых литералов домена.

    Второе написание состояний разошлось бы с `HISTORY_JOB_STATES` (`ADR-099` п. 4) и с текстом
    `CHECK` ревизии `0011` — и расхождение было бы видно только живой пробе.
    """
    литералы = {
        node.value
        for node in ast.walk(_TREE)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    leaked = sorted(литералы & set(carrier.HISTORY_JOB_STATES))
    assert not leaked, (
        f"в носителе появились строковые литералы состояний {leaked}: домен обязан приходить "
        "импортом из `packages/storage/models.py`"
    )


def test_список_полей_прочитанной_строки_выведен_из_самого_ряда() -> None:
    """`HISTORY_JOB_ROW_FIELDS` = поля датакласса: второй копии перечня колонок чтения нет."""
    expected = tuple(item.name for item in dataclass_fields_of(HistoryJobRow))
    assert expected == carrier.HISTORY_JOB_ROW_FIELDS
    node = _assignments("HISTORY_JOB_ROW_FIELDS")
    assert isinstance(
        node, ast.Call
    ), "перечень полей выводился бы вручную: второй копии перечня колонок чтения нет"


def dataclass_fields_of(cls: type[HistoryJobRow]) -> tuple[Any, ...]:
    return tuple(fields(cls))


def test_ключ_ряда_и_значения_для_вставки_читаются_одним_перечнем() -> None:
    """`as_values()` даёт ровно `HISTORY_JOB_KEY_COLUMNS`: ключ вставки и ключ конфликта — один набор."""
    key = key_of()
    assert tuple(key.as_values()) == carrier.HISTORY_JOB_KEY_COLUMNS
    statement = carrier.build_open_statement(key)
    text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
    conflict = re.search(r"ON CONFLICT \(([^)]*)\)", text, re.IGNORECASE)
    assert conflict is not None, text
    assert tuple(item.strip() for item in conflict.group(1).split(",")) == (
        carrier.HISTORY_JOB_KEY_COLUMNS
    )


def test_слой_не_делает_построчных_обращений_при_операции() -> None:
    """Одна операция на запись и одно перечитывание: счётчик обращений держит границу.

    Лишнее обращение к базе внутри операции записи — это будущий N+1 в контуре загрузки: их
    число растёт с числом свечей, а не с числом заданий.
    """
    session = _FakeSession(
        [read_response(row_of()), updated_response(1), read_response(row_of(checkpoint_ts=LATER))]
    )
    carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert session.kinds.count("правка") == 1, session.kinds
    assert session.kinds.count("чтение") == 2, session.kinds


# --- тексты отказов: находки матрицы подмен (`ADR-099` п. 14) -----------------------------------


class _OrigWithoutSqlstate(Exception):
    """Диагностика без `sqlstate`: значение по умолчанию обязано назвать отсутствие, а не подставить текст.

    Матрица подмен показала зелёные ряды на подмене значений по умолчанию у `getattr` в
    `_write_refusal` (`'diag'` вместо `''`): пока атрибут есть, подмена невидима. Поэтому здесь
    аттрибут отсутствует **вовсе**, и отказ обязан назвать отсутствие слова.
    """

    def __init__(self, message: str, constraint: str) -> None:
        super().__init__(message)
        self.diag = SimpleNamespace(message_default=message, constraint_name=constraint)


class _OrigWithoutDiag(Exception):
    """Диагностика без `diag`: ни имени ограничения, ни сообщения — только `args` отказа."""


def db_error_without_sqlstate(message: str, constraint: str) -> DatabaseError:
    return DatabaseError("write history_jobs", {}, _OrigWithoutSqlstate(message, constraint))


class _OrigWithoutMessageDefault(Exception):
    """Диагностика с `diag`, но без `message_default`: текст читается из `args` отказа."""

    def __init__(self, message: str, constraint: str, sqlstate: str = "23514") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(constraint_name=constraint)


class _OrigWithoutAnyText(Exception):
    """Диагностика без текста: `diag` есть, но `message_default` нет, и `args` пустые."""

    def __init__(self, constraint: str, sqlstate: str = "23514") -> None:
        super().__init__()
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(constraint_name=constraint)


def db_error_without_message_default(message: str, constraint: str) -> DatabaseError:
    return DatabaseError("write history_jobs", {}, _OrigWithoutMessageDefault(message, constraint))


def db_error_without_any_text(constraint: str) -> DatabaseError:
    return DatabaseError("write history_jobs", {}, _OrigWithoutAnyText(constraint))


def db_error_without_diag(message: str) -> DatabaseError:
    return DatabaseError("write history_jobs", {}, _OrigWithoutDiag(message))


def _advance_ответ(ответы: list[object], момент: object = LATER) -> Callable[[], None]:
    def вызов() -> None:
        carrier.advance_history_job_checkpoint(
            as_session(_FakeSession(ответы)), key_of(), cast("datetime", момент)
        )

    return вызов


def _open_ответ(ответы: list[object]) -> Callable[[], None]:
    def вызов() -> None:
        carrier.open_history_job(as_session(_FakeSession(ответы)), key_of())

    return вызов


def _state_ответ(
    before: HistoryJobRow | None,
    changed: int,
    after: HistoryJobRow | None,
    в_что: str,
    причина: str | None = None,
) -> Callable[[], None]:
    def вызов() -> None:
        carrier.set_history_job_state(
            as_session(_state_session(before, changed, after)), key_of(), в_что, причина
        )

    return вызов


def _значения_параметров(параметры: object) -> set[object]:
    """Значения параметров запроса; `IN` распаковывается списком — его тоже надо видеть."""
    значения: set[object] = set()
    for значение in cast("dict[str, object]", параметры).values():
        if isinstance(значение, list | tuple | set | frozenset):
            значения.update(значение)
        else:
            значения.add(значение)
    return значения


def _счёт_без_значения() -> None:
    carrier.count_history_job_rows(
        as_session(_FakeSession([_FakeResult(scalar=None)])), uid=UID, interval=INTERVAL
    )


def _исход2(вердикт: str, причина: str) -> None:
    carrier.HistoryJobResult(verdict=вердикт, reason=причина, row=row_of())


#: Разрешённые цели перехода из хранимого состояния — тем же носителем, каким пользуется сам
#: отказ: второй перечень состояний в проверке запретил бы `ADR-099` п. 4.
def _разрешено_из(состояние: str) -> str:
    return f"разрешено {tuple(p[1] for p in carrier.HISTORY_JOB_TRANSITIONS if p[0] == состояние)}"


#: Каждый отказ обязан назвать слово из закрытого перечня **и** своё утверждение текстом.
#: Таблица закрытая: снятая фраза красит CI, а подмена прозы другим литералом той же области
#: (ряды `S`/`SREF`/`B` матрицы подмен) перестаёт быть зелёной. `слово` = `None` — охрана
#: конструктора, у неё слова отказа нет, есть `ValueError`.
REFUSAL_TEXT_CLAIMS: Final = (
    (
        "ключ: uid пустой",
        lambda: key_of(uid=" "),
        carrier.HISTORY_JOB_UID_BLANK,
        ("uid", " = ", "опознаватель строки обязан быть непустой строкой"),
    ),
    (
        "ключ: интервал пустой",
        lambda: key_of(interval=" "),
        carrier.HISTORY_JOB_INTERVAL_BLANK,
        ("interval", " = ", "опознаватель строки обязан быть непустой строкой"),
    ),
    (
        "ключ: uid длиннее потолка",
        lambda: key_of(uid="и" * (carrier.NAME_MAX_CHARS + 1)),
        carrier.HISTORY_JOB_NAME_TOO_LONG,
        ("uid", "длиной", "знаков превышает границу", str(carrier.NAME_MAX_CHARS)),
    ),
    (
        "ключ: from_ts без пояса",
        lambda: key_of(from_ts=SINCE.replace(tzinfo=None)),
        carrier.HISTORY_JOB_MOMENT_NOT_AWARE,
        ("from_ts = ", "момент без пояса", "timestamptz"),
    ),
    (
        "ключ: to_ts без пояса",
        lambda: key_of(to_ts=UNTIL.replace(tzinfo=None)),
        carrier.HISTORY_JOB_MOMENT_NOT_AWARE,
        ("to_ts = ", "момент без пояса", "timestamptz"),
    ),
    (
        "ключ: момент не `datetime` вовсе",
        lambda: key_of(from_ts="2017-01-01T00:00:00+00:00"),
        carrier.HISTORY_JOB_MOMENT_NOT_AWARE,
        ("from_ts", "момент обязан быть `datetime`"),
    ),
    (
        "ключ: from_ts раньше пола",
        lambda: key_of(from_ts=datetime(1960, 1, 1, tzinfo=UTC)),
        carrier.HISTORY_JOB_MOMENT_BEFORE_FLOOR,
        ("from_ts = ", "раньше пола", "моменты до него", "1990-01-01T00:00:00+00:00"),
    ),
    (
        "ключ: диапазон перевёрнут",
        lambda: key_of(from_ts=UNTIL, to_ts=SINCE),
        carrier.HISTORY_JOB_RANGE_REVERSED,
        ("диапазон [", "пуст или перевёрнут"),
    ),
    (
        "шаг: позиция раньше начала",
        _advance_ответ([], datetime(2016, 12, 31, tzinfo=UTC)),
        carrier.HISTORY_JOB_PROGRESS_BEFORE_RANGE,
        ("чекпойнт ", "раньше начала диапазона", "продолжать за его границей"),
    ),
    (
        "шаг: позиция позже конца",
        _advance_ответ([], datetime(2017, 4, 1, tzinfo=UTC)),
        carrier.HISTORY_JOB_PROGRESS_AFTER_RANGE,
        ("чекпойнт ", "позже конца диапазона", "полуюинтервал"),
    ),
    (
        "шаг: у остановленного диапазона",
        _advance_ответ([read_response(row_of(state=models.HISTORY_JOB_FAILED_STATE, error="503"))]),
        carrier.HISTORY_JOB_PROGRESS_NOT_ALLOWED,
        ("нельзя двигать в состоянии", models.HISTORY_JOB_IN_PROGRESS_STATE),
    ),
    (
        "шаг: строки нет",
        _advance_ответ([read_response(None)]),
        carrier.HISTORY_JOB_WRITE_ROW_VANISHED,
        ("шаг чекпойнта ", "не начат: строки нет"),
    ),
    (
        "шаг: оператор вернул две строки",
        _advance_ответ([read_response(row_of()), updated_response(2)]),
        carrier.HISTORY_JOB_WRITE_COUNT_DIVERGED,
        ("оператор шага чекпойнта вернул", "строк вместо одной или нуля"),
    ),
    (
        "шаг: перечитывание дало пусто",
        _advance_ответ([read_response(row_of()), updated_response(1), read_response(None)]),
        carrier.HISTORY_JOB_WRITE_ROW_VANISHED,
        ("после шага чекпойнта ", "строка не читается"),
    ),
    (
        "шаг: охрана не пропустила, состояние сменилось",
        _advance_ответ(
            [
                read_response(row_of()),
                updated_response(0),
                read_response(row_of(state=models.HISTORY_JOB_FAILED_STATE, error="503")),
            ]
        ),
        carrier.HISTORY_JOB_PROGRESS_NOT_ALLOWED,
        ("чекпойнт не сдвинулся", "шаг чекпойнта разрешён у", models.HISTORY_JOB_IN_PROGRESS_STATE),
    ),
    (
        "шаг: «изменено», а значение прежнее",
        _advance_ответ(
            [
                read_response(row_of(checkpoint_ts=MIDDLE)),
                updated_response(1),
                read_response(row_of(checkpoint_ts=MIDDLE)),
            ]
        ),
        carrier.HISTORY_JOB_WRITE_COUNT_DIVERGED,
        ("оператор сказал", "второй счёт не совпал с первым", MIDDLE.isoformat()),
    ),
    (
        "шаг: позиция без пояса называет свою колонку",
        _advance_ответ([], MIDDLE.replace(tzinfo=None)),
        carrier.HISTORY_JOB_MOMENT_NOT_AWARE,
        ("checkpoint_ts = ", "момент без пояса"),
    ),
    (
        "шаг: позиция не datetime",
        _advance_ответ([], MIDDLE.isoformat()),
        carrier.HISTORY_JOB_MOMENT_NOT_AWARE,
        ("checkpoint_ts = ", "момент обязан быть `datetime`"),
    ),
    (
        "объявление: оператор вернул две строки",
        _open_ответ([insert_response(2)]),
        carrier.HISTORY_JOB_OPEN_COUNT_DIVERGED,
        ("оператор объявления диапазона вернул", "строк вместо одной или нуля"),
    ),
    (
        "объявление: перечитывание дало пусто",
        _open_ответ([insert_response(1), read_response(None)]),
        carrier.HISTORY_JOB_OPEN_ROW_VANISHED,
        ("после объявления диапазона ", "строка не читается"),
    ),
    (
        "переход: строки нет",
        _state_ответ(None, 0, None, models.HISTORY_JOB_FINISHED_STATE),
        carrier.HISTORY_JOB_WRITE_ROW_VANISHED,
        ("переход состояния ", "не начат: строки нет"),
    ),
    (
        "переход: из терминального состояния",
        _state_ответ(
            row_of(state=models.HISTORY_JOB_FINISHED_STATE, checkpoint_ts=UNTIL),
            0,
            None,
            models.HISTORY_JOB_IN_PROGRESS_STATE,
        ),
        carrier.HISTORY_JOB_STATE_FINISHED_IS_FINAL,
        ("уже в терминальном состоянии",),
    ),
    (
        "переход: пары нет в таблице",
        _state_ответ(
            row_of(state=models.HISTORY_JOB_FAILED_STATE, checkpoint_ts=MIDDLE, error="503"),
            0,
            None,
            models.HISTORY_JOB_FINISHED_STATE,
        ),
        carrier.HISTORY_JOB_STATE_TRANSITION_REFUSED,
        ("отсутствует в замкнутой таблице", _разрешено_из(models.HISTORY_JOB_FAILED_STATE)),
    ),
    (
        "переход: встало без причины",
        _state_ответ(row_of(), 0, None, models.HISTORY_JOB_FAILED_STATE, None),
        carrier.HISTORY_JOB_FAILED_WITHOUT_REASON,
        (repr(models.HISTORY_JOB_FAILED_STATE), "требует названной причины"),
    ),
    (
        "переход: готово с недоведённым чекпойнтом",
        _state_ответ(row_of(checkpoint_ts=MIDDLE), 0, None, models.HISTORY_JOB_FINISHED_STATE),
        carrier.HISTORY_JOB_FINISH_WITHOUT_PROGRESS,
        ("нельзя объявить диапазон", "завершённым", MIDDLE.isoformat(), UNTIL.isoformat()),
    ),
    (
        "переход: оператор вернул две строки",
        _state_ответ(
            row_of(checkpoint_ts=UNTIL),
            2,
            row_of(state=models.HISTORY_JOB_FINISHED_STATE, checkpoint_ts=UNTIL),
            models.HISTORY_JOB_FINISHED_STATE,
        ),
        carrier.HISTORY_JOB_WRITE_COUNT_DIVERGED,
        ("оператор перехода вернул", "строк вместо одной или нуля"),
    ),
    (
        "переход: перечитывание дало пусто",
        _state_ответ(row_of(checkpoint_ts=UNTIL), 1, None, models.HISTORY_JOB_FINISHED_STATE),
        carrier.HISTORY_JOB_WRITE_ROW_VANISHED,
        ("после перехода состояния ", "строка не читается"),
    ),
    (
        "переход: нас опередили",
        _state_ответ(
            row_of(state=models.HISTORY_JOB_PENDING_STATE, checkpoint_ts=None),
            0,
            row_of(state=models.HISTORY_JOB_FAILED_STATE, checkpoint_ts=None, error="503"),
            models.HISTORY_JOB_IN_PROGRESS_STATE,
        ),
        carrier.HISTORY_JOB_STATE_CONCURRENT_CHANGE,
        ("охрана перехода не пропустила правку",),
    ),
    (
        "выборка: пустой uid называет свою колонку",
        lambda: carrier.open_history_job_rows(
            as_session(_FakeSession([_FakeResult(rows=())])), uid=" ", interval=INTERVAL
        ),
        carrier.HISTORY_JOB_UID_BLANK,
        ("uid = ", "опознаватель строки обязан быть непустой строкой"),
    ),
    (
        "выборка: пустой интервал называет свою колонку",
        lambda: carrier.count_history_job_rows(
            as_session(_FakeSession([_FakeResult(scalar=0)])), uid=UID, interval=" "
        ),
        carrier.HISTORY_JOB_INTERVAL_BLANK,
        ("interval = ", "опознаватель строки обязан быть непустой строкой"),
    ),
    (
        "выборка списком: пустой интервал называет свою колонку",
        lambda: carrier.open_history_job_rows(
            as_session(_FakeSession([_FakeResult(rows=())])), uid=UID, interval=" "
        ),
        carrier.HISTORY_JOB_INTERVAL_BLANK,
        ("interval = ", "опознаватель строки обязан быть непустой строкой"),
    ),
    (
        "выборка счётчиком: пустой uid называет свою колонку",
        lambda: carrier.count_history_job_rows(
            as_session(_FakeSession([_FakeResult(scalar=0)])), uid=" ", interval=INTERVAL
        ),
        carrier.HISTORY_JOB_UID_BLANK,
        ("uid = ", "опознаватель строки обязан быть непустой строкой"),
    ),
    (
        "нарушение: текста нет у `diag` — он читается из `args` отказа",
        lambda: carrier.open_history_job(
            as_session(
                _FakeSession(
                    [
                        db_error_without_message_default(
                            "CHECK (ck_history_jobs_state)", "ck_history_jobs_state"
                        )
                    ]
                )
            ),
            key_of(),
        ),
        carrier.HISTORY_JOB_CONSTRAINT_VIOLATED,
        ("отклонена ограничением ck_history_jobs_state", "CHECK (ck_history_jobs_state)"),
    ),
    (
        "переход: чужое имя состояния",
        _state_ответ(row_of(), 0, None, "done"),
        carrier.HISTORY_JOB_STATE_UNKNOWN,
        ("состояние ", "вне домена", *carrier.HISTORY_JOB_STATES),
    ),
    (
        "причина: пробелом",
        _state_ответ(row_of(), 0, None, models.HISTORY_JOB_FAILED_STATE, "   "),
        carrier.HISTORY_JOB_REASON_BLANK,
        ("причина остановки обязана быть непустой строкой",),
    ),
    (
        "причина: длиннее потолка",
        _state_ответ(
            row_of(), 0, None, models.HISTORY_JOB_FAILED_STATE, "x" * (carrier.REASON_MAX_CHARS + 1)
        ),
        carrier.HISTORY_JOB_REASON_TOO_LONG,
        ("причина длиной", "знаков превышает границу", str(carrier.REASON_MAX_CHARS)),
    ),
    (
        "счёт: пустой ответ",
        _счёт_без_значения,
        carrier.HISTORY_JOB_READ_COUNT_UNMEASURED,
        ("не вернул значения",),
    ),
    (
        "база: известное ограничение",
        _advance_ответ(
            [
                read_response(row_of(checkpoint_ts=MIDDLE)),
                db_error(
                    "23514",
                    "нарушение ограничения проверки",
                    "ck_history_jobs_finished_has_progress",
                ),
            ]
        ),
        carrier.HISTORY_JOB_CONSTRAINT_VIOLATED,
        (
            "отклонена ограничением",
            "ck_history_jobs_finished_has_progress",
            "(код 23514)",
            "нарушение ограничения проверки",
        ),
    ),
    (
        "база: нарушение без имени ограничения",
        _advance_ответ([read_response(row_of()), db_error("23505", "дубликат ключа", "")]),
        carrier.HISTORY_JOB_CONSTRAINT_UNRECOGNIZED,
        (
            "по нарушению",
            "без имени",
            "ожидались только",
            "подставлять под чужое нарушение слово перехода состояния нельзя",
        ),
    ),
    (
        "база: диагностика без sqlstate",
        _advance_ответ(
            [
                read_response(row_of()),
                db_error_without_sqlstate(
                    "нарушение ограничения проверки", "ck_history_jobs_state"
                ),
            ]
        ),
        carrier.HISTORY_JOB_CONSTRAINT_VIOLATED,
        ("отклонена ограничением", "ck_history_jobs_state", "(код неизвестен)"),
    ),
    (
        "база: диагностика без diag целиком",
        _advance_ответ([read_response(row_of()), db_error_without_diag("соединение оборвано")]),
        carrier.HISTORY_JOB_CONSTRAINT_UNRECOGNIZED,
        ("без имени", "неизвестен"),
    ),
    (
        "ряд: состояние вне домена",
        lambda: row_of(state="done"),
        None,
        ("состояние вне закрытого домена:", "done"),
    ),
    (
        "ряд: пустая причина у прочитанной строки",
        lambda: row_of(error="   "),
        None,
        ("причина остановки прочитана пустой строкой", "ck_history_jobs_error_not_blank"),
    ),
    (
        "ряд: чекпойнт вне объявленного диапазона",
        lambda: row_of(checkpoint_ts=datetime(2019, 1, 1, tzinfo=UTC)),
        None,
        ("вне объявленного диапазона", "ck_history_jobs_checkpoint_inside_range"),
    ),
    (
        "исход: вердикт вне закрытого перечня",
        lambda: _исход2("нет-такого", carrier.HISTORY_JOB_OPENED_NEW_ROW),
        None,
        ("вердикт вне закрытого перечня:",),
    ),
    (
        "исход: причина не пара вердикту",
        lambda: _исход2(carrier.HISTORY_JOB_OPENED, carrier.HISTORY_JOB_KEPT_EXISTING_ROW),
        None,
        ("не пара вердикту", "законны"),
    ),
)

#: Пол числа строк таблицы: снятая строка притязаний красна даже тогда, когда поведение не меняется.
MIN_REFUSAL_TEXT_CLAIMS: Final = 46
#: Сколько слов отказа обязаны быть названы текстом (из 24 закрытого перечня).
MIN_REFUSAL_WORDS_WITH_TEXT: Final = 24


@pytest.mark.parametrize(
    "строка",
    REFUSAL_TEXT_CLAIMS,
    ids=[строка[0] for строка in REFUSAL_TEXT_CLAIMS],
)
def test_каждый_отказ_называет_своё_утверждение_текстом(строка: tuple[Any, ...]) -> None:
    """Слово из закрытого перечня плюс различимая фраза текста — на самой точке отказа.

    Находка матрицы подмен `ADR-099` п. 14: ряды, меняющие прозу объяснения, имя поля в тексте,
    имя константы в f-строке и связку `or` в отчёте об ограничении, оставались зелёными, потому
    что проверки читали **слово** отказа, а не то, что оно утверждает. Теперь у каждого отказа
    названа фраза: снять её или заменить другим литералом той же области — красный CI.
    """
    имя, вызов, слово, фразы = строка
    with pytest.raises(HistoryJobError if слово else ValueError) as ловушка:
        cast("Callable[[], None]", вызов)()
    сообщение = str(ловушка.value)
    if слово:
        ошибка = cast("HistoryJobError", ловушка.value)
        assert слово == ошибка.reason, f"{имя}: {ошибка.reason}"
    for фраза in фразы:
        assert фраза in сообщение, f"{имя}: отказ больше не называет {фраза!r}: {сообщение}"


def test_таблица_текстовых_притязаний_закрыта_и_покрывает_слова_отказа() -> None:
    """Таблица не укорочена, её слова лежат в закрытом перечне, а охранных `ValueError` не меньше пяти."""
    assert len(REFUSAL_TEXT_CLAIMS) >= MIN_REFUSAL_TEXT_CLAIMS, (
        f"строк притязаний {len(REFUSAL_TEXT_CLAIMS)}, пол {MIN_REFUSAL_TEXT_CLAIMS}: снятая"
        " строка красна даже тогда, когда поведение не меняется"
    )
    имена = [строка[0] for строка in REFUSAL_TEXT_CLAIMS]
    assert len(set(имена)) == len(имена), "в таблице дублируются имена строк"
    слова = {строка[2] for строка in REFUSAL_TEXT_CLAIMS if строка[2]}
    assert слова <= set(
        carrier.HISTORY_JOB_ALL_REFUSALS
    ), f"вне закрытого перечня отказа: {sorted(слова - set(carrier.HISTORY_JOB_ALL_REFUSALS))}"
    assert len(слова) >= MIN_REFUSAL_WORDS_WITH_TEXT, (
        f"слов отказа названо текстом {len(слова)}, пол {MIN_REFUSAL_WORDS_WITH_TEXT} из"
        f" {len(carrier.HISTORY_JOB_ALL_REFUSALS)}: отказ без утверждения остаётся зелёным"
    )
    assert (
        sum(1 for строка in REFUSAL_TEXT_CLAIMS if строка[2] is None) >= 5
    ), "охран конструктора с текстом меньше пяти: снятый `raise ValueError` некому назвать"
    for строка in REFUSAL_TEXT_CLAIMS:
        assert строка[3], f"{строка[0]}: пустой перечень фраз"


def test_метка_ключа_обязана_быть_одной_строкой_эталонной_формы() -> None:
    """Метка входит почти в каждый текст отказа: её форма обязана быть заперта.

    Находка матрицы (`S460`…`S463`): подмены разделителей в `label()` оставляли зелёными все
    пробы, потому что перечни проверяли **набор** подстрок, а не форму строки целиком.
    """
    эталон = f"{UID}/{INTERVAL}/[{SINCE.isoformat()}, {UNTIL.isoformat()})"
    assert key_of().label() == эталон, key_of().label()
    assert key_of(uid="и" * 8).label().startswith("и" * 8 + "/"), key_of(uid="и" * 8).label()


def test_ключ_прочитанной_строки_собирается_из_её_четырёх_колонок() -> None:
    """`HistoryJobRow.key()` — мост от прочитанной строки к повторному обращению загрузчика.

    Находка матрицы (`X340`): снятый вызов конструктора ключа оставлял ряд зелёным, потому что
    ни одна проба не читала `key()`; продолжение загрузки по этой строке стало бы невозможным.
    """
    assert row_of().key() == key_of(), row_of().key()
    другой = row_of(uid="другой-инструмент", checkpoint_ts=None)
    assert другой.key() == key_of(uid="другой-инструмент"), другой.key()
    assert другой.key().label().startswith("другой-инструмент/")


def test_чтение_одной_строки_возвращает_прочитанный_ряд_или_пустоту() -> None:
    """`find_history_job` — то же перечитывание, а не второй носитель чтения.

    Находка матрицы (`X221`): снятый вызов `_read_row` в `find_history_job` не красил ни одну
    пробу, и «строки нет» стало бы неотличимо от «строку не читали».
    """
    session = _FakeSession([read_response(row_of())])
    assert carrier.find_history_job(as_session(session), key_of()) == row_of()
    assert session.kinds == ["чтение"], session.kinds
    session2 = _FakeSession([read_response(None)])
    assert carrier.find_history_job(as_session(session2), key_of()) is None
    assert session2.kinds == ["чтение"], session2.kinds


def test_значения_операторов_заперты_параметрами_а_не_только_текстом() -> None:
    """`state=`, `checkpoint_ts=` и `error=` у оператора — значения; их сверяет второй счёт.

    Находка матрицы (`SREF689`): текст оператора не меняется, если в `values()` вместо
    `HISTORY_JOB_PENDING_STATE` подставить другой символ (например кортеж) — компилируется тот
    же `state=%(state)s`. Поэтому сверяются **параметры** скомпилированного оператора.
    """
    параметры = carrier.build_open_statement(key_of()).compile(dialect=_DIALECT).params
    assert параметры["state"] == models.HISTORY_JOB_PENDING_STATE, параметры
    assert параметры["checkpoint_ts"] is None, параметры
    assert параметры["error"] is None, параметры
    assert параметры["uid"] == UID, параметры
    assert параметры["interval"] == INTERVAL, параметры

    шаг = carrier.build_advance_statement(key_of(), LATER).compile(dialect=_DIALECT).params
    assert шаг["checkpoint_ts"] == LATER, шаг

    переход = (
        carrier.build_state_statement(
            key_of(), models.HISTORY_JOB_PENDING_STATE, models.HISTORY_JOB_FAILED_STATE, "503"
        )
        .compile(dialect=_DIALECT)
        .params
    )
    assert переход["state"] == models.HISTORY_JOB_FAILED_STATE, переход
    assert переход["error"] == "503", переход


def test_выборка_недоведённых_называет_домен_состояний_параметрами() -> None:
    """`state IN (…)` — параметрами, а не текстом: подмена перечня красит второй счёт.

    Находка матрицы (`SREF659`): вместо `HISTORY_JOB_UNFINISHED_STATES` в предикат подставлялся
    другой перечень того же носителя, и ни одна оффлайн-проба этого не заметила (живая половина
    называет счёт отдельно — `ADR-099` п. 7).
    """
    for функция in (carrier.open_history_job_rows, carrier.count_history_job_rows):
        ответ = (
            _FakeResult(rows=())
            if функция is carrier.open_history_job_rows
            else _FakeResult(scalar=0)
        )
        session = _FakeSession([ответ])
        функция(as_session(session), uid=UID, interval=INTERVAL)
        параметры = session.statements[0].compile(dialect=_DIALECT).params
        значения = _значения_параметров(параметры)
        assert (
            set(carrier.HISTORY_JOB_UNFINISHED_STATES) <= значения
        ), f"{функция.__name__}: в предикате состояния нет домена недоведённых: {параметры}"
        assert (
            models.HISTORY_JOB_FINISHED_STATE not in значения
        ), f"{функция.__name__}: завершённые входят в выборку недоведённых"
    полный = _FakeSession([_FakeResult(scalar=0)])
    carrier.count_history_job_rows(
        as_session(полный), uid=UID, interval=INTERVAL, only_unfinished=False
    )
    значения = _значения_параметров(полный.statements[0].compile(dialect=_DIALECT).params)
    assert set(carrier.HISTORY_JOB_STATES) & значения == set(), значения


def _фрагменты_сообщения(вызов: ast.Call) -> tuple[str, ...]:
    """Буквальные фрагменты текста отказа: длина не меньше 8 знаков, есть буква.

    Литералы запасных веток `X or «слова»` в перечень не входят: такое значение подставляется
    только когда основная форма пуста, и требовать его в выводе нельзя.
    """
    if not вызов.args:
        return ()
    сообщение = вызов.args[-1]
    if isinstance(сообщение, ast.Name | ast.Attribute):
        return ()
    запасные: set[int] = set()
    for узел in ast.walk(сообщение):
        if isinstance(узел, ast.BoolOp):
            for значение in узел.values[1:]:
                for литерал in ast.walk(значение):
                    if isinstance(литерал, ast.Constant) and isinstance(литерал.value, str):
                        запасные.add(id(литерал))
    вывод: list[str] = []
    for узел in ast.walk(сообщение):
        if isinstance(узел, ast.Constant) and isinstance(узел.value, str):
            if id(узел) in запасные:
                continue
            текст = узел.value
            if текст:
                вывод.append(текст)
    return tuple(вывод)


@pytest.mark.parametrize(
    "строка",
    REFUSAL_TEXT_CLAIMS,
    ids=[f"фрагменты: {строка[0]}" for строка in REFUSAL_TEXT_CLAIMS],
)
def test_текст_отказа_сохраняет_каждый_фрагмент_своего_сообщения(строка: tuple[Any, ...]) -> None:
    """Ни один литерал сообщения не подменяется молча: фрагменты читаются деревом носителя.

    Находка матрицы (53 ряда семейства `S` и ряд `B381`): объяснение отказа правилось другим
    литералом той же области, а проверки читали только слово отказа и две выписанные фразы.
    Теперь подставленный отказ обязан содержать **все** буквальне фрагменты своего сообщения,
    разобранные из дерева носителя: замена любого фрагмента, снятие `or`-ветви сообщения и
    перенос чужой фразы внутрь `f`-строки красят CI.
    """
    имя, вызов, слово, _ = строка
    with pytest.raises(HistoryJobError if слово else ValueError) as ловушка:
        cast("Callable[[], None]", вызов)()
    фрагменты = _фрагменты_по_ошибке(ловушка.value, cast("str | None", слово))
    assert фрагменты, f"{имя}: у сообщения этого отказа нет буквальных фрагментов"
    сообщение = str(ловушка.value)
    for фрагмент in фрагменты:
        assert (
            фрагмент in сообщение
        ), f"{имя}: отказ больше не содержит фрагмент {фрагмент!r} — текст сообщения подменён"


def test_отчёт_об_ограничении_кончается_сообщением_базы() -> None:
    """Сообщение базы читается **первым** из двух источников, а не сводкой `args`.

    Находка матрицы (`B381`): в строке `getattr(diag, "message_default", "") or
    getattr(error.orig, "args", "")` связка `or` менялась на `and` — кортеж `args` попадал в
    вывод, и проверка фразы это не замечала, потому что подстрока оставалась внутри кортежа.
    """
    session = _FakeSession(
        [
            read_response(row_of(checkpoint_ts=MIDDLE)),
            db_error("23514", "нарушение ограничения проверки", "ck_history_jobs_state"),
        ]
    )
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.advance_history_job_checkpoint(as_session(session), key_of(), LATER)
    assert str(ловушка.value).endswith("нарушение ограничения проверки"), str(ловушка.value)


# ---------------------------------------------------------------------------
# Тексты отказов: закрытый реестр фрагментов
# ---------------------------------------------------------------------------

DOCSTRING_FIRST_LINE_CLAIMS: Final[dict[str, str]] = {
    "<module>": "Носитель строк чекпойнта range-загрузки истории: повторный вызов продолжает с названной позиции.",
    "HistoryJobError": "Отказ носителя: слово из закрытого перечня и объяснение без значения строки целиком.",
    "HistoryJobKey": "Натуральный ключ задания: инструмент, интервал и **объявленный** диапазон.",
    "HistoryJobResult": "Исход операции: вердикт, причина и **прочитанная** строка после операции.",
    "HistoryJobRow": "Прочитанная строка задания: ключ, позиция, состояние, причина и момент последней правки.",
    "_read_row": "Чтение по натуральному ключу с `populate_existing`.",
    "_require_progress_in_range": "Позиция чекпойнта обязана лежать внутри объявленного диапазона.",
    "_write_refusal": "Отказ базы — словом из закрытого перечня, а не текстом драйвера.",
    "advance_history_job_checkpoint": "Шаг чекпойнта: новая позиция обязана быть строго впереди хранимой.",
    "begin_history_job": "Перевести объявленный диапазон в работу: `pending → in_progress` или `failed → in_progress`.",
    "build_advance_guard": "Охрана шага чекпойнта: только взятое в работу состояние и только строго вперёд.",
    "build_advance_statement": "Оператор шага чекпойнта: `SET checkpoint_ts` под охраной и с `RETURNING` вторым счётом.",
    "build_open_statement": "Оператор объявления диапазона: `ON CONFLICT DO NOTHING` по натуральному ключу §4.4.",
    "build_state_guard": "Охрана перехода: строка обязана быть в том состоянии, из которого мы выходим.",
    "build_state_statement": "Оператор перехода состояния: `SET` наивен ровно на колонки тела `HISTORY_JOB_PAYLOAD_COLUMNS`.",
    "count_history_job_rows": "Число строк того же набора отдельным запросом — второй счёт против `open_history_job_rows`.",
    "fail_history_job": "`pending`/`in_progress → failed` с названной причиной (`REQ-market-data-02`).",
    "find_history_job": "Одна строка по натуральному ключу; `None` — «строки нет», а не «строку не смотрели».",
    "finish_history_job": "`in_progress → finished`: конец диапазона доказан позицией чекпойнта.",
    "key_conditions": "Один предикат натурального ключа на все места записи и чтения (`ADR-098` п. 13).",
    "open_history_job": "Объявить диапазон загрузки: повторный вызов за то же объявление не создаёт дублей.",
    "open_history_job_rows": "Недоведённые диапазоны инструмента и интервала — в порядке конца диапазона.",
    "resume_moment": "Откуда продолжать загрузку: с чекпойнта, а если его нет — с начала диапазона.",
    "set_history_job_state": "Переход состояния по замкнутой таблице `HISTORY_JOB_TRANSITIONS`.",
}


MESSAGE_FRAGMENT_CLAIMS: Final[dict[str, tuple[str, ...]]] = {
    "HistoryJobError.__init__|": ("причина отказа вне закрытого перечня: ",),
    "HistoryJobResult.__post_init__|": (
        "вердикт вне закрытого перечня: ",
        "причина ",
        " не пара вердикту ",
        ": законны ",
    ),
    "HistoryJobRow.__post_init__|": (
        "состояние вне закрытого домена: ",
        "причина остановки прочитана пустой строкой: база этого не допускает (`ck_history_jobs_error_not_blank`), а здесь это значит, что значение теряется между базой и читателем",
        "чекпойнт ",
        " вне объявленного диапазона [",
        ", ",
        "): база держит это ограничением `ck_history_jobs_checkpoint_inside_range`, а здесь это означает, что прочитано значение, которого быть не могло",
    ),
    "_require_moment|HISTORY_JOB_MOMENT_BEFORE_FLOOR": (
        " = ",
        " раньше пола ",
        ": моменты до него — почти всегда ошибка разрядности (секунды вместо микросекунд), и такое объявление диапазона требовало бы партиций, которых никто не создаёт (тот же пол, что у ряда свечи — `ADR-098` п. 4)",
    ),
    "_require_moment|HISTORY_JOB_MOMENT_NOT_AWARE": (
        " = ",
        ": момент обязан быть `datetime`",
        ": момент без пояса. Колонка — `timestamptz`, и база приняла бы такое значение, выставив часовой пояс сессии: одна и та же граница диапазона стала бы разным моментом в разных соединениях, а сравнение чекпойнта с `to_ts` (основа `AC-market-data-02`) перестало бы быть сверкой (§2.7, §4 «общие правила»)",
    ),
    "_require_name|": (
        " = ",
        ": опознаватель строки обязан быть непустой строкой — по нему загрузчик приходит повторно (`AC-market-data-02`)",
    ),
    "_require_name|HISTORY_JOB_NAME_TOO_LONG": (
        " длиной ",
        " знаков превышает границу ",
        ": имена приносит внешний слой, и неограниченная строка осела бы в выводе (`ADR-098` п. 4)",
    ),
    "_require_progress_in_range|HISTORY_JOB_PROGRESS_AFTER_RANGE": (
        "чекпойнт ",
        " позже конца диапазона ",
        ": полуюинтервал `[from_ts, to_ts)` замкнут на этой границе, и позиция за ней означала бы, что диапазон пройден без состояния `finished`",
    ),
    "_require_progress_in_range|HISTORY_JOB_PROGRESS_BEFORE_RANGE": (
        "чекпойнт ",
        " раньше начала диапазона ",
        ": продолжать за его границей — значит загрузить то, чего не просили",
    ),
    "_require_range|HISTORY_JOB_RANGE_REVERSED": (
        "диапазон [",
        ", ",
        ") пуст или перевёрнут: верхняя граница обязана быть позже нижней, иначе «загрузка завершена» получилась бы из пропуска, а не из работы (`ck_history_jobs_range_ordered`)",
    ),
    "_require_reason|HISTORY_JOB_REASON_BLANK": (
        "причина остановки обязана быть непустой строкой: `ck_history_jobs_failed_names_error` требует её у состояния `failed`, а пустая строка превращает «загрузка встала» в «причина теряется»",
    ),
    "_require_reason|HISTORY_JOB_REASON_TOO_LONG": (
        "причина длиной ",
        " знаков превышает границу ",
        ": здесь живёт код или короткая фраза нашего слоя, а не текст отказа источника — отказ брокера в значения и вывод не переносится (`ADR-054` п. 6, `ADR-043` п. 10)",
    ),
    "_require_state|HISTORY_JOB_STATE_UNKNOWN": (
        "состояние ",
        " вне домена ",
        ": домен держит одна константа `HISTORY_JOB_STATES` в `packages/storage/models.py`, второго перечня нет (`ADR-099` п. 4)",
    ),
    "_write_refusal|HISTORY_JOB_CONSTRAINT_UNRECOGNIZED": (
        "отношение `history_jobs` отклонило строку ",
        " по нарушению ",
        " (код ",
        "): ожидались только `pk_history_jobs`, уникальный ключ и девять CHECK формы строки; подставлять под чужое нарушение слово перехода состояния нельзя",
    ),
    "_write_refusal|HISTORY_JOB_CONSTRAINT_VIOLATED": (
        "строка ",
        " отклонена ограничением ",
        " (код ",
        "): ",
    ),
    "advance_history_job_checkpoint|HISTORY_JOB_PROGRESS_NOT_ALLOWED": (
        "чекпойнт нельзя двигать в состоянии ",
        ": прогресс измеряется только у ",
        " (`ck_history_jobs_pending_has_no_progress` и терминальность `finished`)",
        "чекпойнт не сдвинулся: состояние строки ",
        " — ",
        ", а шаг чекпойнта разрешён у ",
        " (охрана `WHERE` не пропустила правку)",
    ),
    "advance_history_job_checkpoint|HISTORY_JOB_WRITE_COUNT_DIVERGED": (
        "оператор сказал «строка изменена», а в строке ",
        " чекпойнт ",
        " вместо ",
        ": второй счёт не совпал с первым",
        "пуст",
        "оператор шага чекпойнта вернул ",
        " строк вместо одной или нуля: натуральный ключ обязан давать ровно одну строку",
        "охрана не пропустила правку, но в строке ",
        " уже лежит ",
        ": счётчики разошлись, и объяснить это переходом нельзя",
    ),
    "advance_history_job_checkpoint|HISTORY_JOB_WRITE_ROW_VANISHED": (
        "шаг чекпойнта ",
        " не начат: строки нет — продолжать нечего (сначала `open_history_job`)",
        "после шага чекпойнта ",
        " строка не читается: оператор сказал «",
        " строк», а перечитывание — «пусто»",
    ),
    "count_history_job_rows|HISTORY_JOB_READ_COUNT_UNMEASURED": (
        "запрос числа строк ",
        "/",
        " не вернул значения: счёт не состоялся, а не «ноль» (`ADR-098` п. 7)",
    ),
    "open_history_job|HISTORY_JOB_OPEN_COUNT_DIVERGED": (
        "оператор объявления диапазона вернул ",
        " строк вместо одной или нуля: натуральный ключ не может указывать больше чем на одну строку, и «строк нет» здесь неотлично от «строки плодятся»",
    ),
    "open_history_job|HISTORY_JOB_OPEN_ROW_VANISHED": (
        "после объявления диапазона ",
        " строка не читается: оператор сказал «",
        " строк», а перечитывание — «пусто». Продолжать загрузку нечем",
    ),
    "set_history_job_state|HISTORY_JOB_FAILED_WITHOUT_REASON": (
        "переход в ",
        " требует названной причины: `ck_history_jobs_failed_names_error` держит это и в базе, и здесь (`REQ-market-data-02`)",
    ),
    "set_history_job_state|HISTORY_JOB_FINISH_WITHOUT_PROGRESS": (
        "нельзя объявить диапазон ",
        " завершённым: чекпойнт ",
        " не равен концу диапазона ",
        ". То же утверждение держит `ck_history_jobs_finished_has_progress` (`AC-market-data-02`)",
        "пуст",
    ),
    "set_history_job_state|HISTORY_JOB_STATE_CONCURRENT_CHANGE": (
        "охрана перехода не пропустила правку: хотели ",
        " → ",
        ", а в строке ",
        ". Состояние менял кто-то ещё; выбор единственного держателя строки — контур `engine` (`T-402` `R7`), а не молчаливая перезапись (`ADR-099` п. 6)",
    ),
    "set_history_job_state|HISTORY_JOB_STATE_FINISHED_IS_FINAL": (
        "строка ",
        " уже в терминальном состоянии ",
        ": завершённую загрузку нельзя снова брать в работу — для другого периода нужно другое объявление диапазона (`ADR-099` п. 5)",
    ),
    "set_history_job_state|HISTORY_JOB_STATE_TRANSITION_REFUSED": (
        "переход ",
        " → ",
        " отсутствует в замкнутой таблице HISTORY_JOB_TRANSITIONS; из ",
        " разрешено ",
        "ничего",
    ),
    "set_history_job_state|HISTORY_JOB_WRITE_COUNT_DIVERGED": (
        "оператор перехода вернул ",
        " строк вместо одной или нуля",
    ),
    "set_history_job_state|HISTORY_JOB_WRITE_ROW_VANISHED": (
        "переход состояния ",
        " не начат: строки нет — сначала объявление диапазона (`open_history_job`)",
        "после перехода состояния ",
        " строка не читается: оператор сказал «",
        " строк», а перечитывание — «пусто»",
    ),
}


def _фрагменты_по_ошибке(ошибка: BaseException, слово: str | None) -> tuple[str, ...]:
    """Буквальные фрагменты того сообщения, которое **исполнитель** подставил в этот отказ.

    Источником текста служит дерево самого носителя: проверка не переписывает прозу вторым
    литералом, а требует, чтобы в отказе остались все фрагменты разбираемого сообщения.
    """
    кадр = ошибка.__traceback__
    while кадр is not None and кадр.tb_next is not None:
        кадр = кадр.tb_next
    строка = кадр.tb_lineno if кадр else -1
    кандидат: ast.Call | None = None
    запасной: ast.Call | None = None
    for узел in ast.walk(_TREE):
        if not isinstance(узел, ast.Call):
            continue
        функция = узел.func
        имя = getattr(функция, "id", getattr(функция, "attr", ""))
        if имя not in {"HistoryJobError", "ValueError"}:
            continue
        if узел.lineno == строка:
            кандидат = узел
        аргумент = узел.args[0] if узел.args else None
        if слово and isinstance(аргумент, ast.Name) and аргумент.id == слово:
            запасной = узел
    вызов = кандидат or запасной
    if вызов is None:
        raise AssertionError(f"не найден отказ носителя на строке {строка}")
    if not вызов.args:
        return ()
    сообщение = вызов.args[-1]
    if isinstance(сообщение, ast.Name | ast.Attribute):
        return ()
    #: запасные значения из `X or «слова»` не требуются в выводе: они выставляются только
    #: когда собственного значения нет
    #: запасные значения (`X or «слова»` и обе ветви тернарника) не требуются в выводе:
    #: они подставляются только при своём состоянии значения
    запасные: set[int] = set()
    for узел in ast.walk(сообщение):
        if isinstance(узел, ast.BoolOp):
            for значение in узел.values[1:]:
                for вложенный in ast.walk(значение):
                    if isinstance(вложенный, ast.Constant) and isinstance(вложенный.value, str):
                        запасные.add(id(вложенный))
        if isinstance(узел, ast.IfExp):
            for вложенный in ast.walk(узел):
                if isinstance(вложенный, ast.Constant) and isinstance(вложенный.value, str):
                    запасные.add(id(вложенный))
    фрагменты: list[str] = []
    for узел in ast.walk(сообщение):
        if isinstance(узел, ast.Constant) and isinstance(узел.value, str):
            текст = узел.value
            if id(узел) in запасные:
                continue
            if текст:
                фрагменты.append(текст)
    return tuple(фрагменты)


def _код_узла(узел: ast.AST, родители: dict[ast.AST, ast.AST]) -> str:
    """Цепочка владельцев узла: `Класс.метод` или имя функции."""
    цепочка: list[str] = []
    текущий: ast.AST | None = узел
    while текущий is not None:
        if isinstance(
            текущий,
            ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
        ):
            цепочка.append(текущий.name)
        текущий = родители.get(текущий)
    return ".".join(reversed(цепочка)) or "<module>"


def _реестр_фрагментов() -> dict[str, tuple[str, ...]]:
    """Реестр «сайт отказа -> фрагменты сообщения» по дереву носителя."""
    родители: dict[ast.AST, ast.AST] = {}
    for узел in ast.walk(_TREE):
        for потомок in ast.iter_child_nodes(узел):
            родители[потомок] = узел
    реестр: dict[str, list[str]] = {}
    for узел in ast.walk(_TREE):
        if not isinstance(узел, ast.Call):
            continue
        имя = getattr(узел.func, "id", getattr(узел.func, "attr", ""))
        if имя not in {"HistoryJobError", "ValueError"}:
            continue
        аргумент = узел.args[0] if узел.args else None
        слово = аргумент.id if isinstance(аргумент, ast.Name) and аргумент.id.isupper() else ""
        ключ = f"{_код_узла(узел, родители)}|{слово}"
        накопленные = реестр.setdefault(ключ, [])
        for фрагмент in _фрагменты_сообщения(узел):
            if фрагмент not in накопленные:
                накопленные.append(фрагмент)
    return {ключ: tuple(значение) for ключ, значение in реестр.items()}


def test_тексты_отказов_сверены_закрытым_реестром_фрагментов() -> None:
    """Каждый фрагмент каждого текста отказа записан, и только он.

    Реестр `MESSAGE_FRAGMENT_CLAIMS` закрытый: ключ сайта — «цепочка владельцев|слово
    отказа», значение — фрагменты сообщения в порядке обхода дерева. Проверка пересобирает
    тот же реестр по дереву носителя и сверяет с записанным в обе стороны: подмена одного
    литерала прозы, снятая ветвь, новое слово или новое место отказа без записи красят
    гейт. Два числа внизу — пол: реестр не имеет права осесть молча.
    """
    факт = _реестр_фрагментов()
    assert set(факт) == set(MESSAGE_FRAGMENT_CLAIMS), (
        f"сайты отказа разошлись: в носителе "
        f"{sorted(set(факт) - set(MESSAGE_FRAGMENT_CLAIMS))}, в реестре "
        f"{sorted(set(MESSAGE_FRAGMENT_CLAIMS) - set(факт))}"
    )
    for ключ, фрагменты in sorted(MESSAGE_FRAGMENT_CLAIMS.items()):
        assert факт[ключ] == фрагменты, f"текст отказа {ключ!r} разошёлся с реестром"
    #: замеры головы: 28 сайтов отказа и 102 литеральных фрагмента; пол ниже замера
    assert len(MESSAGE_FRAGMENT_CLAIMS) >= 28, "число сайтов отказа не имеет права осесть"
    assert (
        sum(len(фрагменты) for фрагменты in MESSAGE_FRAGMENT_CLAIMS.values()) >= 100
    ), "число записанных фрагментов текста не имеет права осесть"


def _докстринги_носителя() -> dict[str, str]:
    """Первые строки docstring носителя: ключ — цепочка владельцев."""
    вывод: dict[str, str] = {}

    def обойти(узел: ast.AST, префикс: str) -> None:
        if isinstance(узел, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            текст = ast.get_docstring(узел)
            if текст:
                вывод[префикс or "<module>"] = текст.splitlines()[0]
        for потомок in ast.iter_child_nodes(узел):
            if isinstance(потомок, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                обойти(потомок, f"{префикс}.{потомок.name}" if префикс else потомок.name)
            else:
                обойти(потомок, префикс)

    обойти(_TREE, "")
    return вывод


def test_документация_слоя_сверяется_закрытым_реестром_первых_строк() -> None:
    """Первая строка каждого docstring записана реестром и сверяется деревом.

    Находка матрицы (семейство `S`): docstring функции заменялся другим литералом того же
    носителя — в том числе чужой строкой документации, — а оффлайн-половина этого не видела:
    она сверяла слова отказа и числа границ, но не прозу. Реестр
    `DOCSTRING_FIRST_LINE_CLAIMS` закрытый: правка первой строки требует правки записи,
    новый docstring без записи красит гейт, снятая строка — тоже.
    """
    факт = _докстринги_носителя()
    разошлось = [
        f"{ключ}: записано {DOCSTRING_FIRST_LINE_CLAIMS.get(ключ)!r}, в носителе {факт.get(ключ)!r}"
        for ключ in sorted(set(факт) | set(DOCSTRING_FIRST_LINE_CLAIMS))
        if факт.get(ключ) != DOCSTRING_FIRST_LINE_CLAIMS.get(ключ)
    ]
    assert not разошлось, "первые строки документации разошлись: " + "; ".join(разошлось)
    assert (
        len(DOCSTRING_FIRST_LINE_CLAIMS) >= 24
    ), "число записанных первых строк не имеет права осесть"
    #: пол на один ниже замера: самая короткая первая строка носителя — 51 знак
    assert all(
        len(строка) >= 50 for строка in DOCSTRING_FIRST_LINE_CLAIMS.values()
    ), "короткая первая строка не объясняет, для чего объект"


def test_отказ_без_текста_базы_не_подставляет_служебное_слово() -> None:
    """Нет текста ни у `diag`, ни в `args` — и в тексте отказа не появляется мусорное значение.

    Находка матрицы (`S595`, `S597`): запасное значение `getattr(..., "")` менялось на
    чужой литерал, и второй счёт текста отказывался называть пустоту пустотой. Проверка
    обязана отличать «значения нет» от «подставлено слово»: в отказе нет ни `diag`, ни
    `args`, ни `message_default`, но есть имя ограничения и код состояния.
    """
    with pytest.raises(HistoryJobError) as ловушка:
        carrier.open_history_job(
            as_session(_FakeSession([db_error_without_any_text("ck_history_jobs_state")])),
            key_of(),
        )
    сообщение = str(ловушка.value)
    assert ловушка.value.reason == carrier.HISTORY_JOB_CONSTRAINT_VIOLATED, сообщение
    assert "ck_history_jobs_state" in сообщение, сообщение
    for мусор in ("diag", "message_default", "args"):
        assert мусор not in сообщение, f"текст отказа подставил служебное {мусор!r}: {сообщение}"
