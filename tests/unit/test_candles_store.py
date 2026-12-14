"""Носитель рядов `candles` — оффлайн-половина: оператор записи, вердикты, слова отказа.

Срез `R1` задачи `T-204` (`ADR-098` п. 5, п. 6, п. 7). База здесь подставная: проверяется **форма
оператора** и **решение слоя**, а не поведение PostgreSQL — живая половина держит
`tests/integration/test_candles_db.py` в job`е `миграции`.

Что держат эти проверки:

- оператор — ровно один `INSERT … ON CONFLICT (uid, interval, ts) DO UPDATE SET … WHERE …
  RETURNING`: ключом разрешения конфликта обязан быть ключ партиционирования, иначе на другой
  партиции вырос бы дубль того же ряда (у уникального индекса партиционированного отношения
  обязаны быть колонки ключа партиционирования);
- `SET` не трогает ключевых колонок (правка ключа переложила бы ряд в другую партицию) и трогает
  ровно семь колонок тела;
- `WHERE` разрешает правку, если хранимая или доставленная свеча незакрыта: переход «закрытая →
  незакрытая» — единственная отсекаемая комбинация (`TZ` §4.4);
- три вердикта различимы исходами оператора и повторной выборкой, а «оператор ничего не вернул +
  строки нет» и «оператор сообщил об изменении + значения совпали» — отказ, а не вердикт;
- отказ базы разбирается словом: фраза об отсутствующей партиции обязана называться
  `CANDLE_WRITE_NO_PARTITION` со ссылкой на переносчик партиций, а любое другое нарушение —
  `CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED`, включая `23514` с чужой фразой (порядок ветвей заперт,
  `ADR-085` п. 12);
- окно чтения — полуинтервал с обеими границами, предикат у выборки и у счёта один, порядок ряда
  задаёт `ts`, пустой ответ счёта — отказ, а не ноль;
- слой не исполняет DDL и не управляет транзактом (разбор дерева исходника носителя).
"""

from __future__ import annotations

import ast
import re
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.storage import candles as carrier
from packages.storage.candles import CandleRow, CandleRowError

MOMENT: Final = datetime(2026, 12, 14, 0, 0, tzinfo=UTC)
NEXT_MOMENT: Final = datetime(2026, 12, 15, 0, 0, tzinfo=UTC)

#: Исходник носителя: часть проверок держится деревом модуля, а не порядком вызовов в тесте.
_DIALECT: Final = create_engine("postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot").dialect

CARRIER_SOURCE: Final = Path(carrier.__file__).read_text(encoding="utf-8")


def as_session(подмена: object) -> Session:
    """Подмена сеанса передаётся носителю как `Session`: тип держит границу, а не заглушку.

    `cast`, а не подавление типов комментарием: подавление добавилось бы в реестр подавлений проекта
    (`scripts/count_suppressions.py`, база 19, job `quality / suppress-growth`), а `cast` остаётся
    видимым утверждением в одном месте файла — тот же приём, что `as_session` в
    `tests/unit/test_strategy_tape_store.py`.
    """
    return cast("Session", подмена)


class _OrigError(Exception):
    """Диагностика psycopg: код состояния, сообщение и имя ограничения — как у живого отказа."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(message_default=message, constraint_name=constraint)


def db_error(sqlstate: str, message: str, constraint: str = "") -> DatabaseError:
    return DatabaseError("insert into candles", {}, _OrigError(sqlstate, message, constraint))


class _FakeResult:
    """Ответ вымышленного `execute`: строки оператора, скаляр выборки или набор скаляров."""

    def __init__(self, rows: tuple[object, ...] = (), scalar: object = None) -> None:
        self._rows = rows
        self._scalar = scalar

    def fetchall(self) -> tuple[object, ...]:
        return self._rows

    def scalar_one_or_none(self) -> object:
        return self._scalar

    def scalars(self) -> _FakeResult:
        return self

    def all(self) -> tuple[object, ...]:
        return self._rows


class _FakeSession:
    """Сессия по скрипту ответов; записывает род каждого обращения и его SQL-текст."""

    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.kinds: list[str] = []
        self.texts: list[str] = []

    def execute(self, statement: ClauseElement, params: object = None) -> object:
        text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
        lowered = text.lower()
        if "insert into" in lowered:
            kind = "insert"
        elif "count(" in lowered:
            kind = "count"
        elif "select" in lowered:
            kind = "select"
        else:
            kind = "прочее"
        self.kinds.append(kind)
        self.texts.append(text)
        if not self._responses:
            raise AssertionError(f"лишнее обращение слоя к базе ({kind}): {text[:120]}")
        response = self._responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response

    def commit(self) -> None:
        raise AssertionError("носитель строк сам делает commit: решение за вызывающим слоем")

    def flush(self) -> None:
        raise AssertionError("носитель строк сам делает flush до повторной выборки")


def record_of(row: CandleRow) -> SimpleNamespace:
    """Строка отношения в том виде, как её отдаёт `select(CandleRecord)`: набор атрибутов."""
    return SimpleNamespace(**{name: getattr(row, name) for name in carrier.CANDLE_ROW_FIELDS})


def row_of(**changes: object) -> CandleRow:
    from dataclasses import replace

    base = CandleRow(
        uid="TCSG",
        interval="1d",
        ts=MOMENT,
        open=Decimal("10"),
        high=Decimal("11"),
        low=Decimal("9"),
        close=Decimal("10.5"),
        volume=1_000,
        is_complete=True,
        source="history_loader",
    )
    return replace(base, **cast("Any", changes)) if changes else base


def insert_text_of(session: _FakeSession) -> str:
    return " ".join(next(t for t in session.texts if "insert into" in t.lower()).split())


def where_of(text: str) -> str:
    """Кусок `WHERE …` с обезличенными параметрами — чтобы сравнить предикаты двух запросов."""
    match = re.search(r"\bWHERE\b(.*?)(\bORDER BY\b|$)", text, re.DOTALL)
    assert match is not None, f"в запросе нет WHERE: {text[:120]}"
    return re.sub(r"%\(\w+\)s|:\w+", "?", match.group(1)).strip()


def new_row_session(row: CandleRow) -> _FakeSession:
    """Скрипт «строки не было → оператор вернул одну строку»."""
    return _FakeSession([_FakeResult(scalar=None), _FakeResult(rows=(record_of(row),))])


# --- форма оператора записи -------------------------------------------------------------------


def test_новый_ряд_вставляется_одним_оператором_и_называется_вставленным() -> None:
    row = row_of()
    session = new_row_session(row)
    outcome = carrier.upsert_candle(as_session(session), row)
    assert outcome.verdict == carrier.CANDLE_WRITTEN
    assert outcome.reason == carrier.CANDLE_WRITTEN_NEW_ROW
    assert outcome.changed is True
    assert outcome.stored == row
    assert session.kinds == ["select", "insert"], (
        "до оператора читается хранимая строка: без неё исход «ничего не изменили» неотличим "
        "от «строки не было»"
    )


def test_конфликт_разрешается_полным_ключом_а_не_уникальным_индексом() -> None:
    """`ON CONFLICT (uid, interval, ts)` — ключ партиционирования (§4.4).

    Суррогатный `id` с уникальным индексом дал бы дубль одного ряда на двух партициях: уникальный
    индекс партиционированного отношения обязан включать колонки ключа партиционирования, а
    `ON CONFLICT` по иному наборуcolumns в PostgreSQL отказывает.
    """
    row = row_of()
    session = new_row_session(row)
    carrier.upsert_candle(as_session(session), row)
    текст = insert_text_of(session)
    assert "ON CONFLICT (uid, interval, ts) DO UPDATE SET" in текст
    assert "RETURNING" in текст, (
        "без `RETURNING` итог оператора наблюдался бы отдельной выборкой, и «изменили» стало бы "
        "догадкой"
    )
    список = текст[текст.index("INSERT INTO candles (") + len("INSERT INTO candles (") :]
    список = список[: список.index(")")]
    assert (
        [item.strip() for item in список.split(",")]
        == [
            *carrier.CANDLE_KEY_COLUMNS,
            *carrier.CANDLE_PAYLOAD_COLUMNS,
        ]
    ), "состав вставки разошёлся с перечнями носителя: колонка отношения выпала или появилась лишняя"


def test_оператор_не_правит_ключ_и_правит_ровно_тело() -> None:
    row = row_of()
    session = new_row_session(row)
    carrier.upsert_candle(as_session(session), row)
    текст = insert_text_of(session)
    for ключ in ("uid", "interval", "ts"):
        assert f"{ключ} = excluded.{ключ}" not in текст, (
            f"правка ключевой колонки `{ключ}` переложила бы ряд в другую партицию и рассогласовала"
            " бы ключ строки с партицией"
        )
    for клетка in carrier.CANDLE_PAYLOAD_COLUMNS:
        assert (
            f"{клетка} = excluded.{клетка}" in текст
        ), f"колонка `{клетка}` выпала из `SET`: правка ряда молча сохранила бы прежние значения"
    assert (
        len(carrier.CANDLE_PAYLOAD_COLUMNS) == 7
    ), "состав тела изменился: `SET` обязан покрывать весь набор, кроме ключа"


_GUARD_GUARD_BODY_LEFT: Final = (
    "(candles.open, candles.high, candles.low, candles.close, candles.volume,"
    " candles.is_complete, candles.source)"
)
_GUARD_GUARD_BODY_RIGHT: Final = (
    "(excluded.open, excluded.high, excluded.low, excluded.close, excluded.volume,"
    " excluded.is_complete, excluded.source)"
)
_GUARD_WHERE: Final = (
    f"WHERE candles.is_complete IS NOT true AND {_GUARD_GUARD_BODY_LEFT} IS DISTINCT FROM"
    f" {_GUARD_GUARD_BODY_RIGHT}"
)


def test_правило_где_запрещает_понизить_закрытую_свечу() -> None:
    """Предикат `WHERE` закрепляется **текстом** оператора, а не перечислением его частей.

    Правила два, и оба обязаны быть в операторе, склеенные `AND`: правит только неподтверждённую
    хранимую строку, а правкой считается только различие семи колонок тела. Прежняя проверка перечисляла
    признаки («есть `WHERE`», «упомянуты обе колонки», «есть ` OR `») и оставалась зелёной при
    инвертированном предикате `excluded.is_complete IS NOT true`: живая база такую правку приняла
    и назвала её заменой, понизив закрытую свечу до незакрытой (находка `CI 49175819044`, шаг
    «ряды свечей и партиции по месяцам на живой базе»). Теперь оффлайн сверяет строку целиком.

    Второй счёт того же правила — живая проба `tests/integration/test_candles_db.py`
    «незакрытая свеча заменяется, а закрытая не понижается»: текстовая сверка не даёт предикату
    уехать, живая — что он означает то же, что задумано в слое.
    """
    row = row_of()
    session = new_row_session(row)
    carrier.upsert_candle(as_session(session), row)
    текст = insert_text_of(session)
    хвост = текст[текст.index("DO UPDATE SET") :]
    assert "WHERE" in хвост, "правила записи нет вовсе: закрытая свеча правилась бы чем попало"
    где = хвост.index("WHERE")
    конец = хвост.index("RETURNING") if "RETURNING" in хвост else len(хвост)
    окно = хвост[где:конец].strip()
    assert окно == _GUARD_WHERE, (
        f"предикат `WHERE` — {окно!r}, а ожидание — {_GUARD_WHERE!r}: предикат обязан быть склеен"
        " `AND` из «хранимая строка не подтверждена» и «значения семи колонок тела различаются»"
    )
    for запрещённая in (" OR ", "excluded.is_complete IS true", "excluded.is_complete IS NOT true"):
        assert запрещённая not in окно, (
            f"в предикате снова стоит {запрещённая!r}: живые прогоны показали, что на таких"
            " формах база либо понижает закрытую свечу, либо правит подтверждённый ряд другой ценой"
        )
    assert окно.count("IS DISTINCT FROM") == 1, (
        "условие различия тела выпало (или появилось дважды): повтор равного ряда оператор"
        " назвал бы правкой, а сравнение читают не те колонки, что `SET`"
    )


def test_правило_замены_собирается_без_базы_и_совпадает_с_исполняемым_оператором() -> None:
    """Один и тот же оператор видят оффлайновая сверка текста и исполнитель.

    Сборка вынесена в `carrier.build_upsert_statement`: если исполнитель построит оператор сам,
    текстовая сверка будет смотреть на один объект, а база исполнять другой.
    """
    row = row_of()
    собранный = " ".join(str(carrier.build_upsert_statement(row).compile(dialect=_DIALECT)).split())
    session = new_row_session(row)
    carrier.upsert_candle(as_session(session), row)
    исполненный = insert_text_of(session)
    for фрагмент in ("ON CONFLICT (uid, interval, ts) DO UPDATE SET", _GUARD_WHERE):
        assert фрагмент in собранный, f"собранный оператор не содержит {фрагмент!r}"
        assert фрагмент in исполненный, f"исполненный оператор не содержит {фрагмент!r}"


# --- вердикты: три исхода различимы ----------------------------------------------------------


def test_причины_оставления_различаются_на_трёх_состояниях() -> None:
    """Закрытый перечень причин оставления: три состояния — три слова, и все три достижимы.

    Проверка перебирает перечень (`CANDLE_WRITE_REASONS`) и требует, чтобы каждое слово
    «повтор/понижение/уточнение» реально выставило своё состояние. Слово в перечне, которое не
    выставляет ни одна ветвь, — мёртвая запись: её снятие не покраснило бы ни одну пробу.
    """
    состояния = (
        (row_of(), carrier.CANDLE_KEPT_EQUAL_REDELIVERY),
        (
            row_of(is_complete=False, close=Decimal("10.6")),
            carrier.CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED,
        ),
        (row_of(close=Decimal("10.6")), carrier.CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN),
    )
    stored = record_of(row_of())
    выставленные: list[str] = []
    for delivered, ожидание in состояния:
        session = _FakeSession(
            [_FakeResult(scalar=stored), _FakeResult(), _FakeResult(scalar=stored)]
        )
        outcome = carrier.upsert_candle(as_session(session), delivered)
        assert outcome.verdict == carrier.CANDLE_KEPT
        assert outcome.reason == ожидание, f"состояние {delivered!r} названо другим словом"
        выставленные.append(outcome.reason)
    слова = {
        carrier.CANDLE_KEPT_EQUAL_REDELIVERY,
        carrier.CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED,
        carrier.CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN,
    }
    assert set(выставленные) == слова, "перечень причин оставления расходится с состояниями"
    assert слова <= set(carrier.CANDLE_WRITE_REASONS), "слово вне закрытого перечня причин"


def test_такая_же_свеча_повторно_оставлена_со_словом_повтора() -> None:
    row = row_of()
    stored = record_of(row)
    session = _FakeSession([_FakeResult(scalar=stored), _FakeResult(), _FakeResult(scalar=stored)])
    outcome = carrier.upsert_candle(as_session(session), row)
    assert outcome.verdict == carrier.CANDLE_KEPT
    assert outcome.reason == carrier.CANDLE_KEPT_EQUAL_REDELIVERY
    assert outcome.changed is False
    assert session.kinds == ["select", "insert", "select"], (
        "после «ничего не изменили» строку обязан найти повторный выбор по ключу: иначе «строки "
        "нет вовсе» неотлично от «правило WHERE не пропустило правку»"
    )


def test_закрытая_свеча_не_заменяется_незакрытой() -> None:
    """Главное правило §4.4: хранимая закрыта, доставленная незакрыта — строку не трогаем."""
    delivered = row_of(is_complete=False, close=Decimal("10.6"))
    stored = record_of(row_of())
    session = _FakeSession([_FakeResult(scalar=stored), _FakeResult(), _FakeResult(scalar=stored)])
    outcome = carrier.upsert_candle(as_session(session), delivered)
    assert outcome.verdict == carrier.CANDLE_KEPT
    assert outcome.reason == carrier.CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED
    assert outcome.changed is False
    assert (
        outcome.stored.is_complete is True
    ), "исход назвал отказ, а вернул незакрытую строку: она пошла бы в индикаторный слой"


def test_незакрытая_свеча_заменяется_доставленной() -> None:
    delivered = row_of(is_complete=False, close=Decimal("10.6"))
    stored = record_of(row_of(is_complete=False, close=Decimal("10.4")))
    session = _FakeSession([_FakeResult(scalar=stored), _FakeResult(rows=(record_of(delivered),))])
    outcome = carrier.upsert_candle(as_session(session), delivered)
    assert outcome.verdict == carrier.CANDLE_REPLACED
    assert outcome.reason == carrier.CANDLE_REPLACED_BY_SOURCE
    assert outcome.stored.close == Decimal("10.6")
    assert outcome.changed is True


def test_закрытая_свеча_не_правится_доставленной_закрытой_с_другими_ценами() -> None:
    """Третья комбинация `WHERE`: обе закрыты и различаются — правка тоже отсекается.

    Слово отказа называет именно это состояние, а не «понижение»: доставленная строка тоже
    закрыта, и попытка понить закрытую свечу здесь ни при чём. Два разных состояния под одним
    словом читались бы как одна причина (`ADR-098` п. 5), поэтому рядом стоит проба, что
    настоящее понижение называется другим словом — `test_закрытая_свеча_не_заменяется_незакрытой`.
    """
    delivered = row_of(close=Decimal("10.6"))
    stored = record_of(row_of())
    session = _FakeSession([_FakeResult(scalar=stored), _FakeResult(), _FakeResult(scalar=stored)])
    outcome = carrier.upsert_candle(as_session(session), delivered)
    assert outcome.verdict == carrier.CANDLE_KEPT
    assert outcome.reason == carrier.CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN
    assert outcome.stored.close == Decimal(
        "10.5"
    ), "правило `WHERE` не пропустило правку, а исход вернул доставленную строку"
    assert outcome.reason != carrier.CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED, (
        "доставленная строка закрыта: называть отказ понижением нельзя — у читателя появилась бы "
        "причина, которой в этом состоянии нет"
    )


# --- счёт не сошёлся: отказ, а не вердикт ----------------------------------------------------


def test_оператор_вернул_больше_одной_строки_счёт_не_состоялся() -> None:
    row = row_of()
    session = _FakeSession(
        [_FakeResult(scalar=None), _FakeResult(rows=(record_of(row), record_of(row)))]
    )
    with pytest.raises(CandleRowError) as caught:
        carrier.upsert_candle(as_session(session), row)
    assert caught.value.reason == carrier.CANDLE_WRITE_COUNT_DIVERGED


def test_оператор_ничего_не_вернул_и_строку_не_нашли_ряд_исчез() -> None:
    row = row_of()
    session = _FakeSession([_FakeResult(scalar=None), _FakeResult(), _FakeResult(scalar=None)])
    with pytest.raises(CandleRowError) as caught:
        carrier.upsert_candle(as_session(session), row)
    assert caught.value.reason == carrier.CANDLE_WRITE_ROW_VANISHED
    assert (
        "повторная выборка" in caught.value.detail
    ), "отказ обязан называть, что разошлось: два наблюдения, а не «что-то пошло не так»"


def test_оператор_сообщил_об_изменении_а_значения_совпали_счёт_не_состоялся() -> None:
    """Ветвь ловит снятое правило `WHERE`: оператор «изменил» строку теми же значениями."""
    row = row_of()
    session = _FakeSession(
        [_FakeResult(scalar=record_of(row_of())), _FakeResult(rows=(record_of(row),))]
    )
    with pytest.raises(CandleRowError) as caught:
        carrier.upsert_candle(as_session(session), row)
    assert caught.value.reason == carrier.CANDLE_WRITE_COUNT_DIVERGED


# --- отказ базы: слово своего рода, а не текст драйвера ---------------------------------------


def test_отсутствующую_партицию_называет_своим_словом_и_зовёт_переносчик() -> None:
    row = row_of()
    ошибка = db_error(
        "23514", 'no partition of relation "candles" found for row', "candles_p_2026_12"
    )
    session = _FakeSession([_FakeResult(scalar=None), ошибка])
    with pytest.raises(CandleRowError) as caught:
        carrier.upsert_candle(as_session(session), row)
    assert caught.value.reason == carrier.CANDLE_WRITE_NO_PARTITION
    assert "partitions.py" in caught.value.detail, (
        "отказ обязан назвать переносчик партиций: у роли приложения `CREATE` на схему отозван "
        "(`ADR-018`), и без этого слова читатель не узнает, кто чинит"
    )
    assert "ensure_partitions" in caught.value.detail


def test_такая_же_ошибка_при_замене_называет_потерю_новой_версии() -> None:
    """Вторая ветвь той же причины: партиции нет при *замене* — теряется доставленная строка."""
    row = row_of()
    ошибка = db_error("23514", 'no partition of relation "candles" found for row')
    session = _FakeSession([_FakeResult(scalar=record_of(row_of())), ошибка])
    with pytest.raises(CandleRowError) as caught:
        carrier.upsert_candle(as_session(session), row)
    assert caught.value.reason == carrier.CANDLE_WRITE_NO_PARTITION
    assert (
        "замену" in caught.value.detail or "новую" in caught.value.detail
    ), "текст отказа обязан отличаться: при вставке и при замене теряется разное"


def test_иное_нарушение_не_называется_отсутствием_партиции() -> None:
    """Порядок ветвей заперт: `23514` с чужой фразой — не «нет партиции» (`ADR-085` п. 12)."""
    row = row_of()
    наборы = [
        (
            "23514",
            'new row violates check constraint "ck_candles_volume_non_negative"',
            "ck_candles_volume_non_negative",
        ),
        ("23505", 'duplicate key value violates unique constraint "pk_candles"', "pk_candles"),
        ("42P01", 'relation "candles" does not exist', ""),
    ]
    for код, фраза, ограничение in наборы:
        session = _FakeSession([_FakeResult(scalar=None), db_error(код, фраза, ограничение)])
        with pytest.raises(CandleRowError) as caught:
            carrier.upsert_candle(as_session(session), row)
        assert caught.value.reason == carrier.CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED
        assert "no partition" not in caught.value.detail
        assert код in caught.value.detail, "отказ обязан называть код состояния: без него не найти"
        if ограничение:
            assert ограничение in caught.value.detail, "имя ограничения обязано попасть в отказ"


def test_фраза_распознаётся_в_том_написании_как_её_пишет_база() -> None:
    """Константа фразы обязана попадать в реальные формулировки PostgreSQL 16."""
    формулировки = (
        'no partition of relation "candles" found for row',
        'new row for relation "candles_p_2026_12" violates partition constraint',
    )
    assert any(
        carrier.NO_PARTITION_PHRASE in текст for текст in формулировки
    ), "фраза не узнаётся ни в одном написании: отказ об отсутствующей партиции станет «чужим»"
    assert carrier.SQLSTATE_CHECK_VIOLATION == "23514"


# --- чтение ----------------------------------------------------------------------------------


def test_перевёрнутое_или_пустое_окно_отказывается_до_обращения_к_базе() -> None:
    for окно in ((MOMENT, MOMENT), (NEXT_MOMENT, MOMENT)):
        session = _FakeSession([])
        with pytest.raises(CandleRowError) as caught:
            carrier.read_candle_rows(
                as_session(session),
                uid="TCSG",
                interval="1d",
                since=окно[0],
                until=окно[1],
            )
        assert caught.value.reason == carrier.CANDLE_WINDOW_REVERSED
        assert (
            session.kinds == []
        ), "отказ обязан произойти до выборки: иначе счёт по ошибочному окну"
    session = _FakeSession([])
    with pytest.raises(CandleRowError) as caught:
        carrier.count_candle_rows(
            as_session(session),
            uid="TCSG",
            interval="1d",
            since=NEXT_MOMENT,
            until=MOMENT,
        )
    assert caught.value.reason == carrier.CANDLE_WINDOW_REVERSED
    assert session.kinds == []


def test_границы_окна_проходят_те_же_правила_что_момент_ряда() -> None:
    naive = datetime.fromisoformat("2026-12-01T00:00:00")
    with pytest.raises(CandleRowError) as caught:
        carrier.read_candle_rows(
            as_session(_FakeSession([])), uid="TCSG", interval="1d", since=naive, until=NEXT_MOMENT
        )
    assert caught.value.reason == carrier.CANDLE_MOMENT_NOT_AWARE
    with pytest.raises(CandleRowError) as caught:
        carrier.read_candle(
            as_session(_FakeSession([])),
            uid="TCSG",
            interval="1d",
            ts=datetime(1970, 1, 1, tzinfo=UTC),
        )
    assert caught.value.reason == carrier.CANDLE_MOMENT_BEFORE_FLOOR


def test_выборка_и_счёт_используют_один_предикат_и_порядок_по_моменту() -> None:
    session = _FakeSession([_FakeResult(rows=()), _FakeResult(scalar=0)])
    rows = carrier.read_candle_rows(
        as_session(session),
        uid="TCSG",
        interval="1d",
        since=MOMENT,
        until=NEXT_MOMENT,
    )
    assert rows == ()
    total = carrier.count_candle_rows(
        as_session(session),
        uid="TCSG",
        interval="1d",
        since=MOMENT,
        until=NEXT_MOMENT,
    )
    assert total == 0
    assert session.kinds == ["select", "count"]
    выборка, счёт = session.texts
    assert where_of(выборка) == where_of(счёт), (
        "у выборки и у счёта разные предикаты: второй счёт перестаёт быть счётом того же окна "
        "(`ADR-089` — один предикат на два места)"
    )
    assert "candles.ts >=" in выборка, "у окна нет нижней границы"
    assert "candles.ts <" in выборка, (
        "окно обязано быть полуинтервалом `[since, until)`: закрытый интервал посчитал бы границу"
        " дважды на стыке окон"
    )
    assert (
        "ORDER BY candles.ts" in выборка
    ), "порядок задаёт момент: порядок вставки в партицию о времени ряда ничего не говорит"


def test_выборка_окна_возвращает_ряды_слоя_а_не_строки_отношения() -> None:
    """Строка каталога обязана превращаться в ряд слоя тем же преобразованием, что и чтение по ключу.

    Снятый вызов преобразования (`X099` матрицы, `ADR-098` п. 7) вернул бы выборке объекты
    отношения: тест с пустым набором строк этого не видит, а вызывающий слой получил бы ряд без
    полей слоя. Проверка держит и порядок, и состав значений.
    """
    первая, вторая = row_of(), row_of(ts=MOMENT.replace(hour=6))
    session = _FakeSession([_FakeResult(rows=(record_of(первая), record_of(вторая)))])
    rows = carrier.read_candle_rows(
        as_session(session),
        uid="TCSG",
        interval="1d",
        since=MOMENT,
        until=NEXT_MOMENT,
    )
    assert rows == (первая, вторая), (
        "выборка окна вернула не ряды слоя в порядке момента: преобразование строки отношения"
        " в ряд слоя — единственная точка, у окна и у чтения по ключу она общая"
    )
    assert all(isinstance(row, carrier.CandleRow) for row in rows), (
        "в ответе слоя оказались строки отношения: поля ряда читались бы через индексы, а не"
        " именами, и расхождение типа всплыло бы только у вызывающего слоя"
    )


def test_счёт_без_значения_это_отказ_а_не_ноль() -> None:
    session = _FakeSession([_FakeResult(scalar=None)])
    with pytest.raises(CandleRowError) as caught:
        carrier.count_candle_rows(
            as_session(session),
            uid="TCSG",
            interval="1d",
            since=MOMENT,
            until=NEXT_MOMENT,
        )
    assert caught.value.reason == carrier.CANDLE_READ_COUNT_UNMEASURED


def test_чтение_по_ключу_обращается_к_базе_один_раз() -> None:
    row = row_of()
    session = _FakeSession([_FakeResult(scalar=record_of(row))])
    found = carrier.read_candle(as_session(session), uid="TCSG", interval="1d", ts=MOMENT)
    assert found == row
    assert session.kinds == ["select"]
    assert "candles.ts =" in session.texts[0], (
        "выборка по ключу обязана содержать момент: без него отсека партиций нет, и чтение идёт "
        "по всем партициям подряд (обзор §4.4)"
    )
    session = _FakeSession([_FakeResult(scalar=None)])
    assert carrier.read_candle(as_session(session), uid="TCSG", interval="1d", ts=MOMENT) is None, (
        "рядa нет — пустой ответ слоя, а не отказ: «не нашли» и «сломалось» различаются словами "
        "отказа, а не общим исключением"
    )


# --- граница слоя: носитель строк не строит отношение и не заводит партиции -------------------


def test_носитель_строк_не_исполняет_ddl_и_не_управляет_транзактом() -> None:
    """Партиции — зона `packages/storage/partitions.py` (`ADR-098` п. 6): роль приложения их не создаёт.

    Разбор — по дереву исходника носителя: строковая константа не может начаться с DDL-глагола,
    `sqlalchemy.text`/`sessionmaker`/`create_engine` не импортируются, а методов транзакта у
    обращений слоя нет. Проза docstring под проверку не попадает — иначе правило красило бы
    собственные объяснения.
    """
    tree = ast.parse(CARRIER_SOURCE)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert not re.match(
                r"\s*(create|alter|drop|truncate|attach|detach)\b", node.value, re.IGNORECASE
            ), f"в слое появился DDL-фрагмент строкой: {node.value[:40]!r}"

    импорты: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom | ast.Import):
            импорты.update(alias.name for alias in node.names)
    for запрещённое in ("text", "sessionmaker", "create_engine"):
        assert запрещённое not in импорты, f"носитель строк импортирует {запрещённое!r}"

    вызовы = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    for запрещённый in ("commit", "flush", "begin", "rollback"):
        assert запрещённый not in вызовы, f"носитель строк управляет транзактом: {запрещённый}"
