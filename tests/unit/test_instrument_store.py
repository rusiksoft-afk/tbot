"""Носитель рядов `instruments` — оффлайн-половина: оператор, вердикты, слова отказа.

Срез `R2` задачи `T-203` (`ADR-107` п. 4, п. 5, п. 8). База здесь подставная: проверяется **форма
оператора** и **решение слоя**, а не поведение PostgreSQL — живая половина держит
`tests/integration/test_instrument_catalog_db.py` в job`е `миграции`.

Что держат эти проверки:

- ключ разрешения конфликта — `ON CONFLICT (uid)`: ключ один и тот же у модели, ревизии `0015`
  и оператора, иначе повтор доставки того же `uid` породил бы второй ряд;
- `SET` трогает ровно колонки тела и **не** трогает ключ: правка `uid` переложила бы ряд на
  другой инструмент, а не обновила его;
- охрана `WHERE` сверяется **текстом целиком** (приём `ADR-098` п. 5): «есть `WHERE`»,
  «упомянуты обе колонки», «есть ` OR `» — такие перечневые пробы были зелёными при двух живых
  расхождениях правила; здесь начертание предиката сравнивается строкой;
- три вердикта различимы исходами оператора и перечиткой, а «оператор ничего не вернул при
  вставке», «оператор вернул строку при равном теле» и «строк больше одной» — отказ, а не
  вердикт;
- причина «строку не трогали» называет одну из трёх причин, и стирание подтверждения сильнее
  «подтверждение старее»: ряд без `updated_at` не имеет права стереть уже хранимое
  (`REQ-instrument-catalog-02` считает возраст подтверждения, а не час последней правки);
- отказ базы называется **тремя** словами: знакомая охрана (по имени из ревизии `0015`, каждая —
  своим словом из отображения), незнакомая охрана с кодом `23514`/`23505`, прочий отказ базы;
  общего слова «нарушение охраны» нет намеренно (оно стёрло бы различие между пустым `uid` и
  дубликатом `id`); имена охран выводятся из модели, второго перечня имён в слое нет;
- половина чтения называет те же слова, что и половина записи: ряд с чужим статусом — отказ
  чтения (`INSTRUMENT_STATUS_UNKNOWN`), а не «инструмент не допущен» (`ADR-100` п. 6);
- два счёта чтения сходятся числом, перечень читается одним обращением (`ADR-050` п. 3), отчёт
  строки закрыт перечнями вердиктов и причин;
- транзакт носитель не открывает, не коммитит и не откатывает: решение за вызывающим слоем.

Ряд проверок строит карточку **в обход конструктора слоя** (`card_bypass`): конструктор
`InstrumentCard` сам отвергает наивный пояс, `float` в сумме и пустую строку, и без обхода эти
ветви носителя были бы недостижимы. Это названо: носитель обязан держать те же правила и для
строк, которые вписала роль-владелец схемы, а не только для карточек своего слоя.
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta, tzinfo
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.instrument_catalog.card import CARD_FIELDS, InstrumentCard
from packages.instrument_catalog.guards import CatalogDataError
from packages.storage import instrument_store as carrier
from packages.storage.instrument_store import InstrumentDataError, InstrumentSetupError
from tests.unit import carrier_code

MOMENT: Final = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
EARLIER: Final = MOMENT - timedelta(hours=2)
LATER: Final = MOMENT + timedelta(hours=2)

#: Исходник носителя: часть проверок держится деревом модуля, а не порядком вызовов в тесте.
_DIALECT: Final = create_engine("postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot").dialect
CARRIER_SOURCE: Final = Path(carrier.__file__).read_text(encoding="utf-8")
CARRIER_TREE: Final = ast.parse(CARRIER_SOURCE)
#: Код без документации — для проверок «производящая ветвь у слова есть» и «проза называет
#: границу, которой нет в исполнителе» (общий носитель `tests/unit/carrier_code.py`).
CARRIER_CODE: Final = carrier_code.code_without_docstrings(CARRIER_SOURCE, CARRIER_TREE)

#: Начертание охраны `WHERE` — зафиксировано текстом скомпилированного оператора. Инвертированные
#: и неполные варианты живая база принимает молча и называет правку исполненной (прецедент
#: `ADR-098` п. 5: предикат сверяется текстом, а не перечнем признаков).
_GUARD_TEXT: Final = (
    "WHERE (instruments.updated_at IS NULL OR excluded.updated_at IS NOT NULL "
    "AND instruments.updated_at <= excluded.updated_at) AND "
    "(instruments.figi, instruments.ticker, instruments.class_code, instruments.name, "
    "instruments.instrument_type, instruments.exchange, instruments.real_exchange, "
    "instruments.currency, instruments.lot, instruments.min_price_increment, instruments.price, "
    "instruments.tradable, instruments.status, instruments.sector, instruments.country, "
    "instruments.liquidation, instruments.first_one_min_trading, "
    "instruments.is_in_default_portfolio, instruments.deleted_at, instruments.updated_at) "
    "IS DISTINCT FROM (excluded.figi, excluded.ticker, excluded.class_code, excluded.name, "
    "excluded.instrument_type, excluded.exchange, excluded.real_exchange, excluded.currency, "
    "excluded.lot, excluded.min_price_increment, excluded.price, excluded.tradable, "
    "excluded.status, excluded.sector, excluded.country, excluded.liquidation, "
    "excluded.first_one_min_trading, excluded.is_in_default_portfolio, excluded.deleted_at, "
    "excluded.updated_at)"
)

FULL_CARD: Final[dict[str, Any]] = {
    "uid": "9f0f8ac1-0000-4000-8000-000000000001",
    "figi": "BBG0047NGLJ0",
    "ticker": "LKOH",
    "class_code": "EQGD",
    "name": "LKOH",
    "instrument_type": "stock",
    "exchange": "MOEX",
    "real_exchange": "TQBR",
    "currency": "RUB",
    "lot": 1,
    "min_price_increment": Decimal("0.01"),
    "price": Decimal("7000.5"),
    "tradable": True,
    "status": "NORMAL_TRADING",
    "sector": "OIL",
    "country": "RU",
    "liquidation": "none",
    "first_one_min_trading": datetime(2015, 1, 1, tzinfo=UTC),
    "is_in_default_portfolio": True,
    "deleted_at": None,
    "confirmed_at": MOMENT,
}


def as_session(подмена: object) -> Session:
    """Подмена сеанса передаётся носителю как `Session`: тип держит границу, а не заглушку.

    `cast`, а не подавление типов комментарием: подавление добавилось бы в реестр подавлений
    проекта (`scripts/count_suppressions.py`, база 19, job `quality / suppress-growth`), а `cast`
    остаётся видимым утверждением в одном месте файла — тот же приём, что `as_session` в
    `tests/unit/test_history_jobs_store.py`.
    """
    return cast("Session", подмена)


def card_of(**changes: object) -> InstrumentCard:
    """Карточка слоя: эталонный набор плюс именованные отклонения, прошедшие конструктор."""
    values = dict(FULL_CARD)
    values.update(changes)
    return InstrumentCard(**values)


def card_bypass(**changes: object) -> InstrumentCard:
    """Карточка с полем, которого конструктор слоя не допустил бы.

    Проверки носителя обязаны быть достижимыми: он отвечает и за строки, вписанные ролью-владельцем
    схемы в обход приложения. Значение ставится `object.__setattr__` — приём ровно для этого случая,
    у законных карточек его нет.
    """
    card = card_of()
    for name, value in changes.items():
        object.__setattr__(card, name, value)
    return card


def record_of(card: InstrumentCard, **changes: object) -> SimpleNamespace:
    """Строка отношения в том виде, как её отдаёт `select(InstrumentRecord)`: набор атрибутов.

    Имена колонок берутся из `INSTRUMENT_CARD_TO_COLUMN`, поэтому подмена не может разойтись с
    носителем: второе соответствие «поле ↔ колонка» в файле проверок запрещено проверкой.
    """
    values: dict[str, Any] = {
        column: getattr(card, field) for field, column in carrier.INSTRUMENT_CARD_TO_COLUMN.items()
    }
    values.update(changes)
    return SimpleNamespace(**values)


class _OffsetlessZone(tzinfo):
    """Пояс, у которого смещения нет: `tzinfo` задан, а `utcoffset()` отвечает `None`.

    Наивный момент (`tzinfo is None`) носитель отвергает и без этой пробы; различие между
    «пояса нет вовсе» и «пояс есть, а смещения у него нет» даёт только такой пояс, а охрана
    знающего пояса обязана накрывать оба случая (`ADR-111`).
    """

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "БЕЗ_СМЕЩЕНИЯ"


class _OrigError(Exception):
    """Диагностика psycopg: код состояния, сообщение и имя ограничения — как у живого отказа."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(
            message_default=message, constraint_name=constraint, sqlstate=sqlstate
        )


def db_error(sqlstate: str, message: str, constraint: str = "") -> DatabaseError:
    return DatabaseError("insert into instruments", {}, _OrigError(sqlstate, message, constraint))


class _FakeResult:
    """Ответ вымышленного `execute`: строки оператора (`RETURNING`) и скаляр выборки."""

    def __init__(self, rows: tuple[object, ...] = (), scalar: object = None) -> None:
        self._rows = rows
        self._scalar = scalar

    def fetchall(self) -> tuple[object, ...]:
        return self._rows

    def one_or_none(self) -> object:
        return None if not self._rows else self._rows[0]

    def all(self) -> tuple[object, ...]:
        return self._rows

    def scalars(self) -> _FakeResult:
        return self

    def scalar(self) -> object:
        return self._scalar


class _FakeSession:
    """Сессия по скрипту ответов; записывает род каждого обращения и его SQL-текст.

    Ответ `scalars` в скрипте — либо `_FakeResult`, либо одиночная строка/`None`: носитель читает
    `scalars(...).one_or_none()`, и писать обёрку в каждой пробе незачем.
    """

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
        return self._next(kind, text)

    def scalars(self, statement: ClauseElement) -> _FakeResult:
        text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
        self.kinds.append("count" if "count(" in text.lower() else "select")
        self.texts.append(text)
        ответ = self._next("scalars", text)
        if isinstance(ответ, _FakeResult):
            return ответ
        return _FakeResult(() if ответ is None else (ответ,))

    def scalar(self, statement: ClauseElement) -> object:
        text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
        self.kinds.append("count")
        self.texts.append(text)
        answer = self._next("scalar", text)
        return answer.scalar() if isinstance(answer, _FakeResult) else answer

    def get(self, model: type, key: object) -> object:
        self.kinds.append("get")
        self.texts.append(f"get {key}")
        return self._next("get", f"get {key}")

    def _next(self, kind: str, text: str) -> object:
        if not self._responses:
            raise AssertionError(f"лишнее обращение слоя к базе ({kind}): {text[:120]}")
        ответ = self._responses.pop(0)
        if isinstance(ответ, BaseException):
            raise ответ
        return ответ

    def commit(self) -> None:
        raise AssertionError("носитель строк сам делает commit: решение за вызывающим слоем")

    def flush(self) -> None:
        raise AssertionError("носитель строк сам делает flush до перечитки")

    def rollback(self) -> None:
        raise AssertionError("носитель строк сам делает rollback: решение за вызывающим слоем")


def insert_texts(session: _FakeSession) -> list[str]:
    """Только вставляющие обращения: их тексты сверяются с правилами оператора."""
    return [
        text for kind, text in zip(session.kinds, session.texts, strict=True) if kind == "insert"
    ]


def guard_of(session: _FakeSession) -> str:
    """Хвост `WHERE` единственного оператора: правка, отсечённая `RETURNING`."""
    return insert_texts(session)[0].split(" WHERE ", 1)[1].split(" RETURNING ", 1)[0]


# --- реестры носителя -------------------------------------------------------------------------


def test_ключ_ряда_один_и_он_же_ключ_разрешения_конфликта() -> None:
    assert carrier.INSTRUMENT_KEY_COLUMNS == ("uid",)
    assert set(carrier.INSTRUMENT_KEY_COLUMNS).isdisjoint(carrier.INSTRUMENT_BODY_COLUMNS)


def test_тело_ряда_выведено_из_колонок_модели_а_не_переписано_руками() -> None:
    """Второго перечня колонок быть не может: иначе `SET` и сравнение тел разошлись бы с моделью."""
    from packages.storage.models import InstrumentRecord

    declared = tuple(column.name for column in InstrumentRecord.__table__.columns)
    эталон = tuple(name for name in declared if name not in carrier.INSTRUMENT_KEY_COLUMNS)
    assert эталон == carrier.INSTRUMENT_BODY_COLUMNS
    # `updated_at` — имя колонки, а поле слоя называется `confirmed_at`: соответствие держит один
    # перевод `INSTRUMENT_CARD_TO_COLUMN`.
    assert carrier.INSTRUMENT_CARD_TO_COLUMN["confirmed_at"] == "updated_at"
    assert "updated_at" in carrier.INSTRUMENT_BODY_COLUMNS


def test_счётчики_реестров_стоят_на_замере() -> None:
    assert len(carrier.INSTRUMENT_WRITE_REFUSALS) == 12
    assert len(carrier.INSTRUMENT_READ_REFUSALS) == 7
    assert len(carrier.INSTRUMENT_SETUP_REFUSALS) == 2
    assert len(carrier.INSTRUMENT_ALL_REFUSALS) == 16
    assert len(carrier.INSTRUMENT_WRITE_VERDICTS) == 3
    assert len(carrier.INSTRUMENT_KEPT_REASONS) == 3
    assert len(carrier.INSTRUMENT_CONSTRAINT_WORDS) >= 8
    assert carrier.NAME_MAX_CHARS == 200


def test_у_каждого_слова_есть_производящая_ветвь() -> None:
    """Слово перечня без ветви-производителя — обещание, которого нет (`ADR-105` п. 14 п. 10).

    Этим срезом сняты два таких слова: общее «нарушение охраны» (у каждого знакомого ограничения
    своё слово из `INSTRUMENT_CONSTRAINT_WORDS`, а общее стирало бы различие между пустым `uid`
    и дубликатом `id`) и «ряд исчез между оператором и перечиткой» (перечитки после оператора
    здесь нет: итог докладывает `RETURNING`, а пропажа ряда была бы отказом другой половины).
    """
    assert (
        carrier_code.words_without_producers(
            carrier,
            CARRIER_CODE,
            префикс="INSTRUMENT_",
            перечни=(
                carrier.INSTRUMENT_WRITE_REFUSALS,
                carrier.INSTRUMENT_READ_REFUSALS,
                carrier.INSTRUMENT_SETUP_REFUSALS,
                carrier.INSTRUMENT_DB_REFUSALS,
                carrier.INSTRUMENT_ALL_REFUSALS,
            ),
            отображения_охран=(carrier.INSTRUMENT_CONSTRAINT_WORDS,),
        )
        == []
    )


def test_слова_двух_носителей_не_пересекаются() -> None:
    """Два носителя называют отказы своими словами: общий префикс различим, пересечения нет."""
    from packages.storage import instrument_snapshot_store as history

    assert not set(carrier.INSTRUMENT_ALL_REFUSALS) & set(history.SNAPSHOT_ALL_REFUSALS)
    assert set(carrier.INSTRUMENT_ALL_REFUSALS) == set(
        carrier.INSTRUMENT_WRITE_REFUSALS
        + carrier.INSTRUMENT_READ_REFUSALS
        + carrier.INSTRUMENT_SETUP_REFUSALS
    )
    assert len(carrier.INSTRUMENT_ALL_REFUSALS) == len(
        carrier.INSTRUMENT_WRITE_REFUSALS
        + carrier.INSTRUMENT_READ_REFUSALS
        + carrier.INSTRUMENT_SETUP_REFUSALS
    ) - len(
        {
            carrier.INSTRUMENT_STATUS_UNKNOWN,
            carrier.INSTRUMENT_MOMENT_NOT_AWARE,
            carrier.INSTRUMENT_VALUE_TYPE_UNKNOWN,
            carrier.INSTRUMENT_KEY_MISMATCH,
            carrier.INSTRUMENT_CARD_REFUSAL,
        }
    )


def test_родственные_слова_чтения_и_записи_называют_одну_природу() -> None:
    """Второго словаря о том же свойстве слой не заводит (`ADR-071` п. 4)."""
    shared = {
        carrier.INSTRUMENT_STATUS_UNKNOWN,
        carrier.INSTRUMENT_MOMENT_NOT_AWARE,
        carrier.INSTRUMENT_VALUE_TYPE_UNKNOWN,
        carrier.INSTRUMENT_KEY_MISMATCH,
        carrier.INSTRUMENT_CARD_REFUSAL,
    }
    assert shared <= set(carrier.INSTRUMENT_WRITE_REFUSALS)
    assert shared <= set(carrier.INSTRUMENT_READ_REFUSALS)
    # половина чтения не изобретает своих слов о ряде: у неё своё — только про аргумент вызова
    assert set(carrier.INSTRUMENT_READ_REFUSALS) - set(carrier.INSTRUMENT_WRITE_REFUSALS) == {
        carrier.INSTRUMENT_ARG_UID_BLANK,
        carrier.INSTRUMENT_READ_COUNT_DIVERGED,
    }


# --- форма оператора --------------------------------------------------------------------------


def test_оператор_один_на_ряд_и_называет_конфликт_по_ключу() -> None:
    session = _FakeSession([record_of(card_of()), _FakeResult(())])
    carrier.write_instrument_card(as_session(session), card_of())
    inserts = insert_texts(session)
    assert len(inserts) == 1
    text = inserts[0]
    assert "ON CONFLICT (uid) DO UPDATE SET" in text
    assert text.startswith("INSERT INTO instruments")
    assert text.count("INSERT INTO instruments") == 1


def test_сет_трогает_ровно_колонки_тела_и_не_трогает_ключ() -> None:
    session = _FakeSession([record_of(card_of()), _FakeResult(())])
    carrier.write_instrument_card(as_session(session), card_of())
    assignments = insert_texts(session)[0].split("DO UPDATE SET ", 1)[1].split(" WHERE ", 1)[0]
    written = tuple(part.split(" = ", 1)[0].strip() for part in assignments.split(", "))
    assert written == carrier.INSTRUMENT_BODY_COLUMNS
    assert "uid =" not in assignments
    assert all(f"{name} = excluded.{name}" in assignments for name in written)


def test_охрана_правила_сверяется_текстом_целиком() -> None:
    """Начертание `WHERE` зафиксировано целиком, а не перечнем признаков."""
    session = _FakeSession([record_of(card_of()), _FakeResult(())])
    carrier.write_instrument_card(as_session(session), card_of())
    assert "WHERE " + guard_of(session) == _GUARD_TEXT


def test_охрана_не_позволяет_стереть_подтверждение_и_считает_только_различие_тел() -> None:
    """Два утверждения охраны читаются из её текста по отдельности."""
    session = _FakeSession([record_of(card_of()), _FakeResult(())])
    carrier.write_instrument_card(as_session(session), card_of())
    guard = guard_of(session)
    assert "instruments.updated_at IS NULL" in guard
    assert (
        "excluded.updated_at IS NOT NULL AND instruments.updated_at <= excluded.updated_at" in guard
    )
    assert "IS DISTINCT FROM" in guard
    # «доставленный ряд без подтверждения перекрывает подтверждённый» — единственная отсекаемая
    # комбинация, и она отсекается связкой `AND` внутри первой скобки, а не ` OR `.
    assert "excluded.updated_at IS NULL" not in guard


def test_счёт_ведётся_по_возвращённым_строкам_а_оператор_возвращает_тело() -> None:
    """`RETURNING` добавляет исполнитель: колонки — ровно колонки тела, порядок тот же."""
    session = _FakeSession([record_of(card_of()), _FakeResult(())])
    carrier.write_instrument_card(as_session(session), card_of())
    текст = insert_texts(session)[0]
    tail = текст.split("RETURNING ", 1)[1]
    columns = tuple(part.strip().removeprefix("instruments.") for part in tail.split(", "))
    assert columns == carrier.INSTRUMENT_BODY_COLUMNS
    # счёт ведётся по числу возвращённых строк: `.rowcount` в исполняющем коде не участвует
    assert ".rowcount" not in CARRIER_SOURCE


# --- проверка ряда до базы --------------------------------------------------------------------


def test_законная_карточка_проходит_проверку_без_обращения_к_базе() -> None:
    session = _FakeSession([])
    carrier.check_card(card_of())
    assert session.kinds == []


@pytest.mark.parametrize("uid", ["", "   ", None, 7])
def test_пустой_или_нестроковый_уид_называется_словом_до_базы(uid: object) -> None:
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card_bypass(uid=uid))
    assert str(поймано.value).startswith(carrier.INSTRUMENT_UID_BLANK)


def test_уид_длиннее_потолка_называется_словом() -> None:
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card_bypass(uid="x" * (carrier.NAME_MAX_CHARS + 1)))
    assert str(поймано.value).startswith(carrier.INSTRUMENT_UID_TOO_LONG)


@pytest.mark.parametrize("field", ["name", "figi", "ticker", "sector", "country", "class_code"])
def test_текст_длиннее_потолка_называется_словом_и_полем(field: str) -> None:
    """`text` в базе потолком не ограничен — границу держит слой, и она называет поле."""
    card = card_of(**{field: "y" * (carrier.NAME_MAX_CHARS + 1)})
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card)
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_TEXT_TOO_LONG)
    assert field in text


def test_границы_потолков_длин_мерятся_на_самой_границе() -> None:
    """Потолок `uid` и потолок текста различают ровно перелёт: `>=` красит пробу.

    Прежние пробы подавали значение сильно длиннее потолка, поэтому подмена `>` на `>=`
    (ряды `K007` и `K013` матрицы подмен) проходила молча: и при `>`, и при `>=` отказ
    случался. Теперь эталон — само предельное значение, и оно обязано быть законным.
    """
    потолок = carrier.NAME_MAX_CHARS
    carrier.check_card(card_bypass(uid="y" * потолок))
    with pytest.raises(carrier.InstrumentDataError) as уид:
        carrier.check_card(card_bypass(uid="y" * (потолок + 1)))
    assert str(уид.value).startswith(carrier.INSTRUMENT_UID_TOO_LONG)
    assert f"{потолок + 1} знаков" in str(уид.value)

    carrier.check_card(card_of(name="z" * потолок))
    with pytest.raises(carrier.InstrumentDataError) as текст:
        carrier.check_card(card_of(name="z" * (потолок + 1)))
    assert str(текст.value).startswith(carrier.INSTRUMENT_TEXT_TOO_LONG)
    assert f"{потолок + 1} знаков при потолке {потолок}" in str(текст.value)


def test_пустая_строка_поля_формы_text_отказывается_конструктором_а_не_носителем() -> None:
    """Второго детектора пустой строки слой не заводит (`ADR-100` п. 3)."""
    with pytest.raises(CatalogDataError):
        card_of(name="")


def test_пустой_статус_отказывается_конструктором_слоя() -> None:
    """`§4.3` оставляет `status` без `not null`, но пустая строка — не значение домена."""
    with pytest.raises(CatalogDataError):
        card_of(status="")


@pytest.mark.parametrize("status", ["NOT_A_STATUS", "TRADING GUESS", "NORMAL_TRADEING"])
def test_неизвестный_статус_ряда_называется_словом_и_доменом(status: str) -> None:
    card = card_of(status=status)
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card)
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_STATUS_UNKNOWN)
    assert "STATUS_TOKENS" in text


def test_статусы_из_домена_проходят_проверку() -> None:
    from packages.instrument_catalog.trading_status import STATUS_TOKENS

    for status in STATUS_TOKENS:
        carrier.check_card(card_of(status=status))


@pytest.mark.parametrize("field", ["confirmed_at", "deleted_at", "first_one_min_trading"])
def test_наивный_момент_называется_словом_и_полем(field: str) -> None:
    """Конструктор слоя такой момент отвергает сам, поэтому карточка собрана в обход него."""
    наивный = datetime.fromisoformat("2026-12-16T12:00:00")  # пояса нет намеренно
    with pytest.raises(CatalogDataError):
        card_of(**{field: наивный})
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card_bypass(**{field: наивный}))
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_MOMENT_NOT_AWARE)
    assert field in text


def test_пояс_без_смещения_в_моментной_колонке_называется_наивным() -> None:
    """Охрана пояса обязана видеть и «пояса нет», и «пояс есть, смещения нет».

    Ряд `LCARD005` матрицы подмен связок: `value.tzinfo is None or value.utcoffset() is None`
    во `_require_moment`, перевёрнутая в `and`, перестаёт отвергать момент с `tzinfo`, у
    которого `utcoffset()` отвечает `None`. Прежний набор подавал наивный момент, который
    отвергали обе формы связки, поэтому юнит-половина ряда оставалась зелёной (`ADR-111`).
    """
    for поле in ("confirmed_at", "deleted_at", "first_one_min_trading"):
        with pytest.raises(InstrumentDataError) as поймано:
            carrier.check_card(
                card_bypass(**{поле: datetime(2026, 12, 16, 12, 0, tzinfo=_OffsetlessZone())})
            )
        assert str(поймано.value).startswith(carrier.INSTRUMENT_MOMENT_NOT_AWARE), поле
        assert поле in str(поймано.value), поле


def test_незнакомое_имя_охраны_из_диагноза_печатают_в_отказе() -> None:
    """Имя ограничения из `diag.constraint_name` обязано дойти до текста отказа.

        Два ряда матрицы связок: `LCARD002` — `str(getattr(diag, "constraint_name", "") or "")`
        (переворот в `and` оставляет имя пустым, а запасный поиск по тексту его не находит, ибо
        имя свежей охраны схемы вне `INSTRUMENT_CONSTRAINT_WORDS`), и `LCARD003а` —
    `{constraint or 'не названа'}` внутри f-строки (переворот в `and` печатает «не названа»
        вместо названного имени). Прежняя проба подавала имя, которое стояло и в сообщении
        драйвера, поэтому второй счёт (поиск по тексту) её прикрывал (`ADR-111`).
    """
    session = _FakeSession(
        [
            record_of(card_of()),
            db_error("23514", "нарушение свежей охраны схемы", "ck_instrument_probe_later"),
        ]
    )
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), card_of())
    текст = str(поймано.value)
    assert текст.startswith(carrier.INSTRUMENT_CONSTRAINT_UNRECOGNIZED)
    assert "ck_instrument_probe_later" in текст
    assert "не названа" not in текст


@pytest.mark.parametrize("field", ["confirmed_at", "deleted_at", "first_one_min_trading"])
def test_не_момент_в_моментной_колонке_называется_словом_типа(field: str) -> None:
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card_bypass(**{field: "2026-12-16T12:00:00+00:00"}))
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_VALUE_TYPE_UNKNOWN)
    assert field in text


@pytest.mark.parametrize("field", ["lot", "min_price_increment", "price"])
@pytest.mark.parametrize("value", [7000.5, True])
def test_вещественное_или_флаг_в_числовой_колонке_отказывается(field: str, value: object) -> None:
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card_bypass(**{field: value}))
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_VALUE_TYPE_UNKNOWN)
    assert field in text


def test_бесконечное_десятичное_отказывается_словом() -> None:
    """Конструктор пропускает `Infinity` как положительное — слой обязан поймать его сам."""
    card_of(price=Decimal("Infinity"))
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.check_card(card_of(price=Decimal("Infinity")))
    assert str(поймано.value).startswith(carrier.INSTRUMENT_VALUE_TYPE_UNKNOWN)


def test_пустое_подтверждение_не_отказывается_записью_но_не_стирает_хранимое() -> None:
    """`§4.3` оставляет `updated_at` без `not null`; запрет другой стороны — в охране оператора."""
    carrier.check_card(card_of(confirmed_at=None))
    session = _FakeSession([record_of(card_of(confirmed_at=MOMENT)), _FakeResult(())])
    доклад = carrier.write_instrument_card(as_session(session), card_of(confirmed_at=None))
    assert доклад.verdict == carrier.INSTRUMENT_KEPT
    assert доклад.reason == carrier.INSTRUMENT_KEPT_CONFIRMATION_ERASE
    assert доклад.touched == 0


# --- вердикты записи --------------------------------------------------------------------------


def test_ряда_не_было_оператор_вернул_строку_это_вставка() -> None:
    delivered = card_of(price=Decimal("7001.0"))
    session = _FakeSession([None, _FakeResult((record_of(delivered),))])
    доклад = carrier.write_instrument_card(as_session(session), delivered)
    assert доклад.verdict == carrier.INSTRUMENT_INSERTED
    assert доклад.reason == ""
    assert доклад.touched == 1
    assert session.kinds == ["select", "insert"]


def test_повтор_равного_ряда_не_трогает_строку_и_называет_причину() -> None:
    card = card_of()
    session = _FakeSession([record_of(card), _FakeResult(())])
    доклад = carrier.write_instrument_card(as_session(session), card)
    assert доклад.verdict == carrier.INSTRUMENT_KEPT
    assert доклад.reason == carrier.INSTRUMENT_KEPT_EQUAL_BODY
    assert доклад.touched == 0


def test_подтверждение_свежее_хранимого_ряд_обновляется() -> None:
    delivered = card_of(confirmed_at=LATER, price=Decimal("7001.0"))
    session = _FakeSession([record_of(card_of()), _FakeResult((record_of(delivered),))])
    доклад = carrier.write_instrument_card(as_session(session), delivered)
    assert доклад.verdict == carrier.INSTRUMENT_REPLACED
    assert доклад.reason == ""
    assert доклад.touched == 1


def test_равное_подтверждение_тоже_обновляет_если_тело_различается() -> None:
    """Граница `<=`: хранимое подтверждение равняется доставленному, и правка законна."""
    delivered = card_of(price=Decimal("7001.0"))
    session = _FakeSession([record_of(card_of()), _FakeResult((record_of(delivered),))])
    доклад = carrier.write_instrument_card(as_session(session), delivered)
    assert доклад.verdict == carrier.INSTRUMENT_REPLACED


def test_оператор_докладывает_правку_при_равном_теле_это_расхождение_счётов() -> None:
    card = card_of()
    session = _FakeSession([record_of(card), _FakeResult((record_of(card),))])
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), card)
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_WRITE_COUNT_DIVERGED)
    assert "равном теле" in text


def test_вставка_без_возвращённой_строки_называется_словом_счётов() -> None:
    session = _FakeSession([None, _FakeResult(())])
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), card_of())
    assert str(поймано.value).startswith(carrier.INSTRUMENT_WRITE_COUNT_DIVERGED)


def test_две_строки_от_оператора_называются_словом_счётов() -> None:
    delivered = card_of(price=Decimal("7001.0"))
    session = _FakeSession(
        [record_of(card_of()), _FakeResult((record_of(delivered), record_of(delivered)))]
    )
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), delivered)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_WRITE_COUNT_DIVERGED)


def test_вставка_не_вернула_строку_и_вставка_двумя_строками_называются_разно() -> None:
    """Две ветви «ряд не вставлен» различимы текстом, а не только общим словом.

    Прежняя проба на пустом ответе оператора проходила и при снятом отказе «вставка не
    вернула строку»: следующим условием стояло `touched != 1` с тем же словом
    `INSTRUMENT_WRITE_COUNT_DIVERGED` (ряды `R014`/`R015` матрицы подмен). Поэтому проба
    читает причину, а ветвь «rowcount=N» заведена отдельной пробой на вставке двумя строками.
    """
    session = _FakeSession([None, _FakeResult(())])
    with pytest.raises(carrier.InstrumentDataError) as пусто:
        carrier.write_instrument_card(as_session(session), card_of())
    assert str(пусто.value).startswith(carrier.INSTRUMENT_WRITE_COUNT_DIVERGED)
    assert "не вернула строку" in str(пусто.value)

    delivered = card_of(price=Decimal("7001.0"))
    дубль_ряда = (record_of(delivered), record_of(delivered))
    второй = _FakeSession([None, _FakeResult(дубль_ряда)])
    with pytest.raises(carrier.InstrumentDataError) as две_строки:
        carrier.write_instrument_card(as_session(второй), delivered)
    текст = str(две_строки.value)
    assert текст.startswith(carrier.INSTRUMENT_WRITE_COUNT_DIVERGED)
    assert "rowcount=2" in текст


def test_причины_не_трогали_достижимы_отдельно() -> None:
    """Три причины замкнутого перечня достигаются тремя разными рядами, а не одной ветвью."""
    хранимое = record_of(card_of(confirmed_at=MOMENT))
    стирается = carrier.write_instrument_card(
        as_session(_FakeSession([хранимое, _FakeResult(())])), card_of(confirmed_at=None)
    )
    assert стирается.reason == carrier.INSTRUMENT_KEPT_CONFIRMATION_ERASE

    старое = record_of(card_of(confirmed_at=MOMENT))
    старее = carrier.write_instrument_card(
        as_session(_FakeSession([старое, _FakeResult(())])), card_of(confirmed_at=EARLIER)
    )
    assert старее.reason == carrier.INSTRUMENT_KEPT_STALE_CONFIRMATION

    равное = record_of(card_of(confirmed_at=EARLIER))
    равный = carrier.write_instrument_card(
        as_session(_FakeSession([равное, _FakeResult(())])), card_of(confirmed_at=MOMENT)
    )
    assert равный.reason == carrier.INSTRUMENT_KEPT_EQUAL_BODY
    assert {стирается.reason, старее.reason, равный.reason} == set(carrier.INSTRUMENT_KEPT_REASONS)


def test_причина_стирания_сильнее_причины_старости() -> None:
    """Порядок проверок значим: ряд и стар, и без подтверждения — причина «стирание»."""
    хранимое = record_of(card_of(confirmed_at=MOMENT))
    доклад = carrier.write_instrument_card(
        as_session(_FakeSession([хранимое, _FakeResult(())])), card_of(confirmed_at=None)
    )
    assert доклад.reason == carrier.INSTRUMENT_KEPT_CONFIRMATION_ERASE
    assert доклад.uid == card_of().uid


# --- разбор отказа базы -----------------------------------------------------------------------


def test_знакомые_охраны_называются_своими_словами() -> None:
    """Имена охран выводятся из перечня непустых колонок модели, а не переписаны здесь."""
    from packages.storage.models import INSTRUMENT_NOT_BLANK_COLUMNS

    assert INSTRUMENT_NOT_BLANK_COLUMNS
    случаи = {
        "pk_instruments": carrier.INSTRUMENT_KEY_MISMATCH,
        "ck_instruments_uid_not_blank": carrier.INSTRUMENT_UID_BLANK,
        "ck_instruments_lot_positive": carrier.INSTRUMENT_VALUE_TYPE_UNKNOWN,
        "ck_instruments_min_price_increment_positive": carrier.INSTRUMENT_VALUE_TYPE_UNKNOWN,
        **{
            f"ck_instruments_{column}_not_blank": carrier.INSTRUMENT_TEXT_BLANK
            for column in INSTRUMENT_NOT_BLANK_COLUMNS
            if column != "uid"
        },
    }
    assert len(случаи) >= 8
    for name, word in случаи.items():
        session = _FakeSession([record_of(card_of()), db_error("23514", f"violates {name}", name)])
        with pytest.raises(InstrumentDataError) as поймано:
            carrier.write_instrument_card(as_session(session), card_of())
        text = str(поймано.value)
        assert text.startswith(word)
        assert name in text
        assert "23514" in text


def test_охраны_модели_обязаны_быть_в_словаре_носителя() -> None:
    """Второго перечня имён нет: словарь построен из охран модели — каждая именованная охрана здесь."""
    from sqlalchemy import Table

    from packages.storage.models import InstrumentRecord

    таблица = cast("Table", InstrumentRecord.__table__)
    names: list[str] = []
    for constraint in таблица.constraints:
        имя_охраны = getattr(constraint, "name", None)
        if isinstance(имя_охраны, str):
            names.append(имя_охраны)
    assert set(names) <= set(carrier.INSTRUMENT_CONSTRAINT_WORDS)
    assert "pk_instruments" in names
    assert len(names) >= 8


def test_незнакомая_охрана_при_коде_check_называется_отдельным_словом() -> None:
    session = _FakeSession(
        [
            record_of(card_of()),
            db_error("23514", "violates ck_instruments_future", "ck_instruments_future"),
        ]
    )
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), card_of())
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_CONSTRAINT_UNRECOGNIZED)
    assert "ck_instruments_future" in text


def test_имя_охраны_читается_из_текста_если_диагностика_её_не_дала() -> None:
    """Запасной счёт: имя ограничения приходит и в `diag`, и в сообщении об ошибке."""
    session = _FakeSession(
        [record_of(card_of()), db_error("23505", "pk_instruments duplicate key")]
    )
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), card_of())
    assert str(поймано.value).startswith(carrier.INSTRUMENT_KEY_MISMATCH)


def test_прочий_отказ_базы_называется_третьим_словом_и_хранит_текст() -> None:
    session = _FakeSession(
        [record_of(card_of()), db_error("42501", "must be owner of table instruments")]
    )
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), card_of())
    text = str(поймано.value)
    assert text.startswith(carrier.INSTRUMENT_WRITE_FAILED)
    assert "must be owner of table instruments" in text


def test_отказ_базы_не_теряет_текст_диагностики() -> None:
    session = _FakeSession(
        [
            record_of(card_of()),
            db_error("23514", "value too long for column currency", "ck_instruments_currency_len"),
        ]
    )
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.write_instrument_card(as_session(session), card_of())
    assert "value too long for column currency" in str(поймано.value)


# --- читающая половина ------------------------------------------------------------------------


def test_карточки_нет_отвечает_пустотой_а_не_отказом() -> None:
    session = _FakeSession([None])
    assert carrier.read_instrument_card(as_session(session), card_of().uid) is None
    assert session.kinds == ["select"]


@pytest.mark.parametrize("uid", ["", "  ", None, 3])
def test_пустой_или_нестроковый_аргумент_чтения_отказывается(uid: object) -> None:
    """Пустой `uid` на чтении — ошибочное обращение к слою, а не дефект хранимых данных."""
    with pytest.raises(InstrumentSetupError) as поймано:
        carrier.read_instrument_card(as_session(_FakeSession([])), uid)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_ARG_UID_BLANK)


def test_прочитанный_ряд_обязан_отвечать_на_тот_же_уид() -> None:
    session = _FakeSession([record_of(card_of(uid="other"))])
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.read_instrument_card(as_session(session), card_of().uid)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_KEY_MISMATCH)


def test_ряд_с_чужим_статусом_называется_отказом_чтения_а_не_допуском() -> None:
    """«Ряд есть» неотлично от «ряд применим»: статус могла вписать роль-владелец схемы."""
    session = _FakeSession([record_of(card_of(status="NOT_A_STATUS"))])
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.read_instrument_card(as_session(session), card_of().uid)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_STATUS_UNKNOWN)


def test_ряд_неприменимый_как_карточка_называется_словом_карточки() -> None:
    """Отказ конструктора слоя превращается в слово носителя: «ряда нет» неотлично от «неприменим»."""
    session = _FakeSession([record_of(card_of(), name="")])
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.read_instrument_card(as_session(session), card_of().uid)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_CARD_REFUSAL)


def test_ряд_с_наивным_моментом_тоже_называется_словом_карточки() -> None:
    """Карточку строит конструктор слоя, и его отказ не выходит наружу голым."""
    session = _FakeSession(
        [record_of(card_of(), updated_at=datetime.fromisoformat("2026-12-16T12:00:00"))]
    )
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.read_instrument_card(as_session(session), card_of().uid)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_CARD_REFUSAL)


def test_перечень_читается_одним_обращением_и_сверятся_два_счёта() -> None:
    first, second = card_of(uid="A"), card_of(uid="B")
    session = _FakeSession([_FakeResult((record_of(first), record_of(second))), _FakeResult((), 2)])
    доклад = carrier.read_instrument_cards(as_session(session), ["A", "B"])
    assert [card.uid for card in доклад.cards] == ["A", "B"]
    assert доклад.counted == 2
    assert session.kinds == ["select", "count"]
    assert session.texts[0].count(" FROM instruments") == 1  # построчных обращений нет


def test_список_и_счётчик_обязаны_сойтись_числом() -> None:
    session = _FakeSession([_FakeResult((record_of(card_of(uid="A")),)), _FakeResult((), 3)])
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.read_instrument_cards(as_session(session), ["A", "B", "C"])
    assert str(поймано.value).startswith(carrier.INSTRUMENT_READ_COUNT_DIVERGED)


def test_пустой_перечень_аргументов_отказывается_родом_ошибочного_обращения() -> None:
    with pytest.raises(InstrumentSetupError) as поймано:
        carrier.read_instrument_cards(as_session(_FakeSession([])), [])
    assert str(поймано.value).startswith(carrier.INSTRUMENT_ARG_UIDS_EMPTY)


def test_прочитанный_ряд_вне_запрошенного_перечня_называется_словом_ключа() -> None:
    session = _FakeSession([_FakeResult((record_of(card_of(uid="C")),)), _FakeResult((), 1)])
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.read_instrument_cards(as_session(session), ["A", "B"])
    assert str(поймано.value).startswith(carrier.INSTRUMENT_KEY_MISMATCH)


def test_пустой_элемент_перечня_отказывается_до_обращения_к_базе() -> None:
    session = _FakeSession([])
    with pytest.raises(InstrumentSetupError) as поймано:
        carrier.read_instrument_cards(as_session(session), ["A", ""])
    assert str(поймано.value).startswith(carrier.INSTRUMENT_ARG_UID_BLANK)
    assert session.kinds == []


def test_счёт_идёт_по_тому_же_предикату_что_и_строки() -> None:
    session = _FakeSession([_FakeResult(()), _FakeResult((), 0)])
    доклад = carrier.read_instrument_cards(as_session(session), ["A", "B"])
    assert доклад.cards == ()
    assert доклад.counted == 0
    где_select = session.texts[0].split("WHERE ", 1)[1].split(" ORDER BY", 1)[0]
    где_count = session.texts[1].split("WHERE ", 1)[1]
    assert где_select == где_count


def test_число_рядов_каталога_одним_обращением_а_пустой_ответ_это_ноль() -> None:
    session = _FakeSession([_FakeResult((), 7)])
    assert carrier.count_instrument_cards(as_session(session)) == 7
    assert session.kinds == ["count"]
    assert carrier.count_instrument_cards(as_session(_FakeSession([_FakeResult((), None)]))) == 0


# --- форма отчёта -----------------------------------------------------------------------------


def test_отчёт_ряда_отвергает_вердикт_вне_перечня() -> None:
    with pytest.raises(InstrumentSetupError) as поймано:
        carrier.InstrumentWriteReport(uid="A", verdict="UPDATED", reason="", touched=1)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_REPORT_SHAPE)


def test_отчёт_ряда_требует_причину_у_вердикта_не_трогали() -> None:
    with pytest.raises(InstrumentSetupError) as поймано:
        carrier.InstrumentWriteReport(
            uid="A", verdict=carrier.INSTRUMENT_KEPT, reason="", touched=0
        )
    assert str(поймано.value).startswith(carrier.INSTRUMENT_REPORT_SHAPE)


def test_отчёт_ряда_отвергает_причину_у_иного_вердикта() -> None:
    with pytest.raises(InstrumentSetupError) as поймано:
        carrier.InstrumentWriteReport(
            uid="A",
            verdict=carrier.INSTRUMENT_INSERTED,
            reason=carrier.INSTRUMENT_KEPT_EQUAL_BODY,
            touched=1,
        )
    assert str(поймано.value).startswith(carrier.INSTRUMENT_REPORT_SHAPE)


def test_отчёт_ряда_отвергает_причину_вне_перечня() -> None:
    with pytest.raises(InstrumentSetupError) as поймано:
        carrier.InstrumentWriteReport(
            uid="A", verdict=carrier.INSTRUMENT_KEPT, reason="BECAUSE", touched=0
        )
    assert str(поймано.value).startswith(carrier.INSTRUMENT_REPORT_SHAPE)


def test_законные_отчёты_ряда_строятся() -> None:
    assert (
        carrier.InstrumentWriteReport(
            uid="A",
            verdict=carrier.INSTRUMENT_KEPT,
            reason=carrier.INSTRUMENT_KEPT_STALE_CONFIRMATION,
            touched=0,
        ).touched
        == 0
    )
    assert (
        carrier.InstrumentWriteReport(
            uid="A", verdict=carrier.INSTRUMENT_REPLACED, reason="", touched=1
        ).verdict
        == carrier.INSTRUMENT_REPLACED
    )


def test_отчёт_чтения_отвергает_расхождение_счётов_при_построении() -> None:
    with pytest.raises(InstrumentDataError) as поймано:
        carrier.InstrumentReadReport(cards=(card_of(),), counted=2)
    assert str(поймано.value).startswith(carrier.INSTRUMENT_READ_COUNT_DIVERGED)


# --- границы слоя: транзакт, DDL, второй перечень ---------------------------------------------


def test_носитель_не_управляет_транзактом() -> None:
    session = _FakeSession([None, _FakeResult((record_of(card_of()),))])
    carrier.write_instrument_card(as_session(session), card_of())
    assert session.kinds == ["select", "insert"]  # commit/flush/rollback красили бы проверку


def test_носитель_не_делает_ddl_и_не_удаляет_ряды() -> None:
    """`instruments` — не журнал: снятие ряда у роли приложения есть, а у носителя его нет."""
    вызовы = {
        getattr(node.func, "attr", None)
        for node in ast.walk(CARRIER_TREE)
        if isinstance(node, ast.Call)
    }
    assert "delete" not in вызовы
    for запрещённое in (
        "DROP TABLE",
        "ALTER TABLE",
        "CREATE TABLE",
        "CREATE INDEX",
        "TRUNCATE ",
        "op.execute",
    ):
        assert запрещённое not in CARRIER_SOURCE


def test_имена_охран_выведены_из_модели_а_не_переписаны_литералами() -> None:
    assert "INSTRUMENT_NOT_BLANK_COLUMNS" in CARRIER_SOURCE
    for поле in ("password", "token_hash", "code_hash", "secret_enc"):
        assert поле not in CARRIER_SOURCE


def test_носитель_не_берёт_время_сейчас_и_не_обращается_к_брокеру() -> None:
    for запрещённое in ("utcnow", "datetime.now(", "broker_gateway", "httpx", "requests"):
        assert запрещённое not in CARRIER_SOURCE


def test_носитель_не_классифицирует_статус_а_только_сверяет_домен() -> None:
    """Классификация статуса — слой `ADR-100`, а не носитель: здесь только проверка домена."""
    assert "STATUS_CLASS_BY_TOKEN" not in CARRIER_SOURCE
    assert "STATUS_TOKENS" in CARRIER_SOURCE
    assert set(carrier.INSTRUMENT_CONSTRAINT_WORDS.values()) <= set(carrier.INSTRUMENT_ALL_REFUSALS)


def test_поля_слоя_переводятся_в_колонки_одним_словарём() -> None:
    """Каждое поле карточки имеет колонку; соответствия держит один перевод (`ADR-107` п. 4)."""
    from packages.instrument_catalog.card import CARD_TZ43_TO_FIELD

    assert set(carrier.INSTRUMENT_CARD_TO_COLUMN) == set(CARD_FIELDS)
    assert CARD_TZ43_TO_FIELD["updated_at"] == "confirmed_at"
    assert "liquidation" in carrier.INSTRUMENT_CARD_TO_COLUMN
    # колонка перевода обязана существовать в модели: иначе `VALUES` и `SET` ссылались бы на то,
    # чего в ревизии `0015` нет
    from packages.storage.models import InstrumentRecord

    columns = {column.name for column in InstrumentRecord.__table__.columns}
    assert set(carrier.INSTRUMENT_CARD_TO_COLUMN.values()) <= columns
    assert columns <= set(carrier.INSTRUMENT_CARD_TO_COLUMN.values()) | set(
        carrier.INSTRUMENT_KEY_COLUMNS
    )


def test_каждое_слово_носителя_стоит_в_закрытом_перечне() -> None:
    """Находка оффлайновой половины: слово `INSTRUMENT_TEXT_BLANK` выставлялось ветвью разбора
    охраны, но в закрытый перечень не входило — молчание перечня означало бы «такого слова нет»
    при живом отказе базы."""
    слова = {
        значение
        for имя, значение in vars(carrier).items()
        if имя.isupper() and isinstance(значение, str) and значение.startswith("INSTRUMENT_")
    }
    закрытые = (
        set(carrier.INSTRUMENT_ALL_REFUSALS)
        | set(carrier.INSTRUMENT_WRITE_VERDICTS)
        | set(carrier.INSTRUMENT_KEPT_REASONS)
    )
    assert слова <= закрытые, sorted(слова - закрытые)
