"""Носитель строк `instrument_snapshots` — оффлайновая половина: конверт, снимок, окно.

Срез `R2` задачи `T-203` (`ADR-107` п. 6, п. 8). База подставная: проверяется **форма документа**,
**решение слоя** и **слова отказа**, а не поведение PostgreSQL — живую половину держит
`tests/integration/test_instrument_catalog_db.py` в job'е `миграции`.

Что держат эти проверки:

- содержимое строки — закрытый конверт `instrument-snapshot/1`: ровно три ключа верхнего уровня,
  ключи `card` — ровно `CARD_FIELDS`; `jsonb` принимает любой JSON, поэтому форму замыкает слой;
- политика значений — **общая**: документ проверяется тем же предикатом, что `audit_log` и
  `web_audit_outbox` (`packages/identity/audit.py::validate_details`), и своего перечня
  запрещённых ключей здесь нет (`ADR-028` п. 2, `ADR-048` п. 4);
- моменты пишутся ISO-текстом со знающим поясом, денежные значения — строкой `Decimal`
  (`REQ-storage-02`), целые — целым, флаги — флагом;
- половина чтения называет те же слова, что половина записи: строку могла вставить роль-владелец
  схемы, и «база приняла» неотлично от «строка применима» (прецедент `ADR-105` п. 10);
- вердикт ровно один — дописали: «заменено» и «оставлено» у append-only отношения не существует,
  попытка их изобрести означала бы, что носитель умеет править прошлое;
- три наблюдения сходятся: оператор тронул ровно одну строку, перечитка по выданному `id` нашла
  строку, перечитанный ряд называет те же `uid`, `captured_at` и `payload`;
- окно истории — полуоткрытый интервал, непустой по длительности и не перевёрнутый, с
  разрешающей колонкой порядка; усечение окна называется отказом, а не молчаливой подрезкой;
- повторный снимок того же часа — вторая строка: у пары нет ограничения уникальности, и счётчик
  этого часа обязан читаться отдельно;
- транзактом носитель не управляет, `DELETE`/`UPDATE`/DDL не исполняет, цепочку хэшей не поднимает.
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta, tzinfo
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final, cast
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ClauseElement

from packages.instrument_catalog.card import CARD_FIELDS, InstrumentCard
from packages.storage import instrument_snapshot_store as history
from packages.storage.instrument_snapshot_store import (
    InstrumentSnapshotDataError,
    InstrumentSnapshotSetupError,
)
from tests.unit import carrier_code

MOMENT: Final = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
EARLIER: Final = MOMENT - timedelta(hours=2)
LATER: Final = MOMENT + timedelta(hours=2)
SNAPSHOT_ID: Final = UUID("11111111-2222-4333-8444-555555555555")

_DIALECT: Final = create_engine("postgresql+psycopg://tbot:tbot@127.0.0.1:5432/tbot").dialect
HISTORY_SOURCE: Final = Path(history.__file__).read_text(encoding="utf-8")
HISTORY_TREE: Final = ast.parse(HISTORY_SOURCE)
#: Код без документации: запрет глаголов и самовычисления ищется в исполнителе, а проза обязана
#: называть границу (приём `ADR-107` п. 8 — общий носитель `tests/unit/carrier_code.py`).
HISTORY_CODE: Final = carrier_code.code_without_docstrings(HISTORY_SOURCE, HISTORY_TREE)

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
    """Подмена сеанса передаётся носителю как `Session` (приём `ADR-098` — `cast`, не подавление)."""
    return cast("Session", подмена)


def bad_как_момент(значение: object) -> datetime:
    """Момент **не по типу параметра**: проба обязана дойти до ветви отказа носителя.

    Подавлений `type: ignore` в проекте нет (база 19, job `quality / suppress-growth`), поэтому
    неправдивое значение подаётся через `cast`: типизатору — утверждение, носителю — то же
    значение, которое он обязан отвергнуть словом (приём `ADR-099` — `cast`, не подавление).
    """
    return cast("datetime", значение)


def bad_как_документ(значение: object) -> dict[str, Any]:
    """Документ строки **не по типу параметра** — та же мера, что `bad_как_момент`."""
    return cast("dict[str, Any]", значение)


def card_of(**changes: object) -> InstrumentCard:
    values = dict(FULL_CARD)
    values.update(changes)
    return InstrumentCard(**values)


def document_of(
    card: InstrumentCard | None = None, *, captured_at: datetime = MOMENT
) -> dict[str, Any]:
    """Эталонный документ строки — производитель тот же, что у записи."""
    return history.snapshot_document(card or card_of(), captured_at=captured_at)


def doc_with(**changes: object) -> dict[str, Any]:
    """Документ с изменённым значением поля карточки (для отказов половины чтения)."""
    документ = document_of()
    документ[history.SNAPSHOT_ENVELOPE_CARD_KEY].update(changes)
    return документ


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
    """Диагностика psycopg: `sqlstate`, `diag.constraint_name`, `diag.message_default`."""

    def __init__(self, sqlstate: str, message: str, constraint: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(
            message_default=message, constraint_name=constraint, sqlstate=sqlstate
        )


def db_error(sqlstate: str, message: str, constraint: str = "") -> DatabaseError:
    return DatabaseError(
        "insert into instrument_snapshots", {}, _OrigError(sqlstate, message, constraint)
    )


class _FakeResult:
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
    """Сессия по скрипту ответов: отвечает по порядку и запоминает род каждого обращения."""

    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.kinds: list[str] = []
        self.texts: list[str] = []

    def execute(self, statement: ClauseElement, params: object = None) -> object:
        text = " ".join(str(statement.compile(dialect=_DIALECT)).split())
        self.kinds.append("insert" if "insert into" in text.lower() else "select")
        self.texts.append(text)
        return self._next("execute", text)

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
        ответ = self._next("scalar", text)
        return ответ.scalar() if isinstance(ответ, _FakeResult) else ответ

    def get(self, model: type, key: object) -> object:
        self.kinds.append("get")
        self.texts.append(f"get {key}")
        return self._next("get", f"get {key}")

    def _next(self, род: str, text: str) -> object:
        if not self._responses:
            raise AssertionError(f"лишнее обращение слоя к базе ({род}): {text[:120]}")
        ответ = self._responses.pop(0)
        if isinstance(ответ, BaseException):
            raise ответ
        return ответ

    def commit(self) -> None:
        raise AssertionError("носитель сам делает commit: решение за вызывающим слоем")

    def flush(self) -> None:
        raise AssertionError("носитель сам делает flush до перечитки")

    def rollback(self) -> None:
        raise AssertionError("носитель сам делает rollback: решение за вызывающим слоем")


def inserted_texts(session: _FakeSession) -> list[str]:
    return [text for род, text in zip(session.kinds, session.texts, strict=True) if род == "insert"]


def row_of(
    *,
    snapshot_id: UUID = SNAPSHOT_ID,
    uid: str = FULL_CARD["uid"],
    captured_at: datetime = MOMENT,
    document: dict[str, Any] | None = None,
) -> SimpleNamespace:
    """Строка отношения так, как её отдаёт `select(InstrumentSnapshotRecord)`."""
    return SimpleNamespace(
        id=snapshot_id, uid=uid, captured_at=captured_at, payload=document or document_of()
    )


def appended(**card_changes: object) -> tuple[history.InstrumentSnapshotReport, _FakeSession]:
    """Законный снимок: оператор возвращает строку, перечитка отвечает тем же рядом."""
    card = card_of(**card_changes)
    документ = document_of(card)
    строка = (SNAPSHOT_ID, card.uid, MOMENT, документ)
    session = _FakeSession([_FakeResult((строка,)), row_of(uid=card.uid, document=документ)])
    return history.append_instrument_snapshot(
        as_session(session), card, captured_at=MOMENT
    ), session


# --- закрытый конверт -------------------------------------------------------------------------


def test_конверт_закрыт_тремя_ключами_и_одним_именем() -> None:
    assert history.SNAPSHOT_ENVELOPE_KEYS == ("kind", "card")
    assert history.SNAPSHOT_ENVELOPE_NAME == "instrument-snapshot/1"
    документ = document_of()
    assert set(документ) == {"kind", "card", "captured_at"}
    assert документ[history.SNAPSHOT_ENVELOPE_KIND_KEY] == history.SNAPSHOT_ENVELOPE_NAME


def test_ключи_карточки_ровно_поля_слоя() -> None:
    тело = document_of()[history.SNAPSHOT_ENVELOPE_CARD_KEY]
    assert set(тело) == set(CARD_FIELDS)


def test_категории_полей_покрывают_карточку_без_дублей() -> None:
    категории = (
        history.SNAPSHOT_MOMENT_FIELDS
        + history.SNAPSHOT_DECIMAL_FIELDS
        + history.SNAPSHOT_INTEGER_FIELDS
        + history.SNAPSHOT_FLAG_FIELDS
        + history.SNAPSHOT_TEXT_FIELDS
    )
    assert sorted(категории) == sorted(CARD_FIELDS)
    assert len(категории) == len(set(категории))
    assert history.SNAPSHOT_WINDOW_ROWS_MAX == 500


def test_моменты_пишутся_iso_текстом_со_знающим_поясом() -> None:
    тело = document_of()[history.SNAPSHOT_ENVELOPE_CARD_KEY]
    for поле in history.SNAPSHOT_MOMENT_FIELDS:
        значение = тело[поле]
        if значение is None:
            continue
        assert isinstance(значение, str), поле
        assert "+00:00" in значение, (поле, значение)


def test_денежные_значения_строкой_а_целые_целым() -> None:
    """`REQ-storage-02`: вещественного типа в носителе значения нет."""
    тело = document_of()[history.SNAPSHOT_ENVELOPE_CARD_KEY]
    for поле in history.SNAPSHOT_DECIMAL_FIELDS:
        assert isinstance(тело[поле], str), поле
        assert тело[поле] == str(getattr(card_of(), поле)), поле
    for поле in history.SNAPSHOT_INTEGER_FIELDS:
        assert isinstance(тело[поле], int), поле
    assert not isinstance(тело[поле], bool), поле
    for поле in history.SNAPSHOT_FLAG_FIELDS:
        assert isinstance(тело[поле], bool), поле


def test_документ_и_карточка_ходят_круг_без_потерь() -> None:
    card = card_of()
    assert history.parse_snapshot_document(document_of(card)) == card


def test_документ_строится_заново_и_не_делится_словарём_с_вызывающим() -> None:
    первый = document_of()
    второй = document_of()
    assert первый == второй
    assert первый is not второй
    первый[history.SNAPSHOT_ENVELOPE_CARD_KEY]["lot"] = 999
    assert второй[history.SNAPSHOT_ENVELOPE_CARD_KEY]["lot"] == 1


@pytest.mark.parametrize("ключ", ["kind", "card", "captured_at"])
def test_снятый_ключ_конверта_отказывается(ключ: str) -> None:
    документ = document_of()
    del документ[ключ]
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(документ)
    assert str(отклик.value).startswith(history.SNAPSHOT_ENVELOPE_SHAPE)


def test_лишний_ключ_конверта_отказывается() -> None:
    документ = document_of()
    документ["extra"] = 1
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(документ)
    assert str(отклик.value).startswith(history.SNAPSHOT_ENVELOPE_SHAPE)


@pytest.mark.parametrize("чужое", ["instrument-snapshot/2", "instrument-snapshot", "", "1"])
def test_чужое_имя_конверта_называется_отдельным_словом(чужое: str) -> None:
    """Прежняя или будущая форма не принимается молча (прецедент `ADR-092` про `run-record/1`)."""
    документ = document_of()
    документ[history.SNAPSHOT_ENVELOPE_KIND_KEY] = чужое
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(документ)
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_ENVELOPE_KIND_UNKNOWN)
    assert history.SNAPSHOT_ENVELOPE_NAME in text


@pytest.mark.parametrize("изменение", [{"лишнее": 1}, {}])
def test_ключи_карточки_обязаны_сойтись_с_перечнем_слоя(изменение: dict[str, Any]) -> None:
    документ = document_of()
    тело = документ[history.SNAPSHOT_ENVELOPE_CARD_KEY]
    тело.update(изменение)
    if not изменение:
        тело.pop("ticker")
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(документ)
    assert str(отклик.value).startswith(history.SNAPSHOT_CARD_KEYS_DIVERGED)
    assert "CARD_FIELDS" in str(отклик.value)


def test_карточка_конверта_обязана_быть_словарём() -> None:
    документ = document_of()
    документ[history.SNAPSHOT_ENVELOPE_CARD_KEY] = ["не словарь"]
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(документ)
    assert str(отклик.value).startswith(history.SNAPSHOT_CARD_KEYS_DIVERGED)


def test_документ_обязан_быть_словарём() -> None:
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(bad_как_документ(["kind", "card"]))
    assert str(отклик.value).startswith(history.SNAPSHOT_ENVELOPE_SHAPE)


@pytest.mark.parametrize("поле", list(history.SNAPSHOT_MOMENT_FIELDS))
def test_момент_конверта_называет_форму_и_пояс(поле: str) -> None:
    with pytest.raises(InstrumentSnapshotDataError) as наивный:
        history.check_document(doc_with(**{поле: "2026-12-16T12:00:00"}))
    assert str(наивный.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE)

    with pytest.raises(InstrumentSnapshotDataError) as мусор:
        history.check_document(doc_with(**{поле: "вчера"}))
    text = str(мусор.value)
    assert text.startswith(history.SNAPSHOT_MOMENT_FORM)
    assert поле in text


def test_не_текст_в_поле_момента_называется_формой_и_полем() -> None:
    """`_moment_from_text` отсекает не-текст и пустой текст **до** разбора `fromisoformat`.

    Прежняя проба подавала текст «вчера», то есть ветвь «это не строка» была недостижима
    (ряд `R023` матрицы подмен), а подмена связки `or` на `and` в этой охране (ряд `B018`)
    молча пропускала число внутрь `datetime.fromisoformat`, где отказ становился
    `TypeError` — не словом носителя.
    """
    for значение in (5, ["2026-12-16T12:00:00"], ""):
        with pytest.raises(history.InstrumentSnapshotDataError) as отклик:
            history.check_document(doc_with(confirmed_at=значение))
        текст = str(отклик.value)
        assert текст.startswith(history.SNAPSHOT_MOMENT_FORM)
        assert "confirmed_at" in текст
        if значение != "":
            assert f"получено {type(значение).__name__}" in текст


@pytest.mark.parametrize("поле", list(history.SNAPSHOT_DECIMAL_FIELDS))
@pytest.mark.parametrize("значение", [7000.5, "abc", 7])
def test_денежное_значение_вне_строки_decimal_отказывается(поле: str, значение: object) -> None:
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(doc_with(**{поле: значение}))
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_VALUE_NOT_DECIMAL)
    assert поле in text


@pytest.mark.parametrize("значение", [1.5, True, "1"])
def test_лотность_конверта_обязана_быть_целым(значение: object) -> None:
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(doc_with(lot=значение))
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_VALUE_TYPE_UNKNOWN)
    assert "lot" in text


@pytest.mark.parametrize("поле", list(history.SNAPSHOT_FLAG_FIELDS))
@pytest.mark.parametrize("значение", [1, "true", None])
def test_флаг_конверта_обязан_быть_флагом(поле: str, значение: object) -> None:
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(doc_with(**{поле: значение}))
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_FLAG_EXPECTED)
    assert поле in text


@pytest.mark.parametrize("значение", [Decimal("1"), {"вложенное": Decimal("1")}, 3.5])
def test_политика_значений_общая_и_своего_перечня_здесь_нет(значение: object) -> None:
    """`validate_details` того же предиката, что у журнала: нецелое число отказывает."""
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(doc_with(sector=значение))
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_DOCUMENT_POLICY)
    assert "общий предикат значений" in text
    assert "details.card.sector" in text


def test_ключ_похожий_на_секрет_отказывается_тем_же_предикатом() -> None:
    """Второго перечня запрещённых ключей нет: дыру закрыл общий предикат (`ADR-048` п. 4)."""
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(doc_with(sector={"token": "x"}))
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_DOCUMENT_POLICY)
    assert "token" in text


def test_пустая_обязательная_строка_карточки_называется_словом_карточки() -> None:
    """Значение прошло политику значений, но карточку из него собрать нельзя."""
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.parse_snapshot_document(doc_with(ticker=""))
    assert str(отклик.value).startswith(history.SNAPSHOT_CARD_REFUSAL)


def test_число_прошедшее_политику_значений_но_не_домен_карточки_называется() -> None:
    """`jsonb` и `validate_details` пропускают отрицательное число — карточка обязана отказать."""
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.parse_snapshot_document(doc_with(min_price_increment="-0.01"))
    assert str(отклик.value).startswith(history.SNAPSHOT_CARD_REFUSAL)


def test_момент_снимка_обязан_быть_знаком() -> None:
    with pytest.raises(InstrumentSnapshotDataError) as наивный:
        history.snapshot_document(
            card_of(), captured_at=datetime.fromisoformat("2026-12-16T12:00:00")
        )
    assert str(наивный.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE)

    with pytest.raises(InstrumentSnapshotDataError) as не_момент:
        history.snapshot_document(
            card_of(), captured_at=bad_как_момент("2026-12-16T12:00:00+00:00")
        )
    assert str(не_момент.value).startswith(history.SNAPSHOT_VALUE_TYPE_UNKNOWN)


def test_документ_без_часа_называется_отдельным_словом_а_не_формой() -> None:
    """«Ключ есть, значения нет» и «значение не по форме» — разные находки."""
    документ = document_of()
    документ["captured_at"] = None
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.check_document(документ)
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_CAPTURED_AT_MISSING)
    assert history.SNAPSHOT_CAPTURED_AT_MISSING in history.SNAPSHOT_WRITE_REFUSALS


def test_пояс_снимка_нормализуется_к_utc() -> None:
    from datetime import timezone

    чужой_пояс = datetime(2026, 12, 16, 17, 0, tzinfo=timezone(timedelta(hours=5)))
    документ = history.snapshot_document(card_of(confirmed_at=чужой_пояс), captured_at=чужой_пояс)
    assert документ["captured_at"] == "2026-12-16T12:00:00+00:00"
    assert (
        документ[history.SNAPSHOT_ENVELOPE_CARD_KEY]["confirmed_at"] == "2026-12-16T12:00:00+00:00"
    )


# --- запись строки ----------------------------------------------------------------------------


def test_снимок_дописывается_одним_оператором_и_перечиткой_по_id() -> None:
    доклад, session = appended()
    assert доклад.verdict == history.SNAPSHOT_APPENDED
    assert доклад.snapshot_id == SNAPSHOT_ID
    assert доклад.touched == 1
    assert доклад.uid == card_of().uid
    assert session.kinds == ["insert", "get"]
    assert inserted_texts(session)[0].startswith("INSERT INTO instrument_snapshots")
    assert "RETURNING instrument_snapshots.id" in inserted_texts(session)[0]


def test_вердикт_один_и_он_же_закрытый_перечень() -> None:
    assert history.SNAPSHOT_WRITE_VERDICTS == (history.SNAPSHOT_APPENDED,)
    _, session = appended()
    assert "ON CONFLICT" not in inserted_texts(session)[0]
    assert "DO UPDATE" not in inserted_texts(session)[0]


def test_отчёт_о_снимке_не_принимает_чужой_вердикт() -> None:
    """`InstrumentSnapshotReport.__post_init__`: вердикт вне перечня — отказ строки.

    Единственный вердикт (`SNAPSHOT_APPENDED`) заперт и перечнем, и этой ветвью: «заменено»
    и «оставлено» у append-only отношения нет, и отчёт не вправе их изобразить (`ADR-107`
    п. 6, ряд `R038` матрицы подмен).
    """
    for вердикт in ("SNAPSHOT_REPLACED", "SNAPSHOT_KEPT", ""):
        with pytest.raises(history.InstrumentSnapshotDataError) as отклик:
            history.InstrumentSnapshotReport(
                uid=card_of().uid, snapshot_id=SNAPSHOT_ID, verdict=вердикт, touched=1
            )
        текст = str(отклик.value)
        assert текст.startswith(history.SNAPSHOT_ROW_DIVERGED)
        assert repr(вердикт) in текст


def test_отчёт_о_снимке_требует_идентификатор_типа_uuid() -> None:
    """Та же охрана со стороны идентификатора: текст или число вместо `uuid` — отказ.

    Ветвь отчёта заведена отдельно от ветви `append_instrument_snapshot`: обе называют одно
    слово, но отвечают на разные находки — «база выдала не uuid» и «отчёт собрали руками»
    (ряд `R039` и снятая ветвь `X014` матрицы подмен).
    """
    for значение in ("11111111-2222-4333-8444-555555555555", 7, None):
        with pytest.raises(history.InstrumentSnapshotDataError) as отклик:
            history.InstrumentSnapshotReport(
                uid=card_of().uid,
                snapshot_id=cast("UUID", значение),
                verdict=history.SNAPSHOT_APPENDED,
                touched=1,
            )
        текст = str(отклик.value)
        assert текст.startswith(history.SNAPSHOT_ID_EXPECTED)
        assert f"получено {type(значение).__name__}" in текст


def test_оператор_не_вернул_строку_отказ_а_не_вердикт() -> None:
    card = card_of()
    session = _FakeSession([_FakeResult(())])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card, captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_WRITE_COUNT_DIVERGED)


def test_две_строки_от_одного_снимка_отказ() -> None:
    card = card_of()
    документ = document_of(card)
    строка = (SNAPSHOT_ID, card.uid, MOMENT, документ)
    session = _FakeSession([_FakeResult((строка, строка))])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card, captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_WRITE_COUNT_DIVERGED)


def test_идентификатор_выданный_базой_обязан_быть_uuid() -> None:
    """`id` — `uuid7` по умолчанию: текст вместо значения означает испорченный генератор."""
    card = card_of()
    session = _FakeSession([_FakeResult(((7, card.uid, MOMENT, document_of(card)),))])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card, captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_ID_EXPECTED)


@pytest.mark.parametrize("отличие", ["uid", "captured_at", "payload"])
def test_докладанное_оператором_расходится_с_тем_что_писали(отличие: str) -> None:
    card = card_of()
    документ = document_of(card)
    подставное = {"uid": "чужой", "captured_at": LATER, "payload": {"kind": "иное"}}[отличие]
    поля: tuple[Any, ...] = (SNAPSHOT_ID, card.uid, MOMENT, документ)
    индексы = {"uid": 1, "captured_at": 2, "payload": 3}
    строка = tuple(подставное if i == индексы[отличие] else v for i, v in enumerate(поля))
    session = _FakeSession([_FakeResult((строка,))])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card, captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_ROW_DIVERGED)


def test_перечитка_не_нашла_строку_это_исчезновение_а_не_пустота() -> None:
    card = card_of()
    документ = document_of(card)
    session = _FakeSession([_FakeResult(((SNAPSHOT_ID, card.uid, MOMENT, документ),)), None])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card, captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_ROW_VANISHED)


def test_перечитанный_ряд_отличается_от_докладанного_это_расхождение() -> None:
    """Сравнение ведётся **значениями**, снятыми до оператора (находка `ADR-105` п. 5.1)."""
    card = card_of()
    документ = document_of(card)
    session = _FakeSession(
        [
            _FakeResult(((SNAPSHOT_ID, card.uid, MOMENT, документ),)),
            row_of(uid=card.uid, document=doc_with(lot=77)),
        ]
    )
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card, captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_ROW_DIVERGED)


def test_снимок_не_меняет_карточку_и_не_трогает_каталог() -> None:
    """Единственная запись — `INSERT` в историю: ряда каталога срез не касается."""
    card = card_of(lot=1)
    доклад, session = appended()
    assert доклад.verdict == history.SNAPSHOT_APPENDED
    assert card.lot == 1
    assert len(inserted_texts(session)) == 1
    assert "instruments " not in inserted_texts(session)[0]


def test_носитель_не_управляет_транзактом() -> None:
    """Подмена отказывает на `commit`/`flush`/`rollback`: законный снимок доходит до конца без них."""
    _, session = appended()
    assert session.kinds == ["insert", "get"]


# --- отказ базы -------------------------------------------------------------------------------


def test_охрана_непустого_uid_называется_своим_словом() -> None:
    session = _FakeSession(
        [
            db_error(
                "23514",
                "violates ck_instrument_snapshots_uid_not_blank",
                "ck_instrument_snapshots_uid_not_blank",
            )
        ]
    )
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card_of(), captured_at=MOMENT)
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_UID_BLANK)
    assert "ck_instrument_snapshots_uid_not_blank" in text
    assert "23514" in text


def test_первичный_ключ_истории_называется_словом_идентификатора() -> None:
    session = _FakeSession([db_error("23505", "duplicate key", "pk_instrument_snapshots")])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card_of(), captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_ID_EXPECTED)


def test_незнакомая_охрана_при_коде_check_называется_отдельным_словом() -> None:
    session = _FakeSession(
        [db_error("23514", "violates ck_snapshots_future", "ck_snapshots_future")]
    )
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card_of(), captured_at=MOMENT)
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_CONSTRAINT_UNRECOGNIZED)
    assert "ck_snapshots_future" in text


def test_имя_охраны_читается_из_текста_если_диагностика_её_не_дала() -> None:
    session = _FakeSession([db_error("23505", "pk_instrument_snapshots already exists")])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card_of(), captured_at=MOMENT)
    assert str(отклик.value).startswith(history.SNAPSHOT_ID_EXPECTED)


def test_прочий_отказ_базы_называется_третьим_словом_и_хранит_текст() -> None:
    session = _FakeSession([db_error("42501", "must be owner of relation instrument_snapshots")])
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card_of(), captured_at=MOMENT)
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_WRITE_FAILED)
    assert "must be owner of relation instrument_snapshots" in text


def test_охраны_истории_выведены_из_модели() -> None:
    from sqlalchemy import Table

    from packages.storage.models import InstrumentSnapshotRecord

    таблица = cast("Table", InstrumentSnapshotRecord.__table__)
    имена: list[str] = []
    for охрана in таблица.constraints:
        имя_охраны = getattr(охрана, "name", None)
        if isinstance(имя_охраны, str):
            имена.append(имя_охраны)
    assert set(имена) <= set(history.SNAPSHOT_CONSTRAINT_WORDS)
    assert "pk_instrument_snapshots" in имена


def test_каждое_слово_носителя_стоит_в_закрытом_перечне() -> None:
    """Слово, которое не входит в закрытый перечень, — это «такого слова нет» при живом отказе."""
    слова = {
        значение
        for имя, значение in vars(history).items()
        if имя.isupper() and isinstance(значение, str) and значение.startswith("SNAPSHOT_")
    }
    закрытые = set(history.SNAPSHOT_ALL_REFUSALS) | set(history.SNAPSHOT_WRITE_VERDICTS)
    assert слова <= закрытые, sorted(слова - закрытые)
    assert len(history.SNAPSHOT_WRITE_REFUSALS) == 18
    assert len(history.SNAPSHOT_READ_REFUSALS) == 15
    assert len(history.SNAPSHOT_ALL_REFUSALS) == 24


def test_у_каждого_слова_есть_производящая_ветвь() -> None:
    """Слово в перечне, которого не выдаёт ни одна ветвь, — обещание, которого нет (`ADR-105`).

    Разрешены три способа: литерал f-строки в ветви `raise`, параметр `word=СЛОВО` (когда род
    отказа выбирает вызывающий) и значение в отображении охран `SNAPSHOT_CONSTRAINT_WORDS`.
    Общее слово «нарушение охраны» не пережило этот срез именно поэтому: у каждого знакомого
    ограничения своё слово, а общее стирало бы различие между пустым `uid` и дубликатом `id`.
    """
    assert (
        carrier_code.words_without_producers(
            history,
            HISTORY_CODE,
            префикс="SNAPSHOT_",
            перечни=(
                history.SNAPSHOT_WRITE_REFUSALS,
                history.SNAPSHOT_READ_REFUSALS,
                history.SNAPSHOT_ALL_REFUSALS,
            ),
            отображения_охран=(history.SNAPSHOT_CONSTRAINT_WORDS,),
        )
        == []
    )


def test_слова_двух_носителей_не_пересекаются() -> None:
    from packages.storage import instrument_store as cards

    assert not set(history.SNAPSHOT_ALL_REFUSALS) & set(cards.INSTRUMENT_ALL_REFUSALS)


# --- окно истории -----------------------------------------------------------------------------


def _window_session(rows: tuple[object, ...], counted: int) -> _FakeSession:
    return _FakeSession([_FakeResult(rows), _FakeResult((), counted)])


def test_окно_полуоткрыто_и_порядок_имеет_разрешающую_колонку() -> None:
    session = _window_session((row_of(),), 1)
    доклад = history.read_instrument_snapshot_rows(
        as_session(session), card_of().uid, since=MOMENT, until=LATER
    )
    assert доклад.counted == 1
    assert len(доклад.rows) == 1
    assert session.kinds == ["select", "count"]
    текст = session.texts[0]
    assert "captured_at >= " in текст
    assert "captured_at < " in текст
    assert "ORDER BY instrument_snapshots.captured_at, instrument_snapshots.id" in текст
    assert "LIMIT" in текст


def test_счёт_окна_идёт_по_тому_же_предикату() -> None:
    session = _window_session((), 0)
    history.read_instrument_snapshot_rows(
        as_session(session), card_of().uid, since=MOMENT, until=LATER
    )
    где_строк = session.texts[0].split("WHERE ", 1)[1].split(" ORDER BY", 1)[0]
    где_счёт = session.texts[1].split("WHERE ", 1)[1]
    assert где_строк == где_счёт


def test_границы_окна_одна_и_та_же_дата_отказывают() -> None:
    for since, until in ((MOMENT, MOMENT), (LATER, MOMENT)):
        with pytest.raises(InstrumentSnapshotSetupError) as отклик:
            history.read_instrument_snapshot_rows(
                as_session(_FakeSession([])), card_of().uid, since=since, until=until
            )
        assert str(отклик.value).startswith(history.SNAPSHOT_WINDOW_REVERSED)


@pytest.mark.parametrize("поле", ["since", "until"])
def test_границы_окна_требуют_знающий_пояс(поле: str) -> None:
    границы: dict[str, Any] = {"since": MOMENT, "until": LATER}
    границы[поле] = datetime.fromisoformat("2026-12-16T12:00:00")
    with pytest.raises(InstrumentSnapshotSetupError) as наивный:
        history.read_instrument_snapshot_rows(
            as_session(_FakeSession([])), card_of().uid, **границы
        )
    assert str(наивный.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE)

    границы[поле] = bad_как_момент("вчера")
    with pytest.raises(InstrumentSnapshotSetupError) as не_момент:
        history.read_instrument_snapshot_rows(
            as_session(_FakeSession([])), card_of().uid, **границы
        )
    assert str(не_момент.value).startswith(history.SNAPSHOT_VALUE_TYPE_UNKNOWN)


@pytest.mark.parametrize("потолок", [0, -1, history.SNAPSHOT_WINDOW_ROWS_MAX + 1])
def test_потолок_окна_вне_коридора_отказывается(потолок: int) -> None:
    with pytest.raises(InstrumentSnapshotSetupError) as отклик:
        history.read_instrument_snapshot_rows(
            as_session(_FakeSession([])), card_of().uid, since=MOMENT, until=LATER, limit=потолок
        )
    assert str(отклик.value).startswith(history.SNAPSHOT_LIMIT_OUT_OF_RANGE)


def test_окно_не_усекается_молча_число_строк_сверх_потолка_отказывается() -> None:
    session = _window_session((row_of(),), history.SNAPSHOT_WINDOW_ROWS_MAX + 1)
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.read_instrument_snapshot_rows(
            as_session(session), card_of().uid, since=MOMENT, until=LATER
        )
    text = str(отклик.value)
    assert text.startswith(history.SNAPSHOT_LIMIT_OUT_OF_RANGE)
    assert "сужено" in text


def test_окно_на_границе_коридора_и_пол_потолка_принимаются() -> None:
    """Границы коридора окна меряются на границе: `limit=1`, `limit=потолок`, `counted==limit`.

    Прежняя проба называла только значения вне коридора (`0` и `потолок+1`), поэтому сдвиг
    нижней границы (`N023`) и подмена `counted > limit` на `>=` (`K078`) проходили молча.
    Здесь предельные значения законны, и «строк ровно столько, сколько потолок» — не усечение.
    """
    потолок = history.SNAPSHOT_WINDOW_ROWS_MAX
    session_один = _window_session((row_of(),), 1)
    доклад = history.read_instrument_snapshot_rows(
        as_session(session_один), card_of().uid, since=MOMENT, until=LATER, limit=1
    )
    assert доклад.counted == 1
    assert len(доклад.rows) == 1

    rows = tuple(row_of(snapshot_id=uuid4()) for _ in range(потолок))
    session_полный = _window_session(rows, потолок)
    полный = history.read_instrument_snapshot_rows(
        as_session(session_полный), card_of().uid, since=MOMENT, until=LATER, limit=потолок
    )
    assert полный.counted == потолок
    assert len(полный.rows) == потолок


def test_список_и_счётчик_окна_обязаны_сойтись() -> None:
    session = _window_session((row_of(), row_of(snapshot_id=uuid4())), 3)
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.read_instrument_snapshot_rows(
            as_session(session), card_of().uid, since=MOMENT, until=LATER
        )
    assert str(отклик.value).startswith(history.SNAPSHOT_READ_COUNT_DIVERGED)


def test_строка_чужого_инструмента_в_окне_называется() -> None:
    session = _window_session((row_of(uid="другой"),), 1)
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.read_instrument_snapshot_rows(
            as_session(session), card_of().uid, since=MOMENT, until=LATER
        )
    assert str(отклик.value).startswith(history.SNAPSHOT_ROW_DIVERGED)


def test_строка_чужого_инструмента_называется_и_когда_документ_совпадает_с_рядом() -> None:
    """Внешняя охрана окна: `row.uid != wanted` различима, когда ряд внутренне согласован.

    Прежняя проба подавала ряд, у которого `uid` строки расходился с `uid` внутри документа,
    и отказ давала **внутренняя** охрана `_snapshot_row`. Внешняя охрана окна (ряд `R055`
    матрицы подмен) при этом не исполнялась ни разу: «прочитана строка истории чужого
    инструмента» — отдельная находка, и она обязана называться своим текстом.
    """
    чужая = card_of(uid="0f0f8ac1-0000-4000-8000-000000000009")
    session = _window_session((row_of(uid=чужая.uid, document=document_of(чужая)),), 1)
    with pytest.raises(history.InstrumentSnapshotDataError) as отклик:
        history.read_instrument_snapshot_rows(
            as_session(session), card_of().uid, since=MOMENT, until=LATER
        )
    текст = str(отклик.value)
    assert текст.startswith(history.SNAPSHOT_ROW_DIVERGED)
    assert "чужого инструмента" in текст


def test_пустой_аргумент_uid_окна_отказывается() -> None:
    пустые: tuple[object, ...] = ("", "  ", None, 5)
    for пустой in пустые:
        with pytest.raises(InstrumentSnapshotSetupError) as отклик:
            history.read_instrument_snapshot_rows(
                as_session(_FakeSession([])), пустой, since=MOMENT, until=LATER
            )
        assert str(отклик.value).startswith(history.SNAPSHOT_ARG_UID_BLANK)


def test_час_снимка_с_поясом_без_смещения_не_кодируют() -> None:
    """Ряд `LSNAPSHOT004`: `_moment_text` обязан отвергнуть и пояс без смещения.

    Переворот `value.tzinfo is None or value.utcoffset() is None` в `and` пропускал такой
    момент в `astimezone(UTC).isoformat()`, где смещение печатается пустым — час снимка
    терял пояс молча (`ADR-111`).
    """
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.snapshot_document(
            card_of(), captured_at=datetime(2026, 12, 16, 12, 0, tzinfo=_OffsetlessZone())
        )
    assert str(отклик.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE)


def test_границы_окна_с_поясом_без_смещения_отвергают() -> None:
    """Ряд `LSNAPSHOT013`: связка охраны `since`/`until` накрывает оба случая незнакомости."""
    пограничный = datetime(2026, 12, 16, 12, 0, tzinfo=_OffsetlessZone())
    вызовы: tuple[tuple[str, datetime, datetime], ...] = (
        ("since", пограничный, LATER),
        ("until", MOMENT, пограничный),
    )
    for поле, срез_начала, срез_конца in вызовы:
        with pytest.raises(InstrumentSnapshotSetupError) as отклик:
            history.read_instrument_snapshot_rows(
                as_session(_FakeSession([])), card_of().uid, since=срез_начала, until=срез_конца
            )
        assert str(отклик.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE), поле
        assert поле in str(отклик.value), поле


def test_ряд_с_поясом_без_смещения_в_колонке_часа_отвергают() -> None:
    """Ряд `LSNAPSHOT015`: половина чтения обязана назвать такой `captured_at` наивным.

    С перевёрнутой связкой строка проходила дальше и отказывалась другим словом —
    `SNAPSHOT_ROW_DIVERGED` (сравнение колонки с ISO-текстом документа), то есть дефект
    природы ряда терялся (`ADR-111`, приём `ADR-105` п. 10 о половине чтения).
    """
    session = _window_session(
        (row_of(captured_at=datetime(2026, 12, 16, 12, 0, tzinfo=_OffsetlessZone())),), 1
    )
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.read_instrument_snapshot_rows(
            as_session(session), card_of().uid, since=MOMENT, until=LATER
        )
    assert str(отклик.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE)


def test_подсчёт_снимков_часа_с_поясом_без_смещения_отвергают() -> None:
    """Ряд `LSNAPSHOT017`: связка охраны аргумента `captured_at` обязана быть `or`."""
    with pytest.raises(InstrumentSnapshotSetupError) as отклик:
        history.count_instrument_snapshots_at(
            as_session(_FakeSession([])),
            card_of().uid,
            datetime(2026, 12, 16, 12, 0, tzinfo=_OffsetlessZone()),
        )
    assert str(отклик.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE)


def test_незнакомое_имя_охраны_из_диагноза_печатают_в_отказе() -> None:
    """Ряд `LSNAPSHOT003а`: `{constraint or 'не названа'}` в f-строке обязан называть имя.

    Переворот в `and` печатает «не названа» там, где диагностика назвала ограничение, — и
    читатель отказа теряет, какая именно охрана схемы не пустила ряд (`ADR-111`).
    """
    session = _FakeSession(
        [db_error("23514", "нарушение свежей охраны схемы", "ck_snapshot_probe_later")]
    )
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.append_instrument_snapshot(as_session(session), card_of(), captured_at=MOMENT)
    текст = str(отклик.value)
    assert текст.startswith(history.SNAPSHOT_CONSTRAINT_UNRECOGNIZED)
    assert "ck_snapshot_probe_later" in текст
    assert "не названа" not in текст


def test_почасовой_текст_не_порождает_пояс_без_смещения() -> None:
    """Ряд `LSNAPSHOT006` назван эквивалентностью: второй член связки недостижим.

    У `datetime.fromisoformat` `utcoffset()` не отвечает `None`, когда `tzinfo` задан, —
    поэтому переворот `parsed.tzinfo is None or parsed.utcoffset() is None` в `and` не меняет
    поведение ни на одном разобираемом тексте. Высказывание заперто этой пробой, а не
    молчанием (приём `ADR-102`: названная эквивалентность держится запертой посылкой).
    """
    for текст in (
        "2026-12-16T12:00:00+00:00",
        "2026-12-16T12:00:00Z",
        "2026-12-16T15:00:00+03:00",
        "2026-12-16T07:00:00-05:00",
        "2026-12-16 12:00:00.000123+02:00",
        "2026-12-16T12:00:00",
        "2026-12-16",
    ):
        разбор = datetime.fromisoformat(текст)
        assert (разбор.utcoffset() is None) == (разбор.tzinfo is None), текст
    for текст in ("2026-12-16T12:00:00", "2026-12-16 12:00:00.000123", "2026-12-16"):
        with pytest.raises(InstrumentSnapshotDataError) as отклик:
            history.check_document(doc_with(confirmed_at=текст))
        assert str(отклик.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE), текст


def test_разбор_строки_истории_называет_слова_чтения() -> None:
    """«База приняла» неотлично от «строка применима»: строку вписала роль-владелец."""
    случаи: list[tuple[SimpleNamespace, str]] = [
        (
            row_of(document={"kind": "чужое", "card": {}, "captured_at": MOMENT.isoformat()}),
            history.SNAPSHOT_ENVELOPE_KIND_UNKNOWN,
        ),
        (row_of(document=bad_как_документ("не словарь")), history.SNAPSHOT_ROW_UNREADABLE),
        (
            row_of(captured_at=datetime.fromisoformat("2026-12-16T12:00:00")),
            history.SNAPSHOT_MOMENT_NOT_AWARE,
        ),
        (
            row_of(document={**document_of(), "captured_at": LATER.isoformat()}),
            history.SNAPSHOT_ROW_DIVERGED,
        ),
        (row_of(document=doc_with(ticker="")), history.SNAPSHOT_CARD_REFUSAL),
    ]
    for строка, слово in случаи:
        session = _window_session((строка,), 1)
        with pytest.raises(InstrumentSnapshotDataError) as отклик:
            history.read_instrument_snapshot_rows(
                as_session(session), card_of().uid, since=MOMENT, until=LATER
            )
        assert str(отклик.value).startswith(слово), (строка, отклик.value)


def test_документ_называет_uid_отличающийся_от_колонки() -> None:
    документ = doc_with()
    документ[history.SNAPSHOT_ENVELOPE_CARD_KEY]["uid"] = "другой"
    session = _window_session((row_of(document=документ),), 1)
    with pytest.raises(InstrumentSnapshotDataError) as отклик:
        history.read_instrument_snapshot_rows(
            as_session(session), card_of().uid, since=MOMENT, until=LATER
        )
    assert str(отклик.value).startswith(history.SNAPSHOT_ROW_DIVERGED)


def test_ряд_окна_несёт_и_документ_и_карточку() -> None:
    session = _window_session((row_of(),), 1)
    доклад = history.read_instrument_snapshot_rows(
        as_session(session), card_of().uid, since=MOMENT, until=LATER
    )
    ряд = доклад.rows[0]
    assert ряд.snapshot_id == SNAPSHOT_ID
    assert ряд.card == card_of()
    assert set(ряд.document) == {"kind", "card", "captured_at"}


def test_свежайший_снимок_определён_тем_же_порядком() -> None:
    session = _FakeSession([row_of()])
    ряд = history.read_newest_instrument_snapshot(as_session(session), card_of().uid)
    assert ряд is not None
    assert ряд.snapshot_id == SNAPSHOT_ID
    текст = session.texts[0]
    assert "captured_at DESC, instrument_snapshots.id DESC" in текст
    assert "LIMIT %(" in текст


def test_свежайшего_нет_пустота_а_не_отказ() -> None:
    assert history.read_newest_instrument_snapshot(as_session(_FakeSession([None])), "A") is None


def test_свежайший_чужой_uid_отказывается_до_обращения_к_базе() -> None:
    session = _FakeSession([])
    with pytest.raises(InstrumentSnapshotSetupError):
        history.read_newest_instrument_snapshot(as_session(session), "")
    assert session.kinds == []


def test_два_снимка_одного_часа_считаются_отдельным_обращением() -> None:
    """У пары `(uid, captured_at)` нет уникальности: повтор — вторая строка, а не замена."""
    session = _FakeSession([_FakeResult((), 2)])
    assert history.count_instrument_snapshots_at(as_session(session), card_of().uid, MOMENT) == 2
    assert session.kinds == ["count"]
    assert "captured_at = " in session.texts[0]


def test_счётчик_часа_требует_знающий_пояс_и_момент() -> None:
    with pytest.raises(InstrumentSnapshotSetupError) as наивный:
        history.count_instrument_snapshots_at(
            as_session(_FakeSession([])),
            card_of().uid,
            datetime.fromisoformat("2026-12-16T12:00:00"),
        )
    assert str(наивный.value).startswith(history.SNAPSHOT_MOMENT_NOT_AWARE)
    with pytest.raises(InstrumentSnapshotSetupError) as не_момент:
        history.count_instrument_snapshots_at(
            as_session(_FakeSession([])), card_of().uid, bad_как_момент("сейчас")
        )
    assert str(не_момент.value).startswith(history.SNAPSHOT_VALUE_TYPE_UNKNOWN)
    with pytest.raises(InstrumentSnapshotSetupError) as пустой:
        history.count_instrument_snapshots_at(as_session(_FakeSession([])), "", MOMENT)
    assert str(пустой.value).startswith(history.SNAPSHOT_ARG_UID_BLANK)
    with pytest.raises(InstrumentSnapshotSetupError) as без_часа:
        history.count_instrument_snapshots_at(
            as_session(_FakeSession([])), card_of().uid, bad_как_момент(None)
        )
    assert str(без_часа.value).startswith(history.SNAPSHOT_CAPTURED_AT_MISSING)


def test_число_снимков_всего_одним_обращением_и_пустой_ответ_ноль() -> None:
    session = _FakeSession([_FakeResult((), 9)])
    assert history.count_instrument_snapshots(as_session(session)) == 9
    assert session.kinds == ["count"]
    assert (
        history.count_instrument_snapshots(as_session(_FakeSession([_FakeResult((), None)]))) == 0
    )


def test_пара_границ_и_пустой_ответ_счётчика_пары() -> None:
    """Потолок длины `uid` у носителя истории и пустой ответ `count(*)` по паре.

    Две границы одного носителя: `uid` длиной ровно с потолок законен, а на один знак длиннее
    — отказ (`N012`/`N013` матрицы подмен: прежнее число не различалось ни одной пробой), и
    пустой ответ счётчика пары — это ноль, а не единица и не «значения нет» (`N026`).
    """
    потолок = history.NAME_MAX_CHARS
    session = _FakeSession([_FakeResult((), 0)])
    assert history.count_instrument_snapshots_at(as_session(session), "y" * потолок, MOMENT) == 0
    with pytest.raises(history.InstrumentSnapshotSetupError) as отклик:
        history.count_instrument_snapshots_at(
            as_session(_FakeSession([])), "y" * (потолок + 1), MOMENT
        )
    текст = str(отклик.value)
    assert текст.startswith(history.SNAPSHOT_UID_TOO_LONG)
    assert f"{потолок + 1} знаков" in текст

    пусто = _FakeSession([_FakeResult((), None)])
    assert history.count_instrument_snapshots_at(as_session(пусто), card_of().uid, MOMENT) == 0
    assert пусто.kinds == ["count"]


# --- границы слоя -----------------------------------------------------------------------------


def test_носитель_истории_не_правит_и_не_стирает_доказательство() -> None:
    вызовы = {
        getattr(n.func, "attr", None) for n in ast.walk(HISTORY_TREE) if isinstance(n, ast.Call)
    }
    assert {"delete", "update", "update_"} & вызовы == set()
    for запрещённое in (
        "DELETE FROM",
        "UPDATE instrument_snapshots",
        "DROP TABLE",
        "ALTER TABLE",
        "TRUNCATE",
        "op.execute",
    ):
        assert запрещённое not in HISTORY_CODE


def test_проза_носителя_называет_границу_которой_нет_в_коде() -> None:
    """Пара к предыдущей проверке: исполнитель молчит, а документ обязан называть правило."""
    проза = carrier_code.module_prose(HISTORY_TREE)
    for обязательное in (
        "append-only",
        "цепочку хэшей",
        "не удаляет",
        "validate_details",
        "instrument-snapshot/1",
    ):
        assert обязательное in проза, обязательное


def test_цепочки_хэшей_в_носителе_нет() -> None:
    """Защита от правки — права базы, а не самовычисление (`ADR-107` п. 6, приём `ADR-095` п. 6)."""
    for запрещённое in ("hash_prev", "chain_hash", "hashlib", "sha256"):
        assert запрещённое not in HISTORY_CODE


def test_политика_значений_не_дублируется_своим_перечнем() -> None:
    assert "validate_details" in HISTORY_SOURCE
    assert "DENYLIST" not in HISTORY_SOURCE
    assert "denylist" not in HISTORY_SOURCE.lower()


def test_носитель_не_берёт_время_сейчас_и_не_обращается_к_брокеру() -> None:
    for запрещённое in ("utcnow", "datetime.now(", "broker_gateway", "httpx"):
        assert запрещённое not in HISTORY_CODE


def test_носитель_истории_не_пишет_ряд_каталога_и_не_заводит_журнала() -> None:
    assert "write_instrument_card" not in HISTORY_CODE
    for запрещённое in ("AUDIT_ACTIONS", "append_audit", "log_secret"):
        assert запрещённое not in HISTORY_CODE
