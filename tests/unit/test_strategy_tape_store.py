"""Носитель строк ленты событий (`packages/storage/strategy_event_store.py`) — оффлайн-половина.

Срез `R6b` задачи `T-402` (`ADR-095`). Проверки исполняются **без PostgreSQL**: база на dev-машине
её нет, а живая половина стоит в job`е `миграции`
(`tests/integration/test_strategy_events_db.py`). Подмена сессии тут — не «заглушка базы», а
способ измерить три вещи, которые оффлайн измеримы и которые иначе остались бы прозой:

- **какой запрос уходит** в базу (текст запроса, порядок, состав колонок вставки, возврат
  `id`);
- **как читается отказ базы** (`sqlstate` + имя ограничения → слово домена), включая случай,
  когда у отказа нет ни кода, ни имени;
- **как сверяется строка с документом** — это чистые функции, и ровно они отвечают за
  «строку правили после публикации».

Порядок проверок отражает порядок решений носителя (шапка модуля): документ → экземпляр →
выписанные колонки → отпечаток. Проверка порядка держится отдельно: если его переставить,
повреждённый документ начал бы называть расхождение колонок, и читатель чинил бы не то.

Чего здесь нет намеренно: вызова реальной базы, второго перечня родов записей, своего разбора
документа `strategy-event/1` и сверки файлового каталога с отношением (`ADR-095` п. 9).
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Final, Protocol, cast

import pytest
from sqlalchemy import CheckConstraint, Table, create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packages.common.config import Contour
from packages.storage import strategy_event_store as store
from packages.storage.models import StrategyEventRecord
from packages.strategy_engine import lifecycle as lc
from packages.strategy_engine.params import StrategyParamsSetupError

ROOT = Path(__file__).resolve().parents[2]
STORE_PATH: Final = ROOT / "packages" / "storage" / "strategy_event_store.py"

UID: Final = "st-0a1b2c3d4e5f"
OTHER_UID: Final = "st-112233445566"
DIGEST_A: Final = "a1" * 32
DIGEST_B: Final = "b2" * 32
MOMENT: Final = datetime(2026, 12, 13, 6, 0, tzinfo=UTC)


# ─── эталонные записи ленты: те же объекты, что пишет документный слой ────────────────────


def _event(
    seq: int,
    kind: str,
    state: str,
    state_prev: str | None,
    *,
    uid: str = UID,
    version: int = 1,
    params_hash: str = DIGEST_A,
    params_hash_prev: str | None = None,
    contour: str = Contour.SANDBOX.value,
    contour_prev: str | None = None,
    at: datetime = MOMENT,
    totp: bool = False,
    gate: lc.ProductionGate | None = None,
) -> lc.StrategyEvent:
    return lc.StrategyEvent(
        strategy_uid=uid,
        seq=seq,
        recorded_at=at,
        kind=kind,
        strategy_kind="ta",
        contour=contour,
        contour_prev=contour_prev,
        state=state,
        state_prev=state_prev,
        version=version,
        params_hash=params_hash,
        params_hash_prev=params_hash_prev,
        totp_confirmed=totp,
        gate=gate,
    )


def creation() -> lc.StrategyEvent:
    return _event(1, "created", "draft", None)


def tape_three() -> tuple[lc.StrategyEvent, ...]:
    """Законная лента из трёх записей: `created → admitted → started` (свёртка проходит)."""
    return (
        creation(),
        _event(2, "admitted", "armed", "draft", at=datetime(2026, 12, 13, 7, 0, tzinfo=UTC)),
        _event(3, "started", "running", "armed", at=datetime(2026, 12, 13, 8, 0, tzinfo=UTC)),
    )


def gate_evidence() -> lc.ProductionGate:
    return lc.ProductionGate(
        backtest_run_count=lc.MIN_GATE_BACKTEST_RUNS,
        paper_days_measured=lc.MIN_GATE_PAPER_DAYS,
        paper_days_tape=lc.MIN_GATE_PAPER_DAYS,
        min_backtest_run_count=lc.MIN_GATE_BACKTEST_RUNS,
        min_paper_days_kept=lc.MIN_GATE_PAPER_DAYS,
    )


# ─── подмена сессии: измеряет запрос, а не заменяет базу ──────────────────────────────────


#: Отличие «ответ счётчика — отсутствующее значение» от «счётчик не ожидался».
NO_COUNT_ANSWER: Final[object] = object()


#: Движок без подключения: `create_engine` ленив и базы не трогает. Нужен только диалект, чтобы
#: снять текст запроса в том написании, в каком он ушёл бы на PostgreSQL. Оффлайн-набор от этого
#: оффлайн-набором быть не перестаёт: ни одного обращения к базе эти проверки не делают.
_OFFLINE_DSN: Final = "postgresql+psycopg://tbot:ci-only@127.0.0.1:5432/tbot"
_DIALECT: Final = create_engine(_OFFLINE_DSN).dialect


class Compilable(Protocol):
    """Выражение, текст которого измеряет подмена: тип держит проверку, а не глушит её."""

    def compile(self, **kwargs: object) -> object: ...


class StubResult:
    def __init__(self, *, ids: tuple[int, ...] = (), rows: tuple[object, ...] = ()) -> None:
        self._ids = ids
        self._rows = rows

    def scalars(self) -> StubResult:
        return self

    def all(self) -> tuple[int, ...] | tuple[object, ...]:
        return self._ids or self._rows

    def first(self) -> object | None:
        return self._rows[0] if self._rows else None

    def scalar_one_or_none(self) -> int | None:
        return self._ids[0] if self._ids else None


class StubSession:
    """Пишет текст каждого запроса и отвечает заранее известным; отказ — исключение.

    `count_of` задаёт ответ счётчика, `rows` — строки отношения. Если поле не задано, вызов
    обязан красить проверку как «запрос не ожидался», а не молчать.
    """

    def __init__(
        self,
        *,
        ids: tuple[int, ...] = (),
        rows: tuple[object, ...] = (),
        count_of: object = NO_COUNT_ANSWER,
        fail: BaseException | None = None,
    ) -> None:
        self.queries: list[str] = []
        self._ids = ids
        self._rows = rows
        self._count_of: object = count_of
        self._fail = fail

    def execute(self, statement: Compilable) -> StubResult:
        # Подмена измеряет текст запроса: именно он отвечает на вопрос «что ушло в базу»,
        # и порядок проверок держится текстом, а не домыслом о намерении писателя.
        self.queries.append(str(statement.compile(dialect=_DIALECT)))
        if self._fail is not None:
            raise self._fail
        text = self.queries[-1].lower()
        if "count(" in text:
            if self._count_of is NO_COUNT_ANSWER:
                raise AssertionError("счётчик ленты запросили, а ответа подмена не ждала")
            if self._count_of is None:
                return StubResult()
            return StubResult(ids=(cast("int", self._count_of),))
        if self._ids:
            return StubResult(ids=self._ids)
        return StubResult(rows=self._rows)


def as_session(stub: StubSession) -> Session:
    """Подмена сессии передаётся носителю как `Session`: тип держит границу, а не заглушку."""
    return cast("Session", stub)


def tape_table() -> Table:
    """`__table__` на классе mypy видит как `FromClause`: cast фиксирует, что это `Table`."""
    return cast("Table", StrategyEventRecord.__table__)


def record_of(event: lc.StrategyEvent) -> StrategyEventRecord:
    row = store.row_from_event(event)
    return StrategyEventRecord(
        strategy_id=row.strategy_id,
        seq=row.seq,
        ts=row.ts,
        kind=row.kind,
        record_digest=row.record_digest,
        payload=dict(row.payload),
    )


def _import_roots(source: str) -> list[str]:
    """Корни импортов модуля: второй источник правил заводится ровно так."""
    roots: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            roots.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.append(node.module)
    return sorted(roots)


class OrigFault(Exception):
    """Отказ драйвера с кодом состояния и именем ограничения — то, что читает писатель.

    Поля повторяет ошибку `psycopg`: `sqlstate` и `diag.constraint_name`. Подмена обязана нести
    именно их, иначе проверка измеряла бы разбор подмены, а не разбор отказа базы.
    """

    def __init__(self, sqlstate: str, constraint: str) -> None:
        super().__init__(f"{sqlstate}: {constraint}")
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(constraint_name=constraint)


def integrity_error(*, sqlstate: str, constraint: str) -> IntegrityError:
    """Отказ базы с кодом состояния и именем ограничения — ровно то, что читает писатель."""
    orig = OrigFault(sqlstate, constraint)
    return IntegrityError(
        "INSERT INTO strategy_events (strategy_id, seq) VALUES (%(strategy_id)s, %(seq)s)",
        {},
        orig,
    )


# ─── переход документ ↔ строка ────────────────────────────────────────────────────────────


def test_три_колонки_строки_ленты_сверяются_с_документом() -> None:
    """`seq`, `kind`, `ts` выписаны из документа, и перечень закрыт именно этой тройкой.

    Любая из трёх колонок может разойтись с документом сама по себе: у базы нет имени файла,
    которое менялось бы вместе с клеткой, поэтому сверка колонок — отдельный шаг.
    """
    assert store.TAPE_ROW_COLUMNS == ("seq", "kind", "ts")
    assert len(store.TAPE_ROW_COLUMNS) >= store.MIN_TAPE_ROW_COLUMNS

    event = tape_three()[1]
    row = store.row_from_event(event)
    assert (row.seq, row.kind) == (event.seq, event.kind)
    assert row.ts == event.recorded_at
    assert row.strategy_id == event.strategy_uid
    assert row.record_digest == event.digest
    assert (
        tuple(name for name in ("seq", "kind", "ts") if hasattr(row, name))
        == store.TAPE_ROW_COLUMNS
    )


def test_обратный_переход_документ_строка_тождественен() -> None:
    """`event_from_row(row_from_event(e)) == e` — включая запись со свидетельством гейта.

    Если бы переход терял клетку, лента из базы сворачивалась бы в другое состояние, а отпечаток
    колонки перестал бы совпадать с отпечатком имени файла того же номера.
    """
    events = list(tape_three())
    events.append(
        _event(
            4,
            "contour_change",
            "draft",
            None,
            contour=Contour.PAPER.value,
            contour_prev=Contour.SANDBOX.value,
            at=datetime(2026, 12, 13, 9, 0, tzinfo=UTC),
            totp=True,
            gate=gate_evidence(),
        )
    )
    for event in events:
        restored = store.event_from_row(store.row_from_event(event))
        assert restored == event
        assert restored.digest == event.digest


def test_строка_не_несёт_документа_ленты_другой_версии() -> None:
    """`payload` другой формы документа — `TAPE_ROW_PAYLOAD_UNDECODABLE`, а не «состояния нет»."""
    row = store.TapeRow(
        strategy_id=UID,
        seq=1,
        ts=MOMENT,
        kind="created",
        payload={"event_schema": "strategy-event/0", "identity": {}, "instance": {}, "event": {}},
        record_digest=DIGEST_A,
    )
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.event_from_row(row)
    assert store.TAPE_ROW_PAYLOAD_UNDECODABLE in str(refusal.value)


def test_документ_чужого_экземпляра_называется_словом_расхождения() -> None:
    """Колонка `strategy_id` и документ одной строки обязаны назвать одного и того же."""
    event = creation()
    row = store.row_from_event(event)
    foreign = store.TapeRow(
        strategy_id=OTHER_UID,
        seq=row.seq,
        ts=row.ts,
        kind=row.kind,
        payload=dict(row.payload),
        record_digest=row.record_digest,
    )
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.event_from_row(foreign)
    assert store.TAPE_ROW_UID_DIVERGED in str(refusal.value)
    assert OTHER_UID in str(refusal.value)


def test_расхождение_каждой_колонки_называется_одним_словом() -> None:
    """Три выписанные колонки расходятся — одно слово `TAPE_ROW_COLUMN_DIVERGED`, не три."""
    event = tape_three()[2]
    base = store.row_from_event(event)
    variants = (
        store.TapeRow(
            strategy_id=base.strategy_id,
            seq=base.seq + 1,
            ts=base.ts,
            kind=base.kind,
            payload=dict(base.payload),
            record_digest=base.record_digest,
        ),
        store.TapeRow(
            strategy_id=base.strategy_id,
            seq=base.seq,
            ts=base.ts,
            kind="paused",
            payload=dict(base.payload),
            record_digest=base.record_digest,
        ),
        store.TapeRow(
            strategy_id=base.strategy_id,
            seq=base.seq,
            ts=datetime(2026, 12, 13, 12, 0, tzinfo=UTC),
            kind=base.kind,
            payload=dict(base.payload),
            record_digest=base.record_digest,
        ),
    )
    texts: list[str] = []
    for variant in variants:
        with pytest.raises(store.StrategyTapeRowError) as refusal:
            store.event_from_row(variant)
        texts.append(str(refusal.value))
    for text in texts:
        assert store.TAPE_ROW_COLUMN_DIVERGED in text
    # Все три расхождения названы в одном отказе, если испорчены все три колонки: иначе
    # читатель чинит первую найденную клетку и получает вторую находку через неделю.
    broken = store.TapeRow(
        strategy_id=base.strategy_id,
        seq=base.seq + 5,
        ts=datetime(2026, 12, 13, 13, 0, tzinfo=UTC),
        kind="stopped",
        payload=dict(base.payload),
        record_digest=base.record_digest,
    )
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.event_from_row(broken)
    assert str(refusal.value).count(store.TAPE_ROW_COLUMN_DIVERGED) == 1
    for marker in ("`seq`", "`kind`", "`ts`"):
        assert marker in str(refusal.value)


def test_порядок_решений_отказа_зафиксирован_разбором() -> None:
    """Повреждённый документ называется документом, а не расхождением колонок.

    Строка испорчена и по документу, и по колонкам: если переставить решения, читатель получил
    бы слово о колонках и чинил бы не то.
    """
    event = creation()
    base = store.row_from_event(event)
    payload = dict(base.payload)
    payload["event"] = {"kind": "created"}  # не хватает клетки — документ не читается
    broken = store.TapeRow(
        strategy_id=OTHER_UID,
        seq=9,
        ts=datetime(2026, 12, 14, 0, 0, tzinfo=UTC),
        kind="faulted",
        payload=payload,
        record_digest=DIGEST_B,
    )
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.event_from_row(broken)
    text = str(refusal.value)
    assert store.TAPE_ROW_PAYLOAD_UNDECODABLE in text
    assert store.TAPE_ROW_UID_DIVERGED not in text
    assert store.TAPE_ROW_COLUMN_DIVERGED not in text
    assert store.TAPE_ROW_DIGEST_DIVERGED not in text


def test_отпечаток_строки_пересчитывается_а_не_принимается() -> None:
    """`record_digest` ≠ каноническому телу её документа — это правка строки после публикации."""
    event = creation()
    row = store.row_from_event(event)
    rewritten = store.TapeRow(
        strategy_id=row.strategy_id,
        seq=row.seq,
        ts=row.ts,
        kind=row.kind,
        payload=dict(row.payload),
        record_digest=DIGEST_B,
    )
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.event_from_row(rewritten)
    text = str(refusal.value)
    assert store.TAPE_ROW_DIGEST_DIVERGED in text
    assert event.digest in text
    assert DIGEST_B in text
    # Тот же отпечаток обязан сохраниться при честном переходе: иначе «пересчёт» был бы отказом
    # на любой строке.
    assert store.event_from_row(row).digest == event.digest


def test_документ_строки_неизменяем_после_сборки() -> None:
    """`TapeRow.payload` — `MappingProxyType`: сверка не может править прочитанное.

    Иначе «пересчитали отпечаток» отличалось бы от «исправили клетку и посчитали заново».
    """
    row = store.row_from_event(creation())
    assert type(row.payload).__name__ == "mappingproxy"
    # `cast` — не подавление: правка намеренная, а отказывает сам `mappingproxy`. Тип
    # `Mapping[str, object]` запрещает присваивание, и mypy обязан это видеть; здесь мы
    # проверяем поведение носителя, а не убеждаем проверку типов.
    broken = cast("dict[str, object]", row.payload)
    with pytest.raises(TypeError):
        broken["event"] = {}


# ─── публикация: как читается отказ базы ──────────────────────────────────────────────────


def test_публикация_возвращает_номер_выданный_базой() -> None:
    """`append_tape_row` возвращает `id` из `RETURNING`, а не назначенный приложением."""
    session = StubSession(ids=(4242,))
    assert store.append_tape_row(as_session(session), creation()) == 4242
    query = session.queries[0]
    assert "RETURNING strategy_events.id" in query
    assert "INSERT INTO strategy_events" in query
    for column in ("strategy_id", "seq", "ts", "kind", "record_digest", "payload"):
        assert column in query
    assert "strategy_events.id" in query.split("RETURNING", 1)[1]


def test_вставка_не_подаёт_идентификатор_строки_и_не_правит_её() -> None:
    """`id` в списке колонок вставки есть только в `RETURNING`; `ON CONFLICT`/`UPDATE` нет.

    Приложение, которое подаёт `id`, назначило бы порядок строк вместо базы; «дописать или
    заменить» превратило бы уникальность номера в тихую правку опубликованной записи.
    """
    session = StubSession(ids=(7,))
    store.append_tape_row(as_session(session), creation())
    query = session.queries[0]
    columns = query.split("VALUES", 1)[0]
    assert "id" not in columns.split("(", 1)[1].split(")", 1)[0].split()
    assert "ON CONFLICT" not in query.upper()
    assert "UPDATE" not in query.upper().split("SET", 1)[0].replace("ON CONFLICT DO UPDATE", "")


def test_повтор_номера_отказывается_словом_публикации() -> None:
    """`23505` с именем стража — `TAPE_ROW_PUBLISHED`, а не «нарушение уникальности вообще»."""
    session = StubSession(
        fail=integrity_error(
            sqlstate=store.SQLSTATE_UNIQUE_VIOLATION, constraint=store.TAPE_GUARD_INDEX
        )
    )
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.append_tape_row(as_session(session), creation())
    text = str(refusal.value)
    assert store.TAPE_ROW_PUBLISHED in text
    assert store.TAPE_GUARD_INDEX in text
    assert store.SQLSTATE_UNIQUE_VIOLATION in text


def test_чужое_нарушение_называет_имя_ограничения() -> None:
    """`23505` другого ограничения и отказ без кода — `TAPE_ROW_CONSTRAINT_UNRECOGNIZED`."""
    cases = (
        integrity_error(
            sqlstate=store.SQLSTATE_UNIQUE_VIOLATION, constraint="ix_strategy_events_ts"
        ),
        integrity_error(sqlstate="23514", constraint="ck_strategy_events_seq_positive"),
        integrity_error(sqlstate="", constraint=""),
    )
    texts: list[str] = []
    for failure in cases:
        session = StubSession(fail=failure)
        with pytest.raises(store.StrategyTapeRowError) as refusal:
            store.append_tape_row(as_session(session), creation())
        texts.append(str(refusal.value))
    for text in texts:
        assert store.TAPE_ROW_CONSTRAINT_UNRECOGNIZED in text
        assert store.TAPE_ROW_PUBLISHED not in text
    assert "ck_strategy_events_seq_positive" in texts[1]
    assert "23514" in texts[1]
    assert "без имени" in texts[2]
    assert "неизвестен" in texts[2]


def test_пустой_ответ_возвращаемого_номера_отказывается() -> None:
    """Вставка без ошибки и без строки — `TAPE_ROW_COUNT_DIVERGED`, а не «опубликовано»."""
    session = StubSession(ids=())
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.append_tape_row(as_session(session), creation())
    assert store.TAPE_ROW_COUNT_DIVERGED in str(refusal.value)


def test_число_записей_сверяется_двумя_счётами() -> None:
    """`count(*)` и число разобранных записей свёртки обязаны сойтись.

    Расхождение означает, что часть ленты не прочитана, а неполная лента читается другим
    состоянием экземпляра: молчать здесь — значит показать неверное состояние.
    """
    events = tape_three()
    rows = tuple(record_of(event) for event in events)
    session = StubSession(rows=rows, count_of=len(rows) + 1)
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.load_instance_state(as_session(session), UID)
    assert store.TAPE_ROW_COUNT_DIVERGED in str(refusal.value)

    agree = StubSession(rows=rows, count_of=len(rows))
    facts = store.load_instance_state(as_session(agree), UID)
    assert facts.event_count == len(events)
    assert any("count(" in query.lower() for query in agree.queries)
    assert any("strategy_events.strategy_id = " in query for query in agree.queries)


def test_число_строк_без_значения_называется_отказом() -> None:
    """Счётчик не вернул значения — это «счёт не состоялся», а не «ноль записей»."""
    session = StubSession(count_of=None)
    with pytest.raises(store.StrategyTapeRowError) as refusal:
        store.count_tape_rows(as_session(session), UID)
    assert store.TAPE_ROW_COUNT_DIVERGED in str(refusal.value)
    assert "не вернул значения" in str(refusal.value)
    assert session.queries
    assert "count(" in session.queries[0].lower()


def test_чтение_строки_называет_свои_четыре_отказа() -> None:
    """`event_from_row` отвечает четырьмя словами; порядок перечня — от документа к отпечатку."""
    reading = (
        store.TAPE_ROW_PAYLOAD_UNDECODABLE,
        store.TAPE_ROW_UID_DIVERGED,
        store.TAPE_ROW_COLUMN_DIVERGED,
        store.TAPE_ROW_DIGEST_DIVERGED,
        store.TAPE_ROW_COUNT_DIVERGED,
    )
    for word in reading:
        assert word in store.TAPE_ROW_REFUSALS
    assert len(reading) >= 4
    source = STORE_PATH.read_text(encoding="utf-8")
    for word in reading:
        assert source.count(word) >= 2, f"слово `{word}` перестало звучать в носителе"


def test_отказы_носителя_замкнуты_и_каждое_слово_достижимо() -> None:
    """Перечень закрыт: семь слов, и у каждого есть своя проверка в этом файле."""
    assert len(store.TAPE_ROW_REFUSALS) >= store.MIN_TAPE_ROW_REFUSALS
    assert set(store.TAPE_ROW_REFUSALS) == {
        store.TAPE_ROW_PAYLOAD_UNDECODABLE,
        store.TAPE_ROW_UID_DIVERGED,
        store.TAPE_ROW_COLUMN_DIVERGED,
        store.TAPE_ROW_DIGEST_DIVERGED,
        store.TAPE_ROW_PUBLISHED,
        store.TAPE_ROW_CONSTRAINT_UNRECOGNIZED,
        store.TAPE_ROW_COUNT_DIVERGED,
    }
    here = Path(__file__).read_text(encoding="utf-8")
    for word in store.TAPE_ROW_REFUSALS:
        assert here.count(word) >= 2, (
            f"словом `{word}` в этом файле больше ничего не измеряется: отказ остался перечислен, "
            "но стал недостижим"
        )
    assert "TAPE_ROW_REFUSALS" in here


def test_идентификатор_проверяется_до_обращения_в_базу() -> None:
    """Чужой идентификатор отказывает до запроса: «нет такой ленты» ≠ «лента пуста»."""
    session = StubSession(fail=AssertionError("запрос к базе при неверном идентификаторе"))
    for bad in ("", "st-", "ST-0A1B2C3D4E5F", "st/../etc", "x" * 65):
        with pytest.raises(StrategyParamsSetupError):
            store.read_tape_rows(as_session(session), bad)
        with pytest.raises(StrategyParamsSetupError):
            store.count_tape_rows(as_session(session), bad)
        with pytest.raises(StrategyParamsSetupError):
            store.newest_tape_row(as_session(session), bad)
    assert session.queries == []


def test_последняя_строка_пустой_ленты_не_отказ() -> None:
    """Пустая лента — `None`: страница отвечает на «чего нет» словами, состояние — свёртка."""
    session = StubSession(rows=())
    assert store.newest_tape_row(as_session(session), UID) is None
    query = session.queries[0]
    assert "LIMIT" in query.upper()
    assert "ORDER BY strategy_events.seq DESC" in query
    assert "strategy_events.id" not in query.split("ORDER BY", 1)[1], (
        "последнюю запись стали искать по идентификатору строки: `id` — порядок вставки, а он "
        "не обещает порядок ленты после восстановления из копии"
    )


def test_порядок_чтения_задаёт_номер_а_не_идентификатор_строки() -> None:
    """`read_tape_rows` упорядочен по `seq`: `id` — порядок вставки, а он не обещает порядок ленты."""
    session = StubSession(rows=())
    store.read_tape_rows(as_session(session), UID)
    query = session.queries[0]
    assert "ORDER BY strategy_events.seq" in query
    assert "strategy_events.id" not in query.split("ORDER BY", 1)[1]


def test_свёртка_ленты_из_строк_базы_совпадает_со_свёрткой_документов() -> None:
    """Два положения дают одно состояние: `InstanceFacts` из базы == из документной ленты."""
    events = tape_three()
    session = StubSession(rows=tuple(record_of(event) for event in events), count_of=len(events))
    from_base = store.load_instance_state(as_session(session), UID)
    from_documents = lc.fold_instance(events)
    assert from_base == from_documents
    assert from_base.state == "running"
    assert from_base.version == 1


def test_разрыв_номера_называет_свёртка_а_не_писатель() -> None:
    """Номера 1 и 3 без 2: писатель строк разрыва не видит, разрыв называет свёртка.

    Так названа граница среза: протокол «какой следующий номер» — не этот срез (`ADR-095` п. 8).
    """
    events = (creation(), _event(3, "admitted", "armed", "draft"))
    session = StubSession(rows=tuple(record_of(event) for event in events), count_of=len(events))
    with pytest.raises(lc.StrategyLifecycleError) as refusal:
        store.load_instance_state(as_session(session), UID)
    assert lc.REFUSAL_TAPE_HOLE in str(refusal.value)
    assert store.TAPE_ROW_COUNT_DIVERGED not in str(refusal.value)


def test_номера_и_охрана_живут_одной_константой_носителя() -> None:
    """Имя стража и код состояния — одна величина у слоя и у модели: литералов в ветвях нет."""
    source = STORE_PATH.read_text(encoding="utf-8")
    definition = source.split("TAPE_GUARD_INDEX: Final", 1)[1].split("\n", 1)[1]
    assert (
        definition.count(f'"{store.TAPE_GUARD_INDEX}"') == 0
    ), "имя стража вписано литералом в ветвь разбора: отношение и разбор разошлись бы молча"
    assert (
        definition.count(f'"{store.SQLSTATE_UNIQUE_VIOLATION}"') == 0
    ), "код состояния вписан литералом в ветвь разбора: второе число разошлось бы с константой"
    table_names = [index.name for index in tape_table().indexes]
    assert store.TAPE_GUARD_INDEX in table_names
    guard = next(i for i in tape_table().indexes if i.name == store.TAPE_GUARD_INDEX)
    assert guard.unique
    assert tuple(c.name for c in guard.columns) == ("strategy_id", "seq")


def test_номера_записей_нулевой_и_отрицательный_отказывают() -> None:
    """`seq` держит границу слой ленты: писатель строк не имел бы права её ослабить."""
    for bad in (0, -1):
        with pytest.raises(lc.StrategyEventRecordError):
            _event(bad, "created", "draft", None)


def test_носитель_строк_не_открывает_сессию_и_не_знает_о_веб_слое() -> None:
    """Граница «носитель ↔ процессы»: `sessionmaker`, `create_engine`, `web` в носителе запрещены."""
    source = STORE_PATH.read_text(encoding="utf-8")
    for needle in ("sessionmaker(", "create_engine(", "get_session(", "packages.web", "apps/"):
        assert needle not in source, f"носитель строк содержит `{needle}`: второй вход в базу"
    cleaned = _import_roots(source)
    allowed = {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "sqlalchemy",
        "sqlalchemy.exc",
        "sqlalchemy.orm",
        "packages.storage.models",
        "packages.strategy_engine.lifecycle",
        "packages.strategy_engine.params",
        "typing",
        "types",
    }
    assert set(cleaned) <= allowed, f"носитель тянет импорт вне перечня: {set(cleaned) - allowed}"
    assert set(allowed) <= set(cleaned), (
        f"разрешённые импорты больше не используются: {set(allowed) - set(cleaned)} — перечень "
        "нужно переснять вместе с кодом, а не копить"
    )


def test_носитель_строк_не_зовёт_функций_файлового_положения() -> None:
    """Ни `pathlib`, ни `append_event`, ни `read_events` — свёртка одна, второго чтения нет."""
    source = STORE_PATH.read_text(encoding="utf-8")
    for needle in (
        "pathlib",
        "append_event(",
        "read_events(",
        "newest_event(",
        "open(",
        "json.dumps",
    ):
        assert needle not in source, f"носитель строк обращается к файловому положению: `{needle}`"


def test_документ_ленты_в_строке_остаётся_документом_ленты() -> None:
    """`payload` — тот же `strategy-event/1`, что пишет слой: второй грамматики нет."""
    payload = store.row_from_event(tape_three()[1]).payload
    assert payload["event_schema"] == lc.EVENT_SCHEMA
    assert set(payload) == set(lc.ROOT_KEYS)
    identity = cast("Mapping[str, object]", payload["identity"])
    section = cast("Mapping[str, object]", payload["event"])
    assert identity["seq"] == 2
    assert section["kind"] == "admitted"


def test_род_записи_не_пуст_в_модели_а_перечень_держит_слой() -> None:
    """База сверяет непустоту рода; закрытый перечень родов — у слоя ленты, и он не пуст."""
    checks = {
        str(c.name): str(c.sqltext)
        for c in tape_table().constraints
        if isinstance(c, CheckConstraint)
    }
    assert checks.get("ck_strategy_events_kind_not_blank") == "kind <> ''"
    assert (
        "ck_strategy_events_kind_domain" not in checks
    ), "в схеме появился перечень родов: второй список значений разошёлся бы со слоем ленты"
    assert len(lc.EVENT_KINDS) >= 12
    assert "contour_change" in lc.EVENT_KINDS


def test_строка_модели_и_строка_носителя_называют_один_и_тот_же_отпечаток() -> None:
    """Колонка `record_digest` обязана быть в модели и сверяться носителем одним словом."""
    assert "record_digest" in {c.name for c in tape_table().columns}
    guard = next(
        c
        for c in tape_table().constraints
        if isinstance(c, CheckConstraint) and c.name == "ck_strategy_events_record_digest_format"
    )
    assert "record_digest" in str(guard.sqltext)
    assert store.TAPE_ROW_DIGEST_DIVERGED in STORE_PATH.read_text(encoding="utf-8")


def test_ошибки_носителя_остаются_ошибками_документа_ленты() -> None:
    """Род ошибки — `StrategyEventRecordError`: находка базы читается тем же классом, что файловая."""
    assert issubclass(store.StrategyTapeRowError, lc.StrategyEventRecordError)
    assert issubclass(store.StrategyTapeRowError, lc.StrategyLifecycleError)


def test_публичное_лицо_носителя_замкнуто() -> None:
    """`__all__` перечисляет лицо слоя; лишнего публичного имени в модуле нет."""
    tree = ast.parse(STORE_PATH.read_text(encoding="utf-8"))
    defined = {node.name for node in tree.body if isinstance(node, ast.FunctionDef | ast.ClassDef)}
    defined |= {
        node.target.id
        for node in tree.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    }
    exported = set(store.__all__)
    public = {name for name in defined if not name.startswith("_")}
    assert exported >= public, (
        f"из публичного лица носителя пропали имена: {sorted(public - exported)} — читатель слоя "
        "перестанет их видеть, а проверка состава носителя их больше не держит"
    )
    ghost = sorted(name for name in exported if name not in public and not name.startswith("TAPE_"))
    assert not ghost, f"`__all__` называет имена, которых в модуле нет: {ghost}"
    for name in ("row_from_event", "event_from_row", "append_tape_row", "load_instance_state"):
        assert name in exported
