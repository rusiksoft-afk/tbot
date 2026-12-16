"""Оффлайновая половина range-загрузчика истории (`ADR-109`, срез `T-206` `R2`).

Носители (`ADR-098`, `ADR-099`) подменены харнесом **на уровне функций слоя**: харнес держит
строку задания, переносные переходы по **настоящей** таблице `HISTORY_JOB_TRANSITIONS` и
ряды свечи с **настоящей** семантикой предиката `ADR-098` (закрытый ряд не понижается, равный
повтор — удержание). Это названное разделение ответственности, а не экономия: правила самих
носителей доказаны их оффлайновыми и живыми проверками (`ADR-098`, `ADR-099`), а здесь
проверяется **таблица решений загрузчика**: порядок вызовов, границы окна, атомарность окна
через откат, род и слово остановки, поля отчёта и инвариант «закоммиченные ряды покрыты
закоммиченным чекпойнтом». Живая половина на настоящей базе — в job'е `миграции`
(`tests/integration/test_history_loader_db.py`).

Приём подставного оператора — `ADR-105` `R5` (подставной оператор правит тот же объект) и
`ADR-100` (порт подаёт вызывающий слой, подмены в слое нет).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from itertools import pairwise
from typing import Any, cast

import pytest
from sqlalchemy.orm import Session

from packages.market_data import history as loader
from packages.market_data.history import (
    HISTORY_ANSWER_REFUSALS,
    HISTORY_ARG_REFUSALS,
    INTERVAL_BROKER_LIMITS,
    INTERVAL_SECONDS,
    LOAD_ALREADY_FINISHED,
    LOAD_ANSWER_INTERVAL_MISMATCH,
    LOAD_ANSWER_OVER_INTERVAL_LIMIT,
    LOAD_ANSWER_ROW_TYPE,
    LOAD_ANSWER_ROWS_HAVE_DUPLICATES,
    LOAD_ANSWER_ROWS_NOT_SORTED,
    LOAD_ANSWER_TS_OUTSIDE_WINDOW,
    LOAD_ANSWER_UID_MISMATCH,
    LOAD_COMPLETED,
    LOAD_REFUSAL_ANSWER,
    LOAD_REFUSAL_SOURCE,
    LOAD_REFUSAL_STATE,
    LOAD_REFUSAL_WRITE,
    LOAD_STOPPED_ANSWER,
    LOAD_STOPPED_SOURCE,
    LOAD_STOPPED_STATE,
    LOAD_STOPPED_STATE_CONCURRENT,
    LOAD_STOPPED_WRITE,
    AnswerVerdict,
    CandleWindowSource,
    HistorySetupError,
    LoadReport,
    WindowOutcome,
    WindowPlan,
    build_window_plan,
    inspect_window_answer,
    load_history_range,
    load_source_guard,
    require_known_interval,
    require_port_shape,
)
from packages.storage.candles import (
    CANDLE_KEPT,
    CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED,
    CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN,
    CANDLE_KEPT_EQUAL_REDELIVERY,
    CANDLE_REPLACED,
    CANDLE_REPLACED_BY_SOURCE,
    CANDLE_WRITE_NO_PARTITION,
    CANDLE_WRITTEN,
    CANDLE_WRITTEN_NEW_ROW,
    CandleRow,
    CandleRowError,
    CandleWriteOutcome,
)
from packages.storage.history_jobs import (
    HISTORY_JOB_ADVANCE_STATES,
    HISTORY_JOB_FINISH_WITHOUT_PROGRESS,
    HISTORY_JOB_KEPT_EXISTING,
    HISTORY_JOB_KEPT_EXISTING_ROW,
    HISTORY_JOB_OPENED,
    HISTORY_JOB_OPENED_NEW_ROW,
    HISTORY_JOB_PROGRESS_KEPT,
    HISTORY_JOB_PROGRESS_KEPT_EQUAL,
    HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
    HISTORY_JOB_PROGRESS_MOVED,
    HISTORY_JOB_PROGRESS_MOVED_FORWARD,
    HISTORY_JOB_PROGRESS_NOT_ALLOWED,
    HISTORY_JOB_STATE_CHANGED,
    HISTORY_JOB_STATE_CHANGED_BY_TRANSITION,
    HISTORY_JOB_STATE_KEPT,
    HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE,
    HISTORY_JOB_STATE_TRANSITION_REFUSED,
    HISTORY_JOB_TRANSITIONS,
    REASON_MAX_CHARS,
    HistoryJobError,
    HistoryJobKey,
    HistoryJobResult,
    HistoryJobRow,
)
from packages.storage.models import (  # имена состояний экспортирует модель (`ADR-099` п. 4)
    HISTORY_JOB_FAILED_STATE,
    HISTORY_JOB_FINISHED_STATE,
    HISTORY_JOB_IN_PROGRESS_STATE,
    HISTORY_JOB_PENDING_STATE,
)

UPDATED_AT = datetime(2024, 1, 1, tzinfo=UTC)


def moment(day: int = 1, hour: int = 0, minute: int = 0, second: int = 0) -> datetime:
    return datetime(2024, 3, day, hour, minute, second, tzinfo=UTC)


KEY = HistoryJobKey(uid="ci-t206-loader", interval="5SEC", from_ts=moment(1), to_ts=moment(1, 10))
#: Для `5SEC` потолки `§3.7` — 2500 рядов и глубина запроса ≤200 минут; связывающая — глубина:
#: окно = 12 000 с. Диапазон 10 ч = 36 000 с → ровно три окна по 12 000 секунд.
WINDOW_SECONDS = 12_000


def candle(
    ts: datetime,
    *,
    uid: str = KEY.uid,
    interval: str = KEY.interval,
    close: str = "100.0",
    is_complete: bool = True,
) -> CandleRow:
    price = Decimal(close)
    return CandleRow(
        uid=uid,
        interval=interval,
        ts=ts,
        open=price,
        high=price,
        low=price,
        close=price,
        volume=1,
        is_complete=is_complete,
        source="EXCHANGE",
    )


def grid(start: datetime, count: int, step_seconds: int = 5) -> tuple[CandleRow, ...]:
    return tuple(candle(start + timedelta(seconds=index * step_seconds)) for index in range(count))


# --- харнес носителей -------------------------------------------------------------------------------


class SourceFailure(Exception):
    """Штатный отказ порта источника для сценарных проверок."""


@dataclass
class _JobState:
    checkpoint_ts: datetime | None
    state: str
    error: str | None


class Harness:
    """Строка задания, ряды свечи и журнал событий вместо живой базы.

    Переходы состояния идут по **настоящей** таблице `HISTORY_JOB_TRANSITIONS` носителя
    (`ADR-099`), шаг чекпойнта — по **настоящему**_closed-state правилу
    (`HISTORY_JOB_ADVANCE_STATES`), запись свечи — по **настоящему** предикату `ADR-098`
    (закрытый ряд не понижается; равная доставка — удержание). Ряды окна копятся в
    `pending_candles` и вливаются только на `commit` — этим доказывается атомарность окна.
    """

    def __init__(self) -> None:
        self.rows: dict[tuple[str, str, datetime, datetime], _JobState] = {}
        self.committed_candles: dict[tuple[str, str, datetime], CandleRow] = {}
        self.pending_candles: dict[tuple[str, str, datetime], CandleRow] = {}
        self.events: list[str] = []
        self.force_begin_error: str | None = None
        self.force_finish_error: str | None = None
        self.force_advance_error: str | None = None
        self.drop_after_begin = False
        self.external_checkpoint: datetime | None = None
        self.external_at_call = 0
        self.advance_calls = 0
        self.partition_refusal_at: datetime | None = None

    # --- сеанс ---

    def commit(self) -> None:
        self.events.append("commit")
        self.committed_candles.update(self.pending_candles)
        self.pending_candles.clear()

    def rollback(self) -> None:
        self.events.append("rollback")
        self.pending_candles.clear()

    # --- носитель истории ---

    def _read(self, key: HistoryJobKey) -> _JobState | None:
        return self.rows.get((key.uid, key.interval, key.from_ts, key.to_ts))

    def _row(self, key: HistoryJobKey) -> HistoryJobRow:
        state = self.rows[(key.uid, key.interval, key.from_ts, key.to_ts)]
        return HistoryJobRow(
            uid=key.uid,
            interval=key.interval,
            from_ts=key.from_ts,
            to_ts=key.to_ts,
            checkpoint_ts=state.checkpoint_ts,
            state=state.state,
            error=state.error,
            updated_at=UPDATED_AT,
        )

    def open_history_job(self, session: object, key: HistoryJobKey) -> HistoryJobResult:
        self.events.append("open")
        stored = self._read(key)
        if stored is not None:
            return HistoryJobResult(
                verdict=HISTORY_JOB_KEPT_EXISTING,
                reason=HISTORY_JOB_KEPT_EXISTING_ROW,
                row=self._row(key),
            )
        self.rows[(key.uid, key.interval, key.from_ts, key.to_ts)] = _JobState(
            checkpoint_ts=None, state=HISTORY_JOB_PENDING_STATE, error=None
        )
        return HistoryJobResult(
            verdict=HISTORY_JOB_OPENED,
            reason=HISTORY_JOB_OPENED_NEW_ROW,
            row=self._row(key),
        )

    def begin_history_job(self, session: object, key: HistoryJobKey) -> HistoryJobResult:
        self.events.append("begin")
        if self.force_begin_error is not None:
            if self.drop_after_begin:
                # Находка `R821`: строка исчезла между переходом и перечиткой —
                # перечитка обязана увидеть отсутствие строки, а не прежнее состояние.
                self.rows.pop((key.uid, key.interval, key.from_ts, key.to_ts), None)
            raise HistoryJobError(self.force_begin_error, "проверка: нас опередил другой держатель")
        state = self.rows[(key.uid, key.interval, key.from_ts, key.to_ts)]
        if state.state == HISTORY_JOB_IN_PROGRESS_STATE:
            return HistoryJobResult(
                verdict=HISTORY_JOB_STATE_KEPT,
                reason=HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE,
                row=self._row(key),
            )
        if (state.state, HISTORY_JOB_IN_PROGRESS_STATE) not in HISTORY_JOB_TRANSITIONS:
            raise HistoryJobError(
                HISTORY_JOB_STATE_TRANSITION_REFUSED, "проверка: перехода нет в таблице"
            )
        state.state = HISTORY_JOB_IN_PROGRESS_STATE
        return HistoryJobResult(
            verdict=HISTORY_JOB_STATE_CHANGED,
            reason=HISTORY_JOB_STATE_CHANGED_BY_TRANSITION,
            row=self._row(key),
        )

    def advance_history_job_checkpoint(
        self, session: object, key: HistoryJobKey, moment_value: datetime
    ) -> HistoryJobResult:
        self.events.append("advance")
        state = self.rows[(key.uid, key.interval, key.from_ts, key.to_ts)]
        if self.force_advance_error is not None:
            # Находка `P2003`: отказ шага чекпойпта ролью-владельцем/носителем —
            # ветвь остановки рода «состояние» посреди прогона.
            raise HistoryJobError(
                self.force_advance_error, "проверка: шаг чекпойнта не принят носителем"
            )
        if self.external_checkpoint is not None and self.advance_calls == self.external_at_call:
            state.checkpoint_ts = self.external_checkpoint
        self.advance_calls += 1
        if state.state not in HISTORY_JOB_ADVANCE_STATES:
            raise HistoryJobError(
                HISTORY_JOB_PROGRESS_NOT_ALLOWED, "проверка: состояние не в работе"
            )
        if state.checkpoint_ts == moment_value:
            return HistoryJobResult(
                verdict=HISTORY_JOB_PROGRESS_KEPT,
                reason=HISTORY_JOB_PROGRESS_KEPT_EQUAL,
                row=self._row(key),
            )
        if state.checkpoint_ts is not None and state.checkpoint_ts > moment_value:
            return HistoryJobResult(
                verdict=HISTORY_JOB_PROGRESS_KEPT,
                reason=HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
                row=self._row(key),
            )
        state.checkpoint_ts = moment_value
        return HistoryJobResult(
            verdict=HISTORY_JOB_PROGRESS_MOVED,
            reason=HISTORY_JOB_PROGRESS_MOVED_FORWARD,
            row=self._row(key),
        )

    def finish_history_job(self, session: object, key: HistoryJobKey) -> HistoryJobResult:
        self.events.append("finish")
        state = self.rows[(key.uid, key.interval, key.from_ts, key.to_ts)]
        if self.force_finish_error is not None:
            raise HistoryJobError(
                self.force_finish_error, "проверка: принудительный отказ перехода"
            )
        if state.checkpoint_ts != key.to_ts:
            raise HistoryJobError(
                HISTORY_JOB_FINISH_WITHOUT_PROGRESS, "проверка: чекпойнт не доведён до края"
            )
        state.state = HISTORY_JOB_FINISHED_STATE
        return HistoryJobResult(
            verdict=HISTORY_JOB_STATE_CHANGED,
            reason=HISTORY_JOB_STATE_CHANGED_BY_TRANSITION,
            row=self._row(key),
        )

    def fail_history_job(
        self, session: object, key: HistoryJobKey, reason_text: str
    ) -> HistoryJobResult:
        self.events.append("fail")
        state = self.rows[(key.uid, key.interval, key.from_ts, key.to_ts)]
        state.state = HISTORY_JOB_FAILED_STATE
        state.error = reason_text
        return HistoryJobResult(
            verdict=HISTORY_JOB_STATE_CHANGED,
            reason=HISTORY_JOB_STATE_CHANGED_BY_TRANSITION,
            row=self._row(key),
        )

    def find_history_job(self, session: object, key: HistoryJobKey) -> HistoryJobRow | None:
        self.events.append("find")
        if self._read(key) is None:
            return None
        return self._row(key)

    # --- носитель свечей ---

    def upsert_candle(self, session: object, row: CandleRow) -> CandleWriteOutcome:
        self.events.append("upsert")
        stamp = (row.uid, row.interval, row.ts)
        if self.partition_refusal_at is not None and row.ts == self.partition_refusal_at:
            raise CandleRowError(
                CANDLE_WRITE_NO_PARTITION,
                f"нет партиции месяца {row.ts:%Y%m}: проверка сценария остановки записи",
            )
        stored = {**self.committed_candles, **self.pending_candles}.get(stamp)
        if stored is None:
            self.pending_candles[stamp] = row
            return CandleWriteOutcome(
                verdict=CANDLE_WRITTEN,
                reason=CANDLE_WRITTEN_NEW_ROW,
                stored=row,
                changed=True,
            )
        same_body = (
            stored.open,
            stored.high,
            stored.low,
            stored.close,
            stored.volume,
            stored.is_complete,
            stored.source,
        ) == (row.open, row.high, row.low, row.close, row.volume, row.is_complete, row.source)
        if stored.is_complete is not True and not same_body:
            self.pending_candles[stamp] = row
            return CandleWriteOutcome(
                verdict=CANDLE_REPLACED,
                reason=CANDLE_REPLACED_BY_SOURCE,
                stored=row,
                changed=True,
            )
        if same_body:
            return CandleWriteOutcome(
                verdict=CANDLE_KEPT,
                reason=CANDLE_KEPT_EQUAL_REDELIVERY,
                stored=stored,
                changed=False,
            )
        reason = (
            CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED
            if row.is_complete is not True
            else CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN
        )
        return CandleWriteOutcome(verdict=CANDLE_KEPT, reason=reason, stored=stored, changed=False)


class FakeSession:
    """Сеанс-двойник: `commit`/`rollback` идут в харнес, рядовых `execute` у слоя нет."""

    def __init__(self, harness: Harness) -> None:
        self.harness = harness

    def commit(self) -> None:
        self.harness.commit()

    def rollback(self) -> None:
        self.harness.rollback()


class ScriptPort:
    """Порта-двойник: скрипт исходов на окно + журнал вызовов (проверяются границы окна)."""

    def __init__(self, outcomes: Sequence[object]) -> None:
        self.outcomes = outcomes
        self.calls: list[tuple[str, str, str, datetime, datetime, int]] = []

    def fetch_window(
        self,
        uid: str,
        interval: str,
        source: str,
        since: datetime,
        until: datetime,
        limit: int,
    ) -> tuple[CandleRow, ...]:
        self.calls.append((uid, interval, source, since, until, limit))
        if len(self.calls) > len(self.outcomes):
            raise AssertionError(f"порт вызван {len(self.calls)}-й раз, сценарий этого не ждал")
        outcome = self.outcomes[len(self.calls) - 1]
        if isinstance(outcome, Exception):
            raise outcome
        return cast("tuple[CandleRow, ...]", outcome)


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch) -> Harness:
    h = Harness()
    monkeypatch.setattr(loader, "open_history_job", h.open_history_job)
    monkeypatch.setattr(loader, "begin_history_job", h.begin_history_job)
    monkeypatch.setattr(loader, "advance_history_job_checkpoint", h.advance_history_job_checkpoint)
    monkeypatch.setattr(loader, "finish_history_job", h.finish_history_job)
    monkeypatch.setattr(loader, "fail_history_job", h.fail_history_job)
    monkeypatch.setattr(loader, "find_history_job", h.find_history_job)
    monkeypatch.setattr(loader, "upsert_candle", h.upsert_candle)
    return h


def run_loader(
    harness_obj: Harness,
    port: CandleWindowSource,
    key: HistoryJobKey = KEY,
    source: str = "EXCHANGE",
) -> LoadReport:
    return load_history_range(cast("Session", FakeSession(harness_obj)), key, port, source)


# --- проверки аргументов: до всякого слова слоя ---------------------------------------------------


def test_порт_без_fetch_window_отказывается_словом_формы_порта() -> None:
    with pytest.raises(HistorySetupError) as caught:
        require_port_shape(object())
    assert caught.value.reason == loader.LOAD_ARG_PORT_SHAPE


def test_порт_с_невызываемым_атрибутом_отказывается_тем_же_словом() -> None:
    class _Broken:
        fetch_window = 1

    with pytest.raises(HistorySetupError) as caught:
        require_port_shape(_Broken())
    assert caught.value.reason == loader.LOAD_ARG_PORT_SHAPE


def test_протокольный_порт_проходит_проверку_формы() -> None:
    require_port_shape(ScriptPort([]))


@pytest.mark.parametrize("value", ["EXCHANGE", "INCLUDE_WEEKEND"])
def test_названный_способ_загрузки_принимается(value: str) -> None:
    assert load_source_guard(value) == value


def test_пустой_способ_отказывается_словом_не_указан() -> None:
    with pytest.raises(HistorySetupError) as caught:
        load_source_guard(None)
    assert caught.value.reason == loader.LOAD_ARG_SOURCE_NOT_GIVEN


@pytest.mark.parametrize("value", ["", "exchange", "TINKOFF", 7, object()])
def test_неспособ_загрузки_отказывается_словом_вне_перечня(value: object) -> None:
    with pytest.raises(HistorySetupError) as caught:
        load_source_guard(value)
    assert caught.value.reason == loader.LOAD_ARG_SOURCE_UNKNOWN


def test_unspecified_существует_в_тз_но_не_управляет_диапазоном() -> None:
    assert "UNSPECIFIED" in loader.MARKET_SOURCE_TOKENS
    with pytest.raises(HistorySetupError) as caught:
        load_source_guard("UNSPECIFIED")
    assert caught.value.reason == loader.LOAD_ARG_SOURCE_NOT_LOADER


@pytest.mark.parametrize("token", loader.MARKET_INTERVALS)
def test_каждый_токен_интервала_из_тз_распознан(token: str) -> None:
    assert require_known_interval(token) == token


def test_неизвестный_интервал_отказывается_словом_вне_перечня() -> None:
    for token in ("1SEC", "15SEC", "1HOUR", "1DAY"):  # таких написаний в §3.7 нет
        with pytest.raises(HistorySetupError) as caught:
            require_known_interval(token)
        assert caught.value.reason == loader.LOAD_ARG_INTERVAL_UNKNOWN
    assert require_known_interval("MONTH") == "MONTH"  # токен ТЗ распознан, но не загрузаем
    with pytest.raises(HistorySetupError) as caught_str:
        require_known_interval(None)
    assert caught_str.value.reason == loader.LOAD_ARG_INTERVAL_UNKNOWN


# --- реестры: один носитель чисел -------------------------------------------------------------------


def test_реестры_интервалов_совпадают_составом_и_порядком() -> None:
    assert tuple(INTERVAL_BROKER_LIMITS) == loader.MARKET_INTERVALS
    fixed = tuple(INTERVAL_SECONDS)
    assert fixed + loader.INTERVAL_ROW_SECONDS_UNFIXED == loader.MARKET_INTERVALS
    assert loader.INTERVAL_ROW_SECONDS_UNFIXED == ("MONTH",)
    assert tuple(loader.INTERVAL_REQUEST_DEPTH_SECONDS) == ("5SEC", "10SEC", "30SEC")


@pytest.mark.parametrize(
    ("token", "seconds"),
    [
        ("5SEC", 5),
        ("10SEC", 10),
        ("30SEC", 30),
        ("1MIN", 60),
        ("2MIN", 120),
        ("3MIN", 180),
        ("5MIN", 300),
        ("10MIN", 600),
        ("15MIN", 900),
        ("30MIN", 1800),
        ("HOUR", 3600),
        ("2HOUR", 7200),
        ("4HOUR", 14400),
        ("DAY", 86400),
        ("WEEK", 604800),
    ],
)
def test_длительность_ряда_каждого_токена(token: str, seconds: int) -> None:
    assert INTERVAL_SECONDS[token] == seconds


@pytest.mark.parametrize(
    ("token", "limit"),
    [
        ("5SEC", 2500),
        ("10SEC", 1250),
        ("30SEC", 2500),
        ("1MIN", 2400),
        ("2MIN", 1200),
        ("3MIN", 750),
        ("5MIN", 2400),
        ("10MIN", 1200),
        ("15MIN", 2400),
        ("30MIN", 1200),
        ("HOUR", 2400),
        ("2HOUR", 2400),
        ("4HOUR", 700),
        ("DAY", 2400),
        ("WEEK", 300),
        ("MONTH", 120),
    ],
)
def test_потолок_ряда_ответа_каждого_токена(token: str, limit: int) -> None:
    assert INTERVAL_BROKER_LIMITS[token] == limit


@pytest.mark.parametrize(
    ("token", "depth"),
    [("5SEC", 12_000), ("10SEC", 12_000), ("30SEC", 72_000)],
)
def test_потолок_глубины_одного_запроса_только_у_трёх_токенов(token: str, depth: int) -> None:
    assert loader.INTERVAL_REQUEST_DEPTH_SECONDS[token] == depth


def test_перечень_способов_выведен_из_полного_без_второго_списка() -> None:
    assert (
        tuple(item for item in loader.MARKET_SOURCE_TOKENS if item != "UNSPECIFIED")
        == loader.LOADER_SOURCE_TOKENS
    )


# --- план окон ---------------------------------------------------------------------------------------


def key_for(interval: str, span_seconds: int) -> HistoryJobKey:
    return HistoryJobKey(
        uid=KEY.uid,
        interval=interval,
        from_ts=moment(1),
        to_ts=moment(1) + timedelta(seconds=span_seconds),
    )


def full_window_seconds(token: str) -> int:
    """Эффективная ширина окна токена: рядовой потолок, срезанный глубиной запроса.`"""
    width = INTERVAL_SECONDS[token] * INTERVAL_BROKER_LIMITS[token]
    return min(width, loader.INTERVAL_REQUEST_DEPTH_SECONDS.get(token, width))


@pytest.mark.parametrize("token", INTERVAL_SECONDS)
def test_полная_ширина_окна_токена_это_ровно_одно_окно_с_рядовым_потолком(token: str) -> None:
    width = full_window_seconds(token)
    plan = build_window_plan(key_for(token, width), moment(1))
    assert len(plan) == 1
    assert plan[0].limit == INTERVAL_BROKER_LIMITS[token]
    assert plan[0].start == moment(1)
    assert plan[0].end == moment(1) + timedelta(seconds=width)


def test_глубина_запроса_режет_окно_ниже_рядового_потолка_для_5sec() -> None:
    # 2500 рядов по 5 с = 12 500 с глубины, а §3.7 разрешает одному запросу только 200 минут
    plan = build_window_plan(key_for("5SEC", 12_500), moment(1))
    assert len(plan) == 2
    assert plan[0].end - plan[0].start == timedelta(seconds=12_000)
    assert plan[1].end - plan[1].start == timedelta(seconds=500)
    assert plan[0].limit == 2500  # рядовый потолок окна не меняется от среза по глубине


def test_окно_на_один_ряд_длиннее_ширины_раскалывается_на_два() -> None:
    token = "5SEC"
    span = full_window_seconds(token) + INTERVAL_SECONDS[token]
    plan = build_window_plan(key_for(token, span), moment(1))
    assert len(plan) == 2
    assert plan[0].limit == plan[1].limit == INTERVAL_BROKER_LIMITS[token]
    assert plan[1].end - plan[1].start == timedelta(seconds=INTERVAL_SECONDS[token])


def test_план_покрывает_диапазон_без_разрывов_и_перекрытий() -> None:
    plan = build_window_plan(KEY, KEY.from_ts)
    assert plan[0].start == KEY.from_ts
    assert plan[-1].end == KEY.to_ts
    for earlier, later in pairwise(plan):
        assert earlier.end == later.start
    assert len(plan) == 3  # 36 000 с по 12 000 с глубины окна


def test_последнее_окно_короче_полной_ширины_и_это_то_же_правило_мин_края() -> None:
    tail_key = HistoryJobKey(
        uid=KEY.uid,
        interval="5SEC",
        from_ts=KEY.from_ts,
        to_ts=KEY.from_ts + timedelta(seconds=30_000),
    )
    plan = build_window_plan(tail_key, tail_key.from_ts)
    assert plan[-1].end - plan[-1].start < timedelta(seconds=WINDOW_SECONDS)
    assert plan[-1].limit == INTERVAL_BROKER_LIMITS["5SEC"]  # потолок не ужимается под остаток


def test_продолжение_с_середины_пропускает_покрытые_окна() -> None:
    resume = KEY.from_ts + timedelta(seconds=WINDOW_SECONDS)
    plan = build_window_plan(KEY, resume)
    assert len(plan) == 2
    assert plan[0].start == resume


def test_точка_продолжения_на_конце_диапазона_даёт_пустой_план() -> None:
    assert build_window_plan(KEY, KEY.to_ts) == ()


@pytest.mark.parametrize(
    "resume",
    [KEY.from_ts - timedelta(seconds=1), KEY.to_ts + timedelta(seconds=1)],
)
def test_точка_продолжения_вне_диапазона_отказывается_словом(resume: datetime) -> None:
    with pytest.raises(HistorySetupError) as caught:
        build_window_plan(KEY, resume)
    assert caught.value.reason == loader.LOAD_ARG_RESUME_OUTSIDE_RANGE


def test_месяц_из_тз_распознан_но_окно_по_нему_не_строится_словом() -> None:
    bad = HistoryJobKey(uid=KEY.uid, interval="MONTH", from_ts=KEY.from_ts, to_ts=KEY.to_ts)
    with pytest.raises(HistorySetupError) as caught:
        build_window_plan(bad, bad.from_ts)
    assert caught.value.reason == loader.LOAD_ARG_INTERVAL_UNLOADABLE


@pytest.mark.parametrize("limit", [0, -1])
def test_окно_с_неположительным_потолком_рядов_не_существует(limit: int) -> None:
    with pytest.raises(ValueError, match="неположительным потолком"):
        WindowPlan(start=moment(1), end=moment(2), limit=limit)


def test_пустое_или_перевёрнутое_окно_не_существует() -> None:
    with pytest.raises(ValueError, match="пусто или перевёрнуто"):
        WindowPlan(start=moment(2), end=moment(2), limit=10)
    with pytest.raises(ValueError, match="пусто или перевёрнуто"):
        WindowPlan(start=moment(3), end=moment(2), limit=10)


# --- разбор ответа порта -------------------------------------------------------------------------------


def full_plan() -> tuple[WindowPlan, ...]:
    return build_window_plan(KEY, KEY.from_ts)


def inspect(rows: tuple[CandleRow, ...], window: WindowPlan | None = None) -> AnswerVerdict:
    return inspect_window_answer(KEY, window or full_plan()[0], rows)


def test_пустой_ответ_порта_законен() -> None:
    verdict = inspect(())
    assert verdict.accepted
    assert verdict.reason is None


def test_ряд_чужого_типа_отвергается_словом_типа() -> None:
    verdict = inspect(cast("tuple[CandleRow, ...]", ("не_свеча",)))
    assert (verdict.accepted, verdict.reason) == (False, LOAD_ANSWER_ROW_TYPE)


def test_ряд_чужого_инструмента_отвергается_словом_uid() -> None:
    verdict = inspect((candle(moment(1), uid="другой"),))
    assert (verdict.accepted, verdict.reason) == (False, LOAD_ANSWER_UID_MISMATCH)


def test_ряд_чужого_интервала_отвергается_словом_интервала() -> None:
    verdict = inspect((candle(moment(1), interval="1MIN"),))
    assert (verdict.accepted, verdict.reason) == (False, LOAD_ANSWER_INTERVAL_MISMATCH)


@pytest.mark.parametrize(
    "ts",
    [
        moment(1) - timedelta(seconds=5),
        moment(1, 3, 28, 20),  # ровно край окна: [start, end) — half-open
        moment(1, 4),
    ],
)
def test_ряд_вне_окна_отвергается_словом_границ_окна(ts: datetime) -> None:
    verdict = inspect((candle(ts),))
    assert (verdict.accepted, verdict.reason) == (False, LOAD_ANSWER_TS_OUTSIDE_WINDOW)


def test_ряд_на_левом_краю_окна_внутри_окна() -> None:
    assert inspect((candle(moment(1)),)).accepted


def test_ряд_на_шаг_до_правого_края_внутри_окна() -> None:
    window = full_plan()[0]
    edge = window.end - timedelta(seconds=5)
    assert inspect((candle(edge),), window).accepted


def test_неубывающий_порядок_ряда_отвергается_словом_порядка() -> None:
    rows = (candle(moment(1, 0, 0, 10)), candle(moment(1, 0, 0, 5)))
    verdict = inspect(rows)
    assert (verdict.accepted, verdict.reason) == (False, LOAD_ANSWER_ROWS_NOT_SORTED)


def test_дубль_момента_в_одном_ответе_отвергается_словом_дубля() -> None:
    rows = (candle(moment(1, 0, 0, 5)), candle(moment(1, 0, 0, 5), close="99.0"))
    verdict = inspect(rows)
    assert (verdict.accepted, verdict.reason) == (False, LOAD_ANSWER_ROWS_HAVE_DUPLICATES)


def test_ответ_длиннее_потолка_интервала_отвергается_словом_лимита() -> None:
    window = full_plan()[0]
    rows = grid(window.start, window.limit + 1, step_seconds=4)  # умещаемся внутри окна по ts
    verdict = inspect(rows, window)
    assert (verdict.accepted, verdict.reason) == (False, LOAD_ANSWER_OVER_INTERVAL_LIMIT)


def test_ответ_ровно_потолка_интервала_принимается() -> None:
    window = full_plan()[0]
    assert inspect(grid(window.start, window.limit, step_seconds=4), window).accepted


def test_список_вместо_кортежа_разбор_не_смущает() -> None:
    assert inspect_window_answer(KEY, full_plan()[0], [candle(moment(1))]).accepted


def test_вердикт_принятия_не_имеет_слова_отказа() -> None:
    with pytest.raises(ValueError, match="не имеет слова отказа"):
        AnswerVerdict(True, LOAD_ANSWER_ROW_TYPE, "")


@pytest.mark.parametrize("word", ["LOAD_ANSWER_ВОЗДУХ", None, ""])
def test_отвергнутый_вердикт_без_своего_слова_не_существует(word: str | None) -> None:
    with pytest.raises(ValueError, match="вне закрытого перечня"):
        AnswerVerdict(False, word, "причина словами")


def test_отвергнутый_вердикт_без_текста_причины_не_существует() -> None:
    with pytest.raises(ValueError, match="обязан называть причину"):
        AnswerVerdict(False, LOAD_ANSWER_ROW_TYPE, "   ")


# --- инварианты записей отчёта --------------------------------------------------------------------------


def outcome(**overrides: object) -> WindowOutcome:
    fields: dict[str, Any] = {
        "start": moment(1),
        "end": moment(1, 1),
        "delivered": 2,
        "inserted": 1,
        "replaced": 1,
        "kept_equal": 0,
        "kept_closed": 0,
        "checkpoint_verdict": HISTORY_JOB_PROGRESS_MOVED,
        "checkpoint_reason": HISTORY_JOB_PROGRESS_MOVED_FORWARD,
    }
    fields.update(overrides)
    return WindowOutcome(**fields)


def test_исходы_записи_окна_обязаны_сойтись_с_доставленным() -> None:
    with pytest.raises(ValueError, match="не равны доставленному"):
        outcome(inserted=2)  # 2+1+0+0 != 2
    with pytest.raises(ValueError, match="не равны доставленному"):
        outcome(delivered=3)


def test_отрицательный_счётчик_окна_не_существует() -> None:
    with pytest.raises(ValueError, match="отрицательный счётчик окна"):
        outcome(kept_equal=-1)


def test_пара_остановки_чекпойнта_в_окно_не_попадает() -> None:
    with pytest.raises(ValueError, match="вне законных пар окна"):
        outcome(
            checkpoint_verdict=HISTORY_JOB_PROGRESS_KEPT,
            checkpoint_reason=HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
        )


def test_законные_пары_чекпойнта_окна_примаются() -> None:
    outcome()
    outcome(
        inserted=0,
        replaced=0,
        kept_equal=2,
        checkpoint_verdict=HISTORY_JOB_PROGRESS_KEPT,
        checkpoint_reason=HISTORY_JOB_PROGRESS_KEPT_EQUAL,
    )


def report(**overrides: object) -> LoadReport:
    fields: dict[str, Any] = {
        "key": KEY,
        "verdict": LOAD_COMPLETED,
        "reason": loader.LOAD_COMPLETED_RANGE_COVERED,
        "state_after": HISTORY_JOB_FINISHED_STATE,
    }
    fields.update(overrides)
    return LoadReport(**fields)


def test_неизвестный_исход_отвергается_полем_отчёта() -> None:
    with pytest.raises(ValueError, match="исход прогона вне закрытого перечня"):
        report(verdict="LOAD_ВОЗДУХ")


def test_причина_обязана_быть_парой_исходу() -> None:
    with pytest.raises(ValueError, match="не пара исходу"):
        report(reason=loader.LOAD_STOPPED_STATE_CONCURRENT)


def test_завершённый_прогон_без_состояния_готово_несовместим_с_исходом() -> None:
    with pytest.raises(ValueError, match="назван завершённым"):
        report(state_after=HISTORY_JOB_IN_PROGRESS_STATE)


def test_прошедший_прогон_не_имеет_рода_остановки() -> None:
    with pytest.raises(ValueError, match="не имеет рода остановки"):
        report(refusal_kind=LOAD_REFUSAL_WRITE, refusal_reason=CANDLE_WRITE_NO_PARTITION)


@pytest.mark.parametrize(
    ("kind", "word"),
    [
        (LOAD_REFUSAL_ANSWER, CANDLE_WRITE_NO_PARTITION),
        (LOAD_REFUSAL_WRITE, LOAD_ANSWER_ROW_TYPE),
        (LOAD_REFUSAL_STATE, LOAD_ANSWER_ROW_TYPE),
    ],
)
def test_слово_не_своего_рода_отказывается(kind: str, word: str) -> None:
    with pytest.raises(ValueError, match="не принадлежит перечню рода"):
        report(
            verdict=loader.LOAD_STOPPED_ANSWER,
            reason=loader.LOAD_STOPPED_ANSWER_REJECTED,
            state_after=HISTORY_JOB_FAILED_STATE,
            refusal_kind=kind,
            refusal_reason=word,
            failure_detail="детали",
        )


def test_остановка_без_подробностей_не_существует() -> None:
    with pytest.raises(ValueError, match="обязана называть подробности"):
        report(
            verdict=loader.LOAD_STOPPED_SOURCE,
            reason=loader.LOAD_STOPPED_SOURCE_PORT_FAILURE,
            state_after=HISTORY_JOB_FAILED_STATE,
            refusal_kind=LOAD_REFUSAL_SOURCE,
            refusal_reason="ValueError",
            failure_detail=" ",
        )


def test_род_источника_обязан_называть_класс_порта_непустым_именем() -> None:
    with pytest.raises(ValueError, match="обязан называть класс отказа"):
        report(
            verdict=loader.LOAD_STOPPED_SOURCE,
            reason=loader.LOAD_STOPPED_SOURCE_PORT_FAILURE,
            state_after=HISTORY_JOB_FAILED_STATE,
            refusal_kind=LOAD_REFUSAL_SOURCE,
            refusal_reason="   ",
            failure_detail="детали",
        )


def test_сводка_отчёта_пересчитывается_окнами_а_не_хранится_полями() -> None:
    built = report(windows=(outcome(), outcome(delivered=1, inserted=1, replaced=0)))
    assert built.delivered_rows == 3
    assert built.written_rows == 3
    assert built.kept_rows == 0
    assert built.windows_loaded == 2


# --- загрузчик: таблица решений --------------------------------------------------------------------------


def test_полный_прогон_трёх_окон_завершает_диапазон_и_двигает_чекпойнт(
    harness: Harness,
) -> None:
    plan = full_plan()
    rows = [grid(w.start, 3) for w in plan]
    port = ScriptPort(rows)
    built = run_loader(harness, port)
    assert built.verdict == LOAD_COMPLETED
    assert built.state_after == HISTORY_JOB_FINISHED_STATE
    assert built.windows_loaded == 3
    assert built.delivered_rows == 9
    assert harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)].checkpoint_ts == KEY.to_ts
    assert len(harness.committed_candles) == 9
    assert not harness.pending_candles


def test_порту_передаются_границы_окна_потолок_и_способ_загрузки(harness: Harness) -> None:
    plan = full_plan()
    port = ScriptPort([grid(w.start, 2) for w in plan])
    run_loader(harness, port, source="INCLUDE_WEEKEND")
    assert [call[0] for call in port.calls] == [KEY.uid] * 3
    assert [call[1] for call in port.calls] == [KEY.interval] * 3
    assert [call[2] for call in port.calls] == ["INCLUDE_WEEKEND"] * 3
    assert [(call[3], call[4]) for call in port.calls] == [(w.start, w.end) for w in plan]
    assert [call[5] for call in port.calls] == [INTERVAL_BROKER_LIMITS["5SEC"]] * 3


def test_состояние_берётся_в_работу_коммитом_до_первого_обращения_к_порту(
    harness: Harness,
) -> None:
    plan = full_plan()
    port = ScriptPort([grid(w.start, 1) for w in plan])
    run_loader(harness, port)
    first_port = harness.events.index("upsert")
    assert harness.events.index("commit") < first_port
    assert harness.events[:3] == ["open", "begin", "commit"]


def test_завершённый_диапазон_не_дёргает_порт_и_не_пишет_ряды(harness: Harness) -> None:
    harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)] = _JobState(
        checkpoint_ts=KEY.to_ts, state=HISTORY_JOB_FINISHED_STATE, error=None
    )
    port = ScriptPort([])
    built = run_loader(harness, port)
    assert built.verdict == LOAD_ALREADY_FINISHED
    assert built.state_after == HISTORY_JOB_FINISHED_STATE
    assert port.calls == []
    assert "upsert" not in harness.events


def test_повторный_запуск_после_завершения_не_повторяет_доставку(harness: Harness) -> None:
    plan = full_plan()
    first = run_loader(harness, ScriptPort([grid(w.start, 2) for w in plan]))
    assert first.verdict == LOAD_COMPLETED
    second = run_loader(harness, ScriptPort([]))
    assert second.verdict == LOAD_ALREADY_FINISHED
    assert len(harness.committed_candles) == 6


def test_продолжение_после_остановки_стартует_с_чекпойнта_а_не_с_начала(harness: Harness) -> None:
    plan = full_plan()
    port_first = ScriptPort([grid(plan[0].start, 2), SourceFailure("обрыв на втором окне")])
    first = run_loader(harness, port_first)
    assert first.verdict == LOAD_STOPPED_SOURCE
    assert len(harness.committed_candles) == 2
    port_second = ScriptPort([grid(plan[1].start, 2), grid(plan[2].start, 2)])
    second = run_loader(harness, port_second)
    assert second.verdict == LOAD_COMPLETED
    assert [(call[3], call[4]) for call in port_second.calls] == [
        (plan[1].start, plan[1].end),
        (plan[2].start, plan[2].end),
    ]
    assert len(harness.committed_candles) == 6


def test_отказ_порта_останавливает_прогон_и_пишет_строку_со_словом_класса(
    harness: Harness,
) -> None:
    plan = full_plan()
    port = ScriptPort([grid(plan[0].start, 2), SourceFailure("туннель лёг")])
    built = run_loader(harness, port)
    assert built.verdict == LOAD_STOPPED_SOURCE
    assert built.refusal_kind == LOAD_REFUSAL_SOURCE
    assert built.refusal_reason == "SourceFailure"
    assert built.state_after == HISTORY_JOB_FAILED_STATE
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    assert stored.state == HISTORY_JOB_FAILED_STATE
    assert "SourceFailure" in (stored.error or "")
    assert "туннель лёг" in (stored.error or "")
    # окно 1 закоммичено, окно 2 — нет; чекпойнт на краю окна 1
    assert len(harness.committed_candles) == 2
    assert stored.checkpoint_ts == plan[0].end


def test_отвергнутый_ответ_не_пишет_ни_одного_ряда_и_называет_слово_ответа(
    harness: Harness,
) -> None:
    port = ScriptPort([(candle(moment(1), uid="чужой-инструмент"),)])
    built = run_loader(harness, port)
    assert built.verdict == LOAD_STOPPED_ANSWER
    assert built.refusal_kind == LOAD_REFUSAL_ANSWER
    assert built.refusal_reason == LOAD_ANSWER_UID_MISMATCH
    assert "upsert" not in harness.events
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    assert stored.state == HISTORY_JOB_FAILED_STATE
    assert LOAD_ANSWER_UID_MISMATCH in (stored.error or "")
    assert stored.checkpoint_ts is None


@pytest.mark.parametrize(
    "bad_rows",
    [
        (candle(moment(1), interval="1MIN"),),
        (candle(moment(1) - timedelta(seconds=5)),),
        (candle(moment(1, 0, 0, 5)), candle(moment(1, 0, 0, 10)), candle(moment(1, 0, 0, 5))),
    ],
)
def test_каждый_дефект_ответа_называется_своим_словом(
    harness: Harness, bad_rows: tuple[CandleRow, ...]
) -> None:
    built = run_loader(harness, ScriptPort([bad_rows]))
    assert built.verdict == LOAD_STOPPED_ANSWER
    assert built.refusal_reason in HISTORY_ANSWER_REFUSALS


def test_отказ_носителя_свечей_откатывает_окно_целиком(harness: Harness) -> None:
    plan = full_plan()
    bad_ts = plan[1].start + timedelta(seconds=10)
    harness.partition_refusal_at = bad_ts
    port = ScriptPort(
        [
            grid(plan[0].start, 2),
            grid(plan[1].start, 3),  # третий ряд (ts = +10 с) ловит отказ партиции
        ]
    )
    built = run_loader(harness, port)
    assert built.verdict == LOAD_STOPPED_WRITE
    assert built.refusal_kind == LOAD_REFUSAL_WRITE
    assert built.refusal_reason == CANDLE_WRITE_NO_PARTITION
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    assert stored.state == HISTORY_JOB_FAILED_STATE
    assert CANDLE_WRITE_NO_PARTITION in (stored.error or "")
    assert len(harness.committed_candles) == 2  # окно 2 целиком откатано
    assert stored.checkpoint_ts == plan[0].end


def test_опережающий_чекпойнт_останавливает_без_права_править_чужое_состояние(
    harness: Harness,
) -> None:
    plan = full_plan()
    harness.external_at_call = 1  # гонка — перед шагом второго окна
    harness.external_checkpoint = plan[1].end + timedelta(seconds=60)
    port = ScriptPort([grid(plan[0].start, 2), grid(plan[1].start, 2)])
    built = run_loader(harness, port)
    assert built.verdict == LOAD_STOPPED_STATE
    assert built.refusal_kind == LOAD_REFUSAL_STATE
    assert built.refusal_reason == HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    assert stored.state == HISTORY_JOB_IN_PROGRESS_STATE  # не failed: решал не мы
    assert stored.error is None
    assert len(harness.committed_candles) == 2  # окно 2 откатано вместе с его рядами


def test_отказ_перехода_в_работу_называется_остановкой_состояния(harness: Harness) -> None:
    harness.force_begin_error = HISTORY_JOB_STATE_TRANSITION_REFUSED

    built = run_loader(harness, ScriptPort([]))
    assert built.verdict == LOAD_STOPPED_STATE
    assert built.refusal_reason == HISTORY_JOB_STATE_TRANSITION_REFUSED
    assert "upsert" not in harness.events


def test_отказ_завершения_называется_остановкой_состояния_а_не_готовностью(
    harness: Harness,
) -> None:
    harness.force_finish_error = HISTORY_JOB_FINISH_WITHOUT_PROGRESS
    plan = full_plan()
    built = run_loader(harness, ScriptPort([grid(w.start, 1) for w in plan]))
    assert built.verdict == LOAD_STOPPED_STATE
    assert built.refusal_reason == HISTORY_JOB_FINISH_WITHOUT_PROGRESS
    assert built.state_after == HISTORY_JOB_IN_PROGRESS_STATE


def test_отказ_шага_чекпойнта_останавливает_родом_состояния_а_не_ведёт_окна_дальше(
    harness: Harness,
) -> None:
    """Находка матрицы `P2003`: снятый `return _state_stop` в ветви отказа шага
    чекпойнта продолжал прогон по следующим окнам — ветвь не исполнялась ни одной пробой."""
    plan = full_plan()
    harness.force_advance_error = HISTORY_JOB_PROGRESS_NOT_ALLOWED
    port = ScriptPort([grid(w.start, 1) for w in plan])
    built = run_loader(harness, port)
    assert built.verdict == LOAD_STOPPED_STATE
    assert built.reason == LOAD_STOPPED_STATE_CONCURRENT
    assert built.refusal_kind == LOAD_REFUSAL_STATE
    assert built.refusal_reason == HISTORY_JOB_PROGRESS_NOT_ALLOWED
    assert built.state_after == HISTORY_JOB_IN_PROGRESS_STATE
    assert len(port.calls) == 1  # остановка до второго окна
    assert "fail" not in harness.events  # чужую строку правит не загрузчик
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    assert stored.state == HISTORY_JOB_IN_PROGRESS_STATE


def test_исчезнувшая_строка_не_прячется_за_отчётом_об_остановке(harness: Harness) -> None:
    """Находка матрицы `R821`: если строка задания исчезла между отказом перехода
    и перечиткой, наружу идёт исходный отказ носителя, а не выдуманный отчёт."""
    harness.force_begin_error = HISTORY_JOB_STATE_TRANSITION_REFUSED
    harness.drop_after_begin = True
    with pytest.raises(HistoryJobError) as caught:
        run_loader(harness, ScriptPort([]))
    assert caught.value.reason == HISTORY_JOB_STATE_TRANSITION_REFUSED
    assert harness.events[-2:] == ["rollback", "find"]
    assert harness.rows == {}  # «строки нет» неотлично от «мы остановились»


def test_пустые_ответы_двигают_чекпойнт_и_завершают_диапазон(harness: Harness) -> None:
    built = run_loader(harness, ScriptPort([(), (), ()]))
    assert built.verdict == LOAD_COMPLETED
    assert built.delivered_rows == 0
    assert built.windows_loaded == 3
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    assert stored.checkpoint_ts == KEY.to_ts


def test_повторная_доставка_тех_же_рядов_считается_удержанием_а_не_правкой(
    harness: Harness,
) -> None:
    plan = full_plan()
    rows = [grid(w.start, 2) for w in plan]
    run_loader(harness, ScriptPort(rows))
    # перезапуск с новым объявлением того же диапазона невозможен (строка терминальна),
    # поэтому доставка тех же рядов проверяется прогоном по тому же ключу после
    # снятия состояния харнесом — носитель терминальность держит своей проверкой.
    harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)] = _JobState(
        checkpoint_ts=None, state=HISTORY_JOB_PENDING_STATE, error=None
    )
    second = run_loader(harness, ScriptPort(rows))
    assert second.verdict == LOAD_COMPLETED
    assert second.kept_rows == 6
    assert second.written_rows == 0
    assert len(harness.committed_candles) == 6


def test_закрытый_храном_ряд_не_понижается_доставкой_и_это_считается_полем_kept_closed(
    harness: Harness,
) -> None:
    plan = full_plan()
    delivered = [grid(w.start, 2) for w in plan]
    run_loader(harness, ScriptPort(delivered))
    harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)] = _JobState(
        checkpoint_ts=None, state=HISTORY_JOB_PENDING_STATE, error=None
    )
    closed_again = [tuple(candle(row.ts, close="200.0") for row in window) for window in delivered]
    second = run_loader(harness, ScriptPort(closed_again))
    assert second.kept_closed_rows == 6  # закрытый закрытой не переписывается
    assert second.kept_rows == 6  # и это все удержания: равных доставок не было
    assert second.written_rows == 0
    stored_row = harness.committed_candles[(KEY.uid, KEY.interval, plan[0].start)]
    assert stored_row.close == Decimal("100.0")  # значение уже отданного ряда не поехало


def test_незакрытый_храном_ряд_заменяется_закрытой_доставкой(harness: Harness) -> None:
    plan = full_plan()
    open_rows = [tuple(candle(w.start, is_complete=False) for _ in range(1)) for w in plan]
    run_loader(harness, ScriptPort(open_rows))
    harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)] = _JobState(
        checkpoint_ts=None, state=HISTORY_JOB_PENDING_STATE, error=None
    )
    closed = [
        tuple(candle(w.start, close="77.0", is_complete=True) for _ in range(1)) for w in plan
    ]
    second = run_loader(harness, ScriptPort(closed))
    assert second.written_rows == 3  # замена закрытием — законная правка
    assert harness.committed_candles[(KEY.uid, KEY.interval, plan[0].start)].close == Decimal(
        "77.0"
    )


def test_длинный_текст_отказа_порта_обрезается_до_границы_носителя(harness: Harness) -> None:
    port = ScriptPort([ValueError("х" * (REASON_MAX_CHARS * 4))])
    built = run_loader(harness, port)
    assert built.verdict == LOAD_STOPPED_SOURCE
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    assert len(stored.error or "") <= REASON_MAX_CHARS


def test_аргументные_отказы_не_касаются_базы_и_порта(harness: Harness) -> None:
    port = ScriptPort([])
    with pytest.raises(HistorySetupError):
        load_history_range(
            cast("Session", FakeSession(harness)),
            KEY,
            cast("CandleWindowSource", object()),
            "EXCHANGE",
        )
    with pytest.raises(HistorySetupError):
        load_history_range(cast("Session", FakeSession(harness)), KEY, port, "UNSPECIFIED")
    bad_key = HistoryJobKey(uid=KEY.uid, interval="MONTH", from_ts=KEY.from_ts, to_ts=KEY.to_ts)
    with pytest.raises(HistorySetupError):
        load_history_range(cast("Session", FakeSession(harness)), bad_key, port, "EXCHANGE")
    assert harness.events == []
    assert harness.rows == {}
    assert port.calls == []


def test_окно_закрывается_коммитом_сразу_за_шагом_чекпойнта(harness: Harness) -> None:
    plan = full_plan()
    run_loader(harness, ScriptPort([grid(w.start, 1) for w in plan]))
    advances = [i for i, event in enumerate(harness.events) if event == "advance"]
    commits = [i for i, event in enumerate(harness.events) if event == "commit"]
    assert len(advances) == 3
    for position in advances:
        assert any(position < commit_at < position + 3 for commit_at in commits)
    assert harness.events[-1] == "commit"  # коммит перехода в готово


def test_инвариант_ряды_только_под_закоммиченным_чекпойнтом_накапливается_по_окнам(
    harness: Harness,
) -> None:
    plan = full_plan()
    port = ScriptPort([grid(w.start, 2) for w in plan[:1]] + [SourceFailure("стоп")])
    run_loader(harness, port)
    stored = harness.rows[(KEY.uid, KEY.interval, KEY.from_ts, KEY.to_ts)]
    covered = stored.checkpoint_ts
    assert covered == plan[0].end
    for row in harness.committed_candles.values():
        assert row.ts < covered  # ни один закоммиченный ряд не вылез за чекпойнт


def test_весь_диапазон_короче_одного_окна_это_одно_окно_с_полным_потолком(
    harness: Harness,
) -> None:
    tiny = HistoryJobKey(uid=KEY.uid, interval="DAY", from_ts=moment(1), to_ts=moment(2))
    port = ScriptPort([()])
    built = run_loader(harness, port, key=tiny)
    assert built.verdict == LOAD_COMPLETED
    assert len(port.calls) == 1
    assert port.calls[0][5] == INTERVAL_BROKER_LIMITS["DAY"]


def test_каждое_слово_аргументного_перечня_выставляется_хотя_бы_разом() -> None:
    produced = {
        loader.LOAD_ARG_PORT_SHAPE,
        loader.LOAD_ARG_SOURCE_NOT_GIVEN,
        loader.LOAD_ARG_SOURCE_UNKNOWN,
        loader.LOAD_ARG_SOURCE_NOT_LOADER,
        loader.LOAD_ARG_INTERVAL_UNKNOWN,
        loader.LOAD_ARG_INTERVAL_UNLOADABLE,
        loader.LOAD_ARG_RESUME_OUTSIDE_RANGE,
    }
    assert produced == set(HISTORY_ARG_REFUSALS)


def test_каждое_слово_ответного_перечня_производится_разбором() -> None:
    window = full_plan()[0]
    produced = {
        inspect(cast("tuple[CandleRow, ...]", (("не_свеча",),))).reason,
        inspect((candle(moment(1), uid="x"),)).reason,
        inspect((candle(moment(1), interval="1MIN"),)).reason,
        inspect((candle(window.end),)).reason,
        inspect(
            (
                candle(window.start + timedelta(seconds=10)),
                candle(window.start + timedelta(seconds=5)),
            )
        ).reason,
        inspect((candle(window.start), candle(window.start))).reason,
        inspect(grid(window.start, window.limit + 1, step_seconds=4), window).reason,
    }
    assert produced == set(HISTORY_ANSWER_REFUSALS)
