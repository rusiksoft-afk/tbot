"""Оффлайн-политика очереди `REQ-notifications-02` (`ADR-144`): сбрасываются только
строгие «средний», переполнение без сбрасываемых рядов сохраняется целым, а отметка
«торговля продолжается» не имеет права измениться ни при каком исходе.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from packages.notifications.codes import NotificationsDataError, NotificationsSetupError
from packages.notifications.policy import (
    NOTIF_POLICY_CAPACITY_NEGATIVE,
    NOTIF_POLICY_EMPTY_REF,
    TRADE_CONTINUES,
    TRIM_KEPT,
    TRIM_OVER_CAP_KEPT,
    TRIM_TRIMMED,
    TRIM_VERDICTS,
    BacklogRow,
    BacklogTrim,
    TrimRecord,
    trim_backlog,
)

_TZ = UTC
_T0 = datetime(2026, 12, 28, 12, 0, tzinfo=_TZ)


def _row(code: str, minutes: int, ref: str) -> BacklogRow:
    return BacklogRow(code=code, created_at=_T0 + timedelta(minutes=minutes), ref=ref)


def _rows(count: int, code: str = "MARKET_EVENT") -> tuple[BacklogRow, ...]:
    return tuple(_row(code, i, f"ref{i:03}") for i in range(count))


def test_вердикты_закрытым_кортежем_из_трёх_слов() -> None:
    assert TRIM_VERDICTS == (TRIM_KEPT, TRIM_TRIMMED, TRIM_OVER_CAP_KEPT)


def test_внутри_ограничения_ничего_не_снимается() -> None:
    outcome = trim_backlog(rows=_rows(5), queue_capacity=5)
    assert outcome.verdict == TRIM_KEPT
    assert outcome.drops == ()
    assert outcome.remaining == 5


def test_снимаются_старейшие_сбрасываемые_до_ограничения() -> None:
    rows = _rows(7)  # MARKET_EVENT — строгий «средний»
    outcome = trim_backlog(rows=rows, queue_capacity=4)
    assert outcome.verdict == TRIM_TRIMMED
    assert [rec.ref for rec in outcome.drops] == ["ref000", "ref001", "ref002"]
    assert outcome.remaining == 4


def test_несбрасываемые_ряды_в_очереди_остаются() -> None:
    rows = (
        _row("MARKET_EVENT", 0, "drop1"),
        _row("KILL_SWITCH", 1, "keep1"),
        _row("MARKET_EVENT", 2, "drop2"),
        _row("DAILY_LOSS_LIMIT", 3, "keep2"),
    )
    outcome = trim_backlog(rows=rows, queue_capacity=2)
    assert outcome.verdict == TRIM_TRIMMED
    assert {rec.ref for rec in outcome.drops} == {"drop1", "drop2"}
    assert outcome.remaining == 2


def test_смешённый_system_при_давлении_не_сбрасывается() -> None:
    rows = tuple(
        BacklogRow(
            code="SYSTEM" if i < 3 else "MARKET_EVENT",
            created_at=_T0 + timedelta(minutes=i),
            ref=f"{'sys' if i < 3 else 'mkt'}{i}",
        )
        for i in range(6)
    )
    outcome = trim_backlog(rows=rows, queue_capacity=4)
    assert outcome.verdict == TRIM_TRIMMED
    assert {rec.ref for rec in outcome.drops} == {"mkt3", "mkt4"}


def test_переполнение_без_сбрасываемых_сохраняется_целиком_словом() -> None:
    rows = _rows(6, code="KILL_SWITCH")
    outcome = trim_backlog(rows=rows, queue_capacity=4)
    assert outcome.verdict == TRIM_OVER_CAP_KEPT
    assert outcome.drops == ()
    assert outcome.remaining == 6


def test_частичный_сброс_остаётся_сверх_потолка_и_фиксация_полная() -> None:
    rows = tuple(
        BacklogRow(
            code="DAILY_LOSS_LIMIT" if i < 4 else "MARKET_EVENT",
            created_at=_T0 + timedelta(minutes=i),
            ref=f"{'k' if i < 4 else 'd'}{i}",
        )
        for i in range(6)
    )
    outcome = trim_backlog(rows=rows, queue_capacity=2)
    assert outcome.verdict == TRIM_OVER_CAP_KEPT
    assert [rec.ref for rec in outcome.drops] == ["d4", "d5"]
    assert outcome.remaining == 4


def test_фиксация_несёт_ссылку_код_и_момент_снятого_ряда() -> None:
    rows = _rows(3, code="EXEC_LATENCY")
    outcome = trim_backlog(rows=rows, queue_capacity=1)
    assert all(isinstance(rec, TrimRecord) for rec in outcome.drops)
    assert outcome.drops[0].code == "EXEC_LATENCY"
    assert outcome.drops[0].created_at == _T0


def test_отметка_о_торговле_неизменна_во_всех_исходах() -> None:
    outcomes = (
        trim_backlog(rows=_rows(2), queue_capacity=5),
        trim_backlog(rows=_rows(5), queue_capacity=2),
        trim_backlog(rows=_rows(5, code="SYSTEM"), queue_capacity=2),
    )
    assert all(out.trade_effect == TRADE_CONTINUES for out in outcomes)


def test_чужая_отметка_о_торговле_отвергает_итог() -> None:
    with pytest.raises(NotificationsSetupError, match="не имеет права"):
        BacklogTrim(verdict=TRIM_KEPT, drops=(), remaining=0, trade_effect="остановлена")


def test_чужой_вердикт_отвергает_итог() -> None:
    with pytest.raises(NotificationsSetupError, match="вне TRIM_VERDICTS"):
        BacklogTrim(verdict="dropped", drops=(), remaining=0)


def test_ряд_с_неизвестным_кодом_отвергает_слой_кода() -> None:
    with pytest.raises(NotificationsSetupError, match="вне реестра"):
        _row("DATA_STALE", 0, "ref")


def test_наивный_момент_ряда_и_пустая_ссылка_называют_свои_слова() -> None:
    with pytest.raises(NotificationsDataError, match="без пояса"):
        BacklogRow(
            code="MARKET_EVENT",
            created_at=datetime(2026, 12, 28, 12, 0, tzinfo=UTC).replace(tzinfo=None),
            ref="ref",
        )
    with pytest.raises(NotificationsDataError, match=NOTIF_POLICY_EMPTY_REF):
        BacklogRow(code="MARKET_EVENT", created_at=_T0, ref="  ")


def test_отрицательное_ограничение_называет_своё_слово() -> None:
    with pytest.raises(NotificationsDataError, match=NOTIF_POLICY_CAPACITY_NEGATIVE):
        trim_backlog(rows=_rows(2), queue_capacity=-1)


def test_нецелое_ограничение_отвергает_до_сравнения() -> None:
    untyped_trim = cast(Any, trim_backlog)
    for bad in (2.0, "2", True):
        with pytest.raises(NotificationsSetupError, match="целым числом"):
            untyped_trim(rows=_rows(2), queue_capacity=bad)


def test_пустая_очередь_при_нулевом_ограничении_оставлена() -> None:
    outcome = trim_backlog(rows=(), queue_capacity=0)
    assert outcome.verdict == TRIM_KEPT
    assert outcome.remaining == 0


def test_старейший_ряд_снимается_даже_если_его_ссылка_новее() -> None:
    """Ряд матрицы `C` (`ADR-145`): порядок сортировки держит `created_at` первым.

    Снятие первого элемента кортежа порядка leaves только ссылку: ряд с более
    поздним моментом, но более ранней ссылкой уехал бы в сброс вместо старейшего.
    """
    rows = (
        _row("MARKET_EVENT", 30, "refA"),
        _row("MARKET_EVENT", 0, "refZ"),
    )
    trim = trim_backlog(rows=rows, queue_capacity=1)
    assert trim.verdict == TRIM_TRIMMED
    assert [record.ref for record in trim.drops] == ["refZ"]


def test_при_равном_моменте_снимает_по_возрастанию_ссылки() -> None:
    """Ряд матрицы `C` (`ADR-145`): второй элемент кортежа порядка — ссылка.

    Без `row.ref` порядок при равных `created_at` не определён: прогон матрицы
    красен на фиксированном списке, а не на «множестве».
    """
    same = _T0 + timedelta(minutes=7)
    rows = (
        BacklogRow(code="MARKET_EVENT", created_at=same, ref="refY"),
        BacklogRow(code="MARKET_EVENT", created_at=same, ref="refX"),
    )
    trim = trim_backlog(rows=rows, queue_capacity=1)
    assert trim.verdict == TRIM_TRIMMED
    assert [record.ref for record in trim.drops] == ["refX"]
