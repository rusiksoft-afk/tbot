"""Оффлайн-половина дедупликации и агрегации `REQ-notifications-01` (`ADR-144`).

Граница полуюинтервала окна `[t, t+окно)` пинится поведением (приём `ADR-048`):
возраст строго меньше окна — подавление, ровно окно — новое сообщение. Вторым
независимым счётом число окна читает из текста ТЗ
`tests/contract/test_notifications_contract.py`; этот файл документы не читает.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any, cast

import pytest

from packages.notifications.codes import NotificationsDataError, NotificationsSetupError
from packages.notifications.dedup import (
    DEDUP_NEW,
    DEDUP_SUPPRESSED,
    DEDUP_VERDICTS,
    DEDUP_WINDOW_SECONDS,
    NOTIF_AGGREGATE_CODE_NOT_MARKED,
    NOTIF_AGGREGATE_COUNT_NOT_POSITIVE,
    NOTIF_AGGREGATE_EMPTY_COUNTS,
    NOTIF_AGGREGATE_EMPTY_OBJECT,
    NOTIF_AGGREGATE_EMPTY_POINTER,
    NOTIF_AGGREGATE_KEY_FORM,
    NOTIF_AGGREGATE_TOTAL_MISMATCH,
    NOTIF_DEDUP_KEY_EMPTY,
    AggregatedNotice,
    dedup_verdict,
    require_aggregatable_code,
)

_TZ = UTC


def _moment(minutes: int) -> datetime:
    return datetime(2026, 12, 28, 12, 0, tzinfo=_TZ) + timedelta(minutes=minutes)


def test_окно_девять_сот_секунд_из_текста_окно_десять_минут() -> None:
    assert DEDUP_WINDOW_SECONDS == 600


def test_вердикты_закрытым_кортежем_из_двух_слов() -> None:
    assert DEDUP_VERDICTS == (DEDUP_SUPPRESSED, DEDUP_NEW)


def test_повтор_внутри_окна_подавлен() -> None:
    verdict = dedup_verdict(
        dedup_key="AUTH_LOCKED:sber:1.2.3.4",
        previous_moment=_moment(0),
        now=_moment(9),
    )
    assert verdict == DEDUP_SUPPRESSED


def test_граница_окна_строго_меньше_подавляет_ровно_окно_новое() -> None:
    just_before = dedup_verdict(
        dedup_key="k",
        previous_moment=_moment(0),
        now=_moment(0) + timedelta(seconds=DEDUP_WINDOW_SECONDS - 1),
    )
    exact = dedup_verdict(
        dedup_key="k",
        previous_moment=_moment(0),
        now=_moment(0) + timedelta(seconds=DEDUP_WINDOW_SECONDS),
    )
    beyond = dedup_verdict(
        dedup_key="k",
        previous_moment=_moment(0),
        now=_moment(0) + timedelta(seconds=DEDUP_WINDOW_SECONDS + 1),
    )
    assert just_before == DEDUP_SUPPRESSED
    assert exact == DEDUP_NEW
    assert beyond == DEDUP_NEW


def test_тот_же_ключ_в_разных_поясах_считается_по_абсолютному_моменту() -> None:
    other = timezone(timedelta(hours=3))
    previous = datetime(2026, 12, 28, 12, 0, tzinfo=_TZ)
    current = datetime(2026, 12, 28, 15, 5, tzinfo=other)  # 12:05 UTC
    assert current.astimezone(_TZ) == previous + timedelta(minutes=5)
    assert dedup_verdict(dedup_key="k", previous_moment=previous, now=current) == DEDUP_SUPPRESSED


def test_пустой_ключ_называет_своё_слово() -> None:
    for bad in ("", "   ", None, 5):
        with pytest.raises(NotificationsDataError, match=NOTIF_DEDUP_KEY_EMPTY):
            dedup_verdict(dedup_key=bad, previous_moment=_moment(0), now=_moment(1))


def test_часы_назад_отвергает_до_вердикта() -> None:
    with pytest.raises(NotificationsDataError, match="раньше прежнего ряда"):
        dedup_verdict(dedup_key="k", previous_moment=_moment(5), now=_moment(4))


def test_наивный_момент_в_охране_дедупа_называет_слово_кода() -> None:
    with pytest.raises(NotificationsDataError, match="без пояса"):
        dedup_verdict(
            dedup_key="k",
            previous_moment=datetime(2026, 12, 28, 12, 0, tzinfo=UTC).replace(tzinfo=None),
            now=_moment(1),
        )


def _notice(**overrides: object) -> AggregatedNotice:
    values: dict[str, Any] = {
        "object_name": "SBER",
        "details_pointer": "консоль §9.3, очередь заявок",
        "counts": {"R10": 8, "R13": 4},
        "declared_total": 12,
    }
    values.update(overrides)
    return AggregatedNotice(**values)


def test_образец_тз_двенадцать_отклонённых_заявок_сходится() -> None:
    notice = _notice()
    assert notice.counts == {"R10": 8, "R13": 4}
    assert notice.declared_total == 12


def test_порядок_счётцов_по_образцу_убывание_затем_токен() -> None:
    notice = _notice(counts={"R13": 4, "R10": 8, "B9": 8}, declared_total=20)
    assert notice.sorted_counts() == (("B9", 8), ("R10", 8), ("R13", 4))


def test_счётчики_неизменяемы_после_построения() -> None:
    notice = _notice()
    untyped_counts = cast(Any, notice.counts)
    with pytest.raises(TypeError):
        untyped_counts["R99"] = 1


def test_расхождение_объявленной_суммы_называет_оба_счёта() -> None:
    with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_TOTAL_MISMATCH) as got:
        _notice(declared_total=11)
    assert "12" in str(got.value)


def test_объявленная_сумма_не_целое_отдельная_ветвь() -> None:
    for bad in ("12", 12.0, None, True):
        with pytest.raises(NotificationsDataError, match="не целое"):
            _notice(declared_total=bad)


def test_пустые_поля_называют_свои_слова() -> None:
    with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_EMPTY_OBJECT):
        _notice(object_name=" ")
    with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_EMPTY_POINTER):
        _notice(details_pointer="")
    with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_EMPTY_COUNTS):
        _notice(counts={})


def test_ключ_счётчика_вне_грамматики_и_счётчик_не_положительный() -> None:
    with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_KEY_FORM):
        _notice(counts={"r10": 1, "R13": 12}, declared_total=13)
    with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_KEY_FORM):
        _notice(counts={"R-10": 12}, declared_total=12)
    for bad in (0, -3, True, "4"):
        with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_COUNT_NOT_POSITIVE):
            _notice(counts={"R10": bad}, declared_total=1)


def test_агрегация_разрешена_только_помеченному_коду() -> None:
    assert require_aggregatable_code("ORDER_REJECTED", "проба") == "ORDER_REJECTED"
    for code in ("KILL_SWITCH", "MARKET_EVENT", "SYSTEM", "ORDER_UNKNOWN"):
        with pytest.raises(NotificationsSetupError, match=NOTIF_AGGREGATE_CODE_NOT_MARKED):
            require_aggregatable_code(code, "проба")


def test_агрегация_неизвестного_кода_отвергает_слой_кода() -> None:
    with pytest.raises(NotificationsSetupError, match="вне реестра"):
        require_aggregatable_code("DATA_STALE", "проба")


def test_равный_момент_это_нулевой_возраст_а_не_часы_назад() -> None:
    """Отсечка «сейчас раньше прежнего ряда» стоит до вердикта и не глотает ноль.

    Ряд матрицы `K` (`ADR-145`): перевод `current < previous` в `current <= previous`
    красен именно здесь — равный момент законен и обязан дать «подавить», а часы
    назад называют своё слово отдельной пробой.
    """
    verdict = dedup_verdict(
        dedup_key="AUTH_LOCKED:sber:1.2.3.4",
        previous_moment=_moment(3),
        now=_moment(3),
    )
    assert verdict == DEDUP_SUPPRESSED


def test_счётчик_единица_законен_а_ноль_и_отрицательное_отказывает() -> None:
    """Ряд матрицы `W` (`ADR-145`): охрана счётчика — `value <= 0`, а не `<= 1`."""
    single = AggregatedNotice(
        object_name="MARKET_EVENT",
        details_pointer="watch:1",
        counts={"MARKET_EVENT": 1},
        declared_total=1,
    )
    assert single.sorted_counts() == (("MARKET_EVENT", 1),)
    for bad in (0, -1):
        with pytest.raises(NotificationsDataError, match=NOTIF_AGGREGATE_COUNT_NOT_POSITIVE):
            AggregatedNotice(
                object_name="MARKET_EVENT",
                details_pointer="watch:1",
                counts={"MARKET_EVENT": bad},
                declared_total=bad,
            )


def test_порядок_образца_при_равных_счётчиках_держит_токен_по_возрастанию() -> None:
    """Ряд матрицы `C` (`ADR-145`): ключ сортировки — пара `-счётчик` и токен."""
    notice = AggregatedNotice(
        object_name="MARKET_EVENT",
        details_pointer="watch:1",
        counts={"ZZZ": 2, "AAA": 2, "MMM": 3},
        declared_total=7,
    )
    assert notice.sorted_counts() == (("MMM", 3), ("AAA", 2), ("ZZZ", 2))
