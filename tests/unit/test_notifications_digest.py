"""Оффлайн-половина дайджеста иstraчей (`TZ` §10.3, §12.4; `ADR-144`).

Два якоря времени читаются текстом ТЗ вторым счётом в гейте; здесь они запинены
поведением: 20:35 МСК срок дайджеста, 20:45 МСК — проверка отсутствия. Вопрос
«были ли сделки» слой не задаёт вовсе — вердикт один на день.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any, cast

import pytest

from packages.common.clock import MSK_TZ
from packages.notifications.codes import (
    NOTIF_ARG_DAY_NOT_DATE,
    NOTIF_MOMENT_NOT_AWARE,
    NotificationsDataError,
)
from packages.notifications.digest import (
    DIGEST_ALERT_MISSING,
    DIGEST_ALERT_TIME_TEXT,
    DIGEST_PENDING,
    DIGEST_SENT,
    DIGEST_TIME_TEXT,
    DIGEST_VERDICTS,
    DigestState,
    digest_alert_due_moment,
    digest_due_moment,
    digest_verdict,
)

_DAY = date(2026, 12, 28)


def _msk(hour: int, minute: int, day: date = _DAY) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=MSK_TZ)


def test_константы_времени_двадцать_тридцать_пять_и_двадцать_сорок_пять() -> None:
    assert DIGEST_TIME_TEXT == "20:35"
    assert DIGEST_ALERT_TIME_TEXT == "20:45"


def test_вердикты_закрытым_кортежем_из_трёх_слов() -> None:
    assert DIGEST_VERDICTS == (DIGEST_PENDING, DIGEST_SENT, DIGEST_ALERT_MISSING)


def test_сроки_одного_дня_разделены_десятью_минутами() -> None:
    due = digest_due_moment(_DAY)
    alert = digest_alert_due_moment(_DAY)
    assert due == _msk(20, 35)
    assert alert == _msk(20, 45)
    assert (alert - due) == timedelta(minutes=10)


def test_время_выведено_из_констант_а_не_из_now() -> None:
    # тот же день в другом поясе даёт тот же абсолютный момент МСК
    assert digest_due_moment(_DAY).utcoffset() == timedelta(hours=3)


def test_после_отправки_в_тот_же_день_вердикт_отправлен() -> None:
    state = digest_verdict(day=_DAY, last_sent_at=_msk(20, 30), now=_msk(21, 0))
    assert state.verdict == DIGEST_SENT


def test_отправка_предыдущего_дня_днём_текущего_не_засчитывается() -> None:
    state = digest_verdict(
        day=_DAY,
        last_sent_at=_msk(20, 40, day=date(2026, 12, 27)),
        now=_msk(12, 0),
    )
    assert state.verdict == DIGEST_PENDING


def test_отправка_в_границу_дня_МСК_принадлежит_этому_дню() -> None:
    # полуюинтервал дня: 00:00 МСК — уже этот день
    state = digest_verdict(day=_DAY, last_sent_at=_msk(0, 0), now=_msk(0, 1))
    assert state.verdict == DIGEST_SENT
    # 23:59:59 предыдущего дня — ещё не этот
    late_prev = _msk(0, 0) - timedelta(seconds=1)
    state2 = digest_verdict(day=_DAY, last_sent_at=late_prev, now=_msk(0, 1))
    assert state2.verdict == DIGEST_PENDING


def test_вердик_считается_по_абсолютному_моменту_не_по_написанию() -> None:
    sent_utc = _msk(20, 30).astimezone(UTC)
    state = digest_verdict(day=_DAY, last_sent_at=sent_utc, now=_msk(23, 0))
    assert state.verdict == DIGEST_SENT


def test_до_времени_алерта_ожидание_после_него_отсутствие() -> None:
    before = digest_verdict(day=_DAY, last_sent_at=None, now=_msk(20, 44))
    assert before.verdict == DIGEST_PENDING
    at_alert = digest_verdict(day=_DAY, last_sent_at=None, now=_msk(20, 45))
    assert at_alert.verdict == DIGEST_ALERT_MISSING
    later = digest_verdict(day=_DAY, last_sent_at=None, now=_msk(23, 59))
    assert later.verdict == DIGEST_ALERT_MISSING


def test_вопрос_о_сделках_не_задаётся_ни_при_каком_вердикте() -> None:
    # ни одного параметра про сделки в сигнатуре нет; пин — закрытые kwargs
    untyped_digest = cast(Any, digest_verdict)
    with pytest.raises(TypeError):
        untyped_digest(day=_DAY, last_sent_at=None, now=_msk(21, 0), had_trades=True)


def test_состояние_с_чужим_вердиктом_отвергается() -> None:
    with pytest.raises(NotificationsDataError, match="вне DIGEST_VERDICTS"):
        DigestState(
            day=_DAY,
            verdict="skipped",
            due_at=digest_due_moment(_DAY),
            alert_due_at=digest_alert_due_moment(_DAY),
        )


def test_перепутанные_константы_отвергает_конструктор_состояния() -> None:
    with pytest.raises(NotificationsDataError, match="перепутаны"):
        DigestState(
            day=_DAY,
            verdict=DIGEST_PENDING,
            due_at=_msk(20, 45),
            alert_due_at=_msk(20, 35),
        )


def test_наивный_момент_и_не_дата_называют_свои_слова() -> None:
    with pytest.raises(NotificationsDataError, match=NOTIF_MOMENT_NOT_AWARE):
        digest_verdict(
            day=_DAY,
            last_sent_at=None,
            now=datetime(2026, 12, 28, 21, 0, tzinfo=UTC).replace(tzinfo=None),
        )
    with pytest.raises(NotificationsDataError, match=NOTIF_ARG_DAY_NOT_DATE):
        digest_due_moment(datetime(2026, 12, 28, 20, 35, tzinfo=UTC).replace(tzinfo=None))


def test_состояние_хранит_оба_срока_одного_дня() -> None:
    state = digest_verdict(day=_DAY, last_sent_at=None, now=_msk(12, 0))
    assert state.due_at == digest_due_moment(_DAY)
    assert state.alert_due_at == digest_alert_due_moment(_DAY)


def test_равные_сроки_дайджеста_и_алерта_законны() -> None:
    """Конструктор состояния отказывает только когда алерт раньше дайджеста.

    Ряд матрицы `K` (`ADR-145`): перевод `alert_due_at < due_at` в `<=` красен здесь —
    равные сроки это не перепутанные константы, а перепутанные — отдельная проба.
    """
    same = _msk(20, 35)
    state = DigestState(day=_DAY, due_at=same, alert_due_at=same, verdict=DIGEST_PENDING)
    assert state.due_at == state.alert_due_at
    assert state.verdict == DIGEST_PENDING
