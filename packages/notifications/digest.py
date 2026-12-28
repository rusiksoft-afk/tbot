"""Дайджест 20:35 и контроль его отсутствия к 20:45 (`TZ` §10.3, §12.4).

Два времени читаются из текста ТЗ гейтом и живут одной парой констант: `digest`
к 20:35 и `digest_alert` к 20:45. Часовой пояс — общий `MSK_TZ` из
`packages/common/clock.py` (время в консоли и уведомления — МСК, §9.4), второго
источника пояса в пакете нет и заводиться не должно.

Что слой умеет отвечать без носителя значения: по дню календаря и моменту последней
отправки — «ждём», «отправлен», «отсутствует, пора в алерт». Проверка отсутствия
живёт **независимо от того, были ли сделки**: у функции нет ни признака, ни
параметра торгового календаря (названная граница `ADR-144` п. 7: календарь торгов
в проекте не смоделирован — `OQ-7`, и молча «в нерабочий день дайджест не нужен»
слой сказать не вправе).

Носителя строк нет: таблица `notification_outbox`, расписание задачи и транспорт
`tgbot` — следующий срез (слот Alembic `0019` этим срезом **не** занимался).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from packages.common.clock import MSK_TZ
from packages.notifications.codes import (
    NotificationsDataError,
    require_aware_moment,
    require_date,
)

__all__ = [
    "DIGEST_ALERT_MISSING",
    "DIGEST_ALERT_TIME_TEXT",
    "DIGEST_PENDING",
    "DIGEST_SENT",
    "DIGEST_TIME_TEXT",
    "DIGEST_VERDICTS",
    "DigestState",
    "digest_alert_due_moment",
    "digest_due_moment",
    "digest_verdict",
]

#: Время дайджеста и время алерта о его отсутствии — из текста §10.3 («к 20:35»,
#: «в 20:45 … если дайджест не отправлен, алерт «дайджест не отправлен»»).
#: Разбор без ветвей: порча константы крашит импорт, а не уходит в мёртвую ветвь.
DIGEST_TIME_TEXT = "20:35"
DIGEST_ALERT_TIME_TEXT = "20:45"

DIGEST_PENDING = "pending"
DIGEST_SENT = "sent"
DIGEST_ALERT_MISSING = "missing_alert"

DIGEST_VERDICTS: tuple[str, ...] = (
    DIGEST_PENDING,
    DIGEST_SENT,
    DIGEST_ALERT_MISSING,
)


def _hhmm(text: str) -> tuple[int, int]:
    return int(text[:2]), int(text[3:])


def digest_due_moment(day: date) -> datetime:
    """Момент (MSK), к которому дайджест дня обязан быть отправлен."""
    require_date(day, "digest_due_moment")
    hour, minute = _hhmm(DIGEST_TIME_TEXT)
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=MSK_TZ)


def digest_alert_due_moment(day: date) -> datetime:
    """Момент (MSK) проверки «дайджест не отправлен» для того же дня."""
    require_date(day, "digest_alert_due_moment")
    hour, minute = _hhmm(DIGEST_ALERT_TIME_TEXT)
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=MSK_TZ)


@dataclass(frozen=True)
class DigestState:
    """Вердикт по дню: ожидание, отправлен, или пора алертить об отсутствии."""

    day: date
    verdict: str
    due_at: datetime
    alert_due_at: datetime

    def __post_init__(self) -> None:
        require_date(self.day, "DigestState.day")
        require_aware_moment(self.due_at, "DigestState.due_at")
        require_aware_moment(self.alert_due_at, "DigestState.alert_due_at")
        if self.verdict not in DIGEST_VERDICTS:
            raise NotificationsDataError(
                f"DigestState: вердикт {self.verdict!r} вне DIGEST_VERDICTS"
            )
        if self.alert_due_at < self.due_at:
            raise NotificationsDataError(
                "DigestState: время алерта раньше времени дайджеста — константы §10.3 " "перепутаны"
            )


def digest_verdict(*, day: date, last_sent_at: datetime | None, now: datetime) -> DigestState:
    """Один вердикт на день; «были сделки или нет» не спрашивается вовсе (§10.3).

    «Отправлен» — если последняя отправка попадает в тот же календарный день МСК
    (полуюинтервал дня по приёму границ `packages/common/clock.py`); отправка
    предыдущего дня значением текущего дня не считается.
    """
    require_date(day, "digest_verdict")
    current = require_aware_moment(now, "digest_verdict.now")
    if last_sent_at is not None:
        sent = require_aware_moment(last_sent_at, "digest_verdict.last_sent_at")
        if sent.astimezone(MSK_TZ).date() == day:
            return DigestState(
                day=day,
                verdict=DIGEST_SENT,
                due_at=digest_due_moment(day),
                alert_due_at=digest_alert_due_moment(day),
            )
    alert_due = digest_alert_due_moment(day)
    verdict = DIGEST_ALERT_MISSING if current >= alert_due else DIGEST_PENDING
    return DigestState(
        day=day,
        verdict=verdict,
        due_at=digest_due_moment(day),
        alert_due_at=alert_due,
    )
