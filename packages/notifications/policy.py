"""Очередь уведомлений под давлением: сброс старых низкоприоритетных с фиксацией.

`REQ-notifications-02` (`TZ` §10.1): уведомления не должны влиять на торговый
контур; очередь растёт с ограничением, старые низкоприоритетные сообщения
отбрасываются **с фиксацией**, торговля продолжается. Числа ограничения в тексте
ТЗ не объявлены — их подаёт вызывающий слой (носитель очереди — следующий срез
со слотом Alembic), а слой решает, **что именно** сбрасывать: строго
«средний» приоритет таблицы `§10.3` (смешанный «средний/высокий» у `SYSTEM`
консервативно не сбрасывается), от самых старых; порядок при равном моменте —
по `ref`, чтобы фиксация была детерминированной.

Слой ничего не пишет: «фиксация» — это записи `TrimRecord`, которые вызывающий
слой относит в свой журнал/метрологию. Отказ «сбросили всех сбрасываемых, а
очередь всё ещё выше ограничения» назван отдельным вердиктом — молча
«урезали до потолка» был бы враньем про высокоприоритетные ряды.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from packages.notifications.codes import (
    ALERT_RULES,
    DROPPABLE_PRIORITIES,
    NotificationsDataError,
    NotificationsSetupError,
    require_aware_moment,
)

__all__ = [
    "NOTIF_POLICY_CAPACITY_NEGATIVE",
    "NOTIF_POLICY_EMPTY_REF",
    "TRADE_CONTINUES",
    "TRIM_KEPT",
    "TRIM_OVER_CAP_KEPT",
    "TRIM_TRIMMED",
    "TRIM_VERDICTS",
    "BacklogRow",
    "BacklogTrim",
    "TrimRecord",
    "trim_backlog",
]

TRIM_KEPT = "kept"
TRIM_TRIMMED = "trimmed"
TRIM_OVER_CAP_KEPT = "over_cap_kept"
TRIM_VERDICTS: tuple[str, ...] = (TRIM_KEPT, TRIM_TRIMMED, TRIM_OVER_CAP_KEPT)

#: Машиночитаемая отметка «торговля продолжается» из `REQ-notifications-02`:
#: слой не имеет обращений к базе/сети — это держит AST-проба гейта.
TRADE_CONTINUES = "trade_continues"

NOTIF_POLICY_CAPACITY_NEGATIVE = "NOTIF_POLICY_CAPACITY_NEGATIVE"
NOTIF_POLICY_EMPTY_REF = "NOTIF_POLICY_EMPTY_REF"


@dataclass(frozen=True)
class BacklogRow:
    """Ряд очереди до решения: код `§10.3`, момент создания, ссылка вызывающего."""

    code: str
    created_at: datetime
    ref: str

    def __post_init__(self) -> None:
        if self.code not in ALERT_RULES:
            raise NotificationsSetupError(
                f"BacklogRow: код {self.code!r} вне реестра §10.3 — " "новый код требует правки ТЗ"
            )
        require_aware_moment(self.created_at, "BacklogRow.created_at")
        if not isinstance(self.ref, str) or not self.ref.strip():
            raise NotificationsDataError(
                f"BacklogRow: ссылка {self.ref!r} пуста ({NOTIF_POLICY_EMPTY_REF})"
            )

    @property
    def droppable(self) -> bool:
        """Сбрасываемость по закрытому признаку: приоритет ровно «средний»."""
        return ALERT_RULES[self.code].priorities == DROPPABLE_PRIORITIES


@dataclass(frozen=True)
class TrimRecord:
    """Фиксация снятого ряда: её пишет вызывающий слой (журнал/метрология)."""

    ref: str
    code: str
    created_at: datetime


@dataclass(frozen=True)
class BacklogTrim:
    """Итог решения: вердикт, записи фиксации, сколько рядов осталось."""

    verdict: str
    drops: tuple[TrimRecord, ...]
    remaining: int
    trade_effect: str = TRADE_CONTINUES

    def __post_init__(self) -> None:
        if self.verdict not in TRIM_VERDICTS:
            raise NotificationsSetupError(
                f"BacklogTrim: вердикт {self.verdict!r} вне TRIM_VERDICTS"
            )
        if self.trade_effect != TRADE_CONTINUES:
            raise NotificationsSetupError(
                "BacklogTrim: торговый контур не имеет права менять отметку — "
                "уведомления на него не влияют (REQ-notifications-02)"
            )


def trim_backlog(*, rows: Sequence[BacklogRow], queue_capacity: int) -> BacklogTrim:
    """Сброс лишних старых низкоприоритетных рядов до ограничения; фиксация —
    записями вызывающему."""
    if isinstance(queue_capacity, bool) or not isinstance(queue_capacity, int):
        raise NotificationsSetupError("trim_backlog: ограничение очереди обязано быть целым числом")
    if queue_capacity < 0:
        raise NotificationsDataError(
            f"trim_backlog: ограничение {queue_capacity} отрицательное "
            f"({NOTIF_POLICY_CAPACITY_NEGATIVE})"
        )
    if len(rows) <= queue_capacity:
        return BacklogTrim(verdict=TRIM_KEPT, drops=(), remaining=len(rows))

    overflow = len(rows) - queue_capacity
    droppable_rows = sorted(
        (row for row in rows if row.droppable),
        key=lambda row: (row.created_at, row.ref),
    )
    if len(droppable_rows) >= overflow:
        selected = droppable_rows[:overflow]
        verdict = TRIM_TRIMMED
    else:
        selected = droppable_rows
        verdict = TRIM_OVER_CAP_KEPT
    drops = tuple(
        TrimRecord(ref=row.ref, code=row.code, created_at=row.created_at) for row in selected
    )
    return BacklogTrim(
        verdict=verdict,
        drops=drops,
        remaining=len(rows) - len(drops),
    )
