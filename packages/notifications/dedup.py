"""Дедупликация и агрегация уведомлений по `REQ-notifications-01` (`TZ` §10.1).

Окно дедупликации — одно число `DEDUP_WINDOW_SECONDS`, выведенное из текста
«окно 10 минут»; гейт вторым счётом читает это число из `docs/tz/10-telegram-bot.md`.
Правило половины интервала названо: возраст ряда **строго меньше** окна — подавление,
ровно окно — новое сообщение (полуюинтервал `[t, t+окно)`, приём границы `ADR-048`).

Агрегация — структура «объект + счётчики по кодам отказа + указатель деталей»
(образец ТЗ: «12 отклонённых заявок SBER: R10 ×8, R13 ×4, с указанием, где посмотреть
детали»). Готовый текст сообщения печатает транспорт (`tgbot`, §10.7); слой сводит
счётцы и отказывает на расхождении суммы, которую объявил вызывающий, с суммой
счётчиков — это второй независимый счёт, а не украшение.

Адресатов деталей слой не выдумывает: непустую строку-указатель подаёт вызывающий
слой (веб-консоль `§9.3` или `tgbot`), иначе отказ. Ключи счётчиков — токены вида
`R10`/`R13` (грамматика реестра `§6.4` сюда не переносится: ключи для слоя непрозрачны,
названо `ADR-144` п. 6).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from packages.notifications.codes import (
    AGGREGATE_MARKER,
    NotificationsDataError,
    NotificationsSetupError,
    code_is_aggregatable,
    require_aware_moment,
)

__all__ = [
    "DEDUP_NEW",
    "DEDUP_SUPPRESSED",
    "DEDUP_VERDICTS",
    "DEDUP_WINDOW_SECONDS",
    "NOTIF_AGGREGATE_CODE_NOT_MARKED",
    "NOTIF_AGGREGATE_COUNT_NOT_POSITIVE",
    "NOTIF_AGGREGATE_EMPTY_COUNTS",
    "NOTIF_AGGREGATE_EMPTY_OBJECT",
    "NOTIF_AGGREGATE_EMPTY_POINTER",
    "NOTIF_AGGREGATE_KEY_FORM",
    "NOTIF_AGGREGATE_TOTAL_MISMATCH",
    "NOTIF_DEDUP_KEY_EMPTY",
    "AggregatedNotice",
    "dedup_verdict",
    "require_aggregatable_code",
]

#: Окно дедупликации в секундах: «окно 10 минут» текста `REQ-notifications-01`.
DEDUP_WINDOW_SECONDS = 600

DEDUP_SUPPRESSED = "suppressed"
DEDUP_NEW = "new"
DEDUP_VERDICTS: tuple[str, ...] = (DEDUP_SUPPRESSED, DEDUP_NEW)

NOTIF_DEDUP_KEY_EMPTY = "NOTIF_DEDUP_KEY_EMPTY"
NOTIF_AGGREGATE_EMPTY_OBJECT = "NOTIF_AGGREGATE_EMPTY_OBJECT"
NOTIF_AGGREGATE_EMPTY_POINTER = "NOTIF_AGGREGATE_EMPTY_POINTER"
NOTIF_AGGREGATE_EMPTY_COUNTS = "NOTIF_AGGREGATE_EMPTY_COUNTS"
NOTIF_AGGREGATE_KEY_FORM = "NOTIF_AGGREGATE_KEY_FORM"
NOTIF_AGGREGATE_COUNT_NOT_POSITIVE = "NOTIF_AGGREGATE_COUNT_NOT_POSITIVE"
NOTIF_AGGREGATE_TOTAL_MISMATCH = "NOTIF_AGGREGATE_TOTAL_MISMATCH"
NOTIF_AGGREGATE_CODE_NOT_MARKED = "NOTIF_AGGREGATE_CODE_NOT_MARKED"

_COUNT_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def dedup_verdict(*, dedup_key: object, previous_moment: object, now: object) -> str:
    """Вердикт по повтору того же `dedup_key`: подавить или нести заново."""
    if not isinstance(dedup_key, str) or not dedup_key.strip():
        raise NotificationsDataError(
            f"dedup_verdict: ключ {dedup_key!r} пуст ({NOTIF_DEDUP_KEY_EMPTY})"
        )
    previous = require_aware_moment(previous_moment, "dedup_verdict.previous")
    current = require_aware_moment(now, "dedup_verdict.now")
    if current < previous:
        raise NotificationsDataError(
            f"dedup_verdict: «сейчас» {current!r} раньше прежнего ряда {previous!r}"
        )
    age_seconds = (current - previous).total_seconds()
    if age_seconds < DEDUP_WINDOW_SECONDS:
        return DEDUP_SUPPRESSED
    return DEDUP_NEW


@dataclass(frozen=True)
class AggregatedNotice:
    """Однотипные события одним сообщением: счётчики, объект, указатель деталей."""

    object_name: str
    details_pointer: str
    counts: Mapping[str, int]
    declared_total: int

    def __post_init__(self) -> None:
        if not isinstance(self.object_name, str) or not self.object_name.strip():
            raise NotificationsDataError(
                f"AggregatedNotice: объект {self.object_name!r} пуст "
                f"({NOTIF_AGGREGATE_EMPTY_OBJECT})"
            )
        if not isinstance(self.details_pointer, str) or not self.details_pointer.strip():
            raise NotificationsDataError(
                f"AggregatedNotice: указатель деталей {self.details_pointer!r} пуст "
                f"({NOTIF_AGGREGATE_EMPTY_POINTER})"
            )
        if not self.counts:
            raise NotificationsDataError(
                f"AggregatedNotice: счётчики пусты ({NOTIF_AGGREGATE_EMPTY_COUNTS})"
            )
        frozen_counts: dict[str, int] = {}
        for key, value in self.counts.items():
            if not isinstance(key, str) or not _COUNT_KEY_RE.match(key):
                raise NotificationsDataError(
                    f"AggregatedNotice: ключ счётчика {key!r} не проходит "
                    f"грамматику токена ({NOTIF_AGGREGATE_KEY_FORM})"
                )
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise NotificationsDataError(
                    f"AggregatedNotice: счётчик {key!r}={value!r} не положительное "
                    f"целое ({NOTIF_AGGREGATE_COUNT_NOT_POSITIVE})"
                )
            frozen_counts[key] = value
        object.__setattr__(self, "counts", MappingProxyType(frozen_counts))
        if isinstance(self.declared_total, bool) or not isinstance(self.declared_total, int):
            raise NotificationsDataError(
                f"AggregatedNotice: объявленная сумма {self.declared_total!r} — "
                "не целое (ожидается сумма счётчиков)"
            )
        if self.declared_total != sum(frozen_counts.values()):
            raise NotificationsDataError(
                f"AggregatedNotice: объявленная сумма {self.declared_total} не равна "
                f"сумме счётчиков {sum(frozen_counts.values())} "
                f"({NOTIF_AGGREGATE_TOTAL_MISMATCH})"
            )

    def sorted_counts(self) -> tuple[tuple[str, int], ...]:
        """Порядок образца ТЗ: убывание счётчика, затем токен по возрастанию."""
        return tuple(sorted(self.counts.items(), key=lambda item: (-item[1], item[0])))


def require_aggregatable_code(code: str, caller: str) -> str:
    """Агрегировать разрешено только кодам с пометкой «агрегировать» таблицы §10.3."""
    if not code_is_aggregatable(code):
        raise NotificationsSetupError(
            f"{caller}: код {code!r} не помечен «{AGGREGATE_MARKER}» — агрегация "
            f"разрешена только ему ({NOTIF_AGGREGATE_CODE_NOT_MARKED}); "
            "новый код требует правки ТЗ"
        )
    return code
