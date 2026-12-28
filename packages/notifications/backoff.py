"""Экспоненциальная пауза повторов для очереди уведомлений (`TZ` §10.1, карточка T-408).

Текст `§10.1` требует «экспоненциальный backoff» и **не объявляет чисел** — factor
2 как чтение слова «экспоненциальный», а база и потолок приходят параметрами
вызывающего слоя (носитель очереди и его настройки — следующий срез). Это
названная граница `ADR-144` п. 8: «30 с → 15 мин» из `§10.7` — пауза адреса
эндпоинта `tgbot`, а не числа outbox, и вторым перечнем в слой не переносится.

Слой не спит и не считает часы: он отвечает целое число секунд до следующей
попытки. Кто эту паузу исполняет (job, `tgbot`, работник очереди) — решает
вызывающий слой.
"""

from __future__ import annotations

from packages.notifications.codes import NotificationsDataError

__all__ = [
    "BACKOFF_FACTOR",
    "BACKOFF_SHIFT_GUARD_BITS",
    "NOTIF_BACKOFF_ATTEMPT_BELOW_ONE",
    "NOTIF_BACKOFF_BASE_NOT_POSITIVE",
    "NOTIF_BACKOFF_CEILING_BELOW_BASE",
    "next_attempt_delay_seconds",
]

#: Основание степени — чтение слова «экспоненциальный» из `§10.1`.
BACKOFF_FACTOR = 2
#: Сдвиг дальше этого числа разрядов заведомо больше любого правдоподобного
#: потолка: ветвь защищает от гигантского сдвига, а не прячет дефект.
BACKOFF_SHIFT_GUARD_BITS = 62

NOTIF_BACKOFF_ATTEMPT_BELOW_ONE = "NOTIF_BACKOFF_ATTEMPT_BELOW_ONE"
NOTIF_BACKOFF_BASE_NOT_POSITIVE = "NOTIF_BACKOFF_BASE_NOT_POSITIVE"
NOTIF_BACKOFF_CEILING_BELOW_BASE = "NOTIF_BACKOFF_CEILING_BELOW_BASE"


def next_attempt_delay_seconds(*, attempt: int, base_seconds: int, ceiling_seconds: int) -> int:
    """Секунды паузы перед попыткой `attempt` (нумерация с 1), не выше потолка."""
    for name, value in (
        ("attempt", attempt),
        ("base_seconds", base_seconds),
        ("ceiling_seconds", ceiling_seconds),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise NotificationsDataError(f"next_attempt_delay_seconds: {name}={value!r} — не целое")
    if attempt < 1:
        raise NotificationsDataError(
            f"next_attempt_delay_seconds: попытка {attempt} < 1 "
            f"({NOTIF_BACKOFF_ATTEMPT_BELOW_ONE})"
        )
    if base_seconds <= 0:
        raise NotificationsDataError(
            f"next_attempt_delay_seconds: база {base_seconds} не положительная "
            f"({NOTIF_BACKOFF_BASE_NOT_POSITIVE})"
        )
    if ceiling_seconds < base_seconds:
        raise NotificationsDataError(
            f"next_attempt_delay_seconds: потолок {ceiling_seconds} ниже базы "
            f"{base_seconds} ({NOTIF_BACKOFF_CEILING_BELOW_BASE})"
        )
    exponent = attempt - 1
    if exponent > BACKOFF_SHIFT_GUARD_BITS:
        return ceiling_seconds
    scaled: int = base_seconds * (BACKOFF_FACTOR**exponent)
    return min(scaled, ceiling_seconds)
