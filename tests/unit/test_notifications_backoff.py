"""Оффлайн-половина экспоненциального backoff `TZ` §10.1 (`ADR-144`).

Якорь ТЗ «60 с → 15 мин»: база 60 секунд, потолок 900 секунд — ряд ступеней
пинится поведением, потолок удерживается на сколь угодно далёкой попытке.
Второй счёт текста «экспоненциальным backoff» держит
`tests/contract/test_notifications_contract.py`.
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from packages.notifications.backoff import (
    BACKOFF_FACTOR,
    BACKOFF_SHIFT_GUARD_BITS,
    NOTIF_BACKOFF_ATTEMPT_BELOW_ONE,
    NOTIF_BACKOFF_BASE_NOT_POSITIVE,
    NOTIF_BACKOFF_CEILING_BELOW_BASE,
    next_attempt_delay_seconds,
)
from packages.notifications.codes import NotificationsDataError

_BASE = 60
_CEIL = 900  # якорь §10.1: «60 с → 15 мин»


def _delay(attempt: int, base: int = _BASE, ceiling: int = _CEIL) -> int:
    return next_attempt_delay_seconds(attempt=attempt, base_seconds=base, ceiling_seconds=ceiling)


def test_множитель_два_и_гвард_сдвига_шестьдесят_два_разряда() -> None:
    assert BACKOFF_FACTOR == 2
    assert BACKOFF_SHIFT_GUARD_BITS == 62


def test_ряд_ступеней_от_базы_до_потолка() -> None:
    assert [_delay(n) for n in range(1, 6)] == [60, 120, 240, 480, 900]


def test_потолок_держится_на_далёкой_попытке() -> None:
    assert _delay(6) == 900
    assert _delay(200) == 900


def test_гвард_сдвига_не_переполняется_на_огромной_попытке() -> None:
    assert _delay(BACKOFF_SHIFT_GUARD_BITS + 1) == _CEIL
    assert _delay(10_000_000) == _CEIL


def test_потолок_равный_базе_законен_и_даёт_базу() -> None:
    assert _delay(3, base=90, ceiling=90) == 90


def test_попытка_меньше_единицы_называет_своё_слово() -> None:
    for bad in (0, -1):
        with pytest.raises(NotificationsDataError, match=NOTIF_BACKOFF_ATTEMPT_BELOW_ONE):
            _delay(bad)


def test_неположительная_база_и_потолок_ниже_базы_свои_слова() -> None:
    with pytest.raises(NotificationsDataError, match=NOTIF_BACKOFF_BASE_NOT_POSITIVE):
        _delay(1, base=0)
    with pytest.raises(NotificationsDataError, match=NOTIF_BACKOFF_BASE_NOT_POSITIVE):
        _delay(1, base=-5)
    with pytest.raises(NotificationsDataError, match=NOTIF_BACKOFF_CEILING_BELOW_BASE):
        _delay(1, base=120, ceiling=90)


def test_булево_и_нецелое_отвергает_до_сравнений() -> None:
    with pytest.raises(NotificationsDataError, match="не целое"):
        _delay(True)
    untyped_delay = cast(Any, next_attempt_delay_seconds)
    with pytest.raises(NotificationsDataError, match="не целое"):
        untyped_delay(attempt=1, base_seconds=60, ceiling_seconds="900")


def test_гвард_сдвига_на_границе_не_срезает_ступень_в_потолок() -> None:
    """Страхушка сдвига читается строго больше, а не «не меньше».

    Ряд матрицы `K` (`ADR-145`): `exponent > BACKOFF_SHIFT_GUARD_BITS` → `>=` красен
    на попытке ровно `guard + 1` с базой 1 и потолком на один выше ступени: там
    законное значение — сама ступень, а не потолок.
    """
    ceiling = (1 << BACKOFF_SHIFT_GUARD_BITS) + 1
    at_guard = next_attempt_delay_seconds(
        attempt=BACKOFF_SHIFT_GUARD_BITS + 1,
        base_seconds=1,
        ceiling_seconds=ceiling,
    )
    past_guard = next_attempt_delay_seconds(
        attempt=BACKOFF_SHIFT_GUARD_BITS + 2,
        base_seconds=1,
        ceiling_seconds=ceiling,
    )
    assert at_guard == 1 << BACKOFF_SHIFT_GUARD_BITS
    assert past_guard == ceiling


def test_каждый_из_трёх_аргументов_проверяется_на_целость() -> None:
    """Ряд матрицы `C` (`ADR-145`): кортеж охран содержит все три имени аргумента.

    Снятие элемента `("ceiling_seconds", ceiling_seconds)` из кортежа охран leaves
    потолок нечётким: он обязан называться своим именем, как база и попытка.
    """
    untyped_delay = cast(Any, next_attempt_delay_seconds)
    for name, kwargs in (
        ("attempt", {"attempt": 1.5, "base_seconds": _BASE, "ceiling_seconds": _CEIL}),
        ("base_seconds", {"attempt": 1, "base_seconds": 60.0, "ceiling_seconds": _CEIL}),
        (
            "ceiling_seconds",
            {"attempt": 1, "base_seconds": _BASE, "ceiling_seconds": 900.0},
        ),
    ):
        with pytest.raises(NotificationsDataError, match=f"{name}=") as raised:
            untyped_delay(**kwargs)
        assert "не целое" in str(raised.value)
