"""Эталонные свечные ряды для проверок индикаторного слоя (задача `T-401`, `ADR-056`).

Один носитель чисел для трёх файлов проверок: `test_indicators_reference_values` (числовые
эталоны), `test_indicators_closed_candles` (закрытая свеча и форма отказов) и
`property/test_indicator_invariants` (замкнутые свойства). Если бы ряд был описан в каждом файле
своей копией, сравнение «слой ↔ эталон» могло бы разойтись тихо: эталонный ряд обязан быть одним
рядом, иначе расхождение чисел объяснялось бы генератором, а не слоем.

Что дают ряды:

* `reference_candles` — тренд вверх с осциллирующим членом и гэпами: в малых окнах есть и рост,
  и падение (`RSI`), гэпы между соседними `close` (`ATR`), ненулевая дисперсия (полосы Боллинджера)
  и разные объёмы;
* `rising_candles` / `falling_candles` — вырожденные ряды для границ `RSI` (`100` и `0`);
* `sawtooth_candles` — пила с гэпами в обе стороны: на ней `TR` выбирает разные слагаемые из
  трёх (`high − low`, `|prev_close − high|`, `|prev_close − low|`).

Длительность интервала (`INTERVAL_LENGTH`) здесь та же, что и в именах свечей: перевод имени
интервала в длительность — зона `market-data` (`TZ` §3.7), и в проверяемом пакете её нет, поэтому
проверки передают длительность параметром.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Final

from packages.indicators import Candle

#: Имя интервала эталонных рядов — одно на ряд: смешение имён слой отвергает как дефект данных.
INTERVAL_NAME: Final = "5MIN"

#: Длительность того же интервала: `closed_prefix`/`closed_closes` принимают её параметром.
INTERVAL_LENGTH: Final = timedelta(minutes=5)

#: Дата отсечки «свеча закрыта»: все эталонные свечи закрыты задолго до неё.
CUTOFF: Final = datetime(2100, 1, 1, tzinfo=UTC)

#: Сколько свечей «в прошлом» у самой первой свечи эталонного ряда.
_BACKOFFSET: Final = 200


def stamp(index: int) -> datetime:
    """Начало свечи с номером `index`: ряд идёт подряд, шаг — эталонный интервал."""
    return CUTOFF - INTERVAL_LENGTH * (_BACKOFFSET - index)


def candle(
    index: int,
    *,
    open_value: Decimal,
    high: Decimal,
    low: Decimal,
    close: Decimal,
    volume: int = 1000,
    is_complete: bool = True,
    interval: str = INTERVAL_NAME,
    ts: datetime | None = None,
) -> Candle:
    """Свеча эталонного ряда в форме таблицы `candles` (`TZ` §4.4)."""
    return Candle(
        interval=interval,
        ts=ts if ts is not None else stamp(index),
        open=open_value,
        high=high,
        low=low,
        close=close,
        volume=volume,
        is_complete=is_complete,
    )


def _check(candle_row: Candle) -> Candle:
    """Локальная немотивированная проверка ряда: генератор не должен выдать противоречивую свечу.

    Это проверка самого генератора, а не слоя: если бы эталонный ряд строил свечу, которую слой
    законно отвергает, числовая проверка отказывала бы на входе и теряла смысл.
    """
    assert candle_row.high >= max(candle_row.open, candle_row.close)
    assert candle_row.low <= min(candle_row.open, candle_row.close)
    assert candle_row.high >= candle_row.low
    assert candle_row.volume >= 0
    return candle_row


def reference_candles(count: int = 25) -> list[Candle]:
    """Детерминированный ряд свечей: тренд вверх с осциллирующим членом и гэпами.

    Значения — с двумя знаками, порядок по `ts` строгий, объёмы разные. Ряд построен арифметически
    (без псевдослучайности), чтобы числовые эталоны в `test_indicators_reference_values` были
    воспроизводимы в CI на любой машине.
    """
    out: list[Candle] = []
    previous_close: Decimal | None = None
    for index in range(count):
        drift = Decimal("0.35") * index
        wobble = Decimal(400 + 180 * ((index * index) % 11) - 60 * index) / 100
        close = (drift + wobble).quantize(Decimal("0.01"))
        open_value = close if previous_close is None else previous_close
        wiggle = Decimal("1.25") + Decimal((index * 37) % 9) / 10
        high = (max(open_value, close) + wiggle).quantize(Decimal("0.01"))
        low = (min(open_value, close) - Decimal("0.75")).quantize(Decimal("0.01"))
        out.append(
            _check(
                candle(
                    index,
                    open_value=open_value,
                    high=high,
                    low=low,
                    close=close,
                    volume=1000 + 137 * index,
                )
            )
        )
        previous_close = close
    return out


def rising_candles(count: int) -> list[Candle]:
    """Ряд только вверх: приросты есть, потерь нет → `RSI = 100` (`TZ` §4.1)."""
    out: list[Candle] = []
    for index in range(count):
        close = (Decimal("10") + Decimal("0.4") * index).quantize(Decimal("0.01"))
        previous = (close - Decimal("0.4")).quantize(Decimal("0.01"))
        out.append(
            _check(
                candle(
                    index,
                    open_value=previous,
                    high=(close + Decimal("0.6")).quantize(Decimal("0.01")),
                    low=(previous - Decimal("0.3")).quantize(Decimal("0.01")),
                    close=close,
                )
            )
        )
    return out


def falling_candles(count: int) -> list[Candle]:
    """Ряд только вниз: потерь полно, приростов нет → `RSI = 0` (`TZ` §4.1)."""
    out: list[Candle] = []
    for index in range(count):
        close = (Decimal("50") - Decimal("0.4") * index).quantize(Decimal("0.01"))
        previous = (close + Decimal("0.4")).quantize(Decimal("0.01"))
        out.append(
            _check(
                candle(
                    index,
                    open_value=previous,
                    high=(previous + Decimal("0.6")).quantize(Decimal("0.01")),
                    low=(close - Decimal("0.3")).quantize(Decimal("0.01")),
                    close=close,
                )
            )
        )
    return out


def sawtooth_candles(count: int) -> list[Candle]:
    """Пила с гэпами то вверх, то вниз: `TR` на ней выбирает разные слагаемые из трёх."""
    out: list[Candle] = []
    for index in range(count):
        if index % 3 == 0:
            swing = Decimal("3")
        elif index % 3 == 1:
            swing = Decimal("-2.5")
        else:
            swing = Decimal("-0.5")
        close = (Decimal("30") + swing * (index + 1)).quantize(Decimal("0.01"))
        open_value = (Decimal("30") + swing * index).quantize(Decimal("0.01"))
        out.append(
            _check(
                candle(
                    index,
                    open_value=open_value,
                    high=(max(open_value, close) + Decimal("1.1")).quantize(Decimal("0.01")),
                    low=(min(open_value, close) - Decimal("0.9")).quantize(Decimal("0.01")),
                    close=close,
                    volume=500 + 31 * index,
                )
            )
        )
    return out
