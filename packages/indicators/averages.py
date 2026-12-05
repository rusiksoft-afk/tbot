"""Скользящие средние, MACD и полосы Боллинджера (`TZ` §5.2, `ADR-056`, задача `T-401`).

Шесть индикаторов `TZ` §5.2 — «SMA, EMA, RSI (Уайлдер), MACD, ATR, Bollinger Bands». Здесь три
из шести: SMA, EMA и их производные (MACD, полосы). Ряд возвращается **выровненным по входу**:
позиция `None` означает «окно ещё не разогрелось» (`Series` в `series.py`), а не «цена равна нулю»
и не «свечи нет».

Прочтения, выбранные этим срезом и закреплённые `ADR-056` (каждое — выбор, а не единственно
возможное, и ослабить его можно только правкой ТЗ или записанным ответом брокера):

1. **`SMA` — среднее последних `period` баров, определёно начиная с индекса `period − 1`.**
   Прошлое окно не «догружается» недостающими барами: до `period − 1` значения нет, и это
   названо рядом `None`, а не нулём или первым значением.
2. **`EMA` — классическое сглаживание с множителем `k = 2 / (period + 1)` и стартом, равным
   `SMA(period)` на баре `period − 1`.** Альтернативы — «старт от первого значения» (Cutler) и
   «старт от первой свечи» — дают иные числа на переходном участке; выбор согласован с `RSI`
   и `ATR`, у которых старт тоже среднее арифметическое (метод Уайлдера назван в `TZ` §5.2),
   поэтому в одном пакете нет двух разных способов разогреть сглаживание. Различие видно на
   первых ~`period` барах и исчезает: на длинном ряду обе версии сходятся, и кросс-чек `T-401`
   обязан учитывать, что на короткой истории расхождение может быть только из-за старта.
3. **`MACD` = `EMA(fast) − EMA(slow)`, сигнальная линия — `EMA(signal)` по **определённой** части
   разностной линии, гистограмма = разность.** Линия определена с индекса `slow − 1`, сигнальная —
   с `slow − 1 + signal − 1`. Сглаживать ряд, дополненный нулями до начала истории, нельзя: нули
   вошли бы в сигнальную линию как настоящие значения. `TZ` §5.2 называет один параметр `macd`,
   а у метода три окна (`fast`, `slow`, `signal`) — это названо в `ADR-056`, и ни одно число
   здесь не по умолчанию.
4. **Полосы Боллинджера: средняя — `SMA(period)`, ширина — `deviation × σ`, где `σ` — среднее
   квадратичное **по популяции** (`/period`, не `/(period − 1)`).** Стандартная формула
   Боллинджера — по популяции; выбор закреплён, потому что `bb_dev` и `period` приходят из
   конфигурации, а выбор знаменателя меняет ширину полосы на тех же числах. Отрицательное
   `bb_dev` отвергается (полосы переставились бы местами), `bb_dev = 0` разрешён: это «полосы
   слились со средней», а не ошибка.
5. **Разность и суммы считаются в общем контексте точности.** Никакой нормализации к шагу цены
   (`ADR-056` п. 4): индикатор — не заявка.

Чего здесь нет: сверки с расчётным эндпоинтом брокера (вторая половина `T-401`: клиента нет —
`ADR-054`, образа ответов тоже; название эндпоинта, порог расхождения и текст алерта названы
`ADR-056` п. 11), значений окон по умолчанию, рядов метрик, журнала.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Final

from packages.indicators.series import (
    Series,
    add,
    defined_values,
    divide,
    first_defined_index,
    mean,
    multiply,
    require_closes,
    require_deviation,
    require_macd_order,
    square_root,
    subtract,
)

#: Ноль как граница смысла, а не как «значение по умолчанию».
ZERO: Final = Decimal(0)
ONE: Final = Decimal(1)


@dataclass(frozen=True, slots=True)
class Macd:
    """Три выровненных ряда `MACD`: линия, сигнальная линия и гистограмма.

    Ряды выровнены по **входу** (тот же индекс, что у `values`), поэтому вызывающий слой
    не пересчитывает смещения: у `line` первые `slow − 1` позиций — `None`, у `signal` и
    `histogram` — первые `slow − 1 + signal − 1`.
    """

    line: Series
    signal: Series
    histogram: Series


@dataclass(frozen=True, slots=True)
class Bands:
    """Три выровненных ряда полос Боллинджера: нижняя, средняя (она же `SMA`), верхняя."""

    lower: Series
    middle: Series
    upper: Series


def sma(values: Sequence[Decimal], period: int) -> Series:
    """Простое скользящее среднее последних `period` цен закрытия.

    Реализация ведёт скользящую сумму (`+ новый бар`, `− бар вышедший из окна`) вместо
    пересчёта окна на каждом баре: на 2400 барах при окне 200 это 2400 операций вместо
    480 000. Равенство обеим реализациям доказывает property-проба
    `test_SMA_длинного_ряда_совпадает_с_рациональным_эталоном` (там же сравнение с наивным
    окном) — без неё ошибка в вычитании вышедшего бара
    осталась бы невидимой на коротких рядах.
    """
    closes = require_closes(values, period=period, name="period")
    if len(closes) < period:
        return tuple([None] * len(closes))
    window_total = sum(closes[:period], ZERO)
    step = Decimal(period)
    out: list[Decimal | None] = [None] * (period - 1)
    out.append(divide(window_total, step))
    for index in range(period, len(closes)):
        window_total = subtract(window_total, closes[index - period])
        window_total = add(window_total, closes[index])
        out.append(divide(window_total, step))
    return tuple(out)


def ema(values: Sequence[Decimal], period: int) -> Series:
    """Экспоненциальное сглаживание: старт — `SMA(period)`, далее `x·k + prev·(1 − k)`.

    `k = 2 / (period + 1)` — классический множитель (`ADR-056` п. 2). При `period = 1`
    `k = 1` и ряд совпадает с входом: окно длины 1 — это «текущая свеча», и никакого
    деления на ноль в формуле нет.
    """
    closes = require_closes(values, period=period, name="period")
    if len(closes) < period:
        return tuple([None] * len(closes))
    coefficient = divide(Decimal(2), Decimal(period + 1))
    previous = mean(closes[:period], period)
    out: list[Decimal | None] = [None] * (period - 1)
    out.append(previous)
    for value in closes[period:]:
        previous = add(previous, multiply(coefficient, subtract(value, previous)))
        out.append(previous)
    return tuple(out)


def macd(values: Sequence[Decimal], *, fast: int, slow: int, signal_period: int) -> Macd:
    """`MACD`: линия `EMA(fast) − EMA(slow)`, сигнальная `EMA(signal_period)`, гистограмма.

    `fast < slow` проверяется: `TZ` §5.2 называет окна `ema_fast` и `ema_slow` — имена уже
    содержат порядок, и перевёрнутая пара дала бы линию с обратным знаком без единого
    признака ошибки (тот же приём, что «0…100 с проверкой порядка» у `pause_rsi_low/high`
    в `§5.1`).

    Сигнальная линия сглаживает **определённую** часть разности (начиная с `slow − 1`):
    дополнять ряд нулями нельзя, иначе нули разогрева вошли бы в сигнальную линию как
    настоящие значения разности.
    """
    require_macd_order(fast=fast, slow=slow, signal_period=signal_period)
    closes = require_closes(values, period=slow, name="ema_slow")
    fast_line = ema(closes, fast)
    slow_line = ema(closes, slow)
    line: list[Decimal | None] = [
        None if fast_value is None or slow_value is None else subtract(fast_value, slow_value)
        for fast_value, slow_value in zip(fast_line, slow_line, strict=True)
    ]
    defined_start = first_defined_index(tuple(line))
    if defined_start is None:
        unwarmed: Series = tuple([None] * len(closes))
        return Macd(line=tuple(line), signal=unwarmed, histogram=unwarmed)
    defined = defined_values(line[defined_start:])
    signal_of_defined = ema(defined, signal_period)
    signal_line: list[Decimal | None] = [None] * defined_start
    signal_line.extend(signal_of_defined)
    histogram: list[Decimal | None] = [
        None if line_value is None or signal_value is None else subtract(line_value, signal_value)
        for line_value, signal_value in zip(line, signal_line, strict=True)
    ]
    return Macd(line=tuple(line), signal=tuple(signal_line), histogram=tuple(histogram))


def bollinger_bands(values: Sequence[Decimal], period: int, deviation: Decimal) -> Bands:
    """Полосы Боллинджера: `SMA(period) ± deviation × σ`, `σ` — среднее квадратичное по популяции.

    Средняя линия — ровно тот же `SMA`, что и функция `sma` (второй реализации средней у
    полос не быть: расхождение двух «средних» в одном пакете не поймать ничем, кроме удачи).
    Дисперсия считается по окну заново на каждом баре: скользящая сумма квадратов требует
    компенсации округления на вычитании, а `period ≤ 200` при 2400 барах — это 480 000
    операций, что для одного расчёта сигнала приемлемо (`TZ` §14: индикаторы считают на
    приходе бара, не в цикле подачи заявок).
    """
    closes = require_closes(values, period=period, name="bb_period")
    spread = require_deviation(deviation, name="bb_dev")
    middle = sma(closes, period)
    lower: list[Decimal | None] = []
    upper: list[Decimal | None] = []
    for index, center in enumerate(middle):
        if center is None:
            lower.append(None)
            upper.append(None)
            continue
        window = closes[index - period + 1 : index + 1]
        squares = [multiply(subtract(value, center), subtract(value, center)) for value in window]
        deviation_value = square_root(mean(squares, period))
        width = multiply(spread, deviation_value)
        lower.append(subtract(center, width))
        upper.append(add(center, width))
    return Bands(lower=tuple(lower), middle=middle, upper=tuple(upper))
