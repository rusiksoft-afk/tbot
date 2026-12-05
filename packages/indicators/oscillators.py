"""RSI по методу Уайлдера (`TZ` §5.2 «RSI (Уайлдер)», `ADR-056`, задача `T-401`).

Метод назван в ТЗ явно, поэтому здесь ровно он, а не «линейный RSI» (Cutler): сглаживание
приростов и потерь — закон Уайлдера `avg = (prev·(period − 1) + current) / period`, старт —
среднее арифметическое первых `period` приростов/потерь. Отличия от линейного сглаживания видны
на переходном участке ряда, и «улучшить» их молча нельзя: кросс-чек `T-401` сверяет числа, а не
название метода.

Прочтения, закреплённые `ADR-056`:

1. **Ряд приростов начинается со второй свечи.** `diff[i] = close[i] − close[i − 1]`, поэтому
   значения `RSI` нет ни на первой свече, ни в последующие `period − 1` свечей: первое
   определённое значение — индекс `period` (для него нужно `period + 1` свеча). Это следствие
   метода, а не «окно короче»: `period` приростов требуют `period + 1` цены закрытия.
2. **`avgLoss = 0` даёт `RSI = 100`, включая случай «нет ни приростов, ни потерь».** Деления на
   ноль в формуле `RSI = 100 − 100 / (1 + RS)` при `avgLoss = 0` не существует, а конвенция
   «потерь нет → сила максимум» — общепринятая (Wilder, StockCharts). Следствие названо прямо:
   на полностью плоском ряду (остановка торгов, отсутствие сделок) `RSI = 100`, и параметр
   `pause_rsi_high = 75` из `§5.1` на таком ряду **ставит паузу новых таблиц** — направление
   безопасное (импульсная защита), а не «разрешает вход». Обратный выбор (`RSI = 50` при
   плоском ряду) выглядел бы как «всё спокойно» и открыл бы новую таблицу по несуществующему
   движению — этот вариант отклонён и зафиксирован пробой.
3. **Значение обязано оставаться в `0…100`.** Границы не «округляются до диапазона», а
   следуют из формулы: `RS ∈ [0, +∞)` ⇒ `RSI ∈ (0, 100]`; свойство проверяется пробой на
   случайных рядах, потому что выход за диапазон означал бы, что `pause_rsi_low/high`
   («0…100 с проверкой порядка») сравнивается с числом вне своего домена.

Чего здесь нет: `Stochastic`, `CCI`, `Williams %R` — их `TZ` §5.2 не называет, а седьмой
индикатор в пакете был бы инвентарём, а не требованием (`ADR-056` п. 9).
"""

from __future__ import annotations

from collections.abc import Sequence
from decimal import Decimal
from itertools import pairwise
from typing import Final

from packages.indicators.series import (
    Series,
    add,
    divide,
    mean,
    multiply,
    require_closes,
    require_decimal,
    subtract,
)

#: Нулевая цена разности: общая граница «прирост или потеря».
ZERO: Final = Decimal(0)

#: Нижняя граница домена `RSI` (`§5.1`: `pause_rsi_low/high` — «0…100 с проверкой порядка»).
RSI_MIN: Final = Decimal(0)

#: Верхняя граница домена `RSI`.
RSI_MAX: Final = Decimal(100)

#: Ровно одна единица формулы `100 − 100 / (1 + RS)`.
HUNDRED: Final = Decimal(100)


def rsi(values: Sequence[Decimal], period: int) -> Series:
    """`RSI` Уайлдера по рядам цен закрытия; ряд выровнен по входу (`None` — разогрев).

    Первое определённое значение — индекс `period`: до него нет `period` приростов/потерь.
    При `period = 1` ряд приростов сглаживается окном 1 (`avg = current`), и `RSI` принимает
    значения `100`/`0`/`50` — вырожденный, но корректный случай метода.
    """
    closes = require_closes(values, period=period, name="rsi_period")
    if len(closes) < period + 1:
        return tuple([None] * len(closes))
    differences = _differences(closes)
    average_gain = mean([_positive(value) for value in differences[:period]], period)
    average_loss = mean([_negative(value) for value in differences[:period]], period)
    out: list[Decimal | None] = [None] * period
    out.append(rsi_value(average_gain, average_loss))
    for index in range(period + 1, len(closes)):
        difference = differences[index - 1]
        average_gain = divide(
            add(multiply(average_gain, Decimal(period - 1)), _positive(difference)),
            Decimal(period),
        )
        average_loss = divide(
            add(multiply(average_loss, Decimal(period - 1)), _negative(difference)),
            Decimal(period),
        )
        out.append(rsi_value(average_gain, average_loss))
    return tuple(out)


def rsi_value(average_gain: Decimal, average_loss: Decimal) -> Decimal:
    """`RSI` по паре сглаженных приростов и потерь — одна точка, где считается граница домена.

    `average_loss = 0` ⇒ `RSI = 100` (в том числе когда приростов тоже нет): см. прочтение 2
    в докстринге модуля. Отдельная функция нужна контракту и пробе — иначе конвенция
    «потерь нет» оказалась бы записанной дважды в двух местах и разошлась бы молча.

    Пара приростов и потерь проверяется на «конечный `Decimal`» так же, как входной ряд:
    функция экспортирована и вызывающий слой (стратегия `grid`, `T-404`) может принести
    значения из своей конфигурации, а `NaN` в ней дал бы `RSI = NaN` вместо отказа.
    """
    require_decimal(average_gain, where="сглаженный прирост RSI")
    require_decimal(average_loss, where="сглаженная потеря RSI")
    if average_loss == ZERO:
        return RSI_MAX
    ratio = divide(average_gain, average_loss)
    return subtract(HUNDRED, divide(HUNDRED, add(Decimal(1), ratio)))


def _positive(difference: Decimal) -> Decimal:
    """Прирост: положительная часть разности цен закрытия (отрицательная — ноль)."""
    return difference if difference > ZERO else ZERO


def _negative(difference: Decimal) -> Decimal:
    """Потеря: модуль отрицательной части разности (положительная — ноль)."""
    return subtract(ZERO, difference) if difference < ZERO else ZERO


def _differences(closes: Sequence[Decimal]) -> list[Decimal]:
    """Разности соседних цен закрытия: `close[i] − close[i − 1]`, список короче входа на свечу.

    Один список на весь расчёт, а не разность на каждый шаг: приросты и потери одного и того
    же бара обязаны считаться от одной и той же разности, иначе `avgGain` и `avgLoss`
    сошлись бы на разных наборах баров.
    """
    return [subtract(second, first) for first, second in pairwise(closes)]
