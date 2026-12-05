"""ATR по методу Уайлдера (`TZ` §5.2 «ATR», `ADR-056`, задача `T-401`).

`ATR` — единственный индикатор пакета, которому нужны `high`/`low`, а не только цены закрытия:
истинный диапазон (`TR`) сравнивает бар с **предыдущим закрытием**, поэтому гэп между свечами
учитывается, а не теряется. Это важно для `trail_atr_mult` из `§5.2`: сопроводительный стоп на
основе «диапазона тела свечи» не замечал бы гэпа и ставил бы стоп внутрь разрыва.

Прочтения, закреплённые `ADR-056`:

1. **`TR` первой свечи — `high − low`.** Сравнивать первую свечу не с чем: предыдущего
   закрытия в ряду нет, а «догрузить» его значением `open` или нулём означало бы придумать
   бар, которого в истории не было. Следствие названо прямо: на первом баре `TR` может быть
   меньше истинного диапазона гэпа, и это видно по первому определённому значению `ATR`.
2. **Старт — среднее арифметическое первых `period` значений `TR` (индекс `period − 1`), далее
   закон Уайлдера `atr = (prev·(period − 1) + TR) / period`.** Та же схема разогрева, что у
   `RSI` и `EMA` этого пакета. Существует и вариант «первое значение на индексе `period`»
   (сдвиг на один бар): он опущен, потому что при одном и том же `atr_period` два сдвига дали
   бы стратегии два разных стоп-расстояния при одном имени параметра; выбор закреплён пробой
   на индексе первого определённого значения.
3. **`ATR ≥ 0` и `ATR ≤ max(TR)` ряда.** Первое следует из `max` трёх неотрицательных слагаемых
   и сглаживания без вычитания, второе — из того, что сглаживание Уайлдера — выпуклая комбинация
   предыдущего значения и текущего `TR`. Свойства держат пробами: выход `ATR` за максимум `TR`
   означал бы, что стоп-расстояние выросло само по себе, без роста волатильности.

Чего здесь нет: полос Боллинджера (они в `averages.py`, потому что строятся вокруг `SMA`),
`TR` по внутрибаровой последовательности цен (`§11.2: close` текущего бара недоступен для
решения внутри бара — `ATR` считается по закрытым свечам всего бара целиком).
"""

from __future__ import annotations

from collections.abc import Sequence
from decimal import Decimal
from typing import Final

from packages.indicators.series import (
    Candle,
    Series,
    add,
    divide,
    mean,
    multiply,
    require_candles,
    subtract,
)

#: `ATR` — диапазон цены, его нижняя граница — ноль (совпавшие `high` и `low`: свеча без диапазона).
ZERO: Final = Decimal(0)


def true_range(candle: Candle, previous_close: Decimal | None) -> Decimal:
    """Истинный диапазон свечи: максимум из `high − low`, `|high − prev_close|`, `|low − prev_close|`.

    Для первой свечи ряда `previous_close = None` ⇒ `high − low` (прочтение 1). Сравнение с
    предыдущим закрытием — то, что отличает `TR` от простого диапазона: гэп через уровень
    входит в `TR` целиком (`§11.2` про запрет заглядывания вперёд при этом запрещает
    использовать `close` **текущей** свечи — здесь используется только закрытие предыдущей).
    """
    body = subtract(candle.high, candle.low)
    if previous_close is None:
        return body
    upper_gap = subtract(candle.high, previous_close)
    lower_gap = subtract(previous_close, candle.low)
    return max(body, upper_gap, lower_gap)


def atr(candles: Sequence[Candle], period: int) -> Series:
    """`ATR` Уайлдера по ряду свечей; ряд выровнен по входу (`None` — разогрев).

    Первое определённое значение — индекс `period − 1`. Ряд обязан быть упорядочен по `ts`:
    `TR` сравнивает свечу с предыдущей, и перестановка баров меняла бы значения, а не только
    порядок. Отбор закрытых свечей делает вызывающий слой (`closed_prefix`, `REQ-strategy-ta-01`),
    поэтому в этот расчёт незакрытая свеча попасть не может: после отбора все свечи закрытые.
    """
    series = require_candles(candles, period=period, name="atr_period")
    if len(series) < period:
        return tuple([None] * len(series))
    ranges = _true_ranges(series)
    previous = mean(ranges[:period], period)
    out: list[Decimal | None] = [None] * (period - 1)
    out.append(previous)
    for index in range(period, len(series)):
        previous = divide(
            add(multiply(previous, Decimal(period - 1)), ranges[index]),
            Decimal(period),
        )
        out.append(previous)
    return tuple(out)


def _true_ranges(series: Sequence[Candle]) -> list[Decimal]:
    """`TR` всех свечей упорядоченного ряда: свеча сравнивается с закрытием предыдущей."""
    ranges: list[Decimal] = []
    previous_close: Decimal | None = None
    for candle in series:
        ranges.append(true_range(candle, previous_close))
        previous_close = candle.close
    return ranges
